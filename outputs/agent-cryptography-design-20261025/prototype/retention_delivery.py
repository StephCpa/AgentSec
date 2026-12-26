"""Complete mixed v2 delivery evidence feeding immutable retention facts.

No DB, L3 admission, receiver write lock, authority CAS, or network service here.
Trusted callers establish/persist the first event before signing replies. Sender
signatures attest gateway admission; they do not prove DP computation correctness.
"""
import retention_wire as retention
from ledger import Rejected
from wire import encode,decode
from mixed_delivery_transport import SHAPE_FIELDS,validate_descriptor as validate_shape,validate_shape as validate_result
from delivery_transport import valid_text

PROFILE='mixed-delivery-v2'
DESCRIPTOR_FIELDS=SHAPE_FIELDS|{'profile','context_hash','seq','delivery','operation','issued_at','expires_at'}
ENVELOPE_FIELDS={'profile','context_hash','descriptor','result'}
CONTROL_FIELDS={'profile','context_hash','descriptor','envelope_hash'}
ATTEMPT_FIELDS={'profile','context_hash','kind','body','challenge'}
RECEIPT_FIELDS={'profile','context_hash','fact','challenge','request_hash'}
ENVELOPE_TYPE='RetentionDeliveryEnvelopeV2'
CONTROL_TYPE='RetentionDeliveryTerminalV2'
ATTEMPT_TYPE='RetentionDeliveryAttemptV2'
RECEIPT_TYPE='RetentionDeliveryReceiptV2'



class DeliveryCodec:
    PROFILE = PROFILE
    retention = retention.DEFAULT

    def bound(self,obj,fields,context):
        if type(obj) is not dict or set(obj)!=fields or obj.get('profile')!=self.PROFILE:
            raise Rejected('DELIVERY_V2_SCHEMA')
        if obj['context_hash']!=self.retention.context_hash(context):raise Rejected('DELIVERY_V2_CONTEXT')
        return obj


    def validate_descriptor(self,obj,context):
        self.bound(obj,DESCRIPTOR_FIELDS,context);self.retention.uint(obj['seq'],1)
        if obj['delivery']!=self.retention.delivery_id(context,obj['seq']):raise Rejected('DELIVERY_V2_ID')
        if not valid_text(obj['operation']):raise Rejected('DELIVERY_V2_OPERATION')
        self.retention.uint(obj['issued_at'],0,self.retention.MAX_TIME);self.retention.uint(obj['expires_at'],0,self.retention.MAX_TIME)
        if not 0<obj['expires_at']-obj['issued_at']<=60:raise Rejected('DELIVERY_V2_WINDOW')
        validate_shape(obj)
        return obj


    def descriptor(self,context,*,seq,operation,issued_at,expires_at,shape):
        # Exact shape-only input prevents caller metadata from overriding route/ID.
        if type(shape) is not dict or set(shape)!=SHAPE_FIELDS:raise Rejected('DELIVERY_V2_SHAPE_FIELDS')
        obj=dict(profile=self.PROFILE,context_hash=self.retention.context_hash(context),seq=seq,
            delivery=self.retention.delivery_id(context,seq),operation=operation,issued_at=issued_at,expires_at=expires_at,**shape)
        return self.retention.frame(encode(self.validate_descriptor(obj,context)))


    def parse_descriptor(self,raw,context):return self.validate_descriptor(decode(self.retention.frame(raw)),context)


    def descriptor_digest(self,raw,context):
        self.parse_descriptor(raw,context)
        return self.retention.sha(encode(['retention-delivery-descriptor',self.retention.VERSION,raw]))


    def envelope(self,raw_descriptor,result,context,key):
        desc=self.parse_descriptor(raw_descriptor,context);validate_result(dict(desc,result=result))
        return self.retention.frame(self.retention.signed(dict(profile=self.PROFILE,context_hash=self.retention.context_hash(context),
            descriptor=raw_descriptor,result=result),context,key,'sender',ENVELOPE_TYPE),self.retention.EVIDENCE_LIMIT)


    def parse_envelope(self,raw,context):
        obj=self.bound(self.retention.verified(self.retention.frame(raw,self.retention.EVIDENCE_LIMIT),context,'sender',ENVELOPE_TYPE),ENVELOPE_FIELDS,context)
        desc=self.parse_descriptor(obj['descriptor'],context);validate_result(dict(desc,result=obj['result']))
        return obj


    def control(self,raw_descriptor,envelope_hash,context,key):
        self.parse_descriptor(raw_descriptor,context)
        if type(envelope_hash) is not bytes or len(envelope_hash) not in (0,32):raise Rejected('DELIVERY_V2_ENVELOPE_HASH')
        return self.retention.frame(self.retention.signed(dict(profile=self.PROFILE,context_hash=self.retention.context_hash(context),
            descriptor=raw_descriptor,envelope_hash=envelope_hash),context,key,'sender',CONTROL_TYPE),self.retention.EVIDENCE_LIMIT)


    def parse_control(self,raw,context):
        obj=self.bound(self.retention.verified(self.retention.frame(raw,self.retention.EVIDENCE_LIMIT),context,'sender',CONTROL_TYPE),CONTROL_FIELDS,context)
        self.parse_descriptor(obj['descriptor'],context)
        if type(obj['envelope_hash']) is not bytes or len(obj['envelope_hash']) not in (0,32):raise Rejected('DELIVERY_V2_ENVELOPE_HASH')
        return obj


    def parse_body(self,kind,body,context):
        if kind=='DELIVERY':return self.parse_envelope(body,context)
        if kind=='TERMINAL':return self.parse_control(body,context)
        raise Rejected('DELIVERY_V2_ATTEMPT_KIND')


    def attempt(self,kind,body,challenge,context,key):
        self.parse_body(kind,body,context);self.retention.blob(challenge)
        return self.retention.signed(dict(profile=self.PROFILE,context_hash=self.retention.context_hash(context),
            kind=kind,body=body,challenge=challenge),context,key,'sender',ATTEMPT_TYPE)


    def parse_attempt(self,raw,context):
        obj=self.bound(self.retention.verified(raw,context,'sender',ATTEMPT_TYPE),ATTEMPT_FIELDS,context)
        self.retention.blob(obj['challenge']);self.parse_body(obj['kind'],obj['body'],context)
        return obj


    def normalized_fact(self,raw_descriptor,envelope_hash,outcome,event_at,context):
        desc=self.parse_descriptor(raw_descriptor,context)
        return self.retention.fact_bytes(dict(profile=self.retention.PROFILE,context_hash=self.retention.context_hash(context),
            seq=desc['seq'],delivery=desc['delivery'],action_digest=desc['action_digest'],
            descriptor_hash=self.descriptor_digest(raw_descriptor,context),issued_at=desc['issued_at'],expires_at=desc['expires_at'],
            outcome=outcome,event_at=event_at,envelope_hash=envelope_hash),context)


    def accepted_fact(self,raw_envelope,accepted_at,context):
        obj=self.parse_envelope(raw_envelope,context)
        return self.normalized_fact(obj['descriptor'],self.retention.sha(raw_envelope),'ACCEPTED',accepted_at,context)


    def closed_fact(self,raw_control,closed_at,context):
        obj=self.parse_control(raw_control,context)
        return self.normalized_fact(obj['descriptor'],obj['envelope_hash'],'CLOSED',closed_at,context)


    def verify_fact_evidence(self,raw_fact,evidence,context):
        """Validate stored first-event fact against complete signed original evidence.

        The caller obtains both bytes from a current authoritative transaction.
        This does not attest whether a first event was durably committed.
        """
        obj=self.retention.parse_fact(raw_fact,context)
        expected=(self.accepted_fact(evidence,obj['event_at'],context) if obj['outcome']=='ACCEPTED'
                  else self.closed_fact(evidence,obj['event_at'],context))
        if expected!=raw_fact:raise Rejected('DELIVERY_V2_FACT_EVIDENCE')
        return obj


    def fact_matches_request(self,raw_fact,request,context):
        fact=self.retention.parse_fact(raw_fact,context);req=self.parse_attempt(request,context)
        body=self.parse_body(req['kind'],req['body'],context)
        if req['kind']=='DELIVERY':
            if fact['outcome']!='ACCEPTED':raise Rejected('DELIVERY_V2_CLOSED')
            expected=self.accepted_fact(req['body'],fact['event_at'],context)
        else:
            # Existing ACCEPTED facts can answer a terminal retry after expiry;
            # never synthesize ACCEPTED from a terminal control with no envelope.
            expected=self.normalized_fact(body['descriptor'],body['envelope_hash'],fact['outcome'],fact['event_at'],context)
        if expected!=raw_fact:raise Rejected('DELIVERY_V2_FACT_REQUEST')
        return req


    def receipt(self,raw_fact,request,context,key):
        # Caller must establish first-event uniqueness and authority commit ordering.
        req=self.fact_matches_request(raw_fact,request,context)
        return self.retention.signed(dict(profile=self.PROFILE,context_hash=self.retention.context_hash(context),fact=raw_fact,
            challenge=req['challenge'],request_hash=self.retention.sha(request)),context,key,'receiver',RECEIPT_TYPE)


    def parse_receipt(self,raw,request,context):
        obj=self.bound(self.retention.verified(raw,context,'receiver',RECEIPT_TYPE),RECEIPT_FIELDS,context)
        req=self.fact_matches_request(obj['fact'],request,context)
        if obj['challenge']!=req['challenge'] or obj['request_hash']!=self.retention.sha(request):raise Rejected('DELIVERY_V2_REPLY_BINDING')
        return obj['fact']


    def terminal_reply_fact(self,raw_control,existing_fact,context):
        """Validate an already committed fact for post-expiry reconciliation.

        Actual terminal admission must separately check the current clock >= expiry.
        First CLOSED creation uses closed_fact inside the same receiver transaction
        as the no-existing-fact check; this pure function does not perform that check.
        """
        obj=self.parse_control(raw_control,context);fact=self.retention.parse_fact(existing_fact,context)
        expected=self.normalized_fact(obj['descriptor'],obj['envelope_hash'],fact['outcome'],fact['event_at'],context)
        if expected!=existing_fact:raise Rejected('DELIVERY_V2_TERMINAL_CONFLICT')
        return existing_fact


# Original v2 function API and deterministic vectors.
DEFAULT = DeliveryCodec()
bound = DEFAULT.bound
validate_descriptor = DEFAULT.validate_descriptor
descriptor = DEFAULT.descriptor
parse_descriptor = DEFAULT.parse_descriptor
descriptor_digest = DEFAULT.descriptor_digest
envelope = DEFAULT.envelope
parse_envelope = DEFAULT.parse_envelope
control = DEFAULT.control
parse_control = DEFAULT.parse_control
parse_body = DEFAULT.parse_body
attempt = DEFAULT.attempt
parse_attempt = DEFAULT.parse_attempt
normalized_fact = DEFAULT.normalized_fact
accepted_fact = DEFAULT.accepted_fact
closed_fact = DEFAULT.closed_fact
verify_fact_evidence = DEFAULT.verify_fact_evidence
fact_matches_request = DEFAULT.fact_matches_request
receipt = DEFAULT.receipt
parse_receipt = DEFAULT.parse_receipt
terminal_reply_fact = DEFAULT.terminal_reply_fact
