"""Strict v2 retention messages and pure transition guards; no storage or GC.

Trusted callers must persist facts/confirmations at their respective authority
BEFORE signing receipts/offers. Signatures do not prove that persistence. Existing
v1 delivery objects cannot be passed as v2 facts. No network service is exposed.
"""
import hashlib
from cryptography.hazmat.primitives import serialization
from crypto_profiles import require_role
from ledger import Rejected
import wire
from wire import encode,decode,identifier

PROFILE='mixed-retention-v2'
MAX_FRAME=8192
MAX_SEQ=2**64-1
MAX_TIME=2**62
CONTEXT_FIELDS={'profile','deployment','tenant','recipient','gateway','session','epoch',
    'sender_authority','receiver_authority','sender_key','receiver_key','sender_kid',
    'receiver_kid','sender_cert','receiver_cert','window'}
FACT_FIELDS={'profile','context_hash','seq','delivery','action_digest','descriptor_hash',
    'issued_at','expires_at','outcome','event_at','envelope_hash'}
OFFER_FIELDS={'profile','context_hash','base','base_root','target','target_root'}
QUERY_FIELDS={'profile','context_hash','kind','seq','delivery','challenge'}
ATTEMPT_FIELDS={'profile','context_hash','offer','challenge'}
FINAL_FIELDS={'profile','context_hash','fact','challenge','request_hash'}
CHECKPOINT_FIELDS={'profile','context_hash','status','floor','root','high','challenge','request_hash'}
OFFER_TYPE='RetentionOfferV2'
QUERY_TYPE='RetentionQueryV2'
ATTEMPT_TYPE='RetentionAttemptV2'
FINAL_TYPE='RetentionFinalReceiptV2'
CHECKPOINT_TYPE='RetentionCheckpointV2'


def sha(raw):return hashlib.sha256(raw).digest()


def uint(value,minimum=0,maximum=MAX_SEQ):
    if type(value) is not int or not minimum<=value<=maximum:raise Rejected('RETENTION_INTEGER')


def blob(value,length=32):
    if type(value) is not bytes or len(value)!=length:raise Rejected('RETENTION_BYTES')



class RetentionCodec:
    # Deployment binds one codec; never select a suite from input bytes.
    VERSION = 2
    ARCHIVE_PROFILE = 'mixed-retention-archive-v2'
    CAPACITY_BASIS = 'v2-frame-bound-canonical-image-v1'
    PROFILE = PROFILE
    MAX_FRAME = MAX_FRAME
    MAX_TIME, MAX_SEQ = MAX_TIME, MAX_SEQ
    FACT_LIMIT = OFFER_LIMIT = EVIDENCE_LIMIT = MAX_FRAME
    QUERY_FIELDS, ATTEMPT_FIELDS = QUERY_FIELDS, ATTEMPT_FIELDS
    signature_codec = wire
    blob, sha, uint = staticmethod(blob), staticmethod(sha), staticmethod(uint)

    def fields(self,obj,keys):
        if type(obj) is not dict or set(obj)!=keys or obj.get('profile')!=self.PROFILE:
            raise Rejected('RETENTION_SCHEMA')


    def validate_context(self,context):
        self.fields(context,CONTEXT_FIELDS)
        for k in ('tenant','recipient','gateway','session'):identifier(context[k])
        for k in ('deployment','epoch','sender_authority','receiver_authority'):blob(context[k],16)
        for k in ('sender_cert','receiver_cert'):blob(context[k])
        for k in ('sender_key','receiver_key'):
            blob(context[k],self.signature_codec.SIGNATURE_PROFILE.public_key_bytes)
        for k in ('sender_kid','receiver_kid'):
            if type(context[k]) is not bytes or not 1<=len(context[k])<=32:raise Rejected('RETENTION_KID')
        uint(context['window'],1,65535)
        if context['sender_authority']==context['receiver_authority']:raise Rejected('RETENTION_AUTHORITY_ALIAS')
        return context


    def context_hash(self,context):
        return sha(encode(['retention-context',self.VERSION,self.validate_context(context)]))


    def bound(self,obj,keys,context):
        self.fields(obj,keys)
        if obj['context_hash']!=self.context_hash(context):raise Rejected('RETENTION_CONTEXT')
        return obj


    def frame(self,raw,limit=None):
        if type(raw) is not bytes or not 0<len(raw)<=self.MAX_FRAME or (limit is not None and len(raw)>limit):raise Rejected('RETENTION_FRAME')
        return raw


    def signed(self,obj,context,key,role,domain):
        self.validate_context(context)
        require_role(domain,role)
        actual=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        if actual!=context[role+'_key']:raise Rejected('RETENTION_SIGNING_KEY')
        return self.frame(self.signature_codec.sign_for_role(encode(obj),context[role+'_kid'],key,domain,role=role))


    def verified(self,raw,context,role,domain):
        self.validate_context(context)
        require_role(domain,role)
        kid,obj=self.signature_codec.verify_for_role(self.frame(raw),context[role+'_key'],domain,role=role)
        if kid!=context[role+'_kid']:raise Rejected('RETENTION_KID')
        return obj


    def delivery_id(self,context,seq):
        uint(seq,1)
        return sha(encode(['retention-delivery-id',self.VERSION,self.context_hash(context),seq])).hex()


    def genesis(self,context):return sha(encode(['retention-prefix-genesis',self.VERSION,self.context_hash(context)]))


    def validate_fact(self,obj,context):
        self.bound(obj,FACT_FIELDS,context);uint(obj['seq'],1)
        if obj['delivery']!=self.delivery_id(context,obj['seq']):raise Rejected('RETENTION_DELIVERY_ID')
        for k in ('action_digest','descriptor_hash'):blob(obj[k])
        for k in ('issued_at','expires_at','event_at'):uint(obj[k],0,MAX_TIME)
        if not 0<obj['expires_at']-obj['issued_at']<=60:raise Rejected('RETENTION_WINDOW')
        if type(obj['envelope_hash']) is not bytes or len(obj['envelope_hash']) not in (0,32):raise Rejected('RETENTION_BYTES')
        if obj['outcome']=='ACCEPTED':
            if len(obj['envelope_hash'])!=32 or not obj['issued_at']<=obj['event_at']<obj['expires_at']:
                raise Rejected('RETENTION_FINAL_EVENT')
        elif obj['outcome']=='CLOSED':
            if obj['event_at']<obj['expires_at']:raise Rejected('RETENTION_FINAL_EVENT')
        else:raise Rejected('RETENTION_FINAL_EVENT')
        return obj


    def parse_fact(self,raw,context):return self.validate_fact(decode(self.frame(raw,self.FACT_LIMIT)),context)


    def fact_bytes(self,obj,context):return self.frame(encode(self.validate_fact(obj,context)),self.FACT_LIMIT)


    def extend_prefix(self,root,raw,context,expected_seq):
        blob(root);uint(expected_seq,1);fact=self.parse_fact(raw,context)
        if fact['seq']!=expected_seq:raise Rejected('RETENTION_SEQUENCE')
        return sha(encode(['retention-prefix-step',self.VERSION,root,raw]))


    def validate_query(self,obj,context):
        self.bound(obj,QUERY_FIELDS,context);blob(obj['challenge'])
        if obj['kind']=='CHECKPOINT':
            uint(obj['seq'],0,0)
            if obj['delivery']!='':raise Rejected('RETENTION_DELIVERY_ID')
        elif obj['kind'] in ('FINAL','RETIRED'):
            uint(obj['seq'],1)
            if obj['delivery']!=self.delivery_id(context,obj['seq']):raise Rejected('RETENTION_DELIVERY_ID')
        else:raise Rejected('RETENTION_QUERY_KIND')
        return obj


    def query(self,context,kind,seq,challenge,key):
        obj=dict(profile=self.PROFILE,context_hash=self.context_hash(context),kind=kind,seq=seq,
                 delivery='' if kind=='CHECKPOINT' else self.delivery_id(context,seq),challenge=challenge)
        return self.signed(self.validate_query(obj,context),context,key,'sender',QUERY_TYPE)


    def parse_query(self,raw,context):return self.validate_query(self.verified(raw,context,'sender',QUERY_TYPE),context)


    def final_receipt(self,raw_fact,request,context,key):
        fact=self.parse_fact(raw_fact,context);q=self.parse_query(request,context)
        if q['kind']!='FINAL' or q['seq']!=fact['seq']:raise Rejected('RETENTION_FINAL_REQUEST')
        return self.signed(dict(profile=self.PROFILE,context_hash=self.context_hash(context),fact=raw_fact,
            challenge=q['challenge'],request_hash=sha(request)),context,key,'receiver',FINAL_TYPE)


    def parse_final_receipt(self,raw,request,context):
        q=self.parse_query(request,context)
        obj=self.bound(self.verified(raw,context,'receiver',FINAL_TYPE),FINAL_FIELDS,context)
        if obj['challenge']!=q['challenge'] or obj['request_hash']!=sha(request):raise Rejected('RETENTION_REPLY_BINDING')
        fact=self.parse_fact(obj['fact'],context)
        if q['kind']!='FINAL' or q['seq']!=fact['seq']:raise Rejected('RETENTION_FINAL_REQUEST')
        return obj['fact']


    def validate_offer(self,obj,context):
        self.bound(obj,OFFER_FIELDS,context);uint(obj['base']);uint(obj['target'],1)
        blob(obj['base_root']);blob(obj['target_root'])
        if not obj['base']<obj['target']:raise Rejected('RETENTION_OFFER_RANGE')
        if obj['target']-obj['base']>context['window']:raise Rejected('RETENTION_OFFER_WINDOW')
        if obj['base']==0 and obj['base_root']!=self.genesis(context):raise Rejected('RETENTION_GENESIS')
        return obj


    def offer(self,context,base,base_root,target,target_root,key):
        # Low-level codec: caller MUST enforce target <= durable sender F_S.
        obj=dict(profile=self.PROFILE,context_hash=self.context_hash(context),base=base,base_root=base_root,target=target,target_root=target_root)
        return self.frame(self.signed(self.validate_offer(obj,context),context,key,'sender',OFFER_TYPE),self.OFFER_LIMIT)


    def parse_offer(self,raw,context):return self.validate_offer(self.verified(self.frame(raw,self.OFFER_LIMIT),context,'sender',OFFER_TYPE),context)


    def retire_attempt(self,raw_offer,challenge,context,key):
        self.parse_offer(raw_offer,context);blob(challenge)
        return self.signed(dict(profile=self.PROFILE,context_hash=self.context_hash(context),offer=raw_offer,challenge=challenge),context,key,'sender',ATTEMPT_TYPE)


    def parse_retire_attempt(self,raw,context):
        obj=self.bound(self.verified(raw,context,'sender',ATTEMPT_TYPE),ATTEMPT_FIELDS,context)
        blob(obj['challenge']);self.parse_offer(obj['offer'],context)
        return obj


    def validate_receiver_state(self,context,floor,root,high,live):
        self.validate_context(context)
        uint(floor);uint(high);blob(root)
        if floor>high:raise Rejected('RETENTION_FRONTIER')
        if floor==0 and root!=self.genesis(context):raise Rejected('RETENTION_GENESIS')
        if type(live) not in (list,tuple) or len(live)!=high-floor or len(live)>context['window']:
            raise Rejected('RETENTION_LIVE_WINDOW')
        for seq,raw in enumerate(live,floor+1):
            if self.parse_fact(raw,context)['seq']!=seq:raise Rejected('RETENTION_SEQUENCE')


    def retirement_transition(self,raw_offer,context,*,floor,root,high,live):
        """Pure current-state guard. Authority CAS and atomic persistence are REQUIRED.

        Duplicate/stale offers do not use this mutation function: caller can answer
        a current authenticated checkpoint, which sender checks against its archive.
        """
        obj=self.parse_offer(raw_offer,context);self.validate_receiver_state(context,floor,root,high,live)
        if obj['base']!=floor or obj['base_root']!=root:raise Rejected('RETENTION_STALE_BASE')
        if obj['target']>high:raise Rejected('RETENTION_MISSING_FINAL')
        count=obj['target']-floor;new_root=root
        for seq,raw in enumerate(live[:count],floor+1):new_root=self.extend_prefix(new_root,raw,context,seq)
        if new_root!=obj['target_root']:raise Rejected('RETENTION_PREFIX_MISMATCH')
        return dict(floor=obj['target'],root=new_root,high=high,live=tuple(live[count:]))


    def request_binding(self,request,context,kind):
        if kind=='RETIRE_ACK':
            q=self.parse_retire_attempt(request,context);return q,self.parse_offer(q['offer'],context)
        if kind in ('CHECKPOINT','RETIRED'):
            q=self.parse_query(request,context)
            if q['kind']!=kind:raise Rejected('RETENTION_CHECKPOINT_KIND')
            return q,None
        raise Rejected('RETENTION_CHECKPOINT_KIND')


    def validate_checkpoint(self,obj,request,context):
        self.bound(obj,CHECKPOINT_FIELDS,context)
        q,o=self.request_binding(request,context,obj['status'])
        if obj['challenge']!=q['challenge'] or obj['request_hash']!=sha(request):raise Rejected('RETENTION_REPLY_BINDING')
        uint(obj['floor']);uint(obj['high']);blob(obj['root'])
        if obj['floor']>obj['high']:raise Rejected('RETENTION_FRONTIER')
        if obj['high']-obj['floor']>context['window']:raise Rejected('RETENTION_LIVE_WINDOW')
        if obj['floor']==0 and obj['root']!=self.genesis(context):raise Rejected('RETENTION_GENESIS')
        if o is not None:
            if obj['floor']<o['target']:raise Rejected('RETENTION_TARGET_NOT_RETIRED')
            if obj['floor']==o['target'] and obj['root']!=o['target_root']:raise Rejected('RETENTION_PREFIX_MISMATCH')
        if obj['status']=='RETIRED' and q['seq']>obj['floor']:raise Rejected('RETENTION_NOT_RETIRED')
        return obj


    def checkpoint(self,request,context,kind,*,floor,root,high,key):
        q,_=self.request_binding(request,context,kind)
        obj=dict(profile=self.PROFILE,context_hash=self.context_hash(context),status=kind,floor=floor,root=root,high=high,
                 challenge=q['challenge'],request_hash=sha(request))
        return self.signed(self.validate_checkpoint(obj,request,context),context,key,'receiver',CHECKPOINT_TYPE)


    def parse_checkpoint(self,raw,request,context):
        return self.validate_checkpoint(self.verified(raw,context,'receiver',CHECKPOINT_TYPE),request,context)


    def reconcile_checkpoint(self,raw,request,context,*,known_floor,confirmed,archived_root):
        """Sender must supply authoritative frontiers and a root from its own archive.

        This function does not load or authenticate durable sender state itself.
        """
        obj=self.parse_checkpoint(raw,request,context);uint(known_floor);uint(confirmed);blob(archived_root)
        if not known_floor<=obj['floor']<=confirmed:raise Rejected('RETENTION_SENDER_FRONTIER')
        if obj['root']!=archived_root:raise Rejected('RETENTION_ARCHIVE_MISMATCH')
        return obj['floor'],obj['root']


# Original v2 function API and deterministic vectors.
DEFAULT = RetentionCodec()
fields = DEFAULT.fields
validate_context = DEFAULT.validate_context
context_hash = DEFAULT.context_hash
bound = DEFAULT.bound
frame = DEFAULT.frame
signed = DEFAULT.signed
verified = DEFAULT.verified
delivery_id = DEFAULT.delivery_id
genesis = DEFAULT.genesis
validate_fact = DEFAULT.validate_fact
parse_fact = DEFAULT.parse_fact
fact_bytes = DEFAULT.fact_bytes
extend_prefix = DEFAULT.extend_prefix
validate_query = DEFAULT.validate_query
query = DEFAULT.query
parse_query = DEFAULT.parse_query
final_receipt = DEFAULT.final_receipt
parse_final_receipt = DEFAULT.parse_final_receipt
validate_offer = DEFAULT.validate_offer
offer = DEFAULT.offer
parse_offer = DEFAULT.parse_offer
retire_attempt = DEFAULT.retire_attempt
parse_retire_attempt = DEFAULT.parse_retire_attempt
validate_receiver_state = DEFAULT.validate_receiver_state
retirement_transition = DEFAULT.retirement_transition
request_binding = DEFAULT.request_binding
validate_checkpoint = DEFAULT.validate_checkpoint
checkpoint = DEFAULT.checkpoint
parse_checkpoint = DEFAULT.parse_checkpoint
reconcile_checkpoint = DEFAULT.reconcile_checkpoint
