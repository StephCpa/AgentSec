"""Isolated PGW2 research endpoint: ML-DSA-65 admission, existing delivery.

No certificate, witness, retention, population or account migration. A REF
is an ordered list of content addresses, never a cached grant of authority.
"""
import hashlib

import pq_wire
from crypto_profiles import PQ_CANDIDATE
from ledger import Rejected
from mixed_delegated_ledger import (parse_mixed_action, parse_mixed_proof,
                                    validate_mixed_credential)
from profiled_gateway import ProfiledGatewayLedger
from public_gateway import REQUEST_TYPE, RESPONSE_TYPE, validate_request, validate_response
from public_gateway_transport import PublicGatewayClient, PublicGatewayTLSService
from public_input import validate_public_payload
from wire import encode, decode
from witness_transport import TLSWitnessedLedger

PROFILE = 'agent-public-gateway-v2'
REQUEST_LIMIT, RESPONSE_LIMIT = 65536, 8192
ACTION_LIMIT, PROOF_LIMIT, CREDENTIAL_LIMIT, META_LIMIT = 4096, 4608, 6144, 2048
MAX_CHAIN = 8


def select_profile(profile_id):
    if type(profile_id) is not str or profile_id != PQ_CANDIDATE.profile_id:
        raise Rejected('UNSUPPORTED_CRYPTO_PROFILE')
    return PQ_CANDIDATE


def _bounded(raw, limit):
    return type(raw) is bytes and 0 < len(raw) <= limit


def parse_credential(raw):
    if not _bounded(raw, CREDENTIAL_LIMIT):
        raise Rejected('GW_PAYLOAD')
    return validate_mixed_credential(decode(pq_wire.inspect_sign1(raw)[1]))


def _submit(obj):
    # Pure input validation. Do not normalize a store or provider error here.
    p = obj['payload']
    inline = set(p) == {'action', 'proof', 'chain'}
    if not inline and set(p) != {'action', 'proof', 'chain_refs'}:
        raise Rejected('GW_PAYLOAD')
    entries = p['chain' if inline else 'chain_refs']
    if (not _bounded(p['action'], ACTION_LIMIT) or not _bounded(p['proof'], PROOF_LIMIT)
            or type(entries) is not list or not 1 <= len(entries) <= MAX_CHAIN):
        raise Rejected('GW_PAYLOAD')
    if inline:
        if any(not _bounded(c, CREDENTIAL_LIMIT) for c in entries):
            raise Rejected('GW_PAYLOAD')
    elif (any(type(d) is not bytes or len(d) != 32 for d in entries)
          or len(set(entries)) != len(entries)):
        raise Rejected('GW_PAYLOAD')
    if len(encode(obj)) - len(p['action']) - len(p['proof']) - sum(map(len, entries)) > META_LIMIT:
        raise Rejected('GW_PAYLOAD')
    action = parse_mixed_action(p['action'])
    parse_mixed_proof(decode(pq_wire.inspect_sign1(p['proof'])[1]))
    if inline:
        for raw in entries:
            parse_credential(raw)
    return action


def request(obj, key):
    """Sender helper. The receiver validates again, independently."""
    validate_request(obj, obj.get('kid') if type(obj) is dict else None, PROFILE)
    if obj['method'] == 'SUBMIT':
        _submit(obj)
    else:
        validate_public_payload(obj['method'], obj['payload'])
    return pq_wire.sign_for_role(encode(obj), obj['kid'], key, REQUEST_TYPE, role='principal')


def parse_request(raw):
    if not _bounded(raw, REQUEST_LIMIT):
        raise Rejected('GW_FRAME')
    kid, payload, _, _ = pq_wire.inspect_sign1(raw, REQUEST_TYPE)
    return validate_request(decode(payload), kid, PROFILE)


def response(raw, request_wire, public_key, kid, deployment):
    if not _bounded(raw, RESPONSE_LIMIT) or not _bounded(request_wire, REQUEST_LIMIT):
        raise Rejected('GW_FRAME')
    actual, obj = pq_wire.verify_for_role(raw, public_key, RESPONSE_TYPE, role='gateway')
    validate_response(obj, actual, request_wire, kid, deployment, PROFILE)
    if obj['status'] == 'REJECTED':
        return obj
    req = parse_request(request_wire)
    method, p, body = req['method'], req['payload'], obj['body']
    expected = {'SUBMIT': 'RECORDED', 'CONTROL': 'CONTROL_RECORDED'}.get(method, method)
    if req['deployment'] != deployment or obj['status'] != expected:
        raise Rejected('GW_RESPONSE')
    if method == 'SUBMIT':
        if body['operation'] != _submit(req)['operation']:
            raise Rejected('GW_RESPONSE')
    else:
        validate_public_payload(method, p)
        if ((method == 'CONTROL' and body != p) or
                (method == 'POLL' and body['operation'] != p['operation'])):
            raise Rejected('GW_RESPONSE')
        if method == 'FINAL':
            events = body['events']
            if (len(events) > p['limit'] or body['cursor'] != p['cursor'] + len(events)
                    or any(e['sequence'] != p['cursor'] + i
                           for i, e in enumerate(events, 1))):
                raise Rejected('GW_RESPONSE')
    return obj


class PQGatewayLedger(ProfiledGatewayLedger):
    storage_profile = 'research-pgw2-mldsa65-v2'
    select_profile = staticmethod(select_profile)
    signature_codec = pq_wire
    gateway_profile = PROFILE
    request_limit, response_limit = REQUEST_LIMIT, RESPONSE_LIMIT
    read_request = staticmethod(parse_request)
    read_response = staticmethod(response)
    parse_chain_credential = staticmethod(parse_credential)

    def _validated_payload(self, obj):
        if obj['method'] != 'SUBMIT':
            return super()._validated_payload(obj)
        try:
            action = _submit(obj)
        except Rejected:
            raise Rejected('GW_PAYLOAD') from None
        if any(action[k] != obj[k] for k in ('tenant', 'kid', 'actor', 'domain')):
            raise Rejected('GW_SCOPE')
        p = obj['payload']
        if 'chain' in p:
            return p
        # Already inside the same authenticated transaction (or journal audit).
        # Rollback of a failed admission also rolls back credential insertion.
        chain = []
        for digest in p['chain_refs']:
            row = self.db.execute(
                'SELECT wire FROM credentials WHERE tenant=? AND root_id=? AND digest=?',
                (obj['tenant'], action['root'], digest)).fetchone()
            if row is None:
                raise Rejected('GW_PAYLOAD')
            raw = row[0]
            if not _bounded(raw, CREDENTIAL_LIMIT) or hashlib.sha256(raw).digest() != digest:
                raise Rejected('CREDENTIAL_STORAGE_BINDING')
            chain.append(raw)
        # Same parent links, authority, proof, revocations and account checks
        # as INLINE. The original signed request remains in the journal.
        return dict(action=p['action'], proof=p['proof'], chain=chain)


class TLSPQGatewayLedger(PQGatewayLedger, TLSWitnessedLedger):
    storage_profile = 'research-pgw2-mldsa65-mtls-witness-v2'


class PQGatewayTLSService(PublicGatewayTLSService):
    magic = b'PGW2'
    gateway_profile = PROFILE
    request_limit, response_limit = REQUEST_LIMIT, RESPONSE_LIMIT


class PQGatewayClient(PublicGatewayClient):
    magic = b'PGW2'
    request_limit, response_limit = REQUEST_LIMIT, RESPONSE_LIMIT
    read_response = staticmethod(response)
