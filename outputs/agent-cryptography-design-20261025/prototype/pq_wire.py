"""Crypto-R2 experimental ML-DSA-65-only Sign1 codec (RFC 9052/9964).

Use only on a separately provisioned research endpoint. The trusted caller
selects the object and the key. No v1 negotiation, fallback or prehash mode.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from crypto_profiles import PQ_CANDIDATE as SIGNATURE_PROFILE, object_role, require_role
from ledger import Rejected
from wire import encode, decode, MAX_SIZE


def aad(object_type):
    object_role(object_type)
    return encode(['agent-action-system', SIGNATURE_PROFILE.wire_version,
                   object_type, SIGNATURE_PROFILE.suite])


def _message(protected, object_type, payload):
    return encode(['Signature1', protected, aad(object_type), payload])


def _kid(value):
    if type(value) is not bytes or not 1 <= len(value) <= 32:
        raise Rejected('INVALID_KEY_ID')


def sign_for_role(payload, kid, private_key, object_type, *, role):
    require_role(object_type, role)
    _kid(kid)
    if not isinstance(private_key, MLDSA65PrivateKey):
        raise Rejected('INVALID_SIGNING_KEY')
    decode(payload)
    protected = encode({1: SIGNATURE_PROFILE.cose_alg, 4: kid})
    # Compute the exact tagged size before using the key.
    blank = bytes(SIGNATURE_PROFILE.signature_bytes)
    if 1 + len(encode([protected, {}, payload, blank])) > MAX_SIZE:
        raise Rejected('SIZE_LIMIT')
    signature = private_key.sign(_message(protected, object_type, payload), context=b'')
    if len(signature) != SIGNATURE_PROFILE.signature_bytes:
        raise RuntimeError('unexpected ML-DSA-65 provider output')
    return b'\xd2' + encode([protected, {}, payload, signature])


def inspect_sign1(raw, object_type=None):
    """Bounded syntax only. No default signing domain for parsing a key id."""
    if type(raw) is not bytes or len(raw) > MAX_SIZE or not raw.startswith(b'\xd2'):
        raise Rejected('INVALID_SIGN1_TAG')
    parts = decode(raw[1:])
    if type(parts) is not list or len(parts) != 4:
        raise Rejected('INVALID_SIGN1_SHAPE')
    protected, unprotected, payload, signature = parts
    if type(protected) is not bytes or unprotected != {}:
        raise Rejected('INVALID_HEADERS')
    headers = decode(protected)
    if type(headers) is not dict or set(headers) != {1, 4} or headers[1] != SIGNATURE_PROFILE.cose_alg:
        raise Rejected('INVALID_ALGORITHM_OR_HEADERS')
    _kid(headers[4])
    if (type(payload) is not bytes or type(signature) is not bytes or
            len(signature) != SIGNATURE_PROFILE.signature_bytes):
        raise Rejected('INVALID_SIGN1_CONTENT')
    decode(payload)
    message = None if object_type is None else _message(protected, object_type, payload)
    return headers[4], payload, signature, message


def verify_for_role(raw, public_key, object_type, *, role):
    require_role(object_type, role)
    kid, payload, signature, message = inspect_sign1(raw, object_type)
    if not SIGNATURE_PROFILE.valid_key(kid, public_key):
        raise Rejected('INVALID_SIGNATURE')
    try:
        key = MLDSA65PublicKey.from_public_bytes(public_key)
        key.verify(signature, message, context=b'')
    except (InvalidSignature, ValueError):
        raise Rejected('INVALID_SIGNATURE') from None
    return kid, decode(payload)
