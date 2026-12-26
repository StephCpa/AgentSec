"""Closed signature profiles. No runtime plugins or peer-selected algorithms."""
from dataclasses import asdict, dataclass
from types import MappingProxyType

from ledger import Rejected


@dataclass(frozen=True)
class CryptoProfile:
    profile_id: str
    wire_version: int
    suite: str
    cose_alg: int
    public_key_bytes: int
    signature_bytes: int
    enabled: bool

    def valid_key(self, kid, public_key):
        return (type(kid) is bytes and 1 <= len(kid) <= 32 and
                type(public_key) is bytes and len(public_key) == self.public_key_bytes)


V1 = CryptoProfile('agentsec-ed25519-v1', 1, 'Ed25519-SHA256-CBOR-v1', -19, 32, 64, True)
# Local reservation only. Neither a negotiated suite nor a v2 wire specification.
PQ_CANDIDATE = CryptoProfile('agentsec-mldsa65-v2', 2, 'ML-DSA-65-SHA256-CBOR-v2',
                             -49, 1952, 3309, False)
PROFILES = MappingProxyType({p.profile_id: p for p in (V1, PQ_CANDIDATE)})

# Logical roles identify the source of trust, not extra permissions. In
# particular a gateway principal still needs certificate and rights checks.
OBJECT_ROLES = MappingProxyType({
    'Grant': 'root',
    'MixedGrant': 'root',
    'Delegation': 'instance',
    'MixedDelegation': 'instance',
    'CountActionProof': 'instance',
    'MixedActionProof': 'instance',
    'AgentPublicRequestV1': 'principal',
    'AgentPublicResponseV1': 'gateway',
    'WitnessResponse': 'witness',
    'CountDelivery': 'sender',
    'CountDeliveryAck': 'receiver',
    'CountDeliveryTerminal': 'sender',
    'CountDeliveryTerminalAck': 'receiver',
    'MixedDelivery': 'sender',
    'MixedDeliveryAck': 'receiver',
    'MixedDeliveryTerminal': 'sender',
    'MixedDeliveryTerminalAck': 'receiver',
    'RetentionOfferV2': 'sender',
    'RetentionQueryV2': 'sender',
    'RetentionAttemptV2': 'sender',
    'RetentionFinalReceiptV2': 'receiver',
    'RetentionCheckpointV2': 'receiver',
    'RetentionDeliveryEnvelopeV2': 'sender',
    'RetentionDeliveryTerminalV2': 'sender',
    'RetentionDeliveryAttemptV2': 'sender',
    'RetentionDeliveryReceiptV2': 'receiver',
})


def require_profile(profile_id):
    if type(profile_id) is not str or profile_id not in PROFILES:
        raise Rejected('UNKNOWN_CRYPTO_PROFILE')
    profile = PROFILES[profile_id]
    if not profile.enabled or profile is not V1:
        raise Rejected('UNSUPPORTED_CRYPTO_PROFILE')
    return profile


def object_role(object_type):
    if type(object_type) is not str or object_type not in OBJECT_ROLES:
        raise Rejected('UNKNOWN_SIGNATURE_CONTEXT')
    return OBJECT_ROLES[object_type]


def require_role(object_type, role):
    if type(role) is not str or object_role(object_type) != role:
        raise Rejected('SIGNATURE_ROLE_MISMATCH')


def contract():
    """Export for implementers. JSON is a snapshot, never a trust input."""
    return {'format': 'agentsec-signature-registry-v1',
            'profiles': [asdict(p) for p in PROFILES.values()],
            'v1_object_roles': dict(OBJECT_ROLES)}


if __name__ == '__main__':
    import json
    print(json.dumps(contract(), indent=2, sort_keys=True))
