"""WRP2: explicit ML-DSA-65 witness identity on a distinct loopback endpoint.

Caller authentication is still mTLS. Only the response signature changes.
No RPC migration, algorithm negotiation or changes to the witness image.
"""
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

import pq_wire
from witness_transport import (WitnessProtocol, WitnessTLSService,
                               TLSWitnessClient, TLSWitnessedLedger)

WRP2 = WitnessProtocol(b'WRP2', 'witness-rpc-v2', 'agent-ledger-witness-v2',
                       pq_wire, MLDSA65PrivateKey)


class PQWitnessTLSService(WitnessTLSService):
    protocol = WRP2


class PQTLSWitnessClient(TLSWitnessClient):
    protocol = WRP2


class PQTLSWitnessedLedger(TLSWitnessedLedger):
    witness_client_type = PQTLSWitnessClient
    storage_profile = 'research-wrp2-witnessed-delegated-count'
