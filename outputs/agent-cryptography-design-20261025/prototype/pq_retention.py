"""R2.3 isolated RDQ3 routes and WRP2-backed PGW2 ledger.

The classes, not wire headers, select the algorithms. Use fresh deployments;
there is no conversion of prior databases, route identities or budgets here.
"""
import pq_wire
from ledger import Rejected
from pq_gateway import PQGatewayLedger
from pq_witness import PQTLSWitnessClient, PQTLSWitnessedLedger
from retention_archive import ArchiveVerifier
from retention_delivery import DeliveryCodec
from retention_recipient import RetentionRecipient
from retention_wire import RetentionCodec
from witnessed_ledger import ReferenceWitness


class PQRetentionCodec(RetentionCodec):
    VERSION = 3
    PROFILE = 'mixed-retention-v3'
    ARCHIVE_PROFILE = 'mixed-retention-archive-v3'
    signature_codec = pq_wire
    MAX_FRAME = 16384
    # Each is a separate admission gate on both production and parsing.
    # Capacity accounts for the canonical fact, original signed first-event
    # evidence and last retirement offer, never the outer attempt or receipt.
    FACT_LIMIT = 512
    EVIDENCE_LIMIT = 10240
    OFFER_LIMIT = 4096
    CAPACITY_BASIS = 'rdq3-field-bounds-canonical-image-v1'

    def validate_context(self, context):
        super().validate_context(context)
        if context['sender_key'] == context['receiver_key']:
            raise Rejected('RETENTION_ROLE_ALIAS')
        return context


r = PQRetentionCodec()


class PQDeliveryCodec(DeliveryCodec):
    PROFILE = 'mixed-delivery-v3'
    retention = r


delivery = PQDeliveryCodec()


class PQArchiveVerifier(ArchiveVerifier):
    retention = r


class PQRetentionRecipient(RetentionRecipient):
    """Reference witness for local tests. Networked authority uses the subclass."""
    inbox_profile = 'research-rdq3-recipient-v3'
    transport_magic = b'RDQ3'
    witness_client_type = ReferenceWitness
    retention = r
    delivery_codec = delivery

    def __init__(self, path, *, witness, **kwargs):
        if type(witness) is not self.witness_client_type:
            raise Rejected('LOCAL_WITNESS_REQUIRED' if self.witness_client_type is ReferenceWitness
                           else 'AUTHENTICATED_WITNESS_REQUIRED')
        super().__init__(path, witness=witness, **kwargs)


class PQRemoteRecipient(PQRetentionRecipient):
    inbox_profile = 'research-rdq3-wrp2-recipient-v3'
    witness_client_type = PQTLSWitnessClient


class PQDeliveryGateway(PQGatewayLedger, PQTLSWitnessedLedger):
    """PGW2 admission, RDQ3 evidence and WRP2 witness responses."""
    storage_profile = 'research-pgw2-rdq3-wrp2-gateway-v3'
    retention = r
    delivery_codec = delivery
