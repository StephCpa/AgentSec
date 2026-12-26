"""Crypto-R1 opt-in gateway. Fresh, explicitly pinned stores; no migration.

A trusted administrator can seal the gateway. The one-way cut is part of the
same witnessed image as requests, charges, revocations and delivery state.
As elsewhere, Python, SQLite administration and the witness are trusted.
"""
from dataclasses import dataclass
import hashlib
from pathlib import Path

from crypto_profiles import require_profile
from ledger import Rejected
from public_gateway import PublicGatewayLedger
from witness_transport import TLSWitnessedLedger

SCHEMA = """CREATE TABLE crypto_policy (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 deployment BLOB NOT NULL, profile_id TEXT NOT NULL,
 epoch INTEGER NOT NULL, mode TEXT NOT NULL,
 CHECK((epoch=1 AND mode='ACTIVE') OR (epoch=2 AND mode='HISTORY_ONLY'))
)"""
ACTIVE = (1, 'ACTIVE')
SEALED = (2, 'HISTORY_ONLY')


@dataclass(frozen=True)
class HistoricalEvidence:
    deployment: bytes
    profile_id: str
    sealed_epoch: int
    witness_seq: int
    image_digest: str
    request_sha256: bytes
    response_sha256: bytes


class ProfiledGatewayLedger(PublicGatewayLedger):
    storage_profile = 'witnessed-public-gateway-crypto-r1'
    select_profile = staticmethod(require_profile)

    def __init__(self, path, *args, crypto_profile, **kwargs):
        self._profile = self.select_profile(crypto_profile)
        if self._profile is not self.signature_codec.SIGNATURE_PROFILE:
            raise Rejected('CRYPTO_POLICY_BINDING')
        self._crypto_initial = not Path(path).exists() or not Path(path).stat().st_size
        super().__init__(path, *args, **kwargs)

    @classmethod
    def new_replica(cls, path, **kwargs):
        obj = super().new_replica(path, **kwargs)
        try:
            obj.db.execute(SCHEMA)
            obj.db.execute('INSERT INTO crypto_policy VALUES(1,?,?,?,?)',
                           (obj.vault.deployment_id, obj._profile.profile_id, *ACTIVE))
            obj._crypto_initial = False
            obj.check_storage_profile()
            return obj
        except BaseException:
            obj.close()
            raise

    def _policy(self):
        schema = self.db.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='crypto_policy'"
        ).fetchone()
        if schema is None or schema[0] != SCHEMA:
            raise Rejected('CRYPTO_POLICY_SCHEMA')
        rows = self.db.execute('SELECT * FROM crypto_policy').fetchall()
        if len(rows) != 1 or tuple(rows[0])[:3] != (1, self.vault.deployment_id, self._profile.profile_id):
            raise Rejected('CRYPTO_POLICY_BINDING')
        state = tuple(rows[0])[3:]
        if state not in (ACTIVE, SEALED):
            raise Rejected('CRYPTO_POLICY_STATE')
        return state

    def check_storage_profile(self, allow_empty=False):
        super().check_storage_profile(allow_empty=allow_empty)
        if not self._crypto_initial:
            self._policy()

    def begin_transaction_guard(self):
        # Ledger.tx has already taken BEGIN IMMEDIATE. Check the authoritative
        # image before trusting mode; stop before clock, signing or retry lookup.
        super().begin_transaction_guard()
        if self._policy() != ACTIVE:
            raise Rejected('CRYPTO_HISTORY_ONLY')

    def seal_for_history(self):
        """Offline admin only. Never strand ongoing work or pending delivery."""
        if self.db.in_transaction:
            raise Rejected('CRYPTO_OUTER_TRANSACTION_REQUIRED')
        # This admin cut has no business dispatch. Audit the *old* image under
        # the write lock before observe_clock changes its clock_floor. Unlike a
        # normal business denial, a refused seal commits no changes at all.
        self.db.execute('BEGIN IMMEDIATE')
        try:
            self.check_storage_profile()
            self.begin_transaction_guard()
            if self.audit():
                raise Rejected('CRYPTO_AUDIT_FAILED')
            if (self.db.execute('SELECT 1 FROM jobs WHERE publication IS NULL').fetchone() or
                    self.db.execute("SELECT 1 FROM v2_outbox WHERE state IN ('QUEUED','READY')").fetchone() or
                    self.db.execute('''SELECT 1 FROM v2_retire_offers o JOIN v2_routes r
                        USING(context_hash) WHERE o.target > r.retired''').fetchone()):
                raise Rejected('CRYPTO_DRAIN_REQUIRED')
            self.observe_clock()
            self.db.execute('UPDATE crypto_policy SET epoch=?,mode=? WHERE singleton=1', SEALED)
            self.commit_transaction_guard()
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise
        return SEALED

    def historical_evidence(self, request_wire, response_wire):
        """Match exact journal bytes in an audited snapshot. Return no payload."""
        if self.db.in_transaction:
            raise Rejected('CRYPTO_OUTER_TRANSACTION_REQUIRED')
        if (type(request_wire) is not bytes or not 0 < len(request_wire) <= self.request_limit or
                type(response_wire) is not bytes or not 0 < len(response_wire) <= self.response_limit):
            raise Rejected('CRYPTO_EVIDENCE_FRAME')
        self.db.execute('BEGIN')
        try:
            self.check_storage_profile()
            anchor = self.check_current_state()
            if self._policy() != SEALED:
                raise Rejected('CRYPTO_NOT_SEALED')
            if self.audit():
                raise Rejected('CRYPTO_AUDIT_FAILED')
            row = self.db.execute(
                'SELECT 1 FROM gw_requests WHERE request=? AND response=?',
                (request_wire, response_wire)).fetchone()
            if row is None:
                raise Rejected('CRYPTO_EVIDENCE_NOT_RECORDED')
            if self.witness.head(self.namespace) != anchor:
                raise Rejected('WITNESS_CHANGED_DURING_AUDIT')
            return HistoricalEvidence(
                self.vault.deployment_id, self._profile.profile_id, SEALED[0],
                anchor['seq'], anchor['digest'], hashlib.sha256(request_wire).digest(),
                hashlib.sha256(response_wire).digest())
        finally:
            self.db.rollback()


class TLSProfiledGatewayLedger(ProfiledGatewayLedger, TLSWitnessedLedger):
    storage_profile = 'mtls-public-gateway-crypto-r1'
