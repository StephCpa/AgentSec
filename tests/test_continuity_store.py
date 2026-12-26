"""R3.1 shared-witness pilot tests with fresh synthetic credentials."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

P = Path(__file__).resolve().parents[1] / 'outputs/agent-cryptography-design-20261025/prototype'
sys.path.insert(0, str(P))
import continuity_model as cm
from continuity_store import Anchor, Pilot, race
from ledger import Rejected
from witnessed_ledger import ReferenceWitness, canonical


class StoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/'pilot'
        self.w = ReferenceWitness(self.path)
        self.addCleanup(self.w.close)
        self.old, self.new = (cm.fixture(v)[0] for v in cm.PROFILES)
        self.args = ('namespace', bytes(32), ('first', 'second', 'second'), self.old, self.new)
        self.p = Pilot(self.w, *self.args)
        self.a = self.p.bootstrap()

    def test_two_real_connections_race_one_remaining_root_unit(self):
        result = race(self.path.parent/'race')
        self.assertEqual(result['cas'], ['RESERVED', 'WITNESS_CAS_CONFLICT'])
        self.assertEqual(result['explicit_resubmit'], 'FULL')
        self.assertEqual(result['head_seq'], 5)

    def test_wrp2_reopen_cut_and_revocation_across_clients(self):
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
        from pq_witness import PQTLSWitnessClient, PQWitnessTLSService
        from test_witness_transport import certificates, public
        from witness_transport import certificate_fingerprint, trusted_register_peer

        directory = self.path.parent
        certs = certificates(directory)
        key = MLDSA65PrivateKey.generate()
        path, ns = directory/'authority', 'c'*32
        for role in ('admin', 'writer', 'restorer'):
            trusted_register_peer(path, ns, certificate_fingerprint(certs[role][0]), role)
        with PQWitnessTLSService(path, signing_key=key, cafile=certs['ca'],
                                 certfile=certs['server'][0], keyfile=certs['server'][1]) as service:
            def client(role):
                cert, secret = certs[role]
                w = PQTLSWitnessClient(port=service.port, witness_public_key=public(key),
                                       cafile=certs['ca'], certfile=cert, keyfile=secret)
                return Pilot(w, ns, *self.args[1:])

            admin = client('admin')
            a, _ = admin.reserve(admin.bootstrap(), 0, cm.OLD, self.old.credentials[:2])
            b, _ = admin.control(a, 'activate')
            writer = client('writer')
            self.assertEqual(writer.reserve(b, 0, cm.NEW, self.new.credentials[:2]), (b, 'EXISTING'))
            c, _ = writer.control(b, 'revoke', node='first')
            d, _ = writer.control(c, 'cut')
            restored = client('restorer')
            self.assertEqual(restored.snapshot()[1].held, (1, 1, 1, 0))
            with self.assertRaisesRegex(Rejected, 'WITNESS_ACCESS_DENIED'):
                restored.control(d, 'cancel')
            with self.assertRaisesRegex(Rejected, 'STALE_ANCHOR'):
                admin.control(b, 'start')
            self.assertEqual(admin.reserve(d, 0, cm.NEW, self.new.credentials[:2]), (d, 'DENIED'))
            self.assertEqual(admin.reserve(d, 0, cm.OLD, self.old.credentials[:2]), (d, 'INACTIVE'))
            e, _ = writer.control(d, 'cancel')
            self.assertEqual(restored.snapshot()[0], e)
            self.assertEqual(restored.snapshot()[1].held, (0, 0, 0, 0))
            self.assertEqual(writer.reserve(e, 0, cm.NEW, self.new.credentials[:2]), (e, 'DENIED'))

    def test_refuse_manifest_scope_or_plan_rebinding(self):
        for index, replacement in [(1, b'a'*32), (2, ('second',)*3),
                                   (3, cm.fixture(cm.OLD)[0]), (4, cm.fixture(cm.NEW)[0])]:
            args = list(self.args)
            args[index] = replacement
            other = Pilot(self.w, *args)
            with self.assertRaisesRegex(Rejected, 'SCOPE_OR_MANIFEST'):
                other.snapshot()
            with self.assertRaisesRegex(Rejected, 'WITNESS_ALREADY_INITIALIZED'):
                other.bootstrap()
        missing = Pilot(self.w, 'other', *self.args[1:])
        with self.assertRaisesRegex(Rejected, 'WITNESS_UNINITIALIZED'):
            missing.snapshot()
        with self.assertRaisesRegex(Rejected, 'NOT_APPROVED'):
            self.p.reserve(self.a, 0, cm.OLD, self.new.credentials[:2])
        with self.assertRaisesRegex(Rejected, 'RAW_EVIDENCE_REQUIRED'):
            self.p.control(self.a, 'reserve', generation=cm.OLD, node='first')
        self.assertEqual(self.p.snapshot(), (self.a, cm.State()))

    def test_lost_success_after_cas_reopens_without_extra_charges(self):
        store = self.w.compare_and_store

        def lose(*args):
            store(*args)
            raise ConnectionError('reply lost')

        with patch.object(self.w, 'compare_and_store', side_effect=lose):
            with self.assertRaises(ConnectionError):
                self.p.reserve(self.a, 0, cm.OLD, self.old.credentials[:2])
        w = ReferenceWitness(self.path)
        self.addCleanup(w.close)
        replica = Pilot(w, *self.args)
        anchor, state = replica.snapshot()
        self.assertEqual((anchor.seq, state.held), (1, (1, 1, 1, 0)))
        with self.assertRaisesRegex(Rejected, 'STALE_ANCHOR'):
            replica.reserve(self.a, 0, cm.OLD, self.old.credentials[:2])
        newer, _ = replica.control(anchor, 'activate')
        self.assertEqual(replica.reserve(newer, 0, cm.NEW, self.new.credentials[:2]),
                         (newer, 'EXISTING'))
        self.assertEqual(replica.snapshot()[1].held, state.held)

    def test_fence_before_cut_and_revocation_without_auto_retry(self):
        a, _ = self.p.control(self.a, 'activate')
        b, _ = self.p.control(a, 'revoke', node='first')
        c, _ = self.p.control(b, 'cut')
        with self.assertRaisesRegex(Rejected, 'STALE_ANCHOR'):
            self.p.reserve(a, 0, cm.NEW, self.new.credentials[:2])
        chain = (self.old.credentials[0], self.old.credentials[2])
        with self.assertRaisesRegex(Rejected, 'STALE_ANCHOR'):
            self.p.reserve(b, 1, cm.OLD, chain)
        self.assertEqual(self.p.reserve(c, 1, cm.OLD, chain), (c, 'INACTIVE'))
        self.assertEqual(self.p.reserve(c, 0, cm.NEW, self.new.credentials[:2]), (c, 'DENIED'))
        for stale in (Anchor(b.seq, c.digest), Anchor(c.seq, b.digest)):
            with self.assertRaisesRegex(Rejected, 'STALE_ANCHOR'):
                self.p.control(stale, 'revoke', node='root')
        self.assertEqual(self.p.snapshot()[0], c)

    def test_canonical_and_reachable_state_required_even_with_valid_hash(self):
        for case in ('unearned', 'skipped', 'empty', 'reordered'):
            with self.subTest(case=case):
                name = 'test-'+case
                pilot = Pilot(self.w, name, *self.args[1:])
                a = pilot.bootstrap()
                row = json.loads(self.w.head(name, include_image=True)['image'])
                row['events'] = [['activate', 0, None, None]]
                row['state']['phase'] = 1
                if case == 'unearned':
                    row['state']['spent'] = [1, 1, 1, 0]
                if case == 'skipped':
                    row['events'][0][0] = 'cut'
                if case == 'empty':
                    row['events'] = []
                data = json.dumps(row).encode() if case == 'reordered' else canonical(row)
                self.w.compare_and_store(name, a.seq, a.digest, data, 'a'*32)
                with self.assertRaises(Rejected):
                    pilot.snapshot()
