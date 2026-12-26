"""Bounded R3.1 continuity model. These are not live gateway migration tests."""
from dataclasses import replace
from pathlib import Path
import sys
import unittest

P = Path(__file__).resolve().parents[1] / 'outputs/agent-cryptography-design-20261025/prototype'
sys.path.insert(0, str(P))
import continuity_model as cm
from ledger import Rejected
import pq_wire
from wire import encode


class BindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old, _ = cm.fixture(cm.OLD)
        cls.new, cls.keys = cm.fixture(cm.NEW)
        cls.registry = cm.Registry(cls.old, cls.new)

    def test_only_approved_evidence(self):
        for manifest in (self.old, self.new):
            root, first, second = manifest.credentials
            self.assertEqual(self.registry.resolve(manifest.profile, [root, first]), 'first')
            self.assertEqual(self.registry.resolve(manifest.profile, [root, second]), 'second')
        other, _ = cm.fixture(cm.NEW)
        for pair in (other.credentials[:2], self.old.credentials[:2],
                     [self.old.credentials[0], self.new.credentials[1]],
                     self.new.credentials[1:], self.new.credentials,
                     [self.new.credentials[0], self.new.credentials[1][:-1]]):
            with self.assertRaises(Rejected):
                self.registry.resolve(cm.NEW, pair)

    def test_signed_drift_is_not_a_rotation(self):
        root, first, second = self.new.credentials
        kid, pub = self.new.pins[1]
        _, claims = pq_wire.verify_for_role(first, pub, 'MixedDelegation', role='instance')
        for patch in (dict(id='second'), dict(tenant='elsewhere'), dict(epsilon_cap=2*cm.E),
                      dict(delta_cap=0), dict(expires_at=899), dict(subject_kid=b'unregistered'),
                      dict(parent_digest=cm.sha(self.old.credentials[0])),
                      dict(policy=dict(claims['policy'], snapshots=['different']))):
            changed = pq_wire.sign_for_role(encode(dict(claims, **patch)), kid, self.keys[1],
                                             'MixedDelegation', role='instance')
            with self.subTest(patch=patch), self.assertRaisesRegex(Rejected, 'LINEAGE_MISMATCH'):
                cm.Registry(self.old, replace(self.new, credentials=(root, changed, second)))
        with self.assertRaisesRegex(Rejected, 'PIN_ALIAS'):
            cm.Registry(self.old, replace(self.new, pins=self.new.pins[:2]+(self.new.pins[1],)))


class ContinuityTests(unittest.TestCase):
    def setUp(self):
        self.machine = cm.Machine(('first', 'second', 'second'))
        self.state = cm.State()

    def take(self, result, action, slot=0, version=None, child=None):
        old = self.state
        self.state, actual = self.machine.step(old, (action, slot, version, child), old)
        self.assertEqual(actual, result)
        self.machine.check(self.state)

    def test_one_operation_one_reservation_across_cut_and_recovery(self):
        self.take('RESERVED', 'reserve', 0, cm.OLD, 'first')
        self.take('STARTED', 'start')
        self.take('ADVANCED', 'activate')
        self.take('EXISTING', 'reserve', 0, cm.NEW, 'first')
        self.take('CONFLICT', 'reserve', 0, cm.NEW, 'second')
        self.take('ADVANCED', 'cut')
        self.take('RECOVERED', 'recover')
        self.take('STALE_WORKER', 'finish', 0, 1)
        self.take('COMMITTED', 'finish', 0, 2)
        self.take('EXISTING', 'reserve', 0, cm.NEW, 'first')
        self.assertEqual(self.state.spent, (1, 1, 1, 0))
        self.assertEqual(self.state.held, (0, 0, 0, 0))

    def test_cross_profile_competition_for_last_root_unit(self):
        self.take('RESERVED', 'reserve', 0, cm.OLD, 'first')
        self.take('STARTED', 'start')
        self.take('BURNED', 'cancel')
        self.take('ADVANCED', 'activate')
        snapshot = self.state
        self.take('RESERVED', 'reserve', 1, cm.OLD, 'second')
        event = ('reserve', 2, cm.NEW, 'second')
        self.assertEqual(self.machine.step(self.state, event, snapshot), (self.state, 'STALE'))
        self.take('FULL', *event)
        self.take('ADVANCED', 'cut')
        self.take('DENIED', 'start', 1)
        self.take('CANCELED', 'cancel', 1)
        self.take('RESERVED', *event)
        self.assertEqual(self.state.spent, (1, 1, 1, 0))
        self.assertEqual(self.state.held, (1, 1, 0, 1))

    def test_tombstone_before_activation_and_after_reservation(self):
        self.take('REVOKED', 'revoke', child='first')
        self.take('ADVANCED', 'activate')
        self.take('DENIED', 'reserve', 0, cm.NEW, 'first')
        self.take('RESERVED', 'reserve', 1, cm.NEW, 'second')
        self.take('REVOKED', 'revoke', child='root')
        self.take('DENIED', 'start', 1)
        self.take('DENIED', 'reserve', 2, cm.OLD, 'second')
        self.take('ADVANCED', 'cut')
        self.take('DENIED', 'reserve', 2, cm.NEW, 'second')

    def test_logical_child_cap_survives_reissue(self):
        self.machine = cm.Machine(('first', 'first', 'second'))
        self.take('RESERVED', 'reserve', 0, cm.OLD, 'first')
        self.take('STARTED', 'start')
        self.take('COMMITTED', 'finish', 0, 1)
        self.take('ADVANCED', 'activate')
        self.take('FULL', 'reserve', 1, cm.NEW, 'first')
        self.take('ADVANCED', 'cut')
        self.take('FULL', 'reserve', 1, cm.NEW, 'first')
        self.take('RESERVED', 'reserve', 2, cm.NEW, 'second')

    def test_reachable_states_and_non_vacuous_outcomes(self):
        rows = cm.explore()['runs']
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual(row['states'] * row['events_per_state'], row['transitions'])
            for result in ('STALE_WORKER', 'FULL', 'EXISTING', 'ADVANCED', 'DENIED',
                           'RECOVERED', 'CANCELED', 'BURNED', 'COMMITTED', 'CONFLICT'):
                self.assertGreater(row['outcomes'][result], 0)
            self.assertGreater(row['stale_rejections'], 0)
