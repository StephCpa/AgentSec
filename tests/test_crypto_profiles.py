"""Crypto-R1. Synthetic keys and local witnesses only."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

P = Path(__file__).resolve().parents[1] / 'outputs/agent-cryptography-design-20261025/prototype'
sys.path.insert(0, str(P))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from crypto_profiles import OBJECT_ROLES, PQ_CANDIDATE, V1, contract, require_profile
from ledger import Rejected
from profiled_gateway import HistoricalEvidence, ProfiledGatewayLedger, TLSProfiledGatewayLedger
from public_gateway import PublicGatewayLedger
from test_encrypted_mixed_ledger import vault
from test_mixed_delegated_ledger import finish, tick
from test_public_gateway import configure, make_request, parse_reply, bundle, PEER, SERVER_KEY
from test_signed_ledger import KEY, PUB
from test_witness_transport import certificates, public
from wire import encode, sign1, sign_for_role, verify_sign1, verify_for_role
from witness_transport import (TLSWitnessClient, WitnessTLSService, certificate_fingerprint,
                               trusted_register_peer)
from witnessed_ledger import ReferenceWitness


class ProfileTests(unittest.TestCase):
    def test_contract_is_exhaustive_and_not_negotiated(self):
        self.assertEqual(json.loads((P/'crypto_profiles.json').read_text()), contract())
        self.assertEqual((len(OBJECT_ROLES), len(set(OBJECT_ROLES.values()))), (26, 7))
        self.assertIs(require_profile('agentsec-ed25519-v1'), V1)
        for profile in ('', 'agentsec-ed25519-v1 ', True, None, [], V1, PQ_CANDIDATE.profile_id):
            with self.subTest(profile=profile), self.assertRaises(Rejected):
                require_profile(profile)
        with self.assertRaises(TypeError):
            OBJECT_ROLES['Grant'] = 'principal'

    def test_exact_v1_bytes_from_pre_change_baseline(self):
        expected = bytes.fromhex(
            'd28447a2013204426b31a045a1626f6b015840c1e56db5a9f92a53959657d2d313a51541'
            'f3d3da97132a4e60f3d370ea223636f89a1d2dff599f33603542bf28418258390c51dba3fa7813dc2d2b8fbe205407')
        self.assertEqual(sign_for_role(encode({'ok': 1}), b'k1', KEY, 'CountActionProof',
                                       role='instance'), expected)
        self.assertEqual(verify_sign1(expected, PUB), (b'k1', {'ok': 1}))

    def test_every_context_and_all_ordered_substitutions(self):
        for name, role in OBJECT_ROLES.items():
            raw = sign_for_role(encode({}), b'k', KEY, name, role=role)
            self.assertEqual(verify_for_role(raw, PUB, name, role=role), (b'k', {}))
            for other, other_role in OBJECT_ROLES.items():
                if other != name:
                    with self.subTest(source=name, target=other), self.assertRaisesRegex(Rejected, 'INVALID_SIGNATURE'):
                        verify_for_role(raw, PUB, other, role=other_role)
            for wrong in set(OBJECT_ROLES.values()) - {role}:
                with self.assertRaisesRegex(Rejected, 'SIGNATURE_ROLE_MISMATCH'):
                    sign_for_role(encode({}), b'k', KEY, name, role=wrong)
                with self.assertRaisesRegex(Rejected, 'SIGNATURE_ROLE_MISMATCH'):
                    verify_for_role(raw, PUB, name, role=wrong)

    def test_unknown_context_and_malformed_client_input(self):
        raw = sign1(encode({}), b'k', KEY, 'Receipt')
        with self.assertRaisesRegex(Rejected, 'UNKNOWN_SIGNATURE_CONTEXT'):
            verify_sign1(raw, PUB, 'Receipt')
        for name, payload, kid in [('Receipt', encode({}), b'k'), ('Grant', b'\x18\x00', b'k'),
                                   ('Grant', encode({}), b''), ('Grant', encode({}), bytes(33))]:
            with self.assertRaises(Rejected):
                sign_for_role(payload, kid, KEY, name, role='root')

    def test_no_algorithm_or_version_fallback(self):
        for alg, version, suite in [(-8, 1, V1.suite), (-49, 1, V1.suite), (-19, 2, V1.suite),
                                    (-19, 1, PQ_CANDIDATE.suite), (-19, 2, PQ_CANDIDATE.suite)]:
            protected = encode({1: alg, 4: b'k'})
            aad = encode(['agent-action-system', version, 'Grant', suite])
            payload = encode({})
            sig = KEY.sign(encode(['Signature1', protected, aad, payload]))
            raw = b'\xd2' + encode([protected, {}, payload, sig])
            with self.subTest(algorithm=alg, version=version, suite=suite), self.assertRaises(Rejected):
                verify_sign1(raw, PUB, 'Grant')


class GatewayPolicyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.witness = ReferenceWitness(self.root/'w')
        self.addCleanup(self.witness.close)
        self.now = 100
        self.opts = dict(clock=lambda: self.now, vault=vault(), witness=self.witness,
                         crypto_profile=V1.profile_id)
        self.g = ProfiledGatewayLedger.create(self.root/'db', **self.opts)
        self.addCleanup(self.g.close)
        configure(self.g)
        self.req = make_request('CHALLENGE', {}, 1)
        self.reply = self.g.handle_public(self.req, PEER, SERVER_KEY)
        self.challenge = parse_reply(self.reply, self.req)['body']

    def test_profile_and_storage_are_explicit(self):
        plain = {k: v for k, v in self.opts.items() if k != 'crypto_profile'}
        with self.assertRaises(TypeError):
            ProfiledGatewayLedger(self.root/'db', **plain)
        with self.assertRaisesRegex(Rejected, 'STORAGE_PROFILE_MISMATCH'):
            PublicGatewayLedger(self.root/'db', **plain)
        for profile in ('unknown', PQ_CANDIDATE.profile_id):
            with self.assertRaisesRegex(Rejected, 'CRYPTO_PROFILE'):
                ProfiledGatewayLedger.create(self.root/'fresh', crypto_profile=profile, **plain)
            self.assertFalse((self.root/'fresh').exists())
        other = ReferenceWitness(self.root/'other')
        self.addCleanup(other.close)
        PublicGatewayLedger.create(self.root/'v1', **dict(plain, witness=other)).close()
        with self.assertRaisesRegex(Rejected, 'STORAGE_PROFILE_MISMATCH'):
            ProfiledGatewayLedger(self.root/'v1', **dict(self.opts, witness=other))

    def test_sealed_blocks_exact_retry_new_request_scheduler_and_signing(self):
        self.assertEqual(self.g.handle_public(self.req, PEER, SERVER_KEY), self.reply)
        with self.assertRaisesRegex(Rejected, 'CRYPTO_NOT_SEALED'):
            self.g.historical_evidence(self.req, self.reply)
        self.now = 101
        self.g.seal_for_history()
        head = self.witness.head(self.g.namespace)
        with patch.object(self.g, '_reply', side_effect=AssertionError('signed after seal')):
            for req in (self.req, make_request('CHALLENGE', {}, 2), b'bad'):
                with self.assertRaisesRegex(Rejected, 'CRYPTO_HISTORY_ONLY'):
                    self.g.handle_public(req, PEER, SERVER_KEY)
            for operation in (lambda: self.g.advance('t', 'domain', 'tick0', 0), self.g.seal_for_history):
                with self.assertRaisesRegex(Rejected, 'CRYPTO_HISTORY_ONLY'):
                    operation()
        evidence = self.g.historical_evidence(self.req, self.reply)
        self.assertIsInstance(evidence, HistoricalEvidence)
        self.assertEqual(evidence.response_sha256, hashlib.sha256(self.reply).digest())
        self.assertEqual(evidence.image_digest, head['digest'])
        self.assertEqual(self.witness.head(self.g.namespace), head)

    def test_history_requires_the_exact_committed_pair(self):
        second = make_request('CHALLENGE', {}, 2)
        reply2 = self.g.handle_public(second, PEER, SERVER_KEY)
        unrecorded = make_request('CHALLENGE', {}, 3)
        denied = self.g.handle_public(unrecorded, bytes(32), SERVER_KEY)
        self.assertEqual(parse_reply(denied, unrecorded)['sequence'], 0)
        self.g.seal_for_history()
        for req, reply in [(second, self.reply), (self.req, reply2), (unrecorded, denied)]:
            with self.assertRaisesRegex(Rejected, 'CRYPTO_EVIDENCE_NOT_RECORDED'):
                self.g.historical_evidence(req, reply)

    def test_pending_work_prevents_seal_and_spending_survives_recovery(self):
        raw = make_request('SUBMIT', bundle(self.g, self.challenge), 2)
        reply = self.g.handle_public(raw, PEER, SERVER_KEY)
        self.assertEqual(parse_reply(reply, raw)['status'], 'RECORDED')
        tick(self.g)
        with self.assertRaisesRegex(Rejected, 'CRYPTO_DRAIN_REQUIRED'):
            self.g.seal_for_history()
        cancel = make_request('CONTROL', dict(kind='cancel', operation='a'), 3)
        self.g.handle_public(cancel, PEER, SERVER_KEY)
        finish(self.g)
        self.g.revoke_key('t', b'leaf')
        self.g.seal_for_history()
        restored = ProfiledGatewayLedger.restore_new(self.root/'restore', **self.opts)
        self.addCleanup(restored.close)
        self.assertEqual(restored.state_image(), self.g.state_image())
        self.assertTrue(restored.key('t', b'leaf')['revoked'])
        self.assertGreater(restored.db.execute(
            "SELECT spent FROM accounts WHERE id='domain:epsilon'").fetchone()[0], 0)
        self.assertEqual(restored.historical_evidence(raw, reply).sealed_epoch, 2)
        with self.assertRaisesRegex(Rejected, 'CRYPTO_HISTORY_ONLY'):
            restored.handle_public(raw, PEER, SERVER_KEY)

    def test_stale_snapshot_requires_recovery_and_cannot_unseal(self):
        shutil.copyfile(self.root/'db', self.root/'stale')
        self.g.seal_for_history()
        stale = ProfiledGatewayLedger(self.root/'stale', **self.opts)
        self.addCleanup(stale.close)
        with self.assertRaisesRegex(Rejected, 'WITNESS_RECOVERY_REQUIRED'):
            stale.handle_public(self.req, PEER, SERVER_KEY)
        stale.recover_from_witness()
        with self.assertRaisesRegex(Rejected, 'CRYPTO_HISTORY_ONLY'):
            stale.handle_public(self.req, PEER, SERVER_KEY)

    def test_cut_on_either_side_of_witness_acceptance(self):
        def interrupt(expected):
            def cut(point):
                if point == expected:
                    raise ConnectionError('test cut')
            self.g.witness_fault = cut
            with self.assertRaises(ConnectionError):
                self.g.seal_for_history()
            self.g.witness_fault = lambda point: None

        interrupt('before_witness_accept')
        self.assertEqual(self.g.handle_public(self.req, PEER, SERVER_KEY), self.reply)
        interrupt('after_witness_accept')
        with self.assertRaisesRegex(Rejected, 'WITNESS_RECOVERY_REQUIRED'):
            self.g.handle_public(self.req, PEER, SERVER_KEY)
        self.g.recover_from_witness()
        self.assertEqual(self.g.historical_evidence(self.req, self.reply).sealed_epoch, 2)
        with self.assertRaisesRegex(Rejected, 'CRYPTO_HISTORY_ONLY'):
            self.g.handle_public(self.req, PEER, SERVER_KEY)

    def test_in_flight_request_cannot_commit_across_seal(self):
        # Two independent replicas reach the same base. Order their CAS calls
        # deterministically: the cut wins after dispatch but before publication.
        other = ProfiledGatewayLedger.restore_new(self.root/'other', **self.opts)
        self.addCleanup(other.close)
        def seal_first(point):
            if point == 'before_witness_accept':
                other.seal_for_history()

        self.g.witness_fault = seal_first
        req = make_request('CHALLENGE', {}, 2)
        with self.assertRaisesRegex(Rejected, 'WITNESS_CAS_CONFLICT'):
            self.g.handle_public(req, PEER, SERVER_KEY)
        self.g.witness_fault = lambda point: None
        self.g.recover_from_witness()
        self.assertEqual(self.g.db.execute('SELECT count(*) FROM gw_requests').fetchone()[0], 1)
        self.assertEqual(self.g.db.execute('SELECT count(*) FROM challenges').fetchone()[0], 1)
        with self.assertRaisesRegex(Rejected, 'CRYPTO_HISTORY_ONLY'):
            self.g.handle_public(req, PEER, SERVER_KEY)

    def test_profile_binding_and_local_rollback_checked_before_dispatch(self):
        self.g.seal_for_history()
        self.g.db.execute("UPDATE crypto_policy SET profile_id='not-a-profile'")
        with self.assertRaisesRegex(Rejected, 'CRYPTO_POLICY_BINDING'):
            self.g.handle_public(self.req, PEER, SERVER_KEY)
        self.g.db.execute("UPDATE crypto_policy SET profile_id=?,epoch=1,mode='ACTIVE'", (V1.profile_id,))
        with self.assertRaisesRegex(Rejected, 'LOCAL_STATE_DIVERGED'):
            self.g.handle_public(self.req, PEER, SERVER_KEY)

    def test_delivery_and_retirement_must_finish_before_sealing(self):
        from test_retention_sender import context
        from test_retention_recipient import recipient_vault
        from retention_recipient import RetentionRecipient
        import retention_wire as r
        import retention_delivery as delivery

        ctx, sender, receiver = context()
        rw = ReferenceWitness(self.root/'rw')
        self.addCleanup(rw.close)
        inbox = RetentionRecipient.create(self.root/'inbox', context=ctx, vault=recipient_vault(),
                                          clock=lambda: 100, witness=rw)
        self.addCleanup(inbox.close)
        raw = make_request('SUBMIT', bundle(self.g, self.challenge), 2)
        reply = self.g.handle_public(raw, PEER, SERVER_KEY)
        finish(self.g)
        did = self.g.decisions_internal('t', 'domain')[0]['delivery_id']
        with self.assertRaisesRegex(Rejected, 'CRYPTO_DRAIN_REQUIRED'):
            self.g.seal_for_history()
        envelope = self.g.prepare_envelope('t', did, sender)
        attempt = delivery.attempt('DELIVERY', envelope, b'q'*32, ctx, sender)
        ack = inbox.accept(attempt, ctx['sender_cert'], receiver)
        # A recipient ACK is not yet a sender-side durable confirmation.
        with self.assertRaisesRegex(Rejected, 'CRYPTO_DRAIN_REQUIRED'):
            self.g.seal_for_history()
        self.g.confirm('t', did, attempt, ack)
        digest = r.context_hash(ctx)
        offer = self.g.prepare_retirement(digest, 1, sender)
        retire = r.retire_attempt(offer, b'z'*32, ctx, sender)
        done = inbox.accept(retire, ctx['sender_cert'], receiver)
        with self.assertRaisesRegex(Rejected, 'CRYPTO_DRAIN_REQUIRED'):
            self.g.seal_for_history()
        self.g.confirm_retirement(digest, retire, done)
        self.g.seal_for_history()
        self.assertEqual(self.g.historical_evidence(raw, reply).sealed_epoch, 2)


class TLSProfileTests(unittest.TestCase):
    def test_mtls_witness_round_trip_and_restore(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            certs = certificates(root)
            wk = Ed25519PrivateKey.generate()
            trusted_register_peer(root/'w', vault().deployment_id.hex(),
                                  certificate_fingerprint(certs['admin'][0]), 'admin')
            with WitnessTLSService(root/'w', cafile=certs['ca'], certfile=certs['server'][0],
                                   keyfile=certs['server'][1], signing_key=wk) as service:
                client = TLSWitnessClient(port=service.port, cafile=certs['ca'],
                                          certfile=certs['admin'][0], keyfile=certs['admin'][1],
                                          witness_public_key=public(wk))
                opts = dict(clock=lambda: 100, vault=vault(), witness=client,
                            crypto_profile=V1.profile_id)
                g = TLSProfiledGatewayLedger.create(root/'db', **opts)
                try:
                    configure(g)
                    req = make_request('CHALLENGE', {}, 1)
                    reply = g.handle_public(req, PEER, SERVER_KEY)
                    g.seal_for_history()
                finally:
                    g.close()
                restored = TLSProfiledGatewayLedger.restore_new(root/'restored', **opts)
                try:
                    self.assertEqual(restored.historical_evidence(req, reply).sealed_epoch, 2)
                    with self.assertRaisesRegex(Rejected, 'CRYPTO_HISTORY_ONLY'):
                        restored.handle_public(req, PEER, SERVER_KEY)
                finally:
                    restored.close()
