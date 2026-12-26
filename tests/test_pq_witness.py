"""WRP2 application signatures; the transport still uses ordinary mTLS."""
from contextlib import closing
from pathlib import Path
import socket
import struct
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

P = Path(__file__).resolve().parents[1] / 'outputs/agent-cryptography-design-20261025/prototype'
sys.path.insert(0, str(P))

import pq_wire
import wire
from ledger import Rejected
from pq_witness import PQWitnessTLSService, PQTLSWitnessClient, PQTLSWitnessedLedger, WRP2
from test_encrypted_ledger import vault
from test_witness_transport import certificates, public
from witness_transport import (MAX_META, REPLY_TYPE, TLSWitnessClient, TLSWitnessedLedger,
                               WitnessTLSService, certificate_fingerprint, receive_frame,
                               trusted_register_peer, trusted_revoke_peer)
from witnessed_ledger import MAX_IMAGE


class WitnessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root/'authority'
        self.certs = certificates(self.root)
        self.ns = vault().deployment_id.hex()
        self.key = MLDSA65PrivateKey.generate()
        self.legacy = Ed25519PrivateKey.generate()
        for role in ('admin', 'writer', 'restorer'):
            trusted_register_peer(self.path, self.ns, certificate_fingerprint(self.certs[role][0]), role)
        self.service = dict(cafile=self.certs['ca'], certfile=self.certs['server'][0],
                            keyfile=self.certs['server'][1])
        self.server = PQWitnessTLSService(self.path, signing_key=self.key, **self.service)
        self.server.__enter__()
        self.addCleanup(self.server.__exit__)
        self.admin = self.client('admin')

    def client(self, role, key=None, cls=PQTLSWitnessClient, port=None):
        cert, tls_key = self.certs[role]
        return cls(port=port or self.server.port, cafile=self.certs['ca'], certfile=cert,
                   keyfile=tls_key, witness_public_key=public(key or self.key))

    def test_cas_retry_and_revocation_share_one_authority(self):
        a = self.admin.bootstrap(self.ns, b'initial')
        writer = self.client('writer')
        args = self.ns, a['seq'], a['digest'], b'next', '1'*32
        updated = writer.compare_and_store(*args)
        self.assertEqual(writer.compare_and_store(*args), updated)
        self.assertEqual(writer.head(self.ns, True), dict(updated, image=b'next'))
        with self.assertRaisesRegex(Rejected, 'WITNESS_CAS_CONFLICT'):
            writer.compare_and_store(*args[:-1], '2'*32)
        trusted_revoke_peer(self.path, self.ns, certificate_fingerprint(self.certs['writer'][0]))
        with self.assertRaisesRegex(Rejected, 'WITNESS_ACCESS_DENIED'):
            writer.compare_and_store(*args)
        self.assertEqual(self.admin.head(self.ns), updated)

    def test_ledger_recovers_after_missing_cas_response(self):
        opts = dict(clock=lambda: 100, vault=vault(), witness=self.admin)
        with closing(PQTLSWitnessedLedger.create(self.root/'db', **opts)) as g:
            def drop(point, request):
                if point == 'after_dispatch' and request['method'] == 'cas':
                    raise ConnectionError('response lost')
            with patch.object(self.server, 'fault', drop), self.assertRaises(OSError):
                g.provision_domain('t', 'd', 2, 100, 100)
            self.assertEqual(self.admin.head(self.ns)['seq'], 1)
            with self.assertRaisesRegex(Rejected, 'WITNESS_RECOVERY_REQUIRED'):
                g.check_current_state()
            g.recover_from_witness()
            self.assertEqual(g.domain('t', 'd')['capacity'], 2)
            image = g.state_image()
        opts['witness'] = self.client('restorer')
        with closing(PQTLSWitnessedLedger.restore_new(self.root/'replica', **opts)) as g:
            self.assertEqual(g.state_image(), image)
            self.assertEqual(g.audit(), [])
            with self.assertRaisesRegex(Rejected, 'WITNESS_ACCESS_DENIED'):
                g.provision_domain('t', 'd2', 2, 100, 100)
            self.assertEqual(g.state_image(), image)

    def test_framing_and_ledger_pin_reject_mixed_clients(self):
        for magic, meta, size in ((b'WRP1', 1, 0), (b'WRP2', MAX_META+1, 0),
                                  (b'WRP2', 1, MAX_IMAGE+1), (b'WRP2', 0, 0)):
            tx, rx = socket.socketpair()
            with tx, rx, self.assertRaises(Rejected):
                tx.sendall(magic+struct.pack('>II', meta, size))
                receive_frame(rx, time.monotonic()+1, protocol=WRP2)
        legacy = self.client('admin', self.legacy, TLSWitnessClient)
        with self.assertRaises(OSError):
            legacy.bootstrap(self.ns, b'wrong-client')
        self.admin.bootstrap(self.ns, b'right-client')
        with self.assertRaises(ValueError):
            self.client('admin', self.legacy)
        for ledger, client in ((PQTLSWitnessedLedger, legacy), (TLSWitnessedLedger, self.admin)):
            with self.assertRaisesRegex(Rejected, 'AUTHENTICATED_WITNESS_REQUIRED'):
                ledger.create(self.root/'unused', vault=vault(), witness=client)

    def test_service_pins_store_and_refuses_legacy_conversion(self):
        for cls, key, kid in ((WitnessTLSService, self.legacy, b'witness'),
                              (PQWitnessTLSService, MLDSA65PrivateKey.generate(), b'witness'),
                              (PQWitnessTLSService, self.key, b'another')):
            with self.assertRaisesRegex(Rejected, 'WITNESS_PROFILE_MISMATCH'):
                with cls(self.path, signing_key=key, kid=kid, **self.service):
                    self.fail('unexpected service')
        old = self.root/'legacy'
        trusted_register_peer(old, self.ns, certificate_fingerprint(self.certs['admin'][0]), 'admin')
        with WitnessTLSService(old, signing_key=self.legacy, **self.service) as legacy:
            client = self.client('admin', self.legacy, TLSWitnessClient, legacy.port)
            anchor = client.bootstrap(self.ns, b'legacy')
            with self.assertRaisesRegex(Rejected, 'WITNESS_PROFILE_MISMATCH'):
                with PQWitnessTLSService(old, signing_key=self.key, **self.service):
                    self.fail('unexpected conversion')
            self.assertEqual(client.head(self.ns), anchor)

    def test_response_profile_challenge_requester_signature_and_body(self):
        self.admin.bootstrap(self.ns, b'initial')
        with self.assertRaisesRegex(Rejected, 'INVALID_SIGNATURE'):
            self.client('admin', MLDSA65PrivateKey.generate()).head(self.ns)
        exchange = self.admin.exchange
        responses = []

        def capture(raw, body):
            meta, image = exchange(raw, body)
            responses.append((meta, image))
            return meta, image

        with patch.object(self.admin, 'exchange', capture):
            self.admin.head(self.ns, True)
        meta, _ = responses[0]
        self.assertLessEqual(len(meta), MAX_META)
        self.assertGreater(len(meta), 3309)
        with patch.object(self.admin, 'exchange', return_value=responses[0]):
            with self.assertRaisesRegex(Rejected, 'WITNESS_REPLY_BINDING'):
                self.admin.head(self.ns, True)

        def modified(raw, body):
            meta, image = exchange(raw, body)
            kid, payload, _, _ = pq_wire.inspect_sign1(meta)
            obj = wire.decode(payload)
            if case == 'body':
                return meta, image+b'x'
            if case == 'legacy':
                return wire.sign_for_role(payload, kid, self.legacy, REPLY_TYPE, role='witness'), image
            if case == 'domain':
                return pq_wire.sign_for_role(payload, kid, self.key, 'MixedGrant', role='root'), image
            obj[case] = bytes(32) if case == 'requester' else 'wrong'
            return pq_wire.sign_for_role(wire.encode(obj), kid, self.key, REPLY_TYPE, role='witness'), image

        for case in ('profile', 'service', 'requester', 'body', 'legacy', 'domain'):
            with self.subTest(case=case), patch.object(self.admin, 'exchange', modified):
                with self.assertRaises(Rejected):
                    self.admin.head(self.ns, True)
