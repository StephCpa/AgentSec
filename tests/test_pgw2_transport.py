"""PGW1/PGW2 framing and a PGW2 public mTLS round trip on loopback."""
import hashlib
import io
from pathlib import Path
import tempfile
import time
import unittest

from test_crypto_r2 import Lab, public, pg, SERVER_KID
from ledger import Rejected
from public_gateway_transport import (
    PublicGatewayTLSService, PublicGatewayClient, recv_packet, send_packet,
)
from test_witness_transport import certificates
from witness_transport import certificate_fingerprint
from witnessed_ledger import ReferenceWitness


class Channel(io.BytesIO):
    recv = io.BytesIO.read
    sendall = io.BytesIO.write

    def settimeout(self, seconds):
        pass


class TransportTests(unittest.TestCase):
    def test_header_isolation_and_directional_limits(self):
        for service, client, magic, request_limit in (
            (PublicGatewayTLSService, PublicGatewayClient, b'PGW1', 8192),
            (pg.PQGatewayTLSService, pg.PQGatewayClient, b'PGW2', 65536),
        ):
            for endpoint in (service, client):
                self.assertEqual((endpoint.magic, endpoint.request_limit, endpoint.response_limit),
                                 (magic, request_limit, 8192))
            for direction, limit in (('request', request_limit), ('response', 8192)):
                with self.subTest(magic=magic, direction=direction):
                    opts = dict(magic=magic, limit=limit) if magic == b'PGW2' else {}
                    deadline = time.monotonic() + 5
                    raw = b'x' * limit
                    channel = Channel()
                    send_packet(channel, raw, deadline, **opts)
                    self.assertEqual(channel.getvalue(), magic + limit.to_bytes(4, 'big') + raw)
                    channel.seek(0)
                    self.assertEqual(recv_packet(channel, deadline, **opts), raw)
                    for size in (0, limit + 1):
                        channel = Channel()
                        with self.assertRaisesRegex(Rejected, 'GW_FRAME'):
                            send_packet(channel, b'x' * size, deadline, **opts)
                        self.assertEqual(channel.getvalue(), b'')
                        # The complete header alone must suffice to reject a bad length.
                        with self.assertRaisesRegex(Rejected, 'GW_FRAME'):
                            recv_packet(Channel(magic + size.to_bytes(4, 'big')), deadline, **opts)
                    other = b'PGW1' if magic == b'PGW2' else b'PGW2'
                    channel = Channel(other + (1).to_bytes(4, 'big') + b'x')
                    with self.assertRaisesRegex(Rejected, 'GW_FRAME'):
                        recv_packet(channel, deadline, **opts)
                    self.assertEqual(channel.tell(), 8)

    def test_mtls_inline_lost_reply_and_ref(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            certs = certificates(root)
            peer = certificate_fingerprint(certs['writer'][0])
            pin = certificate_fingerprint(certs['server'][0])
            with Lab(root, depth=8, peer=peer, pin=pin) as lab:
                self.exercise_service(root, certs, pin, lab)

    def exercise_service(self, root, certs, pin, lab):
        class Worker(pg.PQGatewayLedger):
            def close(self):
                try:
                    super().close()
                finally:
                    self.witness.close()

        def factory():
            # Each TLS handler owns its SQLite connections, including the witness.
            witness = ReferenceWitness(root / 'w')
            try:
                return Worker(lab.path, **dict(lab.opts, witness=witness))
            except BaseException:
                witness.close()
                raise

        params = dict(ledger_factory=factory, cafile=certs['ca'], certfile=certs['server'][0],
                      keyfile=certs['server'][1], signer=lab.server)
        with self.assertRaisesRegex(Rejected, 'GW_PROTOCOL'):
            with PublicGatewayTLSService(**params):
                self.fail('PGW1 service accepted a PGW2 ledger')

        db = lab.g.db
        with pg.PQGatewayTLSService(**params) as service:
            opts = dict(port=service.port, cafile=certs['ca'], certfile=certs['writer'][0],
                        keyfile=certs['writer'][1], server_certificate=pin,
                        server_public_key=public(lab.server), server_kid=SERVER_KID,
                        deployment=lab.g.vault.deployment_id)
            client = pg.PQGatewayClient(**opts)
            challenge = lab.raw('CHALLENGE', {}, 1)
            with self.assertRaises(OSError):
                PublicGatewayClient(**opts).exchange(challenge)
            self.assertEqual(db.execute('SELECT count(*) FROM gw_requests').fetchone()[0], 0)
            body = lab.parse(client.exchange(challenge), challenge)['body']
            self.assertEqual(client.last_tls_version, 'TLSv1.3')
            payload = lab.payload(body)
            self.assertEqual(len(payload['chain']), 8)
            inline = lab.raw('SUBMIT', payload, 2)
            self.assertGreater(len(inline), PublicGatewayClient.request_limit)

            def lose_reply(point):
                if point == 'before_public_reply_send':
                    raise ConnectionError('lost committed response')

            service.fault = lose_reply
            with self.assertRaises(OSError):
                client.exchange(inline)
            service.fault = lambda point: None
            saved = db.execute('SELECT response FROM gw_requests WHERE request=?', (inline,)).fetchone()
            self.assertIsNotNone(saved)
            reply = client.exchange(inline)
            self.assertEqual(reply, saved[0])
            self.assertEqual(lab.parse(reply, inline)['status'], 'RECORDED')

            challenge = lab.raw('CHALLENGE', {}, 3)
            body = lab.parse(client.exchange(challenge), challenge)['body']
            ref_payload = lab.payload(body, oid='b', ref=True)
            self.assertEqual(ref_payload['chain_refs'],
                             [hashlib.sha256(c).digest() for c in payload['chain']])
            ref = lab.raw('SUBMIT', ref_payload, 4)
            self.assertLess(len(ref), len(inline))
            reply = client.exchange(ref)
            self.assertEqual(lab.parse(reply, ref)['status'], 'RECORDED')
            self.assertEqual(client.exchange(ref), reply)
        for table, count in (('operations', 2), ('used_proofs', 2), ('credentials', 8),
                             ('gw_requests', 4)):
            self.assertEqual(db.execute('SELECT count(*) FROM ' + table).fetchone()[0], count, table)
        self.assertEqual(lab.g.audit(), [])
