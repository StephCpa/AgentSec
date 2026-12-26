"""R2.3 RDQ3 authorized delivery and retirement. Synthetic loopback only."""
from contextlib import ExitStack, closing
from pathlib import Path
import json
import os
import socket
import struct
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey as Key
from test_crypto_r2 import Lab, public, pg, SERVER_KID, E, D, cap_accounts, finish
from ledger import Rejected
from delivery_transport import RecipientTLSService
from histogram_ledger import canonical
from pq_retention import (PQDeliveryGateway, PQRetentionRecipient, PQRemoteRecipient,
                          PQArchiveVerifier, r, delivery as d)
from pq_delivery_transport import PQDeliveryClient, PQDeliveryTLSService, send_packet, recv_packet
from pq_witness import PQWitnessTLSService, PQTLSWitnessClient
from retention_archive import ArchiveVerifier, archive_page
from retention_recipient import RetentionRecipient, capacity_certificate
from retention_sender import number, u64
import retention_wire as legacy
from test_retention_delivery import shape
from test_retention_recipient import recipient_vault
from test_retention_sender import context
from test_witness_transport import certificates
from wire import encode, decode
from witness_transport import certificate_fingerprint as pin, trusted_register_peer
from witnessed_ledger import ReferenceWitness


def route(**kwargs):
    sender, receiver = Key.generate(), Key.generate()
    c = dict(context()[0], profile=r.PROFILE, sender_key=public(sender), receiver_key=public(receiver))
    c.update(kwargs)
    return c, sender, receiver


def credentials(certs, who):
    return dict(cafile=certs['ca'], certfile=certs[who][0], keyfile=certs[who][1])


def sample(c, sender, seq=1):
    descriptor = d.descriptor(c, seq=seq, operation='count', issued_at=100, expires_at=160,
                              shape=shape(False))
    return d.envelope(descriptor, (2).to_bytes(8, 'big'), c, sender)


class NetworkFlow(unittest.TestCase):
    def test_authorities_delivery_loss_and_prefix_restore(self):
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            certs = certificates(root)
            server = credentials(certs, 'server')
            user = credentials(certs, 'writer')
            sender_cert = credentials(certs, 'restorer')
            c, sender, receiver = route(sender_cert=pin(sender_cert['certfile']),
                                        receiver_cert=pin(server['certfile']))
            h = r.context_hash(c)
            wk = Key.generate()
            for side, role in [('sender', 'admin'), ('receiver', 'observer')]:
                trusted_register_peer(root/'authority', c[side+'_authority'].hex(),
                                      pin(certs[role][0]), 'admin')
            ws = stack.enter_context(PQWitnessTLSService(root/'authority', signing_key=wk, **server))

            def witness(name):
                return PQTLSWitnessClient(port=ws.port, witness_public_key=public(wk),
                                          **credentials(certs, name))

            sw, rw = witness('admin'), witness('observer')
            with self.assertRaisesRegex(Rejected, 'WITNESS_ACCESS_DENIED'):
                rw.head(c['sender_authority'].hex())
            opts = dict(vault=recipient_vault(), context=c, witness=rw, clock=lambda: lab.now)
            lab = stack.enter_context(Lab(root, remote=sw, peer=pin(user['certfile']),
                                          pin=c['receiver_cert'], ledger_type=PQDeliveryGateway,
                                          delivery_context=c))
            g = lab.g

            def gateway():
                return PQDeliveryGateway(lab.path, **lab.opts)

            with pg.PQGatewayTLSService(ledger_factory=gateway, signer=lab.server, **server) as service:
                client = pg.PQGatewayClient(port=service.port, server_certificate=c['receiver_cert'],
                                            server_public_key=public(lab.server), server_kid=SERVER_KID,
                                            deployment=c['deployment'], **user)
                for i in range(2):
                    req = lab.raw('CHALLENGE', {}, 2*i+1)
                    token = lab.parse(client.exchange(req), req)['body']
                    p = lab.payload(token, 'ab'[i], hist=bool(i), ref=bool(i))
                    raw = lab.raw('SUBMIT', p, 2*i+2)
                    reply = client.exchange(raw)
                    self.assertEqual(lab.parse(reply, raw)['status'], 'RECORDED')
                self.assertEqual(client.last_tls_version, 'TLSv1.3')
            finish(g)
            decisions = g.decisions_internal('t', 'domain')
            first, second = [row['delivery_id'] for row in decisions]
            with self.assertRaises(Rejected):
                g.register_context(context()[0])
            with self.assertRaisesRegex(Rejected, 'DOMAIN_FINAL_ORDER'):
                g.prepare_envelope('t', second, sender)
            env = g.prepare_envelope('t', first, sender)
            self.assertEqual(g.prepare_envelope('t', first, sender), env)
            request = d.attempt('DELIVERY', env, os.urandom(32), c, sender)
            ip = root/'receiver'
            with closing(PQRemoteRecipient.create(ip, **opts)) as inbox:
                self.assertEqual(inbox.audit(), [])

            def factory():
                return PQRemoteRecipient(ip, **opts)

            with self.assertRaisesRegex(Rejected, 'INVALID_DELIVERY_PROTOCOL'):
                with RecipientTLSService(inbox_factory=factory, signer=receiver, **server):
                    self.fail('legacy service accepted an RDQ3 recipient')
            with self.assertRaisesRegex(Rejected, 'LOCAL_WITNESS_REQUIRED'):
                PQRetentionRecipient(root/'bad', **opts)

            def lose(point):
                if point == 'before_pq_delivery_reply_send':
                    raise ConnectionError('commit before response loss')

            with PQDeliveryTLSService(recipient_factory=factory, signer=receiver, **server) as channel:
                cl = PQDeliveryClient(port=channel.port, context=c, **sender_cert)
                with self.assertRaisesRegex(Rejected, 'WRONG_GATEWAY_IDENTITY'):
                    PQDeliveryClient(port=channel.port, context=c, **user)
                channel.fault = lose
                with self.assertRaises(OSError):
                    cl.exchange(request)
                self.assertEqual(number(g.route(h)[0]['confirmed']), 0)
                with closing(factory()) as inbox:
                    fact, = inbox.live_facts()
                    self.assertEqual(r.parse_fact(fact, c)['outcome'], 'ACCEPTED')
                channel.fault = lambda point: None
                answer = cl.exchange(request)
                self.assertEqual(d.parse_receipt(answer, request, c), fact)
                q = r.query(c, 'FINAL', 1, os.urandom(32), sender)
                self.assertEqual(r.parse_final_receipt(cl.exchange(q), q, c), fact)
                self.assertEqual(g.confirm('t', first, request, answer), 'ACCEPTED')
                # A new receiver signature over the same fact cannot create a second event.
                self.assertEqual(g.confirm('t', first, request, cl.exchange(request)), 'ACCEPTED')
                lab.now = 161
                ctl = g.prepare_terminal('t', second, sender)
                terminal = d.attempt('TERMINAL', ctl, os.urandom(32), c, sender)
                ack = cl.exchange(terminal)
                self.assertEqual(g.confirm('t', second, terminal, ack), 'CLOSED')
                self.assertEqual(g.final_frontier('t', 'domain'), 2)
                offer = g.prepare_retirement(h, 2, sender)
                self.assertEqual(g.prepare_retirement(h, 2, sender), offer)
                retire = r.retire_attempt(offer, os.urandom(32), c, sender)
                channel.fault = lose
                with self.assertRaises(OSError):
                    cl.exchange(retire)
                with self.assertRaisesRegex(Rejected, 'CRYPTO_DRAIN_REQUIRED'):
                    g.seal_for_history()
                self.assertEqual(number(g.route(h)[0]['retired']), 0)
                channel.fault = lambda point: None
                done = cl.exchange(retire)
                self.assertEqual(g.confirm_retirement(h, retire, done), 2)
                for kind, seq in [('CHECKPOINT', 0), ('RETIRED', 1)]:
                    q = r.query(c, kind, seq, os.urandom(32), sender)
                    self.assertEqual(r.parse_checkpoint(cl.exchange(q), q, c)['floor'], 2)
                with self.assertRaises(OSError):
                    cl.exchange(request)
                self.assertEqual(cl.last_tls_version, 'TLSv1.3')

            with closing(PQRemoteRecipient.restore_new(root/'new-inbox', **opts)) as inbox:
                self.assertEqual(inbox.live_facts(), [])
                self.assertEqual(inbox.state()['floor'], 2)
                self.assertEqual(inbox.audit(), [])
                with self.assertRaisesRegex(Rejected, 'V2_RETIRED'):
                    inbox.accept(request, c['sender_cert'], receiver)
            with closing(PQDeliveryGateway.restore_new(root/'new-sender', **lab.opts)) as restored:
                self.assertEqual(restored.audit(), [])
                self.assertEqual(restored.state_image(), g.state_image())
                with self.assertRaises(Rejected):
                    ArchiveVerifier(c, retire, done, 1)
                v = PQArchiveVerifier(c, retire, done, 1)
                pages = [archive_page(restored, h, retire, done, i, limit=1) for i in (1, 2)]
                v.accept(pages[0])
                with self.assertRaisesRegex(Rejected, 'ARCHIVE_INCOMPLETE'):
                    v.result()
                v.accept(pages[1])
                self.assertEqual(v.result(), fact)
                for pair in [('domain:epsilon', 'domain:delta')] + list(map(cap_accounts, lab.chain)):
                    for name, cost in zip(pair, (E, D)):
                        balances = restored.db.execute(
                            'SELECT spent,reserved FROM accounts WHERE id=?', (name,)).fetchone()
                        self.assertEqual(tuple(balances), (2*cost, 0))
                restored.seal_for_history()
                self.assertEqual(restored.historical_evidence(raw, reply).sealed_epoch, 2)
                self.assertEqual(sw.last_tls_version, 'TLSv1.3')
                self.assertEqual(rw.last_tls_version, 'TLSv1.3')


def measure():
    c, sender, receiver = route(sender_kid=b's'*32, receiver_kid=b'r'*32)
    for name in ('tenant', 'recipient', 'gateway', 'session'):
        c[name] = 'z'*64
    labels = [f'{i:02d}'+'界'*20+'xx' for i in range(64)]
    sh = dict(shape(), bucket_count=64, capacity=65535, domain='d'*128, snapshot='s'*128,
              catalog='c'*128, labels=labels, catalog_digest=r.sha(canonical(labels).encode()))
    desc = d.descriptor(c, seq=r.MAX_SEQ, operation='o'*128, issued_at=r.MAX_TIME-60,
                        expires_at=r.MAX_TIME, shape=sh)
    env = d.envelope(desc, (65535).to_bytes(8, 'big')*64, c, sender)
    ctl = d.control(desc, r.sha(env), c, sender)
    req = d.attempt('DELIVERY', env, b'q'*32, c, sender)
    terminal = d.attempt('TERMINAL', ctl, b't'*32, c, sender)
    fact = d.accepted_fact(env, r.MAX_TIME-1, c)
    ack = d.receipt(fact, req, c, receiver)
    final = r.query(c, 'FINAL', r.MAX_SEQ, b'f'*32, sender)
    receipt = r.final_receipt(fact, final, c, receiver)
    base = r.MAX_SEQ-1
    current = r.extend_prefix(b'P'*32, fact, c, r.MAX_SEQ)
    offer = r.offer(c, base, b'P'*32, r.MAX_SEQ, current, sender)
    retire = r.retire_attempt(offer, b'z'*32, c, sender)
    checkpoint = r.checkpoint(retire, c, 'RETIRE_ACK', floor=r.MAX_SEQ, high=r.MAX_SEQ,
                              root=current, key=receiver)
    if (d.parse_receipt(ack, req, c) != fact or r.parse_final_receipt(receipt, final, c) != fact
            or r.parse_checkpoint(checkpoint, retire, c)['floor'] != r.MAX_SEQ
            or d.parse_attempt(terminal, c)['body'] != ctl):
        raise AssertionError('codec round trip failed')
    frames = dict(descriptor=desc, envelope=env, control=ctl, attempt=req, terminal=terminal,
                  fact=fact, receipt=ack, final_query=final, final_reply=receipt, offer=offer,
                  retire_attempt=retire, checkpoint=checkpoint,
                  confirmation_plaintext=encode({'request': req, 'ack': ack}),
                  retirement_plaintext=encode({'request': retire, 'ack': checkpoint}))
    sizes = {k: len(v) for k, v in frames.items()}
    # Real vault overhead. The large sequence is a codec example, not a
    # claim that a recipient has accepted 2**64-1 deliveries.
    vault = recipient_vault()
    for label in ('confirmation', 'retirement'):
        key = label+'_plaintext'
        sizes[label+'_ciphertext'] = len(vault.seal(label, (), frames[key]))
    with tempfile.TemporaryDirectory() as td, closing(ReferenceWitness(Path(td)/'w')) as w:
        with closing(PQRetentionRecipient.create(Path(td)/'i', context=c, vault=vault,
                                                witness=w, clock=lambda: 100)) as inbox:
            schema = inbox._trusted_schema
            def certify(window):
                return capacity_certificate(dict(c, window=window), PQRemoteRecipient.inbox_profile,
                                            vault.key_check, schema, codec=r)
            window = certify(65535)['safe_window_upper_limit']
            cert, above = certify(window), certify(window+1)
            # Exercise the actual canonical serializer with synthetic maximum
            # ciphertext lengths. This is NOT a set of valid signed events.
            inbox.db.execute('BEGIN')
            try:
                inbox.db.execute('''UPDATE v2_recipient_meta SET profile=?,context=?,high=?,floor=?,
                    root=?,observed=?,last_offer=?''',
                    (PQRemoteRecipient.inbox_profile, encode(dict(c, window=window)),
                     b'x'*8, b'x'*8, b'x'*32, r.MAX_TIME, b'o'*(r.OFFER_LIMIT+36)))
                inbox.db.executemany('INSERT INTO v2_recipient_live VALUES(?,?,?,?)',
                    ((u64(n), format(n, '064x'), b'f'*(r.FACT_LIMIT+36), b'e'*(r.EVIDENCE_LIMIT+36))
                     for n in range(1, window+1)))
                actual = len(inbox.state_image())
            finally:
                inbox.db.rollback()
            if not (actual+1 == cert['bound_bytes'] <= cert['image_limit'] < above['bound_bytes']):
                raise AssertionError('capacity mismatch')
    return dict(unit='bytes', signed_codec_sample=sizes, remote_capacity=cert,
                one_more_bound=above['bound_bytes'], synthetic_serializer_bytes=actual,
                serializer_fixture_is_valid_event_history=False)


class BoundaryTests(unittest.TestCase):
    def test_serialized_capacity_and_preflight_on_create_and_restore(self):
        stats = measure()
        self.assertGreater(stats['signed_codec_sample']['attempt'], legacy.MAX_FRAME)
        cert = stats['remote_capacity']
        self.assertEqual(cert['window'], 769)
        c, _, _ = route(window=cert['window'])
        with tempfile.TemporaryDirectory() as td, closing(ReferenceWitness(Path(td)/'w')) as w:
            opts = dict(clock=lambda: 100, vault=recipient_vault(), witness=w)
            path = Path(td)/'bad'
            with self.assertRaisesRegex(Rejected, 'V2_RECIPIENT_CAPACITY'):
                PQRetentionRecipient.new_replica(path, context=dict(c, window=c['window']+1), **opts)
            self.assertFalse(path.exists())
            with closing(PQRetentionRecipient.create(Path(td)/'i', context=c, **opts)) as inbox:
                bound = inbox.capacity['bound_bytes']
            with patch('witnessed_ledger.MAX_IMAGE', bound-1):
                with self.assertRaisesRegex(Rejected, 'V2_RECIPIENT_CAPACITY'):
                    PQRetentionRecipient.restore_new(path, context=c, **opts)
            self.assertFalse(path.exists())
            with patch('witnessed_ledger.MAX_IMAGE', bound):
                with closing(PQRetentionRecipient.restore_new(path, context=c, **opts)) as restored:
                    self.assertEqual(restored.audit(), [])

    def test_route_role_request_and_storage_binding(self):
        c, sender, receiver = route()
        env = sample(c, sender)
        req = d.attempt('DELIVERY', env, b'q'*32, c, sender)
        fact = d.accepted_fact(env, 100, c)
        answer = d.receipt(fact, req, c, receiver)
        other = d.attempt('DELIVERY', env, b'x'*32, c, sender)
        with self.assertRaises(Rejected):
            d.parse_receipt(answer, other, c)
        for swapped in (dict(c, session='another'), dict(c, receiver_cert=b'x'*32)):
            with self.assertRaises(Rejected):
                d.parse_attempt(req, swapped)
        with self.assertRaisesRegex(Rejected, 'RETENTION_ROLE_ALIAS'):
            r.validate_context(dict(c, sender_key=c['receiver_key']))
        with self.assertRaises(Rejected):
            legacy.validate_context(c)
        with self.assertRaises(Rejected):
            r.validate_context(context()[0])
        with tempfile.TemporaryDirectory() as td, closing(ReferenceWitness(Path(td)/'w')) as w:
            opts = dict(clock=lambda: 100, vault=recipient_vault(), witness=w)
            path = Path(td)/'i'
            with self.assertRaisesRegex(Rejected, 'AUTHENTICATED_WITNESS_REQUIRED'):
                PQRemoteRecipient.new_replica(path, context=c, **opts)
            with closing(PQRetentionRecipient.create(path, context=c, **opts)) as inbox:
                before = inbox.state_image()
                for args in ((req, b'x'*32, receiver), (req, c['sender_cert'], sender),
                             (req[:-1], c['sender_cert'], receiver)):
                    with self.assertRaises(Rejected):
                        inbox.accept(*args)
                    self.assertEqual(inbox.state_image(), before)
            with self.assertRaises(Rejected):
                RetentionRecipient(path, context=context()[0], **opts)

    def test_frame_limits_before_body(self):
        a, b = socket.socketpair()
        with a, b:
            deadline = time.monotonic()+5
            for magic, size in ((b'DLV1', 10), (b'PGW2', 10), (b'WRP2', 10),
                                (b'RDQ3', 0), (b'RDQ3', 16385)):
                a.sendall(magic+struct.pack('>I', size))
                with self.assertRaises(Rejected):
                    recv_packet(b, deadline)
            with self.assertRaises(Rejected):
                send_packet(a, bytes(16385), deadline)
            send_packet(a, bytes(16384), deadline)
            self.assertEqual(recv_packet(b, deadline), bytes(16384))


if __name__ == '__main__':
    print(json.dumps(measure(), indent=2))
