"""PGW2 live authorization, recovery and capacity. Synthetic data only."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

P = Path(__file__).resolve().parents[1] / 'outputs/agent-cryptography-design-20261025/prototype'
sys.path.insert(0, str(P))
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

import pq_gateway as pg
import pq_wire as pq
import public_gateway as v1
import wire
from contribution_scenario import USERS, RECORDS
from crypto_profiles import PQ_CANDIDATE, V1, require_profile
from delivery_transport import public
from delegated_ledger import cap_accounts
from dp_ledger import EPSILON_COST as E, DELTA_COST as D, PROFILE as ACCOUNTANT
from histogram_ledger import COUNT, HISTOGRAM, CODEC
from ledger import Rejected
from mixed_delegated_ledger import PROFILE, COUNT_CODEC, parse_mixed_credential
from profiled_gateway import ProfiledGatewayLedger
from test_encrypted_mixed_ledger import vault
from test_mixed_delegated_ledger import chain_fixture, tick, finish
from test_public_gateway import PEER, SERVER_CERT, SERVER_KID, SERVER_KEY, make_request
from test_retention_sender import context
from wire import encode, decode
from witnessed_ledger import ReferenceWitness, MAX_IMAGE


def digest(raw):
    return hashlib.sha256(raw).digest()


class Lab:
    def __init__(self, root, depth=3, cap=3, peer=PEER, pin=SERVER_CERT, remote=None,
                 ledger_type=None, delivery_context=None):
        if not 1 <= depth <= 8:
            raise ValueError('expected 1..8 credentials')
        self.path, self.peer = root/'db', peer
        self.server = MLDSA65PrivateKey.generate()
        self.w = ReferenceWitness(root/'w') if remote is None else remote
        ledger = pg.PQGatewayLedger if remote is None else pg.TLSPQGatewayLedger
        self.now = 100
        self.opts = dict(clock=lambda: self.now, vault=vault(), witness=self.w,
                         crypto_profile=PQ_CANDIDATE.profile_id)
        self.g = g = (ledger_type or ledger).create(self.path, **self.opts)
        g.provision_domain('t', 'domain', 3, 4*E, 4*D)
        g.authorize_root('t', 'domain', 'root', 'manager', 'reader', expires_at=1000)
        g.install_catalog('t', 'domain', 'cat', ['one', 'two', 'three', 'four'])
        g.bind_contribution_domain('t', 'domain', b'L'*32, USERS)
        g.ingest_pair('t', 'domain', 'batch', 'cat', 'count', 'hist', RECORDS)
        actors = ['authority', 'manager'] + ['agent'+str(i) for i in range(depth-2)]
        if depth > 1:
            actors.append('leaf')
        self.actor = actors[-1]
        self.keys = {a: MLDSA65PrivateKey.generate() for a in actors}
        for name, key in self.keys.items():
            g.install_key('t', name.encode(), name, 'root' if name == 'authority' else 'instance',
                          public(key))
        g.bind_root_authority('t', 'root', b'authority')
        route = context()[0] if delivery_context is None else delivery_context
        g.bind_root_delivery('t', 'root', g.register_context(route))
        g.configure_gateway(SERVER_KID, public(self.server), pin)
        g.enroll_public('t', self.actor.encode(), 'domain', peer,
                        ['challenge', 'submit', 'poll', 'final', 'cancel'])
        # Reuse the business policy fixture only; all wire objects are new.
        grant = parse_mixed_credential(chain_fixture(g, root_cap=cap)[0])
        self.chain = []
        for i, (issuer, subject) in enumerate(zip(actors, actors[1:])):
            c = dict(grant, kind='delegation' if i else 'grant', depth=i, max_depth=depth-1,
                     id='sub'+str(i) if i else 'root', issuer=issuer, issuer_kid=issuer.encode(),
                     subject=subject, subject_kid=subject.encode(),
                     parent_digest=digest(self.chain[-1]) if i else b'')
            self.chain.append(pq.sign_for_role(encode(c), issuer.encode(), self.keys[issuer],
                                               g.chain_object_type(i), role='instance' if i else 'root'))

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.g.close()
        if isinstance(self.w, ReferenceWitness):
            self.w.close()

    def obj(self, method, payload, rid):
        return dict(profile=pg.PROFILE, deployment=self.g.vault.deployment_id, tenant='t',
                    domain='domain', kid=self.actor.encode(), actor=self.actor,
                    request_id=rid.to_bytes(16, 'big'), issued_at=self.now, expires_at=self.now+60,
                    method=method, payload=payload)

    def raw(self, method, payload, rid):
        return pg.request(self.obj(method, payload, rid), self.keys[self.actor])

    def parse(self, reply, raw):
        return pg.response(reply, raw, public(self.server), SERVER_KID, self.g.vault.deployment_id)

    def send(self, raw):
        return self.g.handle_public(raw, self.peer, self.server)

    def call(self, method, payload, rid):
        raw = self.raw(method, payload, rid)
        return self.parse(self.send(raw), raw)

    def challenge(self, rid):
        return self.call('CHALLENGE', {}, rid)['body']

    def payload(self, challenge, oid='a', hist=False, ref=False):
        kid = self.actor.encode()
        obj = dict(profile=PROFILE, tenant='t', operation=oid, root='root', actor=self.actor,
                   kid=kid, domain='domain', snapshot='hist' if hist else 'count', recipient='reader',
                   mechanism=HISTOGRAM if hist else COUNT, accountant=ACCOUNTANT, epsilon_max=E,
                   delta_max=D, not_before=0, deadline=900, leaf_digest=digest(self.chain[-1]),
                   operation_kind='histogram' if hist else 'count', capacity=3, k=40,
                   codec=CODEC if hist else COUNT_CODEC)
        if hist:
            cat = self.g.catalog('t', 'domain', 'cat')
            obj.update(catalog='cat', catalog_digest=bytes.fromhex(cat['digest']), bucket_count=4)
        action = encode(obj)
        p = dict(profile=PROFILE, action_digest=digest(action), proof_id=os.urandom(16), **challenge)
        proof = pq.sign_for_role(encode(p), kid, self.keys[self.actor], 'MixedActionProof',
                                 role='instance')
        entries = dict(chain_refs=list(map(digest, self.chain))) if ref else dict(chain=self.chain)
        return dict(action=action, proof=proof, **entries)

    def image_size(self):
        self.g.check_current_state()
        image = self.g.state_image()
        if self.g.audit() or self.w.head(self.g.namespace, include_image=True)['image'] != image:
            raise AssertionError('non-authoritative or inconsistent snapshot')
        return len(image)


def _run(depth, hist, use_ref):
    with tempfile.TemporaryDirectory() as td, Lab(Path(td), depth) as lab:
        out = dict(credentials=depth, operation='histogram' if hist else 'count',
                   initial_image=lab.image_size(), credential_bytes=list(map(len, lab.chain)))
        for mode, rid, oid in [('inline', 1, 'a'), ('ref', 3, 'b')]:
            challenge = lab.raw('CHALLENGE', {}, rid)
            token = lab.send(challenge)
            payload = lab.payload(lab.parse(token, challenge)['body'], oid, hist, use_ref and mode == 'ref')
            raw = lab.raw('SUBMIT', payload, rid+1)
            before = lab.image_size()
            reply = lab.send(raw)
            if lab.parse(reply, raw)['status'] != 'RECORDED' or lab.g.stored_chain('t', oid) != lab.chain:
                raise AssertionError('admission or persistence mismatch')
            after = lab.image_size()
            if lab.send(raw) != reply or lab.image_size() != after:
                raise AssertionError('unstable byte retry')
            label = mode if mode == 'inline' or use_ref else 'warm_inline'
            out[label] = dict(challenge_request=len(challenge), challenge_response=len(token),
                             action=len(payload['action']), proof=len(payload['proof']),
                             submit=len(raw), response=len(reply), before_submit=before,
                             after_submit=after, image_growth=after-before)
        return out


def measure(depth, hist=False):
    case = _run(depth, hist, True)
    control = _run(depth, hist, False)
    if (case['inline'] != control['inline'] or
            case['ref']['before_submit'] != control['warm_inline']['before_submit']):
        raise AssertionError('mismatched initial workloads')
    case['warm_inline'] = control['warm_inline']
    return case


class AdmissionTests(unittest.TestCase):
    def lab(self, **opts):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        lab = Lab(Path(td.name), **opts)
        self.addCleanup(lab.__exit__)
        return lab

    def balances(self, lab, spent, reserved):
        accounts = [('domain:epsilon', E), ('domain:delta', D)]
        for raw in lab.chain:
            accounts.extend(zip(cap_accounts(raw), (E, D)))
        for name, unit in accounts:
            row = lab.g.db.execute('SELECT spent,reserved FROM accounts WHERE id=?', (name,)).fetchone()
            self.assertEqual(tuple(row), (spent*unit, reserved*unit), name)

    def test_mixed_charge_and_fresh_proof_retry(self):
        l = self.lab(depth=8)
        p = l.payload(l.challenge(1))
        raw = l.raw('SUBMIT', p, 2)
        reply = l.send(raw)
        self.assertEqual(l.parse(reply, raw)['status'], 'RECORDED')
        self.assertEqual(l.send(raw), reply)
        self.assertEqual(l.call('SUBMIT', p, 3)['status'], 'REJECTED')
        self.assertEqual(l.call('POLL', {'operation': 'a'}, 2)['sequence'], 0)
        retry = l.call('SUBMIT', l.payload(l.challenge(4), ref=True), 5)
        self.assertEqual(retry['body'], l.parse(reply, raw)['body'])
        h = l.call('SUBMIT', l.payload(l.challenge(6), 'h', True, True), 7)
        self.assertEqual(h['status'], 'RECORDED')
        self.balances(l, 0, 2)
        finish(l.g)
        self.balances(l, 2, 0)
        self.assertEqual(l.g.audit(), [])
        self.assertEqual(l.g.db.execute('SELECT count(*) FROM operations').fetchone()[0], 2)

    def test_one_grant_cannot_refresh_spent_cap(self):
        l = self.lab(depth=1, cap=1)
        self.assertEqual(l.call('SUBMIT', l.payload(l.challenge(1)), 2)['status'], 'RECORDED')
        finish(l.g)
        p = l.payload(l.challenge(3), 'h', True, True)
        self.assertEqual(l.call('SUBMIT', p, 4)['status'], 'REJECTED')
        self.balances(l, 1, 0)
        self.assertEqual(l.g.audit(), [])

    def test_references_are_ordered_local_and_revocable(self):
        l = self.lab()
        ch = l.challenge(1)
        p = l.payload(ch, ref=True)
        self.assertEqual(l.call('SUBMIT', p, 2)['status'], 'REJECTED')
        self.assertEqual(l.g.db.execute('SELECT count(*) FROM credentials').fetchone()[0], 0)
        self.assertEqual(l.call('SUBMIT', l.payload(ch), 3)['status'], 'RECORDED')
        p = l.payload(l.challenge(4), 'b', ref=True)
        refs = p['chain_refs']
        for rid, wrong in enumerate((refs[::-1], refs[:-1], [bytes(32)]+refs[1:]), 5):
            self.assertEqual(l.call('SUBMIT', dict(p, chain_refs=wrong), rid)['status'], 'REJECTED')
        self.assertEqual(l.call('SUBMIT', p, 8)['status'], 'RECORDED')
        l.g.revoke_credential('t', 'sub1', root_id='root', kind='delegation', issuer_kid=b'manager')
        self.assertEqual(l.call('SUBMIT', l.payload(l.challenge(9), 'c', ref=True), 10)['status'], 'REJECTED')
        self.assertEqual(l.g.stored_chain('t', 'b'), l.chain)
        self.assertEqual(l.g.audit(), [])
        self.balances(l, 0, 2)

    def test_bad_authenticated_inputs_have_no_authority_or_charge(self):
        l = self.lab()
        p = l.payload(l.challenge(1))
        def bad(x):
            return x[:-1]+bytes([x[-1] ^ 1])
        invalid = [dict(p, chain_refs=[]), dict(p, chain=[]), dict(p, chain=l.chain*3),
                   dict(p, action=bytes(4097)), dict(p, proof=bytes(4609)),
                   dict(p, proof=bad(p['proof'])), dict(p, chain=[bad(l.chain[0])]+l.chain[1:]),
                   dict(p, chain=[bytes(6145)]), dict(p, proof=make_request('CHALLENGE', {}, 1))]
        for refs in ([bytes(31)], [bytes(32)]*2, [], [bytes([i])*32 for i in range(9)]):
            invalid.append(dict(action=p['action'], proof=p['proof'], chain_refs=refs))
        for rid, payload in enumerate(invalid, 2):
            req = l.obj('SUBMIT', payload, rid)
            raw = pq.sign_for_role(encode(req), req['kid'], l.keys[l.actor], pg.REQUEST_TYPE,
                                   role='principal')
            res = l.parse(l.send(raw), raw)
            self.assertEqual((res['status'], res['sequence']), ('REJECTED', rid))
        for table in ('operations', 'used_proofs', 'credentials'):
            self.assertEqual(l.g.db.execute('SELECT count(*) FROM '+table).fetchone()[0], 0)
        self.assertEqual(l.call('SUBMIT', p, 99)['status'], 'RECORDED')
        self.assertEqual(l.g.audit(), [])

    def test_witness_cut_recovery_and_history_preserve_originals(self):
        l = self.lab()
        raw = l.raw('SUBMIT', l.payload(l.challenge(1)), 2)

        def cut(point):
            if point == 'after_witness_accept':
                raise RuntimeError('cut')

        with patch.object(l.g, 'witness_fault', cut), self.assertRaisesRegex(RuntimeError, 'cut'):
            l.send(raw)
        with self.assertRaisesRegex(Rejected, 'WITNESS_RECOVERY_REQUIRED'):
            l.send(raw)
        l.g.recover_from_witness()
        reply = l.g.db.execute('SELECT response FROM gw_requests WHERE seq=2').fetchone()[0]
        with patch.object(l.g, '_reply', side_effect=AssertionError('retry must not sign')):
            self.assertEqual(l.send(raw), reply)
        tick(l.g)
        self.assertEqual(l.call('CONTROL', dict(kind='cancel', operation='a'), 3)['status'], 'CONTROL_RECORDED')
        finish(l.g)
        self.balances(l, 1, 0)
        l.g.seal_for_history()
        restored = pg.PQGatewayLedger.restore_new(l.path.parent/'restored', **l.opts)
        self.addCleanup(restored.close)
        self.assertEqual(restored.historical_evidence(raw, reply).request_sha256, digest(raw))
        with self.assertRaisesRegex(Rejected, 'CRYPTO_HISTORY_ONLY'):
            restored.handle_public(raw, l.peer, l.server)
        self.assertEqual(restored.state_image(), l.g.state_image())

    def test_ledger_and_request_profiles_do_not_negotiate(self):
        l = self.lab()
        with self.assertRaises(Rejected):
            require_profile(PQ_CANDIDATE.profile_id)
        with self.assertRaises(Rejected):
            pg.PQGatewayLedger(l.path, **dict(l.opts, crypto_profile=V1.profile_id))
        with self.assertRaises(Rejected):
            ProfiledGatewayLedger(l.path, **dict(l.opts, crypto_profile=V1.profile_id))
        with self.assertRaises(Rejected):
            l.g.install_key('t', b'other', 'other', 'instance', public(SERVER_KEY))
        v2 = l.raw('CHALLENGE', {}, 1)
        with self.assertRaises(Rejected):
            v1.parse_request(v2)
        wrong = dict(l.obj('CHALLENGE', {}, 1), profile=v1.PROFILE)
        signed = pq.sign_for_role(encode(wrong), wrong['kid'], l.keys[l.actor],
                                  pg.REQUEST_TYPE, role='principal')
        for raw in (make_request('CHALLENGE', {}, 1), signed, v2[:-1], v2+b'x'):
            res = l.parse(l.send(raw), raw)
            self.assertEqual((res['status'], res['sequence']), ('REJECTED', 0))
        res = l.parse(l.g.handle_public(v2, bytes(32), l.server), v2)
        self.assertEqual(res['sequence'], 0)
        self.assertEqual(l.g.db.execute('SELECT count(*) FROM gw_requests').fetchone()[0], 0)
        reply = l.send(v2)
        self.assertEqual(l.parse(reply, v2)['status'], 'CHALLENGE')
        with self.assertRaises(Rejected):
            l.parse(reply, signed)

    def test_ref_resolution_error_is_not_a_business_denial(self):
        l = self.lab()
        l.call('SUBMIT', l.payload(l.challenge(1)), 2)
        p = l.payload(l.challenge(3), 'b', ref=True)
        raw = l.raw('SUBMIT', p, 4)
        before = l.g.state_image()
        original = l.g._validated_payload

        def failed_lookup(obj):
            # Inject a store fault after the transaction guard, before lookup.
            l.g.db.execute("UPDATE credentials SET wire=x'00' WHERE id='root'")
            return original(obj)

        with patch.object(l.g, '_validated_payload', side_effect=failed_lookup):
            with self.assertRaisesRegex(Rejected, 'CREDENTIAL_STORAGE_BINDING'):
                l.send(raw)
        self.assertEqual(l.g.state_image(), before)
        self.assertEqual(l.parse(l.send(raw), raw)['status'], 'RECORDED')


class WireTests(unittest.TestCase):
    def test_rfc9964_figure7_public_cose_example(self):
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
        path = Path(__file__).parent/'vectors/rfc9964-figure7-public.json'
        vector = json.loads(path.read_text())
        raw = bytes.fromhex(vector['sign1'])
        self.assertEqual(raw[:1], b'\xd2')
        protected, headers, payload, signature = decode(raw[1:])
        self.assertEqual(headers, {})
        self.assertEqual(decode(protected)[1], PQ_CANDIDATE.cose_alg)
        message = encode(['Signature1', protected, b'', payload])
        self.assertEqual(message, bytes.fromhex(vector['raw_to_be_signed']))
        public_key = bytes.fromhex(vector['raw_public_key'])
        MLDSA65PublicKey.from_public_bytes(public_key).verify(signature, message, context=b'')
        # The RFC uses empty external AAD and an unencoded text payload.
        # This valid generic example is not an AgentSec grant.
        with self.assertRaises(Rejected):
            pq.verify_for_role(raw, public_key, 'MixedGrant', role='root')

    def test_exact_size_and_strict_headers(self):
        key = MLDSA65PrivateKey.generate()
        kid = bytes(32)
        payload = encode(bytes(62174))
        raw = pq.sign_for_role(payload, kid, key, 'MixedGrant', role='root')
        self.assertEqual(len(raw), 65536)
        self.assertEqual(pq.verify_for_role(raw, public(key), 'MixedGrant', role='root'),
                         (kid, bytes(62174)))
        with self.assertRaises(Rejected):
            pq.sign_for_role(encode(bytes(62175)), kid, key, 'MixedGrant', role='root')
        with self.assertRaises(Rejected):
            pq.sign_for_role(encode({}), kid, SERVER_KEY, 'MixedGrant', role='root')
        with self.assertRaises(Rejected):
            pq.verify_for_role(raw, public(key), 'MixedGrant', role='instance')
        with self.assertRaises(Rejected):
            wire.inspect_sign1(raw)
        small = pq.sign_for_role(encode({}), kid, key, 'MixedGrant', role='root')
        h, _, p, s = decode(small[1:])
        for parts in ([h, {4: kid}, p, s], [h, {}, p, s[:-1]], [h, {}, p, s+b'x'],
                      [encode({1: -19, 4: kid}), {}, p, s],
                      [encode({1: -49, 4: kid, 9: 0}), {}, p, s]):
            with self.assertRaises(Rejected):
                pq.inspect_sign1(b'\xd2'+encode(parts))
        for version, suite, ctx in ((1, PQ_CANDIDATE.suite, b''), (2, V1.suite, b''),
                                    (2, PQ_CANDIDATE.suite, b'ctx')):
            aad = encode(['agent-action-system', version, 'MixedGrant', suite])
            sig = key.sign(encode(['Signature1', h, aad, p]), context=ctx)
            frame = b'\xd2'+encode([h, {}, p, sig])
            with self.assertRaisesRegex(Rejected, 'INVALID_SIGNATURE'):
                pq.verify_for_role(frame, public(key), 'MixedGrant', role='root')



class LifecycleTests(unittest.TestCase):
    def test_remote_witness_restore_ref_delivery_and_seal(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from test_witness_transport import certificates
        from witness_transport import (TLSWitnessClient, WitnessTLSService,
                                       certificate_fingerprint, trusted_register_peer)
        from test_retention_recipient import recipient_vault
        from retention_recipient import RetentionRecipient
        import retention_wire as r
        import retention_delivery as delivery

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            certs, wk = certificates(root), Ed25519PrivateKey.generate()
            trusted_register_peer(root/'w', vault().deployment_id.hex(),
                                  certificate_fingerprint(certs['admin'][0]), 'admin')
            with WitnessTLSService(root/'w', cafile=certs['ca'], certfile=certs['server'][0],
                                   keyfile=certs['server'][1], signing_key=wk) as service:
                client = TLSWitnessClient(port=service.port, cafile=certs['ca'],
                                          certfile=certs['admin'][0], keyfile=certs['admin'][1],
                                          witness_public_key=public(wk))
                with Lab(root, remote=client) as lab:
                    self.assertEqual(lab.call('SUBMIT', lab.payload(lab.challenge(1)), 2)['status'],
                                     'RECORDED')
                    raw = lab.raw('SUBMIT', lab.payload(lab.challenge(3), 'b', True, True), 4)
                    reply = lab.send(raw)
                    self.assertEqual(lab.parse(reply, raw)['status'], 'RECORDED')
                    lab.image_size()
                    opts = lab.opts
                g = pg.TLSPQGatewayLedger.restore_new(root/'restored', **opts)
                ctx, sender, receiver = context()
                rw = ReferenceWitness(root/'rw')
                try:
                    inbox = RetentionRecipient.create(root/'inbox', context=ctx, vault=recipient_vault(),
                                                      clock=lambda: 100, witness=rw)
                    try:
                        finish(g)
                        decisions = g.decisions_internal('t', 'domain')
                        self.assertEqual(len(decisions), 2)
                        for i, row in enumerate(decisions):
                            did = row['delivery_id']
                            envelope = g.prepare_envelope('t', did, sender)
                            attempt = delivery.attempt('DELIVERY', envelope, bytes([i])*32, ctx, sender)
                            ack = inbox.accept(attempt, ctx['sender_cert'], receiver)
                            g.confirm('t', did, attempt, ack)
                        route = r.context_hash(ctx)
                        offer = g.prepare_retirement(route, 2, sender)
                        retire = r.retire_attempt(offer, b'z'*32, ctx, sender)
                        done = inbox.accept(retire, ctx['sender_cert'], receiver)
                        with self.assertRaisesRegex(Rejected, 'CRYPTO_DRAIN_REQUIRED'):
                            g.seal_for_history()
                        g.confirm_retirement(route, retire, done)
                        for method, payload, rid in [('POLL', {'operation': 'b'}, 5),
                                                     ('FINAL', {'cursor': 0, 'limit': 2}, 6)]:
                            query = lab.raw(method, payload, rid)
                            result = lab.parse(g.handle_public(query, lab.peer, lab.server), query)
                            self.assertEqual(result['status'], method)
                        self.assertEqual(result['body']['cursor'], 2)
                        g.seal_for_history()
                        self.assertEqual(g.historical_evidence(raw, reply).sealed_epoch, 2)
                        self.assertEqual(client.last_tls_version, 'TLSv1.3')
                    finally:
                        inbox.close()
                finally:
                    rw.close()
                    g.close()


if __name__ == '__main__':
    print(json.dumps(dict(unit='bytes', witness_limit=MAX_IMAGE,
                          cases=[measure(n, h) for n in (1, 2, 3, 8) for h in (False, True)]), indent=2))
