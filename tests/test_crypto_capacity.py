"""Measure real v1 SUBMITs. Candidate numbers count signature octets only."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

P = Path(__file__).resolve().parents[1] / 'outputs/agent-cryptography-design-20261025/prototype'
sys.path.insert(0, str(P))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from crypto_profiles import PQ_CANDIDATE, V1
from mixed_delegated_ledger import parse_mixed_credential
from profiled_gateway import ProfiledGatewayLedger
from public_gateway import MAX_FRAME
from test_encrypted_mixed_ledger import vault
from test_mixed_delegated_ledger import KEYS, chain_fixture, packet
from test_public_gateway import configure, make_request, parse_reply, PEER, SERVER_KEY
from test_witness_transport import public
from wire import encode, sign_for_role
from witnessed_ledger import ReferenceWitness


def measure(depth):
    """Use ordinary gateway authorization on one fresh synthetic domain per case."""
    if not 2 <= depth <= 8:
        raise ValueError('fixture expects a root and at least one delegation')
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        w = ReferenceWitness(root/'w')
        try:
            g = ProfiledGatewayLedger.create(root/'db', crypto_profile=V1.profile_id,
                                             clock=lambda: 100, vault=vault(), witness=w)
            try:
                configure(g)
                keys = dict(KEYS)
                actors = ['authority', 'manager']
                for i in range(depth - 2):
                    name = 'agent' + str(i)
                    keys[name] = Ed25519PrivateKey.generate()
                    g.install_key('t', name.encode(), name, 'instance', public(keys[name]))
                    actors.append(name)
                actors.append('leaf')
                grant = parse_mixed_credential(chain_fixture(g)[0])
                chain = []
                for index, (issuer, subject) in enumerate(zip(actors, actors[1:])):
                    obj = dict(grant, kind='delegation' if index else 'grant',
                               id='sub' + str(index) if index else 'root', depth=index,
                               max_depth=depth-1, issuer=issuer, issuer_kid=issuer.encode(),
                               subject=subject, subject_kid=subject.encode(),
                               parent_digest=hashlib.sha256(chain[-1]).digest() if index else b'')
                    chain.append(sign_for_role(encode(obj), issuer.encode(), keys[issuer],
                                               g.chain_object_type(index),
                                               role='instance' if index else 'root'))
                req = make_request('CHALLENGE', {}, 1)
                challenge = parse_reply(g.handle_public(req, PEER, SERVER_KEY), req)['body']
                with patch.object(g, 'issue_challenge', return_value=challenge):
                    action, proof = packet(g, chain, 'a', False)
                raw = make_request('SUBMIT', dict(action=action, proof=proof, chain=chain), 2)
                reply = parse_reply(g.handle_public(raw, PEER, SERVER_KEY), raw)
                if reply['status'] != 'RECORDED' or g.audit():
                    raise AssertionError('measurement requires a committed and audited v1 SUBMIT')
                return dict(credentials=len(chain), signatures=len(chain)+2, v1_bytes=len(raw),
                            v1_frame_limit=MAX_FRAME,
                            candidate_signatures_only=(len(chain)+2)*PQ_CANDIDATE.signature_bytes)
            finally:
                g.close()
        finally:
            w.close()


class CapacityTests(unittest.TestCase):
    def test_candidate_needs_a_new_frame_contract_even_before_payload(self):
        for depth in (2, 3, 8):
            row = measure(depth)
            self.assertLessEqual(row['v1_bytes'], MAX_FRAME)
            self.assertGreater(row['candidate_signatures_only'], MAX_FRAME)


if __name__ == '__main__':
    print(json.dumps([measure(depth) for depth in (2, 3, 8)], indent=2))
