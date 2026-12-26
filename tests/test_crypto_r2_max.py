"""A full PGW2 chain at the individual credential limit, with real signatures."""
from pathlib import Path
import tempfile
import unittest

from test_crypto_r2 import Lab, digest
from ledger import Rejected
import pq_gateway as pg
import pq_wire as pq
from wire import encode


def full_chain(lab):
    """Use real policy entries and identifiers, never padding or trailing bytes."""
    claims = [pg.parse_credential(raw) for raw in lab.chain]
    # One existing catalog becomes 24 (one extra CBOR map header byte).
    # Each added entry costs 2 + name length + 2 + 32 octets.
    baseline = max(map(len, lab.chain))
    width, remainder = divmod(6144 - baseline - 1, 23)
    catalogs = {}
    for i in range(23):
        name = f'catalog{i:02d}'.ljust(width + (i < remainder) - 36, 'x')
        catalogs[name] = digest(name.encode())

    chain = []
    for i, obj in enumerate(claims):
        obj['policy']['catalogs'].update(catalogs)
        # The root's id is pinned. Give it one additional snapshot that
        # is removed at the first delegation; descendants may narrow scope.
        gap = baseline - len(lab.chain[i])
        if i == 0:
            obj['policy']['snapshots'].append('s' * (gap - 2))
        else:
            obj['parent_digest'] = digest(chain[-1])
            obj['id'] += 'x' * gap
        chain.append(pq.sign_for_role(encode(obj), obj['issuer_kid'], lab.keys[obj['issuer']],
                                      lab.g.chain_object_type(i), role='instance' if i else 'root'))
    return chain


class FullCredentialTests(unittest.TestCase):
    def test_eight_full_credentials_and_one_byte_over(self):
        with tempfile.TemporaryDirectory() as td, Lab(Path(td), depth=8) as lab:
            accepted = full_chain(lab)
            self.assertEqual(list(map(len, accepted)), [6144] * 8)
            leaf = pg.parse_credential(accepted[-1])
            leaf['id'] += 'x'
            excessive = accepted[:-1] + [pq.sign_for_role(
                encode(leaf), leaf['issuer_kid'], lab.keys[leaf['issuer']],
                lab.g.chain_object_type(7), role='instance')]
            self.assertEqual(list(map(len, excessive)), [6144] * 7 + [6145])
            challenge = lab.challenge(1)

            # Rebind the action and proof to the oversized, freshly signed leaf.
            lab.chain = excessive
            payload = lab.payload(challenge)
            with self.assertRaisesRegex(Rejected, 'GW_PAYLOAD'):
                lab.raw('SUBMIT', payload, 2)
            # Exercise receiver-side enforcement separately from the client.
            obj = lab.obj('SUBMIT', payload, 2)
            raw = pq.sign_for_role(encode(obj), obj['kid'], lab.keys[lab.actor],
                                   pg.REQUEST_TYPE, role='principal')
            self.assertLess(len(raw), pg.REQUEST_LIMIT)
            self.assertEqual(lab.parse(lab.send(raw), raw)['status'], 'REJECTED')
            self.assertEqual(lab.g.stored_chain('t', 'a'), [])

            # The refusal did not consume the challenge or reserve the operation.
            lab.chain = accepted
            raw = lab.raw('SUBMIT', lab.payload(challenge), 3)
            self.assertLess(len(raw), pg.REQUEST_LIMIT)
            reply = lab.send(raw)
            self.assertEqual(lab.parse(reply, raw)['status'], 'RECORDED')
            self.assertEqual(lab.g.stored_chain('t', 'a'), accepted)
            size = lab.image_size()
            self.assertEqual(lab.send(raw), reply)
            self.assertEqual(lab.image_size(), size)
