"""Offline ML-DSA-65 COSE interoperability check. Requires Node.js >= 24.6.

Each runtime keeps its synthetic private keys in memory. Only public SPKI
keys, context names and signed objects cross the process boundary. Node
constructs a fixed, known-answer CBOR shape independently; this is not a
generic CBOR decoder, a business-schema test, or a second ML-DSA design.
"""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

import crypto_profiles
import pq_wire
import wire
from ledger import Rejected


NODE = r"""
const fs = require('node:fs');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const {objects, publicKeys} = JSON.parse(fs.readFileSync(0, 'utf8'));
const hex = h => Buffer.from(h, 'hex');
const cat = (...args) => Buffer.concat(args);
// Canonical CBOR, limited to these fixed known test strings and byte strings.
function str(major, bytes) {
  const n = bytes.length;
  assert(n <= 65535);
  const header = n < 24 ? [major+n] : n < 256 ? [major+24,n] : [major+25,n>>8,n&255];
  return cat(Buffer.from(header), bytes);
}
const txt = value => str(0x60, Buffer.from(value, 'utf8'));
const bin = value => str(0x40, value);
const payload = cat(hex('a2'), txt('op'), txt('interop'), txt('seq'), hex('11'));
const headers = kid => bin(cat(hex('a201383004'), bin(kid)));  // {1:-49, 4:kid}
function message(name, kid) {
  const aad = cat(hex('84'), txt('agent-action-system'), hex('02'), txt(name),
                  txt('ML-DSA-65-SHA256-CBOR-v2'));
  return cat(hex('84'), txt('Signature1'), headers(kid), bin(aad), bin(payload));
}
const prefix = kid => cat(hex('d284'), headers(kid), hex('a0'), bin(payload));
const pyKid = Buffer.from(Array.from({length:32}, (_, i) => i));
const jsKid = Buffer.from('node-ml-dsa');
const output = {node:process.version, openssl:process.versions.openssl,
                keys:{}, wires:{}, accepted:0, rejected:0};
const secret = new Map(), trusted = new Map();
for (const [role, der] of Object.entries(publicKeys)) {
  const pk = crypto.createPublicKey({key:hex(der), format:'der', type:'spki'});
  assert.equal(pk.asymmetricKeyType, 'ml-dsa-65');
  trusted.set(role, pk);
  const pair = crypto.generateKeyPairSync('ml-dsa-65');
  secret.set(role, pair.privateKey);
  output.keys[role] = pair.publicKey.export({format:'der',type:'spki'}).toString('hex');
}
for (const {name, role, raw} of objects) {
  const incoming = hex(raw);
  const sig = incoming.subarray(-3309);
  assert.equal(sig.length, 3309);
  assert(incoming.equals(cat(prefix(pyKid), bin(sig))), 'unexpected Python envelope');
  for (const target of objects) {
    const ok = crypto.verify(null, message(target.name, pyKid), trusted.get(role), sig);
    assert.equal(ok, name === target.name, 'unexpected verify result for ' + name);
    if (ok) ++output.accepted; else ++output.rejected;
  }
  const signed = crypto.sign(null, message(name, jsKid), secret.get(role));
  assert.equal(signed.length, 3309);
  output.wires[name] = cat(prefix(jsKid), bin(signed)).toString('hex');
}
process.stdout.write(JSON.stringify(output));
"""


def run():
    node = shutil.which('node')
    if not node:
        raise RuntimeError('Node with ML-DSA-65 support required; this check is not skipped')
    contexts = crypto_profiles.OBJECT_ROLES
    roles = sorted(set(contexts.values()))
    if (len(contexts), len(roles)) != (26, 7):
        raise RuntimeError('Update the R2 fixture coverage for the new registry')
    keys = {role: MLDSA65PrivateKey.generate() for role in roles}
    pubs = {role: sk.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ).hex() for role, sk in keys.items()}
    obj = {'op': 'interop', 'seq': 17}
    entries = []
    for name, role in contexts.items():
        raw = pq_wire.sign_for_role(wire.encode(obj), bytes(range(32)), keys[role], name, role=role)
        entries.append(dict(name=name, role=role, raw=raw.hex()))
    proc = subprocess.run([node, '-e', NODE], text=True, capture_output=True, timeout=120,
                          input=json.dumps(dict(objects=entries, publicKeys=pubs)))
    if proc.returncode:
        raise RuntimeError('Node interoperability error: ' + proc.stderr[-1200:])
    result = json.loads(proc.stdout)
    if set(result['keys']) != set(roles) or set(result['wires']) != set(contexts):
        raise RuntimeError('Incomplete response from Node')
    node_keys = {}
    for role, der in result['keys'].items():
        key = serialization.load_der_public_key(bytes.fromhex(der))
        if not isinstance(key, MLDSA65PublicKey):
            raise TypeError('Expected ML-DSA-65 public key')
        node_keys[role] = key.public_bytes_raw()
    accepted = rejected = 0
    for name, role in contexts.items():
        raw = bytes.fromhex(result['wires'][name])
        for target, expected_role in contexts.items():
            try:
                verified = pq_wire.verify_for_role(raw, node_keys[role], target, role=expected_role)
            except Rejected as exc:
                if target == name or str(exc) != 'INVALID_SIGNATURE':
                    raise
                rejected += 1
            else:
                if target != name or verified != (b'node-ml-dsa', obj):
                    raise RuntimeError('Wrong context, kid or value for ' + name)
                accepted += 1
    if (accepted, rejected, result['accepted'], result['rejected']) != (26, 650, 26, 650):
        raise RuntimeError('Incomplete directional coverage')
    files = [Path(path) for path in (__file__, pq_wire.__file__, wire.__file__, crypto_profiles.__file__)]
    return dict(passed=True, scheme='ML-DSA-65', contexts=len(contexts), roles=len(roles),
                python_to_node=dict(accepted=result['accepted'], rejected=result['rejected']),
                node_to_python=dict(accepted=accepted, rejected=rejected),
                node=result['node'], node_openssl=result['openssl'], python=sys.version.split()[0],
                cryptography=cryptography.__version__, python_openssl=backend.openssl_version_text(),
                source_sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
                scope='Independent fixture encoding; both libraries use OpenSSL. '
                      'Fixed CBOR payload only; no authorization or transport claim.')


if __name__ == '__main__':
    print(json.dumps(run(), indent=2))
