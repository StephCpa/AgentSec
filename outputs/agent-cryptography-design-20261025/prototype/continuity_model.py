"""R3.1 bounded offline refinement model. NO production migration or ingress.

One pre-authorized population/tenant, one authority, one manager, one agent.
Two sibling delegations share an issuer/actor but have distinct logical caps.
The trusted controller supplies both manifests. No name-based auto-linking.
"""
from collections import Counter, deque
from dataclasses import dataclass
import hashlib
import json
from typing import NamedTuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

import pq_wire
import wire
from crypto_profiles import PQ_CANDIDATE, V1
from delivery_transport import public
from dp_ledger import EPSILON_COST as E, DELTA_COST as D, PROFILE as ACCOUNTANT
from ledger import Rejected
from mixed_delegated_ledger import CHAIN_PROFILE, COUNT, validate_mixed_credential

OLD, NEW = V1.profile_id, PQ_CANDIDATE.profile_id
PROFILES = (OLD, NEW)
# The controller declares the lineage, not the key id, issuer or policy hash.
NODES = ('root', 'first', 'second')
ACTORS = ('authority', 'manager', 'agent')
# Domain, root and both child accounts. One unit means the exact pair (E, D).
CAPS = (3, 2, 1, 2)


def sha(data):
    return hashlib.sha256(data).digest()


@dataclass(frozen=True)
class Manifest:
    profile: str
    # Positions are trusted: authority, manager, agent; root, first, second.
    pins: tuple
    credentials: tuple


def claims(node, kids, parent):
    """Exact approved template. No unconstrained fields in the projection."""
    root = node == 'root'
    i = 0 if root else 1
    cap = CAPS[1 + NODES.index(node)]
    policy = dict(domain='d', snapshots=['snap'], recipients=['reader'],
                  mechanisms=[COUNT], operations=['count'], accountant=ACCOUNTANT,
                  accounts={'epsilon': 'd:epsilon', 'delta': 'd:delta'}, catalogs={})
    return dict(profile=CHAIN_PROFILE, tenant='t', root='root', id=node,
                kind='grant' if root else 'delegation', depth=i, max_depth=1,
                not_before=0, expires_at=900, policy=policy,
                epsilon_cap=cap*E, delta_cap=cap*D,
                issuer=ACTORS[i], subject=ACTORS[i+1],
                issuer_kid=kids[i], subject_kid=kids[i+1],
                parent_digest=b'' if root else sha(parent))


def fixture(profile):
    """Synthetic trusted issuer. Return private keys only to the local test."""
    if profile not in PROFILES:
        raise Rejected('PROFILE')
    codec, key_type = ((wire, Ed25519PrivateKey) if profile == OLD
                       else (pq_wire, MLDSA65PrivateKey))
    keys = tuple(key_type.generate() for _ in ACTORS)
    kids = tuple(('k%d-' % PROFILES.index(profile) + actor).encode() for actor in ACTORS)
    pins = tuple((kid, public(k)) for kid, k in zip(kids, keys))
    raws = []
    for i, name in enumerate(NODES):
        issuer = int(i != 0)
        obj = claims(name, kids, raws[0] if i else None)
        raws.append(codec.sign_for_role(wire.encode(obj), kids[issuer], keys[issuer],
                                        'MixedDelegation' if i else 'MixedGrant',
                                        role='instance' if i else 'root'))
    return Manifest(profile, pins, tuple(raws)), keys


def validate(manifest, profile):
    if manifest.profile != profile or len(manifest.pins) != 3 or len(manifest.credentials) != 3:
        raise Rejected('MANIFEST_SHAPE')
    codec = wire if profile == OLD else pq_wire
    pins = manifest.pins
    if any(not codec.SIGNATURE_PROFILE.valid_key(k, pk) for k, pk in pins):
        raise Rejected('PIN')
    kids = tuple(k for k, pk in pins)
    if len(set(kids)) != 3 or len({pk for k, pk in pins}) != 3:
        raise Rejected('PIN_ALIAS')
    root = manifest.credentials[0]
    for i, (name, raw) in enumerate(zip(NODES, manifest.credentials)):
        kid, pk = pins[int(i != 0)]
        actual, obj = codec.verify_for_role(raw, pk, 'MixedDelegation' if i else 'MixedGrant',
                                             role='instance' if i else 'root')
        validate_mixed_credential(obj)
        if actual != kid or obj != claims(name, kids, root):
            raise Rejected('LINEAGE_MISMATCH')
    return tuple(sha(raw) for raw in manifest.credentials)


class Registry:
    """One-shot trusted setup. Scope and aliases are fixed for this model run."""
    def __init__(self, old, new):
        rows = (validate(old, OLD), validate(new, NEW))
        if len({d for row in rows for d in row}) != 6:
            raise Rejected('OVERLAPPING_EVIDENCE')
        self._rows = rows

    def resolve(self, profile, chain):
        # Admission authentication and current principal status are external.
        if (profile not in PROFILES or len(chain) != 2
                or any(type(raw) is not bytes for raw in chain)):
            raise Rejected('NOT_APPROVED')
        root, first, second = self._rows[PROFILES.index(profile)]
        child = sha(chain[1])
        if sha(chain[0]) != root or child not in (first, second):
            raise Rejected('NOT_APPROVED')
        return 'first' if child == first else 'second'


# Fixed business requests. Replay of an ID under another child is a conflict.
# Plan A stresses the first child's cap. Plan B stresses the shared root cap.
# Expand the two assignments separately to expose both the child and root cap.
PHASES = ((OLD,), (OLD, NEW), (NEW,))
HELD = ('RESERVED', 'STARTED', 'RECOVERED')
SPENT = ('COMMITTED', 'BURNED')
RUNNING = ('STARTED', 'RECOVERED')


class State(NamedTuple):
    phase: int = 0
    tombstones: int = 0
    # None or (origin profile, disposition). Slot is the stable operation ID.
    jobs: tuple = (None, None, None)
    held: tuple = (0, 0, 0, 0)
    spent: tuple = (0, 0, 0, 0)


def path(child):
    return (0, 1, NODES.index(child)+1)


def live(state, child):
    return not state.tombstones & (1 | (1 << NODES.index(child)))


def move(vector, accounts, units):
    values = list(vector)
    for i in accounts:
        values[i] += units
    return tuple(values)


class Machine:
    """All transitions linearize against a single trusted authoritative state.

    An immutable full-state CAS models the witness in this acyclic abstraction.
    The real store must use its own witnessed monotone generation and digest.
    """
    def __init__(self, plan):
        if len(plan) != 3 or not all(x in NODES[1:] for x in plan):
            raise ValueError('expected three fixed child paths')
        self.plan = tuple(plan)
        self.paths = tuple(path(x) for x in plan)

    def step(self, state, event, expected):
        if state != expected:
            return state, 'STALE'
        action, i, version, child = event
        if action in ('activate', 'cut'):
            if state.phase != int(action == 'cut'):
                return state, 'WRONG_PHASE'
            return state._replace(phase=state.phase+1), 'ADVANCED'
        if action == 'revoke':
            mask = state.tombstones | (1 << NODES.index(child))
            return state._replace(tombstones=mask), 'REVOKED'
        job = state.jobs[i]
        origin, status = job or (None, None)
        accounts = self.paths[i]
        held, spent = state.held, state.spent
        if action == 'reserve':
            if version not in PHASES[state.phase]:
                return state, 'INACTIVE'
            if child != self.plan[i]:
                return state, 'CONFLICT'
            if not live(state, child):
                return state, 'DENIED'
            if job:
                return state, 'EXISTING'  # no result/authority returned
            if any(held[k] + spent[k] >= CAPS[k] for k in accounts):
                return state, 'FULL'
            origin, target = version, 'RESERVED'
            held = move(held, accounts, 1)
        elif action == 'start' and status == 'RESERVED':
            if origin not in PHASES[state.phase] or not live(state, self.plan[i]):
                return state, 'DENIED'
            target = 'STARTED'
        elif action == 'recover' and status == 'STARTED':
            # Coordinator fences prior worker. Same job; no new start or debit.
            target = 'RECOVERED'
        elif action == 'cancel' and status in HELD:
            target = 'CANCELED' if status == 'RESERVED' else 'BURNED'
        elif action == 'finish' and status in RUNNING:
            if version != (1 if status == 'STARTED' else 2):
                return state, 'STALE_WORKER'
            # Internal settlement only; not a release or a right to deliver.
            target = 'COMMITTED'
        else:
            return state, 'NO_CHANGE'
        if target in ('CANCELED', 'BURNED', 'COMMITTED'):
            held = move(held, accounts, -1)
            if target in SPENT:
                spent = move(spent, accounts, 1)
        jobs = list(state.jobs)
        jobs[i] = (origin, target)
        return State(state.phase, state.tombstones, tuple(jobs), held, spent), target


    def check(self, state):
        # Independent recomputation by grouping the logical operation records.
        used = [job[1] if job else None for job in state.jobs]
        for cap_index, account in enumerate(('domain',) + NODES):
            dispositions = [v for name, v in zip(self.plan, used)
                            if cap_index < 2 or name == account]
            held = sum(v in HELD for v in dispositions)
            spent = sum(v in SPENT for v in dispositions)
            if (held, spent) != (state.held[cap_index], state.spent[cap_index]):
                raise AssertionError(('BALANCE', account, state))
            if held + spent > CAPS[cap_index]:
                raise AssertionError(('CAP', account, state))

    def check_edge(self, s, event, t):
        if s.phase > t.phase or s.tombstones & ~t.tombstones:
            raise AssertionError('non-monotone authority state')
        if any(x > y for x, y in zip(s.spent, t.spent)):
            raise AssertionError('spent credits refunded')
        action, i, version, child = event
        if action in ('activate', 'cut', 'revoke'):
            if s.jobs != t.jobs or (s.held, s.spent) != (t.held, t.spent):
                raise AssertionError('migration changed liabilities')
            return
        if s == t:
            return
        origin, status = t.jobs[i]
        if s.jobs[i] and (s.jobs[i][0] != origin or s.jobs[i][1] in SPENT + ('CANCELED',)):
            raise AssertionError('changed original evidence or reopened terminal slot')
        if action in ('reserve', 'start'):
            bit = 2 if self.plan[i] == 'first' else 4
            if (s.tombstones & (bit | 1) or (origin == NEW and not s.phase)
                    or (origin == OLD and s.phase == 2)):
                raise AssertionError('new admission or start outside authority')
        if action == 'reserve' and (s.jobs[i] or child != self.plan[i] or origin != version):
            raise AssertionError('duplicated or changed operation')
        if status == 'CANCELED' and s.jobs[i][1] != 'RESERVED':
            raise AssertionError('after-start refund')

    def explore(self, bindings):
        events = [(action, 0, None, None) for action in ('activate', 'cut')]
        events.extend(('revoke', 0, None, node) for node in NODES)
        for i in range(len(self.plan)):
            events.extend(('reserve', i, v, name) for v, name in bindings)
            events.extend((action, i, None, None) for action in ('start', 'recover', 'cancel'))
            events.extend(('finish', i, generation, None) for generation in (1, 2))
        seen = {State()}
        queue = deque(seen)
        results = Counter()
        changed = 0
        while queue:
            s = queue.popleft()
            self.check(s)
            for e in events:
                t, result = self.step(s, e, s)
                results[result] += 1
                self.check_edge(s, e, t)
                if s != t:
                    changed += 1
                    # Reusing a write computed on this predecessor must fail.
                    if self.step(t, e, s) != (t, 'STALE'):
                        raise AssertionError('stale predecessor accepted')
                if t not in seen:
                    seen.add(t)
                    queue.append(t)
        return dict(plan=self.plan, states=len(seen), events_per_state=len(events),
                    transitions=sum(results.values()), stale_rejections=changed,
                    outcomes=dict(sorted(results.items())))


def explore():
    manifests = (fixture(OLD)[0], fixture(NEW)[0])
    registry = Registry(*manifests)
    bindings = []
    for manifest in manifests:
        root, first, second = manifest.credentials
        for raw in (first, second):
            bindings.append((manifest.profile, registry.resolve(manifest.profile, (root, raw))))
    if set(bindings) != {(v, name) for v in PROFILES for name in NODES[1:]}:
        raise AssertionError('incomplete evidence mapping')
    return dict(model='AgentSec-R3.1-offline', approved_signed_credentials=6,
                caps_in_fixed_cost_units=CAPS, unit=dict(epsilon=E, delta=D),
                runs=[Machine(plan).explore(bindings) for plan in (
                    ('first', 'first', 'second'), ('first', 'second', 'second'))])


if __name__ == '__main__':
    print(json.dumps(explore(), indent=2))
