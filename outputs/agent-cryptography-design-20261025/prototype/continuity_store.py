"""R3.1 synthetic CAS pilot over a single trusted ReferenceWitness.

Not a PGW service. Calls, actor authentication, provisioning, clocks and the
witness administrator are trusted. Never store private inputs or keys here.
"""
import json
import secrets
from typing import NamedTuple

import continuity_model as cm
from ledger import Rejected
from witnessed_ledger import canonical, image_hash

# Three monotonically revoked nodes, two phase shifts and at most four
# changes per job (reserve/start/recover/settle). Self-loops never append.
MAX_EVENTS = 3 + 2 + 4*3


class Anchor(NamedTuple):
    seq: int
    digest: str


def commitment(namespace, scope, plan, manifests):
    rows = [dict(profile=m.profile,
                 pins=[[kid.hex(), cm.sha(pk).hex()] for kid, pk in m.pins],
                 evidence=[cm.sha(raw).hex() for raw in m.credentials])
            for m in manifests]
    binding = dict(contract='agentsec-continuity-pilot-1', namespace=namespace,
                   population=scope.hex(), tenant='t', domain='d', plan=plan,
                   nodes=cm.NODES, actors=cm.ACTORS, costs=[cm.E, cm.D],
                   caps=cm.CAPS, manifests=rows)
    return cm.sha(canonical(binding)).hex()


def check_event(event):
    if type(event) is not tuple or len(event) != 4:
        raise Rejected('INVALID_EVENT')
    action, i, arg, child = event
    if type(i) is not int or i not in range(3):
        raise Rejected('INVALID_SLOT')
    if action == 'reserve':
        valid = arg in cm.PROFILES and child in cm.NODES[1:]
    elif action == 'revoke':
        valid = i == 0 and arg is None and child in cm.NODES
    elif action == 'finish':
        valid = type(arg) is int and arg in (1, 2) and child is None
    elif action in ('activate', 'cut'):
        valid = i == 0 and arg is None and child is None
    else:
        valid = action in ('cancel', 'start', 'recover') and arg is child is None
    if not valid:
        raise Rejected('INVALID_EVENT')


class Pilot:
    """All clients use one pinned namespace. No local state to merge or trust."""
    def __init__(self, witness, namespace, scope, plan, old, new):
        if type(namespace) is not str or not namespace or type(scope) is not bytes or len(scope) != 32:
            raise Rejected('SCOPE')
        self._w, self._ns = witness, namespace
        self._registry = cm.Registry(old, new)
        self._machine = cm.Machine(plan)
        self._binding = commitment(namespace, scope, self._machine.plan, (old, new))

    def _image(self, events, state):
        return canonical(dict(binding=self._binding, events=events, state=state._asdict()))

    def bootstrap(self):
        # Explicit trusted admin call. Never invoked by open/recovery.
        return Anchor(**self._w.bootstrap(self._ns, self._image([], cm.State())))

    def _advance(self, state, event):
        check_event(event)
        target, result = self._machine.step(state, event, state)
        self._machine.check(target)
        self._machine.check_edge(state, event, target)
        return target, result

    def _read(self):
        head = self._w.head(self._ns, include_image=True)
        data = head['image']
        if (type(head['seq']) is not int or not 0 <= head['seq'] <= MAX_EVENTS
                or image_hash(data) != head['digest']):
            raise Rejected('WITNESS_IMAGE_CORRUPT')
        try:
            row = json.loads(data)
        except (ValueError, RecursionError):
            raise Rejected('INVALID_PILOT_IMAGE') from None
        if type(row) is not dict or row.get('binding') != self._binding:
            raise Rejected('SCOPE_OR_MANIFEST')
        events = row.get('events')
        if type(events) is not list or len(events) != head['seq']:
            raise Rejected('INVALID_PILOT_IMAGE')
        # Replay is bounded by MAX_EVENTS. A consistent hash alone does not
        # certify a reachable operation table, balance or phase transition.
        state = cm.State()
        for values in events:
            if type(values) is not list:
                raise Rejected('INVALID_PILOT_IMAGE')
            successor, _ = self._advance(state, tuple(values))
            if successor == state:
                raise Rejected('INVALID_PILOT_TRANSITION')
            state = successor
        if data != self._image(events, state):
            raise Rejected('INVALID_PILOT_IMAGE')
        return Anchor(head['seq'], head['digest']), state, events

    def snapshot(self):
        anchor, state, _ = self._read()
        return anchor, state

    def _apply(self, expected, event):
        # Always consult the witness and re-evaluate authority before comparing
        # the caller's token. A caller can supply no state or replacement image.
        anchor, state, events = self._read()
        successor, outcome = self._advance(state, event)
        if (type(expected) is not Anchor or type(expected.seq) is not int
                or type(expected.digest) is not str or expected != anchor):
            raise Rejected('STALE_ANCHOR')
        if successor == state:
            return anchor, outcome
        image = self._image(events+[event], successor)
        receipt = self._w.compare_and_store(self._ns, anchor.seq, anchor.digest,
                                            image, secrets.token_hex(16))
        target = Anchor(anchor.seq+1, image_hash(image))
        if receipt != target._asdict():
            raise Rejected('INVALID_WITNESS_RECEIPT')
        return target, outcome

    def reserve(self, expected, index, profile, chain):
        child = self._registry.resolve(profile, chain)
        return self._apply(expected, ('reserve', index, profile, child))

    def control(self, expected, action, index=0, *, generation=None, node=None):
        # Trusted management and worker events only; no synthetic reserve.
        if action == 'reserve':
            raise Rejected('RAW_EVIDENCE_REQUIRED')
        return self._apply(expected, (action, index, generation, node))


def race(witness_path):
    """Two independent SQLite connections compete at exactly the same CAS."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from witnessed_ledger import ReferenceWitness

    old, new = (cm.fixture(path)[0] for path in cm.PROFILES)
    args = ('r3-pilot', b'p'*32, ('first', 'second', 'second'), old, new)
    gate = Barrier(2)

    class Synchronized(ReferenceWitness):
        def compare_and_store(self, *params):
            gate.wait(timeout=10)
            return super().compare_and_store(*params)

    def submit(index, manifest):
        w = Synchronized(witness_path)
        try:
            pilot = Pilot(w, *args)
            pair = (manifest.credentials[0], manifest.credentials[2])
            try:
                return pilot.reserve(base, index, manifest.profile, pair)[1]
            except Rejected as exc:
                if str(exc) != 'WITNESS_CAS_CONFLICT':
                    raise
                return str(exc)
        finally:
            w.close()

    w = ReferenceWitness(witness_path)
    try:
        pilot = Pilot(w, *args)
        a, _ = pilot.reserve(pilot.bootstrap(), 0, cm.OLD, old.credentials[:2])
        a, _ = pilot.control(a, 'start')
        a, _ = pilot.control(a, 'finish', generation=1)
        base, _ = pilot.control(a, 'activate')
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = (pool.submit(submit, 1, old), pool.submit(submit, 2, new))
            outcomes = [f.result() for f in futures]
        anchor, state = pilot.snapshot()
        if (sorted(outcomes) != ['RESERVED', 'WITNESS_CAS_CONFLICT']
                or anchor.seq != base.seq+1 or state.spent != (1, 1, 1, 0)
                or state.held != (1, 1, 0, 1)):
            raise AssertionError('unexpected admission result')
        loser = outcomes.index('WITNESS_CAS_CONFLICT')
        m = (old, new)[loser]
        _, second_try = pilot.reserve(anchor, loser+1, m.profile, (m.credentials[0], m.credentials[2]))
        if second_try != 'FULL' or pilot.snapshot() != (anchor, state):
            raise AssertionError('last root unit reissued')
        return dict(cas=sorted(outcomes), explicit_resubmit=second_try, head_seq=anchor.seq,
                    held=state.held, spent=state.spent)
    finally:
        w.close()


if __name__ == '__main__':
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as td:
        print(json.dumps(race(Path(td)/'pilot.db'), indent=2))
