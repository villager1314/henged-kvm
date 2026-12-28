#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Finite, offline specification of VM-wide handoff. No module or KVM access."""
from collections import Counter, deque
from typing import NamedTuple


class State(NamedTuple):
    backend: str = 'S'    # S = shadow, G = ghost. Exactly one stored image.
    target: str = ''      # Nonempty closes admission while CPUs drain.
    ready: bool = False   # Abstract vTEE/profile prerequisite, not a heuristic.
    epoch: int = 0        # New resource identity at each change, even on A/B/A.
    stamp: int = 0        # Proposal epoch in S; independent inverse tag in G.
    image: int = 0        # Two bits total: one page number bit and one software flag.
    active: int = 0       # Two vCPU bits, sequentially interleaved events.
    io: int = 0           # One CPU0 MMIO read: not issued / pending / completed.


def codec(value, epoch):
    # A and B exchange two page numbers. No access to the backing is required.
    return value ^ (epoch % 2)


def logical(s):
    return codec(s.image, s.stamp) if s.backend == 'G' else s.image


def step(s, event):
    """Disabled transitions have no successor. Losing provenance is terminal."""
    if s.backend == 'STOP':
        return None
    if event == 'lose-proof':
        return s._replace(backend='STOP', target='')
    if event == 'rebind' and s.epoch < 2:
        # Request only: old storage cannot be reclaimed while readers remain.
        return s._replace(epoch=s.epoch + 1, target=s.target or 'S')
    if event == 'service-lost' and s.ready:
        return s._replace(ready=False, target='S' if s.backend == 'G' else s.target)
    if event == 'complete-io' and s.io == 1:
        return s._replace(io=2)
    for cpu in (0, 1):
        bit = 1 << cpu
        if event == f'leave{cpu}' and s.active & bit:
            return s._replace(active=s.active ^ bit)
    if s.target:
        if event != 'finish' or s.active or s.io == 1:
            return None
        if s.target == 'G' and s.ready and s.stamp == s.epoch:
            return s._replace(backend='G', target='', image=codec(s.image, s.epoch))
        # Reconstruct CURRENT logical state, not the old shadow at promotion.
        return s._replace(backend='S', target='', image=logical(s), stamp=s.epoch)
    if event == 'service-ready' and not s.ready:
        return s._replace(ready=True)
    if event == 'promote' and s.backend == 'S' and s.ready:
        return s._replace(target='G', stamp=s.epoch)
    if event == 'fallback' and s.backend == 'G':
        return s._replace(target='S')
    if event == 'issue-io' and s.io == 0 and s.active & 1:
        return s._replace(io=1, active=s.active ^ 1)
    if event == 'page-update' and s.active:
        return s._replace(image=s.image ^ 1)
    if event == 'flag-update' and s.active:
        return s._replace(image=s.image ^ 2)
    for cpu in (0, 1):
        bit = 1 << cpu
        if event == f'enter{cpu}' and not s.active & bit and not (cpu == 0 and s.io == 1):
            return s._replace(active=s.active | bit)
    return None


EVENTS = ('service-ready', 'promote', 'fallback', 'enter0', 'enter1', 'leave0',
          'leave1', 'page-update', 'flag-update', 'issue-io', 'complete-io',
          'rebind', 'service-lost', 'finish', 'lose-proof')


def require(ok, detail):
    if not ok:
        raise AssertionError(detail)


def check_edge(s, event, t):
    ctx = (s, event, t)
    if event == 'lose-proof':
        require(t.backend == 'STOP', ctx)
        return
    change = {'page-update': 1, 'flag-update': 2}.get(event, 0)
    require(logical(t) == logical(s) ^ change, ctx)
    require(t.io == s.io + int(event in ('issue-io', 'complete-io')), ctx)
    if s.target:
        require(not (t.active & ~s.active) and not change, ctx)
    if s.backend != t.backend or event == 'finish':
        require(event == 'finish' and s.target and not s.active and s.io != 1, ctx)
        require(not t.target and not t.active, ctx)
    if not t.target:
        require(t.stamp == t.epoch and (t.backend != 'G' or t.ready), ctx)
    if event == 'finish' and t.backend == 'G':
        require(s.target == 'G' and s.stamp == s.epoch and s.ready, ctx)


def explore():
    queue = deque([State()])
    seen = set(queue)
    counts = Counter()
    while queue:
        s = queue.popleft()
        for event in EVENTS:
            t = step(s, event)
            if t is None:
                continue
            require(s.backend != 'STOP', (s, event))
            check_edge(s, event, t)
            counts[event] += 1
            if t not in seen:
                seen.add(t)
                queue.append(t)
        # Conditional progress only: peers leave and the MMIO owner responds.
        if s.target:
            t = s
            for event in ('leave0', 'leave1', 'complete-io', 'finish'):
                t = step(t, event) or t
            require(not t.target and t.backend in ('S', 'G'), s)
    require(all(counts[e] for e in EVENTS), counts)
    print(f'PASS finite graph: {len(seen)} states, {sum(counts.values())} edges')


def trace(s, *events):
    for event in events:
        t = step(s, event)
        require(t is not None, (s, event))
        s = t
    return s


def reject_bad_finish(source, bad, label):
    """Negative control: make sure the checker notices a broken handoff."""
    try:
        check_edge(source, 'finish', bad)
    except AssertionError:
        return
    raise AssertionError(f'undetected fault: {label}')


def scenarios():
    # A/B/A has the same layout, but the candidate was prepared in epoch 0.
    p = trace(State(), 'service-ready', 'promote', 'rebind', 'rebind')
    shadow = trace(p, 'finish')
    require(shadow.backend == 'S', 'stale promotion')
    reject_bad_finish(p, shadow._replace(backend='G'), 'ABA accepted by layout alone')
    require(trace(State(), 'service-ready', 'promote', 'service-lost', 'finish').backend == 'S',
            'readiness lost during promotion')
    print('PASS A/B/A and lost readiness cancel promotion')
    # Lose the service while a read is pending and a peer still runs in G.
    g = trace(State(), 'rebind', 'finish', 'service-ready', 'promote', 'finish')
    require(g.backend == 'G' and g.image != 0, 'non-identity layout not exercised')
    p = trace(g, 'enter0', 'enter1', 'page-update', 'flag-update', 'issue-io', 'service-lost')
    require(step(trace(p, 'complete-io'), 'finish') is None, 'live peer')
    p = trace(p, 'leave1', 'rebind')
    require(step(p, 'finish') is None and step(p, 'enter1') is None, 'pending MMIO')
    drained = trace(p, 'complete-io')
    t = trace(drained, 'finish')
    reject_bad_finish(p, t._replace(io=1), 'pending read crossed the cut')
    reject_bad_finish(drained, t._replace(image=0), 'restored pre-promotion bytes')
    reject_bad_finish(drained, t._replace(image=codec(p.image, p.epoch)), 'decoded with new epoch')
    require(t.backend == 'S' and t.image == 3 and t.io == 2 and step(t, 'complete-io') is None,
            'cold reconstruction or exactly-once completion')
    require(trace(t, 'service-ready', 'promote', 'finish', 'fallback', 'finish') == t._replace(ready=True),
            'round trip')
    print('PASS peer drain, pending MMIO, latest bytes, independent rebuild and re-promotion')
    stopped = trace(g, 'lose-proof')
    require(all(step(stopped, e) is None for e in EVENTS), 'resumed unknown state')
    print('PASS unknown provenance blocks all further execution')
    print('PASS negative controls: stale promotion, pending read, stale bytes, wrong inverse')


if __name__ == '__main__':
    scenarios()
    explore()
