#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check and summarize A1/B1/B2/A2 matched vTEE residency measurements."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
from statistics import median


def require(ok, message):
    if not ok:
        raise ValueError(message)


def micro(path, enabled):
    samples = {}
    with path.open() as stream:
        for row in csv.DictReader(stream):
            x = {k: (v if k in ('reg', 'mode') else int(v)) for k, v in row.items()}
            key = x['vcpus'], x['reg'], x['mode'], x['period'], x['round']
            require(key not in samples and x['reads'] == 2048 and x['writes'] == 2048 // x['period'] - 1,
                    f'{path}: duplicate or wrong work {key}')
            require(x['gate'] + x['traps'] == x['reads'] + x['writes'] and x['local'] <= x['traps'],
                    f'{path}: accounting {key}')
            require(bool(x['gate']) == (enabled and key[1:3] == ('tls', 'h')), f'{path}: wrong path {key}')
            samples[key] = x
    expected = {(n, reg, mode, period, r) for n in (1, 2) for reg in ('tls', 'elr')
                for mode in ('h', 't') for period in (2048, 16, 1) for r in range(13)}
    require(samples.keys() == expected, f'{path}: incomplete matrix')
    return samples


def linux(path):
    data = json.loads((path / 'summary.json').read_text())
    rows = {}
    for i, r in enumerate(data['runs']):
        n = r['cpus']
        key = n, i // 2
        require(key not in rows and not r['totals']['emulation_failures'], f'{path}: bad run {key}')
        stats = json.loads((path / f'run{i // 2}-cpu{n}' / 'stats.json').read_text())
        require(len(stats) == len(r['vcpu_pmu']) == n, f'{path}: incomplete stats')
        counts = Counter()
        for cpu in stats:
            counts.update({s['name']: s['value'] for s in cpu['stats']})
        require(counts['el1_entries'] == r['totals']['el1_entries'], 'entry count mismatch')
        counts['wall_ms'] = r['seconds'] * 1000
        counts['hosts'] = tuple(p['host'] for p in r['vcpu_pmu'])
        for k in ('cycles', 'instructions', 'cpu_ns'):
            counts[k] = sum(p[k] for p in r['vcpu_pmu'])
        rows[key] = counts
    require(rows.keys() == {(n, r) for n in (1, 2) for r in range(4)}, f'{path}: incomplete boots')
    return rows, data['module'], (data['kernel'], data['initrd'], data['runs'][0]['qemu'])


def summarize(label, pairs, fields):
    print(label, 'n=', len(pairs), 'A/B medians, median paired saving, A lower')
    for name in fields:
        values = [(a[name], b[name]) for a, b in pairs if name != 'cycles' or (a[name] and b[name])]
        if not values:
            print(f'  {name}: unavailable')
            continue
        a, b = zip(*values)
        saved = [100 * (1 - x/y) for x, y in values if y]
        relative = f'{median(saved):.2f}%' if len(saved) == len(values) else 'n/a'
        print(f'  {name}: {median(a):.2f} / {median(b):.2f} {relative} {sum(x < y for x,y in values)}/{len(values)}')


def report(root):
    tags = ('A1', 'B1', 'B2', 'A2')
    bench = {tag: micro(root / f'{tag}.csv', tag[0] == 'A') for tag in tags}
    require(len({x['host'] for rows in bench.values() for x in rows.values()}) == 1, 'different probe CPUs')
    for group in sorted({key[:-1] for key in bench['A1']}):
        pairs = [(bench['A'+i][key], bench['B'+i][key]) for i in ('1', '2')
                 for key in bench['A1'] if key[:-1] == group and key[-1] != 0]
        require(all(a['order'] == b['order'] for a, b in pairs), 'different probe ordering')
        summarize(group, pairs, ('entries', 'gate', 'local', 'traps', 'cycles', 'cpu_ns', 'wall_ns'))
    boots = {tag: linux(root / f'pmu-{tag}') for tag in tags}
    require(boots['A1'][1] == boots['A2'][1] != boots['B1'][1] == boots['B2'][1], 'wrong module order')
    require(all(x[2] == boots['A1'][2] for x in boots.values()), 'kernel, initrd or QEMU differs')
    for n in (1, 2):
        pairs = [(boots['A'+i][0][n,r], boots['B'+i][0][n,r]) for i in ('1', '2') for r in range(4)]
        require(len({x['hosts'] for pair in pairs for x in pair}) == 1, 'different PMU pinning')
        summarize(f'Linux {n} vCPU', pairs, ('cycles', 'instructions', 'cpu_ns', 'wall_ms',
                  'el1_entries', 'el1_sys_tls', 'el1_local_regs', 'el1_fast_mrs', 'el1_fast_indirect'))
        print('  cycles (M), A/B:', [(round(a['cycles']/1e6, 1), round(b['cycles']/1e6, 1)) for a,b in pairs])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', type=Path)
    report(parser.parse_args().results)
