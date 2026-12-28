#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Paired EL1t local re-entry test, using one runner and one loaded module."""
import argparse
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys

sys.dont_write_bytecode = True
from check import CLANG, ROOT, run
from check_device import module_id
from check_qemu import require


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--module', required=True, type=Path)
    p.add_argument('--out', required=True, type=Path)
    p.add_argument('--cpu', required=True, type=int)
    p.add_argument('--pairs', default=16, type=int)
    args = p.parse_args()
    require(args.cpu in os.sched_getaffinity(0) and args.pairs >= 2, 'invalid CPU or pair count')
    build = module_id(args.module)
    out = args.out.resolve()
    out.mkdir()
    probe = out / 'probe'
    run([CLANG, '-O2', '-pthread', '-Wall', '-Wextra', '-Werror', 'tests/smp_local.c',
         'tests/smp_local.S', '-o', probe])

    def sample(name, parked):
        require(module_id(None) == build, 'running module changed')
        result = subprocess.run([probe, '--el1t-parked' if parked else '--el1t', str(args.cpu)],
                                cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, timeout=20)
        (out / f'{name}.log').write_text(result.stdout)
        result.check_returncode()
        entries, local, cpu_ns = map(int, re.search(r'entries=(\d+) local=(\d+).*cpu_ns=(\d+)',
                                                  result.stdout).groups())
        traps, reads, wall_ms = re.search(r'traps=(\d+) gate_reads=(\d+) wall_ms=([.\d]+)', result.stdout).groups()
        return dict(entries=entries, local=local, cpu_ns=cpu_ns, wall_ms=float(wall_ms),
                    traps=int(traps), gate_reads=int(reads))

    names = ('single', 'parked')
    pairs = []
    for i in range(-2, args.pairs):
        row = {mode: sample(f'pair-{i}-{mode}', mode == 'parked')
               for mode in (names if i % 2 == 0 else names[::-1])}
        a, b = (row[mode] for mode in names)
        require(a['traps'] == b['traps'] and a['gate_reads'] == b['gate_reads'] and
                a['local'] == 0 < b['local'], 'invalid workload/route control')
        if i >= 0:
            pairs.append(row)
    require(module_id(None) == build, 'running module changed')
    metrics = ('cpu_ns', 'wall_ms', 'entries', 'local', 'traps', 'gate_reads')
    medians = {mode: {k: statistics.median(row[mode][k] for row in pairs) for k in metrics}
               for mode in names}
    deltas = {k: [100 * (row['parked'][k] / row['single'][k] - 1) for row in pairs]
              for k in ('cpu_ns', 'entries')}
    report = dict(build=build, cpu=args.cpu, pairs=pairs, medians=medians,
                  paired_percent={k: dict(median=statistics.median(v), min=min(v), max=max(v))
                                  for k, v in deltas.items()})
    (out / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: v for k, v in report.items() if k != 'pairs'}, indent=2))


if __name__ == '__main__':
    main()
