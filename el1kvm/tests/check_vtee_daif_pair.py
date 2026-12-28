#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same-build A/B: authorized virtual DAIF writes in gate vs full handler."""
import argparse
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys

sys.dont_write_bytecode = True
from check import CLANG, run
from check_device import module_id
from check_qemu import require


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--module', required=True, type=Path)
    p.add_argument('--out', required=True, type=Path)
    p.add_argument('--cpu', required=True, type=int)
    p.add_argument('--pairs', default=24, type=int)
    args = p.parse_args()
    require(args.cpu in os.sched_getaffinity(0) and args.pairs >= 2, 'invalid CPU or pair count')
    build = module_id(args.module)
    runtime = Path('/sys/module/el1kvm')
    knob = runtime / 'parameters/gate_daif_write'
    restore = knob.read_text().strip()
    out = args.out.resolve()
    out.mkdir()
    probe = out / 'probe'
    run([CLANG, '-O2', '-pthread', '-Wall', '-Wextra', '-Werror', 'tests/smp_local.c',
         'tests/smp_local.S', '-o', probe])

    def sample(i, mode):
        require(module_id(None) == build and (runtime / 'refcnt').read_text().strip() == '0',
                'running module changed or is in use')
        knob.write_text(mode + '\n')
        result = subprocess.run([probe, '--daif', str(args.cpu)], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, timeout=20)
        (out / f'{i}-{mode}.log').write_text(result.stdout)
        result.check_returncode()
        match = re.search(r'DAIF slow=(\d+) gate=(\d+) entries=(\d+) cpu_ns=(\d+)', result.stdout)
        require(match, 'missing DAIF counters')
        slow, gate, entries, cpu_ns = map(int, match.groups())
        require((slow, gate) == ((0, 16384) if mode == 'Y' else (8192, 8192)), 'wrong DAIF arm')
        return dict(slow=slow, gate=gate, entries=entries, cpu_ns=cpu_ns)

    rows = []
    try:
        for i in range(-2, args.pairs):
            order = ('N', 'Y') if i % 2 == 0 else ('Y', 'N')
            row = {mode: sample(i, mode) for mode in order}
            if i >= 0:
                rows.append(row)
    finally:
        require(module_id(None) == build, 'running module changed; not restoring knob on another build')
        knob.write_text(restore + '\n')
    medians = {mode: {key: statistics.median(row[mode][key] for row in rows)
                      for key in rows[0][mode]} for mode in ('N', 'Y')}
    stats = {}
    for key in ('cpu_ns', 'entries'):
        values = [100 * (row['Y'][key] / row['N'][key] - 1) for row in rows]
        stats[key] = dict(median=statistics.median(values), min=min(values), max=max(values))
    report = dict(build=build, cpu=args.cpu, pairs=args.pairs, medians=medians, paired_percent=stats)
    (out / 'summary.json').write_text(json.dumps(dict(report, raw=rows), indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
