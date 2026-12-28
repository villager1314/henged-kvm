#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay stopped guest banks and compare policies against the S-only run."""
import argparse
from collections import defaultdict
import gzip
import json
from pathlib import Path
from statistics import median
import struct

from check_ghost_switch import BASE, PAGE, POLICIES
from check_qemu import require


def logical(case):
    # No initial allocation or expected logical contents as inputs. Decode the
    # final encoded bank with the captured forward relation and the selector bits.
    bank = (case / 'primary').read_bytes()
    if any((case / 'shadow').read_bytes()):
        return bank
    groups = defaultdict(list)
    for page, (frame,) in enumerate(struct.iter_unpack('<H', (case / 'forward').read_bytes())):
        groups[frame].append(page)
    tags = int.from_bytes((case / 'tags').read_bytes(), 'little')
    out, rank = bytearray(bank), 0
    for slot, (desc,) in enumerate(struct.iter_unpack('<Q', bank)):
        if not desc & 1:
            continue
        frame, flags = divmod(desc - BASE, PAGE)
        group = groups[frame]
        require(1 <= len(group) <= 4, f'no inverse in {case} at {slot}')
        member = 0
        if len(group) == 2:
            member = (tags >> slot) & 1
        elif len(group) > 2:
            member = (tags >> (2 * rank)) & 3
            rank += 1
        require(member < len(group), f'invalid selector in {case} at {slot}')
        struct.pack_into('<Q', out, 8 * slot, 0x50000000 + group[member] * PAGE + flags)
    return bytes(out)


def report(root):
    rows = [json.loads(line) for line in (root / 'results.jsonl').read_text().splitlines()]
    groups = defaultdict(dict)
    measurements = defaultdict(list)
    for row in rows:
        key = row['accel'], row['seed'], row['rounds']
        policy = row['policy']
        require(policy not in groups[key], f'duplicate {key} {policy}')
        case = root / f'{key[0]}-{key[1]}-{key[2]}-{policy}'
        groups[key][policy] = case
        measurements[key[0], policy].append(row)
        if policy == 'ranked':
            schedule = (case / 'config').read_bytes()[528:]
            require(len(schedule) == key[2], 'short schedule')
            mandatory = sum(bool(code & 24) for code in schedule)
            require(mandatory == row['shadow_rounds'], 'unnecessary or missing S work')
    require(groups, 'no samples')
    for key, cases in groups.items():
        require(cases.keys() == POLICIES.keys(), f'incomplete group {key}')
        ref = cases['shadow']
        table = (ref / 'primary').read_bytes()
        data = gzip.decompress((ref / 'data.gz').read_bytes())
        config = (ref / 'config').read_bytes()[8:]
        for case in cases.values():
            require((case / 'config').read_bytes()[8:] == config, f'inputs differ: {case}')
            require(logical(case) == table, f'logical state differs: {case}')
            require(gzip.decompress((case / 'data.gz').read_bytes()) == data, f'RAM differs: {case}')
    print(f'PASS {root.name}: {len(groups)} complete groups, {len(rows)} matching final images')
    for (accel, policy), samples in measurements.items():
        s = sum(r['shadow_rounds'] for r in samples)
        total = sum(r['rounds'] for r in samples)
        work = median(100 * r['shadow_us'] / (r['shadow_us'] + r['ghost_us']) for r in samples)
        wall = median(r['wall_ms'] for r in samples)
        print(f'{accel} {policy}: S={s}/{total}, median S work={work:.2f}% wall={wall:.2f}ms')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('results', type=Path, nargs='+')
    for directory in p.parse_args().results:
        report(directory)
