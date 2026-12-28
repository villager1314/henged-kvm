#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same-VM S/G transitions of one guest IPA aperture, not host backend replacement."""
import argparse
import gzip
import json
import os
from pathlib import Path
import random
import shutil
import struct
import time

from check import CLANG, ROOT, run
from check_device import module_id
from check_qemu import ENTRY, RESULTS, guest_shutdown, read_memory, require
from check_uefi import MACHINE, launch

PAGE = 4096
BASE = 0x41000000
POLICIES = {'shadow': 129, 'delayed': 4, 'eager': 1, 'compact': 0, 'ranked': 2}


def schedule(seed, rounds, irregular, withdraw, overflow):
    # These describe the resource allocation, never which bank to execute.
    if irregular:
        rng = random.Random(seed + 317)
        events = [2]
        while len(events) < rounds:
            events.extend([rng.choice([0, 0, 1, 2, 3, 4, 5, 6, 7])] * rng.randint(1, 7))
    else:
        events = [(4 if i & 8 else 0) | (2 if i % 32 == 0 else int(i % 8 < 2))
                  for i in range(rounds)]
    for i in overflow:
        events[i] |= 19  # Five logical members cannot fit a two-bit selector.
    for i in (0, *withdraw):  # Bootstrap is always S. Other outages are optional.
        events[i] |= 8
    return bytes(events[:rounds])


def layout_at(initial, event):
    frames = initial.copy()
    if event & 4:
        frames[4], frames[5] = frames[5], frames[4]
    for page in range(5, 5 + (event & 3) + bool(event & 16)):
        frames[page] = frames[4]
    return frames


def bank(rounds, frames=None):
    def word(page, ro=False):
        address = 0x50000000 + PAGE * page if frames is None else BASE + PAGE * frames[page]
        return address + (0x783 if ro else 0x703)
    table = [word(i) for i in range(256)] + [0] * 256
    for i in range(rounds):
        table[256 + i] = word(4 + (i // 2) % 2, i % 2)
        table[384 + i] = 0xdead000000000000 + 2 * i
    return struct.pack('<512Q', *table)


def verify(case, q, initial, events, policy, ram):
    rounds = len(events)
    status = struct.unpack('<5Q', read_memory(q, case, 'status', RESULTS, 40))
    require(status[:2] == (0xace, rounds) and status[4], f'guest status {list(map(hex, status))}')
    trace = read_memory(q, case, 'rounds', RESULTS + 8 * PAGE, 128 * rounds)
    s_ticks = g_ticks = prep = up = down = s_rounds = age = 0
    classes = [0, 0, 0, 0, 0]
    ghost = False
    for i, row in enumerate(struct.iter_unpack('<16Q', trace)):
        start, ready, end, mode, unique, parent, read, write, tag, value, a, b, old_a, old_b, opaque, mirror = row
        frames = layout_at(initial, events[i])
        conflicts = 256 - len(set(frames))
        classes[conflicts] += 1
        age = age + 1 if i and events[i] == events[i - 1] else 1
        prev = ghost
        if events[i] & 8 or policy == 'shadow':
            ghost = False
        elif policy == 'ranked':
            ghost = conflicts <= 3
        elif policy == 'compact':
            ghost = conflicts == 0 or (conflicts == 1 and frames[4] == frames[5])
        else:
            ghost = not conflicts and (prev or age >= POLICIES[policy])
        up += int(ghost and not prev)
        down += int(prev and not ghost)
        require(mode == ghost and unique == (len(set(frames)) == 256), f'round {i}: selection')
        require(parent == RESULTS + (3 if ghost else 6) * PAGE + 3, f'round {i}: L2 parent')
        require(start <= ready <= end, f'round {i}: counter went backwards')
        prep += ready - start
        if ghost:
            g_ticks += end - ready
        else:
            s_ticks += end - ready
            s_rounds += 1
        frame = frames[4 + (i // 2) % 2]
        addr = BASE + frame * PAGE
        require(not (read & 1) and (read & 0xfffffffff000) == addr, f'round {i}: read PAR {read:#x}')
        require((write & 127) == 31 if i % 2 else write == read, f'round {i}: write PAR {write:#x}')
        for page in (4, 5):
            struct.pack_into('<Q', ram, frames[page] * PAGE + 8, page * 256 + i)
        def get(f):
            return struct.unpack_from('<Q', ram, f * PAGE + 8)[0]
        require(tag == 0x600 + frame and value == get(frame), f'round {i}: alias')
        require((a, b, old_a, old_b) == (get(frames[4]), get(frames[5]), get(frames[4]),
                                        get(frames[5]) if i >= 2 else 0), f'round {i}: stale backing')
        require(opaque == 0xdead000000000000 + i * 2, f'round {i}: software bits')
        require(mirror == (0 if ghost else addr + (0x783 if i % 2 else 0x703)), f'round {i}: mirror')
    for name, offset, expected in [('primary', 3, bank(rounds, frames if ghost else None)),
                                   ('forward', 4, struct.pack('<256H', *frames)),
                                   ('shadow', 6, bytes(PAGE) if ghost else bank(rounds, frames))]:
        require(read_memory(q, case, name, RESULTS + offset * PAGE, len(expected)) == expected, name)
    tags = 0
    if ghost and frames[4] == frames[5]:
        logical = struct.unpack('<512Q', bank(rounds))
        if frames[4] == frames[6]:
            choices = [(word - 0x50004000) // PAGE for word in logical
                       if word & 1 and frames[(word - 0x50000000) // PAGE] == frames[4]]
            tags = sum(choice << (2 * rank) for rank, choice in enumerate(choices))
        else:
            tags = sum(1 << j for j, word in enumerate(logical) if word & 1 and word >> 12 == 0x50005)
    require(read_memory(q, case, 'tags', RESULTS + 7 * PAGE + 1024, 64) == tags.to_bytes(64, 'little'),
            'alias disambiguation bits')
    require(read_memory(q, case, 'data', BASE, len(ram)) == ram, 'RAM/guard mismatch')
    frequency = status[4]
    return dict(rounds=rounds, shadow_rounds=s_rounds, promotions=up, recoveries=down,
                unique=classes[0], pair=classes[1], triple=classes[2], quad=classes[3], unsupported=classes[4],
                unavailable=sum(bool(e & 8) for e in events),
                shadow_us=s_ticks * 1e6 / frequency, ghost_us=g_ticks * 1e6 / frequency,
                prepare_us=prep * 1e6 / frequency, counter_hz=frequency)


def experiment(case, qemu, image, accel, initial, events, policy):
    case.mkdir()
    (case / 'config').write_bytes(struct.pack('<2Q256H', POLICIES[policy], len(events), *initial) + events)
    ram = bytearray(512 * PAGE)
    for frame in range(512):
        struct.pack_into('<Q', ram, frame * PAGE, 0x600 + frame)
    (case / 'input').write_bytes(ram)
    kvm = accel == 'kvm'
    args = ['-machine', MACHINE + ',acpi=off', '-accel', 'kvm,kernel-irqchip=off' if kvm else 'tcg',
            '-cpu', 'host' if kvm else 'cortex-a72', '-m', '64M', '-smp', '2', '-no-reboot', '-no-shutdown',
            '-device', f'loader,file={image},addr={ENTRY:#x},cpu-num=0,force-raw=on',
            '-device', f'loader,file=config,addr={RESULTS + 7 * PAGE:#x},force-raw=on',
            '-device', f'loader,file=input,addr={BASE:#x},force-raw=on']
    with launch(case, qemu, args) as (q, _):
        require(q.command('query-kvm')['enabled'] == kvm, 'wrong accelerator')
        if kvm:
            hosts = sorted(os.sched_getaffinity(0))[-2:]
            threads = sorted(q.command('query-cpus-fast'), key=lambda t: t['cpu-index'])
            require(len(hosts) == len(threads) == 2, 'two host CPUs required')
            for thread, host in zip(threads, hosts):
                os.sched_setaffinity(thread['thread-id'], {host})
                require(os.sched_getaffinity(thread['thread-id']) == {host}, 'wrong affinity')
        start = time.monotonic()
        q.command('cont')
        guest_shutdown(q)
        elapsed = time.monotonic() - start
        result = verify(case, q, initial, events, policy, ram)
        if kvm:
            stats = q.command('query-stats', target='vcpu', providers=[{'provider': 'kvm'}])
            rows = [{s['name']: s['value'] for s in r['stats']} for r in stats]
            require(len(rows) == 2 and all(r['el1_entries'] and not r['emulation_failures'] for r in rows),
                    'vCPU or emulation failure')
            vm, = q.command('query-stats', target='vm', providers=[{'provider': 'kvm'}])
            audit = {s['name']: s['value'] for s in vm['stats'] if s['name'].startswith('el1_gpt_')}
            if audit:
                require(audit['el1_gpt_verified'] > 0 and not audit['el1_gpt_mismatch'] and
                        not audit.get('el1_gpt_failed', 0), f'mapping audit: {audit}')
                require(audit['el1_gpt_verified'] + audit['el1_gpt_alias'] ==
                        sum(r['el1_ram_maps'] for r in rows), 'missing leaf accounting')
                if 'el1_gpt_published' in audit:
                    require(audit['el1_gpt_published'] == audit['el1_gpt_verified'], 'publication mismatch')
            result.update(audit=audit, entries=sum(r['el1_entries'] for r in rows),
                          overlap=sum(r['el1_parallel'] for r in rows))
            (case / 'stats.json').write_text(json.dumps(rows, indent=2) + '\n')
    result['wall_ms'] = elapsed * 1000
    # Keep full evidence without retaining 4 MiB of mostly zero bytes per case.
    for name in ('input', 'data'):
        file = case / name
        file.with_suffix('.gz').write_bytes(gzip.compress(file.read_bytes(), compresslevel=1, mtime=0))
        file.unlink()
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--results', type=Path, required=True, help='new output directory')
    p.add_argument('--rounds', type=int, nargs='+', default=[32, 33], help='1..128; 33 ends at a triple')
    p.add_argument('--seeds', type=int, nargs='+', default=[42])
    p.add_argument('--irregular', action='store_true', help='seeded variable resource lifetimes')
    p.add_argument('--withdraw', type=int, nargs='+', default=[], help='zero-based service outages')
    p.add_argument('--overflow', type=int, nargs='+', default=[], help='zero-based five-way collision rounds')
    p.add_argument('--device', action='store_true', help='also use the already loaded module')
    p.add_argument('--module', type=Path, default=ROOT / 'el1kvm.ko')
    args = p.parse_args()
    qemu = shutil.which('qemu-system-aarch64')
    require(qemu and all(1 <= n <= 128 for n in args.rounds), 'need QEMU and 1..128 rounds')
    require(len(set(args.seeds)) == len(args.seeds) and len(set(args.rounds)) == len(args.rounds), 'duplicate')
    require(all(0 <= i < min(args.rounds) for i in args.withdraw + args.overflow), 'event outside run')
    out = args.results.resolve()
    out.mkdir(parents=True)
    obj, image = out / 'switch.o', out / 'switch.bin'
    run([CLANG, '--target=aarch64-linux-gnu', '-c', ROOT / 'tests/hengelab/ghost_switch.S', '-o', obj])
    run(['llvm-objcopy', '-O', 'binary', '-j', '.text', obj, image])
    require(image.stat().st_size < RESULTS - ENTRY, 'overlap')
    with (out / 'results.jsonl').open('x') as f:
        for accel in (['tcg', 'kvm'] if args.device else ['tcg']):
            build = module_id(args.module) if accel == 'kvm' else None
            for n in args.rounds:
                for i, seed in enumerate(args.seeds):
                    initial = random.Random(seed).sample(range(512), 256)
                    events = schedule(seed, n, args.irregular, args.withdraw, args.overflow)
                    order = list(POLICIES)
                    k = i % len(order)
                    for policy in order[k:] + order[:k]:
                        case = out / f'{accel}-{seed}-{n}-{policy}'
                        if build:
                            require(module_id(args.module) == build, 'module changed')
                        row = experiment(case, qemu, image, accel, initial, events, policy)
                        if build:
                            require(module_id(args.module) == build, 'module changed')
                        row.update(accel=accel, module=build, seed=seed, policy=policy, irregular=args.irregular)
                        print(json.dumps(row), file=f, flush=True)
                        print(f'PASS {case.name} S={row["shadow_rounds"]}/{n} up={row["promotions"]} '
                              f'down={row["recoveries"]} S_work={row["shadow_us"]:.1f}us '
                              f'prep={row["prepare_us"]:.1f}us wall={row["wall_ms"]:.2f}ms', flush=True)


if __name__ == '__main__':
    # main()  # Archived with hengelab/ghost_switch.S. Keep constants importable for replay.
    raise SystemExit('S/G switching is archived; use check_ghost_switch_report.py for saved runs')
