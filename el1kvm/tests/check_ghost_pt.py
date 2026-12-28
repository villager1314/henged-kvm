#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One logical leaf bank, scattered VM backing. No host page-table changes."""
import argparse
import os
from pathlib import Path
import random
import shutil
import struct
import tempfile
import time

from check import CLANG, ROOT, run
from check_device import module_id
from check_qemu import ENTRY, RESULTS, guest_shutdown, read_memory, require
from check_uefi import MACHINE, launch


def redirect_fixture(obj, image):
    # Only the two annotated sites in our own bare-metal test. Neither an
    # arbitrary LDR/STR nor an address alone proves a page-table access.
    symbols = {}
    for row in run(['llvm-nm', '--defined-only', obj], capture=True).splitlines():
        fields = row.split()
        if len(fields) == 3 and fields[1] in ('t', 'T'):
            symbols[fields[2]] = int(fields[0], 16)
    data = bytearray(image.read_bytes())
    for name, expected in [('put', 0xf9000001), ('get', 0xf9400001)]:
        src, dst = symbols[name], symbols['compat_' + name]
        require(src % 4 == dst % 4 == 0 and 0 <= src < dst < len(data) < 1 << 27,
                'unexpected fixture layout')
        require(struct.unpack_from('<I', data, src)[0] == expected, 'fixture opcode changed')
        struct.pack_into('<I', data, src, 0x14000000 | ((dst - src) // 4))
    image.write_bytes(data)


def check_reuse(case, q, layout):
    records = read_memory(q, case, 'reuse', RESULTS + 240, 216)
    epoch, saved = struct.unpack_from('<2Q', records)
    require((epoch, saved) == (6, layout[4]), 'wrong final generation or initial token')
    for step, (a, b) in enumerate(((5, 4), (4, 5))):
        row = struct.unpack_from('<12Q', records, 16 + step * 96)
        require(all((par & 0x7f) == 0x0f for par in row[:3]), 'alias survived revocation')
        require(row[3:5] == (1, 4 + 2 * step), 'accepted busy token or wrong generation')
        require(row[5:9] == (0x600 + a, 0x600 + b, 0x600 + a, layout[a]),
                f'wrong data after exchange {step + 1}')
        require(row[9:11] == (2, 0x50004783) and (row[11] & 0x7f) == 0x1f,
                'stale token accepted or alias semantics changed')
    require(struct.unpack_from('<Q', records, 208)[0] == 0x604, 'fresh token readback failed')
    require(read_memory(q, case, 'wrong-token', RESULTS + 456, 8) == struct.pack('<Q', 3),
            'accepted a mismatched frame at the current generation')
    prepared = read_memory(q, case, 'prepared', RESULTS + 464, 40)
    leaf = 0x41000783 + (layout[4] << 12)
    require(struct.unpack('<5Q', prepared) == (0, 2, leaf, 6, leaf),
            'lock held or prepared leaf did not survive ABA with a fresh generation')
    inverse = [0] * 512
    for page, frame in enumerate(layout):
        inverse[frame] = page + 1
    for name, offset, index in [('forward', 0x4000, layout), ('reverse', 0x5000, inverse)]:
        actual = read_memory(q, case, name, RESULTS + offset, 2 * len(index))
        require(actual == struct.pack(f'<{len(index)}H', *index), f'wrong final {name} index')


def check_pair(case, q):
    a, b, left, right, before, revoked, after, ro = struct.unpack(
        '<8Q', read_memory(q, case, 'pair', RESULTS + 64, 64))
    require((a, b) in ((1, 0), (0, 1)), f'wrong CAS winners: {a} {b}')
    winner = 2 + b
    require(left == right == 0x50000703 + winner * 4096, 'inconsistent logical descriptor')
    require(before == 0x600 + winner and after == 0x604, 'stale remote alias')
    # PAR_EL1.F and FST: translation fault L3 versus permission fault L3.
    require((revoked & 0x7f, ro & 0x7f) == (0x0f, 0x1f),
            f'unexpected remote PAR: {revoked:#x}, {ro:#x}')
    retries = struct.unpack('<2Q', read_memory(q, case, 'retries', RESULTS + 208, 16))
    return f' winner=cpu{b} remote={before:#x}->{after:#x} merge_retries={sum(retries)}'


def operations(layout):
    """Expected outcomes by construction, without decoding any guest result."""
    stream, oracle = bytearray(), []

    def op(kind, a, b, status, visible, raw):
        stream.extend(struct.pack('<3Q', kind, a, b) + b'\xff' * 24)
        oracle.append((status, visible, raw))

    for page in [0, 255, *layout[:14]]:
        page &= 255
        attr = 0x783 if page & 1 else 0x703
        logical = 0x50000000 + page * 4096 + attr
        raw = 0x41000000 + layout[page] * 4096 + attr
        hi = 0xdead0000 | page
        opaque = (hi << 32) | (logical - 1)
        # Half writes report the resulting word. CAS reports the old word.
        op(0, hi, 4, 0, hi << 32, hi << 32)
        op(0, logical, 0, 1, hi << 32, hi << 32)
        op(0, logical - 1, 0, 0, opaque, opaque)
        op(1, logical - 1, logical, 2, opaque, opaque)
        op(1, opaque, 0x50100703, 1, opaque, opaque)
        op(1, opaque, logical, 0, opaque, raw)
        op(1, raw, 0, 2, logical, raw)
        op(1, logical, logical ^ 128, 1, logical, raw)
        op(0, 0, 4, 1, logical, raw)
        op(0, logical - 1, 0, 0, logical - 1, logical - 1)
        op(0, 0, 2, 1, logical - 1, logical - 1)
        op(0, logical, 0, 0, logical, raw)
        op(1, logical, opaque, 0, logical, opaque)
        op(0, 0, 4, 0, logical - 1, logical - 1)
        op(1, logical - 1, 0x50000001, 1, logical - 1, logical - 1)
        op(1, logical - 1, 0, 0, logical - 1, 0)
    return stream, oracle


def test(work, qemu, accel, mode, pages, pair=False):
    explicit = mode == 'call'
    prefix = accel + ('-pair' if pair else '')
    label = prefix + '-' + mode
    case = work / label
    case.mkdir()
    obj, image = case / 'pt.o', case / 'pt.bin'
    layout = list(pages)
    if mode == 'duplicate':
        layout[-1] = layout[0]
    elif mode == 'outside':
        layout[-1] = 512
    (case / 'map.bin').write_bytes(struct.pack('<256H', *layout))
    stream, oracle = operations(pages)
    (case / 'ops.bin').write_bytes(stream)
    run([CLANG, '--target=aarch64-linux-gnu', '-c', *(['-DEXPLICIT'] if explicit else []),
         *(['-DPAIR'] if pair else []),
         ROOT / 'tests/hengelab/ghost_pt.S', '-o', obj])
    run(['llvm-objcopy', '-O', 'binary', '-j', '.text', obj, image])
    require(image.stat().st_size < RESULTS - ENTRY, 'test overlaps tables')
    if mode == 'rewrite':
        require(image.read_bytes() == (work / (prefix + '-fault') / 'pt.bin').read_bytes(),
                'rewrite must start from identical guest bytes')
        redirect_fixture(obj, image)
    kvm = accel == 'kvm'
    args = ['-machine', MACHINE + ',acpi=off', '-accel', 'kvm,kernel-irqchip=off' if kvm else 'tcg',
            '-cpu', 'host' if kvm else 'cortex-a72', '-m', '64M', '-smp', '2' if pair else '1', '-no-reboot',
            '-no-shutdown', '-device', f'loader,file={image},addr={ENTRY:#x},cpu-num=0,force-raw=on',
            '-device', f'loader,file=map.bin,addr={RESULTS + 0x4000:#x},force-raw=on',
            '-device', f'loader,file=ops.bin,addr={RESULTS + 0x6000:#x},force-raw=on']
    with launch(case, qemu, args) as (q, _):
        require(q.command('query-kvm')['enabled'] == kvm, 'wrong accelerator')
        if pair and kvm:
            hosts = sorted(os.sched_getaffinity(0))[-2:]
            threads = sorted(q.command('query-cpus-fast'), key=lambda row: row['cpu-index'])
            require(len(hosts) == len(threads) == 2, 'pair requires two available physical CPUs')
            for thread, host in zip(threads, hosts):
                tid = thread['thread-id']
                os.sched_setaffinity(tid, {host})
                require(os.sched_getaffinity(tid) == {host}, 'vCPU affinity failed')
        start = time.monotonic()
        q.command('cont')
        guest_shutdown(q)
        elapsed = time.monotonic() - start
        status = struct.unpack('<5Q', read_memory(q, case, 'result', RESULTS, 40))
        error = {'duplicate': 92, 'outside': 91}.get(mode, 0)
        require(status[:3] == (error, 519 if mode == 'fault' else 0, 0xace),
                f'{label}: stage, aborts, magic, ESR, PC = {list(map(hex, status))}')
        detail = ''
        if kvm:
            rows = q.command('query-stats', target='vcpu', providers=[{'provider': 'kvm'}])
            stats = [{s['name']: s['value'] for s in r['stats']} for r in rows]
            require(len(stats) == 1 + pair and all(s['el1_entries'] and not s['emulation_failures'] for s in stats)
                    and sum(s['stage1_faults'] for s in stats) == status[1], 'vCPU or fault mismatch')
            detail = f" entries={sum(s['el1_entries'] for s in stats)}"
            if pair:
                detail += f" overlap={sum(s['el1_parallel'] for s in stats)}"
        if error:
            require(not any(read_memory(q, case, 'tables', RESULTS + 4096, 3 * 4096)),
                    'rejected map published a descriptor')
            print(f'PASS {label} rejected before table publication', flush=True)
            return
        trace = read_memory(q, case, 'operations', RESULTS + 0x6000, len(stream))
        for i, want in enumerate(oracle):
            got = struct.unpack_from('<3Q', trace, 48 * i + 24)
            require(got == want, f'{label} operation {i}: {got} != {want}')
        detail += f' operations={len(oracle)}'
        # Independent physical readback: an inverse-codec bug cannot pass via round trip.
        leaves = struct.unpack('<512Q', read_memory(q, case, 'leaf', RESULTS + 0x3000, 4096))
        data = read_memory(q, case, 'scatter', 0x41000000, 2 << 20)
        expected = [0] * 512
        for i, frame in enumerate(layout):
            off = frame * 4096
            expected[i] = 0x41000000 + off + 0x703
            require(struct.unpack_from('<Q', data, off)[0] == 0x600 + i, f'wrong backing page {i}')
        for frame in set(range(512)) - set(layout):
            require(not any(data[frame * 4096:(frame + 1) * 4096]), f'changed guard page {frame}')
        expected[256] = expected[0]
        expected[0] = expected[1] | 0x80
        expected[257] = 0xdead0000abcd0000
        expected[259] = 0x50007702
        if pair:
            expected[258] = expected[4] | 0x80
            expected[260] = (0x2001 << 32) | 0x2000
            expected[261] = expected[4] | 0x80
            detail += check_pair(case, q)
            check_reuse(case, q, layout)
            detail += ' reuse=ABA-ok commit=busy-stale-retry'
        require(list(leaves) == expected, 'unexpected leaf, alias, protection or invalid descriptor')
        print(f'PASS {label} 256 pages, 256 guards, alias, BBM, RO, invalid, range, merge32; '
              f'guest faults={status[1]} wall={elapsed*1000:.2f}ms{detail}', flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--device', action='store_true', help='also test the currently loaded EL1 module')
    p.add_argument('--module', type=Path, default=ROOT / 'el1kvm.ko')
    p.add_argument('--seed', type=int, default=42, help='reproducible scattered frame layout')
    p.add_argument('--pair', action='store_true', help='also race two vCPUs and revoke their alias')
    args = p.parse_args()
    pages = random.Random(args.seed).sample(range(512), 256)
    print('Layout seed', args.seed, flush=True)
    qemu = shutil.which('qemu-system-aarch64')
    require(qemu, 'missing QEMU')
    with tempfile.TemporaryDirectory(prefix='ghost-pt-') as temp:
        for accel in (['tcg', 'kvm'] if args.device else ['tcg']):
            if accel == 'kvm':
                print('Live Build ID', module_id(args.module), flush=True)
                slots = Path(temp).resolve() / 'ghost-slots'
                run([CLANG, '-O2', '-std=gnu11', '-Wall', '-Wextra', '-Werror',
                     ROOT / 'tests/ghost_slots.c', '-o', slots])
                run([slots])
            for mode in ('duplicate', 'outside', 'call', 'fault', 'rewrite'):
                test(Path(temp).resolve(), qemu, accel, mode, pages)
            if args.pair:
                for mode in ('fault', 'rewrite'):
                    test(Path(temp).resolve(), qemu, accel, mode, pages, pair=True)


if __name__ == '__main__':
    main()
