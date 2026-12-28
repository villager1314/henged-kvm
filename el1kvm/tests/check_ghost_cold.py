#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Cold reconstruction between independent QEMU instances, TCG by default."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import shutil
import struct

from check import CLANG, ROOT, run
from check_device import module_id
from check_ghost_pt import test as source_boot
from check_qemu import ENTRY, RESULTS, guest_shutdown, read_memory, require
from check_uefi import MACHINE, launch

PAGE = 4096
LOGICAL = 0x50000000
SCATTER = 0x41000000
INDEX_BYTES = 256 * 9 // 8


def pack_index(frames):
    if len(frames) != 256 or any(not 0 <= f < 512 for f in frames):
        raise ValueError('bad frame range')
    return sum(f << (9 * i) for i, f in enumerate(frames)).to_bytes(INDEX_BYTES, 'little')


def unpack_index(index):
    packed = int.from_bytes(index, 'little')
    return [(packed >> (9 * i)) & 511 for i in range(256)]


def fingerprint(epoch, index, leaf, data):
    # The caller retains this separately. Consistency check, not authentication.
    h = hashlib.sha256(struct.pack('<Q', epoch))
    for part in (index, leaf, data):
        h.update(part)
    return h.digest()


def restore(epoch, index, leaf, data, ticket):
    """Only stopped-source bytes and an external ticket; no seed, oracle or VM."""
    if epoch == 0 or epoch & 1:
        raise ValueError('uncommitted generation')
    if (len(index), len(leaf), len(data)) != (INDEX_BYTES, PAGE, 512 * PAGE):
        raise ValueError('incomplete snapshot')
    if fingerprint(epoch, index, leaf, data) != ticket:
        raise ValueError('snapshot mismatch')
    frames = unpack_index(index)
    inverse = {frame: page for page, frame in enumerate(frames)}
    if len(inverse) != 256:
        raise ValueError('ambiguous backing')
    logical = bytearray(leaf)
    for i, (word,) in enumerate(struct.iter_unpack('<Q', leaf)):
        if not word & 1:  # Opaque invalid entries retain all 64 bits.
            continue
        frame, flags = divmod(word - SCATTER, PAGE)
        if frame not in inverse or flags not in (0x703, 0x783):
            raise ValueError('unsupported leaf')
        struct.pack_into('<Q', logical, 8 * i, LOGICAL + PAGE * inverse[frame] + flags)
    ram = b''.join(data[f * PAGE:(f + 1) * PAGE] for f in frames)
    return bytes(logical), ram


def negative_controls(snapshot, ticket):
    epoch, index, leaf, data = snapshot
    frames = unpack_index(index)
    missing = min(set(range(512)) - set(frames))
    frames[0], frames[1] = frames[1], frames[0]
    mixed = pack_index(frames)
    frames[0] = frames[1]
    duplicate = pack_index(frames)
    absent = struct.pack('<Q', SCATTER + missing * PAGE + 0x703) + leaf[8:]
    bad_flags = bytes([leaf[0] ^ 4]) + leaf[1:]
    for reason, parts, external in [
        ('uncommitted generation', (epoch - 1, index, leaf, data), ticket),
        ('snapshot mismatch', (epoch - 2, index, leaf, data), ticket),
        ('snapshot mismatch', (epoch, mixed, leaf, data), ticket),
        ('incomplete snapshot', (epoch, index[:-1], leaf, data), ticket),
        ('ambiguous backing', (epoch, duplicate, leaf, data), None),
        ('unsupported leaf', (epoch, index, absent, data), None),
        ('unsupported leaf', (epoch, index, bad_flags, data), None),
    ]:
        # Fresh tickets for structural faults: do not just test the digest.
        try:
            restore(*parts, external if external is not None else fingerprint(*parts))
        except ValueError as exc:
            require(str(exc) == reason, f'wrong rejection: {exc}')
        else:
            raise AssertionError(f'accepted bad snapshot: {reason}')


def oracle():
    # Fixture contract, independent of physical layout and reconstruction.
    words = [LOGICAL + PAGE * i + 0x703 for i in range(256)] + [0] * 256
    words[256] = words[0]
    words[0] = words[1] | 0x80
    words[257] = 0xdead0000abcd0000
    words[258] = words[261] = words[4] | 0x80
    words[259] = 0x50007702
    words[260] = (0x2001 << 32) | 0x2000
    ram = bytearray(256 * PAGE)
    for i in range(256):
        struct.pack_into('<Q', ram, PAGE * i, 0x600 + i)
    return words, ram


def cold_boot(case, qemu, accel, image, leaf, ram):
    case.mkdir()
    (case / 'logical.bin').write_bytes(leaf)
    (case / 'ram.bin').write_bytes(ram)
    kvm = accel == 'kvm'
    args = ['-machine', MACHINE + ',acpi=off', '-accel', 'kvm,kernel-irqchip=off' if kvm else 'tcg',
            '-cpu', 'host' if kvm else 'cortex-a72', '-m', '320M', '-smp', '1', '-no-reboot',
            '-no-shutdown', '-device', f'loader,file={image},addr={ENTRY:#x},cpu-num=0,force-raw=on',
            '-device', f'loader,file=logical.bin,addr={RESULTS + 0x3000:#x},force-raw=on',
            '-device', f'loader,file=ram.bin,addr={LOGICAL:#x},force-raw=on']
    with launch(case, qemu, args) as (q, _):
        require(q.command('query-kvm')['enabled'] == kvm, 'wrong cold accelerator')
        q.command('cont')
        guest_shutdown(q)
        status = struct.unpack('<3Q', read_memory(q, case, 'status', RESULTS, 24))
        require(status == (0xace, 0x1234, 0x1234), f'cold status: {list(map(hex, status))}')
        probes = read_memory(q, case, 'probes', RESULTS + 0x4000, 512 * 24)
        require(read_memory(q, case, 'final-leaf', RESULTS + 0x3000, PAGE) == leaf, 'L3 changed')
        expected = bytearray(ram)
        struct.pack_into('<Q', expected, 4 * PAGE, 0x1234)
        require(read_memory(q, case, 'final-ram', LOGICAL, len(ram)) == expected, 'RAM mismatch')
        if kvm:
            rows = q.command('query-stats', target='vcpu', providers=[{'provider': 'kvm'}])
            stats = {s['name']: s['value'] for s in rows[0]['stats']}
            require(stats['el1_entries'] > 0 and not stats['emulation_failures'], 'cold KVM stats')
    for i, (read, write, value) in enumerate(struct.iter_unpack('<3Q', probes)):
        word = struct.unpack_from('<Q', leaf, i * 8)[0]
        for store, par in enumerate((read, write)):
            fault = not (word & 1) or (store and word & 128)
            if fault:
                require(par & 127 == (31 if word & 1 else 15), f'wrong fault at {i}: {par:#x}')
            else:
                require(not (par & 1) and (par & 0xfffffffff000) == (word & ~4095),
                        f'wrong translation at {i}: {par:#x}')
        require(value == (0x600 + ((word - LOGICAL) // PAGE) if word & 1 else 0), f'data at {i}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--results', required=True, type=Path, help='new directory, retains QMP captures')
    parser.add_argument('--seeds', nargs='+', type=int, default=[42])
    parser.add_argument('--device', action='store_true', help='also run with the currently loaded module')
    parser.add_argument('--module', type=Path, default=ROOT / 'el1kvm.ko')
    args = parser.parse_args()
    qemu = shutil.which('qemu-system-aarch64')
    require(qemu and len(set(args.seeds)) == len(args.seeds), 'need QEMU and unique seeds')
    out = args.results.resolve()
    out.mkdir(parents=True)
    obj, image = out / 'cold.o', out / 'cold.bin'
    run([CLANG, '--target=aarch64-linux-gnu', '-c', ROOT / 'tests/hengelab/ghost_cold.S', '-o', obj])
    run(['llvm-objcopy', '-O', 'binary', '-j', '.text', obj, image])
    require(image.stat().st_size < RESULTS - ENTRY, 'reader overlaps tables')
    words, ram = oracle()
    for accel in (['tcg', 'kvm'] if args.device else ['tcg']):
        build = module_id(args.module) if accel == 'kvm' else None
        print(f'Accelerator {accel} module={build}', flush=True)
        for seed in args.seeds:
            work = out / f'{accel}-{seed}'
            work.mkdir()
            pages = random.Random(seed).sample(range(512), 256)
            for mode in ('fault', 'rewrite'):
                if build:
                    require(module_id(args.module) == build, 'module changed')
                source_boot(work, qemu, accel, mode, pages, pair=True)
                # Source QEMU has exited. Only the files below feed reconstruction.
                src = work / f'{accel}-pair-{mode}'
                epoch, = struct.unpack_from('<Q', (src / 'reuse').read_bytes())
                index = pack_index(struct.unpack('<256H', (src / 'forward').read_bytes()))
                snapshot = (epoch, index, (src / 'leaf').read_bytes(), (src / 'scatter').read_bytes())
                ticket = fingerprint(*snapshot)
                (src / 'index9').write_bytes(index)
                (src / 'manifest.json').write_text(json.dumps(dict(epoch=epoch, sha256=ticket.hex(),
                    module=build, seed=seed, mode=mode, accelerator=accel), indent=2) + '\n')
                negative_controls(snapshot, ticket)
                decoded, payload = restore(*snapshot, ticket)
                require(decoded == struct.pack('<512Q', *words) and payload == ram, 'cold oracle mismatch')
                cold_boot(work / f'cold-{mode}', qemu, accel, image, decoded, payload)
                if build:
                    require(module_id(args.module) == build, 'module changed')
                print(f'PASS cold {accel} seed={seed} {mode} epoch={epoch} index={len(index)}B '
                      'probes=1024 aliases=2 negatives=7', flush=True)


if __name__ == '__main__':
    main()
