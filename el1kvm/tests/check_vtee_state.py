#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the EL0 retry trace under TCG, optionally compare shadow KVM and UAPI."""
import argparse
from pathlib import Path
import re
import shutil
import struct
import subprocess

from check import CLANG, ROOT, run
from check_device import module_id
from check_qemu import ENTRY, RESULTS, guest_shutdown, read_memory, require
from check_uefi import MACHINE, launch


def boot(case, qemu, image, kvm, pc):
    case.mkdir()
    args = ['-machine', MACHINE + ',acpi=off', '-accel', 'kvm,kernel-irqchip=off' if kvm else 'tcg',
            '-cpu', 'host' if kvm else 'cortex-a72', '-m', '64M', '-smp', '1', '-no-reboot',
            '-no-shutdown', '-device', f'loader,file={image},addr={ENTRY:#x},cpu-num=0,force-raw=on']
    with launch(case, qemu, args) as (q, _):
        require(q.command('query-kvm')['enabled'] == kvm, 'wrong accelerator')
        q.command('cont')
        guest_shutdown(q)
        status = struct.unpack('<QQ', read_memory(q, case, 'status', RESULTS, 16))
        raw = read_memory(q, case, 'frames', RESULTS + 4096, 64 * 40)
        require(status == (0x5151, 0), f'incomplete trace: {status}')
    for i, frame in enumerate(struct.iter_unpack('<5Q', raw)):
        expected = ((0x56000031, pc + 8, 0, 256, 0x123456780000 + i // 2) if i % 2 else
                    (0x6234f887, pc, 0, 0, 0))
        require(frame == expected, f'{case.name} frame {i}: {frame} != {expected}')
    print(f'PASS {case.name}: 32 precise SYS64 retries and 32 SVC frames', flush=True)
    return raw


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--results', type=Path, required=True, help='new output directory')
    p.add_argument('--device', action='store_true', help='also use an already loaded shadow module')
    p.add_argument('--module', type=Path, default=ROOT / 'el1kvm.ko')
    p.add_argument('--repeat', type=int, default=1, help='direct device runs')
    p.add_argument('--require-eret-event', action='store_true',
                   help='require guest ERET to set the local event on all four endpoints')
    args = p.parse_args()
    qemu = shutil.which('qemu-system-aarch64')
    require(qemu and args.repeat > 0, 'need QEMU and positive repeat count')
    require(not args.require_eret_event or args.device, '--require-eret-event requires --device')
    work = args.results.resolve()
    work.mkdir(parents=True)
    obj, image = work / 'state.o', work / 'state.bin'
    asm = ROOT / 'tests/vtee_state.S'
    run([CLANG, '--target=aarch64-linux-gnu', '-DVTEE_BOOT', '-c', asm, '-o', obj])
    require('R_AARCH64_' not in run(['llvm-readelf', '-r', obj], capture=True), 'unlinked branch')
    run(['llvm-objcopy', '-O', 'binary', '-j', '.text', obj, image])
    symbols = run(['llvm-nm', obj], capture=True).splitlines()
    offset, = [int(row.split()[0], 16) for row in symbols if row.endswith(' user_read')]
    tcg = boot(work / 'tcg', qemu, image, False, ENTRY + offset)
    if not args.device:
        return
    build = module_id(args.module)
    (work / 'build-id').write_text(build + '\n')
    print('Live Build ID', build, flush=True)
    kvm = boot(work / 'kvm', qemu, image, True, ENTRY + offset)
    require(tcg == kvm, 'TCG and KVM guest exception records differ')
    probes = {'device': [ROOT / 'tests/vtee_state.c', asm], 'ledger': [ROOT / 'tests/vhw_cut.c']}
    for name, sources in probes.items():
        run([CLANG, '-O2', '-Wall', '-Wextra', '-Werror', '-std=gnu11', *sources, '-o', work / name])
    for i in range(args.repeat):
        for name in probes:
            require(module_id(args.module) == build, 'module changed')
            path = work / f'{name}-{i}.log'
            with path.open('x') as log:
                subprocess.run([work / name], stdout=log, stderr=subprocess.STDOUT, check=True, timeout=40)
            require(module_id(args.module) == build, 'module changed')
            text = path.read_text()
            print(text, end='', flush=True)
            if name == 'device' and args.require_eret_event:
                events = sorted(re.findall(r'^OBSERVE endpoint=(\d+) WFE trap index .*? ERET=(\d+)',
                                           text, re.MULTILINE))
                require(events == [(str(i), '2') for i in range(4)],
                        f'guest ERET did not set the expected local event: {events}')


if __name__ == '__main__':
    main()
