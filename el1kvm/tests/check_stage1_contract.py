#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Check the Stage-1 fault and execute-only contract against QEMU TCG and optionally EL1."""
import argparse
from pathlib import Path
import shutil
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
from check import CLANG, run
from check_device import module_id
from check_qemu import ENTRY, RESULTS, guest_shutdown, read_memory, require
from check_uefi import launch


def boot(case, qemu, image, kvm):
    case.mkdir()
    cmd = ['-machine', 'virt,gic-version=2,acpi=off',
           '-accel', 'kvm,kernel-irqchip=off' if kvm else 'tcg',
           '-cpu', 'host' if kvm else 'cortex-a57', '-m', '64M', '-smp', '1',
           '-no-reboot', '-no-shutdown', '-serial', 'none',
           '-device', f'loader,file={image},addr={ENTRY:#x},cpu-num=0,force-raw=on']
    with launch(case, qemu, cmd) as (q, _):
        require(q.command('query-kvm')['enabled'] == kvm, 'unexpected accelerator')
        q.command('cont')
        guest_shutdown(q)
        return struct.unpack('<8Q', read_memory(q, case, 'stage1', RESULTS, 64))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--module', type=Path, help='also run with this already-loaded EL1 module')
    args = p.parse_args()
    qemu = shutil.which('qemu-system-aarch64')
    require(qemu, 'missing qemu-system-aarch64')
    build = module_id(args.module) if args.module else None
    expected = (0x801, 0x809, 0x96000000, 0x96000004, 0x9200000e, 0x56000032, 0x1515, 1)
    with tempfile.TemporaryDirectory(prefix='el1kvm-stage1-contract-') as tmp:
        work = Path(tmp).resolve()
        obj, image = work / 'stage1.o', work / 'stage1.bin'
        run([CLANG, '-c', 'tests/stage1_contract.S', '-o', obj])
        require('R_AARCH64_' not in run(['llvm-readelf', '-r', obj], capture=True), 'unlinked guest image')
        run(['llvm-objcopy', '-O', 'binary', '-j', '.text', obj, image])
        for name in ('tcg', 'el1') if build else ('tcg',):
            if name == 'el1':
                require(module_id(args.module) == build, 'module changed before boot')
            result = boot(work / name, qemu, image, name == 'el1')
            require(result == expected, f'{name} PAR/ESR/EL0 status {tuple(map(hex, result))} '
                    f'!= {tuple(map(hex, expected))}')
            if name == 'el1':
                require(module_id(args.module) == build, 'module changed during boot')
            print(f'PASS {name}: TTBR1 fault priority (AT and load), EL0 execute-only and SVC', flush=True)


if __name__ == '__main__':
    main()
