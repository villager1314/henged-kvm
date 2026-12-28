#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Check guest L2 block/table BBM with a running remote vCPU on QEMU virt."""
import argparse
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import time

sys.dont_write_bytecode = True
from check import CLANG, run
from check_device import module_id
from check_qemu import ENTRY, RESULTS, guest_shutdown, read_memory, require
from check_smp import statistics
from check_uefi import launch


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cpus', nargs=2, type=int, default=sorted(os.sched_getaffinity(0))[-2:])
    parser.add_argument('--rounds', type=int, default=64)
    modes = {'all': 0, 'va': 1, 'va-asid': 2}
    parser.add_argument('--tlbi', choices=modes, default='all')
    parser.add_argument('--timeout', type=int, default=30)
    parser.add_argument('--kvm-build-id', help='use only this already-loaded el1kvm Build ID; default is TCG')
    args = parser.parse_args()
    require(len(set(args.cpus)) == 2 and set(args.cpus) <= os.sched_getaffinity(0),
            'choose two different available host CPUs')
    require(2 <= args.rounds <= 1024 and args.rounds % 2 == 0 and args.timeout > 0,
            'choose an even round count in 2..1024 and a positive timeout')
    qemu = shutil.which('qemu-system-aarch64')
    require(qemu, 'missing qemu-system-aarch64')
    kvm = args.kvm_build_id is not None
    if kvm:
        require(module_id(None) == args.kvm_build_id, 'live module does not match requested Build ID')
    with tempfile.TemporaryDirectory(prefix='el1kvm-smp-bbm-') as tmp:
        work = Path(tmp).resolve()
        obj, data = work / 'bbm.o', work / 'bbm.bin'
        run([CLANG, '-c', f'-DROUNDS={args.rounds}', f'-DBBM_TLBI={modes[args.tlbi]}',
             'tests/smp_bbm.S', '-o', obj])
        run(['llvm-objcopy', '-O', 'binary', '-j', '.text', obj, data])
        cmd = ['-machine', 'virt,gic-version=2,acpi=off',
               '-accel', 'kvm,kernel-irqchip=off' if kvm else 'tcg,thread=multi',
               '-cpu', 'host' if kvm else 'cortex-a57', '-m', '64M', '-smp', '2',
               '-no-reboot', '-no-shutdown', '-serial', 'none',
               '-device', f'loader,file={data},addr={ENTRY:#x},cpu-num=0,force-raw=on']
        with launch(work, qemu, cmd) as (q, _):
            require(q.command('query-kvm')['enabled'] == kvm, 'unexpected accelerator')
            threads = sorted(q.command('query-cpus-fast'), key=lambda c: c['cpu-index'])
            require([c['cpu-index'] for c in threads] == [0, 1], 'unexpected vCPU IDs')
            for thread, cpu in zip(threads, args.cpus):
                os.sched_setaffinity(thread['thread-id'], {cpu})
            q.end = time.monotonic() + args.timeout
            q.command('cont')
            while not any(e['event'] == 'SHUTDOWN' for e in q.events):
                require(not any(e['event'] == 'STOP' for e in q.events), 'early QEMU stop')
                q.events.append(q.message())
            guest_shutdown(q)
            debug = read_memory(q, work, 'bbm-results', RESULTS, 88)
            phase, ack, ready, failed, faults, samples, first, last, failed_phase, esr, far = (
                struct.unpack('<11Q', debug))
            require(not failed, f'failure {failed} phase {failed_phase}: ends={first:#x}/{last:#x} '
                    f'ESR={esr:#x} FAR={far:#x}')
            require(ready == 1 and phase == ack == 2 * args.rounds and
                    faults >= 4 * args.rounds and samples >= 2 * args.rounds,
                    f'incomplete run: {phase=} {ack=} {ready=} {faults=} {samples=}')
            if kvm:
                writer, reader = statistics(q, threads)
                tlbis = args.rounds * (1 if args.tlbi == 'all' else 512)
                require(writer['el1_sys_tlbi'] == tlbis and reader['el1_entries'] > 0 and
                        not (writer['emulation_failures'] or reader['emulation_failures']),
                        'module counters did not confirm the expected native run')
                print(f'KVM writer TLBI={writer["el1_sys_tlbi"]}, '
                      f'reader drain kicks={reader["el1_drain_kicks"]}, '
                      f'native overlaps={writer["el1_parallel"] + reader["el1_parallel"]}')
        if kvm:
            require(module_id(None) == args.kvm_build_id, 'live module changed during test')
        print(f'PASS {"el1kvm " + args.kvm_build_id if kvm else "MTTCG"}, CPUs {args.cpus}: '
              f'{args.tlbi}, {args.rounds // 2} block-to-table + {args.rounds // 2} table-to-block; '
              f'{faults} invalid-window faults, {samples} background sample pairs')


if __name__ == '__main__':
    main()
