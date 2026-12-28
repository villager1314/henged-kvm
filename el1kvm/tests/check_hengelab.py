#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Direct-boot HengeLab on a trusted ARM64 /dev/kvm test device."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

from check import CLANG, KDIR, ROOT, run
from check_device import module_id, open_event, read_event, task_time
from check_linux import kbuild
from check_qemu import guest_shutdown, require
from check_uefi import MACHINE, digest, launch
from linux_image import copy_busybox

LAB = ROOT / 'tests/hengelab'


def kernel(out):
    out.mkdir(parents=True, exist_ok=True)
    cfg = LAB / 'guest.config'
    stamp = out / 'hengelab.config'
    require(stamp.is_file() or not any(out.iterdir()), 'use an empty dedicated kernel directory')
    if not stamp.is_file() or stamp.read_bytes() != cfg.read_bytes() or not (out / '.config').exists():
        kbuild(out, out, 'allnoconfig', config=cfg)
        stamp.write_bytes(cfg.read_bytes())
    settings = (out / '.config').read_text().splitlines()
    for key in ('BLK_DEV_INITRD=y', 'NR_CPUS=8', 'ARM64_VA_BITS_39=y', 'ARM64_4K_PAGES=y'):
        require('CONFIG_' + key in settings, 'missing ' + key)
    kbuild(out, out, 'Image', config=cfg)


def initrd(work, out, busybox, recycle=False):
    flags = ['-DLAB_BUSYBOX'] if busybox else []
    if recycle:
        flags.append('-DLAB_RECYCLE')
    run([CLANG, '--target=aarch64-linux-gnu', '-isystem', KDIR / 'usr/include', '-ffreestanding',
         '-nostdlib', '-static', '-fno-builtin', '-fno-stack-protector', '-fuse-ld=lld', '-Wl,-e,_start',
         '-mgeneral-regs-only', '-O2', '-Wall', '-Wextra', '-Werror', *flags, LAB / 'init.c',
         '-o', work / 'init'])
    # gen_init_cpio -t sets the default timestamp, not the mtime of files.
    # Keep the generated PID 1 identical across paired kernel-module trials.
    os.utime(work / 'init', (0, 0))
    listing = ['dir /dev 0755 0 0', 'nod /dev/console 0600 0 0 c 5 1', 'nod /dev/null 0666 0 0 c 1 3',
               'file /init init 0755 0 0', 'dir /tmp 1777 0 0']
    if busybox:
        (work / 'bin').mkdir()
        copy_busybox(work, busybox)
        listing += ['dir /bin 0755 0 0', 'file /bin/busybox bin/busybox 0755 0 0',
                    'nod /dev/urandom 0666 0 0 c 1 9']
    (work / 'manifest').write_text('\n'.join(listing) + '\n')
    archive = work / 'init.cpio'
    with archive.open('wb') as f:
        subprocess.run([out / 'usr/gen_init_cpio', '-t', '0', 'manifest'], cwd=work, stdout=f, check=True)
    return archive


def boot(case, qemu, image, archive, n, busybox, timeout, recycle=False, pmu_cpus=None):
    case.mkdir()
    args = ['-machine', MACHINE + ',acpi=off', '-accel', 'kvm,kernel-irqchip=off', '-cpu', 'host',
            '-m', '256M', '-smp', str(n), '-no-reboot', '-no-shutdown', '-serial', 'file:uart',
            '-kernel', image, '-initrd', archive, '-append', 'console=ttyAMA0 panic=-1 rdinit=/init']
    with launch(case, qemu, args) as (q, _), ExitStack() as stack:
        require(q.command('query-kvm')['enabled'], 'not KVM')
        counters = []
        if pmu_cpus:
            threads = sorted(q.command('query-cpus-fast'), key=lambda t: t['cpu-index'])
            require([t['cpu-index'] for t in threads] == list(range(n)), 'unexpected vCPUs')
            for t, host in zip(threads, pmu_cpus, strict=False):
                tid = t['thread-id']
                os.sched_setaffinity(tid, {host})
                require(os.sched_getaffinity(tid) == {host}, 'vCPU pin failed')
                counters.append((tid, host, stack.enter_context(open_event(tid, 0)),
                                 stack.enter_context(open_event(tid, 1))))
            require(len(counters) == n, 'incomplete PMU coverage')
            before = {tid: task_time(tid)[0] for tid, *_ in counters}
        start = time.monotonic()
        q.end = start + timeout
        q.command('cont')
        guest_shutdown(q)
        elapsed = time.monotonic() - start
        pmu = [dict(host=host, cpu_ns=task_time(tid)[0] - before[tid], cycles=read_event(cycles),
                    instructions=read_event(insns)) for tid, host, cycles, insns in counters]
        q.end = time.monotonic() + 10
        rows = q.command('query-stats', target='vcpu', providers=[{'provider': 'kvm'}])
        (case / 'stats.json').write_text(json.dumps(rows))
        stats = [{s['name']: s['value'] for s in r['stats']} for r in rows]
        require(len(stats) == n and all(s['el1_entries'] and not s['emulation_failures'] for s in stats),
                'missing vCPU or emulation failure')
        text = (case / 'uart').read_text(errors='replace').replace('\r', '')
        require(text.count('LAB PASS\n') == 1 and 'LAB FAIL' not in text and 'Kernel panic' not in text
                and ('LAB BusyBox OK' in text) == busybox, 'guest verification failed')
        metrics = {k: int(v) for k, v in re.findall(r'^LAB (\w+)=(\d+)$', text, re.M)}
        expected = {'mask', 'getpid2048_ns', 'cntvct8192_ns', 'sleep8x1ms_ns', 'fork_affinity_ns'}
        if recycle:
            expected.add('recycle288_ns')
        require(metrics.keys() == expected and metrics['mask'] == (1 << n) - 1,
                'incomplete CPU or timing data')
        totals = {k: sum(s[k] for s in stats) for k in stats[0] if k in (
            'el1_entries', 'el1_relocks', 'el1_contended_ns', 'el1_fast_counter', 'el1_cntvct_reads',
            'el1_local_timer', 'el1_virt_gicc', 'el1_virt_gicd', 'mmio_exit_user', 'emulation_failures',
            'el1_ttbr0_writes', 'el1_ttbr1_writes', 'el1_tlbi_vmalle1', 'el1_view_evictions')}
        vm, = q.command('query-stats', target='vm', providers=[{'provider': 'kvm'}])
        audit = {s['name']: s['value'] for s in vm['stats'] if s['name'].startswith('el1_gpt_')}
        if audit:
            require(audit['el1_gpt_verified'] > 0 and not audit['el1_gpt_mismatch'],
                    f'data leaf audit failed: {audit}')
            require(sum(audit['el1_gpt_' + k] for k in ('verified', 'alias')) ==
                    sum(s['el1_ram_maps'] for s in stats), 'incomplete data leaf audit')
            if 'el1_gpt_published' in audit:
                require(audit['el1_gpt_published'] == audit['el1_gpt_verified'],
                        f'incomplete unique leaf publication: {audit}')
            totals.update(audit)
        print(f'PASS {case.name} {elapsed:.3f}s {metrics} {totals}', flush=True)
        result = dict(cpus=n, seconds=elapsed, guest=metrics, totals=totals, qemu=q.version)
        if pmu:
            result['vcpu_pmu'] = pmu
        return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel-dir', type=Path, required=True)
    p.add_argument('--build', action='store_true', help='build or refresh Image before testing')
    p.add_argument('--results', type=Path, required=True, help='new directory for this run')
    p.add_argument('--busybox', type=Path, help='trusted static ARM64 BusyBox')
    p.add_argument('--recycle', action='store_true', help='288 sequential child address spaces with COW checks')
    p.add_argument('--cpus', type=int, nargs='+', choices=(1, 2, 4, 8), default=[1, 2, 4, 8])
    p.add_argument('--pmu-cpus', type=int, nargs='+', help='pin vCPUs in order and require thread PMU cycles/instructions')
    p.add_argument('--repeat', type=int, default=1)
    p.add_argument('--timeout', type=float, default=40)
    p.add_argument('--module', type=Path, default=ROOT / 'el1kvm.ko')
    args = p.parse_args()
    out, work = args.kernel_dir.resolve(), args.results.resolve()
    require(args.repeat > 0 and args.timeout > 0 and len(set(args.cpus)) == len(args.cpus), 'bad options')
    if args.pmu_cpus:
        require(len(args.pmu_cpus) >= max(args.cpus) and len(set(args.pmu_cpus)) == len(args.pmu_cpus)
                and set(args.pmu_cpus) <= os.sched_getaffinity(0), 'need distinct available PMU CPUs')
    if args.build:
        kernel(out)
    image = out / 'arch/arm64/boot/Image'
    qemu = shutil.which('qemu-system-aarch64')
    require(qemu and image.is_file(), 'missing QEMU or Image; use --build on first run')
    build = module_id(args.module)
    work.mkdir(parents=True)
    archive = initrd(work, out, args.busybox, args.recycle)
    info = dict(module=build, kernel=digest(image), initrd=digest(archive), recycle=args.recycle,
                busybox=digest(work / 'bin/busybox') if args.busybox else None, runs=[])
    for i in range(args.repeat):
        for n in (args.cpus if not i % 2 else reversed(args.cpus)):
            require(module_id(args.module) == build, 'module changed')
            row = boot(work / f'run{i}-cpu{n}', qemu, image, archive, n, bool(args.busybox),
                       args.timeout, args.recycle, args.pmu_cpus)
            info['runs'].append(row)
            (work / 'summary.json').write_text(json.dumps(info, indent=2) + '\n')


if __name__ == '__main__':
    main()
