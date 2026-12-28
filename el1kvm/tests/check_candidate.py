#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Run a single-build device acceptance batch. Never load or unload a module."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
from check import ROOT, module_sources, run
from check_device import module_id
from check_qemu import require


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def preflight(artifact):
    manifest = json.loads((artifact / 'manifest.json').read_text())
    ko = artifact / 'el1kvm.ko'
    require(digest(ko) == manifest['module_sha256'], 'artifact SHA-256 mismatch')
    notes = run(['llvm-readelf', '-n', ko], capture=True)
    modinfo = run(['llvm-readelf', '-p', '.modinfo', ko], capture=True)
    require(re.findall(r'Build ID:\s+([0-9a-f]+)', notes) == [manifest['build_id']],
            'artifact Build ID mismatch')
    require(re.findall(r'vermagic=(.+)', modinfo) == [manifest['vermagic']],
            'artifact vermagic mismatch')
    if 'modversions' in manifest['vermagic'].split():
        require(manifest.get('symbol_crc_count', 0) > 0, 're-export with working modpost and symbol CRCs')
    expected = {str(name) for name in module_sources('el1')}
    require(set(manifest['sources']) == expected, 'manifest does not contain the current module source set')
    stale = [name for name in sorted(expected) if digest(ROOT / name) != manifest['sources'][name]]
    require(not stale, f'current checkout differs from the candidate: {stale}')
    require(manifest['verification'] == {'kernel': True, 'sanitize': True, 'qemu_run': True},
            're-export with check.py --kernel --sanitize --qemu-run --artifacts')
    return manifest


def check_live(manifest):
    # GKI modules can work across releases. This is an identity check on
    # an already-loaded image, not a substitute for the kernel loader.
    require(Path('/sys/module/el1kvm').exists(), 'load the candidate normally before device validation')
    require(module_id(None) == manifest['build_id'],
            'loaded module Build ID differs from the candidate; no device tests were started')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--artifacts', type=Path, required=True, help='export from check.py --kernel --artifacts')
    p.add_argument('--results', type=Path, required=True, help='new directory for device evidence')
    p.add_argument('--cpus', type=int, nargs=2, default=sorted(os.sched_getaffinity(0))[-2:])
    args = p.parse_args()
    require(len(set(args.cpus)) == 2 and set(args.cpus) <= os.sched_getaffinity(0),
            'choose two distinct available host CPUs')
    artifact, results = args.artifacts.resolve(), args.results.resolve()
    results.mkdir()
    report = {'running_kernel': os.uname().release, 'artifacts': str(artifact), 'steps': {}}

    def save():
        tmp = results / 'device.tmp'
        tmp.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
        tmp.replace(results / 'device.json')

    def step(name, script, *opts):
        require(module_id(ko) == build, 'module changed before ' + name)
        path = results / (name + '.log')
        with path.open('x') as log:
            subprocess.run([sys.executable, 'tests/' + script, *opts], cwd=ROOT,
                           stdout=log, stderr=subprocess.STDOUT, check=True, timeout=240)
        require(module_id(ko) == build, 'module changed after ' + name)
        report['steps'][name] = {'status': 'pass', 'log_sha256': digest(path)}
        save()
        print(f'PASS {name}: {path}', flush=True)

    phase = 'preflight'
    try:
        manifest = preflight(artifact)
        build = manifest['build_id']
        ko = artifact / 'el1kvm.ko'
        cpus = list(map(str, args.cpus))
        report.update(build_id=build, module_sha256=manifest['module_sha256'],
                      vermagic=manifest['vermagic'], status='preflight')
        check_live(manifest)
        report['status'] = 'running'
        save()
        suites = [
            ('isolation-contract', 'check_isolation_contract.py', '--module', ko),
            ('stage1-contract', 'check_stage1_contract.py', '--module', ko),
            ('vtee-state', 'check_vtee_state.py', '--device', '--module', ko,
             '--require-eret-event', '--results', results / 'state'),
            ('functional', 'check_device.py', '--functional', '--module', ko),
            ('smp', 'check_smp.py', '--module', ko, '--cpus', *cpus, '--control', '--revoke'),
            ('ghost', 'check_ghost_pt.py', '--device', '--module', ko, '--pair'),
        ]
        suites += [('bbm-' + mode, 'check_smp_bbm.py', '--cpus', *cpus, '--rounds', rounds,
                    '--tlbi', mode, '--kvm-build-id', build)
                   for mode, rounds in (('all', '64'), ('va', '16'), ('va-asid', '16'))]
        for phase, script, *opts in suites:
            step(phase, script, *opts)
        phase = 'postflight'
        require(preflight(artifact) == manifest, 'artifact or sources changed during validation')
        check_live(manifest)
        report['status'] = 'pass'
        save()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        report.update(status='blocked' if phase == 'preflight' else 'failed', phase=phase, error=str(error))
        save()
        raise SystemExit(f'{report["status"].upper()} {phase}: {error}') from None


if __name__ == '__main__':
    main()
