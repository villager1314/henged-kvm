# SPDX-License-Identifier: GPL-2.0-only
"""Read-only Sparse-Henge QMP samples. Counts measure frequency, not time."""
import json
from pathlib import Path
import time


def sample(command):
    threads = command('query-cpus-fast')
    scheduler = {}
    for cpu in threads:
        try:
            path = Path('/proc') / str(cpu['thread-id']) / 'schedstat'
            scheduler[cpu['qom-path']] = list(map(int, path.read_text().split()[:2]))
        except (OSError, KeyError, ValueError):
            scheduler = {}
            break
    def stats(target):
        return command('query-stats', target=target, providers=[{'provider': 'kvm'}])
    def values(row):
        return {s['name']: s['value'] for s in row['stats']}
    cpus = {row['qom-path']: values(row) for row in stats('vcpu')}
    if not cpus or len(cpus) != len(threads):
        raise ValueError('missing vCPU statistics')
    return {'time': time.monotonic(), 'cpus': cpus, 'vm': values(stats('vm')[0]),
            'scheduler': scheduler, 'io': {b['device']: b['stats']['rd_bytes']
                                          for b in command('query-blockstats') if 'device' in b}}


def summarize(a, b):
    dt = b['time'] - a['time']
    if dt <= 0 or not a['cpus'] or a['cpus'].keys() != b['cpus'].keys():
        raise ValueError('invalid interval or changed vCPU set')
    def delta(name):
        changes = [b['cpus'][k][name] - row[name] for k, row in a['cpus'].items()]
        if min(changes) < 0:
            raise ValueError(f'counter reset: {name}')
        return sum(changes)
    def ratio(x, y):
        return f'{x/y:.3%}' if y else 'n/a'
    print(f'{dt:.3f}s, {len(a["cpus"])} vCPUs; overlapping counters, not CPU time')
    if all(t.get('scheduler', {}).keys() == a['cpus'].keys() for t in (a, b)):
        for i, label in enumerate(('scheduled', 'runqueue wait')):
            ns = sum(b['scheduler'][k][i] - a['scheduler'][k][i] for k in a['cpus'])
            print(f'vCPU threads {label}: {ns/1e9:.3f} s aggregate')
    keys = ('run_calls', 'el1_entries', 'el1_local_regs', 'el1_local_loads',
            'el1_fast_indirect', 'el1_fast_mrs', 'el1_fast_daif', 'el1_fast_counter',
            'el1_fetch_faults', 'el1_data_faults', 'el1_ic_all', 'el1_ic_checks',
            'el1_ic_reloads', 'el1_cache_hits', 'el1_code_pages', 'el1_ram_maps',
            'mmio_exit_user', 'timer_notifications', 'el1_sys_traps', 'emulation_failures')
    names = next(iter(a['cpus'].values()))
    sysregs = sorted((k for k in names if k.startswith('el1_sys_') and k != 'el1_sys_traps'),
                     key=delta, reverse=True)
    for name in (*keys, *sysregs):
        n = delta(name)
        print(f'{name:24} {n:12,d} {n/dt:12,.1f}/s')
    if 'el1_decode_hits' in names:
        hits, misses = delta('el1_decode_hits'), delta('el1_decode_misses')
        print(f'decode cache: {hits} hits, {misses} misses, {ratio(hits, hits + misses)}')
    if 'el1_virt_gicc' in names:
        gicc, gicd = delta('el1_virt_gicc'), delta('el1_virt_gicd')
        print('virt GICv2 address bins: CPU', gicc, 'dist', gicd,
              'share of user MMIO', ratio(gicc + gicd, delta('mmio_exit_user')),
              'IAR reads', delta('el1_virt_iar'), 'EOIR writes', delta('el1_virt_eoir'))
        p, v, reads = (delta(k) for k in ('el1_cntpct_reads', 'el1_cntvct_reads', 'el1_timer_reads'))
        print('C timer path: CNTPCT', p, 'CNTVCT', v, 'other MRS', reads,
              'MSR', delta('el1_sys_timer') - reads, 'local reads', delta('el1_local_timer'))
    hits = delta('el1_cache_hits')
    fast = delta('el1_fast_counter')
    print('clone reuse:', ratio(hits, hits + delta('el1_code_pages')))
    print('indirect in gate:', ratio(delta('el1_fast_indirect'), delta('el1_indirect')))
    print('counter in gate (both clock types combined):', ratio(fast, fast + delta('el1_sys_counter')))
    print('system events outside local-reg shortcut:', delta('el1_sys_traps') - delta('el1_local_regs'))
    print('disk read bytes:', {k: v-a['io'][k] for k,v in b['io'].items() if k in a['io']})


def profile(command, seconds, save):
    if not 0 < seconds <= 300:
        raise ValueError('choose 0 < seconds <= 300')
    a = sample(command)
    time.sleep(seconds)
    b = sample(command)
    if save:
        with save.open('x') as f:
            json.dump([a, b], f, indent=2)
    summarize(a, b)
