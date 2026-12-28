# SPDX-License-Identifier: GPL-2.0-only
"""Check the shipping scanner without a download or an Arm data checkout."""
import csv
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import a64


def operand_volume(action, n):
    # Count legal tuples independently of the C predicates. Rn=31 is SP.
    # Status Rs must differ from each data register and any non-SP base.
    fractions = {
        'WRITEBACK': (32 + 31 * 31, 32**2),
        'PAIR_LOAD': (31, 32), 'FP_PAIR_LOAD': (31, 32),
        'PAIR_WB_LOAD': (32 * 31 + 31 * 31 * 30, 32**3),
        'PAIR_WB_STORE': (32**2 + 31 * 31**2, 32**3),
        'EXCL_STORE': ((32 + 31 * 31) * 31, 32**3),
        'EXCL_PAIR_STORE': ((32 + 31 * 31) * 31**2, 32**4),
    }
    num, den = fractions.get(action, (1, 1))
    a64.require(n % den == 0, action)
    return n // den * num


def check(work, clang, run, exhaustive):
    with (a64.DOC / 'rules.tsv').open() as stream:
        rules = [(int(r['mask'], 16), int(r['value'], 16), r['action'], r['encoding'])
                 for r in csv.DictReader(stream, delimiter='\t')]
    counts = a64.check_rules(rules)
    roots, nodes = a64.radix(rules)
    a64.prove(roots, nodes, rules, counts)
    a64.require((ROOT / 'a64_table.h').read_text() == a64.header(roots, nodes, a64.fast_guards(rules)), 'stale A64 table')
    with (a64.DOC / 'coverage.tsv').open() as stream:
        reported = {r['action']: int(r['words_before_operands']) for r in csv.DictReader(stream, delimiter='\t')}
    a64.require(reported == counts, 'stale A64 counts')
    legal = {key: operand_volume(key, n) for key, n in counts.items()}
    legal['UNDEF'] += 2**32 - sum(legal.values())
    test_data = ['static const struct rule rules[] = {']
    test_data += [f'{{0x{m:08x}U, 0x{v:08x}U, SH_A64_{a}}},' for m, v, a, _ in rules]
    test_data += ['};', 'static const unsigned long long volume[] = {']
    test_data += [f'[SH_A64_{a}] = {legal[a]}ULL,' for a in a64.ACTIONS]
    test_data += ['};', 'static const unsigned int disabled[] = {']
    with (a64.DOC / 'instructions.tsv').open() as stream:
        rows = list(csv.DictReader(stream, delimiter='\t'))
    # Some disabled extensions are aliases of a base instruction. Test the
    # actual overlapping word against the base rules, not the extension name.
    test_data += [f"0x{r['value']}U," for r in rows if not int(r['patterns'])]
    test_data += ['};']
    a64.require(len(rows) == 4485 and len(rules) == 1850, 'unexpected profile size')
    a64.require(counts.get('CRC32') == 8 * 32**3 and
                '#define SH_A64_ISAR0 0x0000000000010000ULL' in (ROOT / 'a64_profile.h').read_text(),
                'CRC32 declaration does not match the admitted opcode family')
    (work / 'a64_cases.inc').write_text('\n'.join(test_data) + '\n')
    exe = work / 'check-a64'
    run([clang, '-O3', '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-I', work,
         'tests/check_a64.c', '-o', exe])
    run([exe, *(['--exhaustive'] if exhaustive else [])])
    run([clang, '-O3', '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-DSH_TIMING', '-I', work,
         'tests/check_a64.c', '-o', exe])
    run([exe])
