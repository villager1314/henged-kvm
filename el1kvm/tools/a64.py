#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile pinned Arm A64 data into disjoint rules and a radix table.

Only the generator reads Arm data. See docs/a64/README.zh-CN.md.
"""
import argparse
import collections
import csv
import functools
import hashlib
import io
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT.parent / 'docs/a64'
DIGEST = {
    'Instructions.json': 'ff4fc8bb82e15ffa1831bfb234b20b445643ccd2c4656eabdd42e72bbef2fcd4',
    'Registers.json': '7aafe4e6efd26868f43c0006a15b228bba2e35d38ca732e2b8a41de66cc695d1',
    'Features.json': 'eb028558567cb3223a5ae18c1a613586dda110058faaf37352a013a60a8d07b4',
}
FEATURES = {'FEAT_FP', 'FEAT_AdvSIMD', 'FEAT_CRC32'}
ACTIONS = ('UNDEF SCALAR DIRECT MEMORY FP FP_MEMORY WRITEBACK PAIR_LOAD PAIR_WB_LOAD '
           'PAIR_WB_STORE FP_PAIR_LOAD EXCL_STORE EXCL_PAIR_STORE USER INDIRECT '
           'HINT BARRIER WAIT SVC HVC BRK ERET PSTATE SYSTEM SYSREG SMC EVENT CRC32').split()


def require(test, message):
    if not test:
        raise ValueError(message)


def source(directory, file):
    raw = (directory / file).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == DIGEST[file], f'unreviewed input {file}')
    return json.loads(raw)


def fmt(c):
    if c is None:
        return ''
    typ = c['_type'].split('.')[-1]
    if typ == 'Function':
        args = ','.join(map(fmt, c['arguments']))
        return args if c['name'] == 'IsFeatureImplemented' else f"{c['name']}({args})"
    if typ == 'BinaryOp':
        return f"({fmt(c['left'])} {c['op']} {fmt(c['right'])})"
    if typ == 'UnaryOp':
        return c['op'] + fmt(c['expr'])
    if typ in ('Bool', 'Identifier', 'Integer', 'Bits', 'Value'):
        return str(c['value'])
    if typ == 'Set':
        return '{' + ','.join(map(fmt, c['values'])) + '}'
    if typ == 'SquareOp':
        return fmt(c['var']) + '[' + ','.join(map(fmt, c['arguments'])) + ']'
    return json.dumps(c, separators=(',', ':'), sort_keys=True)


def conditions(nodes):
    parts = dict.fromkeys(fmt(n.get('condition')) for n in nodes)
    return ' && '.join(p for p in parts if p not in ('True', '')) or 'True'


def pattern(bits, pos=0):
    bits = bits.strip("'")
    require(set(bits) <= set('01x'), bits)
    return (int(''.join('0' if b == 'x' else '1' for b in bits), 2) << pos,
            int(bits.replace('x', '0'), 2) << pos)


def encoding(node):
    mask = value = occupied = 0
    for f in node['encoding']['values']:
        pos, width = f['range']['start'], f['range']['width']
        bits = f['value']['value']
        field = ((1 << width) - 1) << pos
        require(len(bits) == width + 2 and not (occupied & field), node['name'])
        occupied |= field
        m, v = pattern(bits, pos)
        mask |= m  # fixed 'should be' positions deliberately stay fixed
        value |= v
    require(occupied == 0xffffffff or node['_type'] != 'Instruction.Instruction', node['name'])
    return mask, value


# A cube (mask, value) denotes every w satisfying (w & mask) == value.
def narrow(cubes, tests):
    return [(m | a, v | b) for m, v in cubes for a, b in tests if not (v ^ b) & m & a]


def without(cubes, test):
    a, b = test
    out = []
    for m, v in cubes:
        if (v ^ b) & m & a:
            out.append((m, v))
            continue
        extra = a & ~m
        while extra:
            bit = 1 << (extra.bit_length() - 1)
            m |= bit
            v |= b & bit
            out.append((m, v ^ bit))
            extra ^= bit
    return out


def predicate(node, cubes, c, negate=False):
    if not cubes:
        return []
    typ = c['_type']
    if typ == 'AST.Bool':
        return cubes if c['value'] != negate else []
    if typ == 'AST.Function':
        require(c['name'] == 'IsFeatureImplemented', c)
        return cubes if (fmt(c) in FEATURES) != negate else []
    if typ == 'AST.UnaryOp' and c['op'] == '!':
        return predicate(node, cubes, c['expr'], not negate)
    require(typ == 'AST.BinaryOp', c)
    op, lhs, rhs = c['op'], c['left'], c['right']
    if op in ('&&', '||'):
        left = predicate(node, cubes, lhs, negate)
        if (op == '&&') != negate:
            return predicate(node, left, rhs, negate)
        return left + predicate(node, predicate(node, cubes, lhs, not negate), rhs, negate)
    require(op in ('==', '!=', 'IN') and lhs['_type'] == 'AST.Identifier', c)
    field, = [f['range'] for f in node['encoding']['values'] if f.get('name') == lhs['value']]
    rest, selected = cubes, []
    for val in rhs['values'] if op == 'IN' else [rhs]:
        require(len(val['value']) == field['width'] + 2, c)
        test = pattern(val['value'], field['start'])
        selected += narrow(rest, [test])
        rest = without(rest, test)
    return rest if (op == '!=') != negate else selected


# The open data omits operational ASL. These extra constraints implement
# base A64 decode restrictions. Register overlap checks live in a64_policy.h.
def constrain(group, name, bits, cubes):
    op = name.split('_')[0]
    size, q = 3 << 22, 1 << 30
    notes = []

    def exclude(mask, value, note):
        nonlocal cubes
        nodes = without(cubes, (mask, value))
        if nodes != cubes:
            notes.append(note)
        cubes = nodes

    def fix(mask, value, note):
        nonlocal cubes
        nodes = narrow(cubes, [(mask, value)])
        if nodes != cubes:
            notes.append(note)
        cubes = nodes

    if group == 'log_imm':
        # DecodeBitMasks: no zero-length element or all-ones element.
        for imms in (31, 47, 55, 59, 61, 62, 63):
            exclude((1 << 22) | (63 << 10), imms << 10, f'N:imms!={imms}')
        exclude((1 << 22) | (63 << 10), (1 << 22) | (63 << 10), 'N:imms!=127')
    if group == 'bitfield' and not bits >> 31:
        fix(0x208000, 0, 'immr,imms<32')
    if group in ('log_shift', 'addsub_shift') and not bits >> 31:
        fix(0x8000, 0, 'imm6<32')
    if group == 'addsub_shift':
        exclude(size, size, 'shift!=3')
    if group == 'addsub_ext':
        exclude(6 << 10, 6 << 10, 'imm3<6')
        exclude(7 << 10, 5 << 10, 'imm3!=5')
    if group == 'ldst_regoff':
        fix(1 << 14, 1 << 14, 'option[1]=1')
    if group in ('asisdlse', 'asisdlsep') and op not in ('LD1', 'ST1'):
        exclude(q | (3 << 10), 3 << 10, 'Q:size!=0:3')
    if group == 'float2fix' and not bits >> 31:
        fix(1 << 15, 1 << 15, 'scale>=32')
    if group in ('asisdone', 'asimdins'):
        width = {'SMOV_asimdins_W_w': 2, 'SMOV_asimdins_X_x': 3,
                 'UMOV_asimdins_W_w': 3}.get(name, 4)
        exclude(((1 << width) - 1) << 16, 0, f'imm5[{width-1}:0]!=0')
        if group == 'asimdins' and op == 'DUP':
            exclude(q | (7 << 16), 0, 'Q=1 or imm5[2:0]!=0')
    if group == 'asimdext':
        exclude(q | (1 << 14), 1 << 14, 'Q=1 or imm4<8')
    if group in ('asimdshf', 'asisdshf'):
        if name.endswith(('_N', '_L')):
            fix(1 << 22, 0, 'immh<8')
        if name.endswith('_C'):
            exclude(12 << 19, 0, 'immh>=4')
        if group == 'asimdshf':
            exclude(q | (1 << 22), 1 << 22, 'Q=1 or immh<8')
    if group in ('asimdelem', 'asisdelem') and op.startswith('F'):
        exclude((1 << 22) | (1 << 21), (1 << 22) | (1 << 21), 'sz:L!=1:1')
        if group == 'asimdelem':
            exclude(q | (1 << 22), 1 << 22, 'Q=1 or sz=0')
    elif group in ('asimdelem', 'asisdelem', 'asisddiff') or (
            group in ('asimddiff', 'asimdsame', 'asisdsame') and op.startswith(('SQDM', 'SQRDM'))):
        exclude(size, 0, 'size!=0')
        exclude(size, size, 'size!=3')
    elif group == 'asimdall' and not op.startswith('F'):
        exclude(size, size, 'size!=3')
        exclude(q | size, 2 << 22, 'Q=1 or size!=2')
    elif group in ('asimddiff', 'asimdsame') and op in ('PMUL', 'PMULL'):
        fix(size, 0, 'size=0')
    elif group == 'asimddiff' or (group == 'asisdmisc' and name.endswith('_N') and op != 'FCVTXN'):
        exclude(size, size, 'size!=3')
    elif group == 'asimdperm':
        exclude(q | size, size, 'Q=1 or size!=3')
    elif group in ('asimdmisc', 'asimdsame'):
        if op in ('CNT', 'REV16'):
            fix(size, 0, 'size=0')
        elif op == 'REV32':
            fix(1 << 23, 0, 'size<2')
        elif op in ('URECPE', 'URSQRTE'):
            fix(1 << 22, 0, 'sz=0')
        elif op in ('FCVTN', 'FCVTL', 'FCVTXN', 'NOT', 'RBIT', 'AND', 'BIC', 'ORR', 'ORN',
                    'EOR', 'BSL', 'BIT', 'BIF'):
            pass
        elif op.startswith('F') or op in ('SCVTF', 'UCVTF'):
            exclude(q | (1 << 22), 1 << 22, 'Q=1 or sz=0')
        elif op in ('SUQADD', 'USQADD', 'SQABS', 'SQNEG', 'CMGT', 'CMGE', 'CMEQ', 'CMLE',
                    'CMLT', 'ABS', 'NEG', 'SQADD', 'SQSUB', 'UQADD', 'UQSUB', 'SSHL', 'USHL',
                    'SQSHL', 'UQSHL', 'SRSHL', 'URSHL', 'SQRSHL', 'UQRSHL', 'ADD', 'SUB',
                    'CMTST', 'ADDP', 'CMHI', 'CMHS'):
            exclude(q | size, size, 'Q=1 or size!=3')
        else:
            exclude(size, size, 'size!=3')
    return cubes, ' && '.join(notes)



def policy(top, group, name, cond):
    op = name.split('_')[0]
    if top in ('dpreg', 'dpimm'):
        return 'CRC32' if op.startswith('CRC32') else 'SCALAR'
    if top == 'simd_dp':
        return 'FP'
    if top == 'ldst':
        fp = 'FEAT_FP' in cond or 'FEAT_AdvSIMD' in cond
        if group == 'ldst_unpriv':
            return 'USER'
        if group in ('ldstexclp', 'ldstexclr'):
            if op.startswith('ST'):
                return 'EXCL_PAIR_STORE' if group == 'ldstexclp' else 'EXCL_STORE'
            return 'PAIR_LOAD' if group == 'ldstexclp' else 'MEMORY'
        if group.startswith(('ldstpair_', 'ldstnapair_')):
            wb = group.endswith(('_post', '_pre'))
            if op.startswith('LD'):
                if fp:
                    return 'FP_PAIR_LOAD'
                return 'PAIR_WB_LOAD' if wb else 'PAIR_LOAD'
            if wb and not fp:
                return 'PAIR_WB_STORE'
        if group in ('ldst_immpre', 'ldst_immpost') and not fp:
            return 'WRITEBACK'
        return 'FP_MEMORY' if fp else 'MEMORY'
    if top == 'reserved':
        return 'UNDEF'
    require(top == 'control', name)
    if group in ('condbranch', 'branch_imm', 'compbranch', 'testbranch'):
        return 'DIRECT'
    if group == 'branch_reg':
        return {'BR': 'INDIRECT', 'BLR': 'INDIRECT', 'RET': 'INDIRECT',
                'ERET': 'ERET', 'DRPS': 'UNDEF'}[op]
    if group == 'exception':
        return {'SVC': 'SVC', 'HVC': 'HVC', 'BRK': 'BRK', 'HLT': 'UNDEF',
                'SMC': 'SMC', 'DCPS1': 'UNDEF', 'DCPS2': 'UNDEF', 'DCPS3': 'UNDEF'}[op]
    if group == 'hints':
        if op in ('WFI', 'WFE'):
            return 'WAIT'
        return 'EVENT' if op in ('SEV', 'SEVL') else 'HINT'
    return {'pstate': 'PSTATE', 'barriers': 'BARRIER', 'systeminstrs': 'SYSTEM',
            'systemmove': 'SYSREG'}[group]


def dependency(top, group, op, cond):
    # This is a model-specific dependency axis, independent of decode admission.
    if top in ('dpimm', 'dpreg'):
        if any(f in cond for f in ('FEAT_PAuth', 'FEAT_MTE', 'FEAT_GCS')):
            return 'extension-state'
        return 'local'
    if top == 'ldst':
        return 'translation+FP' if ('FEAT_FP' in cond or 'FEAT_AdvSIMD' in cond) else 'translation'
    if top in ('sve', 'sme', 'simd_dp'):
        return {'sve': 'SVE-control', 'sme': 'SME-control', 'simd_dp': 'FP-control'}[top]
    if top == 'reserved':
        return 'exception'
    if op == 'HVC':
        return 'EL2-call'
    if op == 'SMC':
        return 'EL3-call'
    if group in ('systeminstrs', 'systemmove', 'systemmovepr', 'syspairinstrs', 'pstate'):
        return 'by-accessor'
    if group in ('hints', 'extendedhints', 'systeminstrswithreg'):
        if op in ('WFE', 'WFI', 'WFET', 'WFIT'):
            return 'wait-trap'
        if op in ('SEV', 'SEVL'):
            return 'event-register'
        return 'hint'
    if group == 'barriers':
        return 'order'
    if op in ('BR', 'BLR', 'RET'):
        return 'target'
    if group in ('branch_imm', 'condbranch', 'compbranch', 'testbranch', 'compbranch_imm', 'compbranch_regs2'):
        return 'pc-relative'
    if group in ('exception', 'compfault_imm', 'compfault_regs', 'testfault') or op.startswith(('ERET', 'DRPS')):
        return 'exception'
    return 'extension-state'


def walk(node, parents=()):
    yield node, parents
    for child in node.get('children', ()):
        yield from walk(child, (*parents, node))


def instructions(directory):
    source(directory, 'Features.json')
    data = source(directory, 'Instructions.json')
    a64, = [s for s in data['instructions'] if s['name'] == 'A64']
    rows, aliases, rules, specific = [], [], [], []
    for node, parents in walk(a64):
        name = node['name']
        if node['_type'] == 'Instruction.InstructionAlias':
            aliases.append((name, parents[-1]['name'], node['operation_id'], fmt(node['condition']),
                            fmt(node['preferred'])))
            continue
        if node['_type'] != 'Instruction.Instruction':
            continue
        top, group = parents[1]['name'], parents[-1]['name']
        mask, bits = encoding(node)
        cond = conditions((*parents, node))
        cubes = [(mask, bits)]
        for ancestor in (*parents, node):
            a, b = encoding(ancestor)
            require((mask & a, bits & a) == (a, b), name)
            cubes = predicate(ancestor, cubes, ancestor['condition'])
        notes = ''
        op = name.split('_')[0]
        if cubes:
            action = policy(top, group, name, cond)
            cubes, notes = constrain(group, name, bits, cubes)
            if group == 'hints':
                if op == 'HINT':
                    require(len(specific) == 7, specific)
                    for test in specific:
                        cubes = without(cubes, test)
                    notes = 'remaining base HINT space'
                else:
                    specific.extend(cubes)
            require(cubes, name)
            rules.extend((m, v, action, name) for m, v in cubes)
        elif group == 'hints':
            action = 'HINT_COMPAT'  # covered by the generic base HINT encoding
        else:
            action = 'DISABLED'
        rows.append((name, node['operation_id'], top, group, f'{mask:08x}', f'{bits:08x}', cond,
                     dependency(top, group, op, cond), action, notes, len(cubes)))
    require((len(rows), len(aliases), len(set(r[0] for r in rows))) == (4485, 318, 4485), 'A64 totals')
    require(sum(row[-1] > 0 for row in rows) == 1047, 'unexpected profile')
    return rows, aliases, rules


def check_rules(rules):
    buckets = collections.defaultdict(list)
    for mask, value, action, name in rules:
        require(value & ~mask == 0 and action in ACTIONS, name)
        for key in range(256):
            if (key << 24 ^ value) & mask & 0xff000000:
                continue
            for m, v, n in buckets[key]:
                require((v ^ value) & m & mask, f'overlap {name}/{n} at {v | value:08x}')
            buckets[key].append((mask, value, name))
    counts = collections.Counter()
    for mask, _, action, _ in rules:
        counts[action] += 1 << (32 - mask.bit_count())
    counts['UNDEF'] += (1 << 32) - sum(counts.values())
    return counts



def radix(rules):
    """Top 10 bits, then shared 4-bit nodes. Leaves are action numbers <32."""
    nodes = {}

    @functools.cache
    def split(items, root=False):
        if not items:
            return 0
        if not items[0][0]:
            require(len(items) == 1, items)
            return items[0][2]
        width = 10 if root else 4
        shift = max(0, max(m for m, _, _ in items).bit_length() - width)
        select = ((1 << width) - 1) << shift
        bins = [[] for _ in range(1 << width)]
        for m, v, a in items:
            unknown = (select & ~m) >> shift
            fixed = (select & v) >> shift
            p = unknown
            while True:
                bins[fixed | p].append((m & ~select, v & ~select, a))
                if p == 0:
                    break
                p = (p - 1) & unknown
        children = tuple(split(tuple(sorted(group))) for group in bins)
        if root:
            require(shift == 22, 'root')
            return children
        if len(set(children)) == 1:
            return children[0]
        idx = nodes.setdefault(children, len(nodes) + 1)
        require(idx < 2048, 'node ID overflow')
        return (idx << 5) | shift

    roots = split(tuple((m, v, ACTIONS.index(a)) for m, v, a, _ in rules if a != 'UNDEF'), True)
    return roots, list(nodes)


def prove(roots, nodes, rules, counts):
    """Independent partition check. Visit all reachable paths and intersect
    each with every compatible input rule. No enumeration of arbitrary GPRs.
    """
    buckets = [[] for _ in roots]
    for m, v, a, n in rules:
        for i in range(len(roots)):
            if not ((i << 22) ^ v) & m & 0xffc00000:
                buckets[i].append((m, v, a, n))
    measured = collections.Counter()
    leaves = 0

    def visit(tag, mask, value, candidates, depth):
        nonlocal leaves
        if tag < 32:
            leaves += 1
            action = ACTIONS[tag]
            volume = 1 << (32 - mask.bit_count())
            covered = 0
            for m, v, a, n in candidates:
                require(a == action, f'{n} routes to {action} instead of {a}')
                covered += 1 << (32 - (m | mask).bit_count())
            require(not tag or covered == volume, f'uncovered path {value:08x}/{mask:08x}')
            measured[action] += volume
            return
        shift, children = tag & 31, nodes[(tag >> 5) - 1]
        field = 15 << shift
        require(depth < 6 and field & ~mask, f'loop at {tag}')
        for i, child in enumerate(children):
            word = i << shift
            if (word ^ value) & field & mask:
                continue
            matches = [(m, v, a, n) for m, v, a, n in candidates if not (v ^ word) & m & field]
            visit(child, mask | field, value | word, matches, depth + 1)

    for i, tag in enumerate(roots):
        visit(tag, 0xffc00000, i << 22, buckets[i], 0)
    require(measured == counts and sum(measured.values()) == 1 << 32, (measured, counts))
    print(f'PASS {len(rules)} disjoint patterns, {leaves} radix paths, 2^32 words (before operand checks)')


def fast_guards(rules):
    """For each 11-bit prefix, admit at most one cube requiring zero bits.
    A guard miss always goes through the complete classifier. In particular,
    never shortcut the classes with register-overlap or system checks.
    """
    direct = {'SCALAR', 'DIRECT', 'MEMORY', 'FP', 'FP_MEMORY'}
    buckets = [[] for _ in range(2048)]
    for mask, value, action, _ in rules:
        if action == 'UNDEF':
            continue
        free = (~mask & 0xffffffff) >> 21
        part = free
        while True:
            buckets[(value >> 21) | part].append((mask, value, action))
            if not part:
                break
            part = (part - 1) & free
    guards = []
    for prefix, group in enumerate(buckets):
        tests = [mask & 0x1fffff for mask, value, action in group
                 if action in direct and not value & 0x1fffff]
        # 0 = always mark. Bit 21 forces full decode. Bit 31 allows a
        # matching word through. Pick the widest eligible source rule.
        guard = (0x80000000 | min(tests, key=int.bit_count)) if tests else (1 << 21 if group else 0)
        guards.append(guard)
        if guard >> 31:
            mask, bits = 0xffe00000 | guard, prefix << 21
            require(any(a in direct and m & mask == m and bits & m == v for m, v, a in group),
                    f'unguarded native prefix {prefix}')
    # The common indirect forms also bypass the radix walk, only to emit
    # a checked marker. Require exact agreement with the source masks.
    indirect = {(m, v) for m, v, a, _ in rules if a == 'INDIRECT'}
    require(indirect == {(0xfffffc1f, v) for v in (0xd61f0000, 0xd63f0000, 0xd65f0000)}, indirect)
    return guards


def header(roots, nodes, guards):
    lines = ['/* SPDX-License-Identifier: BSD-3-Clause */',
             '/* Generated by tools/a64.py. Do not edit. AARCHMRS 2026-12_rel.',
             ' * Copyright 2010-2026 Arm Limited or its affiliates.',
             ' * See ../docs/a64/LICENSE.Arm for terms and disclaimer. */',
             '#ifndef SH_A64_TABLE_H', '#define SH_A64_TABLE_H', '', 'enum sh_a64_action {']
    lines.extend(f'\tSH_A64_{action} = {i},' for i, action in enumerate(ACTIONS))
    lines += ['};', '', 'static const unsigned short sh_a64_root[1024] = {']
    for i in range(0, len(roots), 16):
        lines.append('\t' + ', '.join(map(str, roots[i:i + 16])) + ',')
    lines += ['};', '', 'static const unsigned short sh_a64_nodes[][16] = {']
    for node in nodes:
        lines.append('\t{ ' + ', '.join(map(str, node)) + ' },')
    lines += ['};', '', 'static const unsigned int sh_a64_guard[2048] = {']
    for i in range(0, len(guards), 8):
        lines.append('	' + ', '.join(f'0x{x:08x}U' if x else '0' for x in guards[i:i + 8]) + ',')
    lines += ['};', '', '#endif', '']
    return '\n'.join(lines)



def field_bits(v, var, idx):
    if v['_type'] == 'Values.Value':
        return v['value'].strip("'")
    if v['_type'] == 'Values.EquationValue':
        part, = v['slice']
        if v['value'] != var:
            require(v['value'] in ('op1', 'op2', 'Cm'), v)
            return 'x' * part['width']
        return f"{idx >> part['start']:032b}"[-part['width']:]
    require(v['_type'] == 'Values.Group', v)
    parts = re.findall(r"'[01]+'|[mnp]\[\d+(?::\d+)?\]", v['value'])
    require(':'.join(parts) == v['value'], v)
    result = ''
    for token in parts:
        if token.startswith("'"):
            result += token.strip("'")
        else:
            require(token[0] == var, token)
            ends = list(map(int, token[2:-1].split(':')))
            result += f'{idx >> ends[-1]:032b}'[-(ends[0] - ends[-1] + 1):]
    return result


# Keys are architectural encodings, independent of KVM's timer ID numbering.
VIRTUAL = {
    (3, 0, 1, 0, 0): 'SCTLR', (3, 0, 1, 0, 2): 'CPACR',
    (3, 0, 2, 0, 0): 'TTBR0', (3, 0, 2, 0, 1): 'TTBR1', (3, 0, 2, 0, 2): 'TCR',
    (3, 0, 4, 0, 0): 'SPSR', (3, 0, 4, 0, 1): 'ELR', (3, 0, 4, 1, 0): 'SP_EL0',
    (3, 0, 4, 2, 0): 'SPSel', (3, 0, 5, 2, 0): 'ESR', (3, 0, 6, 0, 0): 'FAR',
    (3, 0, 7, 4, 0): 'PAR', (3, 0, 10, 2, 0): 'MAIR', (3, 0, 12, 0, 0): 'VBAR',
    (3, 0, 13, 0, 1): 'CONTEXTIDR', (3, 0, 13, 0, 4): 'TPIDR_EL1',
    (3, 0, 14, 1, 0): 'CNTKCTL', (3, 2, 0, 0, 0): 'CSSELR',
    (3, 3, 13, 0, 2): 'TPIDR_EL0', (3, 3, 13, 0, 3): 'TPIDRRO_EL0',
    (2, 0, 0, 2, 2): 'MDSCR', (2, 0, 0, 2, 0): 'MDCCINT',
    (2, 0, 1, 0, 4): 'OSLAR-to-OSLSR', (2, 0, 1, 1, 4): 'OSLSR',
    (3, 0, 5, 1, 0): 'AFSR0', (3, 0, 5, 1, 1): 'AFSR1', (3, 0, 10, 3, 0): 'AMAIR',
}


def accessor_action(kind, key):
    if kind == 'MSRimmediate':
        if key[:3] == (0, 3, 4) and key[4] in (6, 7):
            return 'DAIF-imm'
        if key[:3] == (0, 0, 4) and key[4] == 5:
            return 'SPSel-imm'
        return 'UNDEF'
    if None in key:
        return 'implementation-defined:UNDEF'
    o, a, n, m, b = key
    if kind == 'TLBI' and (o, a, n) == (1, 0, 8) and m in (3, 7) and b not in (4, 6):
        return 'TLBI-all' if not b else 'TLBI-ASID' if b == 2 else 'TLBI-VA'
    if kind == 'DC':
        if key == (1, 3, 7, 4, 1):
            return 'ZVA'
        if key in ((1, 3, 7, 10, 1), (1, 3, 7, 11, 1), (1, 3, 7, 14, 1), (1, 0, 7, 6, 1)):
            return 'DC-maint'
        if key in ((1, 0, 7, 6, 2), (1, 0, 7, 10, 2), (1, 0, 7, 14, 2)):
            return 'DC-set-way-coherent'
    if kind == 'IC':
        return 'IC-VA' if a == 3 else 'IC-all'
    if kind == 'AT' and (o, a, n, m) == (1, 0, 7, 8) and b < 4:
        return 'AT-S1-PAR'
    if kind not in ('MRS', 'MSRregister'):
        return 'UNDEF'
    if key == (3, 3, 4, 2, 0):
        return 'NZCV'
    if key == (3, 3, 4, 2, 1):
        return 'DAIF-reg'
    if key in ((3, 3, 4, 4, 0), (3, 3, 4, 4, 1)):
        return 'FP-control'
    if key == (3, 0, 1, 0, 1):
        return 'virtual:ACTLR' if kind == 'MRS' else 'write-ignore'
    if key in ((2, 0, 1, 0, 0), (2, 0, 7, 14, 6)):
        return 'read-zero'
    if key in ((2, 0, 1, 3, 4), (2, 0, 1, 4, 4), (2, 0, 7, 8, 6), (2, 0, 7, 9, 6)):
        return 'RAZ-WI'
    if (o, a, n, b) == (2, 3, 0, 0) and m in (1, 4, 5):
        return 'DCC-TDCC-RAZ-WI'
    if key in VIRTUAL:
        return 'virtual:' + VIRTUAL[key]
    if (o, a, n, m) == (2, 0, 0, 0) and b in (4, 5, 6, 7):
        return 'debug-disabled-state'
    if (o, a, n) == (3, 3, 14) and m in (0, 2, 3) and b < 3:
        return 'timer'
    if kind == 'MRS':
        if key == (3, 0, 4, 2, 2):
            return 'CurrentEL'
        if key in ((3, 0, 0, 0, 0), (3, 0, 0, 0, 5), (3, 0, 0, 0, 6),
                   (3, 1, 0, 0, 0), (3, 1, 0, 0, 1), (3, 1, 0, 0, 7),
                   (3, 3, 0, 0, 1), (3, 3, 0, 0, 7)) or ((o, a, n) == (3, 0, 0) and 1 <= m <= 7):
            return 'synthetic-ID'
    return 'UNDEF'


def registers(directory):
    rows = []
    count = 0
    for reg in source(directory, 'Registers.json'):
        for acc in reg.get('accessors') or []:
            if not (acc.get('name') or '').startswith('A64.'):
                continue
            count += 1
            kind = acc['name'][4:]
            enc, = acc['encoding']
            var = acc.get('index_variable')
            cond = conditions([reg, acc])
            # Explicit structural evidence, not a claim that a trap always fires.
            tree = json.dumps(acc['access'], separators=(',', ':'))
            refs = sorted(set(re.findall(r'"([a-zA-Z0-9_]*EL2[a-zA-Z0-9_]*)"', tree)))
            if acc['access'] is None:
                refs = ['no-access-tree']
            for bounds in acc.get('indexes', [dict(start=0, width=1)]):
                for idx in range(bounds['start'], bounds['start'] + bounds['width']):
                    fields = []
                    for label, width in [('op0', 2), ('op1', 3), ('CRn', 4), ('CRm', 4), ('op2', 3)]:
                        v = enc['encodings'].get(label)
                        s = field_bits(v, var, idx) if v else 'x' * width
                        require(len(s) == width and set(s) <= set('01x'), (label, s, v))
                        fields.append(s)
                    key = tuple(int(s, 2) if 'x' not in s else None for s in fields)
                    asm = enc['asmvalue'] or reg['name']
                    if var:
                        asm = asm.replace(f'<{var}>', str(idx))
                    target = 'EL2' if asm.endswith(('_EL2', '_EL12', '_EL02')) or key[1] in (4, 5) else (
                        'EL3' if asm.endswith('_EL3') or key[1] in (6, 7) else 'other')
                    rows.append((count, kind, asm, f'{var}={idx}' if var else '', *fields, cond, target,
                                 ','.join(refs), accessor_action(kind, key)))
    require(count == 2015, count)
    return rows


def tsv(columns, rows):
    out = io.StringIO()
    writer = csv.writer(out, delimiter='\t', lineterminator='\n')
    writer.writerow(columns.split())
    writer.writerows(rows)
    return out.getvalue()


def generate(directory):
    rows, aliases, rules = instructions(directory)
    counts = check_rules(rules)
    roots, nodes = radix(rules)
    prove(roots, nodes, rules, counts)
    guards = fast_guards(rules)
    regs = registers(directory)
    crc_rules = {value for mask, value, action, _ in rules if action == 'CRC32' and mask == 0xffe0fc00}
    require(crc_rules == {0x1ac04000, 0x1ac04400, 0x1ac04800, 0x9ac04c00,
                          0x1ac05000, 0x1ac05400, 0x1ac05800, 0x9ac05c00}, 'incomplete CRC32 profile')
    isar0 = (1 << 16) if 'FEAT_CRC32' in FEATURES else 0  # ID_AA64ISAR0_EL1.CRC32
    profile = (f'/* SPDX-License-Identifier: GPL-2.0-only */\n'
               f'/* Generated by tools/a64.py. Do not edit. */\n'
               f'#ifndef SH_A64_PROFILE_H\n#define SH_A64_PROFILE_H\n'
               f'#define SH_A64_ISAR0 0x{isar0:016x}ULL\n#endif\n')
    print(f'PASS {len(rows)} A64 encodings, {len(aliases)} aliases, {len(regs)} expanded accessors')
    print(f'PASS {len(nodes)} shared nodes, {2 * (len(roots) + 16 * len(nodes)) + 4 * len(guards)} bytes')
    return {
        ROOT / 'a64_table.h': header(roots, nodes, guards),
        ROOT / 'a64_profile.h': profile,
        DOC / 'instructions.tsv': tsv('encoding operation top group mask value condition dependency action extra patterns', rows),
        DOC / 'aliases.tsv': tsv('alias encoding operation condition preferred', aliases),
        DOC / 'accessors.tsv': tsv('id accessor name index op0 op1 CRn CRm op2 condition target_hint EL2_refs action', regs),
        DOC / 'rules.tsv': tsv('mask value action encoding',
                               ((f'{m:08x}', f'{v:08x}', a, n) for m, v, a, n in rules)),
        DOC / 'coverage.tsv': tsv('action encodings words_before_operands',
                                  ((a, sum(row[-3] == a for row in rows), counts[a]) for a in ACTIONS)),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path, help='extracted AARCHMRS 2026-12_rel directory')
    parser.add_argument('--check', action='store_true', help='verify checked-in copies without writing')
    args = parser.parse_args()
    for path, data in generate(args.directory).items():
        if args.check:
            require(path.read_bytes() == data.encode(), f'stale {path}')
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data.encode())
    print('PASS generated files match' if args.check else 'Wrote table and catalogues')


if __name__ == '__main__':
    main()

