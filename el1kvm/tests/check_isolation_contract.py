#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Test private VM backings and asynchronous host return on a named loaded module."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from check import CLANG, run
from check_device import module_id
from check_qemu import require


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--module', type=Path, required=True, help='verify this already-loaded module')
    args = p.parse_args()
    live = module_id(args.module)
    with tempfile.TemporaryDirectory(prefix='el1kvm-isolation-') as tmp:
        probe = Path(tmp) / 'isolation-contract'
        run([CLANG, '-O2', '-std=gnu11', '-pthread', '-Wall', '-Wextra', '-Werror',
             'tests/isolation_contract.c', '-o', probe])
        require(module_id(args.module) == live, 'module changed before probe')
        subprocess.run([probe], check=True, timeout=20)
        require(module_id(args.module) == live, 'module changed during probe')


if __name__ == '__main__':
    main()
