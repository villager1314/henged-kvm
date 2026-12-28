#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Record the same guest instruction probes on EL1 and native ARM64 KVM."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from check_device import module_id, run_direct


def observations(text):
    rows = {}
    for line in text.splitlines():
        if line.startswith("instruction-parity "):
            _, case, *fields = line.split()
            if case in rows:
                raise ValueError(f"duplicate case: {case}")
            rows[case] = dict(field.split("=", 1) for field in fields)
    expected = {"hvc", "smc", "eret-valid", "eret-invalid-mode", "eret-unaligned",
                "eret-unaligned-el1t", "eret-unaligned-el0", "eret-invalid-unaligned"}
    if rows.keys() != expected:
        raise ValueError(f"unexpected case set: {sorted(rows)}")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpu", type=int, help="pin the probe to a host CPU")
    parser.add_argument("--module", type=Path, help="verify the active Sparse-Henge build ID")
    parser.add_argument("--against", type=Path, help="compare raw observations to an earlier run")
    args = parser.parse_args()
    if args.module:
        print("loaded el1kvm", module_id(args.module), flush=True)
    with TemporaryDirectory() as work:
        rows = observations(run_direct(Path(work), args.cpu, "instruction_parity"))
    if not args.against:
        return 0
    reference = observations(args.against.read_text())
    mismatch = False
    for case, current in rows.items():
        baseline = reference[case]
        for key in sorted(current.keys() | baseline.keys()):
            if current.get(key) != baseline.get(key):
                print(f"DIFF {case} {key}: current={current.get(key)} baseline={baseline.get(key)}")
                mismatch = True
    if not mismatch:
        print("PASS observations match the supplied baseline")
    return int(mismatch)


if __name__ == "__main__":
    raise SystemExit(main())
