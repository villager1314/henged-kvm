#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the unchanged KVM host objects in isolation; never load the result."""
import argparse
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kdir", type=Path, default=os.environ.get("KDIR"), required="KDIR" not in os.environ)
    p.add_argument("-j", type=int, default=4)
    p.add_argument("--objects-only", action="store_true", help="stop at the host-side relocatable object")
    args = p.parse_args()
    kdir = args.kdir.resolve(strict=True)
    vendor = ROOT / "vendor"
    subprocess.run(["sha256sum", "--quiet", "-c", "SHA256SUMS"], cwd=vendor, check=True)
    with tempfile.TemporaryDirectory(prefix="kvm-fallback-") as temp:
        work = Path(temp)
        for name in ("arch", "virt"):
            shutil.copytree(vendor / name, work / name)
        # Boot option registrations have no loadable counterpart. For
        # the audit only, leave their default values and omit registration.
        boot_reg = re.compile(r'^(?:early_param|__setup)\("[^"\n]+", (\w+)\);$', re.M)
        init_reg = re.compile(r"^(?:module_init|device_initcall_sync)\((\w+)\);$", re.M)
        for path in (work / "arch/arm64/kvm").rglob("*.c"):
            if "hyp" in path.relative_to(work).parts:
                continue
            text = path.read_text()
            callbacks = boot_reg.findall(text)
            if callbacks:
                text = boot_reg.sub("/* Boot-only option omitted in module audit. */", text)
                for fn in callbacks:
                    decl = re.compile(r"(^static[^\n]*\s)(" + fn + r"\()", re.M)
                    text, n = decl.subn(r"\1__maybe_unused \2", text)
                    if n != 1:
                        raise RuntimeError(f"unexpected declaration for {fn} in {path}")
            # Keep init functions linked so dependencies are audited, but
            # do not make either of them an executable module entry point.
            text, n = init_reg.subn(r"static typeof(&\1) const audit_ref_\1 __used __initconst = &\1;", text)
            if callbacks or n:
                path.write_text(text)
        upstream = (vendor / "arch/arm64/kvm/Makefile").read_text()
        arch_objects = upstream[upstream.index("kvm-y += arm.o"):upstream.index("always-y :=")]
        arch_objects = arch_objects.replace("CFLAGS_sys_regs.o", "CFLAGS_arch/arm64/kvm/sys_regs.o")
        (work / "Kbuild").write_text(
            "# Audit target only, deliberately without real hyp link/init.\n"
            "KVM := virt/kvm\n"
            "include $(src)/virt/kvm/Makefile.kvm\n"
            "generic_kvm := $(kvm-y)\n"
            "kvm-y :=\n" + arch_objects + "\n"
            "obj-m += sh-kvm-fallback-audit.o\n"
            "sh-kvm-fallback-audit-y := $(generic_kvm) $(addprefix arch/arm64/kvm/,$(kvm-y))\n"
            "ccflags-y += -I$(src)/arch/arm64/kvm -I$(src)/arch/arm64/kvm/hyp/include\n"
            "ccflags-y += -I$(objtree)/arch/arm64/kvm\n"
        )
        cmd = ["make", "-C", kdir, f"-j{args.j}", f"M={work}", "ARCH=arm64", "LLVM=1",
               "CONFIG_DEBUG_INFO_BTF_MODULES="]
        obj = "sh-kvm-fallback-audit.o"
        rc = subprocess.run([*cmd, obj]).returncode
        if rc:
            return rc
        imports = subprocess.check_output(["llvm-nm", "-u", work / obj], text=True)
        exported = {line.split()[1] for line in (kdir / "Module.symvers").read_text().splitlines() if line.strip()}
        unresolved = {line.split()[-1] for line in imports.splitlines() if line.strip()} - exported
        print(f"Host objects linked. Imports absent from DDK Module.symvers: {len(unresolved)}", flush=True)
        for name in sorted(unresolved):
            print(f"  unavailable: {name}", flush=True)
        if args.objects_only:
            return 0
        return subprocess.run([*cmd, "modules"]).returncode


if __name__ == "__main__":
    raise SystemExit(main())
