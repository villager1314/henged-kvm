#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Check the reference model and build both modules without touching host devices."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import sys

ROOT = Path(__file__).resolve().parents[1]
DDK = ROOT.parent / "ddk/opt/ddk/kdir/android14-6.1"
KDIR = Path(os.environ.get("KDIR", DDK)).resolve()
CLANG = os.environ.get("CLANG", "clang")
BACKEND = ["uapi.c", "run.c", "traps.c", "reference.c", "integer.c", "simd.c", "transfer.c", "memory.c", "dirty.c", "events.c", "timer.c", "stats.c", "exceptions.c"]
TEST_FILES = ["tests/check.c", *BACKEND, "tests/guest.S"]


def run(args, *, env=None, capture=False):
    return subprocess.run(args, cwd=ROOT, env=env, text=True, check=True,
                          stdout=subprocess.PIPE if capture else None).stdout


def abi_bytes(obj):
    data = obj.with_suffix(".bin")
    run(["llvm-objcopy", "--dump-section", f".sh_abi={data}", obj])
    return data.read_bytes()


def check_abi(reference, obj, description):
    actual = abi_bytes(obj)
    if not reference or actual != reference:
        for i in range(0, max(len(reference), len(actual)), 8):
            a, b = reference[i:i + 8], actual[i:i + 8]
            if a != b:
                raise SystemExit(f"ABI mismatch with {description} at index {i // 8}: "
                                 f"{a.hex()} vs {b.hex()}")
        raise SystemExit("empty ABI table")
    print(f"PASS {len(reference) // 8} ABI entries, native vs {description}", flush=True)


def check_programs(work):
    """Check assembled test data against the original experiments word for word."""
    obj = work / "guest.o"
    run([CLANG, "-c", "tests/guest.S", "-o", obj])

    def compare(section, words, source, count=12):
        data = work / f"{section}.bin"
        run(["llvm-objcopy", "--dump-section", f".rodata.sh_{section}={data}", obj])
        if len(words) != count or data.read_bytes() != struct.pack(f"<{count}I", *words):
            raise SystemExit(f"instruction bytes differ from {source}")
        print(f"PASS {count} assembled {section} words match {source}", flush=True)

    for source, main, handler, nmain, nhandler in [
        (ROOT / "legacy/main.c", "mmio", "handler", 12, 16),
        (ROOT.parent / "experiments/el1mmio/main.c", "mmio", "handler", 12, 16),
        (ROOT.parent / "experiments/el1fault/main.c", "fault_main", "handler", 7, 16),
        (ROOT.parent / "experiments/el1guest/main.c", "guest_main", "guest_handler", 10, 15),
        (ROOT.parent / "experiments/el1exc/main.c", "exc_main", "exc_handler", 6, 8),
    ]:
        if not source.is_file():
            print(f"SKIP absent original program {source}", flush=True)
            continue
        text = re.sub(r"/\*.*?\*/|//[^\n]*", "", source.read_text(), flags=re.S)
        names = ("main_code", "handler") if main == "exc_main" else ("guest_main", "guest_handler")
        for name, section, count in zip(names, (main, handler), (nmain, nhandler)):
            array = text.split(name + "[] = {", 1)[1].split("};", 1)[0]
            compare(section, [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", array)], source, count)
    proto = ROOT.parent / "experiments/sparse-henge/proto.c"
    if not proto.is_file():
        print(f"SKIP absent original program {proto}", flush=True)
        return
    initial = proto.read_text().split("__builtin___clear_cache((char *)gp", 1)[0]
    words = dict()
    for off, text in re.findall(r"put\(gp,\s*(\d+),\s*(.*?)\);", initial):
        # proto.c uses a 4 KiB-aligned arena followed by the adjacent data page.
        if text == "enc_adrp((uintptr_t)gp + 24, (uintptr_t)ext_data, 2)":
            word = 0x90000000 | (1 << 29) | 2
        elif text == "0x91000042u | (unsigned)(((uintptr_t)ext_data & 0xfff) << 10)":
            word = 0x91000042
        else:
            word = int(text.rstrip("u"), 16)
        words[int(off)] = word
    compare("proto", [words[i] for i in range(0, 48, 4)], proto)


def tlbi_cases(work):
    # Derive SYS encodings from Arm accessors, not the production masks.
    # The supported EL1 profile is deliberately smaller than the catalogue.
    profile = {name + suffix: kind for name, kind in (
        ('VMALLE1', 'all'), ('ASIDE1', 'ASID'), ('VAE1', 'VA'),
        ('VALE1', 'VA'), ('VAAE1', 'VA'), ('VAALE1', 'VA'))
        for suffix in ('', 'IS')}
    seen = set()
    with (ROOT.parent / 'docs/a64/accessors.tsv').open() as spec, \
            (work / 'tlbi_cases.inc').open('w') as out:
        for row in csv.DictReader(spec, delimiter='\t'):
            if row['accessor'] != 'TLBI':
                continue
            name = row['name']
            kind = profile.get(name)
            action = 'TLBI-' + kind if kind else 'UNDEF'
            if row['action'] != action or name in seen:
                raise ValueError(f'inconsistent TLBI profile: {name}')
            seen.add(name)
            fields = ''.join(row[k] for k in ('op0', 'op1', 'CRn', 'CRm', 'op2'))
            if len(fields) != 16:
                raise ValueError(f'bad SYS encoding: {name}')
            word = 0xd5000000 | (int(fields, 2) << 5)
            expected = {None: 0, 'VA': 1, 'ASID': 2, 'all': 4}[kind]
            out.write(f'{{0x{word:08x}U, {expected}}}, /* {name} */\n')
    if profile.keys() - seen:
        raise ValueError('missing base TLBI encodings')


def offline(work, sanitize):
    check_programs(work)
    tlbi_cases(work)
    native = work / "native.o"
    run([CLANG, "-c", "tests/abi.c", "-o", native])
    reference = abi_bytes(native)
    flags = ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-g",
             "-DSH_TEST_LOCAL", "-DSH_LOCAL_TIMER"]
    env = os.environ.copy()
    if sanitize:
        flags += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                  "-fno-omit-frame-pointer"]
        libs = run([CLANG, "-print-resource-dir"], capture=True).strip() + "/lib/linux"
        env["LD_LIBRARY_PATH"] = os.pathsep.join(filter(None, [libs, env.get("LD_LIBRARY_PATH")]))
    permissions = work / "stage1-direct-permissions"
    run([CLANG, *flags, "-O2", "-DPAGE_SIZE=4096UL", "-ffunction-sections",
         "-fdata-sections", "tests/check_ghost_permissions.c", "-Wl,--gc-sections",
         "-o", permissions])
    run([permissions], env=env)
    ddk = KDIR / "usr/include"
    variants = [("native", 4096, ["-O1"])]
    if (ddk / "asm/kvm.h").is_file():
        inc = ["-isystem", ddk]
        obj = work / "exported.o"
        run([CLANG, *inc, "-c", "tests/abi.c", "-o", obj])
        check_abi(reference, obj, "DDK usr/include")
        variants.extend(("ddk", size, ["-O2", *inc]) for size in (4096, 16384, 65536))
    else:
        print(f"SKIP missing DDK exported headers at {ddk}", flush=True)
    for name, size, extra in variants:
        print(f"Testing {name}, simulated page size {size}, sanitizers={sanitize}", flush=True)
        exe = work / f"offline-{name}-{size}"
        run([CLANG, *flags, *extra, '-I', work, f"-DPAGE_SIZE={size}UL", *TEST_FILES, "-o", exe])
        run([exe], env=env)
    return reference


def module_sources(backend):
    sources = ["Makefile", "main.c", "uapi.h", "execute.h", "a64_profile.h", *BACKEND]
    if backend == "el1":
        sources = [f for f in sources if f not in ("reference.c", "integer.c", "simd.c")]
        sources.extend(["el1.c", "el1.h", "shadow.c", "hyp_window.c", "hyp_window.h",
                        "entry.S", "gki.c", "gki.h",
                        "a64_policy.h", "a64_table.h", "a64_cache.h", "a64_rewrite.h", "markers.h",
                        "vtee_route.h"])
        sources.extend(p.relative_to(ROOT) for p in (ROOT / "kr").glob("*")
                       if p.suffix in {".h", ".c", ".S"})
    return sources


def check_gki_calls(ko, wrappers):
    """Verify the five typed call boundaries in the final Android object."""
    command = (ko.parent / ".gki.o.cmd").read_text().splitlines()[0].split()
    config = (KDIR / "include/config/auto.conf").read_text().splitlines()
    if "CONFIG_CFI_CLANG=y" not in config:
        return
    if "-fsanitize=kcfi" not in command or "-fno-sanitize=kcfi" in command:
        raise RuntimeError("expected the DDK KCFI flags for gki.o")
    asm = run(["llvm-objdump", "-d", "--no-show-raw-insn",
               "--disassemble-symbols=" + ",".join(sorted(wrappers)), ko], capture=True)
    for name in sorted(wrappers):
        body = asm.partition(f"<{name}>:")[2].split("\n\n", 1)[0]
        calls = re.findall(r"\b(?:blr|br)\s+x[0-9]+\b", body)
        if len(calls) != 1 or re.search(r"\bbrk\b", body):
            raise RuntimeError(f"check the noinline __nocfi boundary for {name} in {ko}")
    print(f"PASS Android KCFI build, {len(wrappers)} GKI call sites in {ko.name}", flush=True)


def check_gate(obj):
    """All 16 hardware vector slots must survive edits to the code between them."""
    symbols = {row[2]: int(row[0], 16) for line in run(["llvm-nm", "--defined-only", obj],
                                                       capture=True).splitlines()
               if len(row := line.split()) == 3}
    start, end = symbols["sh_el1_gate"], symbols["sh_el1_gate_end"]
    if start % 4096 or end - start != 4096:
        raise RuntimeError("gate must occupy one aligned page")
    with tempfile.TemporaryDirectory() as tmp:
        raw = Path(tmp) / "entry.bin"
        run(["llvm-objcopy", "-O", "binary", "-j", ".text", obj, raw])
        code = raw.read_bytes()[start:end]
    for slot in range(16):
        save, branch = struct.unpack_from("<II", code, slot * 128)
        if save != 0xd51bd040 or branch >> 26 != 5:  # MSR TPIDR_EL0, X0 and B
            raise RuntimeError(f"misplaced hardware vector {slot}")
    # Decode the built object, independent of assembly labels and macros.
    # All direct targets stay in the gate. Each LDR literal must name
    # exactly one of the register, maintenance/counter or DAIF rule slots.
    def signed(value, width):
        return (value ^ (1 << (width - 1))) - (1 << (width - 1))

    literals = []
    for off in range(0, 4096, 4):
        op, = struct.unpack_from("<I", code, off)
        if op & 0x3b000000 == 0x18000000:
            target = off + 4 * signed((op >> 5) & 0x7ffff, 19)
            if op >> 24 != 0x58:
                raise RuntimeError(f"unexpected literal operation at {off:#x}")
            literals.append((target, op & 31))
            if target == 4192:
                guard, = struct.unpack_from("<I", code, off + 4)
                if guard & ~0x7ffe0 not in tuple(0x36000000 | (bit << 19) | (op & 31)
                                                  for bit in range(3)):
                    raise RuntimeError(f"gate rule load has no matching DAIF/SP guard at {off:#x}")
        elif op & 0x7c000000 == 0x14000000:
            target = off + 4 * signed(op & 0x3ffffff, 26)
        elif op & 0xff000000 == 0x54000000 or op & 0x7e000000 == 0x34000000:
            target = off + 4 * signed((op >> 5) & 0x7ffff, 19)
        elif op & 0x7e000000 == 0x36000000:
            target = off + 4 * signed((op >> 5) & 0x3fff, 14)
        else:
            continue
        if op & 0x3b000000 != 0x18000000 and not 0 <= target < 4096:
            raise RuntimeError(f"branch outside gate at {off:#x}")
    expected_literals = [(4096 + i * 8, int(i >= 8)) for i in range(12)]
    expected_literals += [(4192, 0)] * 3 + [(4192, 1)]  # DAIF and SP rules
    if sorted(literals) != expected_literals:
        raise RuntimeError(f"unexpected literal offsets or registers: {literals}")
    print("PASS gate direct targets, 12 guest-only literals and 4 guarded rule reads", flush=True)
    words = struct.unpack("<1024I", code)
    clear, restore = 0x9247f800, 0xb2480000  # AND X0, ~E0PD1; ORR X0, E0PD1
    detach = (0x9273f800, 0xd5182020, 0xd5033fdf, 0xd503369f,
              0xd508871f, 0xd503379f, 0xd5033fdf)  # empty TTBR1, ISB, DSB/TLBI/DSB/ISB
    tcr_sync = (0xd5182040, 0xd5033fdf)  # MSR TCR_EL1, X0; ISB
    if words.count(clear) != 1 or words.count(restore) != 4:
        raise RuntimeError("missing or extra gate E0PD1 transitions")
    enter = words.index(clear)
    if words[enter - 12:enter - 5] != detach or words[enter + 1:enter + 4] != (*tcr_sync, 0xd5182021):
        raise RuntimeError("E0PD1 clear must lie between detaching host and installing guest TTBR1")
    for leave, op in enumerate(words):
        if op == restore and (words[leave - 20:leave - 13] != detach or
                              words[leave + 1:leave + 6] != (*tcr_sync, 0xd538d080, 0x927cf400, 0xd5182020)):
            raise RuntimeError("E0PD1 restore must lie between detaching guest and reinstalling host TTBR1")
    print("PASS gate E0PD1 switches only while TTBR1 is detached", flush=True)
    if ".rela.text" in run(["llvm-readelf", "-r", obj], capture=True):
        raise RuntimeError("unexpected text relocation in EL1 assembly")
    print("PASS aligned 4 KiB gate, 16 hardware vector slots and no text relocations", flush=True)


def check_symbols(ko, backend):
    names = {line.split()[-1] for line in run(["llvm-nm", ko], capture=True).splitlines() if line}
    native = {"sh_el1_enter", "sh_el1_gate", "sh_shadow_fault"}
    model = {"sh_integer", "sh_simd", "sh_step", "sh_exclusive"}
    history = {"sh_call_asm3", "sh_enter_guest", "sh_vectors"}
    if backend == "el1":
        check_gate(ko.parent / "entry.o")
        table = [line.split() for line in run(["llvm-nm", "-S", ko], capture=True).splitlines()
                 if re.search(r" sh_a64_(root|nodes|guard)(?:\.|$)", line)]
        if len(table) != 3 or any(t[2] != "r" for t in table) or {t[3] for t in table} != {
                "sh_a64_root", "sh_a64_nodes", "sh_a64_guard"}:
            raise RuntimeError(f"expected one read-only A64 table, got {table}")
        print(f"PASS one read-only A64 table, {sum(int(t[1], 16) for t in table)} bytes", flush=True)
        valid = native <= names and names.isdisjoint(history | model)
        if "sh_gki_init" in names:
            functions = {"migrate_disable", "migrate_enable", "mmu_interval_notifier_insert",
                         "mmu_interval_notifier_remove", "mmu_interval_read_begin"}
            valid &= "kallsyms_name_to_addr" in names and names.isdisjoint(functions)
            wrappers = {f"sh_{name}" for name in functions}
            valid &= wrappers <= names
            if valid:
                check_gki_calls(ko, wrappers)
    else:
        valid = {"sh_integer", "sh_simd"} <= names and names.isdisjoint(history | native)
    if not valid:
        raise RuntimeError(f"wrong objects linked into {backend} module {ko}")


def check_window(args, module):
    run([*args, "EL1KVM_WINDOW_ONLY=1", "hyp_window.o", "entry.o"])
    expected = ({"sh_hyp_scan_words", "sh_hyp_decode"},
                {"sh_el1_enter", "sh_el1_gate", "sh_el1_gate_end"})
    for name, symbols in zip(("hyp_window.o", "entry.o"), expected):
        obj = module / name
        found = {line.split()[-1] for line in run(
            ["llvm-nm", "-g", "--defined-only", obj], capture=True).splitlines() if line.strip()}
        imports = run(["llvm-nm", "-u", obj], capture=True).strip()
        if found != symbols or imports:
            raise RuntimeError(f"unexpected window symbols in {name}: {found}, imports: {imports}")
    print("PASS headless window objects, no external symbols or device frontend", flush=True)


def kernel(work, reference, backend):
    module = work / (backend + "-build")
    module.mkdir()
    for src in module_sources(backend):
        (module / src).parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(ROOT / src, module / src)
    shutil.copyfile(ROOT / "tests/abi.c", module / "abi.c")
    args = ["make", "-C", KDIR, "-j2", f"M={module}", "ARCH=arm64", "LLVM=1",
            "CONFIG_DEBUG_INFO_BTF_MODULES="]
    if backend == "reference":
        args.append("EL1KVM_BACKEND=reference")
    if backend == "el1":
        check_window(args, module)
    # Deliberately test the Kbuild default for EL1.
    run([*args, "modules"])
    ko = module / "el1kvm.ko"
    info = run(["llvm-readelf", "-p", ".modinfo", ko], capture=True)
    release = (KDIR / "include/generated/utsrelease.h").read_text().split('"')[1]
    if f"vermagic={release} " not in info:
        raise SystemExit(f"unexpected vermagic in {ko}")
    check_symbols(ko, backend)
    run([*args, "abi.o"])
    check_abi(reference, module / "abi.o", f"Kbuild {backend}")
    print(f"PASS {module.name}, {ko.stat().st_size} bytes, vermagic {release}, BTF disabled",
          flush=True)
    if backend == "el1":
        # The optional gate timestamps have their own assembly/C layout.
        # Retain the exact default image: Kbuild replaces ko below.
        shutil.copyfile(ko, work / "el1kvm-default.ko")
        timing = ["EL1KVM_TIMING=1", "EL1KVM_DECODE_CACHE=1", "EL1KVM_LOCAL_TIMER=1"]
        run([*args, *timing, "modules"])
        check_symbols(ko, backend)
        print("PASS EL1 shadow timing build, decode cache, local timer and gate layout", flush=True)
        # Archived with the ghost page-table build options in el1kvm/Makefile.
        # run([*args, *timing, "EL1KVM_GHOST_AUDIT=1", "modules"])
        # check_symbols(ko, backend)
        # run([*args, "EL1KVM_GHOST_LEAF=1", "modules"])
        # check_symbols(ko, backend)


def export_candidate(work, out, reference, args):
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    ko = work / "el1kvm-default.ko"
    modinfo = run(["llvm-readelf", "-p", ".modinfo", ko], capture=True)
    notes = run(["llvm-readelf", "-n", ko], capture=True)
    build_id, = re.findall(r"Build ID:\s+([0-9a-f]+)", notes)
    vermagic, = re.findall(r"vermagic=(.+)", modinfo)
    kernel_files = (".config", "Module.symvers", "include/generated/utsrelease.h")
    crc_count = 0
    if 'modversions' in vermagic.split():
        section = work / 'candidate.versions'
        # An explicit output prevents objcopy from rewriting the artifact.
        run(['llvm-objcopy', '--dump-section', f'__versions={section}', ko,
             work / 'candidate.dump-copy.ko'])
        versions = {name.split(b'\0', 1)[0].decode(): crc
                    for crc, name in struct.iter_unpack('<Q56s', section.read_bytes())}
        if 'module_layout' not in versions:
            raise SystemExit('CONFIG_MODVERSIONS candidate has no module_layout CRC; check modpost')
        expected = {name: int(crc, 16)
                    for crc, name, *_ in (line.split() for line in (KDIR / 'Module.symvers').read_text().splitlines()
                                          if line.strip())}
        if any(expected.get(name) != crc for name, crc in versions.items()):
            raise SystemExit('candidate symbol CRCs do not match the build DDK Module.symvers')
        crc_count = len(versions)
    manifest = {
        "build_id": build_id, "vermagic": vermagic.strip(), "module_sha256": digest(ko),
        "symbol_crc_count": crc_count,
        "uapi_abi_sha256": hashlib.sha256(reference).hexdigest(),
        "verification": {"kernel": args.kernel, "sanitize": args.sanitize,
                         "qemu_run": args.qemu_run},
        "ddk_files": {name: digest(KDIR / name) for name in kernel_files},
        "sources": {str(name): digest(work / "el1-build" / name)
                    for name in sorted(map(Path, module_sources("el1")))},
    }
    out.mkdir()  # Existing results must not be overwritten.
    shutil.copyfile(ko, out / "el1kvm.ko")
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(f"PASS exported default module {build_id} ({crc_count} symbol CRCs) to {out}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exhaustive-a64", action="store_true", help="count all 2^32 C decoder results")
    parser.add_argument("--sanitize", action="store_true", help="enable Clang ASan and UBSan")
    parser.add_argument("--kernel", action="store_true", help="check isolated DDK build and ABI")
    parser.add_argument("--qemu", action="store_true", help="paused QEMU initialization, no RUN")
    parser.add_argument("--qemu-run", action="store_true",
                        help="also compare bundled test images under the C interpreter and QEMU TCG")
    parser.add_argument("--artifacts", type=Path, help="export the checked default EL1 module to a new directory")
    args = parser.parse_args()
    if args.artifacts and (not args.kernel or args.artifacts.exists()):
        parser.error("--artifacts requires --kernel and a new directory")
    with tempfile.TemporaryDirectory(prefix="el1kvm-check-") as temp:
        work = Path(temp).resolve()
        os.environ["TMPDIR"] = str(work)
        sys.dont_write_bytecode = True
        import check_a64
        check_a64.check(work, CLANG, run, args.exhaustive_a64)
        reference = offline(work, args.sanitize)
        if args.qemu or args.qemu_run:
            sys.dont_write_bytecode = True
            from check_qemu import qemu_suite
            qemu_suite(work, CLANG, run, args.qemu_run)
            if args.qemu_run:
                run([sys.executable, 'tests/check_stage1_contract.py'])
        if args.kernel:
            kernel(work, reference, "el1")
            kernel(work, reference, "reference")
            if args.artifacts:
                export_candidate(work, args.artifacts.resolve(), reference, args)
        print("PASS ABI SHA-256", hashlib.sha256(reference).hexdigest())


if __name__ == "__main__":
    main()
