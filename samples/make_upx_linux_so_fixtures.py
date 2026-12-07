#!/usr/bin/env python3
"""Compile owned freestanding ELF .so fixtures and pack them with existing UPX.

Only the compiler and UPX run on the host. Generated libraries are never
dlopen'ed or executed natively; use xxemul for the guest-side checks.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

from make_upx_fixtures import external_output


SOURCE = r'''/* Owned freestanding fixture; no external libraries. */
typedef unsigned int u32;
_Static_assert(sizeof(u32) == 4, "32-bit fixture word");
u32 owned_state = 0x0badf00d;
u32 owned_init_count, owned_bss[64];
u32 *owned_state_ptr = &owned_state;
__attribute__((used)) const unsigned char owned_padding[0x10000] = {0x51,0x7a,0xc0,0xde};
void owned_init(void) {
    owned_state = 0x11223344;
    owned_bss[0] = 0x51a7c0de;
    ++owned_init_count;
}
__attribute__((constructor(101))) static void owned_ctor(void) {
    owned_state += 0x22;
    owned_bss[1] = 0x02468ace;
    ++owned_init_count;
}
u32 owned_get_state(void) { return owned_state; }
u32 owned_get_bss(u32 index) { return owned_bss[index & 63u]; }
u32 owned_add(u32 left, u32 right) { return left + right + owned_state; }
u32 owned_bump(u32 delta) { owned_state += delta; return owned_state; }
'''


def invoke(command, cwd, timeout=120):
    result = subprocess.run(list(map(str, command)), cwd=cwd, capture_output=True,
                            text=True, timeout=timeout)
    row = dict(command=list(map(str, command)), returncode=result.returncode,
               stdout=result.stdout, stderr=result.stderr)
    if result.returncode:
        raise RuntimeError(json.dumps(row, indent=2))
    return row


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def prepare(output, compiler, upx32, upx64, arm_compiler=None, arm64_compiler=None,
            upx_arm=None, upx_arm64=None, architectures=None,
            mips_compiler=None, mipsel_compiler=None, upx_mips=None):
    output = external_output(output)
    output.mkdir(parents=True, exist_ok=True)
    compiler = Path(shutil.which(str(compiler)) or compiler).resolve(strict=True)
    targets = {
        "i386": (32, 3, compiler, upx32, ["-m32", "-fcf-protection=none", "-Wa,-mx86-used-note=no"], "32"),
        "amd64": (64, 62, compiler, upx64, ["-m64", "-fcf-protection=none", "-Wa,-mx86-used-note=no"], "64"),
    }
    if arm_compiler:
        targets["arm"] = (32, 40, arm_compiler, upx_arm or upx32,
                          ["-marm", "-march=armv7-a", "-mfloat-abi=soft"], "arm")
        targets["thumb"] = (32, 40, arm_compiler, upx_arm or upx32,
                            ["-mthumb", "-march=armv7-a", "-mfloat-abi=soft"], "thumb")
    if arm64_compiler:
        targets["arm64"] = (64, 183, arm64_compiler, upx_arm64 or upx64,
                            ["-march=armv8-a", "-mno-outline-atomics"], "arm64")
    if mips_compiler:
        targets["mips"] = (32, 8, mips_compiler, upx_mips or upx32,
                           ["-EB", "-mabi=32", "-march=mips32r2", "-msoft-float"], "mips")
    if mipsel_compiler or mips_compiler:
        targets["mipsel"] = (32, 8, mipsel_compiler or mips_compiler, upx_mips or upx32,
                             ["-EL", "-mabi=32", "-march=mips32r2", "-msoft-float"], "mipsel")
    selected = list(architectures) if architectures else list(targets)
    if not selected or len(set(selected)) != len(selected) or any(name not in targets for name in selected):
        raise ValueError("each requested architecture needs its compiler")
    source = output / "owned_so.c"
    source.write_text(SOURCE)
    rows = []
    for architecture in selected:
        bits, machine, cc, upx, flags, directory = targets[architecture]
        cc = Path(shutil.which(str(cc)) or cc).resolve(strict=True)
        upx = Path(upx).resolve(strict=True)
        linker_script = Path(__file__).with_name("owned_mips_so.ld").resolve(strict=True) if machine == 8 else None
        if linker_script:
            flags = [*flags, "-Wl,-T," + str(linker_script)]
        work = output / directory
        work.mkdir(exist_ok=True)
        original, packed = work / "libowned.so", work / "libowned-upx.so"
        if original.exists() or packed.exists():
            raise ValueError("choose a fresh output directory")
        compile_row = invoke([cc, *flags, "-shared", "-fPIC", "-nostdlib", "-O2",
            "-fno-stack-protector", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
            "-Wl,--hash-style=sysv,--build-id=none,-z,noseparate-code,-z,max-page-size=4096,-z,common-page-size=4096,-soname,libowned.so,-init,owned_init,-Bsymbolic",
            source, "-o", original], work)
        packing = invoke([upx, "--best", "--no-progress", "-o", packed, original], work)
        integrity = invoke([upx, "-t", packed], work)
        row = dict(architecture=architecture, bits=bits, machine=machine,
                         byte_order="big" if architecture == "mips" else "little",
                         compiler=str(cc), compiler_sha256=sha(cc),
                         original=str(original), original_sha256=sha(original),
                         packed=str(packed), packed_sha256=sha(packed), compilation=compile_row,
                         packing=packing, integrity=integrity, upx=str(upx), upx_sha256=sha(upx),
                         upx_version=invoke([upx, "--version"], work))
        if linker_script:
            row.update(linker_script=str(linker_script), linker_script_sha256=sha(linker_script))
        rows.append(row)
    manifest = dict(cases=rows, source=str(source), source_sha256=sha(source),
                    compiler=str(compiler), compiler_sha256=sha(compiler),
                    host_execution="Compiler and trusted UPX only; generated libraries run only in xxemul.")
    (output / "fixtures.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--compiler", default="gcc")
    parser.add_argument("--upx32", type=Path, required=True)
    parser.add_argument("--upx64", type=Path, required=True)
    parser.add_argument("--arm-compiler", type=Path)
    parser.add_argument("--arm64-compiler", type=Path)
    parser.add_argument("--upx-arm", type=Path)
    parser.add_argument("--upx-arm64", type=Path)
    parser.add_argument("--mips-compiler", type=Path)
    parser.add_argument("--mipsel-compiler", type=Path)
    parser.add_argument("--upx-mips", type=Path)
    parser.add_argument("--architectures", nargs="+", choices=("i386", "amd64", "arm", "thumb", "arm64", "mips", "mipsel"))
    args = parser.parse_args()
    result = prepare(args.output, args.compiler, args.upx32, args.upx64,
                     args.arm_compiler, args.arm64_compiler, args.upx_arm, args.upx_arm64, args.architectures,
                     mips_compiler=args.mips_compiler, mipsel_compiler=args.mipsel_compiler, upx_mips=args.upx_mips)
    print(json.dumps(dict(cases=len(result["cases"]), manifest=str(args.output / "fixtures.json"))))


if __name__ == "__main__":
    main()
