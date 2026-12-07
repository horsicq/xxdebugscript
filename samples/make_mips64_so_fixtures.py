#!/usr/bin/env python3
"""Compile owned n64 LE/BE shared objects; record real UPX capability attempts.

UPX currently rejects ELF64 MIPS. Packing failures are evidence of unavailable
producer support, never counted as successful packing/unpacking.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
from make_upx_linux_so_fixtures import SOURCE, external_output, invoke, sha


def prepare(output, compiler, producers=()):
    output = external_output(output)
    output.mkdir(parents=True, exist_ok=True)
    compiler = Path(shutil.which(str(compiler)) or compiler).resolve(strict=True)
    source = output / "owned_so.c"
    source.write_text(SOURCE)
    rows = []
    for name, endian in (("mips64el", "-EL"), ("mips64", "-EB")):
        work = output / name
        work.mkdir()
        original = work / "libowned.so"
        compilation = invoke([compiler, endian, "-mabi=64", "-march=mips64r2", "-msoft-float",
            "-shared", "-fPIC", "-nostdlib", "-O2", "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
            "-Wl,--hash-style=sysv,--build-id=none,-z,noseparate-code,-z,max-page-size=4096,-z,common-page-size=4096,-soname,libowned.so,-init,owned_init,-Bsymbolic",
            source, "-o", original], work)
        data = original.read_bytes()
        order = "little" if endian == "-EL" else "big"
        if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != (1 if order == "little" else 2) or int.from_bytes(data[18:20], order) != 8:
            raise AssertionError("compiler did not produce genuine ELF64 MIPS")
        attempts = []
        for i, producer in enumerate(producers):
            producer = Path(producer).resolve(strict=True)
            packed = work / ("libowned-upx-%u.so" % i)
            command = list(map(str, [producer, "--best", "--no-progress", "-o", packed, original]))
            result = subprocess.run(command, cwd=work, capture_output=True, text=True, timeout=180)
            attempts.append(dict(command=command, returncode=result.returncode, stdout=result.stdout,
                stderr=result.stderr, output_created=packed.exists(), producer_sha256=sha(producer),
                version=invoke([producer, "--version"], work)))
        rows.append(dict(architecture=name, bits=64, machine=8, byte_order=order,
            original=str(original), original_sha256=sha(original), compilation=compilation,
            packing_attempts=attempts))
    manifest = dict(cases=rows, source=str(source), source_sha256=sha(source),
        compiler=str(compiler), compiler_sha256=sha(compiler),
        host_execution="Compiler and trusted UPX only; generated libraries run only in xxemul.")
    (output / "fixtures.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--compiler", required=True)
    parser.add_argument("--upx", type=Path, nargs="*", default=[])
    args = parser.parse_args()
    result = prepare(args.output, args.compiler, args.upx)
    print(json.dumps(dict(cases=len(result["cases"]), manifest=str(args.output / "fixtures.json"))))


if __name__ == "__main__":
    main()
