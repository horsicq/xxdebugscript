#!/usr/bin/env python3
"""Verify genuine FreeBSD i386 UPX reconstruction and fresh ABI execution."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "samples"))
from make_upx_freebsd_fixtures import ELF, METHODS, generate
from make_upx_fixtures import external_output


def run(command, directory, success=True):
    result = subprocess.run(list(map(str, command)), cwd=directory, capture_output=True,
                            text=True, timeout=180)
    if success and result.returncode:
        raise AssertionError("command failed (%d): %s\n%s%s" %
                             (result.returncode, command, result.stdout, result.stderr))
    if not success and not result.returncode:
        raise AssertionError("FreeBSD negative control unexpectedly succeeded: " + str(command))
    return dict(command=list(map(str, command)), returncode=result.returncode,
                stdout=result.stdout, stderr=result.stderr)


def helper_command(helper, image, fixture):
    return [helper, image, hex(fixture["base"]), hex(fixture["entry"]),
        str(fixture["pointer_width"]), hex(fixture["bss_address"]),
        str(fixture["bss_size"]), hex(fixture["after_bss_write"])]


def compare_elf(original, rebuilt):
    if (rebuilt.type, rebuilt.machine, rebuilt.width, rebuilt.encoding, rebuilt.flags) != (
            2, original.machine, original.width, original.encoding, original.flags):
        raise AssertionError("FreeBSD static ELF architecture/encoding/flags changed")
    if rebuilt.data[7:9] != bytes((9, 0)) or original.data[7:9] != bytes((9, 0)):
        raise AssertionError("FreeBSD OSABI9/ABI version was not preserved")
    if rebuilt.entry != original.entry or rebuilt.programs != original.programs:
        raise AssertionError("FreeBSD original entry/program-header geometry changed")
    if any(program["type"] in (2, 3) for program in rebuilt.programs):
        raise AssertionError("static FreeBSD ELF acquired PT_DYNAMIC/PT_INTERP")
    fields = ((9, 7), (32, 4), (46, 6))
    for offset, size in fields:
        if rebuilt.at(offset, size) != b"\0" * size:
            raise AssertionError("FreeBSD reserved padding/section-table metadata was not canonicalized")
    hashes = []
    for segment in original.loads:
        expected = bytearray(original.at(segment["offset"], segment["filesz"]))
        for offset, size in fields:
            relative = offset - segment["offset"]
            if 0 <= relative and relative + size <= len(expected):
                expected[relative:relative + size] = b"\0" * size
        actual = rebuilt.read_virtual(segment["vaddr"], segment["filesz"])
        if actual != expected:
            first = next(index for index, pair in enumerate(zip(expected, actual)) if pair[0] != pair[1])
            raise AssertionError("FreeBSD PT_LOAD differs at virtual address %#x" % (segment["vaddr"] + first))
        hashes.append(dict(vaddr=segment["vaddr"], filesz=segment["filesz"], memsz=segment["memsz"],
                           flags=segment["flags"], sha256=hashlib.sha256(actual).hexdigest()))
    return hashes


def packed_offset(data, address):
    """Map an actual instruction without trusting UPX's page-rounded p_filesz."""
    phoff = struct.unpack_from("<I", data, 28)[0]
    size, count = struct.unpack_from("<HH", data, 42)
    if size != 32 or not 0 < count <= 128:
        raise AssertionError("negative fixture requires a valid packed ELF32 PHT")
    for index in range(count):
        kind, offset, vaddr, _, filesz, _, _, _ = struct.unpack_from("<8I", data, phoff + size * index)
        if kind == 1 and vaddr <= address < vaddr + filesz:
            result = offset + address - vaddr
            if result < len(data):
                return result
    raise AssertionError("packed FreeBSD instruction has no actual file byte")


def early_exit_image(packed, destination):
    data = bytearray(Path(packed).read_bytes())
    entry = struct.unpack_from("<I", data, 24)[0]
    offset = packed_offset(data, entry)
    if data[offset] != 0xe8:
        raise AssertionError("FreeBSD early-exit control requires the genuine initial CALL stub")
    target = entry + 5 + struct.unpack_from("<i", data, offset + 1)[0]
    raw = packed_offset(data, target)
    # FreeBSD syscall1 exit(0): status follows a fake return word on stack.
    code = bytes.fromhex("6a 00 6a 00 b8 01 00 00 00 cd 80 0f 0b")
    markers = [index for index in range(len(data)) if data[index:index + 4] == b"UPX!"]
    prefix = bytes(data[offset:offset + 5])
    if not markers or raw + len(code) > len(data):
        raise AssertionError("FreeBSD early-exit control has invalid UPX bytes")
    data[raw:raw + len(code)] = code
    if data[offset:offset + 5] != prefix or any(data[index:index + 4] != b"UPX!" for index in markers):
        raise AssertionError("early-exit patch changed the retained UPX prefix/marker")
    destination.write_bytes(data)
    return dict(entry=entry, patched_call_target=target, patched_file_offset=raw, patch_hex=code.hex())


def script_negative(cli, flag, sample, image, directory, diagnostic=None):
    directory.mkdir(parents=True, exist_ok=True)
    output = directory / "unpacked.elf"
    output.unlink(missing_ok=True)
    result = run([cli, flag, "--capture", "--script", sample, image], directory, False)
    if diagnostic and diagnostic not in result["stderr"].lower():
        raise AssertionError("FreeBSD script negative lacks %r: %s" % (diagnostic, result))
    if output.exists() or "wrote unpacked.elf" in (result["stdout"] + result["stderr"]).lower():
        raise AssertionError("failed FreeBSD script saved or claimed a successful rebuild")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--debugger-helper", type=Path, required=True)
    parser.add_argument("--sample", type=Path, required=True)
    parser.add_argument("--upx", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--adapters", nargs="+", choices=("direct", "debugger"), default=("direct", "debugger"))
    parser.add_argument("--methods", nargs="+", choices=METHODS, default=METHODS)
    args = parser.parse_args()
    output = external_output(args.output)
    output.mkdir(parents=True, exist_ok=True)
    cli, helper, sample = args.cli.resolve(), args.debugger_helper.resolve(), args.sample.resolve()
    manifest = generate(output / "fixtures", args.upx.resolve(), args.methods)
    report = dict(sample=str(sample), sample_sha256=hashlib.sha256(sample.read_bytes()).hexdigest(),
                  fixtures=manifest, cases=[], negative_controls=[],
                  native_execution=dict(skipped="a FreeBSD host/VM is not available; Linux does not implement this guest syscall ABI"))
    for fixture in manifest["cases"]:
        original_path = Path(fixture["original"])
        original = ELF(original_path.read_bytes())
        original_run = run(helper_command(helper, original_path, fixture), output)
        for variant in fixture["packed_variants"]:
            negative_input = output / (variant["method"] + "-early-exit.elf")
            patch = early_exit_image(variant["packed"], negative_input)
            for adapter in args.adapters:
                directory = output / (variant["method"] + "-" + adapter)
                directory.mkdir(parents=True, exist_ok=True)
                rebuilt_path = directory / "unpacked.elf"
                rebuilt_path.unlink(missing_ok=True)
                flag = "--emul" if adapter == "direct" else "--debug-emul"
                unpack = run([cli, flag, "--capture", "--script", sample, variant["packed"]], directory)
                if not rebuilt_path.is_file():
                    raise AssertionError("FreeBSD unpack did not save " + str(rebuilt_path))
                rebuilt = ELF(rebuilt_path.read_bytes())
                hashes = compare_elf(original, rebuilt)
                rebuilt_run = run(helper_command(helper, rebuilt_path, fixture), directory)
                report["cases"].append(dict(method=variant["method"], adapter=adapter,
                    original=str(original_path), rebuilt=str(rebuilt_path), entry=rebuilt.entry,
                    osabi=rebuilt.data[7], program_headers=rebuilt.programs, load_hashes=hashes,
                    unpack=unpack, original_execution=original_run, rebuilt_execution=rebuilt_run))
                negative = script_negative(cli, flag, sample, negative_input,
                    output / (variant["method"] + "-" + adapter + "-early-exit"), "exited before")
                report["negative_controls"].append(dict(kind="guest-exits-before-rebuild", method=variant["method"],
                    adapter=adapter, image=str(negative_input), patch=patch, execution=negative))
        guard_inputs = output / "guard-inputs"
        guard_inputs.mkdir(parents=True, exist_ok=True)
        data = Path(fixture["packed_variants"][0]["packed"]).read_bytes()
        guards = [("unpacked-input", original_path)]
        for name, offset, value in (("wrong-osabi", 7, 0), ("unsupported-pie", 16, 3)):
            changed = bytearray(data)
            if offset == 7:
                changed[offset] = value
            else:
                struct.pack_into("<H", changed, offset, value)
            path = guard_inputs / (name + ".elf")
            path.write_bytes(changed)
            guards.append((name, path))
        guards += [("unsupported-amd64", Path(item["original"])) for item in manifest["unsupported_architectures"]]
        for adapter in args.adapters:
            flag = "--emul" if adapter == "direct" else "--debug-emul"
            for name, path in guards:
                negative = script_negative(cli, flag, sample, path, output / (adapter + "-" + name))
                report["negative_controls"].append(dict(kind=name, adapter=adapter, image=str(path), execution=negative))
    report["passed"] = True
    path = output / "freebsd-roundtrip-results.json"
    path.write_text(json.dumps(report, indent=2) + "\n")
    print("PASS: %d genuine FreeBSD i386 UPX cases; exact PT_LOAD/OEP/OSABI9/BSS; fresh stack-syscall ABI/CF-errno/stdout/exit7" % len(report["cases"]))
    print("Negative controls: %d; unsupported AMD64 architectures recorded: %d" %
          (len(report["negative_controls"]), len(manifest["unsupported_architectures"])))
    print("Evidence: " + str(path))


if __name__ == "__main__":
    main()
