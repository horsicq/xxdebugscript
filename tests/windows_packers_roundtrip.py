#!/usr/bin/env python3
"""Optional Windows packer corpus regression. Executes guests only in emulation.

The fixture set is external and is never modified. Each rebuilt image must run
in a new debugger session, print the test payload's message and return its known
    exit code. Historical .unp.exe files, when present, are independent OEP oracles.
    YZPack has Delphi-only fixtures: verify its rebuilt entry and compare the
    runtime limitation with the supplied unpacked control, separately from the
    Hello World execution assertions.
"""
import argparse
import concurrent.futures
import hashlib
import json
from pathlib import Path
from script_paths import resolve_script
import re
import shutil
import struct
import subprocess
import time


# These are the supplied Hello World payloads, not arbitrary packer tools or
# historical unpacked references. Keep version coverage explicit and repeatable.
CASES = (
    ('AHPacker', 'AHPacker_0.1/clear32.exe'),
    ('ASDPack', 'ASDPack_2.0/clear_fixed_norsrc32Pack.exe'),
    ('ASPack', 'ASPack_2.42/clear32.exe'),
    ('BeRoEXEPacker', 'BeRoEXEPacker_1.00/clear32_LZBRR.exe'),
    ('EXE_Pack', 'EXE_Pack_1.4/clear32.exe'),
    ('ExeFog', 'ExeFog_1.2/clear32.exe'),
    ('Fish_PE_Packer', 'Fish_PE_Packer_1.04b/clear32.exe'),
    ('FSG', 'FSG_2.0/clear32.exe'),
    ('JDPack', 'JDPack_2.00/clear_fixed_norsrc32.exe'),
    ('MEW', 'MEW11_SE_1.2/clear32.exe'),
    ('mPACK', 'mPACK_0.0.3/clear32.exe'),
    ('MPress', 'MPress_2.12/clear32.exe'),
    ('MPress', 'MPress_2.12/clear64.exe'),
    ('nPack', 'nPack_2.0.100.2008/clear32.exe'),
    ('NsPack', 'NsPack_3.7/clear32.exe'),
    ('PECompact', 'PECompact_0.91b/clear32.exe'),
    ('PECompact', 'PECompact_3.02.2/clear32.exe'),
    ('Petite', 'Petite_2.4/clear32.exe'),
    ('PeX', 'PeX_0.99/clear32.exe'),
    ('QuickPack_NT', 'QuickPack_NT_0.1/clear32.exe'),
    ('REVProt', 'REVProt_0.1a/clear32.exe'),
    ('RLPack', 'RLPack_1.21/clear32.exe'),
    ('Winupack', 'Winupack_0.399/clear32.exe'),
    ('YZPack', 'YZPack_2.0/_delphi32.exe'),
)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def entry(path):
    data = path.read_bytes()
    nt, = struct.unpack_from('<I', data, 0x3c)
    if data[:2] != b'MZ' or data[nt:nt+4] != b'PE\0\0':
        raise ValueError('invalid PE output')
    optional = nt + 24
    magic, = struct.unpack_from('<H', data, optional)
    if magic not in (0x10b, 0x20b):
        raise ValueError('unsupported PE optional header')
    base, = struct.unpack_from('<Q' if magic == 0x20b else '<I', data,
                              optional + (24 if magic == 0x20b else 28))
    rva, = struct.unpack_from('<I', data, optional + 16)
    count, = struct.unpack_from('<H', data, nt + 6)
    optional_size, = struct.unpack_from('<H', data, nt + 20)
    for index in range(count):
        section = optional + optional_size + index * 40
        address, raw_size, raw_offset = struct.unpack_from('<III', data, section + 12)
        if address <= rva and rva + 16 <= address + raw_size:
            offset = raw_offset + rva - address
            return {'address': hex(base + rva), 'prefix': data[offset:offset+16].hex()}
    raise ValueError('entry point has no file-backed bytes')


def executable_code(path):
    data = path.read_bytes()
    nt, = struct.unpack_from('<I', data, 0x3c)
    count, = struct.unpack_from('<H', data, nt + 6)
    optional_size, = struct.unpack_from('<H', data, nt + 20)
    regions = []
    for index in range(count):
        section = nt + 24 + optional_size + index * 40
        virtual_size, address, raw_size, raw_offset = struct.unpack_from('<IIII', data, section + 8)
        flags, = struct.unpack_from('<I', data, section + 36)
        size = min(virtual_size or raw_size, raw_size)
        if flags & 0x20000000 and size:
            if raw_offset + size > len(data):
                raise ValueError('truncated executable section')
            regions.append((address, data[raw_offset:raw_offset+size]))
    return regions


def compare_code(rebuilt, reference):
    data = rebuilt.read_bytes()
    nt, = struct.unpack_from('<I', data, 0x3c)
    count, = struct.unpack_from('<H', data, nt + 6)
    optional_size, = struct.unpack_from('<H', data, nt + 20)
    sections = [struct.unpack_from('<III', data, nt + 24 + optional_size + index * 40 + 12)
                for index in range(count)]
    results = []
    for address, expected in executable_code(reference):
        remaining, actual = len(expected), bytearray()
        cursor = address
        while remaining:
            match = next(((va, size, offset) for va, size, offset in sections
                          if va <= cursor < va + size), None)
            if match is None:
                raise ValueError('restored executable section has an unmapped file range')
            va, size, offset = match
            amount = min(remaining, va + size - cursor)
            start = offset + cursor - va
            if start + amount > len(data):
                raise ValueError('truncated restored executable section')
            actual.extend(data[start:start+amount])
            cursor += amount
            remaining -= amount
        results.append({'rva': hex(address), 'bytes': len(expected), 'matches': actual == expected,
                        'reference_sha256': hashlib.sha256(expected).hexdigest(),
                        'output_sha256': hashlib.sha256(actual).hexdigest()})
    return results


def invoke(command, cwd, timeout, log):
    start = time.monotonic()
    try:
        result = subprocess.run(command, cwd=cwd, capture_output=True, text=True,
                                errors='replace', timeout=timeout)
        code, output = result.returncode, result.stdout + result.stderr
    except subprocess.TimeoutExpired as exc:
        def decode(value):
            return value.decode(errors='replace') if isinstance(value, bytes) else (value or '')
        code, output = None, decode(exc.stdout) + decode(exc.stderr) + '\nTIMEOUT\n'
    log.write_text(output)
    return {'command': command, 'returncode': code,
            'seconds': round(time.monotonic() - start, 3), 'log': str(log)}, output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli', type=Path, required=True)
    parser.add_argument('--fixtures', type=Path, required=True)
    parser.add_argument('--samples', type=Path, default=Path(__file__).resolve().parent.parent / 'debugscripts' / 'PE')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--families', nargs='+', choices=sorted({case[0] for case in CASES}))
    parser.add_argument('--adapters', nargs='+', choices=('emul', 'debug-emul'), default=['emul', 'debug-emul'])
    parser.add_argument('--jobs', type=int, default=3)
    parser.add_argument('--timeout', type=int, default=120)
    args = parser.parse_args()
    for name in ('cli', 'fixtures', 'samples', 'output'):
        setattr(args, name, getattr(args, name).expanduser().resolve())
    if args.jobs < 1 or args.timeout < 1:
        parser.error('--jobs and --timeout must be positive')
    for protected in (args.fixtures, Path(__file__).resolve().parent.parent, Path.home() / 'ownCloud'):
        if args.output == protected or protected in args.output.parents:
            parser.error('--output must be outside the corpus, source tree and synced ownCloud folder')
    selected = [case for case in CASES if not args.families or case[0] in args.families]
    missing = [str(args.fixtures / relative) for _, relative in selected if not (args.fixtures / relative).is_file()]
    if missing:
        parser.error('missing corpus fixtures: ' + ', '.join(missing))
    args.output.mkdir(parents=True, exist_ok=True)
    # A snapshot makes the reported CLI hash stable even during another build.
    snapshot = args.output / 'xxdebug-script-snapshot'
    shutil.copy2(args.cli, snapshot)
    cli_hash = sha256(snapshot)
    probe = args.output / 'entry_probe.ds'
    probe.write_text('function init(){DEBUGGER.create(function(){'
                     'DEBUGGER.setEntryPointBreakpoint(function(){'
                     'DEBUGGER.log("CORPUS_ENTRY_REACHED");DEBUGGER.stop();});});}\n')

    def run(case):
        family, relative, adapter = case
        fixture, script = args.fixtures / relative, resolve_script(args.samples, family + '_win.ds')
        work = args.output / adapter / relative.replace('/', '__')
        work.mkdir(parents=True, exist_ok=True)
        target = work / fixture.name
        shutil.copy2(fixture, target)
        rebuilt = work / 'unpacked.exe'
        rebuilt.unlink(missing_ok=True)
        record = {'family': family, 'fixture': relative, 'adapter': adapter,
                  'input_sha256': sha256(fixture), 'script_sha256': sha256(script), 'passed': False}
        record['unpack'], _ = invoke([str(snapshot), '--' + adapter, '--capture', '--script',
                                     str(script), str(target)], work, args.timeout, work / 'unpack.log')
        if record['unpack']['returncode'] == 0 and rebuilt.is_file():
            try:
                record['entry'] = entry(rebuilt)
                record['output_sha256'] = sha256(rebuilt)
                reference = fixture.with_name(fixture.stem + '.unp.exe')
                if family == 'YZPack':
                    reference = fixture.with_name('delphi32.exe')
                oracle_ok = True
                if reference.is_file():
                    record['reference_entry'] = entry(reference)
                    oracle_ok = record['entry'] == record['reference_entry']
                    record['reference_matches'] = oracle_ok
                record['reload'], output = invoke([str(snapshot), '--debug-emul', '--capture', str(rebuilt)],
                                                  work, args.timeout, work / 'reload.log')
                hello = 'Hello World' in output
                exited = re.search(r'\[exited\] code=305419896(?:\s|$)', output) is not None
                record['payload_message'] = hello
                record['expected_exit'] = exited
                record['passed'] = oracle_ok and record['reload']['returncode'] == 0 and hello and exited
                record['roundtrip_passed'] = record['passed']
                if family == 'YZPack' and oracle_ok and reference.is_file():
                    record['original_executable_code'] = compare_code(rebuilt, reference)
                    code_matches = bool(record['original_executable_code']) and all(
                        region['matches'] for region in record['original_executable_code'])
                    record['entry_probe'], probe_output = invoke(
                        [str(snapshot), '--debug-emul', '--script', str(probe), str(rebuilt)],
                        work, args.timeout, work / 'entry_probe.log')
                    record['baseline'], baseline_output = invoke(
                        [str(snapshot), '--debug-emul', '--capture', str(reference)],
                        work, args.timeout, work / 'baseline.log')
                    def fault_class(text):
                        match = re.search(r'\[exception\] (.*?) at ', text)
                        return match[1] if match else None
                    record['entry_reached'] = record['entry_probe']['returncode'] == 0 and 'CORPUS_ENTRY_REACHED' in probe_output
                    record['baseline_limitation_matches'] = (
                        record['baseline']['returncode'] != 0 and
                        record['reload']['returncode'] == record['baseline']['returncode'] and
                        fault_class(output) is not None and fault_class(output) == fault_class(baseline_output))
                    record['verification'] = 'entry_and_unpacked_baseline; full GUI execution is not validated'
                    record['passed'] = code_matches and record['entry_reached'] and record['baseline_limitation_matches']
            except (ValueError, struct.error) as exc:
                record['error'] = str(exc)
        label = 'PASS' if record.get('roundtrip_passed') else 'BASELINE' if record['passed'] else 'FAIL'
        print(label, adapter, relative, flush=True)
        return record

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(run, [(family, relative, adapter)
                                     for family, relative in selected for adapter in args.adapters]))
    report = {'cli_sha256': cli_hash, 'cases': results,
              'roundtrips': sum(result.get('roundtrip_passed', False) for result in results),
              'baseline_limited': sum(result['passed'] and not result.get('roundtrip_passed', False) for result in results),
              'passed': sum(result['passed'] for result in results), 'total': len(results)}
    (args.output / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['roundtrips']} full roundtrips, {report['baseline_limited']} baseline-limited, "
          f"{report['total'] - report['passed']} failed; {args.output / 'results.json'}")
    return int(report['passed'] != report['total'])


if __name__ == '__main__':
    raise SystemExit(main())
