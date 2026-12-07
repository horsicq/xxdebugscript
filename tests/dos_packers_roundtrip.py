#!/usr/bin/env python3
"""Validate externally produced DOS packer fixtures without executing host samples.

The optional corpus manifest records SHA-256 identities of original and packed
files. No downloaded executables are stored in the source or research trees.
"""
import argparse
import concurrent.futures
import hashlib
import json
from pathlib import Path
from script_paths import resolve_dos_script
import re
import shutil
import struct
import subprocess

RUNNER_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def mz(data):
    if len(data) < 28 or data[:2] not in (b'MZ', b'ZM'):
        raise AssertionError('not a DOS MZ image')
    h = struct.unpack_from('<14H', data)
    extent = (h[2] - 1) * 512 + (h[1] or 512)
    header = h[4] * 16
    if not h[2] or h[1] > 512 or not 28 <= header <= extent <= len(data):
        raise AssertionError('invalid DOS file extent')
    if h[3] and (h[12] < 28 or h[12] + h[3] * 4 > header):
        raise AssertionError('invalid DOS relocation table')
    sites = []
    for i in range(h[3]):
        offset, segment = struct.unpack_from('<HH', data, h[12] + i * 4)
        site = segment * 16 + offset
        if site > extent - header - 2:
            raise AssertionError('relocation exceeds initialized module')
        sites.append(site)
    if len(set(sites)) != len(sites):
        raise AssertionError('duplicate DOS segment fixup')
    return dict(body=data[header:extent], sites=sorted(sites),
                allocation=(h[5], h[6]), registers=(h[7], h[8], h[10], h[11]))


def compare(original, rebuilt, kind, allocation, com_extent='exact'):
    if kind == 'com':
        if com_extent == 'retained-decoder-tail':
            if not rebuilt.startswith(original):
                raise AssertionError('complete original COM prefix differs')
            return dict(original_bytes=len(original), restored_bytes=len(rebuilt),
                        original_prefix_identical=True, retained_tail_bytes=len(rebuilt)-len(original))
        if com_extent != 'exact' or original != rebuilt:
            raise AssertionError('complete original COM file differs')
        return dict(bytes=len(rebuilt), byte_identical=True)
    a, b = mz(original), mz(rebuilt)
    for field in ('body', 'sites', 'registers'):
        if a[field] != b[field]:
            raise AssertionError('original MZ ' + field + ' differs')
    if allocation == 'exact':
        if a['allocation'] != b['allocation']:
            raise AssertionError('original DOS allocation differs')
    elif allocation == 'conservative':
        if not (a['allocation'][0] <= b['allocation'][0] <= b['allocation'][1]
                and a['allocation'][1] <= b['allocation'][1]):
            raise AssertionError('normalized DOS allocation is insufficient')
    elif allocation == 'normalized':
        # Some genuine producers emit the identical packed file for inputs
        # whose allocation fields differ. Preserve the retained initial stack
        # and request all available DOS memory instead of claiming those lost
        # original fields were recovered. Complete bytes/fixups still match.
        ss, sp = b['registers'][:2]
        stack_paragraphs = (ss * 16 + (sp if sp else 0x10000) + 15) // 16
        body_paragraphs = (len(b['body']) + 15) // 16
        required = max(0, stack_paragraphs - body_paragraphs)
        if b['allocation'][1] != 0xffff or not (required <= b['allocation'][0] <= 0xffff):
            raise AssertionError('unavailable allocation must cover retained stack and request maximum DOS memory')
    else:
        raise ValueError('unknown allocation comparison')
    return dict(module_bytes=len(b['body']), module_byte_identical=True,
                relocations=b['sites'], registers=b['registers'],
                allocation=b['allocation'], allocation_policy=allocation)


def command(argv, cwd, prefix, timeout):
    try:
        p = subprocess.run([str(x) for x in argv], cwd=cwd, capture_output=True,
                           timeout=timeout)
        result = dict(returncode=p.returncode, stdout=p.stdout.decode('utf-8', 'replace'),
                      stdout_hex=p.stdout.hex(), stderr=p.stderr.decode('utf-8', 'replace'))
    except subprocess.TimeoutExpired as e:
        result = dict(returncode=None, stdout=(e.stdout or b'').decode('utf-8', 'replace'),
                      stdout_hex=(e.stdout or b'').hex(),
                      stderr=(e.stderr or b'').decode('utf-8', 'replace'))
    result.update(argv=[str(x) for x in argv], cwd=str(cwd))
    (cwd / (prefix + '.json')).write_text(json.dumps(result, indent=2) + '\n')
    return result


def payload(cli, target, original, base, folder, timeout):
    folder.mkdir(parents=True, exist_ok=True)
    staged = folder / target.name
    shutil.copy2(target, staged)
    argv = [cli, '--debug-emul', '--capture', '--image-base', hex(base), staged]
    r = command(argv, folder, 'execution', timeout)
    output = bytes.fromhex(r['stdout_hex']).replace(b'\r\n', b'\n')
    # Capture mode prefixes host lifecycle events, while payload bytes stay intact.
    actual = re.search(rb'\[exited\] code=(-?\d+)', output)
    captured = re.search(rb'\[created\][^\n]*\n(.*?)\[exited\] code=', output, re.S)
    expected = bytes.fromhex(original['stdout_hex']) if 'stdout_hex' in original else original['stdout'].encode('utf-8')
    r['pass'] = (r['returncode'] == 0 and actual is not None
                 and int(actual.group(1)) == original['exit_code']
                 and captured is not None
                 and captured.group(1) == expected.replace(b'\r\n', b'\n'))
    if not r['pass']:
        raise AssertionError('fresh DOS execution failed: ' + str(folder))
    return dict(base=base, exit_code=int(actual.group(1)), passed=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('cli', 'manifest', 'samples', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--jobs', type=int, default=3)
    p.add_argument('--timeout', type=int, default=30)
    a = p.parse_args()
    a.output = a.output.resolve()
    synced = Path.home() / 'ownCloud'
    if a.output == synced or synced in a.output.parents:
        p.error('generated DOS executables must stay outside ownCloud')
    a.output.mkdir(parents=True, exist_ok=True)
    cases = json.loads(a.manifest.read_text())['cases']
    names = [x['name'] for x in cases]
    if len(names) != len(set(names)) or any(not re.fullmatch(r'[A-Za-z0-9_.-]+', n) for n in names):
        p.error('case names must be unique simple directory names')
    bases = (0, 0x10000, 0x18000)

    def one(c):
        work = a.output / c['name']
        work.mkdir(exist_ok=True)
        packed = Path(c['packed']['path']).resolve()
        original = c['original']
        clean = Path(original['path']).resolve()
        for path, record in ((packed, c['packed']), (clean, original)):
            if sha(path) != record['sha256']:
                raise AssertionError('fixture identity changed: ' + str(path))
        script = resolve_dos_script(a.samples / 'debugscripts', c['script'])
        if (a.samples / 'debugscripts').resolve() not in script.parents:
            raise ValueError('script is outside samples')
        result = dict(name=c['name'], script=str(script), script_sha256=sha(script),
                      packed_sha256=sha(packed), original_sha256=sha(clean), captures=[], negative=[])
        packed_oracle = dict(original, exit_code=c.get('packed_exit_code', original['exit_code']),
                             stdout=c.get('packed_stdout', original['stdout']))
        if 'packed_stdout_hex' in c:
            packed_oracle['stdout_hex'] = c['packed_stdout_hex']
        result['packed_execution'] = payload(a.cli, packed, packed_oracle, 0, work / 'packed', a.timeout)
        kind = 'mz' if packed.read_bytes()[:2] in (b'MZ', b'ZM') else 'com'
        output_name = 'unpacked.exe' if original['format'] == 'mz' else 'unpacked.com'
        for adapter in ('emul', 'debug-emul'):
            for base in bases:
                folder = work / (adapter + '-' + hex(base))
                folder.mkdir(exist_ok=True)
                output = folder / output_name
                output.unlink(missing_ok=True)
                staged = folder / packed.name
                if staged == output:
                    raise ValueError('packed basename conflicts with the script output name')
                shutil.copy2(packed, staged)
                argv = [a.cli, '--' + adapter, '--capture', '--format', kind,
                        '--image-base', hex(base), '--script', script, staged]
                r = command(argv, folder, 'capture', a.timeout)
                if r['returncode'] != 0 or not output.is_file():
                    raise AssertionError('DOS capture failed: ' + str(folder))
                comparison = compare(clean.read_bytes(), output.read_bytes(), original['format'],
                                     c.get('allocation', 'exact'), c.get('com_extent', 'exact'))
                reloads = [payload(a.cli, output, original, newbase, folder / ('fresh-' + hex(newbase)),
                                   a.timeout) for newbase in bases]
                result['captures'].append(dict(adapter=adapter, base=base, comparison=comparison,
                                               fresh_reload=reloads))
            for label, target, options in (('ordinary', clean, None),
                                           ('image-bound', packed, 'MAX_IMAGE_SIZE=0x100')):
                folder = work / ('reject-' + adapter + '-' + label)
                folder.mkdir(exist_ok=True)
                output = folder / output_name
                output.unlink(missing_ok=True)
                argv = [a.cli, '--' + adapter, '--capture', '--script', script]
                if options:
                    argv += ['--options', options]
                r = command(argv + [target], folder, 'capture', a.timeout)
                if r['returncode'] in (0, None) or output.exists():
                    raise AssertionError('DOS negative control failed: ' + str(folder))
                result['negative'].append(dict(adapter=adapter, label=label, passed=True))
        result['passed'] = True
        (work / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
        print(c['name'] + ': PASS', flush=True)
        return result

    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as pool:
        results = list(pool.map(one, cases))
    report = dict(runner=str(Path(__file__).resolve()), runner_sha256=RUNNER_SHA256,
                  cli_sha256=sha(a.cli), manifest_sha256=sha(a.manifest), cases=results,
                  counts=dict(families=len({'upx' if Path(c['script']).stem.lower().startswith('upx_') else Path(c['script']).stem.lower() for c in cases}),
                              scripts=len({c['script'] for c in cases}), cases=len(results),
                              captures=sum(len(x['captures']) for x in results),
                              fresh_reloads=sum(len(y['fresh_reload']) for x in results for y in x['captures']),
                              negatives=sum(len(x['negative']) for x in results)), passed=True)
    (a.output / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report['counts']))


if __name__ == '__main__':
    main()
