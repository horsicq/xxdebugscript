#!/usr/bin/env python3
"""Owned PE32/PE32+ programs erase their section table using real guest instructions.

Exercise snapshot restoration through both adapters, exact reached-body/IAT
preservation and independent natural debugger reload. No host PE execution.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

def need(value, message):
    if not value:
        raise RuntimeError(message)

def owned(bits, variant):
    width = bits // 8
    base = 0x400000 if bits == 32 else 0x140000000
    raw = bytearray(0x1a00)
    nt, opt = 0x80, 0x98
    optional_size = 0xe0 if bits == 32 else 0xf0
    table, count = opt + optional_size, 3
    def put(at, size, value):
        raw[at:at + size] = value.to_bytes(size, 'little')
    raw[:2] = b'MZ'; put(0x3c, 4, nt); raw[nt:nt + 4] = b'PE\0\0'
    put(nt + 4, 2, 0x14c if bits == 32 else 0x8664); put(nt + 6, 2, count)
    put(nt + 20, 2, optional_size); put(nt + 22, 2, 0x103 if bits == 32 else 0x23)
    put(opt, 2, 0x10b if bits == 32 else 0x20b); put(opt + 16, 4, 0x1000)
    put(opt + (28 if bits == 32 else 24), width, base)
    put(opt + 32, 4, 0x1000); put(opt + 36, 4, 0x200)
    put(opt + 56, 4, 0x4000); put(opt + 60, 4, 0x400); put(opt + 68, 2, 3)
    dirs = opt + (96 if bits == 32 else 112); put(dirs - 4, 4, 16)
    sections = [('.text', 0x1000, 0x1000, 0x1000, 0x400, 0x60000020),
                ('.idata', 0x2000, 0x400, 0x400, 0x1400, 0xc0000040),
                ('.data', 0x3000, 0x200, 0x200, 0x1800, 0xc0000040)]
    for i, (name, rva, vs, rs, off, flags) in enumerate(sections):
        at = table + i * 40
        raw[at:at + len(name)] = name.encode()
        for rel, value in [(8, vs), (12, rva), (16, rs), (20, off), (36, flags)]: put(at + rel, 4, value)
    put(dirs + 8, 4, 0x2000); put(dirs + 12, 4, 40)
    put(0x1400, 4, 0x20c0); put(0x140c, 4, 0x2080); put(0x1410, 4, 0x20a0)
    raw[0x1480:0x148d] = b'kernel32.dll\0'
    for i, (rva, text) in enumerate([(0x2100, b'ExitProcess'), (0x2120, b'VirtualProtect')]):
        put(0x14c0 + i * width, width, rva)
        put(0x14a0 + i * width, width, rva)
        at = 0x1400 + rva - 0x2000
        raw[at:at + len(text) + 3] = b'\0\0' + text + b'\0'
    code = bytearray()
    def emit(text): code.extend(bytes.fromhex(text))
    def value(v, n): code.extend(v.to_bytes(n, 'little'))
    def call_iat(rva):
        emit('ff 15')
        if bits == 32: value(base + rva, 4)
        else: code.extend(struct.pack('<i', rva - (0x1000 + len(code) + 4)))
    def store(at, n, v):
        if n == 2: emit('66')
        emit('c7 05')
        if bits == 32: value(base + at, 4)
        else: code.extend(struct.pack('<i', at - (0x1000 + len(code) + 4 + n)))
        value(v, n)
    if bits == 32:
        emit('68'); value(base + 0x3000, 4)
        emit('6a 04 6a 78 68'); value(base + table, 4)
    else:
        emit('48 83 ec 28 48 b9'); value(base + table, 8)
        emit('ba 78 00 00 00 41 b8 04 00 00 00 49 b9'); value(base + 0x3000, 8)
    call_iat(0x20a0 + width)
    if bits == 64: emit('48 83 c4 28')
    # Header-page writability is obtained by an actual guest VirtualProtect.
    emit('57 51 50 fc')
    if bits == 64: emit('48')
    emit('bf'); value(base + table, width)
    emit('33 c0 b9'); value((count * 40 - (4 if variant == 'partial' else 0)) // 4, 4)
    emit('f3 ab 58 59 5f')
    if variant == 'count': store(nt + 6, 2, count + 1)
    if variant == 'machine': store(nt + 4, 2, 0x1c0 if bits == 32 else 0xaa64)
    if variant == 'base': store(opt + (28 if bits == 32 else 24), 4, (base + 0x100000) & 0xffffffff)
    if variant == 'extent': store(opt + 56, 4, 0x5000)
    emit('e9'); code.extend(struct.pack('<i', 0x1100 - (0x1000 + len(code) + 4)))
    need(len(code) < 0x100, 'Owned erase routine too large')
    raw[0x400:0x400 + len(code)] = code
    payload = bytearray()
    if bits == 32:
        payload.extend(bytes.fromhex('6a 47 ff 15')); payload.extend((base + 0x20a0).to_bytes(4, 'little'))
    else:
        payload.extend(bytes.fromhex('48 83 ec 28 b9 47 00 00 00 ff 15'))
        payload.extend(struct.pack('<i', 0x20a0 - (0x1100 + len(payload) + 4)))
    raw[0x500:0x500 + len(payload)] = payload
    return bytes(raw)

def mapped(path):
    raw = Path(path).read_bytes()
    nt = struct.unpack_from('<I', raw, 0x3c)[0]
    opt = nt + 24
    wide = 8 if struct.unpack_from('<H', raw, opt)[0] == 0x20b else 4
    size = struct.unpack_from('<I', raw, opt + 56)[0]
    need(0 < size <= 0x100000, 'Owned output image extent')
    result = bytearray(size)
    headers = struct.unpack_from('<I', raw, opt + 60)[0]
    result[:headers] = raw[:headers]
    table = opt + struct.unpack_from('<H', raw, nt + 20)[0]
    rows = []
    for i in range(struct.unpack_from('<H', raw, nt + 6)[0]):
        at = table + i * 40
        vs, rva, rs, offset = struct.unpack_from('<4I', raw, at + 8)
        need(rva <= size and max(vs, rs) <= size - rva and offset <= len(raw) and rs <= len(raw) - offset, 'Owned output section extent')
        result[rva:rva + rs] = raw[offset:offset + rs]
        rows.append({'name': raw[at:at + 8].split(b'\0')[0].decode('ascii'), 'rva': rva,
                     'virtual': vs, 'flags': struct.unpack_from('<I', raw, at + 36)[0]})
    return bytes(result), rows, wide, opt

SCRIPT = '''function getDefaultOptions(){return 'ADD_RELOCS=true;ADD_OVERLAY=false;';}
function init(){DEBUGGER.onExit(function(){throw "owned program exited before snapshot";});DEBUGGER.create(function(){
 DEBUGGER.setEntryPointBreakpoint(function(){var base=DEBUGGER.imageBase();DEBUGGER.setHardwareBreakpoint(base+0x1100,function(){
  var nt=DEBUGGER.readU32(base+0x3c),size=DEBUGGER.readU32(base+nt+24+56),raw=DEBUGGER.dump(base,size);
  if(!raw||!raw.save(DEBUGGER.getOption("OUTFILE")+".mem"))throw "owned raw snapshot failed";
  var out=DEBUGGER.dumpAndRebuildAsPE(base+0x1100);
  if(!out||!out.save(DEBUGGER.getOption("OUTFILE")))throw "owned rebuilt save failed";
  DEBUGGER.log("RESTORE_SNAPSHOT_SAVED");DEBUGGER.stop();
 },1);});});}
'''

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--cli', type=Path, required=True)
    ap.add_argument('--work', type=Path, required=True)
    ap.add_argument('--positive-only', action='store_true', help='One focused true-option case for an unchanged-parent failure control')
    args = ap.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    script = args.work / 'owned.ds'
    script.write_text(SCRIPT)
    runs = []
    def run(label, argv, expected):
        completed = subprocess.run(list(map(str, argv)), cwd=args.work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=25)
        log = args.work / (label + '.log'); log.write_bytes(completed.stdout)
        row = {'label': label, 'argv': list(map(str, argv)), 'host_exit': completed.returncode,
               'log': str(log), 'sha256': hashlib.sha256(completed.stdout).hexdigest()}
        runs.append(row)
        need(completed.returncode == expected, label + ': unexpected host exit: ' + completed.stdout.decode(errors='replace'))
        return completed.stdout.decode(errors='replace')
    try:
        bits_cases = [32] if args.positive_only else [32, 64]
        for bits in bits_cases:
            for adapter in (['--debug-emul'] if args.positive_only else ['--debug-emul', '--emul']):
                tag = str(bits) + ('-debug' if adapter == '--debug-emul' else '-direct')
                outputs = {}
                cases = [('erased', 'true')] if args.positive_only else [
                    ('erased', 'default'), ('erased', 'false'), ('erased', 'true'),
                    ('partial', 'true'), ('count', 'true'), ('machine', 'true'), ('base', 'true'), ('extent', 'true'),
                    ('erased', '"true"'), ('erased', 'null'), ('erased', 'NaN')]
                for index, (variant, restore) in enumerate(cases):
                    label = tag + '-' + str(index) + '-' + variant
                    target = args.work / (label + '-owned.exe')
                    output = args.work / (label + '-rebuilt.exe')
                    target.write_bytes(owned(bits, variant))
                    if output.exists(): output.unlink()
                    options = 'OUTFILE=' + json.dumps(str(output)) + ';'
                    if restore != 'default': options += 'RESTORE_SECTION_TABLE=' + restore + ';'
                    success = variant == 'erased' and restore in ['default', 'false', 'true']
                    text = run(label, [args.cli, adapter, '--format', 'pe32' if bits == 32 else 'pe64', '--capture',
                                       '--script', script, '--options', options, target], 0 if success else 1)
                    if not success:
                        need(not output.exists(), label + ': rejected reconstruction wrote output')
                        need('RESTORE_SECTION_TABLE' in text or
                             restore == 'NaN' and 'invalid or out-of-range option number' in text, label + ': wrong rejection')
                        continue
                    need('RESTORE_SNAPSHOT_SAVED' in text, label + ': no real reached snapshot')
                    outputs[restore] = output
                    if restore != 'true':
                        need(output.stat().st_size == 0x400, label + ': default/false legacy behavior changed')
                        continue
                    snapshot = Path(str(output) + '.mem').read_bytes()
                    table = 0x98 + (0xe0 if bits == 32 else 0xf0)
                    need(snapshot[table:table + 3 * 40] == bytes(3 * 40), label + ': guest table was not erased')
                    rebuilt, rows, width, opt = mapped(output)
                    need([row['name'] for row in rows] == ['.text', '.idata', '.data'], label + ': original section metadata missing')
                    need([row['rva'] for row in rows] == [0x1000, 0x2000, 0x3000], label + ': original section RVAs changed')
                    need([row['flags'] for row in rows] == [0x60000020, 0xc0000040, 0xc0000040], label + ': original permissions changed')
                    mask = set(range(0x20a0, 0x20a0 + width * 2))
                    for start, length in [(0x1000, 0x1000), (0x2000, 0x400), (0x3000, 0x200)]:
                        need(all(rebuilt[at] == snapshot[at] for at in range(start, start + length) if at not in mask), label + ': reached body lost outside exact IAT slots')
                    directory = struct.unpack_from('<I', rebuilt, opt + (96 if width == 4 else 112) + 8)[0]
                    oft, _, _, module_name, first_thunk = struct.unpack_from('<5I', rebuilt, directory)
                    need(first_thunk == 0x20a0 and oft != 0, label + ': original IAT slot run moved')
                    end = rebuilt.index(b'\0', module_name)
                    need(rebuilt[module_name:end] == b'kernel32.dll', label + ': original import owner changed')
                    for i, name in enumerate(['ExitProcess', 'VirtualProtect']):
                        value = int.from_bytes(rebuilt[oft + i * width:oft + (i + 1) * width], 'little')
                        end = rebuilt.index(b'\0', value + 2)
                        need(rebuilt[value + 2:end].decode() == name, label + ': original IAT request moved')
                    need(int.from_bytes(rebuilt[oft + 2 * width:oft + 3 * width], 'little') == 0 and
                         rebuilt[directory + 20:directory + 40] == bytes(20), label + ': additional unvalidated import requests')
                    need(struct.unpack_from('<I', rebuilt, opt + 16)[0] == 0x1100, label + ': observed entry not retained')
                    reload_text = run(label + '-reload', [args.cli, '--debug-emul', '--format', 'pe32' if bits == 32 else 'pe64', '--capture', output], 0)
                    need('[exited] code=71' in reload_text, label + ': rebuilt guest did not naturally execute payload exit71')
                if not args.positive_only:
                    need(outputs['default'].read_bytes() == outputs['false'].read_bytes(), tag + ': default differs from explicit false')
        report = {'passed': True, 'runs': runs, 'guest_table_erasure': True, 'guest_header_restoration_writes': False,
                  'fresh_debugger_guest_exit': 71, 'native_PE_or_Wine_execution': False}
        (args.work / 'result.json').write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps({'passed': True, 'command_runs': len(runs), 'widths': bits_cases,
                          'both_adapters': not args.positive_only, 'fresh_debugger_guest_exit': 71}))
    except Exception as exc:
        (args.work / 'result.json').write_text(json.dumps({'passed': False, 'runs': runs, 'error': str(exc)}, indent=2) + '\n')
        raise

if __name__ == '__main__':
    main()
