#!/usr/bin/env python3
"""Owned PE DLL exports plus TLS; an actual guest EXE tests LoadLibrary use.

Import with the repository's xxemul/tests directory on sys.path. Only the runner
writes the returned bytes, and it confines all executable outputs to rea-work.
"""
import struct
import owned_pe_tls_fixture as tls

DATA_VALUE = 0x51A7C0DE
ORDINAL_VALUE = 0x13579BDF


def raw(rva):
    return rva - 0x1000 + 0x400


def dll_image(bits, entry=True):
    data = bytearray(tls.image(bits, dll=True, entry=entry))
    width = bits // 8
    opt = 0x98
    dirs = opt + (96 if bits == 32 else 112)

    def put(rva, n, value):
        data[raw(rva):raw(rva)+n] = value.to_bytes(n, 'little')

    def code(rva, body):
        assert len(body) < 0x100
        data[raw(rva):raw(rva)+len(body)] = body

    # Ordinals 17 GetState, 18 ordinal-only, 19 data, 20 GetTLS.
    data[dirs:dirs+8] = struct.pack('<II', 0x2000, 0x300)
    for rva, value in ((0x200c,0x2080),(0x2010,17),(0x2014,4),(0x2018,3),
                       (0x201c,0x2040),(0x2020,0x2060),(0x2024,0x2070)):
        put(rva,4,value)
    for index, value in enumerate((0x1c00,0x1c40,0x5000,0x1c80)):
        put(0x2040+index*4,4,value)
    code(0x2080,b'owned.dll\0')
    for index, (name, ordinal_index, rva) in enumerate((('GetState',0,0x20a0),('GetTLS',3,0x20c0),('data',2,0x20e0))):
        put(0x2060+index*4,4,rva)
        put(0x2070+index*2,2,ordinal_index)
        code(rva,name.encode()+b'\0')
    put(0x5000,4,DATA_VALUE)
    if bits == 32:
        code(0x1c00,b'\xe8\0\0\0\0\x5a\x81\xea'+struct.pack('<I',0x1c05)+b'\x8b\x82\0\x30\0\0\xc3')
        code(0x1c80,b'\xe8\0\0\0\0\x5a\x81\xea'+struct.pack('<I',0x1c85)+b'\x8b\x8a\x20\x61\0\0\x64\xa1\x2c\0\0\0\x8b\x04\x88\x8b\x00\xc3')
    else:
        code(0x1c00,b'\x8b\x05'+struct.pack('<i',0x3000-0x1c06)+b'\xc3')
        code(0x1c80,b'\x8b\x0d'+struct.pack('<i',0x6120-0x1c86)+b'\x65\x48\x8b\x04\x25\x58\0\0\0\x48\x8b\x04\xc8\x8b\x00\xc3')
    code(0x1c40,b'\xb8'+struct.pack('<I',ORDINAL_VALUE)+b'\xc3')
    return bytes(data)


def caller_image(bits, expected_events=3):
    assert 0 <= expected_events <= 0x7f
    data = bytearray(tls.image(bits))
    width = bits // 8
    base = 0x400000 if bits == 32 else 0x140000000
    dirs = 0x98 + (96 if bits == 32 else 112)
    # Caller has no TLS or exports; tested library supplies both.
    data[dirs:dirs+8] = bytes(8)
    data[dirs+9*8:dirs+10*8] = bytes(8)

    def put(rva,n,value):
        data[raw(rva):raw(rva)+n]=value.to_bytes(n,'little')

    def blob(rva,body):
        data[raw(rva):raw(rva)+len(body)]=body

    names = ('LoadLibraryA','GetProcAddress','FreeLibrary','ExitProcess')
    for rva,value in ((0x8000,0x8180),(0x800c,0x8080),(0x8010,0x8100)):
        put(rva,4,value)
    blob(0x8080,b'kernel32.dll\0')
    for index,name in enumerate(names):
        hint = 0x8200+index*0x40
        put(0x8100+index*width,width,hint)
        put(0x8180+index*width,width,hint)
        blob(hint,b'\0\0'+name.encode()+b'\0')
    data[dirs+8:dirs+16]=struct.pack('<II',0x8000,40)
    for rva,name in ((0x4000,'owned.dll'),(0x4040,'GetState'),(0x4080,'GetTLS'),(0x40c0,'data')):
        blob(rva,name.encode()+b'\0')
    c = tls.Code(0x1000)
    failures=[]
    code_relocations=[]

    def api(index):
        if bits == 32:
            c.emit('ff 15');code_relocations.append(c.rva+len(c.b));c.u32(base+0x8100+index*width)
        else:
            c.emit('ff 15');c.u32(0x8100+index*width-(c.rva+len(c.b)+4))

    def address(register,rva):
        if bits == 32:
            assert register == 'arg'
            c.emit('68');code_relocations.append(c.rva+len(c.b));c.u32(base+rva)
        else:
            c.emit('48 8d 0d' if register == 'first' else '48 8d 15')
            c.u32(rva-(c.rva+len(c.b)+4))

    def require(op):
        name='fail'+str(len(failures));failures.append(name);c.jump(op,name)

    def proc(name_rva=None,ordinal=None):
        if bits==32:
            if ordinal is not None:c.emit('68');c.u32(ordinal)
            else:address('arg',name_rva)
            c.emit('56')
        else:
            c.emit('48 89 d9')
            if ordinal is not None:c.emit('ba');c.u32(ordinal)
            else:address('second',name_rva)
        api(1)
        c.emit('85 c0'if bits==32 else'48 85 c0');require('0f 84')

    if bits==64:c.emit('53 48 83 ec 20')
    address('arg'if bits==32 else'first',0x4000);api(0)
    c.emit('85 c0'if bits==32 else'48 85 c0');require('0f 84')
    c.emit('89 c6'if bits==32 else'48 89 c3')
    proc(0x4040);c.emit('ff d0 83 f8');c.emit(bytes([expected_events]));require('0f 85')
    proc(ordinal=18);c.emit('ff d0 3d');c.u32(ORDINAL_VALUE);require('0f 85')
    proc(0x40c0);c.emit('81 38');c.u32(DATA_VALUE);require('0f 85')
    proc(0x4080);c.emit('ff d0 3d');c.u32(0x11223344+expected_events);require('0f 85')
    c.emit('56'if bits==32 else'48 89 d9');api(2);c.emit('85 c0');require('0f 84')
    c.emit('6a 2a'if bits==32 else'b9 2a 00 00 00');api(3)
    for index,name in enumerate(failures):
        c.label(name)
        c.emit('68'if bits==32 else'b9');c.u32(0x60+index);api(3)
    blob(0x1000,c.finish())
    if bits == 32:
        # Keep original image-pointer relocations and add all absolute caller
        # operands, so moving the EXE also forces a different DLL mapping.
        sites=[tls.DIRECTORY+i*width for i in range(4)]+[tls.CALLBACKS+i*width for i in range(2)]+code_relocations
        groups={}
        for rva in sites:groups.setdefault(rva&~0xfff,[]).append(0x3000|(rva&0xfff))
        cursor=0x7000
        for page,entries in sorted(groups.items()):
            if len(entries)%2:entries.append(0)
            put(cursor,4,page);put(cursor+4,4,8+2*len(entries))
            for index,value in enumerate(entries):put(cursor+8+2*index,2,value)
            cursor+=8+2*len(entries)
        data[dirs+5*8:dirs+6*8]=struct.pack('<II',0x7000,cursor-0x7000)
    return bytes(data)
