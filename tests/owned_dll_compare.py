#!/usr/bin/env python3
"""Compare owned DLL exports, TLS metadata, pristine data, and relocations."""
import hashlib
from pathlib import Path

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class Image:
    def __init__(self,path):
        self.path=Path(path);self.b=self.path.read_bytes()
        assert self.b[:2]==b'MZ'
        self.nt=self.u32(0x3c);assert self.b[self.nt:self.nt+4]==b'PE\0\0'
        self.opt=self.nt+24;self.bits=64 if self.u16(self.opt)==0x20b else 32;self.width=self.bits//8
        self.base=self.uint(self.opt+(24 if self.bits==64 else 28),self.width)
        self.dirs=self.opt+(112 if self.bits==64 else 96);self.sections=[]
        table=self.opt+self.u16(self.nt+20)
        for index in range(self.u16(self.nt+6)):
            at=table+index*40
            self.sections.append((self.u32(at+12),self.u32(at+8),self.u32(at+20),self.u32(at+16)))
    def uint(self,at,n):
        assert 0<=at<=len(self.b)-n
        return int.from_bytes(self.b[at:at+n],'little')
    def u16(self,at):return self.uint(at,2)
    def u32(self,at):return self.uint(at,4)
    def ptr(self,rva,size=1):
        if rva<self.u32(self.opt+60):
            assert 0<=rva<=len(self.b)-size;return rva
        for start,virtual,offset,raw_size in self.sections:
            if start<=rva and rva+size<=start+raw_size:
                assert offset+rva-start+size<=len(self.b);return offset+rva-start
        raise ValueError('unbacked RVA '+hex(rva))
    def read(self,rva,size):return self.b[self.ptr(rva,size):self.ptr(rva,size)+size]
    def value(self,rva,n=4):return self.uint(self.ptr(rva,n),n)
    def string(self,rva):
        at=self.ptr(rva);end=self.b.index(0,at);assert end-at<0x1000
        return self.b[at:end].decode('ascii')
    def directory(self,index):return self.u32(self.dirs+index*8),self.u32(self.dirs+index*8+4)
    def exports(self):
        rva,size=self.directory(0);assert rva and size
        at=self.ptr(rva,40);base=self.u32(at+16);count=self.u32(at+20);names=self.u32(at+24)
        table=self.u32(at+28);name_table=self.u32(at+32);ord_table=self.u32(at+36)
        result={'ordinal_base':base,'functions':[self.value(table+i*4)for i in range(count)],'names':{}}
        for index in range(names):result['names'][self.string(self.value(name_table+index*4))]=base+self.value(ord_table+index*2,2)
        return result
    def tls(self):
        rva,size=self.directory(9);assert rva and size
        start,end,index,callbacks=[self.value(rva+i*self.width,self.width)for i in range(4)]
        array=[]
        if callbacks:
            for i in range(64):
                value=self.value(callbacks-self.base+i*self.width,self.width)
                if not value:break
                array.append(value-self.base)
            else:raise ValueError('TLS callback cap')
        return dict(template=self.read(start-self.base,end-start).hex(),template_rva=start-self.base,
                    index_rva=index-self.base,callbacks=array,zero_fill=self.value(rva+4*self.width),
                    characteristics=self.value(rva+4*self.width+4))
    def relocations(self):
        rva,size=self.directory(5);end=rva+size;result=[]
        while rva<end:
            page,block=self.value(rva),self.value(rva+4)
            assert block>=8 and block%2==0 and rva+block<=end
            for cursor in range(rva+8,rva+block,2):
                value=self.value(cursor,2);kind=value>>12
                if kind:result.append((kind,page+(value&0xfff)))
            rva+=block
        return sorted(result)


def compare(original,rebuilt):
    a,b=Image(original),Image(rebuilt)
    wanted=set(a.relocations());actual=set(b.relocations())
    # A rebuilt TLS template may live in a new metadata section. Its bytes,
    # alignment, zero fill, callback targets, and compiled index slot matter.
    tls_a,tls_b=a.tls(),b.tls()
    tls_a.pop('template_rva');tls_b.pop('template_rva')
    checks=dict(machine=a.u16(a.nt+4)==b.u16(b.nt+4),dll_flag=bool(b.u16(b.nt+22)&0x2000),
                entry=a.u32(a.opt+16)==b.u32(b.opt+16),exports=a.exports()==b.exports(),tls=tls_a==tls_b,
                complete_code=a.read(0x1000,0x1000)==b.read(0x1000,0x1000),
                pristine_initialized_data=a.read(0x3000,0x3000)==b.read(0x3000,0x3000),
                retained_relocations=wanted.issubset(actual))
    return dict(passed=all(checks.values()),checks=checks,original_sha256=sha(original),rebuilt_sha256=sha(rebuilt),
                expected_exports=a.exports(),actual_exports=b.exports(),expected_tls=a.tls(),actual_tls=b.tls(),
                required_relocations=sorted(wanted),missing_relocations=sorted(wanted-actual),actual_relocations=sorted(actual))

