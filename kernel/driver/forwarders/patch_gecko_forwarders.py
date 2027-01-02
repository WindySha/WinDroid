#!/usr/bin/env python3
"""Gecko v155.0.1.186 startup experiment for WinDroid GPU2/v0.8.1.

Patch only the APK's generated ARM32 overlay forwarders, not the base Windows
image manifest or any Microsoft DLL. Keep the pinned overlay originals' code,
ordinal slots, and resolved forwarder targets. Add a legacy WSOCK32 fallback in
the existing forwarder search folder (the real SysArm32 DLL takes priority).

Usage: python3 patch_gecko_forwarders.py ORIGINAL_FORWARDERS_DIR OUTPUT_DIR LLVM_BIN
The LLVM directory needs clang and lld-link (NDK r28c).
Output contains only the three changed/new DLLs. No signing keys, no system DLLs,
and no Gecko binary are needed. License: GPL-3.0-only.
"""
from __future__ import annotations
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile
import sys

ORIGINAL = {
    'advapi32.dll': '76bc79712a5a6a97a8c8a4780c7217881000583a9d6484f470ae62985cb298da',
    'kernel32.dll': 'e5f55ac606ee7eab9d7393e3c8005f8d47ad193e01528c85f9542897838e77a4',
}
# Ordinal imports observed in the actual NSS3 ARM32 package; conventional Winsock
# ordinals independently checked against the legacy Windows interface table.
# Not a complete WSOCK32 implementation; this is a subset for Gecko's NSS/NSPR.
WSOCK32 = {
    1: 'accept', 2: 'bind', 3: 'closesocket', 4: 'connect',
    5: 'getpeername', 6: 'getsockname', 7: 'getsockopt',
    8: 'htonl', 9: 'htons', 12: 'ioctlsocket', 13: 'listen',
    14: 'ntohl', 15: 'ntohs', 16: 'recv', 17: 'recvfrom',
    18: 'select', 19: 'send', 20: 'sendto', 21: 'setsockopt',
    22: 'shutdown', 23: 'socket',
    51: 'gethostbyaddr', 52: 'gethostbyname', 53: 'getprotobyname',
    54: 'getprotobynumber', 57: 'gethostname', 111: 'WSAGetLastError',
    115: 'WSAStartup', 116: 'WSACleanup', 151: '__WSAFDIsSet',
}

def align(x: int, unit: int) -> int:
    assert unit > 0 and unit & (unit - 1) == 0
    return (x + unit - 1) & ~(unit - 1)


class Image:
    def __init__(self, data: bytes):
        self.data = bytearray(data)
        assert self.data[:2] == b'MZ'
        self.coff = self.u32(0x3c) + 4
        assert self.data[self.coff-4:self.coff] == b'PE\0\0'
        assert self.u16(self.coff) == 0x1c4, 'expected ARMNT'
        self.op = self.coff + 20
        assert self.u16(self.op) == 0x10b, 'expected PE32'
        self.sht = self.op + self.u16(self.coff+16)
        self.nsects = self.u16(self.coff+2)
        self.file_align = self.u32(self.op+36)
        self.section_align = self.u32(self.op+32)
        assert self.u32(self.op+92) >= 16
        assert all(not self.u32(self.op+96+4*8+i) for i in (0,4)), 'not unsigned'
        self.sections = []
        for i in range(self.nsects):
            h = self.sht + 40*i
            name, size, va, raw_size, raw, _, _, _, _, flags = struct.unpack_from('<8sIIIIIIHHI', self.data, h)
            self.sections.append((h,name.rstrip(b'\0'),size,va,raw_size,raw,flags))
        self.er, self.es = struct.unpack_from('<II', self.data, self.op+96)
        assert self.er and self.es
        assert self.u32(self.op+64) == 0, 'original PE uses no checksum'

    def u16(self,o): return struct.unpack_from('<H',self.data,o)[0]
    def u32(self,o): return struct.unpack_from('<I',self.data,o)[0]
    def p16(self,o,v): struct.pack_into('<H',self.data,o,v)
    def p32(self,o,v): struct.pack_into('<I',self.data,o,v)
    def off(self,rva):
        for h,n,size,va,raw_size,raw,flags in self.sections:
            if va <= rva < va + raw_size:
                return raw + rva-va
        raise ValueError('RVA not backed by raw bytes: %#x' % (rva,))
    def cstr(self,rva):
        o = self.off(rva)
        return bytes(self.data[o:self.data.index(0,o)])
    def export_table(self):
        flags,timestamp,major,minor,own,base,nfunc,nname,af,an,ao = struct.unpack_from('<IIHHIIIIIII', self.data,self.off(self.er))
        f = [self.u32(self.off(af+4*i)) for i in range(nfunc)]
        for i,v in enumerate(f):
            if self.er <= v < self.er + self.es:
                f[i] = self.cstr(v)
        names = {self.cstr(self.u32(self.off(an+4*i))):self.u16(self.off(ao+2*i)) for i in range(nname)}
        assert all(i < len(f) for i in names.values())
        return (flags,timestamp,major,minor),self.cstr(own),base,f,names

    def add_section(self, name: bytes, contents: bytes, va: int, flags: int):
        assert len(name) <= 8 and va % self.section_align == 0
        assert va >= align(max(s[3]+max(s[2],s[4]) for s in self.sections),self.section_align)
        table = self.sht + 40*self.nsects
        assert table+40 <= self.u32(self.op+60)
        assert not any(self.data[table:table+40]), 'no free section-header space'
        # These pinned inputs have no non-section file overlay.
        assert len(self.data) == max(s[5]+s[4] for s in self.sections)
        raw = align(len(self.data),self.file_align)
        raw_size = align(len(contents),self.file_align)
        self.data.extend(bytes(raw-len(self.data)))
        self.data.extend(contents)
        self.data.extend(bytes(raw_size-len(contents)))
        struct.pack_into('<8sIIIIIIHHI',self.data,table,name,len(contents),va,raw_size,raw,0,0,0,0,flags)
        self.p16(self.coff+2,self.nsects+1)
        self.p32(self.op+8,self.u32(self.op+8)+raw_size) # initialized data
        self.p32(self.op+56,align(va+len(contents),self.section_align))

    def patch(self, name: bytes, ordinal: int, target: bytes|str, stub: bytes|None = None):
        meta,own,base,funcs,names=self.export_table()
        idx=ordinal-base
        assert name not in names and 0<=idx<len(funcs) and funcs[idx]==0, 'new export must occupy an existing unused ordinal'
        if stub is not None:
            # Append this position-independent Thumb leaf to unused .text raw
            # padding, enlarge VirtualSize to include it, leave old code intact.
            (h,_,sz,va,raw_sz,raw,flags),=[s for s in self.sections if s[1]==b'.text']
            assert flags & 0x20000000 and not flags & 0x80000000
            at = align(sz,4)
            assert at+len(stub)<=raw_sz and not any(self.data[raw+at:raw+at+len(stub)])
            self.data[raw+at:raw+at+len(stub)] = stub
            self.p32(h+8,at+len(stub))
            funcs[idx] = (va+at)|1 # ARMNT function-address Thumb bit
        else:
            assert isinstance(target,bytes)
            funcs[idx]=target
        names[name]=idx
        return self.replace_export_table(meta,own,base,funcs,names)

    def replace_export_table(self, meta,own,base,funcs,names):
        er=align(max(s[3]+max(s[2],s[4]) for s in self.sections),self.section_align)
        nfunc,nname=len(funcs),len(names)
        sorted_names=sorted(names.items())
        af=40
        an=af+4*nfunc
        ao=an+4*nname
        new=bytearray(ao+2*nname)
        def add(s):
            assert isinstance(s,bytes) and b'\0' not in s
            rva=er+len(new)
            new.extend(s+b'\0')
            return rva
        own_rva=add(own)
        for i,(n,j) in enumerate(sorted_names):
            struct.pack_into('<I',new,an+4*i,add(n))
            struct.pack_into('<H',new,ao+2*i,j)
        for i,v in enumerate(funcs):
            struct.pack_into('<I',new,af+4*i,add(v) if isinstance(v,bytes) else v)
        struct.pack_into('<IIHHIIIIIII',new,0,*meta,own_rva,base,nfunc,nname,er+af,er+an,er+ao)
        self.add_section(b'.gkexp',new,er,0x40000040) # initialized data, read-only
        struct.pack_into('<II',self.data,self.op+96,er,len(new))
        return bytes(self.data)


def main(src: Path, out: Path, llvm: Path):
    out.mkdir(parents=True,exist_ok=True)
    images={}
    for name,sha in ORIGINAL.items():
        data=(src/name).read_bytes()
        if hashlib.sha256(data).hexdigest()!=sha:
            raise ValueError(f'{name}: not the expected v0.8.1 generated original; refusing to patch')
        images[name]=Image(data)
    with tempfile.TemporaryDirectory(prefix='gecko-forwarder-') as temp:
        t=Path(temp)
        # Two arguments are deliberately unused. WER integration is not
        # available here; return HRESULT E_NOTIMPL, never report fake success.
        # AAPCS leaf: r0 is the return register; no stack or absolute addresses.
        stub_src=t/'restart.s'
        stub_src.write_text('.syntax unified\n.thumb\n.text\n.globl restart\n.def restart; .scl 2; .type 32; .endef\n.thumb_func\nrestart:\n movw r0,#0x4001\n movt r0,#0x8000\n bx lr\n')
        subprocess.run([llvm/'clang','--target=thumbv7-pc-windows-msvc','-c',stub_src,'-o',t/'restart.obj'],check=True)
        # COFF object: extract .text bytes from its section header rather
        # than rely on objcopy's -O binary (not supported for COFF by every LLVM).
        obj=(t/'restart.obj').read_bytes()
        machine,n,_,_,_,opsize,_=struct.unpack_from('<HHIIIHH',obj)
        assert machine==0x1c4
        for i in range(n):
            hdr=struct.unpack_from('<8sIIIIIIHHI',obj,20+opsize+40*i)
            if hdr[0].rstrip(b'\0')==b'.text':
                assert hdr[7]==0, 'unexpected relocations'
                stub=obj[hdr[4]:hdr[4]+hdr[3]]
                break
        else:
            raise ValueError('stub has no .text')
        assert stub==bytes.fromhex('44f20100c8f200007047'),stub.hex()
        # Existing LSA and native error conversion have the same NTSTATUS ->
        # Win32 error ABI. Route to the real native conversion (Wine implements
        # LsaNtStatusToWinError the same way), not a made-up status code.
        (out/'advapi32.dll').write_bytes(images['advapi32.dll'].patch(b'LsaNtStatusToWinError',320,b'NTDLL.RtlNtStatusToDosError'))
        (out/'kernel32.dll').write_bytes(images['kernel32.dll'].patch(b'RegisterApplicationRestart',857,b'',stub))

        # A normal linker-generated DLL with no entrypoint/code. Forward only
        # the actual imported Winsock exports; no network API is bypassed.
        defs=t/'wsock32.def'
        defs.write_text('LIBRARY wsock32.dll\nEXPORTS\n'+''.join(f'    {name}=WS2_32.{name} @{ord} DATA\n' for ord,name in sorted(WSOCK32.items())))
        empty=t/'empty.s'
        empty.write_text('.syntax unified\n.thumb\n.text\n')
        subprocess.run([llvm/'clang','--target=thumbv7-pc-windows-msvc','-c',empty,'-o',t/'empty.obj'],check=True)
        subprocess.run([llvm/'lld-link','/nologo','/machine:arm','/dll','/noentry','/nodefaultlib','/Brepro','/subsystem:windows,6.02',f'/def:{defs}',f'/out:{t/"wsock32.dll"}',t/'empty.obj'],check=True)
        # NDK's lld 19 mis-assigns explicit ordinals for ARM forwarder-only
        # DEFs and can incorrectly set Thumb bit on forwarded string RVAs.
        # Build a normal PE header with the linker, then replace its export
        # directory from the canonical, explicitly assigned table. The
        # independent verifier checks the final DLL, not the linked seed.
        seed=Image((t/'wsock32.dll').read_bytes())
        meta,own,_,_,_=seed.export_table()
        funcs=[0]*max(WSOCK32)
        names={}
        for n,s in WSOCK32.items():
            funcs[n-1]=('WS2_32.'+s).encode('ascii')
            names[s.encode('ascii')]=n-1
        (out/'wsock32.dll').write_bytes(seed.replace_export_table(meta,own,1,funcs,names))
    for name in sorted(set(ORIGINAL)|{'wsock32.dll'}):
        data=(out/name).read_bytes()
        print(hashlib.sha256(data).hexdigest(),len(data),name)


if __name__=='__main__':
    if len(sys.argv)!=4:
        raise SystemExit(__doc__)
    main(*(Path(p).resolve() for p in sys.argv[1:]))
