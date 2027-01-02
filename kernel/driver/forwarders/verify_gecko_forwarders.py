#!/usr/bin/env python3
"""Independent static+Thumb execution verification for the Gecko forwarder patch.

Usage: PYTHONPATH=<pefile,capstone,unicorn> python3 verify_gecko_forwarders.py ORIGINAL_DIR PATCHED_DIR Gecko.appx
Gecko package is used as test input, not included in the distributed output.
"""
import hashlib
from pathlib import Path
import struct
import sys
import zipfile
import pefile
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_LR, UC_ARM_REG_PC
from patch_gecko_forwarders import WSOCK32, ORIGINAL

original, patched, appx = [Path(x) for x in sys.argv[1:4]]
assert hashlib.sha256(appx.read_bytes()).hexdigest() == '664b52dc4d5a3edb6e925c26d7ee27e1a95e1c46caf15490f7807bad34b2350f'

def table(p):
    return {s.ordinal:(s.name,s.forwarder if s.forwarder is not None else s.address)
            for s in p.DIRECTORY_ENTRY_EXPORT.symbols}

def assert_layout(p):
    op = p.OPTIONAL_HEADER
    assert p.FILE_HEADER.Machine == 0x1c4
    assert p.FILE_HEADER.Characteristics & 0x2000
    assert op.AddressOfEntryPoint == 0 and op.CheckSum == 0
    assert op.SizeOfImage % op.SectionAlignment == 0
    assert op.DATA_DIRECTORY[4].Size == 0
    exp = op.DATA_DIRECTORY[0]
    sec=p.get_section_by_rva(exp.VirtualAddress)
    assert sec.Characteristics==0x40000040
    assert exp.VirtualAddress==sec.VirtualAddress and exp.Size==sec.Misc_VirtualSize
    assert op.SizeOfImage>=sec.VirtualAddress+sec.Misc_VirtualSize
    for s in p.sections:
        assert s.VirtualAddress % op.SectionAlignment==0
        assert s.PointerToRawData % op.FileAlignment==0
        assert s.SizeOfRawData % op.FileAlignment==0
        assert s.PointerToRawData+s.SizeOfRawData <= len(p.__data__)
    assert max(s.PointerToRawData+s.SizeOfRawData for s in p.sections)==len(p.__data__)
    for s,t in zip(p.sections, p.sections[1:]):
        assert s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData)<=t.VirtualAddress
        assert s.PointerToRawData+s.SizeOfRawData<=t.PointerToRawData
    dt=p.DIRECTORY_ENTRY_EXPORT.struct
    names=[p.get_string_at_rva(struct.unpack('<I',p.get_data(dt.AddressOfNames+i*4,4))[0]) for i in range(dt.NumberOfNames)]
    assert names==sorted(names) and len(names)==len(set(names))
    symbols=p.DIRECTORY_ENTRY_EXPORT.symbols
    assert len(table(p))==len(symbols)
    for s in symbols:
        if s.forwarder is not None:
            assert exp.VirtualAddress<=s.address<exp.VirtualAddress+exp.Size
            assert s.address+len(s.forwarder)<exp.VirtualAddress+exp.Size
            assert p.get_data(s.address,len(s.forwarder)+1)==s.forwarder+b'\0'
        else:
            assert s.address&1
            assert p.get_section_by_rva(s.address&~1).Characteristics&0x20000000
    return symbols

new={}
for n in ORIGINAL:
    assert hashlib.sha256((original/n).read_bytes()).hexdigest()==ORIGINAL[n]
    old, p=pefile.PE(str(original/n)), pefile.PE(str(patched/n))
    assert_layout(p)
    a,b=table(old),table(p)
    assert all(b[k]==v for k,v in a.items())
    assert len(b)==len(a)+1
    diff={k:v for k,v in b.items() if k not in a}
    for so,sn in zip(old.sections,p.sections):
        assert so.Name==sn.Name and so.VirtualAddress==sn.VirtualAddress and so.SizeOfRawData==sn.SizeOfRawData and so.PointerToRawData==sn.PointerToRawData
        if so.Name.rstrip(b'\0')==b'.text' and n=='kernel32.dll':
            assert so.get_data()[:so.Misc_VirtualSize]==sn.get_data()[:so.Misc_VirtualSize]
        else:
            assert so.get_data()==sn.get_data()
    if n=='advapi32.dll':
        assert diff=={320:(b'LsaNtStatusToWinError',b'NTDLL.RtlNtStatusToDosError')}
    else:
        assert set(diff)=={857} and diff[857][0]==b'RegisterApplicationRestart'
        addr=diff[857][1]
        code=p.get_data(addr&~1,10)
        ins=[(i.mnemonic,i.op_str) for i in Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(code,0x1000)]
        assert ins==[('movw','r0, #0x4001'),('movt','r0, #0x8000'),('bx','lr')]
        # Host execute ARM32 Thumb leaf with several arbitrary inputs; no
        # successful restart registration is fabricated.
        for r0,r1 in [(0,0),(0xdeadbeef,0xcafe),(0xffffffff,0xffffffff)]:
            mu=Uc(UC_ARCH_ARM,UC_MODE_THUMB);mu.mem_map(0x1000,0x1000);mu.mem_write(0x1000,code)
            mu.reg_write(UC_ARM_REG_LR,0x1101);mu.reg_write(UC_ARM_REG_R0,r0);mu.reg_write(UC_ARM_REG_R1,r1)
            mu.emu_start(0x1001,0x1100,count=3)
            assert mu.reg_read(UC_ARM_REG_R0)==0x80004001
            assert mu.reg_read(UC_ARM_REG_R1)==r1 and mu.reg_read(UC_ARM_REG_PC)==0x1100
        print('Thumb execution: 3/3 arbitrary inputs return E_NOTIMPL (0x80004001), r1 preserved')
    print(n, 'preserved',len(a),'old exports and raw original sections; added',diff)
    new[n]=b

p=pefile.PE(str(patched/'wsock32.dll'))
assert_layout(p)
assert p.OPTIONAL_HEADER.SizeOfCode==0
w=table(p)
expected={o:(name.encode(),('WS2_32.'+name).encode()) for o,name in WSOCK32.items()}
assert w==expected
print('WSOCK32: 30/30 named exports and exact imported ordinals, exact WS2_32 forwarder strings')

with zipfile.ZipFile(appx) as z:
    def imports(name):
        p=pefile.PE(data=z.read(name),fast_load=True)
        p.parse_data_directories(directories=[1])
        return {i.dll.lower():i.imports for i in p.DIRECTORY_ENTRY_IMPORT}
    nss=imports('nss3.dll'); xul=imports('xul.dll')
    legacy=nss[b'wsock32.dll']
    assert all(s.import_by_ordinal for s in legacy)
    assert set(s.name for s in legacy)==set(v[0] for v in expected.values())
    for i in legacy:
        # All import thunk slots have the ordinal flag set. This is not
        # the hint/name table: the loader must resolve these exact ordinals.
        assert WSOCK32[i.ordinal]==i.name.decode()
        assert i.struct_table.Ordinal == (0x80000000 | i.ordinal)
        assert w[i.ordinal][0]==i.name
    for dll in [b'advapi32.dll',b'kernel32.dll']:
        known={v[0] for v in new[dll.decode()].values()}
        assert all(s.name in known for s in xul[dll])
        assert all(s.name in known for s in nss[dll])
    print('Actual Gecko xul.dll and nss3.dll imports: all names and WSOCK32 ordinals from patched forwarders covered')
    ws2={s.name for s in xul[b'ws2_32.dll']}
    print('WS2_32 corroboration:',len(ws2 & {s.name for s in legacy}),'of 30 names also imported directly by xul.dll')
print('PASS (static import resolution + independent Thumb emulation; real-device loader/network still not run)')
