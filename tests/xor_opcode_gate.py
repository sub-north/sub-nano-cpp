"""Benign owned LLVM assembly for the reversed register XOR encoding."""
import ctypes as ct
import _ctypes
import itertools
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
EXE=Path(sys.argv[1]).resolve()
SUPPORTED=('xor_reverse32','xor_reverse64','xor_zero_condition')
REFUSALS=('xor_refuse_mem','xor_refuse_short')
V=(0,1,0x7fffffff,0x80000000,0xffffffff,0x100000000,0x8000000000000000,0xffffffffffffffff)
U32=(1<<32)-1

def tool(name):
    for suffix in ('','-18','-19','-20','-17','-16'):
        got=shutil.which(name+suffix)
        if got:
            return got
    fallback=Path(os.environ.get('ProgramFiles','C:/Program Files'))/'LLVM'/'bin'/(name+'.exe')
    if fallback.is_file():
        return fallback
    raise RuntimeError('CI LLVM tool missing: '+name)

with tempfile.TemporaryDirectory(ignore_cleanup_errors=os.name=='nt') as tmp:
    root=Path(tmp)
    clang,lld=map(tool,('clang','lld-link'))
    private=root/'xor-fixture.dll'
    symbols=(*SUPPORTED,*REFUSALS)
    sp.run([clang,'--target=x86_64-pc-windows-msvc','-c',ROOT/'tests/xor_opcode_fixture.s',
            '-o','xor-fixture.obj'],cwd=root,check=True)
    sp.run([lld,'/nologo','/dll','/noentry','/nodefaultlib','/out:xor-fixture.dll',
            *('/export:'+name for name in symbols),'xor-fixture.obj'],cwd=root,check=True)
    # Independently check the selected encoding and extended-register width,
    # not simply a favorable pseudocode result from opcode 0x33.
    data=private.read_bytes()
    assert bytes.fromhex('41 31 d0 44 89 c0 c3') in data
    assert bytes.fromhex('4d 31 c1 4c 89 c8 c3') in data
    assert bytes.fromhex('89 c8 31 d0 41 0f 44 c0 c3') in data
    windows=os.name=='nt'
    if windows:
        sys.path.insert(0,str(ROOT/'benchmarks'))
        import gate
        vc=gate.find_vcvars()
    total=0
    for name in SUPPORTED:
        decl=root/(name+'.c')
        ret=sp.check_output([EXE,'decompile',private,name,'--text'],timeout=15)
        decl.write_bytes(b'#include <stdint.h>\n'+ret)
        out=root/(name+('.dll' if windows else '.so'))
        if windows:
            gate.build_dll(vc,decl,out,decl.name,exports=[name],optimize=False)
        else:
            sp.run(['gcc','-O0','-Wall','-Werror=return-type','-fPIC','-shared',decl,'-o',out],
                   check=True,timeout=30)
        lib=ct.CDLL(str(out))
        call=getattr(lib,name);call.argtypes=[ct.c_uint64]*4;call.restype=ct.c_uint64
        for a,b,c,d in itertools.product(V,repeat=4):
            if name=='xor_reverse32':want=(b^c)&U32
            elif name=='xor_reverse64':want=c^d
            else:
                x=(a^b)&U32
                want=x or (c&U32)
            assert call(a,b,c,d)==want,(name,a,b,c,d,want,call(a,b,c,d))
            total+=1
        if windows:
            del call
            _ctypes.FreeLibrary(lib._handle)
    for name in REFUSALS:
        rejected=sp.run([EXE,'decompile',private,name,'--text'],capture_output=True,timeout=15)
        assert rejected.returncode and not rejected.stdout and rejected.stderr
    print(f'Owned XOR 0x31: 32/64-bit REX and zero-condition results passed {total} vectors; memory/16-bit forms rejected')
