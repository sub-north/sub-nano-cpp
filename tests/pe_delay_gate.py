"""Real Clang/LLD-linked delayed-import metadata, not execution of fixture code."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess as sp
import sys
import tempfile

def tool(name):
    for version in ('', '-18', '-19', '-20', '-17', '-16'):
        got=shutil.which(name+version)
        if got:
            return got
    fallback=Path(os.environ.get('ProgramFiles', 'C:/Program Files'))/'LLVM'/'bin'/(name+'.exe')
    if fallback.is_file():
        return fallback
    raise RuntimeError('CI LLVM tool missing: '+name)

metadata,capture=map(Path,sys.argv[1:])
with tempfile.TemporaryDirectory() as work:
    root=Path(work)
    clang,lld,reader=map(tool,('clang','lld-link','llvm-readobj'))
    provider=root/'provider.c'
    provider.write_text('__declspec(dllexport) int Alpha(int x){return x+1;}\n'
                        '__declspec(dllexport) int Beta(int x){return x+2;}\n')
    consumer=root/'consumer.c'
    consumer.write_text('__declspec(dllimport) int Alpha(int);\n'
                        '__declspec(dllimport) int Beta(int);\n'
                        'void *__delayLoadHelper2(void *p,void *q){(void)p;(void)q;return (void*)0;}\n'
                        '__declspec(dllexport) int Example(int n){return Alpha(n)+Beta(n);}\n')
    for name in ('provider','consumer'):
        sp.run([clang,'--target=x86_64-pc-windows-msvc','-fno-stack-protector','-c',name+'.c',
                '-o',name+'.obj'],cwd=root,check=True)
    sp.run([lld,'/nologo','/dll','/noentry','/nodefaultlib','/out:provider.dll',
            '/implib:provider.lib','provider.obj'],cwd=root,check=True)
    sp.run([lld,'/nologo','/dll','/noentry','/nodefaultlib','/out:consumer.dll',
            '/delayload:provider.dll','consumer.obj','provider.lib'],cwd=root,check=True)
    reference=sp.check_output([reader,'--coff-imports','consumer.dll'],cwd=root,text=True)
    assert all(t in reference for t in ('DelayImport','provider.dll','Alpha','Beta')),reference
    source=root/'fixture.dll'
    original=(root/'consumer.dll').read_bytes()
    store=root/('capture-store' if os.name=='nt' else 'store')
    def admit(data):
        source.write_bytes(data)
        sha=hashlib.sha256(data).hexdigest()
        assert sp.check_output([capture,root],text=True).strip()==sha
        return sha
    def query(sha,offset=0,limit=32,mode='delay-imports'):
        return json.loads(sp.check_output([metadata,store,sha,str(offset),str(limit),mode],text=True))
    sha=admit(original)
    report=query(sha)
    records=report['records']
    assert report['status']=='complete' and report['next_offset'] is None
    assert [r['name']['text'] for r in records]==['Alpha','Beta']
    assert all(r['library']['text']=='provider.dll' and r['attributes']==1 for r in records)
    assert query(sha,0,1)['records']==records[:1] and query(sha,0,1)['next_offset']==1
    assert query(sha,1,1)['records']==records[1:] and query(sha,1,1)['next_offset'] is None
    ordinary=query(sha,mode='imports')
    assert ordinary['status']=='partial' and ordinary['records']==[]
    assert ordinary['diagnostic']=="delay-load imports are outside this page's coverage"
    for r in records:
        for k in ('lookup','iat'):
            assert struct.unpack_from('<Q',original,r[k+'_file_offset'])[0]==r[k+'_value']
    moved=bytearray(original)
    struct.pack_into('<I',moved,records[0]['descriptor_file_offset'],2)
    bad=query(admit(moved))
    assert bad['status']=='malformed' and bad['records']==[]
    assert bad['diagnostic']=='reserved PE delay import attributes are set'
    broken=bytearray(original)
    terminator=records[-1]['iat_file_offset']+8
    assert struct.unpack_from('<Q',original,terminator)[0]==0
    struct.pack_into('<Q',broken,terminator,1)
    bad=query(admit(broken))
    assert bad['status']=='partial' and bad['records']==records and bad['next_offset'] is None
    assert bad['diagnostic']=='PE delay import tables disagree on their terminator'
    print('LLVM-linked PE32+ delay imports: 2/2 names, held SHA, width/offsets, paging, separation, reserved flags and mismatched terminator PASS')
