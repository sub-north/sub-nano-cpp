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

metadata,capture=map(Path,sys.argv[1:3])
with tempfile.TemporaryDirectory() as work:
    root=Path(work)
    clang,lld,reader=map(tool,('clang','lld-link','llvm-readobj'))
    provider=root/'provider.c'
    provider.write_text('__declspec(dllexport) int Alpha(int x){return x+1;}\n'
                        '__declspec(dllexport) int Beta(int x){return x+2;}\n')
    consumer=root/'consumer.c'
    consumer.write_text('__declspec(dllimport) int Alpha(int);\n'
                        '__declspec(dllimport) int Beta(int);\n'
                        '__declspec(dllimport) int Gamma(int);\n'
                        'void *__delayLoadHelper2(void *p,void *q){(void)p;(void)q;return (void*)0;}\n'
                        '__declspec(dllexport) int Example(int n){return Alpha(n)+Beta(n)+Gamma(n);}\n')
    (root/'ordinary.c').write_text('__declspec(dllexport) int Gamma(int n){return n+3;}\n')
    for name in ('provider','ordinary','consumer'):
        sp.run([clang,'--target=x86_64-pc-windows-msvc','-fno-stack-protector','-c',name+'.c',
                '-o',name+'.obj'],cwd=root,check=True)
    sp.run([lld,'/nologo','/dll','/noentry','/nodefaultlib','/out:provider.dll',
            '/implib:provider.lib','provider.obj'],cwd=root,check=True)
    sp.run([lld,'/nologo','/dll','/noentry','/nodefaultlib','/out:ordinary.dll',
            '/implib:ordinary.lib','ordinary.obj'],cwd=root,check=True)
    sp.run([lld,'/nologo','/dll','/noentry','/nodefaultlib','/out:consumer.dll',
            '/delayload:provider.dll','consumer.obj','provider.lib','ordinary.lib'],cwd=root,check=True)
    reference=sp.check_output([reader,'--coff-imports','consumer.dll'],cwd=root,text=True)
    assert all(t in reference for t in ('DelayImport','provider.dll','ordinary.dll','Alpha','Beta','Gamma')),reference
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
    assert ordinary['status']=='partial' and [r['name']['text'] for r in ordinary['records']]==['Gamma']
    assert ordinary['diagnostic']=="delay-load imports are outside this page's coverage"
    for r in records:
        for k in ('lookup','iat'):
            assert struct.unpack_from('<Q',original,r[k+'_file_offset'])[0]==r[k+'_value']
    idx=query(sha,mode='import-index')
    assert idx['status']=='complete' and idx['diagnostic'] is None
    table=idx['records']
    assert len(table)==3 and {r['name']['text'] for r in table}=={'Alpha','Beta','Gamma'}
    pe_offset=struct.unpack_from('<I',original,60)[0]
    preferred=struct.unpack_from('<Q',original,pe_offset+24+24)[0]
    expected={}
    for label,group in [('ordinary',ordinary['records']),('delay_load',records)]:
        for r in group:
            expected[preferred+r['iat_rva']]=dict(
                slot_address=preferred+r['iat_rva'],iat_file_offset=r['iat_file_offset'],
                descriptor_file_offset=r['descriptor_file_offset'],lookup_file_offset=r['lookup_file_offset'],
                library=r['library'],name=r['name'],ordinal=r['ordinal'],table=label)
    assert table==[expected[a] for a in sorted(expected)]
    boundary=next(i for i in range(2) if table[i]['table']!=table[i+1]['table'])
    assert query(sha,boundary,2,'import-index')['records']==table[boundary:boundary+2]
    by_one=[]; cursor=0
    while cursor is not None:
        page=query(sha,cursor,1,'import-index')
        by_one.extend(page['records'])
        assert page['next_offset'] is None or page['next_offset']>cursor
        cursor=page['next_offset']
    assert by_one==table
    expected_copy=store/'objects'/sha[:2]/sha/'input.bin'
    assert source.read_bytes()==original and expected_copy.read_bytes()==original
    bad_iat=bytearray(original)
    end=ordinary['records'][0]['iat_file_offset']+8
    assert struct.unpack_from('<Q',original,end)[0]==0
    struct.pack_into('<Q',bad_iat,end,1)
    refused=query(admit(bad_iat),mode='import-index')
    assert refused['status']=='malformed' and refused['records']==[]
    assert refused['diagnostic']=='reading PE ordinary import index: PE ordinary import IAT does not terminate with its lookup table'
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
    refused=query(admit(broken),mode='import-index')
    assert refused['status']=='malformed' and refused['records']==[] and refused['next_offset'] is None
    assert refused['diagnostic']=='reading PE delay import index: PE delay import tables disagree on their terminator'
    print('Mixed preferred-address index: 3/3 rows, cross-table cursor, identical held SHA, refusal of either incomplete table')
    print('LLVM-linked PE32+ delay imports: 2/2 names, held SHA, width/offsets, paging, separation, reserved flags and mismatched terminator PASS')

    # The user-facing command contract is compiled only into this test harness.
    # Verify the original CLI option names, defaults, JSON, and status channels.
    def command(name,*args):
        return sp.run([metadata,name,*args],cwd=root,capture_output=True,text=True)
    for name,payload in [('pe-imports',ordinary),('pe-delay-imports',report),('pe-exports',None)]:
        p=command(name,sha,'--store',store)
        assert p.returncode==0 and not p.stderr
        parsed=json.loads(p.stdout)
        if payload is not None:
            assert parsed==payload
        else:
            assert parsed['status']=='complete' and parsed['records'][0]['name']['text']=='Example'
        q=command(name,'--limit=1','--offset','0','--store',store,'--',sha)
        assert q.returncode==0 and json.loads(q.stdout)['records']==parsed['records'][:1]
        invalid=command(name,sha,'--store',store,'--limit','0')
        assert invalid.returncode==1 and not invalid.stderr
        assert json.loads(invalid.stdout)=={'status':'error','message':'PE page limit must be in 1..=256'}
        invalid=command(name,sha,'--store',store,'--limit','not-a-number')
        assert invalid.returncode==2 and invalid.stderr and not invalid.stdout
    default_store=root/'.zword'
    store.rename(default_store)
    assert json.loads(command('pe-delay-imports',sha).stdout)==report
    print('Test-only pinned commands: 3 distinct routes, real held store, original option names/defaults, JSON versus argument errors PASS')

    if len(sys.argv)>3:
        donor=Path(sys.argv[3])
        output=Path(sys.argv[4])
        ref_store=root/'release-store'
        real=root/'consumer.dll'
        import_doc=json.loads(sp.check_output([donor,'import',real,'--store',ref_store],cwd=root,text=True))
        assert import_doc['binary_id']==sha
        rows=[]
        for name in ('pe-imports','pe-delay-imports','pe-exports'):
            for offset,limit in [(0,32),(0,1),(1,1),(10,1)]:
                args=[name,sha,'--store',ref_store,'--offset',str(offset),'--limit',str(limit)]
                a=sp.run([donor,*args],cwd=root,capture_output=True,text=True,timeout=15)
                b=sp.run([metadata,*args],cwd=root,capture_output=True,text=True,timeout=15)
                assert b.returncode==0 and not b.stderr,b.stderr
                expected=json.loads(a.stdout) if not a.returncode else None
                actual=json.loads(b.stdout)
                details=dict(command=name,offset=offset,limit=limit,release_exit=a.returncode,
                             candidate_exit=b.returncode,strict=expected==actual,
                             expected=expected,actual=actual)
                if a.returncode:
                    details['release_error']=a.stderr.replace(str(root),'<job-work>')[:1000]
                rows.append(details)
                print('Dual-linked stock cross-tag',name,offset,limit,
                      'STRICT MATCH' if details['strict'] else 'DIFFERENT')
        output.write_text(json.dumps(dict(version='attested v0.2.3',pages=rows),indent=2)+'\n')
