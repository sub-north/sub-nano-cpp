"""Compare a public release, not the retained development snapshot."""
import hashlib
import json
from pathlib import Path
import subprocess as sp
import sys
import statistics
import tempfile
import time
from zipfile import ZipFile, ZIP_DEFLATED


def compare(root,work,candidate,gate,fixture,output,metadata,capture):
    donor = work / 'zword.exe'
    archive = root / 'oracle.zip'
    expected = '1b427e95ca0ab2188a05fa9c600aa39564bbd86752a0759ef1b4d0555d50625b'
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != expected:
        raise ValueError('unexpected release ZIP digest')
    with ZipFile(archive) as z:
        members = [m for m in z.namelist() if m.split('/')[-1] == 'zword.exe']
        if len(members)!=1:
            raise ValueError('expected exactly one CLI')
        donor.write_bytes(z.read(members[0]))
    version = sp.check_output([donor,'--version'],timeout=10,text=True).strip()
    if '41a9c7f' not in version:
        raise ValueError('release version mismatch: '+version[:100])
    print('External comparison only (not pinned donor):',version,flush=True)
    results = dict(version=version,archive_sha256=digest,release_sha256=gate.sha256(donor),
                   candidate_sha256=gate.sha256(candidate),samples=[])
    report = output / 'release-oracle.json'
    def save():
        report.write_text(json.dumps(results,indent=2)+'\n')
    save()
    sp.run([sys.executable,'tests/pe_delay_gate.py',metadata,capture,donor,output/'pe-dual-oracle.json'],
           cwd=root,check=True)
    sp.run([sys.executable,'tests/macho_view_gate.py',metadata,donor,output/'macho-view-oracle.json'],
           cwd=root,check=True)
    # Both binaries consume the SAME snapshot produced by the attested
    # release's ordinary import entry point. No user or deployed inputs.
    bridge_store = work / 'pe-export-oracle'
    digest_id = gate.sha256(fixture)
    imported = sp.run([donor,'import',fixture,'--store',bridge_store],
                      cwd=work,capture_output=True,text=True,timeout=45)
    help_result = sp.run([donor,'pe-exports','--help'],cwd=work,capture_output=True,
                         text=True,timeout=10)
    def sanitize(raw):
        return raw.replace(str(work),'<job-work>')[:2000]
    bridge = dict(binary_id=digest_id,tag='v0.2.3',import_exit=imported.returncode,
                  pe_exports_help_exit=help_result.returncode,pages=[])
    results['pe_export_bridge']=bridge
    if imported.returncode or help_result.returncode:
        bridge['blocked'] = dict(import_error=sanitize(imported.stderr),
                                 command_error=sanitize(help_result.stderr))
        save()
        print('PE bridge BLOCKED:',bridge['blocked'],flush=True)
        raise SystemExit(1)
    import_result = json.loads(imported.stdout)
    if import_result.get('binary_id') != digest_id:
        bridge['blocked']='release import did not return the fixture SHA-256 ID'
        save()
        raise ValueError(bridge['blocked'])
    for offset,limit in [(0,256),(0,1),(1,1),(3,2),(5,1),(6,1),(7,32),(1024,1),
                         (0,0),(0,257)]:
        a=sp.run([donor,'pe-exports',digest_id,'--offset',str(offset),'--limit',str(limit),
                  '--store',bridge_store],cwd=work,capture_output=True,text=True,timeout=15)
        b=sp.run([metadata,bridge_store,digest_id,str(offset),str(limit)],
                 cwd=work,capture_output=True,text=True,timeout=15)
        reference=json.loads(a.stdout) if a.returncode==0 else None
        actual=json.loads(b.stdout) if b.returncode==0 else None
        mode='shared fields'
        if limit in (0,257):
            # Cross-version rejection status; preserve diagnostics independently.
            mode='rejection status'
            same = a.returncode!=0 and b.returncode!=0
        else:
            shared=reference
            if isinstance(reference,dict) and isinstance(reference.get('records'),list):
                # v0.2.3 includes target_address; pinned 040294e PeExport does not.
                # No other fields are removed, and the original is preserved.
                shared={**reference,'records':[
                    {k:v for k,v in record.items() if k!='target_address'}
                    for record in reference['records']
                ]}
            same = a.returncode==0 and b.returncode==0 and shared==actual
        strict=a.returncode==b.returncode and reference==actual and (
            a.returncode==0 or (a.stdout,a.stderr)==(b.stdout,b.stderr))
        row=dict(offset=offset,limit=limit,comparison=mode,match=same,strict_match=strict,
                 release_exit=a.returncode,candidate_exit=b.returncode,expected=reference,actual=actual)
        if a.returncode or b.returncode:
            row.update(release_error=sanitize(a.stderr),candidate_error=sanitize(b.stderr),
                       release_nonzero_stdout=sanitize(a.stdout),candidate_nonzero_stdout=sanitize(b.stdout))
        bridge['pages'].append(row)
        print('PE bridge',offset,limit,mode,'PASS' if same else 'FAIL',
              '| strict output', 'MATCH' if strict else 'DIFFERENT',flush=True)
        save()
    if not all(row['match'] for row in bridge['pages']):
        raise SystemExit(1)
    # Real repository text sources only, no .git, environment or runner metadata.
    sample = work / 'source.zip'
    with ZipFile(sample,'w',ZIP_DEFLATED) as z:
        for p in sorted((root/'src').glob('*')):
            if p.suffix in ('.hpp','.cpp'):
                z.write(p,'src/'+p.name)
        z.write(root/'README.md','README.md')
    library = fixture.with_suffix('.lib')
    if not library.is_file():
        raise RuntimeError('MSVC did not produce an import library')
    for label,path in [('ZIP',sample),('MSVC',library)]:
        for offset,limit in [(0,100),(0,0),(1,1),(2,2),(100,100)]:
            args = ['inspect',path.name,'--offset',str(offset),'--limit',str(limit)]
            reference = json.loads(sp.check_output([donor,*args],cwd=path.parent,timeout=15))
            actual = json.loads(sp.check_output([candidate,*args],cwd=path.parent,timeout=15))
            same = reference == actual
            results['samples'].append(dict(format=label,offset=offset,limit=limit,match=same,expected=reference,actual=actual))
            print(label,'page',offset,limit,'PASS' if same else 'FAIL')
            if not same:
                print('Mismatch keys:',[k for k in set(reference)|set(actual) if reference.get(k)!=actual.get(k)])
            save()
    from xa_catalog import examples, run
    results['xa']={}
    for name,data in examples().items():
        expected=run(donor,work,data)
        actual=run(candidate,work,data)
        same=expected==actual
        results['xa'][name]=dict(match=same,expected=expected,actual=actual)
        if not same: print('XA mismatch:',name)
    save()
    print('XA comparisons:',sum(r['match'] for r in results['xa'].values()),'of',len(results['xa']))
    if not all(r['match'] for r in results['xa'].values()): raise SystemExit(1)
    # Alternate order and discard the warmup. This is a subprocess latency
    # measurement, not an in-process CPU or memory benchmark.
    timings={'candidate':[],'release':[]}
    for trial in range(12):
        pairs=[('candidate',candidate),('release',donor)]
        if trial%2: pairs.reverse()
        for label,exe in pairs:
            start = time.perf_counter_ns()
            payload=sp.check_output([exe,'inspect','source.zip'],cwd=work,timeout=15)
            elapsed=(time.perf_counter_ns()-start)/1e6
            if json.loads(payload)!=results['samples'][0]['expected']:
                raise ValueError('cannot time inequivalent listings')
            if trial>=2: timings[label].append(elapsed)
    results['inspect_latency_ms']=timings
    print('ZIP median latency (ms):', {k:statistics.median(v) for k,v in timings.items()})
    save()
    # Use vetted, repository-owned sample functions, not untrusted code.
    vc=gate.find_vcvars()
    rows,_=gate.check_behavior(vc,fixture,donor,work,work/'reference')
    results['release_behavior']=rows
    for row in rows:
        print('release',row['function'],row.get('vectors',0),'PASS' if row['passed'] else 'FAIL')
    save()
    if len(rows)!=len(gate.TARGETS) or not all(r['passed'] for r in rows) or not all(s['match'] for s in results['samples']):
        raise SystemExit(1)
    # Same executable, inputs and flags as the correctness check, always a
    # new store. Include process creation; text need not be byte-identical
    # between implementations but must match each one's own earlier output.
    reference_hashes = {row['function']:row['text_sha256'] for row in rows}
    candidate_hashes = {row['function']:row['text_sha256'] for row in json.loads((output/'vectors.json').read_text())}
    samples = {k:{f:[] for f in gate.TARGETS} for k in ('candidate','release')}
    for trial in range(8):
        for name in gate.TARGETS:
            pairs=[('candidate',candidate,candidate_hashes),('release',donor,reference_hashes)]
            if trial%2: pairs.reverse()
            for label,exe,hashes in pairs:
                with tempfile.TemporaryDirectory(dir=work) as temp:
                    args = [exe,'decompile',fixture,name,'--text','--no-pdb','--budget-ms','600000','--store',Path(temp)/'store']
                    start=time.perf_counter_ns()
                    data=sp.check_output(args,cwd=work,timeout=180)
                    elapsed=(time.perf_counter_ns()-start)/1e6
                    if hashlib.sha256(data).hexdigest()!=hashes[name]:
                        raise ValueError('output drift for '+name+' in '+label)
                    if trial>=2: samples[label][name].append(elapsed)
    results['decompile_ms']=samples
    print('Six-export sum of median latencies (ms):',
          {label:sum(statistics.median(v) for v in times.values()) for label,times in samples.items()})
    save()
