"""Compare a public release, not the retained development snapshot."""
import hashlib
import json
from pathlib import Path
import subprocess as sp
import statistics
import sys
import time
from zipfile import ZipFile, ZIP_DEFLATED


def compare(root,work,candidate,gate,fixture,output):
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
    # Real repository text sources only, no .git, environment or runner metadata.
    sample = work / 'source.zip'
    with ZipFile(sample,'w',ZIP_DEFLATED) as z:
        for p in sorted((root/'src').glob('*')):
            if p.suffix in ('.hpp','.cpp'):
                z.write(p,'src/'+p.name)
        z.write(root/'README.md','README.md')
    for offset,limit in [(0,100),(0,0),(1,1),(2,2),(100,100)]:
        args = ['inspect','source.zip','--offset',str(offset),'--limit',str(limit)]
        reference = json.loads(sp.check_output([donor,*args],cwd=work,timeout=15))
        actual = json.loads(sp.check_output([candidate,*args],cwd=work,timeout=15))
        same = reference == actual
        results['samples'].append(dict(offset=offset,limit=limit,match=same,expected=reference,actual=actual))
        print('ZIP page',offset,limit,'PASS' if same else 'FAIL')
        save()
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
