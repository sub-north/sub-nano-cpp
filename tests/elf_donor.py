"""Use an external Zword checkout, without embedding any original binary in the tests."""
import json
from pathlib import Path
import subprocess as sp
import sys

candidate, checkout = map(Path,sys.argv[1:3])
fixtures = checkout / 'tests/fixtures/relocatable'
cases = sorted(p for p in fixtures.glob('*.o') if p.read_bytes()[:4] == b'\x7fELF')
if not cases:
    raise SystemExit('missing upstream ELF objects')
for path in cases:
    args = ['inspect', str(path)]
    out = json.loads(sp.check_output([candidate.resolve(),*args],timeout=10))
    hdr = sp.check_output(['readelf','-h',path], text=True, timeout=10)
    arch = 'aarch64' if 'AArch64' in hdr else 'x86_64' if 'X86-64' in hdr else None
    if not (arch and out['image']==dict(format='elf',architecture=arch,entry=None,segments=[])
            and out['kind']=='elf' and out['size']==path.stat().st_size
            and out['relocatable']['architecture']==arch
            and out['relocatable']['status']=='laid_out_on_analysis'
            and out['segments_page']==dict(offset=0,total=0,next_offset=None)):
        raise SystemExit(f'wrong metadata: {path.name}')
    if len(sys.argv)>3:
        ref = json.loads(sp.check_output([sys.argv[3],*args],timeout=10))
        if out != ref:
            raise SystemExit(f'different donor JSON: {path.name}')
    print(path.name,arch,out['size'],'bytes: OK')
print(len(cases), 'objects; donor executable comparison:', 'run' if len(sys.argv)>3 else 'NOT RUN')
