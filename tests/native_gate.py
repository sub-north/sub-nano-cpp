"""Run native checks. Evidence is derived from captured output, not a UI screenshot."""
from pathlib import Path
import hashlib
import json
import os
import platform
import subprocess as sp
import sys
import tempfile
import textwrap
import time
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / 'evidence'


def worker(work):
    if os.name != 'nt':
        exe = work / 'subnano-cpp'
        sp.run(['g++', '-std=c++20', '-O2', '-Wall', '-Wextra', 'src/decompiler.cpp',
                'src/subnano-cpp.cpp', '-o', exe], check=True)
        cursor = str(Path(exe).with_name('pe-export-cursor'))
        sp.run(['g++', '-std=c++20', '-O2', '-Wall', '-Wextra', 'tests/pe_exports.cpp',
                '-o', cursor], check=True)
        metadata = work / 'pe-store-gate'
        sp.run(['g++', '-std=c++20', '-O2', '-Wall', '-Wextra', 'tests/pe_store_gate.cpp',
                'src/decompiler.cpp', '-lcrypto', '-o', metadata], check=True)
        importer = work / 'capture-test-fixture'
        sp.run(['g++', '-std=c++20', '-O2', '-Wall', '-Wextra', 'tests/capture_test_fixture.cpp',
                '-lcrypto', '-o', importer], check=True)
        sp.run([sys.executable, 'tests/pe_store_gate.py', metadata, importer], check=True)
        sp.run([sys.executable, 'tests/pe_delay_gate.py', metadata, importer], check=True)
        sp.run([sys.executable, 'tests/macho_view_gate.py', metadata], check=True)
        sp.run([cursor], check=True)
        sp.run([sys.executable, 'tests/cli.py', exe], check=True)
        sp.run([sys.executable, 'tests/shift_recompile.py', exe], check=True)
        sp.run([sys.executable, 'tests/xor_opcode_gate.py', exe], check=True)
        sp.run([sys.executable, 'tests/xa_catalog.py', exe], check=True)
        sp.run([sys.executable, 'tests/xa_independent.py', exe], check=True)
        sp.run([sys.executable, 'tests/elf.py', exe], check=True)
        sp.run([sys.executable, 'tests/archive.py', exe], check=True)
        sp.run([sys.executable, 'tests/static_archive.py', exe, 'Ar.test_pages'], check=True)
        return
    sys.path.insert(0, str(ROOT / 'benchmarks'))
    import gate
    vc = gate.find_vcvars()
    exe = work / 'subnano-cpp.exe'
    build = gate.run_batch([f'call "{vc}" >nul',
                            f'cl /nologo /O2 /MT /EHsc /std:c++20 /Fe:"{exe}" '
                            f'"{ROOT / "src/decompiler.cpp"}" "{ROOT / "src/subnano-cpp.cpp"}"'], cwd=work)
    print(build.stdout,build.stderr,flush=True)
    build.check_returncode()
    snapshot = work / 'snapshot-windows.exe'
    build = gate.run_batch([f'call "{vc}" >nul',
                            f'cl /nologo /O2 /MT /EHsc /std:c++20 /D_WIN32_WINNT=0x0A00 /Fe:"{snapshot}" '
                            f'"{ROOT / "tests/snapshot_windows.cpp"}" bcrypt.lib'], cwd=work)
    print(build.stdout,build.stderr,flush=True)
    build.check_returncode()
    trusted = work / 'trusted-store'
    digest = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    obj = trusted / 'objects' / 'ba' / digest
    obj.mkdir(parents=True)
    (obj / 'input.bin').write_bytes(b'abc')
    (obj / 'input-repair.bin').write_bytes(b'abd')
    sp.run([snapshot, trusted, 'input.bin', 'ok'],check=True)
    sp.run([snapshot, trusted, 'input-repair.bin', 'mismatch'],check=True)
    sp.run([snapshot, trusted, '--resolve', 'ok'],check=True)
    (obj / 'input.bin').write_bytes(b'wrong')
    (obj / 'input-repair.bin').write_bytes(b'abc')
    sp.run([snapshot, trusted, '--resolve', 'ok'],check=True)
    (obj / 'input-repair.bin').write_bytes(b'also wrong')
    sp.run([snapshot, trusted, '--resolve', 'mismatch'],check=True)
    junction = work / 'redirected-store'
    result = gate.run_batch([f'mklink /J "{junction}" "{trusted}"'],cwd=work)
    result.check_returncode()
    try:
        sp.run([snapshot, junction, '--resolve', 'reparse'],check=True)
    finally:
        junction.rmdir()
    sp.run([sys.executable, 'tests/xa_catalog.py', exe], check=True)
    sp.run([sys.executable, 'tests/archive.py', exe], check=True)
    sp.run([sys.executable, 'tests/static_archive.py', exe, 'Ar.test_pages'], check=True)
    gate.DEFAULT_STORE_ROOT = work / 'stores'
    fixture = gate.compile_fixture(vc, work / 'fixture')
    sp.run([sys.executable, 'tests/shift_recompile.py', exe], check=True)
    sp.run([sys.executable, 'tests/xor_opcode_gate.py', exe], check=True)
    metadata = work / 'pe-store-gate.exe'
    build = gate.run_batch([f'call "{vc}" >nul',
                            f'cl /nologo /O2 /MT /EHsc /std:c++20 /D_WIN32_WINNT=0x0A00 /Fe:"{metadata}" '
                            f'"{ROOT / "tests/pe_store_gate.cpp"}" "{ROOT / "src/decompiler.cpp"}" bcrypt.lib advapi32.lib'], cwd=work)
    print(build.stdout,build.stderr,flush=True)
    build.check_returncode()
    capture = work / 'capture-test-fixture.exe'
    build = gate.run_batch([f'call "{vc}" >nul',
                            f'cl /nologo /O2 /MT /EHsc /std:c++20 /D_WIN32_WINNT=0x0A00 /Fe:"{capture}" '
                            f'"{ROOT / "tests/capture_test_fixture_windows.cpp"}" bcrypt.lib advapi32.lib'], cwd=work)
    print(build.stdout,build.stderr,flush=True)
    build.check_returncode()
    import_report = work / 'fixture-imports.txt'
    inspect = gate.run_batch([f'call "{vc}" >nul',
                              f'dumpbin /imports "{fixture}" > "{import_report}"'], cwd=work)
    inspect.check_returncode()
    sp.run([sys.executable, 'tests/pe_msvc_store.py', metadata, capture, fixture, import_report, *gate.TARGETS], check=True)
    sp.run([sys.executable, 'tests/pe_delay_gate.py', metadata, capture], check=True)
    sp.run([sys.executable, 'tests/macho_view_gate.py', metadata], check=True)
    rows, _ = gate.check_behavior(vc, fixture, exe, work, work / 'roundtrip')
    (EVIDENCE / 'vectors.json').write_text(json.dumps(rows,indent=2)+'\n')
    for row in rows:
        print(row['function'], row['stage'], row.get('vectors', 0), 'PASS' if row['passed'] else 'FAIL')
    if {r['function'] for r in rows} != set(gate.TARGETS) or not all(r['passed'] for r in rows):
        raise SystemExit(1)
    if os.environ.get('COMPARE_RELEASE')=='1':
        from release_oracle import compare
        compare(ROOT,work,exe,gate,fixture,EVIDENCE,metadata,capture)


def main():
    os.chdir(ROOT)
    EVIDENCE.mkdir(exist_ok=True)
    start = time.monotonic()
    with tempfile.TemporaryDirectory() as d:
        p = sp.run([sys.executable, '-u', __file__, d], stdout=sp.PIPE, stderr=sp.STDOUT)
    (EVIDENCE / 'raw.log').write_bytes(p.stdout)
    sha = hashlib.sha256(p.stdout).hexdigest()
    info = {'platform': platform.platform(), 'exit': p.returncode, 'sha256': sha,
            'seconds': round(time.monotonic()-start, 3),
            'source': os.environ.get('GITHUB_SHA', 'local working tree')}
    (EVIDENCE / 'run.json').write_text(json.dumps(info,indent=2)+'\n')
    output = p.stdout.decode(errors='replace')
    print(json.dumps(info), output)
    rows = ['Sub Nano C++ / native checks (not pinned donor parity)',info['platform'],
            'Exit: '+str(p.returncode)+' / '+info['source'],'Log SHA-256: '+sha,'']
    rows += [part for line in output.splitlines() for part in textwrap.wrap(line,95)][-18:]
    card = Image.new('RGB',(1200,40+28*len(rows)),'#110d18')
    draw = ImageDraw.Draw(card)
    for i,line in enumerate(rows):
        draw.text((24,14+i*28),line,font=ImageFont.load_default(size=18),
                  fill='#ff946e' if i==2 and p.returncode else '#e4d1ff')
    card.save(EVIDENCE / 'proof.png')
    return p.returncode


if __name__ == '__main__':
    if len(sys.argv)>1:
        worker(Path(sys.argv[1]))
    else:
        sys.exit(main())
