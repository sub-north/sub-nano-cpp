"""Exercise thin object inspection using the pinned source checkout's own fixtures."""
import json, pathlib, struct, subprocess, sys, tempfile
cli, donor = map(pathlib.Path,sys.argv[1:3])
for name,arch in [('demo-arm64-apple.o','aarch64'),('demo-x86_64-apple.o','x86_64')]:
    path = donor/'tests/fixtures/relocatable'/name
    raw = path.read_bytes()
    assert raw[:4]==b'\xcf\xfa\xed\xfe'
    pos = 32
    loads = []
    for _ in range(struct.unpack_from('<I',raw,16)[0]):
        cmd,n = struct.unpack_from('<II',raw,pos)
        if cmd==25:
            label,addr,mem,off,size,maxprot,prot = struct.unpack_from('<16sQQQQII',raw,pos+8)
            loads.append(dict(name=label.split(b'\0')[0].decode(), address=hex(addr),
                              memory_size=mem, file_offset=off, file_size=size, readable=bool(prot&1),
                              writable=bool(prot&2), executable=bool(prot&4)))
        pos+=n
    assert len(loads)==1
    for off, lim in [(0,100),(0,0),(1,1),(15,1000)]:
        args = ['inspect',str(path),'--offset',str(off),'--limit',str(lim)]
        end=min(off+lim,len(loads))
        got=json.loads(subprocess.check_output([cli.resolve(),*args],timeout=10))
        expected=dict(kind='mach_o',path=str(path),size=len(raw),image=dict(format='macho',
                      architecture=arch,entry=None,segments=loads[off:end]),segments_page=dict(
                      offset=off,total=len(loads),next_offset=end if end<len(loads) else None))
        assert got==expected,(got,expected)
        if len(sys.argv)>3:
            assert got == json.loads(subprocess.check_output([sys.argv[3],*args],timeout=10))
    with tempfile.TemporaryDirectory() as td:
        short = pathlib.Path(td)/'truncated.o'
        for size in (4,31,32,32+struct.unpack_from('<I',raw,20)[0]-1):
            short.write_bytes(raw[:size])
            rejected=subprocess.run([cli.resolve(),'inspect',short],capture_output=True,timeout=10)
            assert rejected.returncode==1 and not rejected.stdout, rejected
    print(name, arch, len(raw), 'bytes: 4 pages and 4 truncation rejections passed')
print('Pinned executable comparison:', 'run' if len(sys.argv)>3 else 'NOT RUN')
