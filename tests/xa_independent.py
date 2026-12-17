"""Independent FFmpeg decoder oracle for freshly generated XA audio (no media assets)."""
import json
from pathlib import Path
import random
import subprocess as sp
import sys
import tempfile

# 16-byte raw-sector prefix (sync, MSF, mode 2). Zword reads 2336-byte
# bodies; ffprobe reads the same bodies in their 2352-byte STR wrapper.
prefix=b"\0"+b"\xff"*10+b"\0\0\2\0\2"
assert len(prefix)==16

def body(channel,coding,seed,eof=False):
    subheader=bytes([1,channel,0xe4 if eof else 0x64,coding])
    # Each 128-byte sound group has sixteen zero predictor/filter bytes
    # and 112 independently generated nonzero coded residual bytes.
    r=random.Random(seed)
    payload=b''.join(bytes(16)+bytes(r.randrange(256) for _ in range(112)) for _ in range(18))
    return subheader*2+payload+bytes(24)

def compare(exe,root,profiles):
    blocks=[]; order=[]
    for n,(channel,coding,end) in enumerate(profiles):
        if channel not in order: order.append(channel)
        blocks.append(body(channel,coding,n+701,end))
    path=root/'catalog.xa'
    path.write_bytes(b''.join(blocks))
    wrapped=root/'cdrom.str'
    wrapped.write_bytes(b''.join(prefix+block for block in blocks))
    result=sp.run([exe,'inspect-xa-audio',path],capture_output=True,text=True,check=True)
    assert not result.stderr
    catalog=json.loads(result.stdout)
    observed=json.loads(sp.check_output([
        'ffprobe','-v','error','-f','psxstr','-show_frames','-show_streams',
        '-show_entries','stream=index,codec_name,channels,sample_rate:frame=stream_index,nb_samples',
        '-of','json',wrapped],text=True))
    assert len(order)==len(observed['streams'])==len(catalog['streams'])
    cat={row['channel']:row for row in catalog['streams']}
    assert sorted(order)==list(cat)
    for raw,channel in zip(observed['streams'],order):
        assert raw['codec_name']=='adpcm_xa'
        frame_count=sum(frame['nb_samples'] for frame in observed['frames']
                        if frame['stream_index']==raw['index'])
        actual=cat[channel]
        assert actual['sector_count']==sum(1 for x,_,_ in profiles if x==channel)
        if raw['channels']==2 and int(raw['sample_rate'])==37800:
            assert actual['status']=='complete' and actual['pcm_frames']==frame_count>0
            assert actual['channels']==raw['channels'] and actual['sample_rate_hz']==int(raw['sample_rate'])
        else:
            assert actual['status']=='unsupported' and actual['pcm_frames'] is None
            assert 'requires 4-bit stereo ADPCM at 37,800 Hz' in actual['reason']
    print('Independent ffprobe XA:',[(k,cat[k]['status'],cat[k]['pcm_frames']) for k in cat])

with tempfile.TemporaryDirectory() as tmp:
    exe=Path(sys.argv[1]).resolve(); root=Path(tmp)
    compare(exe,root,[(0,1,False),(0,1,True)])
    compare(exe,root,[(5,1,False),(2,1,False),(5,1,True),(2,1,False),(2,1,True)])
    compare(exe,root,[(7,0,False),(6,5,False),(9,1,True),(7,0,True),(6,5,True)])
