"""Native XA metadata contracts from the pinned Zword src/xa_audio.rs.
Only synthetic, zero-filled sector bodies; no recording or playback."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SIZE = 2336


def sector(ch, mode=0x64, coding=1, file=1):
    return bytes([file,ch,mode,coding])*2 + bytes(SIZE-8)


def examples():
    return {
        'empty': b'',
        'short': bytes(SIZE-1),
        'padding': bytes(SIZE*2),
        'stereo': sector(0),
        'interleaved': sector(5)+sector(1)+sector(5,0xe4)+bytes(SIZE),
        'partial': sector(3)+sector(1,coding=0),
        'changes': sector(1)+sector(1,coding=2),
        'after-end':sector(2,0xe4)+sector(2,coding=3),
        'wrong-mode':sector(0,mode=0),
        'mismatch':sector(0)+bytes([2])+sector(0)[1:],
        'new-file':sector(4)+sector(4,file=2),
        'max':b''.join(sector(i) for i in range(128)),
        'excess':b''.join(sector(i) for i in range(129)),
        'reuse':sector(0)*36+sector(0,0xe4),
        'high-channel':sector(255),
    }


def run(exe,root,data):
    (root/'test.xa').write_bytes(data)
    p=subprocess.run([exe,'inspect-xa-audio','test.xa'],cwd=root,capture_output=True,timeout=10)
    if p.stderr:
        raise AssertionError(p.stderr[:180])
    return p.returncode,json.loads(p.stdout)


class Xa(unittest.TestCase):
    def test_catalog(self):
        results={}
        with tempfile.TemporaryDirectory() as d:
            for name,data in examples().items():
                code,out=run(EXE,Path(d),data)
                results[name]=out
                if name in ('empty','short','wrong-mode','mismatch','new-file','excess'):
                    self.assertEqual(code,1)
                    self.assertEqual(out['status'],'error' if name in ('empty','short','mismatch') else 'unsupported')
                    self.assertIsInstance(out['message'],str)
                else:
                    self.assertEqual(code,0)
                    self.assertEqual(out['source_bytes'],len(data))
                    self.assertEqual(out['sector_count'],len(data)//SIZE)
                    self.assertEqual(out['sector_body_bytes'],SIZE)
        inter=results['interleaved']
        self.assertEqual(inter['status'],'complete')
        self.assertEqual(inter['zero_padding_sectors'],1)
        self.assertEqual([s['channel'] for s in inter['streams']],[1,5])
        self.assertEqual(inter['streams'][1],dict(file_number=1,channel=5,status='complete',coding=1,
            coding_changes=False,sector_count=2,first_sector_index=0,last_sector_index=2,
            sample_rate_hz=37800,channels=2,pcm_frames=4032))
        self.assertEqual(results['padding']['streams'],[])
        self.assertEqual(results['partial']['status'],'partial')
        self.assertIsNone(results['partial']['streams'][0]['pcm_frames'])
        self.assertTrue(results['changes']['streams'][0]['coding_changes'])
        self.assertIn('end-of-file',results['after-end']['streams'][0]['reason'])
        self.assertEqual(results['high-channel']['streams'][0]['channel'],255)
        self.assertEqual(len(results['max']['streams']),128)
        self.assertEqual(results['reuse']['streams'][0]['sector_count'],37)


if __name__ == '__main__':
    EXE=Path(sys.argv.pop(1)).resolve()
    unittest.main(verbosity=2)
