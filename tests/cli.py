"""Linux GNU toolchain: produce benign PE files, run the real CLI and recompile its C."""
import ctypes
from pathlib import Path
import subprocess as sp
import sys
import struct
import tempfile
import unittest

CLI = Path(sys.argv.pop(1)).resolve()
FUNCTIONS = '''
#include <stdint.h>
__attribute__((ms_abi)) uint32_t sum(uint32_t a, uint32_t b) { return a+b; }
__attribute__((ms_abi)) uint32_t delta(uint32_t a, uint32_t b) { return a-b; }
__attribute__((ms_abi)) uint32_t triple(uint32_t a, uint32_t b) { return a+a*2+b; }
__attribute__((ms_abi)) uint32_t outside(uint32_t a, uint32_t b) { return a/(b|1u); }
'''
class Cli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        d = tempfile.TemporaryDirectory()
        cls.addClassCleanup(d.cleanup)
        cls.root = Path(d.name)
        cls.pe = cls.root/'example.dll'
        (cls.root/'example.c').write_text(FUNCTIONS)
        (cls.root/'example.def').write_text("EXPORTS\nsum\ndelta\ntriple\noutside\nodd-name=sum\nordinal-only=delta @200 NONAME\nforwarded=other.destination\nsum_alias=sum\n")
        for cmd in ['gcc -O2 -fcf-protection=branch -fno-asynchronous-unwind-tables -fno-stack-protector -c example.c',
                    'objcopy -R .note.gnu.property -R .comment -O pe-x86-64 example.o example.obj',
                    'ld -mi386pep --dll --entry sum example.obj example.def -o example.dll']:
            sp.run(cmd.split(), cwd=cls.root, check=True, timeout=30)
        sp.run(['objdump', '-d', '-j', '.text', cls.pe], check=True, timeout=10)

    def invoke(self,*args,success=True):
        p=sp.run([CLI,'decompile',*args],capture_output=True,timeout=10,cwd=self.root)
        self.assertEqual(p.returncode==0,success,(args,p.stderr,p.stdout[:120]))
        if not success:
            self.assertGreater(p.returncode,0)
            self.assertFalse(p.stdout)
            self.assertTrue(p.stderr)
        return p.stdout

    def test_differential(self):
        for name,expected in [('sum',lambda a,b:a+b),('delta',lambda a,b:a-b),
                              ('triple',lambda a,b:3*a+b)]:
            with self.subTest(name=name):
                body=self.invoke(self.pe,name,'--text','--no-pdb','--budget-ms','600000','--store','local')
                (self.root/'round.c').write_bytes(b'#include <stdint.h>\n'+body)
                lib=self.root/(name+'.so')
                sp.run(['gcc','-O2','-Werror=return-type','-shared','-fPIC','round.c','-o',lib],
                       cwd=self.root,timeout=30,check=True)
                fn=getattr(ctypes.CDLL(str(lib)),name)
                fn.restype=ctypes.c_uint64
                fn.argtypes=[ctypes.c_uint64]*4
                for a in [0,1,0x7fffffff,0x80000000,0xffffffff,*range(0,5000,79)]:
                    for b in (0,1,17,0x80000000,0xffffffff):
                        self.assertEqual(fn(a,b,0,0)&0xffffffff,expected(a,b)&0xffffffff)

    def test_export_kinds(self):
        # Named alias shares the target bytes; forwarding metadata is not code.
        body = self.invoke(self.pe, 'sum_alias', '--text')
        self.assertIn(b'sum_alias', body)
        self.invoke(self.pe, 'forwarded', '--text', success=False)
        self.invoke(self.pe, 'ordinal-only', '--text', success=False)

    def test_mapping_contract(self):
        original = self.pe.read_bytes()
        header = struct.unpack_from('<I', original, 60)[0]
        table = header + 24 + struct.unpack_from('<H', original, header + 20)[0]
        count = struct.unpack_from('<H', original, header + 6)[0]
        self.assertGreaterEqual(count, 2)
        altered = self.root/'mapping.dll'

        # Valid section table order is independent of RVA order.
        ordered = bytearray(original)
        ordered[table:table+80] = original[table+40:table+80] + original[table:table+40]
        altered.write_bytes(ordered)
        self.assertEqual(self.invoke(altered, 'sum', '--text'),
                         self.invoke(self.pe, 'sum', '--text'))

        # Source contract rejects ambiguous file and virtual ranges.
        for field in (12, 20):
            with self.subTest(section_field=field):
                conflicting = bytearray(original)
                conflicting[table+40+field:table+44+field] = original[table+field:table+field+4]
                altered.write_bytes(conflicting)
                self.invoke(altered, 'sum', '--text', success=False)

    def test_text_paging(self):
        lines=self.invoke(self.pe,'sum','--text').splitlines(keepends=True)
        for i,line in enumerate(lines):
            self.assertEqual(self.invoke('--offset',str(i),self.pe,'sum','--text','--max-bytes=1'),line)
        self.assertEqual(self.invoke(self.pe,'sum','--text','--offset',str(len(lines))),b'')
        self.assertEqual(self.invoke(self.pe,'sum','--text','--max-bytes',str(len(lines[0])+len(lines[1]))),b''.join(lines[:2]))
        self.invoke(self.pe,'sum','--text','--offset',str(len(lines)+1),success=False)

    def test_non_c_name(self):
        # A legal PE export need not be a legal C function name. Do not
        # claim compilable output when we cannot safely render the name.
        self.invoke(self.pe,'odd-name','--text',success=False)

    def test_reject_incomplete(self):
        self.invoke(self.pe,'outside','--text',success=False)

    def test_options(self):
        for flags in [['--max-bytes','0'],['--max-bytes','1048577'],['--evidence'],
                      ['--offset','-1'],['--offset','1x'],['--offset','2','--offset','1'],
                      ['--max-input-bytes','10'],['--bogus'],['--store']]:
            with self.subTest(flags=flags):
                self.invoke(self.pe,'sum','--text',*flags,success=False)

if __name__=='__main__':
    unittest.main(verbosity=2)
