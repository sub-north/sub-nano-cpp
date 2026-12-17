"""Inventory the pinned donor without checking any upstream source into this tree."""
from pathlib import Path
from collections import Counter
import argparse
import hashlib
import json
import re

PIN = '4d673c9e62317a427e9fc52c3e2df7061a020b94'
MAIN = 'ef94dc0af283853764fab11b5b6bdb6beec4bb27cf1919e9220b136fb4247ecd'


def inventory(root):
    raw = (root/'src/main.rs').read_bytes()
    if (root/'build-commit.txt').read_text().strip() != PIN or hashlib.sha256(raw).hexdigest() != MAIN:
        raise SystemExit('unexpected donor version or CLI source bytes')
    enum = raw.decode().split('enum Command {',1)[1].split('\n}',1)[0]
    commands = {}
    override = None
    for line in enum.splitlines():
        explicit = re.match(r'    #\[command\(name = "([^"]+)"',line)
        if explicit:
            override = explicit[1]
        variant = re.match(r'^    ([A-Z]\w*)',line)
        if not variant:
            continue
        key = override or re.sub(r'(?<!^)(?=[A-Z])','-',variant[1]).lower()
        override = None
        if key in commands:
            raise ValueError('duplicate variant: '+key)
        commands[key] = 'partial' if key in {'decompile', 'inspect', 'inspect-xa-audio'} else 'absent'
    if len(commands) != 154 or 'decompile' not in commands:
        raise SystemExit('incomplete command inventory')
    files = sorted(p.relative_to(root).as_posix() for p in root.rglob('*')
                   if p.is_file() and '.git' not in p.parts and 'target' not in p.relative_to(root).parts)
    return {'source_commit':PIN,'cli_sha256':MAIN,'commands':commands,
            'command_status':dict(Counter(commands.values())),
            'source_files':[f for f in files if f.startswith('src/')],
            'upstream_test_files':[f for f in files if f.startswith('tests/')],
            'all_file_counts':dict(Counter(f.split('/')[0] for f in files)),
            'platforms':['Linux','macOS','Windows'],
            'documented_architectures':['x86-64','i386','AArch64/arm64e','ARM32/Thumb',
                 'RISC-V','PowerPC','MIPS32/64','R5900','Cell PPU','Cell SPU'],
            'runtime_branch_coverage':None,'verified_complete_commands':[]}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root',type=Path)
    parser.add_argument('output',type=Path)
    args = parser.parse_args()
    result = inventory(args.root)
    args.output.write_text(json.dumps(result,indent=2)+'\n')
    print(result['source_commit'],result['command_status'])
    print('source files:',len(result['source_files']),'test entries:',len(result['upstream_test_files']))
    print('Execution paths not measured; file and variant counts do not prove parity.')
