"""Generated Linux symlinks for native Windows navigation; build files only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]


def build(output):
    output = output.resolve()
    if ROOT / 'build' not in output.parents or output.exists():
        raise ValueError('Choose a fresh generated VHD below checkout/build')
    output.parent.mkdir(parents=True, exist_ok=True)
    log = []

    def run(*command, input=None):
        result = subprocess.run(list(map(str, command)), input=input, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, timeout=60)
        log.append('$ ' + ' '.join(map(str, command)) + '\n' + result.stdout)
        if result.returncode:
            raise ValueError(result.stdout)
        return result.stdout

    links = {
        'bin': 'usr/bin', 'lib': 'usr/lib', 'abs-bin': '/usr/bin', 'dot-bin': './usr/./bin',
        'file-link': 'usr/bin/tool.txt', 'chain-file': 'file-link', 'chain-dir': 'bin',
        'private-link': 'private', 'denied-link': 'denied',
        'write-link': 'private/owner.txt', 'absolute-file': '/private/owner.txt',
        'dangling': 'missing-target', 'cycle-a': 'cycle-b', 'cycle-b': 'cycle-a',
        'usr/bin/up-lib': '../lib', 'usr/bin/abs-lib': '/usr/lib',
        'root-up': 'usr/bin/../lib', 'usr/lib/pkg/owner-up': '../../../private/owner.txt',
        'long-link': 'usr/share/' + 'a' * 70 + '/' + 'b' * 70,
    }
    for count, prefix in ((8, 'eight'), (9, 'nine')):
        for index in range(count):
            links[f'{prefix}-{index}'] = (
                f'{prefix}-{index + 1}' if index + 1 < count else 'usr/bin')
    files = {
        'usr/bin/tool.txt': b'native ext4 merged usr bin\n',
        'usr/bin/tools/nested.txt': b'native ext4 nested symlink traversal\n',
        'usr/lib/pkg/library.txt': b'native ext4 merged usr lib\n',
        'usr/share/' + 'a' * 70 + '/' + 'b' * 70 + '/leaf.txt': b'native ext4 allocated long symlink\n',
        'private/owner.txt': b'owner\n', 'denied/secret.txt': b'denied uid2000\n',
        'ext4-win-fixture': b'ext4-win-symlink-fixture-v1\n',
    }
    read_paths = {
        'bin/tool.txt': 'usr/bin/tool.txt', 'bin/tools/nested.txt': 'usr/bin/tools/nested.txt',
        'lib/pkg/library.txt': 'usr/lib/pkg/library.txt', 'abs-bin/tool.txt': 'usr/bin/tool.txt',
        'dot-bin/tool.txt': 'usr/bin/tool.txt', 'chain-dir/tool.txt': 'usr/bin/tool.txt',
        'file-link': 'usr/bin/tool.txt', 'chain-file': 'usr/bin/tool.txt',
        'bin/up-lib/pkg/library.txt': 'usr/lib/pkg/library.txt',
        'bin/abs-lib/pkg/library.txt': 'usr/lib/pkg/library.txt',
        'root-up/pkg/library.txt': 'usr/lib/pkg/library.txt',
        'private-link/owner.txt': 'private/owner.txt', 'write-link': 'private/owner.txt',
        'absolute-file': 'private/owner.txt', 'lib/pkg/owner-up': 'private/owner.txt',
        'long-link/leaf.txt': 'usr/share/' + 'a' * 70 + '/' + 'b' * 70 + '/leaf.txt',
        'eight-0/tool.txt': 'usr/bin/tool.txt',
    }
    with tempfile.TemporaryDirectory(prefix='symlink-fixture-', dir=output.parent) as temp:
        work = Path(temp)
        seed = work / 'seed'
        seed.mkdir()
        for path, data in files.items():
            target = seed / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        fs, disk = work / 'fs.raw', work / 'disk.raw'
        with fs.open('xb') as stream:
            stream.truncate(64 * 1024**2)
        run('mke2fs', '-q', '-F', '-t', 'ext4', '-b', '4096', '-I', '256', '-O',
            '64bit,extent,metadata_csum,^metadata_csum_seed,^orphan_file', '-E',
            'lazy_itable_init=0,lazy_journal_init=0', '-d', seed, '-L', 'EXT4SYMLINK', fs)
        commands = ['sif / uid 0', 'sif / gid 0', 'sif / mode 040755']
        for path in sorted(seed.rglob('*')):
            relative = '/' + path.relative_to(seed).as_posix()
            if relative.startswith('/private'):
                uid = 1000
            elif relative.startswith('/denied'):
                uid = 2000
            else:
                uid = 0
            if path.is_dir():
                mode = '040700' if uid else '040755'
            else:
                mode = '0100600' if uid else '0100644'
            commands += [f'sif {relative} uid {uid}', f'sif {relative} gid {uid}', f'sif {relative} mode {mode}']
        commands += [f'symlink /{name} {target}' for name, target in links.items()]
        cmdfile = work / 'seed.debugfs'
        cmdfile.write_text('\n'.join(commands) + '\n')
        run('debugfs', '-w', '-f', cmdfile, fs)
        check = run('e2fsck', '-fn', fs)
        if 'Fix?' in check or 'WARNING' in check:
            raise ValueError('Fixture is not strictly clean')
        inode_rows = {}
        for name in links:
            text = run('debugfs', '-R', 'stat /' + name, fs)
            number = int(re.search(r'Inode:\s*(\d+)', text)[1])
            inode_rows[name] = dict(inode=number, target=links[name])
        with disk.open('xb') as stream:
            stream.truncate(1000 * 8 * 17 * 512)
        run('sfdisk', '--no-reread', '--no-tell-kernel', disk,
            input='label: gpt\nunit: sectors\n\nstart=2048, size=131072, type=0fc63daf-8483-4772-8e79-3d69d8477de4\n')
        with disk.open('r+b') as out, fs.open('rb') as current:
            out.seek(1048576)
            shutil.copyfileobj(current, out)
        size = disk.stat().st_size
        footer = bytearray(struct.pack('>8sIIQI4sI4sQQHBBII16sB427x', b'conectix', 2, 0x10000,
            0xffffffffffffffff, int(time.time()) - 946684800, b'e4wn', 0x10000, b'Wi2k',
            size, size, 1000, 8, 17, 2, 0, uuid.uuid4().bytes, 0))
        struct.pack_into('>I', footer, 64, ~sum(footer) & 0xffffffff)
        with output.open('xb') as out, disk.open('rb') as current:
            shutil.copyfileobj(current, out)
            out.write(footer)
        report = dict(result='pass', files={path: data.decode() for path, data in files.items()},
            read_paths=read_paths, links=inode_rows,
            directory_links=['bin','lib','abs-bin','dot-bin','chain-dir','private-link','root-up','long-link',
                             'usr/bin/up-lib','usr/bin/abs-lib',
                             *[f'eight-{i}' for i in range(8)], *[f'nine-{i}' for i in range(1,9)]],
            visible_unresolved=['dangling','cycle-a','cycle-b','nine-0','denied-link'],
            denied_paths=['denied-link/secret.txt','denied/secret.txt'],
            missing_paths=['dangling','dangling/child.txt','cycle-a','cycle-a/tool.txt','nine-0/tool.txt'],
            vhd_sha256=hashlib.sha256(output.read_bytes()).hexdigest(),
            partition_sha256=hashlib.sha256(fs.read_bytes()).hexdigest(), strict_fsck=True)
    output.with_suffix('.json').write_text(json.dumps(report, indent=2))
    output.with_suffix('.log').write_text('\n'.join(log))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    if os.name == 'nt':
        parser.error('Use Linux e2fsprogs; never a physical disk')
    build(args.output)
