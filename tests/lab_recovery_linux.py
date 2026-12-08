"""Independent stock-Linux inputs/oracle for the UUID-bound 512n experiment.

Run only in a private Linux mount namespace. Images are bounded regular files
under checkout/build; the Windows coordinator owns their final disposal.
No CRC-neutral padding is prepared here: inputs have ordinary Linux CRCs.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tempfile
import uuid

BS, SIZE, SB = 4096, 64 * 1024**2, 1024
DATA = b'Independent stock Linux journal recovery fixture.\n' * 61
LABEL = 'EXT4LAB512N_TEST'


def checked_directory(value):
    directory = Path(value).resolve(strict=True)
    root = Path(__file__).resolve().parents[1]
    if root / 'build' not in directory.parents or directory.is_symlink():
        raise ValueError('Run directory must be a private directory below checkout/build')
    return directory


class Tools:
    def __init__(self, directory):
        self.directory = directory
        self.lines = []

    def run(self, *args, allow=()):
        result = subprocess.run(list(map(str, args)), stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=60)
        text = result.stdout.decode(errors='replace')
        self.lines.append('$ ' + ' '.join(map(str, args)) + '\n' + text)
        if result.returncode not in (0, *allow):
            raise RuntimeError(f'{args[0]} returned {result.returncode}: {text}')
        return result.stdout

    def debug(self, image, text, write=False):
        return self.run('debugfs', *(['-w'] if write else []), '-R', text, image)

    def fsck(self, image):
        output = self.run('e2fsck', '-fn', image)
        if b'WARNING' in output or b'Fix?' in output:
            raise ValueError('Strict filesystem check requested a fix')

    def save(self, suffix):
        (self.directory / f'linux-{suffix}.log').write_text('\n'.join(self.lines))


def debug_stdout(image, text):
    return subprocess.check_output(['debugfs', '-R', text, str(image)],
                                   stderr=subprocess.DEVNULL, timeout=60)


def make_base(directory, identity, tools, *, seed=None):
    image = directory / 'base.raw'
    with image.open('xb') as stream:
        stream.truncate(SIZE)
    tools.run('mke2fs', '-q', '-F', '-t', 'ext4', '-b', BS, '-I', 256,
              '-O', '64bit,extent,metadata_csum,^orphan_file,^metadata_csum_seed',
              '-E', 'lazy_itable_init=0,lazy_journal_init=0', '-M', '/ext4lab-input',
              '-U', identity, '-L', LABEL, *(['-d', seed] if seed else []), image)
    tools.fsck(image)
    return image


def layout(image, source):
    data = image.read_bytes()
    journal = [int(x) for x in debug_stdout(image, 'blocks <8>').split()]
    start = struct.unpack_from('>I', data, journal[0] * BS + 28)[0]
    flags = struct.unpack_from('<I', data, SB + 96)[0]
    if not start or not flags & 4:
        raise ValueError('No active committed journal requiring Linux recovery')
    return dict(source=source, journal=journal, bytes=BS,
                sha256=hashlib.sha256(data).hexdigest(),
                features=dict(compat=struct.unpack_from('<I', data, SB + 92)[0],
                              incompat=struct.unpack_from('<I', data, SB + 96)[0],
                              ro_compat=struct.unpack_from('<I', data, SB + 100)[0],
                              journal_incompat=struct.unpack_from('>I', data, journal[0] * BS + 40)[0]),
                visible_mount_path=data[SB + 136:SB + 200].split(b'\0')[0].decode(),
                input_primary_crc=struct.unpack_from('<I', data, SB + 1020)[0])


def debugfs_capture(directory, base, tools):
    """Stock debugfs writes real checksummed JBD2 records; no kernel provenance."""
    after, crash = directory / 'debugfs-after.raw', directory / 'debugfs-crash.raw'
    payload, seed, commands = [directory / name for name in
                               ('transaction.blocks', 'payload.bytes', 'journal.commands')]
    shutil.copyfile(base, after)
    seed.write_bytes(DATA)
    tools.debug(after, f'write "{seed}" /linux-committed', True)
    for field, value in (('uid', 1000), ('gid', 1000), ('mode', '0100640')):
        tools.debug(after, f'sif /linux-committed {field} {value}', True)
    tools.fsck(after)
    original, modified = base.read_bytes(), bytearray(after.read_bytes())
    # Natural Linux checksum, intentionally no research encoder in the input.
    struct.pack_into('<I', modified, SB + 96,
                     struct.unpack_from('<I', modified, SB + 96)[0] | 4)
    from journal_replay import crc32c
    struct.pack_into('<I', modified, SB + 1020, crc32c(modified[SB:SB + 1020]))
    homes = [i for i in range(SIZE // BS)
             if original[i * BS:(i + 1) * BS] != modified[i * BS:(i + 1) * BS]]
    if not homes or homes[0] != 0 or len(homes) > 16:
        raise ValueError('Unexpected independent create layout')
    payload.write_bytes(b''.join(modified[i * BS:(i + 1) * BS] for i in homes))
    shutil.copyfile(base, crash)
    commands.write_text('journal_open -c -v 3\njournal_write -b ' +
                        ','.join(map(str, homes)) + f' "{payload}"\njournal_close\n')
    tools.run('debugfs', '-w', '-f', commands, crash)
    logged = crash.read_bytes()
    journal = [int(x) for x in debug_stdout(base, 'blocks <8>').split()]
    # Restore clean homes; retain only genuine stock-created journal and an
    # ordinary, naturally checksummed dirty primary.
    current = bytearray(original)
    for home in journal:
        current[home * BS:(home + 1) * BS] = logged[home * BS:(home + 1) * BS]
    struct.pack_into('<I', current, SB + 96,
                     struct.unpack_from('<I', current, SB + 96)[0] | 4)
    struct.pack_into('<I', current, SB + 1020, crc32c(current[SB:SB + 1020]))
    crash.write_bytes(current)
    row = layout(crash, 'stock debugfs JBD2 committed create, uncheckpointed home block zero')
    row['logged_homes'] = homes
    for path in (after, payload, seed, commands):
        path.unlink()
    return row


def kernel_capture(directory, base, tools, *, matched=False):
    """Actual stock ext4/JBD2 commit followed by a no-flush dm device cut."""
    prefix = 'kernel-matched' if matched else 'kernel'
    scratch, crash = directory / f'{prefix}-live.raw', directory / f'{prefix}-crash.raw'
    shutil.copyfile(base, scratch)
    with tempfile.TemporaryDirectory(prefix='ext4lab-') as name, contextlib.ExitStack() as cleanup:
        mount = Path(name)
        if matched:
            # Ordinary Linux tooling, before the dirty workload starts. The
            # first-mount path-change input remains a separate refusal case.
            tools.run('tune2fs', '-M', mount, scratch)
        loop = tools.run('losetup', '--find', '--show', scratch).decode().strip()
        cleanup.callback(tools.run, 'losetup', '-d', loop)
        mapper = 'ext4lab-' + uuid.uuid4().hex
        sectors = SIZE // 512
        tools.run('dmsetup', 'create', mapper, '--table', f'0 {sectors} linear {loop} 0')
        cleanup.callback(tools.run, 'dmsetup', 'remove', '--retry', mapper)
        tools.run('mount', '-t', 'ext4', '-o', 'rw,data=ordered,commit=600,nodev,nosuid,noexec',
                  f'/dev/mapper/{mapper}', mount)
        cleanup.callback(tools.run, 'umount', mount)
        fd = os.open(mount, os.O_DIRECTORY)
        cleanup.callback(os.close, fd)
        with (mount / 'linux-committed').open('xb') as stream:
            stream.write(DATA)
            os.fchmod(stream.fileno(), 0o640)
            os.fchown(stream.fileno(), 1000, 1000)
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(fd)
        with (mount / 'linux-pending').open('xb') as stream:
            stream.write(b'unacknowledged\n')
            stream.flush()
            tools.run('dmsetup', 'suspend', '--nolockfs', '--noflush', mapper)
            try:
                shutil.copyfile(scratch, crash)
                tools.run('dmsetup', 'load', mapper, '--table', f'0 {sectors} error')
            finally:
                tools.run('dmsetup', 'resume', mapper)
    scratch.unlink()
    row = layout(crash, 'stock Linux kernel ext4/JBD2 fsync followed by dm no-flush device cut')
    row['mount_path_preseeded_before_mount'] = matched
    return row


def prepare(directory, identity):
    tools = Tools(directory)
    try:
        tools.run('uname', '-r')
        base = make_base(directory, identity, tools)
        rows = {'debugfs': debugfs_capture(directory, base, tools),
                'kernel': kernel_capture(directory, base, tools),
                'kernel-matched': kernel_capture(directory, base, tools, matched=True)}
        (directory / 'inputs.json').write_text(json.dumps(rows, indent=2))
        base.unlink()
    except BaseException:
        for name in ('base.raw', 'debugfs-after.raw', 'debugfs-crash.raw', 'kernel-live.raw',
                     'kernel-crash.raw', 'kernel-matched-live.raw', 'kernel-matched-crash.raw',
                     'transaction.blocks', 'payload.bytes', 'journal.commands'):
            (directory / name).unlink(missing_ok=True)
        raise
    finally:
        tools.save('prepare')


def verify(directory):
    tools, results = Tools(directory), []
    cases = json.loads((directory / 'linux-cases.json').read_text())
    try:
        for case in cases:
            image = directory / case['image']
            if image.parent != directory or not stat.S_ISREG(image.stat().st_mode):
                raise ValueError('Oracle accepts only named run-owned regular images')
            if case['clean']:
                tools.fsck(image)  # Exact zero-exit check before any Linux repair.
            before = image.read_bytes()[SB:SB + 1024]
            with tempfile.TemporaryDirectory(prefix='ext4lab-oracle-') as name:
                mount = Path(name)
                tools.run('mount', '-t', 'ext4', '-o', 'loop,rw,nodev,nosuid,noexec', image, mount)
                try:
                    file = mount / 'linux-committed'
                    node = file.stat()
                    if file.read_bytes() != DATA or (node.st_uid, node.st_gid, stat.S_IMODE(node.st_mode)) != (1000, 1000, 0o640):
                        raise ValueError('Linux recovered different bytes or inode ownership/mode')
                    with (mount / 'linux-after-windows').open('xb') as stream:
                        stream.write(b'Stock Linux wrote after experimental Windows recovery.\n')
                        stream.flush()
                        os.fsync(stream.fileno())
                    fd = os.open(mount, os.O_DIRECTORY)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                finally:
                    tools.run('umount', mount)
            tools.fsck(image)
            results.append(dict(case=case['name'], result='pass',
                                strict_fsck_before_mount=case['clean'],
                                linux_mount_write_unmount=True, strict_fsck_after=True,
                                input_visible_mount_path=before[136:200].split(b'\0')[0].decode(),
                                after_linux_sha256=hashlib.sha256(image.read_bytes()).hexdigest()))
            image.unlink()  # The final dependent oracle for this owned copy.
        (directory / 'linux-result.json').write_text(json.dumps(results, indent=2))
    finally:
        tools.save('verify')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('step', choices=('prepare', 'verify', 'prepare-matched'))
    parser.add_argument('directory')
    parser.add_argument('--uuid')
    args = parser.parse_args()
    if os.name == 'nt' or os.geteuid() != 0:
        parser.error('Use root inside a private Linux mount namespace')
    run_directory = checked_directory(args.directory)
    if args.step in ('prepare', 'prepare-matched'):
        if not args.uuid:
            parser.error('prepare requires an explicit disposable filesystem UUID')
        if args.step == 'prepare':
            prepare(run_directory, str(uuid.UUID(args.uuid)))
        else:
            tools = Tools(run_directory)
            try:
                base = make_base(run_directory, str(uuid.UUID(args.uuid)), tools)
                rows = json.loads((run_directory / 'inputs.json').read_text())
                rows['kernel-matched'] = kernel_capture(run_directory, base, tools, matched=True)
                (run_directory / 'inputs.json').write_text(json.dumps(rows, indent=2))
            finally:
                for name in ('base.raw', 'kernel-matched-live.raw'):
                    (run_directory / name).unlink(missing_ok=True)
                tools.save('matched-prepare')
    else:
        verify(run_directory)
