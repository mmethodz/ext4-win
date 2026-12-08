"""Mount a disposable Linux-created SSD-sized GPT disk, then verify the Windows handoff."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import uuid


ROOT = Path(__file__).resolve().parents[2]
MIB = 1024**2


def checked(args, **kwargs):
    p = subprocess.run(args, text=True, capture_output=True, **kwargs)
    if p.returncode or 'Fix?' in p.stdout or 'WARNING: Filesystem' in p.stdout:
        raise ValueError(f'{args[0]} failed\n{p.stdout}\n{p.stderr}')
    return p.stdout


def gpt_hash(path, size):
    with path.open('rb') as f:
        first = f.read(MIB)
        f.seek(MIB + size)
        return hashlib.sha256(first + f.read(MIB)).hexdigest()


def verify_readonly(directory):
    """An empty guest L1 mapping proves the overlay still reads entirely from its backing disk."""
    import qemu_lab as lab
    image = directory / 'readonly-test.qcow2'
    backing = directory.parent / json.loads((directory / 'readonly-source.json').read_text()) / 'large.raw'
    info = json.loads(checked([lab.QEMU / 'qemu-img.exe', 'info', '--output=json', image]))
    if (info['format'] != 'qcow2' or Path(info['full-backing-filename']).resolve() != backing.resolve() or
            info['virtual-size'] != backing.stat().st_size):
        raise ValueError('The read-only overlay is not bound to the generated backing disk.')
    with image.open('rb') as f:
        header = f.read(104)
        if header[:4] != b'QFI\xfb' or struct.unpack_from('>I', header, 4)[0] != 3:
            raise ValueError('Unsupported overlay header')
        entries, offset = struct.unpack_from('>IQ', header, 36)
        if not 0 < entries < 1024**2 or offset < len(header) or offset + 8*entries > image.stat().st_size:
            raise ValueError('Invalid overlay L1 table')
        f.seek(offset)
        if any(f.read(8 * entries)):
            raise ValueError('The guest allocated a mapping in the read-only verification overlay.')
    for stage, token in [('mount', 'LARGE_READ_ONLY_OK'), ('restore', 'LARGE_STARTUP_RESTORE_OK')]:
        if token not in (directory / f'{stage}-serial.log').read_text(errors='replace'):
            raise ValueError(f'The guest did not complete {stage}')
    (directory / 'readonly-result.json').write_text(json.dumps({
        'disk_bytes': info['virtual-size'], 'empty_l1_entries': entries,
        'read_only_mount': True, 'drive_letter_restored_after_renumber': True,
        'overlay_matches_backing_disk': True}, indent=2))
    print(f'512n read-only mount and startup restore passed. All {entries} L1 entries are empty; '
          f'the {info["virtual-size"]}-byte disk is identical to its backing image.')


def linux(step, folder):
    options = json.loads((folder / 'layout.json').read_text())
    path = folder / 'large.raw'
    size = options['Bytes']
    if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode) or path.stat().st_size != size + 2*MIB:
        raise ValueError('Expected the generated sparse regular file.')
    if step == 'prepare':
        layout = (f'label: gpt\nunit: sectors\n\nstart=2048, size={size // 512}, '
                  f'type=0fc63daf-8483-4772-8e79-3d69d8477de4, uuid={options["Guid"]}\n')
        checked(['sfdisk', '--no-reread', '--no-tell-kernel', path], input=layout)
    device = checked(['losetup', '--find', '--show', '--offset', str(MIB),
                      '--sizelimit', str(size), path]).strip()
    try:
        with tempfile.TemporaryDirectory() as work:
            if step == 'prepare':
                checked(['mke2fs', '-q', '-F', '-t', 'ext4', '-b', '4096', '-E', 'nodiscard',
                         '-L', 'LINUXLARGE', device])
            else:
                checked(['e2fsck', '-fn', device])
            header = checked(['dumpe2fs', '-h', device])
            (folder / f'{step}-super.txt').write_text(header)
            checked(['mount', '-t', 'ext4', '-o', 'rw,nodev,nosuid,noexec', device, work])
            root = Path(work)
            try:
                if step != 'prepare' and (root / 'windows-result').read_bytes() != b'written by the native Windows driver':
                    raise ValueError('Stock Linux could not read the Windows result')
                name = 'linux-seed' if step == 'prepare' else 'linux-handoff'
                with (root / name).open('xb') as f:
                    f.write(b'created on Linux')
                    f.flush()
                    os.fsync(f.fileno())
            finally:
                checked(['umount', work])
            (folder / f'{step}-fsck.txt').write_text(checked(['e2fsck', '-fn', device]))
    finally:
        checked(['losetup', '-d', device])


def run_guest(directory, package, size, distro, readonly_copy, boot):
    import qemu_lab as lab
    from qemu_write_lab import stage_media
    for required in (lab.SYS, lab.FIRMWARE, lab.ANSWER.with_suffix('.clixml'),
                     lab.QEMU / 'qemu-system-x86_64.exe', package / 'Ext2Fsd.sys'):
        if not required.is_file():
            raise FileNotFoundError(f'Prepare the standalone Windows guest and signed package first: {required}')
    sys.path.insert(0, str(ROOT / 'tests'))
    from format_layout import sparse_file
    linux_cmd = ['wsl.exe', '-d', distro, '-u', 'root', '--', 'unshare', '--mount', '--propagation', 'private',
                 'python3', 'tests/guest/qemu_large_volume.py', '--directory', directory.relative_to(ROOT).as_posix()]
    if readonly_copy:
        if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', readonly_copy):
            raise ValueError('The backing disk must be from a named large-volume test run.')
        source = directory.parent / readonly_copy
        backing = source / 'large.raw'
        options = json.loads((source / 'layout.json').read_text())
        if options['Bytes'] != size or backing.stat().st_size != size + 2*MIB:
            raise ValueError('Unexpected backing fixture geometry')
        image, fmt = directory / 'readonly-test.qcow2', 'qcow2'
        checked([lab.QEMU / 'qemu-img.exe', 'create', '-f', fmt, '-F', 'raw', '-b', backing, image])
        options['ReadOnly'] = True
        (directory / 'readonly-source.json').write_text(json.dumps(readonly_copy))
    else:
        image, fmt = directory / 'large.raw', 'raw'
        options = {'Bytes': size, 'Guid': str(uuid.uuid4()), 'ReadOnly': False}
        sparse_file(image, size + 2*MIB)
    (directory / 'layout.json').write_text(json.dumps(options))
    if not readonly_copy:
        subprocess.run([*linux_cmd, '--linux', 'prepare'], cwd=ROOT, check=True)
        checksum = gpt_hash(image, size)
    shutil.copyfile(lab.FIRMWARE, directory / 'uefi-vars.fd')
    sparse_file(directory / 'spacer.raw', 16*MIB)
    old_drive = lab.drive
    def drive(path, kind, id, slot, optical=False, boot=None):
        if id == 'fixture':
            dev = old_drive(image, fmt, id, slot)
            if readonly_copy:
                dev[-1] = dev[-1].replace('physical_block_size=4096', 'physical_block_size=512')
            return dev
        return old_drive(path, kind, id, slot, optical, boot)
    try:
        lab.drive = drive
        stage_media(directory, options, workload=lab.HERE / 'Test-LargeVolume.ps1', package_dir=package)
        token = 'LARGE_READ_ONLY_OK' if readonly_copy else 'LARGE_WINDOWS_WRITE_OK'
        for stage, token in [('Mount', token), ('Restore', 'LARGE_STARTUP_RESTORE_OK')]:
            boot(stage)
            if token not in (directory / f'{stage.lower()}-serial.log').read_text(errors='replace'):
                raise ValueError(f'Missing guest completion {token}')
    finally:
        lab.drive = old_drive
    if readonly_copy:
        verify_readonly(directory)
    else:
        subprocess.run([*linux_cmd, '--linux', 'verify'], cwd=ROOT, check=True)
        if gpt_hash(image, size) != checksum:
            raise ValueError('GPT or out-of-partition bytes changed.')
        print(f'Linux-created {size}-byte volume passed Windows writes, startup restore, Linux read/write and fsck.')


class GuestShutdownUnconfirmed(RuntimeError):
    """A guest may still be using its private disks and their backing file."""


def windows(name, package, size, distro, readonly_copy, check_512n, keep_images):
    import qemu_lab as lab
    from lab_artifacts import validate_run_directory
    if not name or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', name):
        raise ValueError('Choose a fresh lowercase run name.')
    if not 8*1024**3 <= size <= 1024**4 or size % 4096:
        raise ValueError('Choose an aligned partition between 8 GiB and 1 TiB.')
    if check_512n and (readonly_copy or len(name) > 42):
        raise ValueError('For a combined run choose a name of at most 42 characters and no external backing run.')
    parent = lab.LAB / 'large-runs'
    parent.mkdir(parents=True, exist_ok=True)
    directory = validate_run_directory(parent) / name
    directory.mkdir(exist_ok=False)
    lock = directory / 'runner.lock'
    with lock.open('x') as stream:
        stream.write(str(os.getpid()))
    try:
        run_and_dispose(directory, package, size, distro, readonly_copy, check_512n, keep_images)
    finally:
        lock.unlink()


def run_and_dispose(directory, package, size, distro, readonly_copy, check_512n, keep_images):
    from qemu_write_lab import bounded_boot
    from lab_artifacts import dispose_run_images, stop_owned_guest
    guest_process = None
    child_stopped = True
    image = 'readonly-test.qcow2' if readonly_copy else 'large.raw'
    owned = [image, 'spacer.raw', 'driver-test.qcow2', 'updated.iso', 'uefi-vars.fd']

    def record_launch(guest):
        nonlocal guest_process
        guest_process = guest

    def boot(stage):
        return bounded_boot(stage, 'whpx', directory, on_started=record_launch)

    try:
        run_guest(directory, package, size, distro, readonly_copy, boot)
        if check_512n:
            try:
                windows(directory.name + '-512n', package, size, distro, directory.name, False, keep_images)
            except GuestShutdownUnconfirmed:
                child_stopped = False
                raise
    finally:
        try:
            stopped = guest_process is not None and guest_process.poll() is not None
            if not stopped:
                stopped = stop_owned_guest(directory, [image, 'driver-test.qcow2'], never_started=guest_process is None)
        except (OSError, ValueError) as error:
            raise GuestShutdownUnconfirmed(f'Could not verify guest exit in {directory}; retained test disks.') from error
        if not stopped or not child_stopped:
            (directory / 'image-cleanup.json').write_text(json.dumps({'policy': 'awaiting-guest-shutdown'}))
            raise GuestShutdownUnconfirmed(f'A guest may still be using the disks in {directory}.')
        result = dispose_run_images(directory, owned, keep_images=keep_images)
        (directory / 'image-cleanup.json').write_text(json.dumps(result, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name')
    parser.add_argument('--bytes', type=int, default=8*1024**3, help='Partition size in bytes (default 8 GiB)')
    parser.add_argument('--package', type=Path, default=ROOT / 'build/vm/package')
    parser.add_argument('--distro', default='Ubuntu')
    parser.add_argument('--readonly-copy-of', metavar='RUN', help='Test 512n read-only mounting on a copy-on-write overlay of this generated disk')
    parser.add_argument('--check-512n', action='store_true', help='Also verify 512n read-only access before deleting the generated backing disk')
    parser.add_argument('--keep-images', action='store_true', help='Explicitly keep run-owned disk images for subsequent investigation')
    parser.add_argument('--linux', choices=['prepare', 'verify'])
    parser.add_argument('--directory', type=Path)
    parser.add_argument('--verify-readonly-run', type=Path, help='Recheck the captured guest logs and empty overlay mappings')
    args = parser.parse_args()
    if args.verify_readonly_run:
        verify_readonly(args.verify_readonly_run)
    elif args.linux:
        linux(args.linux, args.directory)
    else:
        windows(args.run_name, args.package, args.bytes, args.distro, args.readonly_copy_of,
                args.check_512n, args.keep_images)
