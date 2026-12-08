"""Validate native-created images through stock Linux without repairing the inputs."""
import argparse
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tempfile


def run(command):
    result = subprocess.run([str(x) for x in command], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    if result.returncode or 'Fix?' in result.stdout or 'WARNING' in result.stdout:
        raise ValueError(f'{command[0]}: {result.stdout}')
    return result.stdout


def journal_flags(image):
    with image.open('rb') as stream:
        stream.seek(4096)
        descriptor = stream.read(64)
        table = struct.unpack_from('<I', descriptor, 8)[0] | (struct.unpack_from('<I', descriptor, 40)[0] << 32)
        stream.seek(table * 4096 + 7 * 256)
        inode = stream.read(256)
        if struct.unpack_from('<4H', inode, 40) != (0xf30a, 1, 4, 0):
            raise ValueError('Unexpected native journal extent root')
        physical = struct.unpack_from('<I', inode, 60)[0]
        stream.seek(physical * 4096 + 36)
        return struct.unpack('>III', stream.read(12))


def check(source, work):
    image = work / 'image.raw'
    shutil.copyfile(source, image)
    original_journal = journal_flags(image)
    before = run(['dumpe2fs', '-h', image])
    run(['e2fsck', '-fn', image])
    mount = work / 'mnt'
    mount.mkdir(exist_ok=True)
    run(['mount', '-t', 'ext4', '-o', 'loop,rw,nodev,nosuid,noexec', image, mount])
    try:
        if sorted(p.name for p in mount.iterdir()):
            raise ValueError('Native formatter root is not empty')
        if stat.S_IMODE(mount.stat().st_mode) != 0o755:
            raise ValueError('Native formatter root permissions are wrong')
        data = bytes(range(256)) * 32768
        (mount / 'directory').mkdir()
        output = mount / 'directory/linux.bin'
        with output.open('xb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        alias = mount / 'alias.bin'
        alias.hardlink_to(output)
        output.rename(mount / 'directory/renamed.bin')
        if alias.read_bytes() != data:
            raise ValueError('Linux write/read data differs')
        handle = os.open(mount / 'directory', os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(handle)
        finally:
            os.close(handle)
    finally:
        run(['umount', mount])
    run(['e2fsck', '-fn', image])
    after = run(['dumpe2fs', '-h', image])
    with source.open('rb') as stream:
        stream.seek(1024)
        sb = stream.read(1024)
    with image.open('rb') as stream:
        stream.seek(1024)
        updated = stream.read(1024)
    original_flags = struct.unpack_from('<III', sb, 92)
    updated_flags = struct.unpack_from('<III', updated, 92)
    if original_flags != updated_flags:
        raise ValueError(f'Linux changed advertised feature flags: {original_flags} -> {updated_flags}')
    expected = 0x13 if original_flags[2] & 0x400 else 0x3
    updated_journal = journal_flags(image)
    if original_journal != (0, expected, 0) or original_journal != updated_journal:
        raise ValueError(f'Unexpected journal feature churn: {original_journal} -> {updated_journal}')
    return dict(image=str(source), feature_flags=original_flags, journal_features=original_journal, linux_mount_write_unmount='passed',
                e2fsck_before_after='passed', before_header=before, after_header=after)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('images', type=Path, nargs='+')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if os.name == 'nt' or os.geteuid() != 0:
        parser.error('Run in an isolated Linux mount namespace as root')
    reports = []
    with tempfile.TemporaryDirectory() as temp:
        for source in args.images:
            reports.append(check(source, Path(temp)))
            print(f'{source}: fresh e2fsck, Linux mount/write/rename/link/fsync/unmount, final e2fsck passed', flush=True)
    if args.report:
        args.report.write_text(json.dumps(reports, indent=2))
