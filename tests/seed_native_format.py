"""Seed reference files onto a native-created filesystem; never call mke2fs."""
import argparse
import os
from pathlib import Path
import shutil
import struct
import tempfile

from check_native_format import journal_flags, run


def seed(source, template, output):
    if source.stat().st_size != 64 * 1024**2 or template.stat().st_size != 69632512:
        raise ValueError('Expected native 64 MiB image and disposable fixed GPT fixture VHD')
    if output.exists():
        raise ValueError('Choose a fresh output filename')
    with source.open('rb') as stream:
        stream.seek(1024 + 92)
        before = struct.unpack('<III', stream.read(12))
    original_journal = journal_flags(source)
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        image, mount = work / 'image.raw', work / 'mnt'
        mount.mkdir()
        shutil.copyfile(source, image)
        run(['e2fsck', '-fn', image])
        run(['mount', '-t', 'ext4', '-o', 'loop,rw,nodev,nosuid,noexec', image, mount])
        try:
            if list(mount.iterdir()):
                raise ValueError('The native format must have an empty root')
            (mount / 'private').mkdir()
            values = [('ext4-win-fixture', b'ext4-win-test-v1\n', 0, 0, 0o644),
                      ('payload.bin', bytes(range(256)) * 32768, 0, 0, 0o644),
                      ('private/owner.txt', b'owner\n', 1000, 1000, 0o600),
                      ('group.txt', b'group\n', 2000, 1000, 0o640)]
            for name, data, uid, gid, mode in values:
                target = mount / name
                with target.open('xb') as stream:
                    stream.write(data)
                    os.chown(target, uid, gid)
                    os.chmod(target, mode)
                    stream.flush()
                    os.fsync(stream.fileno())
            os.chown(mount / 'private', 1000, 1000)
            os.chmod(mount / 'private', 0o700)
            (mount / 'alias.bin').hardlink_to(mount / 'payload.bin')
            for path in (mount / 'private', mount):
                descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
        finally:
            run(['umount', mount])
        run(['e2fsck', '-fn', image])
        with image.open('rb') as stream:
            stream.seek(1024 + 92)
            if struct.unpack('<III', stream.read(12)) != before:
                raise ValueError('Linux altered native formatter feature flags')
        if journal_flags(image) != original_journal:
            raise ValueError('Linux altered native formatter journal feature flags')
        with output.open('xb') as destination, template.open('rb') as original:
            shutil.copyfileobj(original, destination)
            destination.seek(1024**2)
            with image.open('rb') as filesystem:
                shutil.copyfileobj(filesystem, destination)
    print(f'{output}: reference files seeded by Linux onto native format, features {before}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('template', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    if os.name == 'nt' or os.geteuid() != 0:
        parser.error('Run in an isolated Linux mount namespace as root')
    seed(args.source, args.template, args.output)
