"""Check the benchmark fixture's bytes and metadata on Linux after its Windows run."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile

from verify_mount_flush import command, CHECKS


def verify(folder):
    report = json.loads((folder / 'smallfile-result.json').read_text())
    manifest = json.loads((folder / 'initial-manifest.json').read_text())
    CHECKS.clear()
    with tempfile.TemporaryDirectory(dir=folder.resolve()) as temporary:
        work = Path(temporary)
        image = work / 'smallfile.raw'
        with (folder / 'fixture.vhd').open('rb') as source, image.open('xb') as output:
            source.seek(1024**2)
            for _ in range(64):
                data = source.read(1024**2)
                if len(data) != 1024**2:
                    raise ValueError('Short generated benchmark partition.')
                output.write(data)
        if hashlib.sha256(image.read_bytes()).hexdigest() != report['resulting_partition_sha256']:
            raise ValueError('Benchmark partition hash changed.')
        command(['e2fsck', '-fn', str(image)])
        root = work / 'root'
        root.mkdir()
        command(['mount', '-t', 'ext4', '-o', 'loop,rw,nodev,nosuid,noexec', str(image), str(root)])
        try:
            bench = root / 'private/bench'
            for name in manifest['paths']:
                value = (bench / name).read_bytes()
                if len(value) != manifest['file_bytes'] or hashlib.sha256(value).hexdigest() != manifest['sha256'][name]:
                    raise ValueError(f'Linux benchmark byte mismatch: {name}')
            found = {path.relative_to(bench).as_posix() for path in bench.rglob('*') if path.is_file()}
            if found != set(manifest['paths']):
                raise ValueError('Linux benchmark file set mismatch.')
            owner = root / 'private/owner.txt'
            if owner.read_bytes() != b'owner\n' or owner.stat().st_uid != 1000 or owner.stat().st_mode & 0o777 != 0o600:
                raise ValueError('Benchmark changed unrelated private file.')
            with (root / 'linux-after-smallfile').open('xb') as output:
                output.write(b'Linux verified all 512 benchmark files.\n')
                output.flush()
                os.fsync(output.fileno())
        finally:
            command(['umount', str(root)])
        command(['e2fsck', '-fn', str(image)])
    result = dict(driver_sha256=report['package']['Ext2Fsd.sys'], files_verified=512,
                  linux_mount_read_write_unmount='passed', strict_e2fsck_before_after='passed',
                  kernel=os.uname().release, commands=CHECKS)
    (folder / 'linux-smallfile-oracle.json').write_text(json.dumps(result, indent=2))
    print(f'{folder.name}: strict Linux checks,512 exact file hashes and kernel write passed.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    verify(parser.parse_args().folder)
