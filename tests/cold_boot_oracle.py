"""Read-only GRUB/e2fsprogs check around a genuine separate-kernel cold boot.

This process does not boot or mount. It runs only on a generated regular-file
image under build and immediately deletes its bounded partition copy.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess

from lab_recovery_linux import Tools, DATA

ROOT = Path(__file__).resolve().parents[1]
APPEND = b'Windows mapped UID1000 append after Linux replay\n'
CREATED = b'Created by mapped Windows UID1000\n'


def oracle(media, source, output, windows, after):
    tools = Tools(output)
    image = output / 'oracle-partition.raw'
    result = dict(scope=__doc__, windows=windows, after_cold_boot=after)
    if ROOT / 'build' not in source.resolve().parents or not stat.S_ISREG(source.stat().st_mode):
        raise ValueError('Expected generated regular-file disk under build')
    if image.exists(): raise ValueError('Refusing to overwrite an existing oracle image')
    try:
        provenance = json.loads((media / 'grub-provenance.json').read_text())
        if hashlib.sha256((media / 'grub-fstest').read_bytes()).hexdigest() != provenance['binary_sha256']:
            raise ValueError('GRUB reader differs from verified package binary')
        with source.open('rb') as current, image.open('xb') as partition:
            size = source.stat().st_size
            if size == 69632512: current.seek(1048576)
            elif size != 64 * 1024**2: raise ValueError('Unexpected bounded disk geometry')
            for _ in range(64):
                block = current.read(1024**2)
                if len(block) != 1024**2: raise ValueError('Incomplete root partition')
                partition.write(block)
        tools.fsck(image)
        row = json.loads((media / 'fixture-final/inputs.json').read_text())['kernel-matched']
        hashes = {}
        for path, digest in row['boot_sha256'].items():
            data = subprocess.check_output([media / 'grub-fstest', image, 'cat', '/' + path], timeout=30)
            hashes[path] = hashlib.sha256(data).hexdigest()
            if hashes[path] != digest: raise ValueError('GRUB read different boot-file bytes: ' + path)
        def contents(path):
            return subprocess.check_output(['debugfs', '-R', 'cat ' + path, image], stderr=subprocess.DEVNULL, timeout=30)
        def inode(path, uid, gid, mode):
            text = subprocess.check_output(['debugfs', '-R', 'stat ' + path, image], stderr=subprocess.DEVNULL, timeout=30).decode()
            match = re.search(r'User:\s*(\d+)\s+Group:\s*(\d+)', text)
            bits = re.search(r'Mode:\s*(\d+)', text)
            if not match or not bits or (int(match[1]), int(match[2]), int(bits[1], 8)) != (uid, gid, mode):
                raise ValueError('Incorrect numeric ownership/mode for ' + path)
        if hashlib.sha256(contents('/sbin/init')).hexdigest() != row['pid1_sha256']:
            raise ValueError('Root PID1 differs from the independently pinned fixture')
        if contents('/linux-committed') != DATA + (APPEND if windows else b''):
            raise ValueError('Linux/Windows file bytes differ')
        inode('/linux-committed', 1000, 1000, 0o640)
        inode('/mapped-home', 1000, 1000, 0o700)
        if windows:
            if contents('/mapped-home/windows-created.txt') != CREATED: raise ValueError('Windows create bytes differ')
            inode('/mapped-home/windows-created.txt', 1000, 1000, 0o644)
        if after:
            if contents('/mapped-home/linux-uid1000.txt') != b'Linux UID1000 wrote after boot\n': raise ValueError('Boot UID1000 write missing')
            inode('/mapped-home/linux-uid1000.txt', 1000, 1000, 0o600)
        result.update(result='pass', strict_fsck=True, grub_reader_boot_sha256=hashes,
                      grub_binary_sha256=provenance['binary_sha256'],
                      numeric_uid=1000, numeric_gid=1000,
                      bootloader_or_efi_execution=False, partition_sha256=hashlib.sha256(image.read_bytes()).hexdigest())
    finally:
        image.unlink(missing_ok=True)
        (output / ('after-oracle.json' if after else 'before-oracle.json')).write_text(json.dumps(result, indent=2))
        tools.save('after-boot' if after else 'before-boot')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('media', type=Path); parser.add_argument('source', type=Path); parser.add_argument('output', type=Path)
    parser.add_argument('--windows', action='store_true'); parser.add_argument('--after', action='store_true')
    args = parser.parse_args()
    if os.name == 'nt': parser.error('Run under Linux, no mount privileges required')
    oracle(args.media.resolve(), args.source.resolve(), args.output.resolve(), args.windows, args.after)
