"""Run single-link indexed leaf unlink in the ordinary mounted Windows driver."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import qemu_lab as lab
from qemu_write_lab import bounded_boot, stage_media
from image_lifecycle import fresh_image_run

OWNED_IMAGES = ('fixture.vhd', 'spacer.raw', 'driver-test.qcow2', 'updated.iso', 'uefi-vars.fd')

def record(name, package, expected, refusal=False, keep_images=False):
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', name): raise ValueError('Invalid private run name')
    directory = lab.LAB/'indexed-runs'/name
    with fresh_image_run(directory, OWNED_IMAGES, producer='qemu_indexed_unlink',
            handoff=() if refusal else ('fixture.vhd',), keep_images=keep_images) as images:
        return _record(directory, package, expected, refusal, images)


def _record(directory, package, expected, refusal, images):
    shutil.copyfile(lab.FIRMWARE, directory/'uefi-vars.fd')
    fixture = lab.ROOT/'build/indexed-check'/('indexed-refusal.vhd' if refusal else 'indexed-native.vhd')
    lab.prepare_disks(directory, fixture)
    pinned = directory/'pinned-vm'
    pinned.mkdir()
    shutil.copytree(package, pinned/'package')
    for path in (lab.VM/'python.zip', lab.VM/'guest-signing.cer'): shutil.copyfile(path, pinned/path.name)
    original_vm = lab.VM
    lab.VM = pinned
    try:
        stage_media(directory, {'Refusal': refusal}, workload=lab.HERE/'Test-IndexedUnlink.ps1',
                    extra_files=(lab.HERE.parent/'indexed_unlink.py',))
    finally: lab.VM = original_vm
    signature = json.loads((directory/'package.json').read_text())['Ext2Fsd.sys']
    if expected and signature != expected: raise ValueError('Wrong signed driver package')
    images.guest_launch()
    if not bounded_boot('Mount', 'whpx', directory): raise RuntimeError('Indexed guest did not complete')
    marker = 'INDEXED_NATIVE_REFUSAL_ACK' if refusal else 'INDEXED_NATIVE_UNLINK_ACK'
    output = (directory/'mount-serial.log').read_text(errors='replace')
    if marker not in output:
        raise ValueError('Missing ordinary application unlink acknowledgement')
    # Verify the htree index stayed byte-for-byte identical through native IO.
    manifest = json.loads((lab.ROOT/'build/indexed-check'/('indexed-4k-nocsum.json' if refusal else 'indexed-4k.json')).read_text())
    before = fixture.read_bytes()[1024**2:65*1024**2]
    capture = (directory/'fixture.vhd').read_bytes()
    if not refusal:
        images.fingerprints['fixture.vhd'] = dict(sha256=hashlib.sha256(capture).hexdigest())
    after = capture[1024**2:65*1024**2]
    offset, size = manifest['root']*manifest['bytes'], manifest['bytes']
    if before[offset:offset+size] != after[offset:offset+size]: raise ValueError('Native unlink changed dx root')
    if refusal:
        table = struct.unpack_from('<I', before, size+8)[0] | (struct.unpack_from('<I', before, size+40)[0] << 32)
        inode_bytes = struct.unpack_from('<H', before, 1024+88)[0]
        address = table*size+(manifest['dir']-1)*inode_bytes
        home = address//size
        if before[home*size:(home+1)*size] != after[home*size:(home+1)*size]:
            raise ValueError('Rejected indexed read/create changed the inode-table block')
        count = struct.unpack_from('<H', before, address+42)[0]
        for i in range(count):
            logical, length, hi, lo = struct.unpack_from('<IHHI', before, address+52+i*12)
            start = ((hi << 32)|lo)*size
            if before[start:start+length*size] != after[start:start+length*size]:
                raise ValueError('Rejected indexed read/create changed a directory block')
        journal_address = table*size+7*inode_bytes
        if struct.unpack_from('<H', before, journal_address+46)[0]:
            raise ValueError('Refusal oracle requires the known fixture journal inline extent map')
        excluded = {1024//size}
        for i in range(struct.unpack_from('<H', before, journal_address+42)[0]):
            logical, length, hi, lo = struct.unpack_from('<IHHI', before, journal_address+52+i*12)
            home = (hi << 32)|lo
            excluded.update(range(home, home+length))
        for home in range(len(before)//size):
            if home not in excluded and before[home*size:(home+1)*size] != after[home*size:(home+1)*size]:
                raise ValueError(f'Rejected indexed read/create changed nonjournal home block {home}')
        for field in (12, 16, 344):
            if before[1024+field:1024+field+4] != after[1024+field:1024+field+4]:
                raise ValueError('Rejected indexed read/create changed superblock free counts')
    (directory/'native-indexed-result.json').write_text(json.dumps(dict(driver_sha256=signature,
        operation='refusal' if refusal else 'unlink', application_result='acknowledged',
        clean_dismount='passed', indexed_root_unchanged=True,
        directory_inode_and_blocks_unchanged=refusal,
        all_nonjournal_home_blocks_unchanged=refusal,
        superblock_free_counts_unchanged=refusal,
        rejection_errors=dict((kind.lower(), int(code)) for kind, code in
            re.findall(r'INDEXED_(ENUM|CREATE)_REFUSED (\d+)', output)),
        linux_oracle='intentionally unsupported input' if refusal else 'pending'), indent=2))
    operation = 'read/create refusal' if refusal else 'unlink'
    print(f'Native indexed {operation} passed with signed driver {signature}; fixture: {directory / "fixture.vhd"}')

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name', required=True)
    parser.add_argument('--package', type=Path, default=lab.VM/'package')
    parser.add_argument('--driver-sha256')
    parser.add_argument('--refusal', action='store_true')
    parser.add_argument('--keep-images', action='store_true', help='Retain run-owned images after completion or failure')
    args = parser.parse_args()
    record(args.run_name, args.package, args.driver_sha256, args.refusal, args.keep_images)
