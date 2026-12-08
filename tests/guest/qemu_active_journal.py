"""Capture a committed native namespace transaction before its checkpoint completes."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import threading
import time

import qemu_lab as lab
from qemu_write_lab import stage_media
from image_lifecycle import fresh_image_run

OWNED_IMAGES = ('fixture.vhd', 'active-journal.vhd', 'spacer.raw',
                'driver-test.qcow2', 'updated.iso', 'uefi-vars.fd')


def inode_layout(vhd):
    with vhd.open('rb') as disk:
        disk.seek(1024**2 + 1024)
        sb = disk.read(1024)
        bs = 1024 << struct.unpack_from('<I', sb, 24)[0]
        size = struct.unpack_from('<H', sb, 88)[0]
        disk.seek(1024**2 + (struct.unpack_from('<I', sb, 20)[0] + 1) * bs)
        descriptor = disk.read(64)
        table = struct.unpack_from('<I', descriptor, 8)[0] | (struct.unpack_from('<I', descriptor, 40)[0] << 32)
        def leaf(ino):
            disk.seek(1024**2 + table * bs + (ino - 1) * size)
            inode = disk.read(size)
            magic, entries, maximum, depth = struct.unpack_from('<4H', inode, 40)
            if magic != 0xf30a or depth or not entries or entries > maximum:
                raise ValueError('The test needs a generated fixture with leaf root and journal extents')
            blocks = []
            for entry in range(entries):
                logical, count, high, low = struct.unpack_from('<IHHI', inode, 52 + entry * 12)
                if logical != len(blocks) or not count or count > 32768:
                    raise ValueError('Unexpected generated fixture extent layout')
                blocks.extend(range((high << 32) | low, ((high << 32) | low) + count))
            return blocks
        root, journal = leaf(2), leaf(8)
        def child(home, name):
            disk.seek(1024**2 + home * bs)
            block = disk.read(bs)
            position = 0
            while position + 8 <= bs:
                ino, length, size, kind = struct.unpack_from('<IHBB', block, position)
                if length < 8: break
                if ino and block[position + 8:position + 8 + size] == name: return ino
                position += length
            raise ValueError(f'Missing generated fixture path {name!r}')
        private = child(root[0], b'private')
        owner = child(leaf(private)[0], b'owner.txt')
        ownerData = leaf(owner)[0]
    return {'bytes': bs, 'root': root[0], 'journal': journal, 'owner': ownerData,
            'owner_table': table + (owner - 1) * size // bs}


def run(directory, fixture, case='checkpoint-root', keep_images=False, *, package_dir=None, physical_bytes=4096,
        verify_linux=False):
    if physical_bytes not in (512, 4096):
        raise ValueError('Expected a 512-byte or 4096-byte physical sector')
    if verify_linux and case != 'checkpoint-root':
        raise ValueError('The Linux directory replay verifier requires the checkpoint-root capture')
    handoff = () if verify_linux else ('active-journal.vhd',)
    with fresh_image_run(directory, OWNED_IMAGES, producer='qemu_active_journal',
            handoff=handoff, keep_images=keep_images) as images:
        _run(directory, fixture, case, package_dir, physical_bytes, images)
        if verify_linux:
            wsl_root = '/mnt/' + lab.ROOT.drive[0].lower() + lab.ROOT.as_posix()[2:]
            wsl_directory = wsl_root + '/' + directory.relative_to(lab.ROOT).as_posix()
            with (directory / 'linux-replay.log').open('wb') as log:
                subprocess.run(['wsl.exe', '-d', 'Ubuntu', '-u', 'root', '--', 'unshare', '--mount',
                                '--propagation', 'private', 'python3', wsl_root + '/tests/verify_active_journal.py',
                                wsl_directory], check=True, stdout=log, stderr=subprocess.STDOUT)


def _run(directory, fixture, case, package_dir, physical_bytes, images):
    shutil.copyfile(lab.FIRMWARE, directory / 'uefi-vars.fd')
    lab.prepare_disks(directory, fixture)
    layout = inode_layout(directory / 'fixture.vhd')
    with fixture.open('rb') as original:
        original.seek(1024**2 + 1024)
        superblock = original.read(1024)
    if physical_bytes == 512 and struct.unpack_from('<I', superblock, 100)[0] & 0x400:
        layout['primary_tail_sha256'] = hashlib.sha256(superblock[512:]).hexdigest()
    target = {'mount-super': 1024 // layout['bytes'], 'journal-start': layout['journal'][0],
              'ordered-data': layout['owner'], 'descriptor': layout['journal'][1],
              'payload': layout['journal'][2], 'commit': layout['journal'][3],
              'checkpoint-inode': layout['owner_table'], 'checkpoint-root': layout['root']}[case]
    sector = (1024**2 + target * layout['bytes']) // 512
    if case == 'mount-super':
        sector = (1024**2 + (1024 // physical_bytes) * physical_bytes) // 512
    rules = directory / 'checkpoint-error.conf'
    rules.write_text('[inject-error]\nevent = "none"\niotype = "write"\nerrno = "5"\nsector = "' + str(sector) + '"\nonce = "on"\n')
    stage_media(directory, {'Full': False, 'Mapped': False, 'Aliases': False, 'PowerCut': False,
                            'Allocation': True, 'Rename': False, 'Truncate': False, 'Directory': False},
                package_dir=package_dir)
    original_drive = lab.drive
    def drive(path, fmt, id, slot, optical=False, boot=None):
        if id != 'fixture':
            return original_drive(path, fmt, id, slot, optical, boot)
        options = {'driver': 'blkdebug', 'node-name': 'fixture', 'config': str(rules),
                   'image': {'driver': 'vpc', 'file': {'driver': 'file', 'filename': str(path)}}}
        return ['-blockdev', json.dumps(options), '-device',
                f'ide-hd,drive=fixture,bus=ide.{slot},physical_block_size={physical_bytes},logical_block_size=512,werror=stop']
    lab.drive = drive
    outcome = []
    def boot():
        try: outcome.append(lab.boot('Mount', 'whpx', directory))
        except Exception as error: outcome.append(str(error))
    worker = threading.Thread(target=boot)
    images.guest_launch()
    worker.start()
    deadline = time.monotonic() + 600
    paused = None
    try:
        while worker.is_alive() and time.monotonic() < deadline:
            time.sleep(1)
            monitor = directory / 'monitor.json'
            if not monitor.exists(): continue
            try:
                state = json.loads(monitor.read_text())
                with lab.monitor(state['port']) as qmp:
                    status = qmp('query-status')
                    if status['status'] != 'io-error': continue
                    paused = {'status': status, 'block': qmp('query-block'), 'sector': sector}
                    (directory / 'checkpoint-stop.json').write_text(json.dumps(paused, indent=2))
                    qmp('quit')
                    break
            except (OSError, ValueError):
                continue
    finally:
        if worker.is_alive() and not paused:
            state = json.loads((directory / 'monitor.json').read_text())
            with lab.monitor(state['port']) as qmp: qmp('quit')
        worker.join(timeout=30)
        lab.drive = original_drive
    if not paused or worker.is_alive():
        raise RuntimeError(f'The guest did not reach the {case} virtual-disk write: {outcome}')
    capture = directory / 'active-journal.vhd'
    shutil.copyfile(directory / 'fixture.vhd', capture)
    with capture.open('rb') as disk:
        disk.seek(1024**2 + 1024 + 96)
        flags, = struct.unpack('<I', disk.read(4))
        disk.seek(1024**2 + layout['journal'][0] * layout['bytes'])
        jsb = disk.read(1024)
        sequence, start = struct.unpack_from('>II', jsb, 24)
        if case == 'checkpoint-root' and (not flags & 4 or not start):
            raise ValueError('The captured journal is empty or the ext4 recovery flag is clear')
        commits = []
        for home in layout['journal'][1:]:
            disk.seek(1024**2 + home * layout['bytes'])
            magic, kind, tid = struct.unpack('>III', disk.read(12))
            if magic == 0xc03b3998 and kind == 2 and tid == sequence: commits.append(home)
    if case.startswith('checkpoint-') and not commits:
        raise ValueError('The active journal has no commit for its current transaction')
    layout.update(sequence=sequence, start=start, commits=commits, expected='windows-created.bin',
                  case=case, target=target, needs_recovery=bool(flags & 4), physical_bytes=physical_bytes)
    package = json.loads((directory / 'package.json').read_text())
    layout['driver_sha256'] = package['Ext2Fsd.sys']
    (directory / 'active-layout.json').write_text(json.dumps(layout, indent=2))
    print(f'{case}: captured native transaction {sequence}, active start {start}, {len(commits)} matching commit blocks, before sector {sector} write.', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name', required=True)
    parser.add_argument('--fixture', type=Path, default=lab.BUILD / 'tests/ext4-native.vhd')
    parser.add_argument('--package-dir', type=Path)
    parser.add_argument('--physical-bytes', type=int, choices=(512, 4096), default=4096)
    parser.add_argument('--verify-linux', action='store_true', help='replay the capture on Linux and release its images')
    parser.add_argument('--keep-images', action='store_true', help='Retain all run-owned images, including failed runs')
    parser.add_argument('--case', choices=('mount-super','journal-start','ordered-data','descriptor','payload','commit',
                                         'checkpoint-inode','checkpoint-root'), default='checkpoint-root')
    options = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', options.run_name): parser.error('Use a lowercase lab run name')
    run(lab.LAB / 'active-journal-runs' / options.run_name, options.fixture, options.case, options.keep_images,
        package_dir=options.package_dir, physical_bytes=options.physical_bytes, verify_linux=options.verify_linux)
