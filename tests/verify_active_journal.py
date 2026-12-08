"""Validate the live Windows guest's uncheckpointed directory transaction on Linux."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tempfile

from journal_replay import crc32c


def names(block):
    result = []
    offset = 0
    while offset + 8 <= len(block):
        ino, length, size, kind = struct.unpack_from('<IHBB', block, offset)
        if length < 8 or length & 3 or offset + length > len(block) or size > length - 8:
            raise ValueError('Malformed ext4 directory record')
        if ino: result.append(block[offset + 8:offset + 8 + size].decode())
        offset += length
    return result


def verify(folder):
    layout = json.loads((folder / 'active-layout.json').read_text())
    bs, journal, root = layout['bytes'], layout['journal'], layout['root']
    vhd = folder / 'active-journal.vhd'
    if not stat.S_ISREG(vhd.stat().st_mode) or vhd.stat().st_size != 69632512:
        raise ValueError('Expected the generated disposable fixed VHD')
    with tempfile.TemporaryDirectory(dir=folder.resolve()) as temp:
        work = Path(temp)
        crash, reference, kernel = (work / f'{name}.raw' for name in ('crash', 'reference', 'kernel'))
        with vhd.open('rb') as source, crash.open('xb') as destination:
            source.seek(1024**2)
            for block in range(64):
                data = source.read(1024**2)
                if len(data) != 1024**2: raise ValueError('Incomplete ext4 fixture')
                destination.write(data)
        with crash.open('rb') as source:
            def at(home):
                source.seek(home * bs)
                return source.read(bs)
            def verify_primary(block):
                offset = 1024 % bs
                primary = block[offset:offset + 1024]
                if crc32c(primary[:1020]) != struct.unpack_from('<I', primary, 1020)[0]:
                    raise ValueError('Invalid primary ext4 checksum in the 512n capture')
                if hashlib.sha256(primary[512:]).hexdigest() != layout['primary_tail_sha256']:
                    raise ValueError('The 512n primary changed its frozen second sector')
            if 'primary_tail_sha256' in layout:
                verify_primary(at(1024 // bs))
            before = at(root)
            if layout['expected'] in names(before):
                raise ValueError('The directory entry was already checkpointed before capture')
            jsb = at(journal[0])
            sequence, start = struct.unpack_from('>II', jsb, 24)
            if not start or (sequence, start) != (layout['sequence'], layout['start']):
                raise ValueError('Expected the current active Windows transaction')
            features = struct.unpack_from('>I', jsb, 40)[0]
            wide, v3, checksummed = bool(features & 2), bool(features & 16), bool(features & 24)
            tag_bytes = 16 if v3 else (12 if wide else 8) + (2 if checksummed else 0)
            if checksummed:
                checked = bytearray(jsb[:1024]); checked[252:256] = bytes(4)
                if crc32c(checked) != struct.unpack_from('>I', jsb, 252)[0]:
                    raise ValueError('Invalid native journal superblock checksum')
            found = False
            cursor = start
            scanned = 0
            while True:
                scanned += 1
                if scanned >= len(journal): raise ValueError('The active transaction has no terminating commit')
                descriptor = at(journal[cursor])
                magic, kind, tid = struct.unpack_from('>III', descriptor)
                if (magic, tid) != (0xc03b3998, sequence): raise ValueError('Unexpected active log record')
                if kind == 2:
                    checked = bytearray(descriptor); checked[16:20] = bytes(4)
                    if checksummed and crc32c(jsb[48:64] + checked) != struct.unpack_from('>I', descriptor, 16)[0]:
                        raise ValueError('Invalid Windows commit checksum')
                    break
                if kind != 1: raise ValueError('Expected a descriptor or commit block')
                checked = bytearray(descriptor); checked[-4:] = bytes(4)
                if checksummed and crc32c(jsb[48:64] + checked) != struct.unpack_from('>I', descriptor, bs - 4)[0]:
                    raise ValueError('Invalid Windows descriptor checksum')
                cursor = cursor + 1 if cursor + 1 < len(journal) else 1
                offset = 12
                while True:
                    if offset + tag_bytes > bs - (4 if checksummed else 0):
                        raise ValueError('The native descriptor has no last-tag marker')
                    low, = struct.unpack_from('>I', descriptor, offset)
                    if v3:
                        flags, high, checksum = struct.unpack_from('>III', descriptor, offset + 4)
                    else:
                        checksum, flags = struct.unpack_from('>HH', descriptor, offset + 4)
                        high = struct.unpack_from('>I', descriptor, offset + 8)[0] if wide else 0
                    payload = at(journal[cursor])
                    actual = crc32c(jsb[48:64] + struct.pack('>I', sequence) + payload) if checksummed else 0
                    if checksummed and (actual if v3 else actual & 0xffff) != checksum:
                        raise ValueError('Invalid Windows tagged block checksum')
                    home = (high << 32) | low
                    if flags & 1: payload = bytes.fromhex('c03b3998') + payload[4:]
                    if home == 1024 // bs and 'primary_tail_sha256' in layout:
                        verify_primary(payload)
                    if home == root:
                        if layout['expected'] not in names(payload): raise ValueError('Missing journaled namespace entry')
                        found = True
                    cursor = cursor + 1 if cursor + 1 < len(journal) else 1
                    scanned += 1
                    offset += tag_bytes + (0 if flags & 2 else 16)
                    if flags & 8: break
            if not found: raise ValueError('No uncheckpointed root directory after-image in the committed transaction')
        shutil.copyfile(crash, reference)
        replay = subprocess.run(['e2fsck', '-p', '-E', 'journal_only', reference], capture_output=True)
        if replay.returncode not in (0, 1): raise RuntimeError(replay.stdout + replay.stderr)
        shutil.copyfile(crash, kernel)
        mount = work / 'mount'
        mount.mkdir()
        subprocess.run(['mount', '-t', 'ext4', '-o', 'loop,rw,nodev,nosuid,noexec', kernel, mount], check=True)
        try:
            created = mount / layout['expected']
            if not created.is_file() or created.read_bytes() != b'': raise ValueError('Linux did not recover the committed file creation')
            info = created.stat()
            if info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o644:
                raise ValueError('Linux recovered different ownership or mode')
            if (mount / 'private/owner.txt').read_bytes() != b'owner\nWindows native ext4 append\n':
                raise ValueError('Earlier acknowledged Windows data was damaged')
            with (mount / 'linux-after-native-active-replay').open('xb') as file:
                file.write(b'Linux recovered the native active journal\n')
                file.flush()
                os.fsync(file.fileno())
        finally:
            subprocess.run(['umount', mount], check=True)
        for image in (reference, kernel):
            subprocess.run(['e2fsck', '-fn', image], check=True, stdout=subprocess.DEVNULL)
        with reference.open('rb') as image:
            image.seek(root * bs)
            if layout['expected'] not in names(image.read(bs)):
                raise ValueError('e2fsprogs did not recover the same namespace')
        print(f'Windows transaction {sequence} had a valid commit and an uncheckpointed directory entry. '
              'Stock Linux and e2fsprogs independently replayed it, recovered the new empty file and its mode/owner, '
              'preserved acknowledged data, and passed e2fsck -fn.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    verify(parser.parse_args().capture)
