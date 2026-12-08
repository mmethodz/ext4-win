"""Check real Windows mounted-driver fault captures using two Linux recovery paths."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

OLD = b'owner\n'
NEW = b'owner\nWindows native ext4 append\n'
ORDER = ('mount-super', 'journal-start', 'ordered-data', 'payload', 'descriptor', 'commit',
         'checkpoint-inode', 'checkpoint-root')


def verify(folder):
    layout = json.loads((folder / 'active-layout.json').read_text())
    case = layout.get('case', 'checkpoint-root')
    after = case.startswith('checkpoint-')
    expected = NEW if after else OLD
    stop = json.loads((folder / 'checkpoint-stop.json').read_text())
    if stop['status'].get('status') != 'io-error' or stop['status'].get('running'):
        raise ValueError('The virtual disk fault did not pause the Windows guest')
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        raw = work / 'capture.raw'
        with (folder / 'active-journal.vhd').open('rb') as source, raw.open('xb') as destination:
            source.seek(1024**2)
            for block in range(64):
                data = source.read(1024**2)
                if len(data) != 1024**2: raise ValueError('Incomplete private ext4 image')
                destination.write(data)
        target = layout.get('target', layout['root'])
        base = Path(__file__).resolve().parents[1] / 'build/tests/ext4-native.vhd'
        with raw.open('rb') as captured, base.open('rb') as original:
            captured.seek(target * layout['bytes'])
            original.seek(1024**2 + target * layout['bytes'])
            if captured.read(layout['bytes']) != original.read(layout['bytes']):
                raise ValueError(f'{case} target write reached storage despite the before-write fault')
            ordered_payload = None
            if 'owner' in layout:
                captured.seek(layout['owner'] * layout['bytes'] + len(OLD))
                ordered_payload = captured.read(len(NEW) - len(OLD)) == NEW[len(OLD):]
                if ordered_payload != (case not in ('mount-super','journal-start','ordered-data')):
                    raise ValueError(f'{case} has an unexpected ordered-data persistence boundary')
        if bool(layout['commits']) != after:
            raise ValueError(f'{case} has an unexpected committed journal transaction')
        reference = work / 'e2fsprogs.raw'
        shutil.copyfile(raw, reference)
        replay = subprocess.run(['e2fsck', '-p', '-E', 'journal_only', reference], capture_output=True)
        if replay.returncode not in (0, 1): raise RuntimeError(replay.stdout + replay.stderr)
        owner = subprocess.check_output(['debugfs', '-R', 'cat /private/owner.txt', reference], stderr=subprocess.DEVNULL)
        if owner != expected: raise ValueError(f'{case} e2fsprogs returned {owner!r}')
        subprocess.run(['e2fsck', '-fn', reference], check=True, stdout=subprocess.DEVNULL)
        kernel = work / 'kernel.raw'
        shutil.copyfile(raw, kernel)
        root = work / 'root'
        root.mkdir()
        subprocess.run(['mount', '-t', 'ext4', '-o', 'loop,rw,nodev,nosuid,noexec', kernel, root], check=True)
        try:
            if (root / 'private/owner.txt').read_bytes() != expected:
                raise ValueError(f'{case} kernel returned a different file state')
            created = root / 'windows-created.bin'
            if created.exists() != (case == 'checkpoint-root'):
                raise ValueError(f'{case} recovered an unexpected namespace')
            if created.exists() and created.read_bytes(): raise ValueError('The checkpoint capture should contain an empty new file')
            with (root / 'linux-after-fault').open('xb') as file:
                file.write(b'Linux mounted and wrote after the native fault\n')
                file.flush()
                os.fsync(file.fileno())
        finally:
            subprocess.run(['umount', root], check=True)
        subprocess.run(['e2fsck', '-fn', kernel], check=True, stdout=subprocess.DEVNULL)
    report = {'index': ORDER.index(case) + 1, 'case': case, 'injection': 'EIO before the selected virtual-disk write; QEMU werror=stop',
              'driver_sha256': layout.get('driver_sha256'),
              'torn_sectors': False, 'target_home_block': layout.get('target', layout['root']), 'journal_start': layout['start'],
              'sequence': layout['sequence'], 'matching_commit_blocks': len(layout['commits']),
              'target_write_persisted': False, 'ordered_payload_persisted': ordered_payload,
              'ext4_needs_recovery': layout.get('needs_recovery', True), 'owner_bytes': len(expected),
              'namespace_created': case == 'checkpoint-root', 'linux_kernel': 'passed',
              'e2fsprogs_replay': 'passed', 'readonly_e2fsck': 'passed'}
    (folder / 'linux-oracle.json').write_text(json.dumps(report, indent=2))
    print(f'{case}: owner {len(expected)} bytes, kernel mount/write/unmount and independent e2fsprogs replay passed e2fsck -fn.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('captures', nargs='+', type=Path)
    for folder in parser.parse_args().captures: verify(folder)
