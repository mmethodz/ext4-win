"""Recover old USB media and independently verify replacement-media isolation."""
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
import uuid

from native_usb_surprise import ACK, REPLACEMENT_WRITE
from verify_mount_flush import command, CHECKS


def verify(folder):
    report = json.loads((folder / 'surprise-report.json').read_text())
    if not report.get('passed') or not report['old_needs_recovery']:
        raise ValueError('Missing successful open-handle surprise-removal evidence')
    guest = report['guest']
    steps = {step['operation']: step for step in guest['steps']}
    if not steps['acknowledged_write']['success'] or not steps['acknowledged_flush']['success']:
        raise ValueError('Old media had no acknowledged pre-removal write')
    for name in ('stale_write_on_replacement', 'stale_write_after_new_fsync'):
        if steps[name]['success'] or steps[name]['bytes'] or not steps[name]['error']:
            raise ValueError('A stale handle was not fenced')
    if steps['stale_flush_on_replacement']['success']:
        raise ValueError('A stale flush was incorrectly acknowledged')
    results = []
    for kind in ('old', 'replacement'):
        CHECKS.clear()
        expected_owner = ACK if kind == 'old' else b'replacement-owner\n'
        expected_uuid = report['identities']['OriginalUuid' if kind == 'old' else 'ReplacementUuid']
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            raw = work / 'capture.raw'
            with (folder / f'{kind}-capture.vhd').open('rb') as source, raw.open('xb') as destination:
                source.seek(1024**2)
                for block in range(64):
                    data = source.read(1024**2)
                    if len(data) != 1024**2:
                        raise ValueError('Incomplete private USB capture')
                    destination.write(data)
            raw_bytes = raw.read_bytes()
            if hashlib.sha256(raw_bytes).hexdigest() != report[f'{kind}_sha256']:
                raise ValueError('Captured media changed after the Windows measurement')
            if str(uuid.UUID(bytes=raw_bytes[1128:1144])) != expected_uuid:
                raise ValueError('Filesystem identity crossed media')
            reference = work / 'e2fsprogs.raw'
            shutil.copyfile(raw, reference)
            replay = subprocess.run(['e2fsck', '-p', '-E', 'journal_only', str(reference)], capture_output=True)
            CHECKS.append({'command': ['e2fsck', '-p', '-E', 'journal_only', str(reference)],
                           'exit_code': replay.returncode, 'stdout': replay.stdout.decode(errors='replace'),
                           'stderr': replay.stderr.decode(errors='replace')})
            if replay.returncode not in (0, 1):
                raise RuntimeError(replay.stdout + replay.stderr)
            if command(['debugfs', '-R', 'cat /private/owner.txt', str(reference)]).stdout != expected_owner:
                raise ValueError(f'{kind}: e2fsprogs recovered incorrect media contents')
            if kind == 'replacement':
                if command(['debugfs', '-R', 'cat /replacement-written.bin', str(reference)]).stdout != REPLACEMENT_WRITE:
                    raise ValueError('Replacement lost its own acknowledged write')
            command(['e2fsck', '-fn', str(reference)])
            kernel = work / 'kernel.raw'
            shutil.copyfile(raw, kernel)
            root = work / 'root'
            root.mkdir()
            command(['mount', '-t', 'ext4', '-o', 'loop,rw,nodev,nosuid,noexec', str(kernel), str(root)])
            try:
                if (root / 'private/owner.txt').read_bytes() != expected_owner:
                    raise ValueError(f'{kind}: Linux kernel read different media contents')
                owner = (root / 'private/owner.txt').stat()
                if (owner.st_uid, owner.st_gid, stat.S_IMODE(owner.st_mode)) != (1000, 1000, 0o600):
                    raise ValueError('Surprise removal changed POSIX identity or mode')
                if kind == 'replacement':
                    if (root / 'replacement-written.bin').read_bytes() != REPLACEMENT_WRITE:
                        raise ValueError('Replacement acknowledged data differs')
                    if (root / 'usb-media-id').read_bytes() != ('replacement ' + expected_uuid + '\n').encode():
                        raise ValueError('Replacement identity marker differs')
                elif (root / 'replacement-written.bin').exists() or (root / 'usb-media-id').exists():
                    raise ValueError('Replacement namespace leaked onto old media')
                expected_payload = hashlib.sha256(bytes(range(256)) * 32768).digest()
                if hashlib.sha256((root / 'payload.bin').read_bytes()).digest() != expected_payload or not os.path.samefile(root / 'payload.bin', root / 'alias.bin'):
                    raise ValueError('Unrelated payload or hard-link identity changed')
                with (root / 'linux-after-surprise').open('xb') as file:
                    file.write((kind + ' media accepted by Linux\n').encode())
                    file.flush()
                    os.fsync(file.fileno())
            finally:
                command(['umount', str(root)])
            command(['e2fsck', '-fn', str(kernel)])
        results.append({'media': kind, 'owner_bytes': len(expected_owner), 'ext4_uuid': expected_uuid,
                        'linux_kernel_mount_write_unmount': 'passed', 'e2fsprogs_replay': 'passed',
                        'strict_e2fsck': 'passed', 'commands': list(CHECKS)})
    result = {'driver_sha256': report['driver_sha256'], 'old_acknowledged_data_recovered': True,
              'replacement_isolation': True, 'linux_kernel': os.uname().release, 'results': results}
    (folder / 'linux-surprise-oracle.json').write_text(json.dumps(result, indent=2))
    print('Old acknowledged writes and replacement isolation verified by two independent Linux recovery paths per medium; four strict e2fsck checks passed.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    verify(parser.parse_args().capture)
