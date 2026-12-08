"""Verify native application error acknowledgements against independent Linux recovery."""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from check_write_trace import run as checked_command


def verify(folder):
    report = json.loads((folder / 'application-report.json').read_text())
    steps = {row['operation']: row for row in report['steps']}
    if report['expected_fault'] not in ('write', 'commit-write', 'journal-flush'):
        raise ValueError('Unrecognized application error case')
    if (not steps['initial_flush']['success'] or steps['write']['success'] or
        not steps['write']['error'] or steps['write']['bytes'] or steps['write_after_error']['bytes']):
        raise ValueError('Incorrect write acknowledgement at the failed transaction')
    for name in ('application_flush','write_after_error','flush_after_error'):
        if steps[name]['success'] or not steps[name]['error']:
            raise ValueError('The driver acknowledged failed durability or admitted fenced work')
    expected = b'owner\n'
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp); raw = work / 'capture.raw'
        with (folder / 'failed-application.vhd').open('rb') as source, raw.open('xb') as destination:
            source.seek(1024**2)
            for block in range(64):
                data = source.read(1024**2)
                if len(data) != 1024**2: raise ValueError('Incomplete disposable ext4 volume')
                destination.write(data)
        journal = int(subprocess.check_output(['debugfs','-R','bmap <8> 0',raw],stderr=subprocess.DEVNULL).strip())
        with raw.open('rb') as disk:
            disk.seek(1024); sb = disk.read(1024)
            bs = 1024 << struct.unpack_from('<I',sb,24)[0]
            if not struct.unpack_from('<I',sb,96)[0] & 4:
                raise ValueError('The failed volume was incorrectly marked clean')
            disk.seek(journal * bs + 24); sequence, start = struct.unpack('>II',disk.read(8))
        reference = work / 'reference.raw'; shutil.copyfile(raw,reference)
        replay = subprocess.run(['e2fsck','-p','-E','journal_only',reference],capture_output=True)
        if replay.returncode not in (0,1): raise RuntimeError(replay.stdout + replay.stderr)
        actual = subprocess.check_output(['debugfs','-R','cat /private/owner.txt',reference],stderr=subprocess.DEVNULL)
        if actual != expected: raise ValueError('e2fsprogs recovered a different acknowledged state')
        checked_command(['e2fsck', '-fn', reference])
        kernel = work / 'kernel.raw'; shutil.copyfile(raw,kernel)
        root = work / 'root'; root.mkdir()
        subprocess.run(['mount','-t','ext4','-o','loop,rw,nodev,nosuid,noexec',kernel,root],check=True)
        try:
            if (root / 'private/owner.txt').read_bytes() != expected:
                raise ValueError('Linux kernel recovered a different acknowledged state')
            with (root / 'linux-after-application-fault').open('xb') as file:
                file.write(b'Linux wrote after the failed native durability call\n'); file.flush(); os.fsync(file.fileno())
        finally: subprocess.run(['umount',root],check=True)
        checked_command(['e2fsck', '-fn', kernel])
    report.update(journal_sequence=sequence,journal_start=start,linux_owner_bytes=len(expected),
                  linux_kernel='passed',e2fsprogs_replay='passed',readonly_e2fsck='passed')
    (folder / 'linux-application-oracle.json').write_text(json.dumps(report,indent=2))
    print(f"{report['expected_fault']} EIO: native application error propagation and fencing passed; "
          f"Linux kernel/e2fsprogs recovered {len(expected)} acknowledged bytes and passed e2fsck -fn.")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('capture',type=Path)
    verify(parser.parse_args().capture)
