"""Interrupt live Windows recovery of a Linux JBD2 journal and retry a cold guest."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import threading
import time

import qemu_lab as lab
import qemu_recovery_lab as recovery


def homes(crash, layout):
    data = crash.read_bytes()
    bs, journal = layout['bytes'], layout['journal']
    start = struct.unpack_from('>I', data, journal[0] * bs + 28)[0]
    seq = struct.unpack_from('>I', data, journal[0] * bs + 24)[0]
    features = struct.unpack_from('>I', data, journal[0] * bs + 40)[0]
    wide, v3, checksummed = bool(features & 2), bool(features & 16), bool(features & 24)
    tag_bytes = 16 if v3 else (12 if wide else 8) + (2 if checksummed else 0)
    result = []
    for i in range(start, len(journal)):
        block = data[journal[i]*bs:(journal[i]+1)*bs]
        magic, kind, tid = struct.unpack_from('>III', block)
        if magic != 0xc03b3998 or kind != 1 or (tid - seq) % 2**32 >= 2:
            continue
        at = 12
        while at + tag_bytes <= bs - (4 if checksummed else 0):
            low = struct.unpack_from('>I', block, at)[0]
            if v3:
                flags, high = struct.unpack_from('>II', block, at + 4)
            else:
                flags = struct.unpack_from('>H', block, at + 6)[0]
                high = struct.unpack_from('>I', block, at + 8)[0] if wide else 0
            result.append((high << 32) | low)
            at += tag_bytes
            if not flags & 2:
                at += 16
            if flags & 8:
                break
    return result


def status(vhd, layout):
    with vhd.open('rb') as f:
        f.seek(1024**2 + 1024 + 96)
        flags = struct.unpack('<I', f.read(4))[0]
        f.seek(1024**2 + layout['journal'][0] * layout['bytes'] + 24)
        seq, start = struct.unpack('>II', f.read(8))
    return {'needs_recovery': bool(flags & 4), 'journal_sequence':seq, 'journal_start':start}


def stop_on_fault(directory, rules, physical_sector=4096):
    original_drive = lab.drive
    def drive(path, fmt, id, slot, optical=False, boot=None):
        if id != 'fixture':
            return original_drive(path, fmt, id, slot, optical, boot)
        options = {'driver':'blkdebug','node-name':'fixture','config':str(rules),
                   'image':{'driver':'vpc','file':{'driver':'file','filename':str(path)}}}
        return ['-blockdev',json.dumps(options),'-device',f'ide-hd,drive=fixture,bus=ide.{slot},physical_block_size={physical_sector},logical_block_size=512,werror=stop']
    lab.drive = drive
    outcome = []
    def run():
        try:
            outcome.append(lab.boot('Mount', 'whpx', directory))
        except Exception as error:
            outcome.append(str(error))
    worker = threading.Thread(target=run)
    worker.start()
    stopped = None
    try:
        deadline = time.monotonic() + 600
        while worker.is_alive() and time.monotonic() < deadline:
            time.sleep(1)
            try:
                state = json.loads((directory/'monitor.json').read_text())
                with lab.monitor(state['port']) as qmp:
                    state_now = qmp('query-status')
                    if state_now['status'] != 'io-error':
                        continue
                    stopped = {'status':state_now,'blocks':qmp('query-block'),'statistics':qmp('query-blockstats')}
                    if not any(block.get('inserted',{}).get('node-name') == 'fixture' and
                               block.get('io-status') == 'failed' for block in stopped['blocks']):
                        raise RuntimeError('The paused device was not the injected recovery fixture')
                    qmp('quit')
                    break
            except (OSError, ValueError):
                continue
    finally:
        if worker.is_alive() and not stopped:
            state = json.loads((directory/'monitor.json').read_text())
            with lab.monitor(state['port']) as qmp:
                qmp('quit')
        worker.join(timeout=30)
        lab.drive = original_drive
    if not stopped or worker.is_alive():
        raise RuntimeError(f'Target replay write was not stopped: {outcome}')
    return stopped


def run(directory, case, retry_from=None, fresh_retry_os=False, capture=None, fixture=None, physical_sector=4096):
    directory.mkdir(parents=True,exist_ok=True)
    lock = directory/'runner.lock'
    with lock.open('x') as f:
        f.write(str(__import__('os').getpid()))
    try:
        stage = directory/'fault-stage.txt'
        capture = capture or lab.BUILD/'tests/linux-rename'
        layout = json.loads((capture/'layout.json').read_text())
        if not stage.exists():
            shutil.copyfile(lab.FIRMWARE,directory/'uefi-vars.fd')
            lab.prepare_disks(directory,fixture)
            if retry_from:
                evidence = json.loads((retry_from/'fault-evidence.json').read_text())
                if evidence['case'] != case or evidence['status']['status'] != 'io-error':
                    raise ValueError('The selected replay boundary has no matching live fault evidence')
                shutil.copyfile(retry_from/'interrupted.vhd',directory/'fixture.vhd')
                shutil.copyfile(retry_from/'interrupted.vhd',directory/'interrupted.vhd')
                evidence['retry_source'] = str(retry_from)
                (directory/'fault-evidence.json').write_text(json.dumps(evidence,indent=2))
            else:
                with (directory/'fixture.vhd').open('r+b') as out,(capture/'crash.raw').open('rb') as src:
                    out.seek(1024**2)
                    shutil.copyfileobj(src, out)
            # The first mount can be power-cut after driver install. The retry
            # uses the same signed package in the same disposable guest.
            script = recovery.lab.HERE/'Test-NativeRecovery.ps1'
            original = script.read_text()
            permitted = original.replace("    if (Get-Service Ext2Fsd -ErrorAction SilentlyContinue) { throw 'Recovery needs a fresh guest overlay.' }", "    if (!(Get-Service Ext2Fsd -ErrorAction SilentlyContinue)) {")
            permitted = permitted.replace("    $step = 'write'", """    }
    & bcdedit.exe /set '{current}' recoveryenabled No
    if ($LASTEXITCODE) { throw 'Could not disable automatic recovery in the disposable guest.' }
    & bcdedit.exe /set '{current}' bootstatuspolicy IgnoreAllFailures
    if ($LASTEXITCODE) { throw 'Could not set the disposable guest boot policy.' }
    $step = 'write'""")
            # Stage through a private payload to avoid changing other runners.
            stage_recovery(directory,permitted)
            stage.write_text('Mount' if retry_from else 'Fault')
        if stage.read_text() == 'Fault':
            ordered = homes(capture/'crash.raw',layout)
            target = {'first-home':ordered[0],'partial-home':ordered[4],
                      'journal-retire':layout['journal'][0],'clean-super':0}[case]
            sector = (1024**2 + target*layout['bytes'])//512
            rules = directory/'replay-error.conf'
            config = f'[inject-error]\nevent = "none"\niotype = "write"\nerrno = "5"\nsector = "{sector}"\nonce = "on"\n'
            if case == 'clean-super':
                # Each atomic unit is a separate device write. All home units
                # and the journal-super units precede clean-super publication.
                before_clean = (len(ordered) + 1) * (layout['bytes'] // physical_sector)
                config = ''
                for n in range(1,before_clean+1):
                    config += f'[set-state]\nevent = "pwritev"\nstate = "{n}"\nnew_state = "{n+1}"\n'
                config += f'[inject-error]\nevent = "pwritev"\nstate = "{before_clean+1}"\niotype = "write"\nerrno = "5"\nsector = "{sector}"\nonce = "on"\n'
            rules.write_text(config)
            evidence = stop_on_fault(directory,rules,physical_sector)
            snapshot = directory/'interrupted.vhd'
            shutil.copyfile(directory/'fixture.vhd',snapshot)
            evidence.update(case=case,sector=sector,replay_homes=ordered,disk=status(snapshot,layout))
            evidence['reported_logical_sector_bytes'] = 512
            evidence['reported_physical_sector_bytes'] = physical_sector
            if not evidence['disk']['needs_recovery']:
                raise ValueError('The fault missed the dirty recovery window')
            if bool(evidence['disk']['journal_start']) != (case != 'clean-super'):
                raise ValueError('The journal state does not match the selected recovery boundary')
            with snapshot.open('rb') as disk:
                disk.seek(1024**2)
                now=disk.read(64*1024**2)
            before=(capture/'crash.raw').read_bytes()
            evidence['changed_home_blocks']=[i for i in range(len(now)//4096) if now[i*4096:(i+1)*4096]!=before[i*4096:(i+1)*4096]]
            if fresh_retry_os:
                # Preserve the interrupted system disk. A fresh clone of the
                # installed OS proves recovery needs only the ext4 volume.
                system = directory / 'driver-test.qcow2'
                saved = directory / 'interrupted-os.qcow2'
                if saved.exists() or system.resolve().parent != directory.resolve():
                    raise ValueError('Unexpected recovery OS overlay paths')
                system.rename(saved)
                evidence['cold_retry'] = 'fresh Windows system overlay, same signed package and interrupted ext4 disk'
            (directory/'fault-evidence.json').write_text(json.dumps(evidence,indent=2))
            stage.write_text('Mount')
            print(f'{case}: actual QEMU io-error, guest power cut, disk state {evidence["disk"]}',flush=True)
        if stage.read_text() == 'Mount':
            lab.boot('Mount','whpx',directory)
            stage.write_text('Restore')
        if stage.read_text() == 'Restore':
            lab.boot('Restore','whpx',directory)
            stage.write_text('Complete')
        print(f'{case}: native cold retry, append and clean dismount passed. {directory/"fixture.vhd"}',flush=True)
    finally:
        lock.unlink()


def stage_recovery(directory, script):
    import os
    import subprocess
    import tempfile
    import hashlib
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        payload = Path(tmp) / 'Ext4Lab'
        payload.mkdir()
        shutil.copytree(lab.VM/'package',payload/'package',ignore=shutil.ignore_patterns('*.pdb'))
        (directory/'package.json').write_text(json.dumps({name:hashlib.sha256((payload/'package'/name).read_bytes()).hexdigest()
            for name in ('Ext2Fsd.sys','ext4ctl.exe','Ext2Fsd.inf')},indent=2))
        for source in (lab.VM/'python.zip',lab.VM/'guest-signing.cer',lab.HERE/'Start-GuestTest.ps1',lab.HERE.parent/'native_recovery.py'):
            shutil.copyfile(source,payload/source.name)
        (payload/'Test-MountedVolume.ps1').write_text(script)
        iso = Path(tmp) / 'updated.iso'
        env = os.environ.copy()
        env['PSModulePath'] = str(lab.PS.parent / 'Modules')
        subprocess.run([lab.PS,'-NoProfile','-ExecutionPolicy','Bypass','-File',lab.HERE/'New-AnswerMedia.ps1','-Destination',iso,'-Payload',payload,'-CredentialFile',lab.ANSWER.with_suffix('.clixml')],check=True,env=env)
        iso.replace(directory/'updated.iso')


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run-name',required=True)
    p.add_argument('--case',required=True,choices=('first-home','partial-home','journal-retire','clean-super'))
    p.add_argument('--retry-from',type=Path,help='cold-recover an already captured live interruption using a fresh guest/package')
    p.add_argument('--fresh-retry-os',action='store_true',help='preserve the interrupted Windows OS overlay and recover the same ext4 disk with a fresh OS clone')
    p.add_argument('--fixture',type=Path,help='explicit Linux-created fixture VHD, copied privately')
    p.add_argument('--capture',type=Path,help='genuine Linux crash capture directory with crash.raw and layout.json')
    p.add_argument('--physical-sector',type=int,choices=(512,4096),default=4096)
    a=p.parse_args()
    if not __import__('re').fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', a.run_name):
        p.error('Use a lowercase lab name')
    original_drive = lab.drive
    def selected_geometry(path, fmt, id, slot, optical=False, boot=None):
        args = original_drive(path,fmt,id,slot,optical,boot)
        if id == 'fixture':
            args[-1] = args[-1].replace('physical_block_size=4096',f'physical_block_size={a.physical_sector}')
        return args
    lab.drive = selected_geometry
    try:
        run(lab.LAB/'recovery-fault-runs'/a.run_name,a.case,a.retry_from,a.fresh_retry_os,a.capture,a.fixture,a.physical_sector)
    finally:
        lab.drive = original_drive
