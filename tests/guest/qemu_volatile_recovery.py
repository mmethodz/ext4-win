"""Cut native 512n replay with a real volatile device-cache persistence model."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import threading
import time

import qemu_lab as lab
from qemu_replay_fault import homes, stage_recovery, status
from qemu_active_journal import inode_layout
from qemu_write_lab import stage_media
from volatile_nbd import VolatileDisk


def run(name, case, persist):
    directory = lab.LAB / 'recovery-fault-runs' / name
    directory.mkdir(parents=True, exist_ok=False)
    capture = lab.BUILD / 'tests/linux-rename-512n'
    windows = case == 'windows-checkpoint'
    shutil.copyfile(lab.FIRMWARE, directory / 'uefi-vars.fd')
    lab.prepare_disks(directory, lab.BUILD / 'tests/ext4-native-512n.vhd')
    if windows:
        layout = inode_layout(directory/'fixture.vhd')
        ordered = []
    else:
        layout = json.loads((capture / 'layout.json').read_text())
        with (directory/'fixture.vhd').open('r+b') as out, (capture/'crash.raw').open('rb') as source:
            out.seek(1024**2); shutil.copyfileobj(source, out)
        ordered = homes(capture/'crash.raw', layout)
    # Partial home: allow the first three sectors of the fifth replay block.
    # Clean SB: the second occurrence follows its earlier replay after-image;
    # stop before SB bytes512..1023, after its first sector was acknowledged.
    cut_offset = 1024**2 + (layout['root']*layout['bytes'] if windows else
        ordered[4]*layout['bytes']+3*512 if case=='partial-home' else 1536)
    backend = VolatileDisk(directory/'fixture.vhd',directory/'nbd-requests.jsonl',
        cut_offset=cut_offset,cut_occurrence=2 if case=='clean-super' else 1,persist=persist)
    if windows:
        stage_media(directory,dict(Full=False,Mapped=False,Aliases=False,PowerCut=False,Allocation=True))
    else:
        stage_recovery(directory,(lab.HERE/'Test-NativeRecovery.ps1').read_text())
    original = lab.drive
    def drive(path, fmt, id, slot, optical=False, boot=None):
        if id!='fixture':return original(path,fmt,id,slot,optical,boot)
        node={'driver':'nbd','node-name':'fixture','server':{'type':'inet','host':'127.0.0.1','port':str(backend.port)}}
        return ['-blockdev',json.dumps(node),'-device',f'ide-hd,drive=fixture,bus=ide.{slot},physical_block_size=512,logical_block_size=512']
    lab.drive = drive
    outcomes=[]
    def boot():
        try:outcomes.append(lab.boot('Mount','whpx',directory))
        except Exception as error:outcomes.append(str(error))
    worker=threading.Thread(target=boot);worker.start()
    cut=False
    try:
        deadline=time.monotonic()+600
        while worker.is_alive() and time.monotonic()<deadline:
            if not backend.cut.wait(1):
                if backend.error:raise RuntimeError(backend.error)
                continue
            monitor=json.loads((directory/'monitor.json').read_text())
            # The backend has already persisted the chosen sectors and frozen
            # this request, without acknowledging it. QMP stop drains pending
            # I/O and would deadlock here; terminate this identified private
            # guest directly, with no QEMU shutdown or extra flush requests.
            evidence={'status':{'status':'power-cut'},'case':case,
                'reported_logical_sector_bytes':512,'reported_physical_sector_bytes':512,
                'power_cut':{'volatile_backend':True,'mechanism':'held NBD request then host TerminateProcess; no QEMU shutdown flush',
                             'targeted_request_completed':False},
                'backend':backend.evidence,'terminated_private_guest_pid':monitor['pid']}
            os.kill(monitor['pid'],signal.SIGTERM)
            cut=True
            break
    finally:
        if worker.is_alive() and not cut:
            monitor=json.loads((directory/'monitor.json').read_text())
            os.kill(monitor['pid'],signal.SIGTERM)
        worker.join(timeout=30)
        backend.close()
        lab.drive=original
    if not cut or worker.is_alive():raise RuntimeError(f'No actual volatile persistence cut: {outcomes}')
    shutil.copyfile(directory/'fixture.vhd',directory/'interrupted.vhd')
    evidence['disk']=status(directory/'interrupted.vhd',layout)
    evidence['guest_outcomes']=outcomes
    evidence['cold_retry']='fresh Windows system overlay, same signed package and interrupted ext4 disk'
    (directory/'fault-evidence.json').write_text(json.dumps(evidence,indent=2))
    (directory/'driver-test.qcow2').rename(directory/'interrupted-os.qcow2')
    if windows:
        import struct
        shutil.copyfile(directory/'interrupted.vhd',directory/'active-journal.vhd')
        state=evidence['disk']
        with (directory/'interrupted.vhd').open('rb') as disk:
            commits=[]
            for block in layout['journal'][1:]:
                disk.seek(1024**2+block*layout['bytes'])
                if disk.read(12)==struct.pack('>III',0xc03b3998,2,state['journal_sequence']):commits.append(block)
        if not state['needs_recovery'] or not state['journal_start'] or not commits:
            raise RuntimeError('The Windows writer cut has no committed active transaction')
        package=json.loads((directory/'package.json').read_text())
        layout.update(sequence=state['journal_sequence'],start=state['journal_start'],commits=commits,
            expected='windows-created.bin',case='checkpoint-root',target=layout['root'],needs_recovery=True,
            driver_sha256=package['Ext2Fsd.sys'])
        (directory/'active-layout.json').write_text(json.dumps(layout,indent=2))
        (directory/'updated.iso').rename(directory/'initial-writer.iso')
        script=(lab.HERE/'Test-NativeRecovery.ps1').read_text().replace("$testArgs = @()","$testArgs = @('--windows-journal')")
        stage_recovery(directory,script)
        if json.loads((directory/'package.json').read_text())['Ext2Fsd.sys']!=package['Ext2Fsd.sys']:
            raise RuntimeError('Shared signed package changed during the test; do not combine this evidence')
    print(f'{case}: ACTUAL volatile cut, persisted {len(backend.evidence["persisted_sectors"])} cached sectors, discarded {len(backend.evidence["discarded_sectors"])}; disk {evidence["disk"]}',flush=True)
    def geometry(path,fmt,id,slot,optical=False,boot=None):
        args=original(path,fmt,id,slot,optical,boot)
        if id=='fixture':args[-1]=args[-1].replace('physical_block_size=4096','physical_block_size=512')
        return args
    lab.drive=geometry
    try:
        if not lab.boot('Mount','whpx',directory):raise RuntimeError('Native cold recovery did not complete')
        if not lab.boot('Restore','whpx',directory):raise RuntimeError('Second native cold verification did not complete')
    finally:lab.drive=original
    (directory/'fault-stage.txt').write_text('Complete')
    print(f'{case}: 512n native cold recovery, append/fsync, clean close and second cold verification passed.',flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run-name',required=True)
    p.add_argument('--case',choices=('partial-home','clean-super','windows-checkpoint'),required=True)
    p.add_argument('--persist',choices=('none','alternating','all'),default='alternating')
    a=p.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}',a.run_name):p.error('Choose a fresh lowercase run name')
    run(a.run_name,a.case,a.persist)
