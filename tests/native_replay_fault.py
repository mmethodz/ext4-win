"""Independently replay live Windows recovery cuts with stock Linux."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from native_recovery import verify, linux


def partition(vhd, raw):
    with vhd.open('rb') as src,raw.open('xb') as out:
        src.seek(1024**2)
        for i in range(64):
            b=src.read(1024**2)
            if len(b)!=1024**2:raise ValueError('Incomplete disposable fixture')
            out.write(b)


def check(directory,layout):
    evidence=json.loads((directory/'fault-evidence.json').read_text())
    actual_volatile_cut = (evidence.get('power_cut',{}).get('volatile_backend') is True and
                          evidence.get('backend',{}).get('targeted_request_completed') is False)
    if evidence['status']['status']!='io-error' and not actual_volatile_cut:
        raise ValueError('No live fault evidence')
    with tempfile.TemporaryDirectory() as tmp:
        tmp=Path(tmp);reference=tmp/'reference.raw';native=tmp/'native.raw';kernel=tmp/'kernel.raw';root=tmp/'mnt'
        partition(directory/'interrupted.vhd',reference)
        partition(directory/'fixture.vhd',native)
        shutil.copyfile(reference,kernel)
        result=subprocess.run(['e2fsck','-p','-E','journal_only',reference],capture_output=True,text=True)
        if result.returncode not in (0,1):raise ValueError(result.stdout+result.stderr)
        imap=subprocess.check_output(['debugfs','-R','imap /private/owner.txt',reference],stderr=subprocess.DEVNULL)
        match=re.search(rb'located at block (\d+), offset',imap)
        if not match:raise ValueError('Could not locate appended inode')
        data=subprocess.check_output(['debugfs','-R','blocks /private/owner.txt',reference],stderr=subprocess.DEVNULL)
        skip=set(layout['journal'])|{1024//layout['bytes'],int(match[1]),*[int(x) for x in data.split()]}
        count=0
        with reference.open('rb') as a,native.open('rb') as b:
            for i in range(64*1024**2//layout['bytes']):
                x,y=a.read(layout['bytes']),b.read(layout['bytes'])
                if i not in skip:
                    if x!=y:raise ValueError(f'Native cold retry changed recovered block {i}')
                    count+=1
        root.mkdir()
        subprocess.run(['mount','-t','ext4','-o','loop,rw,noexec,nodev,nosuid',kernel,root],check=True)
        try:
            verify(root,False)
            with (root/'linux-after-interrupted-windows-replay').open('xb') as f:
                f.write(b'Linux replayed the interrupted Windows recovery\n');f.flush();os.fsync(f.fileno())
        finally:subprocess.run(['umount',root],check=True)
        check=subprocess.run(['e2fsck','-fn',kernel],capture_output=True,text=True)
        if check.returncode or 'Fix?' in check.stdout+check.stderr:raise ValueError(check.stdout+check.stderr)
        print(f'{evidence["case"]}: {count} home blocks matched independent replay; stock Linux mounted the interrupted recovery, verified its rename, wrote and unmounted cleanly.')
    linux(directory/'fixture.vhd')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('directory',type=Path);p.add_argument('--layout',type=Path,default=Path('build/tests/linux-rename/layout.json'));a=p.parse_args();check(a.directory,json.loads(a.layout.read_text()))
