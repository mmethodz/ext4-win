"""Explicitly disable metadata checksums on a disposable fixture COPY only.

The original is never opened for writing. Restoring it reverses the experiment,
including discarding any changes made to the converted copy. This does not claim
that reenabling a feature bit reverses a conversion or preserves later writes.
"""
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


def digest(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()


def check(source, output, explicit):
    if not explicit or os.name=='nt':
        raise ValueError('Run under Linux with --disable-metadata-checksum-on-copy')
    if source.is_symlink() or not stat.S_ISREG(source.stat().st_mode) or source.stat().st_size!=64*1024**2:
        raise ValueError('Only a regular 64MiB test partition image is accepted')
    marker=subprocess.check_output(['debugfs','-R','cat /ext4-win-fixture',source],stderr=subprocess.DEVNULL)
    if marker!=b'ext4-win-test-v1\n':raise ValueError('This workflow accepts only the known disposable fixture')
    with source.open('rb') as f:
        f.seek(1024+100);ro=struct.unpack('<I',f.read(4))[0]
    if not ro&0x400:raise ValueError('Source must have metadata_csum enabled')
    output.mkdir(parents=True,exist_ok=False)
    original=digest(source)
    copied=output/'converted.raw';shutil.copyfile(source,copied)
    transcript=[]
    def run(*command, strict=False, accepted=(0,)):
        result=subprocess.run(command,capture_output=True,text=True)
        transcript.append({'command':list(map(str,command)),'exit_code':result.returncode,
                           'output':result.stdout+result.stderr})
        if result.returncode not in accepted or strict and any(x in result.stdout+result.stderr for x in ('Fix?','WARNING')):
            raise ValueError(result.stdout+result.stderr)
    run('e2fsck','-fn',copied,strict=True)
    run('tune2fs','-O','^metadata_csum_seed,^metadata_csum,^uninit_bg',copied)
    # tune2fs may require e2fsck to finish the explicitly selected conversion.
    run('e2fsck','-fy',copied,accepted=(0,1))
    run('e2fsck','-fn',copied,strict=True)
    with copied.open('rb') as f:
        f.seek(1024+96);inc,ro=struct.unpack('<II',f.read(8))
    if ro&0x410 or inc&0x2000:raise ValueError('Checksum conversion left enabled checksum feature flags')
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        run('mount','-t','ext4','-o','loop,rw,noexec,nodev,nosuid',copied,root)
        try:
            if (root/'ext4-win-fixture').read_bytes()!=marker or (root/'private/owner.txt').read_bytes()!=b'owner\n':
                raise ValueError('Conversion changed fixture contents')
            pattern=bytes(range(256))*32768
            if (root/'payload.bin').read_bytes()!=pattern or not os.path.samefile(root/'payload.bin',root/'alias.bin'):
                raise ValueError('Conversion changed payload bytes or hard-link identity')
            info=(root/'private/owner.txt').stat()
            if (info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode))!=(1000,1000,0o600):
                raise ValueError('Conversion changed Linux ownership or mode')
            with (root/'linux-after-explicit-copy-conversion').open('xb') as f:
                f.write(b'explicit copy-only conversion\n');f.flush();os.fsync(f.fileno())
        finally:run('umount',root)
    run('e2fsck','-fn',copied,strict=True)
    restored=output/'restored.raw';shutil.copyfile(source,restored)
    if digest(source)!=original or digest(restored)!=original:raise ValueError('Original was changed or restored copy differs')
    run('e2fsck','-fn',restored,strict=True)
    evidence={'source':str(source),'source_sha256_before_and_after':original,
        'converted_copy':str(copied),'converted_sha256':digest(copied),
        'restored_copy':str(restored),'restored_sha256':digest(restored),
        'source_opened_for_writing':False,'explicit_checksum_disable':True,
        'feature_incompat_after':inc,'feature_ro_compat_after':ro,
        'linux_contents_uid_gid_mode_hard_link_preserved':True,'linux_write_fsync_unmount':True,
        'strict_e2fsck':True,'reversal':'Restore the untouched original copy; changes made after conversion are discarded.',
        'transcript':transcript}
    (output/'result.json').write_text(json.dumps(evidence,indent=2)+'\n')
    print('Explicit conversion on a copy passed Linux checks; original and restored copy are byte-identical.')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('source',type=Path);p.add_argument('output',type=Path)
    p.add_argument('--disable-metadata-checksum-on-copy',action='store_true')
    a=p.parse_args();check(a.source,a.output,a.disable_metadata_checksum_on_copy)
