"""Private host build of actual lab recovery/scanner/callback source bodies."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import uuid

from build_open_cache_host import body

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build


def compiled(output, identity):
    output.mkdir(parents=True, exist_ok=True)
    source = (build.SOURCE / 'ext3/recover.c').read_text()
    start = source.index('typedef struct {', source.index('#include "ext4tx.h"'))
    end = source.index('} EXT4_RECOVERY_CONTEXT;', start) + len('} EXT4_RECOVERY_CONTEXT;')
    (output / 'recovery_context.inc').write_text(source[start:end] + '\n')
    (output / 'recovery_callbacks.inc').write_text(''.join(body(source,
        rf'(?m)^static (?:VOID|BOOLEAN|int|NTSTATUS) {name}\(') for name in
        ('RecoverySort', 'RecoveryHome', 'RecoveryWriteHome', 'RecoveryWrite', 'RecoveryFlush', 'RecoveryFlushInt')))
    (output / 'recovery_recount.inc').write_text(body(source, r'(?m)^static NTSTATUS RecoveryRecount\('))
    generic = (build.SOURCE / 'ext3/generic.c').read_text()
    (output / 'free_counts.inc').write_text(''.join(body(generic, rf'(?m)^__u32 {name}\(')
        for name in ('ext4_free_blks_count', 'ext4_free_inodes_count')))
    sdk, vc = build.windows_sdk(), build.msvc()
    wdk = build.windows_wdk(sdk)
    compiler = vc / 'bin/Hostx64/x64'
    km = wdk / 'Include' / build.KIT / 'km'
    includes = [build.SOURCE / 'include', build.SOURCE / 'include/linux', km, km / 'crt',
                sdk / 'Include' / build.KIT / 'shared', vc / 'include', output]
    flags = ['/nologo', '/c', '/O2', '/Oi', '/Gy', '/Zl', '/GS-', '/W3', '/wd4996',
             '/D_AMD64_', '/DAMD64', '/D_WIN64', '/D_WIN32_WINNT=0x0A00',
             '/DNTDDI_VERSION=0x0A000008', '/D__KERNEL__', '/DUNICODE', '/D_UNICODE', '/DNDEBUG',
             '/DWINNT=1', '/DEXT4_LAB_512N_SUPER=1', '/DEXT4_LAB_512N_UUID={' +
             ','.join(f'0x{x:02x}' for x in uuid.UUID(str(identity)).bytes) + '}']
    sources = [ROOT / 'tests/lab_recovery_host.c', *[build.SOURCE / path for path in
               ('jbd2/recovery.c', 'jbd2/ordered.c', 'mountcheck.c', 'ext4/super_csum.c',
                'ext4/ext4_csum.c', 'ext4/inode_codec.c', 'ext4/lab_super.c')]]
    subprocess.run([compiler / 'cl.exe', *flags, *[f'/I{x}' for x in includes], *sources],
                   check=True, cwd=output)
    dll = output / 'lab-recovery.dll'
    um = sdk / 'Lib' / build.KIT / 'um/x64'
    subprocess.run([compiler / 'link.exe', '/nologo', '/dll', '/noentry', '/nodefaultlib', '/opt:ref',
                    f'/out:{dll}', '/export:TestLabRecover',
                    *[output / (x.stem + '.obj') for x in sources], um / 'ntdll.lib', um / 'kernel32.lib',
                    vc / 'lib/x64/vcruntime.lib', sdk / 'Lib' / build.KIT / 'ucrt/x64/ucrt.lib',
                    vc / 'lib/x64/libcmt.lib'], check=True, cwd=output)
    files = [*sources, build.SOURCE / 'ext3/recover.c', build.SOURCE / 'ext3/generic.c',
             ROOT / 'tests/recovery_host.c', ROOT / 'tests/build_lab_recovery_host.py']
    (output / 'source-manifest.json').write_text(json.dumps({
        str(x.relative_to(ROOT)): hashlib.sha256(x.read_bytes()).hexdigest() for x in files}, indent=2))
    return dll


if __name__ == '__main__':
    print(compiled(ROOT / 'build/research/lab-recovery-independent-v1/compiled',
                   '0c3f6db2-e520-4a63-8fbd-b036f08bd521'))
