"""Linux legacy-GDT fixtures and isolated production mutation/checksum checks.

Run the default check on Windows with WSL e2fsprogs available. Its temporary
images stay under build and are deleted on every exit. No devices or VM.
"""
import argparse
from contextlib import nullcontext
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT/'build/gdt-check'
PROFILES = ('legacy32', 'converted64')
SIZE = 32*1024**2


def command(*args, accepted=(0,)):
    result = subprocess.run([str(x) for x in args], capture_output=True, text=True)
    if result.returncode not in accepted:
        raise RuntimeError(f'{args}: {result.stdout}\n{result.stderr}')
    return result.stdout + result.stderr


def linux_run(directory, verify=False):
    directory = directory.resolve()
    if (ROOT/'build').resolve() not in directory.parents:
        raise ValueError('Only a private run strictly under checkout/build is accepted')
    reports = []
    for label in PROFILES:
        image = directory/f'{label}.raw'
        if verify:
            fsck = command('e2fsck','-fn',image)
            created = command('debugfs','-R','stat /windows-created.txt',image)
            folder = command('debugfs','-R','stat /windows-directory',image)
            truncated = command('debugfs','-R','stat /seed-data.bin',image)
            if 'Type: regular' not in created or 'Type: directory' not in folder or not re.search(r'Size:\s+0\b',truncated):
                raise ValueError('Native mutation namespace or freed file size did not persist')
            cut=directory/f'{label}-cut.raw'
            before=command('debugfs','-R','stat /windows-recovered.txt',cut)
            if 'Inode:' in before: raise ValueError('Interrupted checkpoint already exposed the created name')
            with cut.open('rb') as stream:
                stream.seek(1024+96); recover=struct.unpack('<I',stream.read(4))[0]&4
                address=command('debugfs','-R','bmap <8> 0',cut)
                home=int(address.splitlines()[0])
                stream.seek(home*4096+28); journal_start=struct.unpack('>I',stream.read(4))[0]
            if not recover or not journal_start: raise ValueError('Replay case has no active committed journal')
            replay=command('e2fsck','-E','journal_only','-p',cut,accepted=(0,1))
            replay_check=command('e2fsck','-fn',cut)
            recovered=command('debugfs','-R','stat /windows-recovered.txt',cut)
            if 'Type: regular' not in recovered: raise ValueError('Stock recovery did not restore the Windows creation')
            reports.append(dict(profile=label, e2fsck=fsck, created=created, directory=folder, truncated=truncated,
                active_journal_start=journal_start, recovered=recovered, journal_replay=replay, replay_e2fsck=replay_check))
            continue
        if image.exists(): raise FileExistsError(image)
        with image.open('xb') as stream: stream.truncate(SIZE)
        features = ('64bit,metadata_csum,^metadata_csum_seed,^orphan_file' if label=='converted64' else
            '^64bit,^metadata_csum,^metadata_csum_seed,uninit_bg,^orphan_file')
        command('mke2fs','-q','-F','-t','ext4','-b','4096','-I','256','-g','1024','-N','2048',
            '-E','lazy_itable_init=1','-O',features,image)
        data = directory/'seed.txt'; data.write_bytes(b'legacy descriptor test\n'*570)
        command('debugfs','-w','-R',f'write "{data}" /seed-data.bin',image)
        if label=='converted64': command('tune2fs','-O','^metadata_csum',image)
        command('e2fsck','-fp',image,accepted=(0,1))
        fsck = command('e2fsck','-fn',image)
        raw = image.read_bytes(); sb = raw[1024:2048]
        info = command('debugfs','-R','stat /seed-data.bin',image)
        number = int(re.search(r'Inode:\s+(\d+)',info)[1])
        record = dict(profile=label, inode=number, masks=list(struct.unpack_from('<III',sb,92)),
            before_sha256=hashlib.sha256(raw).hexdigest(), e2fsck=fsck)
        if not record['masks'][2]&0x10 or record['masks'][2]&0x400:
            raise ValueError('Expected standard legacy descriptor checksums without metadata_csum')
        (directory/f'{label}.json').write_text(json.dumps(record))
    if verify: (directory/'linux-results.json').write_text(json.dumps(reports,indent=2))


def crc16(data, value=0xffff):
    for byte in data:
        value ^= byte
        for _ in range(8): value = (value>>1) ^ (0xa001 if value&1 else 0)
    return value


def crc32c(data):
    value=0xffffffff
    for byte in data:
        value ^= byte
        for _ in range(8): value=(value>>1)^(0x82f63b78 if value&1 else 0)
    return value


def descriptors(blob):
    sb = blob[1024:2048]
    blocks, first, per = [struct.unpack_from('<I',sb,x)[0] for x in (4,20,32)]
    size = struct.unpack_from('<H',sb,254)[0] if struct.unpack_from('<I',sb,96)[0]&0x80 else 32
    groups = (blocks-first+per-1)//per
    return sb,size,[((first+1)*4096+i*size, blob[(first+1)*4096+i*size:(first+1)*4096+(i+1)*size]) for i in range(groups)]


def wsl_path(path):
    value = str(path.resolve()).replace('\\','/')
    return '/mnt/'+value[0].lower()+value[2:]


def check(directory=None):
    from build_gdt_host import build_host
    OUT.mkdir(parents=True,exist_ok=True)
    if directory is None:
        build_host()
        # A separate worker owns native calls. Even a fatal adapter/DLL failure
        # returns to this image owner, whose finally removes all run media.
        with tempfile.TemporaryDirectory(prefix='run-',dir=OUT) as temporary:
            run=Path(temporary)
            def linux(mode):
                command('wsl.exe','-d','Ubuntu','-u','root','--','python3',wsl_path(Path(__file__)),mode,wsl_path(run))
            linux('linux-prepare')
            command(sys.executable,Path(__file__),'host-check',run)
            linux('linux-verify')
            report=json.loads((run/'host-results.json').read_text())
            oracle=json.loads((run/'linux-results.json').read_text())
            result=dict(profiles=report,linux_oracle=oracle,images_retained=False,
                scope='production namespace create + block allocation/free + metadata/JBD2, memory-only lower I/O adapter')
            (OUT/'results.json').write_text(json.dumps(result,indent=2))
        print(json.dumps({row['profile']:dict(descriptor_bytes=row['descriptor_bytes'],groups=row['groups'],
            negative_controls=row['negative_controls'],uninitialized_groups_preserved=row['uninitialized_groups_preserved']) for row in report},indent=2))
        return
    dll = C.CDLL(str(OUT/'host/gdt-check.dll'))
    u32,ptr = C.c_uint32,C.c_void_p
    dll.TestIndexedCreate.restype=u32
    dll.TestIndexedCreate.argtypes=[ptr,C.c_uint64,u32,ptr,u32,u32,ptr]
    dll.TestGdtChecksum.restype=C.c_ubyte
    dll.TestGdtChecksum.argtypes=[ptr,ptr,u32,C.c_ubyte]
    dll.TestGdtDescriptors.restype=C.c_ubyte
    dll.TestGdtDescriptors.argtypes=[ptr,C.c_uint64]
    dll.Ext2CheckMount.restype=u32
    dll.Ext2CheckMount.argtypes=[ptr,u32,C.c_int64,ptr]
    report=[]
    with nullcontext(directory):
        for label in PROFILES:
            path=directory/f'{label}.raw'; original=bytearray(path.read_bytes())
            fixture=json.loads((directory/f'{label}.json').read_text())
            sb,desc_size,rows=descriptors(original)
            def policy(superblock):
                geometry=(u32*5)(); status=dll.Ext2CheckMount(C.create_string_buffer(bytes(superblock)),512,len(original),geometry)
                return status,geometry[4]
            if policy(sb)!=(0,0): raise ValueError(f'{label} legacy profile not admitted')
            def valid(blob): return bool(dll.TestGdtDescriptors((C.c_ubyte*len(blob)).from_buffer(blob),len(blob)))
            if not valid(original):
                diagnostic=dict(profile=label,superblock_hex=sb.hex(),descriptors=[dict(group=i,hex=desc.hex(),
                    crc=dll.TestGdtChecksum(C.create_string_buffer(bytes(sb)),C.create_string_buffer(bytes(desc)),i,False))
                    for i,(_,desc) in enumerate(rows)])
                (OUT/'failure.json').write_text(json.dumps(diagnostic,indent=2))
                raise ValueError(f'Valid Linux descriptors refused: {label}; see build/gdt-check/failure.json')
            def checksum(superblock,desc,group,write=False):
                block=C.create_string_buffer(bytes(desc))
                good=dll.TestGdtChecksum(C.create_string_buffer(bytes(superblock)),block,group,write)
                return bool(good),block.raw[:len(desc)]
            for group,(_,desc) in enumerate(rows):
                expected=crc16(desc[:30]+desc[32:],crc16(struct.pack('<I',group),crc16(sb[104:120])))
                if expected!=struct.unpack_from('<H',desc,30)[0] or not checksum(sb,desc,group)[0]:
                    raise ValueError('CRC16 differs from Linux descriptor')
                changed=bytearray(desc); changed[12]^=1
                if checksum(sb,changed,group)[0]: raise ValueError('Changed descriptor CRC was accepted')
                good,fixed=checksum(sb,changed,group,True)
                expected=crc16(fixed[:30]+fixed[32:],crc16(struct.pack('<I',group),crc16(sb[104:120])))
                if not good or struct.unpack_from('<H',fixed,30)[0]!=expected: raise ValueError('CRC16 setter mismatch')
            for mask,offset in ((0x400,100),(0x2000,96),(0x80000000,100)):
                bad=bytearray(sb); struct.pack_into('<I',bad,offset,struct.unpack_from('<I',bad,offset)[0]|mask)
                if mask==0x400:
                    bad[373]=1; struct.pack_into('<I',bad,1020,crc32c(bad[:1020]))
                status,readonly=policy(bad)
                if status or not readonly: raise ValueError('Invalid feature combination did not retain RO coverage')
            dirty=bytearray(sb); struct.pack_into('<I',dirty,96,struct.unpack_from('<I',dirty,96)[0]|4)
            if not policy(dirty)[0]: raise ValueError('Unrecovered journal bypassed the existing clean mount gate')
            if desc_size==64:
                larger=bytearray(sb); struct.pack_into('<H',larger,254,128)
                if policy(larger)!=(0,1): raise ValueError('Untested legacy descriptor size was writable')
            def mutate(blob,mode=0,number=2,name='windows-created.txt'):
                metrics=(u32*16)(); encoded=name.encode('utf-16-le')
                status=dll.TestIndexedCreate((C.c_ubyte*len(blob)).from_buffer(blob),len(blob),number,
                    C.create_string_buffer(encoded),len(encoded),mode,metrics)
                return status,list(metrics)
            controls=[]
            bad=bytearray(original); bad[rows[0][0]+30]^=1
            if valid(bad): raise ValueError('Corrupt GDT passed descriptor admission')
            saved=bytes(bad); status,metrics=mutate(bad)
            if status!=0xc0000032 or metrics[2] or bad!=saved: raise ValueError('Corrupt GD mutation did not refuse unchanged')
            controls.append('corrupt_descriptor_crc')
            bad=bytearray(original); offset,desc=rows[0]; changed=bytearray(desc)
            struct.pack_into('<H',changed,28,65535); _,fixed=checksum(sb,changed,0,True); bad[offset:offset+desc_size]=fixed
            if valid(bad): raise ValueError('Checksum-valid invalid inode-table count accepted')
            controls.append('invalid_itable_unused')
            bad=bytearray(original); bitmap=struct.unpack_from('<I',rows[0][1],4)[0]
            bad[bitmap*4096+2]^=0x80
            saved=bytes(bad); status,metrics=mutate(bad)
            if status!=0xc0000032 or metrics[2] or bad!=saved: raise ValueError('Inode bitmap/count mismatch committed')
            controls.append('inode_bitmap_population')
            # Every candidate group flagged uninitialized: never initialize or
            # reinterpret those bitmap bytes as free space in Windows.
            bad=bytearray(original)
            for group,(offset,desc) in enumerate(rows):
                changed=bytearray(desc); struct.pack_into('<H',changed,18,struct.unpack_from('<H',changed,18)[0]|3)
                _,fixed=checksum(sb,changed,group,True); bad[offset:offset+desc_size]=fixed
            saved=bytes(bad); status,metrics=mutate(bad)
            if status!=0xc000007f or metrics[2] or bad!=saved: raise ValueError('Uninitialized groups were changed')
            controls.append('all_uninitialized_refused')
            changed=bytearray(original)
            cut=bytearray(original); status,metrics=mutate(cut,3,2,'windows-recovered.txt')
            if status!=0xc0000185 or metrics[2]!=1:
                raise ValueError(f'Checkpoint-stop adapter did not capture a committed transaction: {status:08x} {metrics}')
            (directory/f'{label}-cut.raw').write_bytes(cut)
            operations=[]
            for mode,number,name in ((0,2,'windows-created.txt'),(1,2,'windows-directory'),(2,fixture['inode'],'')):
                status,metrics=mutate(changed,mode,number,name)
                if status or metrics[2]!=1: raise ValueError(f'Native mutation failed {label} {mode} {status:08x} {metrics}')
                if not valid(changed): raise ValueError('Committed descriptor checksum/counters invalid')
                operations.append(dict(operation=mode,metrics=metrics))
            after_sb,_,after_rows=descriptors(changed)
            untouched=[i for i,((_,old),(_,new)) in enumerate(zip(rows,after_rows)) if old==new]
            uninitialized=[i for i,(_,desc) in enumerate(rows) if struct.unpack_from('<H',desc,18)[0]&3]
            if not uninitialized or not set(uninitialized)<=set(untouched): raise ValueError('Uninitialized descriptor changed')
            table_bytes=struct.unpack_from('<I',sb,40)[0]*struct.unpack_from('<H',sb,88)[0]
            for group in uninitialized:
                desc=rows[group][1]
                for slot,length in ((0,4096),(4,4096),(8,table_bytes)):
                    start=struct.unpack_from('<I',desc,slot)[0]*4096
                    if changed[start:start+length]!=original[start:start+length]:
                        raise ValueError('Skipped group bitmap or inode table changed')
            path.write_bytes(changed)
            report.append(dict(**fixture, descriptor_bytes=desc_size, groups=len(rows),
                negative_controls=controls, operations=operations, untouched_groups=untouched,
                feature_combinations_kept_readonly=3, dirty_initial_mount_refused=True,
                active_journal_checkpoint_stop=True,
                uninitialized_groups_preserved=uninitialized, after_sha256=hashlib.sha256(changed).hexdigest()))
        (directory/'host-results.json').write_text(json.dumps(report,indent=2))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',nargs='?',default='check',choices=('check','host-check','linux-prepare','linux-verify'))
    parser.add_argument('directory',type=Path,nargs='?')
    args=parser.parse_args()
    if args.mode=='check': check()
    elif args.mode=='host-check': check(args.directory)
    else: linux_run(args.directory,verify=args.mode=='linux-verify')
