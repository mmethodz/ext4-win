"""Distinct UID/primary-GID and setgid inheritance through native create code.

This host adapter receives the mapped IDs at the production mutation API. It
does not impersonate a Windows token or replace live mounted-driver coverage.
All generated images are owned by the parent process and removed after Linux
verification, including native-worker failures.
"""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'build/create-ownership'
PROFILES=('metadata','metadata-seed')
SIZE=32*1024**2
UID,PRIMARY_GID,PARENT_GID=1000,100,2000
CASES=(('own-plain','new-file.txt',False,PRIMARY_GID,0o644),
       ('own-plain','new-directory',True,PRIMARY_GID,0o755),
       ('own-setgid','new-file.txt',False,PARENT_GID,0o644),
       ('own-setgid','new-directory',True,PARENT_GID,0o2755))


def command(*args,accepted=(0,)):
    result=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    if result.returncode not in accepted:
        raise RuntimeError(f'{args}: exit{result.returncode}\n{result.stdout}\n{result.stderr}')
    return result.stdout+result.stderr


def wsl_path(path):
    value=str(path.resolve()).replace('\\','/')
    return '/mnt/'+value[0].lower()+value[2:]


def inode_stat(image,path):
    output=command('debugfs','-R',f'stat /{path}',image)
    number=re.search(r'Inode:\s+(\d+)',output)
    ids=re.search(r'User:\s+(\d+)\s+Group:\s+(\d+)',output)
    mode=re.search(r'Mode:\s+([0-7]+)',output)
    links=re.search(r'Links:\s+(\d+)',output)
    if not all((number,ids,mode,links)): raise ValueError(output)
    return dict(inode=int(number[1]),uid=int(ids[1]),gid=int(ids[2]),mode=int(mode[1],8),
        links=int(links[1]),output=output)


def linux(directory,verify=False):
    directory=directory.resolve()
    if (ROOT/'build/create-ownership').resolve() not in directory.parents:
        raise ValueError('Only this test owner\'s build run hierarchy is accepted')
    records=[]
    for label in PROFILES:
        image=directory/f'{label}.raw'
        if verify:
            cases=[]
            for parent,name,isdir,gid,mode in CASES:
                result=inode_stat(image,f'{parent}/{name}')
                if (result['uid'],result['gid'],result['mode'],result['links']) != (UID,gid,mode,2 if isdir else 1):
                    raise ValueError(f'Native ownership/inheritance mismatch: {label}/{parent}/{name}: {result}')
                if ('Type: directory' if isdir else 'Type: regular') not in result['output']:
                    raise ValueError('File type mismatch')
                cases.append(dict(path=f'/{parent}/{name}',**result))
            checked=command('e2fsck','-fn',image)
            records.append(dict(profile=label,cases=cases,e2fsck=checked,
                image_sha256=hashlib.sha256(image.read_bytes()).hexdigest()))
            continue
        if image.exists(): raise FileExistsError(image)
        with image.open('xb') as stream: stream.truncate(SIZE)
        features='64bit,metadata_csum,^orphan_file,'+('metadata_csum_seed' if label.endswith('seed') else '^metadata_csum_seed')
        command('mke2fs','-q','-F','-t','ext4','-b','4096','-I','256','-g','1024','-N','2048','-O',features,image)
        for parent,mode in (('own-plain',0o40770),('own-setgid',0o42770)):
            command('debugfs','-w','-R',f'mkdir /{parent}',image)
            for field,value in (('uid',str(UID)),('gid',str(PARENT_GID)),('mode',f'0{mode:o}')):
                command('debugfs','-w','-R',f'set_inode_field /{parent} {field} {value}',image)
        command('e2fsck','-fp',image,accepted=(0,1))
        checked=command('e2fsck','-fn',image)
        parents={name:inode_stat(image,name) for name in ('own-plain','own-setgid')}
        sb=image.read_bytes()[1024:2048]
        record=dict(profile=label,parents=parents,e2fsck=checked,masks=list(struct.unpack_from('<III',sb,92)))
        (directory/f'{label}.json').write_text(json.dumps(record,indent=2))
    if verify: (directory/'linux-results.json').write_text(json.dumps(records,indent=2))


def host(directory):
    dll=C.CDLL(str(OUT/'host/gdt-check.dll'))
    ptr,u32=C.c_void_p,C.c_uint32
    dll.TestCreateWithIds.restype=u32
    dll.TestCreateWithIds.argtypes=[ptr,C.c_uint64,u32,ptr,u32,u32,u32,u32,ptr]
    records=[]
    for label in PROFILES:
        path=directory/f'{label}.raw'; image=bytearray(path.read_bytes())
        manifest=json.loads((directory/f'{label}.json').read_text())
        operations=[]
        for parent,name,isdir,gid,mode in CASES:
            encoded=name.encode('utf-16-le'); metrics=(u32*16)()
            result=dll.TestCreateWithIds((C.c_ubyte*len(image)).from_buffer(image),len(image),
                manifest['parents'][parent]['inode'],C.create_string_buffer(encoded),len(encoded),
                int(isdir),UID,PRIMARY_GID,metrics)
            if result or metrics[2]!=1:
                raise ValueError(f'Create mutation failed: {label}/{parent}/{name} {result:08x} {list(metrics)}')
            operations.append(dict(path=f'/{parent}/{name}',mapped_uid=UID,mapped_primary_gid=PRIMARY_GID,
                parent_gid=PARENT_GID,expected_uid=UID,expected_gid=gid,expected_mode=oct(mode),metrics=list(metrics)))
        if list(struct.unpack_from('<III',image,1024+92))!=manifest['masks']:
            raise ValueError('Create changed filesystem feature masks')
        path.write_bytes(image)
        records.append(dict(profile=label,parents=manifest['parents'],operations=operations))
    (directory/'host-results.json').write_text(json.dumps(records,indent=2))


def check():
    from build_gdt_host import build_host
    OUT.mkdir(parents=True,exist_ok=True)
    build_host(OUT/'host')
    with tempfile.TemporaryDirectory(prefix='run-',dir=OUT) as temporary:
        directory=Path(temporary)
        def linux_step(mode):
            command('wsl.exe','-d','Ubuntu','-u','root','--','python3',wsl_path(Path(__file__)),mode,wsl_path(directory))
        linux_step('linux-prepare')
        command(sys.executable,Path(__file__),'host',directory)
        linux_step('linux-verify')
        sources=('create.c','ext3/namespace_tx.c','ext3/meta_tx.c','jbd2/ordered.c','ext4/inode_codec.c','ext4/ext4_csum.c')
        result=dict(scope='mapped-ID mutation API + production create/meta/JBD2/codec, memory lower-I/O boundary',
            windows_token_dispatch_exercised=False,physical_access=False,images_retained=False,
            source_sha256={name:hashlib.sha256((ROOT/'Ext4Fsd'/name).read_bytes()).hexdigest() for name in sources},
            host=json.loads((directory/'host-results.json').read_text()),
            linux=json.loads((directory/'linux-results.json').read_text()))
        (OUT/'results.json').write_text(json.dumps(result,indent=2))
    for profile in result['linux']:
        print(profile['profile'],[(case['path'],case['uid'],case['gid'],oct(case['mode'])) for case in profile['cases']])


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',nargs='?',default='check',choices=('check','host','linux-prepare','linux-verify'))
    parser.add_argument('directory',type=Path,nargs='?')
    args=parser.parse_args()
    if args.mode=='check': check()
    elif args.mode=='host': host(args.directory)
    else: linux(args.directory,verify=args.mode=='linux-verify')
