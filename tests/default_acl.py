"""Linux inline default ACL -> verified loader/cache -> native create refusal.

No installed driver or physical device is used. Linux-created images stay below
build/default-acl-check and are removed after the final check, including failure.
"""
import argparse
import base64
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
OUT = ROOT/'build/default-acl-check'
PROFILES = (('metadata',256,False),('metadata-seed',512,True))
PARENTS = ('plain-linear','default-linear','default-indexed','access-linear','both-linear','external-linear')
DEFAULT = struct.pack('<I',2)+b''.join(struct.pack('<HHI',tag,bits,0xffffffff) for tag,bits in ((1,7),(4,5),(32,0)))
ACCESS = struct.pack('<I',2)+b''.join(struct.pack('<HHI',tag,bits,number) for tag,bits,number in
    ((1,7,0xffffffff),(2,0,1000),(4,7,0xffffffff),(16,7,0xffffffff),(32,5,0xffffffff)))

def command(*args,accepted=(0,)):
    result = subprocess.run([str(x) for x in args],capture_output=True,text=True,encoding='utf-8')
    if result.returncode not in accepted: raise RuntimeError(f'{args}: {result.returncode}\n{result.stdout}\n{result.stderr}')
    return result.stdout+result.stderr

def inode(image,path):
    text = command('debugfs','-R',f'imap /{path}',image)
    match = re.search(r'Inode (\d+).*?located at block (\d+), offset (0x[0-9a-fA-F]+)',text,re.S)
    if not match: raise ValueError(text)
    return int(match[1]),int(match[2])*4096+int(match[3],16)

def linux(folder,verify=False):
    folder = folder.resolve()
    if not folder.is_relative_to(OUT.resolve()): raise ValueError('Generated test namespace required')
    reports = []
    for label,inode_size,seed in PROFILES:
        image = folder/f'{label}.raw'
        if verify:
            manifest = json.loads((folder/f'{label}.json').read_text())
            checked = command('e2fsck','-fn',image)
            with tempfile.TemporaryDirectory(dir=folder) as temporary:
                mount = Path(temporary)
                command('mount','-t','ext4','-o','loop,rw,nodev,nosuid,noexec',image,mount)
                try:
                    for parent in ('default-linear','default-indexed','both-linear'):
                        if os.getxattr(mount/parent,'system.posix_acl_default') != DEFAULT:
                            raise ValueError('Native refusal changed the default ACL')
                        if any(p.name.startswith('forbidden-') for p in (mount/parent).iterdir()):
                            raise ValueError('A refused native child exists')
                        if (mount/parent/'existing.txt').read_bytes() != b'existing before default ACL\n':
                            raise ValueError('Native refusal changed existing data')
                    for name,isdir in (('created-file',False),('created-dir',True)):
                        child = mount/'plain-linear'/name; st = child.stat()
                        if (st.st_uid,st.st_gid,st.st_mode&0o7777,st.st_nlink) != (1000,100,0o755 if isdir else 0o644,2 if isdir else 1):
                            raise ValueError('Plain parent creation changed')
                    if (mount/'default-linear/linux-reference.txt').stat().st_mode&0o777 != 0o640:
                        raise ValueError('Linux default inheritance reference differs')
                finally: command('umount',mount)
            reports.append(dict(profile=label,e2fsck=checked,default_acls_preserved=True,
                refused_children_absent=True,existing_data_preserved=True,plain_create_ownership_mode='passed'))
            continue
        with image.open('xb') as stream: stream.truncate(64*1024**2)
        features = '64bit,extent,metadata_csum,^orphan_file,'+('metadata_csum_seed' if seed else '^metadata_csum_seed')
        command('mke2fs','-q','-F','-t','ext4','-b','4096','-I',inode_size,'-N','8192','-O',features,image)
        edits = folder/'populate.txt'
        commands = [f'mkdir /{parent}' for parent in PARENTS]
        commands += [f'write /dev/null /default-indexed/file{i:04d}.txt' for i in range(700)]
        edits.write_text('\n'.join(commands)+'\n')
        command('debugfs','-w','-f',edits,image)
        command('e2fsck','-fyD',image,accepted=(0,1))
        with tempfile.TemporaryDirectory(dir=folder) as temporary:
            mount = Path(temporary)
            command('mount','-t','ext4','-o','loop,rw,nodev,nosuid,noexec',image,mount)
            try:
                for parent in PARENTS:
                    path = mount/parent; path.chmod(0o755); os.chown(path,1000,2000)
                    (path/'existing.txt').write_bytes(b'existing before default ACL\n')
                    os.chown(path/'existing.txt',1000,100)
                    (path/'existing.txt').chmod(0o644)
                for parent in ('default-linear','default-indexed','both-linear'):
                    os.setxattr(mount/parent,'system.posix_acl_default',DEFAULT)
                for parent in ('access-linear','both-linear'):
                    os.chown(mount/parent,2000,100)
                    os.setxattr(mount/parent,'system.posix_acl_access',ACCESS)
                os.setxattr(mount/'external-linear','user.large',b'x'*3000)
                fd = os.open(mount/'default-linear/linux-reference.txt',os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o666)
                os.close(fd)
                if (mount/'default-linear/linux-reference.txt').stat().st_mode&0o777 != 0o640:
                    raise ValueError('Linux reference did not inherit restrictive default mode')
                os.sync()
            finally: command('umount',mount)
        checked = command('e2fsck','-fn',image)
        data = image.read_bytes(); records = {}
        for path in (*PARENTS,'default-linear/existing.txt'):
            number,offset = inode(image,path); raw = data[offset:offset+inode_size]
            start = 128+struct.unpack_from('<H',raw,128)[0]; indexes = []
            if start+4 < len(raw) and struct.unpack_from('<I',raw,start)[0] == 0xea020000:
                cursor = start+4
                while cursor+16 <= len(raw) and struct.unpack_from('<I',raw,cursor)[0]:
                    length,index = struct.unpack_from('<BB',raw,cursor); indexes.append(index)
                    cursor += (16+length+3)&~3
            external = struct.unpack_from('<I',raw,104)[0] | struct.unpack_from('<H',raw,118)[0]<<32
            records[path] = dict(ino=number,offset=offset,raw=base64.b64encode(raw).decode(),indexes=indexes,external=external)
            if path in ('default-linear','default-indexed') and (indexes != [3] or external):
                raise ValueError('Expected genuine inline default-only ACL, no external block')
        if not struct.unpack_from('<I',data,records['default-indexed']['offset']+32)[0]&0x1000:
            raise ValueError('Expected an indexed default-ACL parent')
        manifest = dict(profile=label,inode_size=inode_size,source_sha256=hashlib.sha256(data).hexdigest(),
            super=base64.b64encode(data[1024:2048]).decode(),records=records,e2fsck_before=checked,
            origin='Linux mke2fs + ext4 kernel os.setxattr; canonical inline ACL; no setfacl dependency',
            linux_default_reference_mode='0640')
        (folder/f'{label}.json').write_text(json.dumps(manifest,indent=2))
    if verify: (folder/'linux-results.json').write_text(json.dumps(reports,indent=2))

def host(folder,cache_dll,create_dll):
    from check_open_caches import Inode
    cache = C.CDLL(str(cache_dll)); create = C.CDLL(str(create_dll)); u32=C.c_uint32; ptr=C.c_void_p
    def api(name,restype,*args):
        call = getattr(cache,name); call.restype=restype;call.argtypes=args;return call
    init=api('TestInodeInitialize',C.c_ubyte,u32,u32,u32)
    load=api('TestInodeImport',C.c_ubyte,u32,u32,ptr,ptr,u32)
    read=api('TestInodeRead',C.c_ubyte,u32,u32,u32,ptr)
    allowed=api('TestMode',C.c_ubyte,u32,u32,u32,u32,C.c_ushort,C.c_ubyte,u32)
    create.TestCreateWithIds.restype=u32
    create.TestCreateWithIds.argtypes=[ptr,C.c_uint64,u32,ptr,u32,u32,u32,u32,ptr]
    reports=[]
    for label,inode_size,_ in PROFILES:
        manifest=json.loads((folder/f'{label}.json').read_text()); sb=base64.b64decode(manifest['super'])
        data=bytearray((folder/f'{label}.raw').read_bytes()); loads=[];refusals=[]
        for path,record in manifest['records'].items():
            raw=base64.b64decode(record['raw']); ino=record['ino']
            if not init(0,inode_size,0) or not load(0,ino,C.create_string_buffer(sb),C.create_string_buffer(raw),len(raw)):
                raise ValueError('Cannot import real Linux inode')
            states=[]
            for attempt in range(2):
                node=Inode()
                if not read(0,ino,0,C.byref(node)): raise ValueError('Verified production loader rejected Linux inode')
                states.append((node.needs_acl,node.has_default_acl))
                if path in ('default-linear','default-indexed'):
                    if (node.needs_acl,node.has_default_acl)!=(0,1): raise ValueError('Default-only ACL lost in loader/cache')
                    if not allowed(1000,100,node.uid,node.gid,node.mode,node.needs_acl,5):
                        raise ValueError('Default-only ACL denied ordinary read/search')
                if path in ('access-linear','both-linear','external-linear') and not node.needs_acl:
                    raise ValueError('Access/external ACL failed open')
                if path=='default-linear/existing.txt' and (node.needs_acl or node.has_default_acl or
                    not allowed(1000,100,node.uid,node.gid,node.mode,node.needs_acl,6)):
                    raise ValueError('Parent default ACL leaked to existing child permissions')
            loads.append(dict(path=path,cold=states[0],cache_hit=states[1]))
        for path in ('default-linear','default-indexed','both-linear'):
            for uid,gid in ((1000,100),(0,0)):
                for mode in (0,1):
                    encoded=f'forbidden-{uid}-{mode}'.encode('utf-16-le'); metrics=(u32*16)();before=bytes(data)
                    status=create.TestCreateWithIds((C.c_ubyte*len(data)).from_buffer(data),len(data),manifest['records'][path]['ino'],
                        C.create_string_buffer(encoded),len(encoded),mode,uid,gid,metrics)
                    if status!=0xc00000bb or data!=before or any(metrics):
                        raise ValueError(f'Unsafe ACL create refusal {label}/{path} {status:08x}, {list(metrics)}')
                    refusals.append(dict(parent=path,uid=uid,gid=gid,directory=bool(mode),status='STATUS_NOT_SUPPORTED',
                        transaction_begins=0,bytes_unchanged=True))
        for name,mode in (('created-file',0),('created-dir',1)):
            encoded=name.encode('utf-16-le');metrics=(u32*16)()
            status=create.TestCreateWithIds((C.c_ubyte*len(data)).from_buffer(data),len(data),manifest['records']['plain-linear']['ino'],
                C.create_string_buffer(encoded),len(encoded),mode,1000,100,metrics)
            if status or metrics[2]!=1: raise ValueError('Plain parent creation regressed')
        (folder/f'{label}.raw').write_bytes(data)
        reports.append(dict(profile=label,loads=loads,refusals=refusals,plain_file_and_directory_create='passed'))
    (folder/'host-results.json').write_text(json.dumps(reports,indent=2))

def check():
    from build_open_cache_host import build_host as build_cache
    from build_gdt_host import build_host as build_create
    OUT.mkdir(parents=True,exist_ok=True)
    cache=build_cache(OUT/'cache-host');create=build_create(OUT/'create-host')
    with tempfile.TemporaryDirectory(prefix='run-',dir=OUT) as temporary:
        folder=Path(temporary)
        def linux_step(mode):
            def wsl(path):
                value=Path(path).resolve().as_posix();return '/mnt/'+value[0].lower()+value[2:]
            print(command('wsl.exe','-d','Ubuntu','-u','root','--','python3',wsl(__file__),mode,wsl(folder)),flush=True)
        try:
            linux_step('linux-prepare');host(folder,cache,create);linux_step('linux-verify')
            result=dict(scope='Production verified loader/cache/access/create/meta/JBD2; memory metadata/cache/lower-I/O boundaries',
                windows_token_dispatch_exercised=False,physical_access=False,images_retained=False,
                source_sha256={name:hashlib.sha256((ROOT/'Ext4Fsd'/name).read_bytes()).hexdigest() for name in
                    ('include/linux/fs.h','include/ext4inode_cache.h','ext3/generic.c','inode_cache.c','create.c','ext3/namespace_tx.c','openpolicy.c')},
                host=json.loads((folder/'host-results.json').read_text()),linux=json.loads((folder/'linux-results.json').read_text()),
                fixtures=[json.loads((folder/f'{label}.json').read_text()) for label,*_ in PROFILES])
            (OUT/'results.json').write_text(json.dumps(result,indent=2))
            print('Default-only ACL reads/search allowed, new children refused before transactions; Linux fsck passed.',flush=True)
        finally:
            records=[]
            for image in folder.glob('*.raw'):
                records.append(dict(name=image.name,bytes=image.stat().st_size,sha256=hashlib.sha256(image.read_bytes()).hexdigest()))
                image.unlink()
            (OUT/'image-cleanup.json').write_text(json.dumps(dict(deleted=records,remaining_images=0),indent=2))

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',nargs='?',default='check',choices=('check','linux-prepare','linux-verify'))
    parser.add_argument('directory',type=Path,nargs='?')
    args=parser.parse_args()
    if args.mode=='check':check()
    else:linux(args.directory,verify=args.mode=='linux-verify')
