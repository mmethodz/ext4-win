"""Independent actual-source path tests, using a disposable Linux tree extract."""
import argparse
import base64
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'build/symlink-access-check'

def command(*args):
    result=subprocess.run([str(x)for x in args],capture_output=True,text=True,encoding='utf-8')
    if result.returncode:raise RuntimeError(f'{args}: {result.stdout}\n{result.stderr}')
    return result.stdout

def prepare(folder):
    folder=folder.resolve()
    if not folder.is_relative_to(OUT.resolve()):raise ValueError('Generated fixture namespace required')
    image=folder/'source.raw'
    try:
        with image.open('xb') as stream:stream.truncate(64*1024**2)
        command('mke2fs','-q','-F','-t','ext4','-b','4096','-I','256','-N','2048','-O','64bit,extent,metadata_csum,^orphan_file',image)
        mount=folder/'mnt';mount.mkdir()
        command('mount','-t','ext4','-o','loop,rw,nodev,nosuid,noexec',image,mount)
        try:
            for name,uid,gid,mode in (('public',0,0,0o755),('private',1000,100,0o700),('other',2000,200,0o700),('public/sub',0,0,0o755)):
                path=mount/name;path.mkdir();os.chown(path,uid,gid);path.chmod(mode)
            for name,mode in (('tmp',0o1777),('loose',0o777),('closedtmp',0o1775)):
                path=mount/name;path.mkdir();os.chown(path,0,100);path.chmod(mode)
            for name,uid,gid,mode,data in (
                ('public/data.txt',0,0,0o644,b'public\n'),('public/sub/child.txt',0,0,0o644,b'child\n'),
                ('private/secret.txt',1000,100,0o600,b'private1000\n'),('other/secret.txt',2000,200,0o600,b'private2000\n'),
                ('public/CaseTwin',1000,100,0o600,b'upper\n'),('public/casetwin',2000,200,0o600,b'lower\n'),
                ('public/casetarget',0,0,0o644,b'onlylower\n')):
                path=mount/name;path.write_bytes(data);os.chown(path,uid,gid);path.chmod(mode)
            links={'public/relative':'data.txt','public/absolute':'/public/data.txt',
                'public/to-private':'../private/secret.txt','public/abs-private':'/private/secret.txt',
                'public/dir-private':'../private','public/dots':'./sub/../data.txt',
                'public/search-dot':'../private/../public/data.txt','public/up-root':'/../../public/data.txt',
                'public/dangling':'does-not-exist','public/self':'self','public/loop-a':'loop-b','public/loop-b':'loop-a',
                'public/to-upper':'CaseTwin','public/to-lower':'casetwin','public/case-dangling':'CaseTarget',
                'public/ambiguous-case-dangling':'CASETWIN',
                'public/slow':'./'*40+'data.txt','link-dir':'public','walk':'.','public/nt-inject':'C:\\Windows\\system.ini'}
            for i in range(9):links[f'public/chain{i}']=f'chain{i+1}'if i<8 else'data.txt'
            for name,target in links.items():os.symlink(target,mount/name)
            for parent in ('tmp','loose','closedtmp'):
                for name,uid in (('own-link',1000),('dir-link',0),('other-link',2000)):
                    path=mount/parent/name;os.symlink('/public/data.txt',path);os.lchown(path,uid,100)
            paths=['.']
            def walk(parent):
                for entry in sorted(os.scandir(parent),key=lambda p:p.name):
                    paths.append(str(Path(entry.path).relative_to(mount)))
                    if entry.is_dir(follow_symlinks=False):walk(Path(entry.path))
            walk(mount)
            observed={}
            for name in paths:
                path=mount/name
                observed[name]=dict(payload=os.readlink(os.fsencode(path)).hex() if path.is_symlink() else '',
                    content=path.read_bytes().hex()if not path.is_symlink()and path.is_file()else'')
            os.sync()
        finally:command('umount',mount);mount.rmdir()
        checked=command('e2fsck','-fn',image)
        data=image.read_bytes();before=hashlib.sha256(data).hexdigest();records=[];numbers={}
        for name in paths:
            text=command('debugfs','-R',f'imap /{name}',image)
            match=re.search(r'Inode (\d+).*?located at block (\d+), offset (0x[0-9a-fA-F]+)',text,re.S)
            if not match:raise ValueError(text)
            ino,home,slot=int(match[1]),int(match[2]),int(match[3],16);numbers[name]=ino
            raw=data[home*4096+slot:home*4096+slot+256];mode=struct.unpack_from('<H',raw)[0];blocks=b''
            if stat.S_ISDIR(mode):
                size=struct.unpack_from('<I',raw,4)[0]
                for i in range(size//4096):
                    block=int(command('debugfs','-R',f'bmap /{name} {i}',image).strip())
                    blocks+=data[block*4096:(block+1)*4096]
            records.append(dict(path=name,ino=ino,raw=base64.b64encode(raw).decode(),blocks=base64.b64encode(blocks).decode(),**observed[name]))
        for row in records:row['parent']=0 if row['path']=='.'else numbers.get(str(Path(row['path']).parent),2)
        if hashlib.sha256(image.read_bytes()).hexdigest()!=before:raise ValueError('Read-only extraction changed Linux source')
        (folder/'fixture.json').write_text(json.dumps(dict(origin='Linux ext4 kernel-created files/directories/symlinks',
            super=base64.b64encode(data[1024:2048]).decode(),records=records,e2fsck=checked,image_sha256=before),indent=2))
    finally:
        if image.exists():image.unlink()

def check():
    from build_symlink_access_host import build_host
    dll_path=build_host();dll=C.CDLL(str(dll_path));u32=C.c_uint32;ptr=C.c_void_p
    def api(name,result,*args):
        call=getattr(dll,name);call.restype=result;call.argtypes=args;return call
    init=api('TestPathInitialize',None,ptr);node=api('TestPathNode',C.c_ubyte,u32,u32,ptr,u32,ptr,u32,ptr,u32)
    seal=api('TestPathSeal',None);reset=api('TestPathReset',None);integrity=api('TestPathIntegrity',u32)
    lookup=api('TestPathLookup',u32,ptr,u32,u32,u32,u32,C.c_ubyte,u32,u32,ptr)
    bounds=api('TestPathNameBound',u32,u32,u32)
    long_parent=api('TestPathLongParent',u32)
    with tempfile.TemporaryDirectory(prefix='run-',dir=OUT) as temporary:
        folder=Path(temporary)
        def linux(path):
            value=Path(path).resolve().as_posix();return '/mnt/'+value[0].lower()+value[2:]
        command('wsl.exe','-d','Ubuntu','-u','root','--','python3',linux(__file__),'prepare',linux(folder))
        fixture=json.loads((folder/'fixture.json').read_text());init(C.create_string_buffer(base64.b64decode(fixture['super'])))
        rows={r['path']:r for r in fixture['records']}
        for r in rows.values():
            raw=base64.b64decode(r['raw']);blocks=base64.b64decode(r['blocks']);payload=bytes.fromhex(r['payload'])
            if not node(r['ino'],r['parent'],C.create_string_buffer(raw),len(raw),C.create_string_buffer(blocks),len(blocks),C.create_string_buffer(payload),len(payload)):
                raise ValueError('Fixture exceeds adapter bounds')
        seal();cases=[]
        def call(path,uid=1000,gid=100,public=True,flags=0,required=4,parent=0):
            encoded=path.encode('utf-16-le');out=(u32*6)()
            result=lookup(C.create_string_buffer(encoded),len(encoded),parent,uid,gid,public,flags,required,out)
            if integrity():raise ValueError(f'Path modified source/cachedlink target or leaked/underflowed lock: {path} {integrity()}')
            return result,list(out)
        def verify(path,expected=0,target=None,**kwargs):
            result,out=call(path,**kwargs)
            if result!=expected or (target is not None and out[0]!=rows[target]['ino']):
                raise ValueError(f'{path!r} got {result:08x},inode{out[0]}, expected{expected:08x} target{target}')
            cases.append(dict(path=path,status=f'{result:08x}',inode=out[0],reads=out[2],inode_loads=out[3],**kwargs))
            return out
        good=[('\\public\\relative','public/data.txt'),('\\public\\absolute','public/data.txt'),
            ('\\public\\dots','public/data.txt'),('\\public\\up-root','public/data.txt'),
            ('\\public\\slow','public/data.txt'),('\\link-dir\\data.txt','public/data.txt'),
            ('\\public\\dir-private\\secret.txt','private/secret.txt')]
        for path,target in good:
            reset();cold=verify(path,target=target);warm=verify(path,target=target)
            if warm[4]!=cold[4]:raise ValueError('Repeated path changed reference balance')
        # A privileged warm cache cannot authorize a different mapped subject.
        for path in ('\\public\\to-private','\\public\\abs-private','\\public\\dir-private\\secret.txt'):
            reset();verify(path,target='private/secret.txt',public=False)
            verify(path,0xc0000022,uid=2000,gid=200)
            verify(path,target='private/secret.txt',uid=1000,gid=100)
        for path in ('\\public\\search-dot','\\private\\..\\public\\data.txt'):
            reset();verify(path,0xc0000022,uid=2000,gid=200)
            verify(path,target='public/data.txt',uid=1000,gid=100)
        for path in ('\\public\\dangling','\\public\\case-dangling','\\public\\ambiguous-case-dangling'):
            reset();cold=verify(path,0xc000003a);warm=verify(path,0xc000003a)
            if cold[4]!=warm[4]:raise ValueError('Dangling-path retry leaked references')
        reset();verify('\\public\\casetarget',target='public/casetarget');verify('\\public\\case-dangling',0xc000003a)
        reset();verify('\\PUBLIC\\RELATIVE',target='public/data.txt')
        for path,target,uid,gid in (('\\public\\to-upper','public/CaseTwin',1000,100),('\\public\\to-lower','public/casetwin',2000,200)):
            reset();verify(path,target=target,uid=uid,gid=gid);verify(path,0xc0000022,uid=3000,gid=300)
        reset();verify('\\public\\CaseTwin',target='public/CaseTwin');verify('\\public\\CASETWIN',0xc0000035)
        for path in ('\\public\\self','\\public\\loop-a','\\public\\chain0'):
            reset();cold=verify(path,0xc0000265);warm=verify(path,0xc0000265)
            if cold[4]!=warm[4]:raise ValueError('Loop retry leaked references')
        reset();verify('\\public\\chain7',target='public/data.txt')
        reset();verify('\\'+'walk\\'*40+'public\\data.txt',target='public/data.txt')
        verify('\\'+'walk\\'*41+'public\\data.txt',0xc0000265)
        # No-follow is final-component only; metadata access to a dangling link
        # returns its own inode, while an intermediate link still resolves.
        flag=int(re.search(r'#define EXT2_LOOKUP_NOT_FOLLOW\s+\((0x[0-9A-Fa-f]+)\)',(ROOT/'Ext4Fsd/include/ext2fs.h').read_text())[1],16)
        reset();verify('\\public\\dangling',target='public/dangling',flags=flag,required=0)
        verify('\\link-dir\\data.txt',target='public/data.txt',flags=flag)
        reset();verify('\\public',target='public',required=5)
        verify('relative',target='public/data.txt',parent=rows['public']['ino'])
        reset();verify('\\link-dir',target='link-dir',flags=flag,required=0)
        verify('data.txt',target='public/data.txt',parent=rows['link-dir']['ino'])
        reset();verify('\\public\\dir-private',target='public/dir-private',flags=flag,required=0)
        cold=verify('secret.txt',0xc0000022,parent=rows['public/dir-private']['ino'],uid=2000,gid=200)
        warm=verify('secret.txt',0xc0000022,parent=rows['public/dir-private']['ino'],uid=2000,gid=200)
        if cold[4]!=warm[4]:raise ValueError('Starting-parent failure leaked its resolved target reference')
        verify('secret.txt',target='private/secret.txt',parent=rows['public/dir-private']['ino'])
        reset();verify('\\public\\dir-private\\',target='private',required=5)
        verify('\\public\\relative\\',0xc0000103)
        verify('\\public\\nt-inject',0xc0000278)
        reset();verify('\\tmp\\own-link',target='public/data.txt')
        verify('\\tmp\\own-link',0xc0000022,uid=2000,gid=200)
        verify('\\tmp\\own-link',0xc0000022,public=False)
        verify('\\tmp\\other-link',0xc0000022)
        verify('\\tmp\\other-link',0xc0000022,public=False)
        verify('\\tmp\\other-link',target='public/data.txt',uid=2000,gid=200)
        verify('\\tmp\\dir-link',target='public/data.txt',uid=2000,gid=200)
        verify('\\tmp\\dir-link',target='public/data.txt',uid=0xffffffff,gid=0xffffffff)
        verify('\\tmp\\own-link',0xc0000022,uid=0xffffffff,gid=0xffffffff)
        verify('\\tmp\\own-link',target='tmp/own-link',flags=flag,required=0,uid=2000,gid=200)
        verify('\\loose\\other-link',target='public/data.txt')
        verify('\\closedtmp\\other-link',target='public/data.txt')
        if bounds(65528,2)!=5 or bounds(65530,2)!=2:raise ValueError('Real canonical name builder boundary/preservation failed')
        if long_parent()!=0xc0000106 or integrity():raise ValueError('Uncached canonical-parent overflow guard failed')
        report=dict(passed=True,cases=cases,canonical_name_max_65532='passed',over_max_preserves_old_name='passed',
            linux_fixture=fixture,source_sha256=json.loads((dll_path.parent/'source-manifest.json').read_text()),
            dll_sha256=hashlib.sha256(dll_path.read_bytes()).hexdigest(),images_retained=False,
            scope='Actual pathname/resolver/strict decoder, directory scan, MCB search/insert and final mode helper; memory-only inode/block/payload/resource boundaries. Full create/mutation/Win32 attribute dispatch not executed.')
        (OUT/'report.json').write_text(json.dumps(report,indent=2))
        print(f'{len(cases)} actual-source cold/warm symlink path cases + name bound passed; Linux image deleted.',flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('step',nargs='?',default='check',choices=('check','prepare'));parser.add_argument('directory',type=Path,nargs='?')
    args=parser.parse_args()
    if args.step=='prepare':prepare(args.directory)
    else:check()
