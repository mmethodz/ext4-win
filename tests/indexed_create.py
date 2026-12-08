"""Linux-created indexed fixtures, production native create/JBD2, Linux oracle.

Only generated images below build/indexed-create-check are accepted. The suite
removes its run-owned images after the final check, including failed checks.
Host memory adapters do not establish device-cache or Windows mount behavior.
"""
import argparse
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
OUT = ROOT/'build/indexed-create-check'
PROFILES = (("4k-md4",4096,1,1,False,True), ("1k-tea-seed",1024,2,1,True,True),
            ("4k-legacy-nocsum",4096,0,1,False,False), ("4k-unsigned",4096,1,2,False,True),
            ("4k-gdt",4096,1,1,False,False))
NAMES = [f'file{i:04d}.txt' for i in range(700)] + ['CaseTwin', 'Mäkinen-日本.txt', 'Äpfel.txt']
CREATED = ['windows-new.txt', 'Ünicode-日本.txt', 'third-native.txt']
ACL_DIRECTORY = 'default-acl'
ACL_READABLE = 'readable.txt'
ACL_PAYLOAD = b'Linux inline default ACL: ordinary native reads remain available.\n'
# Linux POSIX ACL xattr ABI, version 2: owner rwx, group r-x, other ---.
# Setting this through Linux lets ext4 choose its canonical inline encoding.
DEFAULT_ACL = struct.pack('<I', 2) + b''.join(struct.pack('<HHI', tag, permissions, 0xffffffff)
    for tag, permissions in ((1, 7), (4, 5), (32, 0)))

def command(*args, accepted=(0,)):
    result = subprocess.run([str(x) for x in args], capture_output=True, text=True, encoding='utf-8')
    if result.returncode not in accepted:
        raise RuntimeError(f'{args}: {result.returncode}\n{result.stdout}\n{result.stderr}')
    return result.stdout + result.stderr

def directory(value):
    value = Path(value).resolve()
    if not value.is_relative_to(OUT.resolve()) or value == OUT.resolve():
        raise ValueError('Use a generated run directory strictly below build/indexed-create-check')
    return value

def prepare(value, profiles=PROFILES):
    folder = directory(value); folder.mkdir(parents=True, exist_ok=True)
    for label,bs,version,flags,seed,csum in profiles:
        image = folder/f'{label}.raw'
        with image.open('xb') as stream: stream.truncate(64*1024**2)
        features = ','.join(('64bit','extent','metadata_csum' if csum or label == '4k-gdt' else '^metadata_csum,^uninit_bg',
            '^orphan_file','metadata_csum_seed' if seed else '^metadata_csum_seed'))
        command('mke2fs','-q','-F','-t','ext4','-b',bs,'-I','256','-N','8192','-O',features,
                '-E','lazy_itable_init=0,lazy_journal_init=0',image)
        edits = folder/'populate.txt'
        algorithm = {0:'legacy',1:'half_md4',2:'tea'}[version]
        commands = [f'set_super_value def_hash_version {algorithm}', f'set_super_value flags {flags}',
            'mkdir /indexed','set_inode_field /indexed uid 1000','set_inode_field /indexed gid 1000']
        commands += [f'write /dev/null "/indexed/{name}"' for name in NAMES]
        edits.write_text('\n'.join(commands)+'\n')
        command('debugfs','-w','-f',edits,image)
        command('e2fsck','-fyD',image,accepted=(0,1))
        if label == '4k-gdt':
            command('tune2fs','-O','^metadata_csum',image)
            command('e2fsck','-fy',image,accepted=(0,1))
        fsck = command('e2fsck','-fn',image)
        imap = command('debugfs','-R','imap /indexed',image)
        match = re.search(r'Inode (\d+).*?located at block (\d+), offset (0x[0-9a-fA-F]+)',imap,re.S)
        if not match: raise ValueError(imap)
        ino,table,slot = int(match[1]),int(match[2]),int(match[3],16)
        root = int(command('debugfs','-R','bmap /indexed 0',image).splitlines()[0])
        data = image.read_bytes()
        if data[root*bs+30] or data[root*bs+28] != version: raise ValueError('Expected Linux depth-zero htree')
        manifest = dict(profile=label,bytes=bs,ino=ino,inode_offset=table*bs+slot,root=root,
            sha256=hashlib.sha256(data).hexdigest(),source='Linux mke2fs/debugfs/e2fsck -D',
            e2fsck_before=fsck,names=NAMES,created=CREATED)
        (folder/f'{label}.json').write_text(json.dumps(manifest,indent=2))
        print(f'{label}: Linux htree created, strict fsck clean',flush=True)
    (folder/'populate.txt').unlink()

def seed_guest_default_acl(folder, image):
    mount = folder/'acl-seed-mnt'; mount.mkdir()
    command('mount','-t','ext4','-o','loop,rw,nodev,nosuid,noexec',image,mount)
    try:
        parent = mount/ACL_DIRECTORY
        parent.mkdir(mode=0o755)
        (parent/ACL_READABLE).write_bytes(ACL_PAYLOAD)
        os.chown(parent,1000,1000)
        os.setxattr(parent,'system.posix_acl_default',DEFAULT_ACL)
        if os.getxattr(parent,'system.posix_acl_default') != DEFAULT_ACL:
            raise ValueError('Linux default ACL differs from the intended fixture')
        if 'system.posix_acl_access' in os.listxattr(parent):
            raise ValueError('Default-only fixture unexpectedly has an access ACL')
        os.sync()
    finally:
        command('umount',mount)
        mount.rmdir()
    fsck = command('e2fsck','-fn',image)
    imap = command('debugfs','-R',f'imap /{ACL_DIRECTORY}',image)
    match = re.search(r'Inode (\d+).*?located at block (\d+), offset (0x[0-9a-fA-F]+)',imap,re.S)
    if not match: raise ValueError(imap)
    ino,table,slot = int(match[1]),int(match[2]),int(match[3],16)
    raw = image.read_bytes()[table*4096+slot:table*4096+slot+256]
    external = struct.unpack_from('<I',raw,104)[0] | (struct.unpack_from('<H',raw,118)[0] << 32)
    start = 128 + struct.unpack_from('<H',raw,128)[0]
    if external or struct.unpack_from('<I',raw,start)[0] != 0xea020000:
        raise ValueError('Expected inline default ACL with no external xattr block')
    cursor, indexes = start+4, []
    while cursor+16 <= len(raw) and struct.unpack_from('<I',raw,cursor)[0]:
        length,index,_,value_inode,size,_ = struct.unpack_from('<BBHIII',raw,cursor)
        if value_inode: raise ValueError('Expected an inline ACL value')
        indexes.append(index)
        cursor += (16+length+3)&~3
    if 3 not in indexes or 2 in indexes:
        raise ValueError('Raw inline xattrs do not contain a default-only POSIX ACL')
    result = dict(directory=ACL_DIRECTORY,read_file=ACL_READABLE,payload_hex=ACL_PAYLOAD.hex(),
        linux_xattr_hex=DEFAULT_ACL.hex(),access_acl_absent=True,inline=True,
        inode=ino,inode_offset=table*4096+slot,external_xattr_block=external,
        inline_xattr_indexes=indexes,e2fsck=fsck,
        debugfs_stat=command('debugfs','-R',f'stat /{ACL_DIRECTORY}',image),
        debugfs_xattrs=command('debugfs','-R',f'ea_list /{ACL_DIRECTORY}',image))
    (folder/'default-acl-seed.json').write_text(json.dumps(result,indent=2))
    return result


def prepare_guest(value):
    from make_fixture import build
    folder = directory(value); folder.mkdir(parents=True,exist_ok=False)
    raw = folder/'4k-md4.raw'; image = folder/'indexed-create.vhd'
    try:
        prepare(folder,(PROFILES[0],))
        acl = seed_guest_default_acl(folder,raw)
        manifest_path = folder/'4k-md4.json'
        manifest = json.loads(manifest_path.read_text())
        manifest.update(default_acl=acl,sha256=hashlib.sha256(raw.read_bytes()).hexdigest())
        manifest_path.write_text(json.dumps(manifest,indent=2))
        build(image)
        with image.open('r+b') as out,raw.open('rb') as source:
            out.seek(1024**2)
            import shutil
            shutil.copyfileobj(source,out)
        manifest = json.loads(manifest_path.read_text())
        manifest.update(producer='indexed_create.prepare_guest',consumer='qemu_indexed_create',
            fixture=image.name,fixture_sha256=hashlib.sha256(image.read_bytes()).hexdigest(),
            geometry=dict(logical=512,physical=4096,filesystem_block=4096))
        (folder/'guest-fixture.json').write_text(json.dumps(manifest,indent=2))
        print(f'Guest fixture ready: {image} SHA256 {manifest["fixture_sha256"]}',flush=True)
    except BaseException:
        if image.exists(): image.unlink()
        raise
    finally:
        if raw.exists(): raw.unlink()

def guest_payload(name):
    return ('Native indexed create: '+name+'\n').encode('utf-8')


def native_namespace_api():
    kernel = C.WinDLL('kernel32',use_last_error=True)
    ptr,u32 = C.c_void_p,C.c_uint32
    kernel.CreateFileW.argtypes = [C.c_wchar_p,u32,u32,ptr,u32,u32,ptr]
    kernel.CreateFileW.restype = ptr
    kernel.CreateDirectoryW.argtypes = [C.c_wchar_p,ptr]
    kernel.CreateDirectoryW.restype = C.c_int
    kernel.CloseHandle.argtypes = [ptr]
    kernel.CloseHandle.restype = C.c_int
    return kernel


def native_creation_refusal(kernel, path, is_directory=False, expected=(50,)):
    """Capture Win32 status at the native boundary, without the Python CRT."""
    C.set_last_error(0)
    handle = None
    if is_directory:
        allowed = bool(kernel.CreateDirectoryW(str(path),None))
    else:
        # GENERIC_WRITE, share read/write/delete, CREATE_NEW, normal attributes.
        handle = kernel.CreateFileW(str(path),0x40000000,7,None,1,0x80,None)
        allowed = handle != C.c_void_p(-1).value
    error = 0 if allowed else C.get_last_error()
    close_error = None
    if allowed and not is_directory:
        C.set_last_error(0)
        if not kernel.CloseHandle(handle): close_error = C.get_last_error()
    result = dict(path=str(path),operation='CreateDirectoryW' if is_directory else 'CreateFileW(CREATE_NEW)',
        allowed=allowed,actual_winerror=error,expected_winerrors=list(expected),close_error=close_error)
    print('NATIVE_NAMESPACE_PROBE '+json.dumps(result),flush=True)
    if allowed or error not in expected:
        raise ValueError('Native namespace refusal differs: '+json.dumps(result))
    return error


def guest_default_acl(value, phase):
    parent = Path(value)/ACL_DIRECTORY
    if sorted(p.name for p in parent.iterdir()) != [ACL_READABLE]:
        raise ValueError('Default-ACL fixture namespace differs before refusal checks')
    if (parent/ACL_READABLE).read_bytes() != ACL_PAYLOAD:
        raise ValueError('Default-ACL fixture ordinary native read failed')
    kernel = native_namespace_api()
    errors = {}
    for name,is_directory in (('must-refuse-file.txt',False),('must-refuse-directory',True)):
        errors[name] = native_creation_refusal(kernel,parent/name,is_directory)
    if sorted(p.name for p in parent.iterdir()) != [ACL_READABLE] or (parent/ACL_READABLE).read_bytes() != ACL_PAYLOAD:
        raise ValueError('Default-ACL refusal changed existing namespace/data')
    print('DEFAULT_ACL_NATIVE_REFUSAL_ACK '+json.dumps(dict(phase=phase,read=True,enumeration=True,
        file_create_error=errors['must-refuse-file.txt'],mkdir_error=errors['must-refuse-directory'])),flush=True)


def guest(value,phase='Initial'):
    guest_default_acl(value,phase)
    directory_path = Path(value)/'indexed'
    if phase == 'Initial':
        if sorted(p.name for p in directory_path.iterdir()) != sorted(NAMES):
            raise ValueError('Unexpected indexed source names')
        # Retain a directory handle with native enumeration state across create,
        # then restart that same handle and require the new name to appear.
        kernel = native_namespace_api()
        ptr,u32 = C.c_void_p,C.c_uint32
        kernel.CreateFileW.argtypes = [C.c_wchar_p,u32,u32,ptr,u32,u32,ptr]
        kernel.CreateFileW.restype = ptr
        kernel.GetFileInformationByHandleEx.argtypes = [ptr,C.c_int,ptr,u32]
        kernel.GetFileInformationByHandleEx.restype = C.c_int
        kernel.CloseHandle.argtypes = [ptr]
        handle = kernel.CreateFileW(str(directory_path),1,7,None,3,0x02200000,None)
        if handle == ptr(-1).value: raise C.WinError(C.get_last_error())
        try:
            small = C.create_string_buffer(80)
            if not kernel.GetFileInformationByHandleEx(handle,14,small,len(small)) and C.get_last_error() not in (18,122,234):
                raise C.WinError(C.get_last_error())
            for name in CREATED:
                with (directory_path/name).open('x+b') as stream:
                    payload = guest_payload(name)
                    if stream.write(payload) != len(payload): raise ValueError('Short native write')
                    stream.flush(); os.fsync(stream.fileno())
            buffer = C.create_string_buffer(64*1024); restart = True; names = []
            entry = struct.Struct('<II32xqqIII')
            while True:
                if not kernel.GetFileInformationByHandleEx(handle,15 if restart else 14,buffer,len(buffer)):
                    if C.get_last_error() == 18: break
                    raise C.WinError(C.get_last_error())
                restart = False; offset = 0
                while True:
                    step,_,_,_,_,length,_ = entry.unpack_from(buffer,offset)
                    if length%2 or offset+entry.size+length > len(buffer): raise ValueError('Bad native enumeration record')
                    name = C.wstring_at(C.addressof(buffer)+offset+entry.size,length//2)
                    if name not in ('.','..'): names.append(name)
                    if not step: break
                    if step < entry.size or offset+step >= len(buffer): raise ValueError('Bad native enumeration offset')
                    offset += step
            if sorted(names) != sorted(NAMES+CREATED): raise ValueError('Restarted same-handle enumeration omitted/duplicated names')
        finally: kernel.CloseHandle(handle)
        # FileExistsError previously covered both native exists codes; capture
        # them directly so a CRT errno translation cannot obscure the result.
        native_creation_refusal(kernel,directory_path/'CASETWIN',expected=(80,183))
        native_creation_refusal(kernel,directory_path/'must-refuse-mkdir',True)
        print('INDEXED_NATIVE_CREATE_ACK',flush=True)
    if sorted(p.name for p in directory_path.iterdir()) != sorted(NAMES+CREATED):
        raise ValueError('Native indexed namespace differs after creation/restart')
    for name in CREATED:
        if (directory_path/name).read_bytes() != guest_payload(name): raise ValueError('Native indexed data differs')
    print('INDEXED_NATIVE_CREATE_READ_ACK '+phase,flush=True)

def verify_guest(value):
    folder = Path(value).resolve()
    if not folder.is_relative_to((ROOT/'build/vm/standalone/indexed-create-runs').resolve()):
        raise ValueError('Expected the scoped generated indexed-create guest run')
    manifest = json.loads((folder/'fixture-manifest.json').read_text())
    with tempfile.TemporaryDirectory(dir=folder) as temporary:
        work = Path(temporary); image = work/'verify.raw'
        with (folder/'fixture.vhd').open('rb') as source,image.open('xb') as out:
            source.seek(1024**2); out.write(source.read(64*1024**2))
        before = command('e2fsck','-fn',image)
        mount = work/'mnt'; mount.mkdir()
        command('mount','-t','ext4','-o','loop,rw,nodev,nosuid,noexec',image,mount)
        try:
            directory_path = mount/'indexed'
            acl_parent = mount/ACL_DIRECTORY
            expected_acl = manifest['default_acl']
            if (os.getxattr(acl_parent,'system.posix_acl_default').hex() != expected_acl['linux_xattr_hex'] or
                'system.posix_acl_access' in os.listxattr(acl_parent) or
                sorted(p.name for p in acl_parent.iterdir()) != [ACL_READABLE] or
                (acl_parent/ACL_READABLE).read_bytes() != ACL_PAYLOAD):
                raise ValueError('Linux default ACL, refused namespace or existing data changed')
            if sorted(p.name for p in directory_path.iterdir()) != sorted(NAMES+CREATED):
                raise ValueError('Linux indexed native names differ')
            for name in NAMES:
                if (directory_path/name).read_bytes() != b'': raise ValueError('Native create changed existing data')
            for name in CREATED:
                if (directory_path/name).read_bytes() != guest_payload(name): raise ValueError('Linux indexed native data differs')
                st = (directory_path/name).stat()
                if (st.st_uid,st.st_gid,st.st_nlink,st.st_mode&0o7777) != (0,0,1,0o644):
                    raise ValueError('Native administrator-created inode owner/mode/link mismatch')
            (directory_path/'linux-after-native.txt').write_bytes(b'Linux indexed write after Windows\n')
            os.sync()
        finally: command('umount',mount)
        after = command('e2fsck','-fn',image)
    (folder/'linux-results.json').write_text(json.dumps(dict(passed=True,e2fsck_before_linux=before,
        e2fsck_after_linux=after,exact_lookups=len(NAMES+CREATED),native_uid_gid_mode_links='passed',
        linux_write='passed',default_acl_preserved=True,default_acl_access_acl_absent=True,
        default_acl_refused_names_absent=True,default_acl_existing_data_preserved=True,
        fixture_sha256=manifest['fixture_sha256']),indent=2))

def crc32c(data, seed=0xffffffff):
    from check_lab_super_trace import CRC_TABLE
    for byte in data: seed = (seed >> 8) ^ CRC_TABLE[(seed ^ byte) & 255]
    return seed

def checksum(image, manifest, home, root=False):
    bs,offset = manifest['bytes'],manifest['inode_offset']
    if not struct.unpack_from('<I',image,1024+100)[0] & 0x400: return
    seed = (struct.unpack_from('<I',image,1024+624)[0] if struct.unpack_from('<I',image,1024+96)[0]&0x2000
            else crc32c(image[1024+104:1024+120]))
    seed = crc32c(struct.pack('<I',manifest['ino']),seed)
    seed = crc32c(image[offset+100:offset+104],seed)
    start = home*bs
    if root:
        limit,count = struct.unpack_from('<HH',image,start+32)
        value = crc32c(image[start:start+32+count*8],seed)
        value = crc32c(image[start+32+limit*8:start+36+limit*8]+bytes(4),value)
        struct.pack_into('<I',image,start+36+limit*8,value)
    else:
        struct.pack_into('<I',image,start+bs-4,crc32c(image[start:start+bs-12],seed))

def inode_checksum(image,manifest):
    if not struct.unpack_from('<I',image,1024+100)[0] & 0x400: return
    offset = manifest['inode_offset']; node = bytearray(image[offset:offset+256])
    seed = (struct.unpack_from('<I',image,1024+624)[0] if struct.unpack_from('<I',image,1024+96)[0]&0x2000
            else crc32c(image[1024+104:1024+120]))
    seed = crc32c(struct.pack('<I',manifest['ino']),seed)
    seed = crc32c(node[100:104],seed)
    node[124:126] = node[130:132] = bytes(2)
    value = crc32c(node,seed)
    struct.pack_into('<H',image,offset+124,value&0xffff)
    struct.pack_into('<H',image,offset+130,value>>16)

def logical_home(image,manifest,logical):
    offset = manifest['inode_offset']
    for i in range(struct.unpack_from('<H',image,offset+42)[0]):
        start,count,hi,lo = struct.unpack_from('<IHHI',image,offset+52+i*12)
        if start <= logical < start+count: return (hi<<32|lo)+logical-start
    raise ValueError('Missing inline directory extent')

def host(value):
    from build_indexed_create_host import build_host
    folder = directory(value)
    dll_path = build_host()
    dll = C.CDLL(str(dll_path))
    dll.TestIndexedCreate.argtypes = [C.c_void_p,C.c_uint64,C.c_uint32,C.c_void_p,C.c_uint32,C.c_ubyte,C.c_void_p]
    dll.TestIndexedCreate.restype = C.c_uint32
    dll.TestIndexedHash.argtypes = [C.c_void_p,C.c_uint32,C.c_void_p,C.c_uint32]
    dll.TestIndexedHash.restype = C.c_uint32
    reports = []
    for profile in PROFILES:
        label = profile[0]; manifest = json.loads((folder/f'{label}.json').read_text())
        original = (folder/f'{label}.raw').read_bytes()
        if hashlib.sha256(original).hexdigest() != manifest['sha256']: raise ValueError('Source image changed')
        bs,root = manifest['bytes'],manifest['root']
        def call(image,name,mode=0):
            encoded = name.encode('utf-16-le'); name_buffer = C.create_string_buffer(encoded)
            buffer = (C.c_ubyte*len(image)).from_buffer(image); counts = (C.c_uint32*11)()
            status = dll.TestIndexedCreate(buffer,len(image),manifest['ino'],name_buffer,len(encoded),mode,counts)
            return status,list(counts)
        refusals = []
        def refusal(image,name,expected,mode=0):
            before = bytes(image); status,counts = call(image,name,mode)
            if status != expected or image != before or any(counts):
                raise ValueError(f'{label}: unsafe refusal {name!r} {status:08x}, expected {expected:08x}, metrics {counts}')
            refusals.append(dict(name=name,status=f'{status:08x}',mode=mode,transaction_begins=0,bytes_unchanged=True))
        image = bytearray(original); successes = []
        for name in CREATED:
            status,counts = call(image,name)
            if status or counts[:3] != [1,1,1] or not counts[3] or not counts[4] or counts[5:9] != [1,1,1,1]:
                raise ValueError(f'{label}: production create failed {status:08x} metrics {counts}')
            if image[root*bs:(root+1)*bs] != original[root*bs:(root+1)*bs]: raise ValueError('Htree root changed')
            successes.append(dict(name=name,epoch_begins=counts[0],epoch_ends=counts[1],commits=counts[2],
                block_writes=counts[3],flushes=counts[4],parent_purges=counts[5],extent_invalidations=counts[6],
                cache_publications=counts[7],parent_version_increment=counts[8]))
        (folder/f'{label}-after.raw').write_bytes(image)
        for name in ('CaseTwin','CASETWIN','mäKINEN-日本.TXT'):
            refusal(bytearray(original),name,0xc0000035)
        refusal(bytearray(original),'no-mkdir',0xc00000bb,mode=1)
        for field,value,expected in ((30,1,0xc00000bb),(28,6,0xc00000bb),(34,0,0xc0000032)):
            damaged = bytearray(original); damaged[root*bs+field] = value
            refusal(damaged,'refused-new.txt',expected)
        # Valid root CRC with physically distinct leaves deliberately routed
        # to each other's ranges must fail the entry-hash validation.
        damaged = bytearray(original)
        first,second = struct.unpack_from('<I',damaged,root*bs+44)[0],struct.unpack_from('<I',damaged,root*bs+52)[0]
        struct.pack_into('<I',damaged,root*bs+44,second); struct.pack_into('<I',damaged,root*bs+52,first)
        checksum(damaged,manifest,root,True)
        refusal(damaged,'misrouted-new.txt',0xc0000032)
        # Discover the canonical leaf, then retain all its names while replacing
        # slack with individually too-small unused records. Other leaves retain
        # room: creation must not insert into an incorrectly routed leaf.
        probe = bytearray(original); status,counts = call(probe,'full-routed-leaf.txt',mode=2)
        if status or probe != original: raise ValueError('Read-only slot probe failed')
        home = counts[9]; start = home*bs; end = bs-(12 if profile[5] else 0)
        damaged = bytearray(original); struct.pack_into('<H',damaged,start+4,0)
        checksum(damaged,manifest,home)
        refusal(damaged,'bad-record-new.txt',0xc0000032)
        if profile[5]:
            damaged = bytearray(original); damaged[start+bs-1] ^= 1
            refusal(damaged,'bad-checksum-new.txt',0xc0000032)
        records = []; offset = 0
        while offset < end:
            number,length,size,kind = struct.unpack_from('<IHBB',original,start+offset)
            if number:
                used = (8+size+3)&~3
                records.append(bytearray(original[start+offset:start+offset+used]))
                struct.pack_into('<H',records[-1],4,used)
            offset += length
        used = sum(map(len,records)); remaining = end-used
        if remaining < 24: raise ValueError('Fixture lacks intended source slack')
        if remaining%12 in (4,8):
            extra = remaining%12; records[-1] += bytes(extra)
            struct.pack_into('<H',records[-1],4,len(records[-1])); remaining -= extra
        dense = b''.join(records)+struct.pack('<IHBB4x',0,12,0,0)*(remaining//12)
        damaged = bytearray(original); damaged[start:start+end] = dense
        checksum(damaged,manifest,home)
        refusal(damaged,'full-routed-leaf.txt',0xc00000bb)
        # A hole of exactly the required length, and an occupied record with
        # exactly that much slack, exercise both insertion encodings. These
        # modeled layouts preserve every original filename/inode association.
        for split in (False,True):
            name = 'full-routed-leaf.txt'; required = (8+len(name)+3)&~3
            records_copy = [bytearray(record[:(8+record[6]+3)&~3]) for record in records]
            for record in records_copy: struct.pack_into('<H',record,4,len(record))
            available = end-sum(map(len,records_copy))-required
            if available < 0: raise ValueError('Boundary test lacks source space')
            if available%12:
                extra = available%12; records_copy[0] += bytes(extra)
                struct.pack_into('<H',records_copy[0],4,len(records_copy[0])); available -= extra
            if split:
                records_copy[-1] += bytes(required)
                struct.pack_into('<H',records_copy[-1],4,len(records_copy[-1]))
                boundary = b''.join(records_copy)
            else:
                boundary = b''.join(records_copy)+struct.pack('<IHBB',0,required,0,0)+bytes(required-8)
            boundary += struct.pack('<IHBB4x',0,12,0,0)*(available//12)
            modeled = bytearray(original); modeled[start:start+end] = boundary
            checksum(modeled,manifest,home)
            status,selected = call(bytearray(modeled),name,mode=2)
            position = selected[10]
            if status or selected[9] != home: raise ValueError('Boundary test selected the wrong leaf')
            ino,length,size,_ = struct.unpack_from('<IHBB',modeled,start+position)
            if split:
                if not ino or length-((8+size+3)&~3) != required:
                    raise ValueError('Boundary test did not select exactly sufficient occupied-record slack')
            elif ino or length != required:
                raise ValueError('Boundary test did not select an exactly sufficient unused record')
            status,counts = call(modeled,name)
            if status or counts[:3] != [1,1,1] or counts[8] != 1:
                raise ValueError(f'Exact slack/hole boundary failed {status:08x}, split={split}')
        # Modeled collision continuation: both H|1 leaves are empty, and H's
        # canonical first leaf has space. Linux probes the first leaf, then
        # visits continuation leaves if needed; the root must remain unchanged.
        collision_name = 'collision-chain-new.txt'; encoded = collision_name.encode()
        hash_value = dll.TestIndexedHash(C.create_string_buffer(original[1024:2048]),profile[2],
            C.create_string_buffer(encoded),len(encoded))
        collision = bytearray(original)
        struct.pack_into('<I',collision,manifest['inode_offset']+4,4*bs)
        inode_checksum(collision,manifest)
        collision[root*bs+32:(root+1)*bs] = bytes(bs-32)
        limit = (bs-32-(8 if profile[5] else 0))//8
        struct.pack_into('<HH',collision,root*bs+32,limit,3)
        for i in range(3):
            if i: struct.pack_into('<I',collision,root*bs+32+i*8,hash_value|1)
            struct.pack_into('<I',collision,root*bs+36+i*8,i+1)
            physical = logical_home(collision,manifest,i+1)
            block = bytearray(bs); struct.pack_into('<IHBB',block,0,0,end,0,0)
            if profile[5]: struct.pack_into('<IHBBI',block,bs-12,0,12,0,0xde,0)
            collision[physical*bs:(physical+1)*bs] = block
            checksum(collision,manifest,physical)
        checksum(collision,manifest,root,True)
        snapshot = bytes(collision[root*bs:(root+1)*bs])
        status,counts = call(collision,collision_name,mode=2)
        if status or counts[9] != logical_home(collision,manifest,1):
            raise ValueError('Collision boundary did not choose first canonical leaf')
        status,counts = call(collision,collision_name)
        if status or collision[root*bs:(root+1)*bs] != snapshot:
            raise ValueError('Collision-chain insertion failed or changed the index')
        reports.append(dict(profile=label,source_sha256=manifest['sha256'],creates=successes,
            refusal_cases=refusals,root_unchanged=True,full_leaf_refused=True,
            modeled_hole_and_exact_slack='passed',modeled_collision_continuation='passed',
            scope='Actual namespace/meta_tx/JBD2 code; memory-only cache and I/O boundaries; no Windows mount/device claim'))
        print(f'{label}: 3 production creates + fail-closed routing/collision cases passed',flush=True)
    result = dict(passed=True,dll_sha256=hashlib.sha256(dll_path.read_bytes()).hexdigest(),profiles=reports)
    (folder/'host-results.json').write_text(json.dumps(result,indent=2))

def verify(value):
    folder = directory(value); reports = []
    for label,*_ in PROFILES:
        image = folder/f'{label}-after.raw'
        manifest = json.loads((folder/f'{label}.json').read_text())
        before = command('e2fsck','-fn',image)
        with tempfile.TemporaryDirectory(dir=folder) as temporary:
            mount = Path(temporary)
            command('mount','-t','ext4','-o','loop,rw,nodev,nosuid,noexec',image,mount)
            try:
                directory_path = mount/'indexed'
                if sorted(p.name for p in directory_path.iterdir()) != sorted(NAMES+CREATED):
                    raise ValueError('Linux indexed enumeration differs')
                for name in NAMES+CREATED:
                    if (directory_path/name).read_bytes() != b'': raise ValueError('Linux exact lookup/data differs')
                for name in CREATED:
                    st = (directory_path/name).stat()
                    if (st.st_uid,st.st_gid,st.st_nlink,st.st_mode&0o7777) != (1000,1000,1,0o644):
                        raise ValueError('Native-created inode identity/mode/link count differs')
                (directory_path/'linux-after-native.txt').write_bytes(b'Linux writes after native indexed insertion\n')
                os.sync()
            finally: command('umount',mount)
        after = command('e2fsck','-fn',image)
        reports.append(dict(profile=label,e2fsck_before_linux=before,e2fsck_after_linux=after,
            all_exact_lookups=len(NAMES+CREATED),native_uid_gid_mode_links='passed',linux_write='passed'))
        print(f'{label}: Linux exact lookup/enumeration/write + 2 strict fsck checks passed',flush=True)
    (folder/'linux-results.json').write_text(json.dumps(dict(passed=True,profiles=reports),indent=2))

def suite(value):
    folder = directory(value); folder.mkdir(parents=True,exist_ok=False)
    def linux_path(path):
        value = Path(path).resolve().as_posix()
        return '/mnt/'+value[0].lower()+value[2:]
    script = linux_path(Path(__file__))
    cleanup = []; failure = None
    try:
        print(command('wsl.exe','-d','Ubuntu','-u','root','--','python3',script,'prepare',linux_path(folder)),flush=True)
        host(folder)
        print(command('wsl.exe','-d','Ubuntu','-u','root','--','python3',script,'verify',linux_path(folder)),flush=True)
    except BaseException as error:
        failure = error
        raise
    finally:
        for label,*_ in PROFILES:
            for name in (f'{label}.raw',f'{label}-after.raw'):
                path = folder/name
                if path.exists():
                    if path.is_symlink() or path.stat().st_nlink != 1 or path.resolve().parent != folder:
                        raise ValueError('Refusing to delete an unexpected image ownership/target')
                    record = dict(name=name,bytes=path.stat().st_size,sha256=hashlib.sha256(path.read_bytes()).hexdigest())
                    path.unlink(); cleanup.append(record)
        (folder/'image-cleanup.json').write_text(json.dumps(dict(images=cleanup,guest_started=False,
            retained_images=0,failure=None if failure is None else str(failure)),indent=2))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('step',choices=('prepare','host','verify','suite','prepare-guest','guest','verify-guest'))
    parser.add_argument('directory',type=Path)
    parser.add_argument('--phase',choices=('Initial','AfterRestart'),default='Initial')
    args = parser.parse_args()
    if args.step == 'guest': guest(args.directory,args.phase)
    else: globals()[args.step.replace('-','_')](args.directory)

if __name__ == '__main__': main()
