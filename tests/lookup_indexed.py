"""Linux index extracts and production before/after lookup checks, without a VM."""
import argparse
import base64
import ctypes as C
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT/'build/lookup-check'
SPECIAL = ['CaseTwin', 'casetwin', 'Mäkinen-日本.txt', 'Äpfel.txt']
PROFILES = ('4k-md4', '1k-tea-seed', '4k-legacy-nocsum', '4k-unsigned')

def run(*command, accepted=(0,)):
    result = subprocess.run([str(x) for x in command], capture_output=True, text=True, encoding='utf-8')
    if result.returncode not in accepted:
        raise RuntimeError(f'{command}: {result.stdout}\n{result.stderr}')
    return result.stdout, result.stderr

def prepare():
    OUT.mkdir(parents=True, exist_ok=True)
    profiles = [('4k-md4', 4096, 1, 1, False, True, 5000),
        ('1k-tea-seed', 1024, 2, 1, True, True, 2000),
        ('4k-legacy-nocsum', 4096, 0, 1, False, False, 5000),
        ('4k-unsigned', 4096, 1, 2, False, True, 5000)]
    for label, bs, version, signedness, seed, csum, files in profiles:
        destination = OUT/f'linux-{label}.json'
        if destination.exists():
            previous = json.loads(destination.read_text())
            if (not destination.is_symlink() and previous.get('schema') == 1 and previous.get('profile') == label and
                previous.get('origin') == 'Linux e2fsprogs indexed directory'):
                print(f'{label}: retained unconsumed extract', flush=True)
                continue
            raise FileExistsError(destination)
        # The mountable image is owned only by this extraction and removed on
        # every exit. The small block extract is handed to the Windows check.
        with tempfile.TemporaryDirectory(dir=OUT) as temporary:
            work = Path(temporary); image = work/'source.raw'
            with image.open('xb') as stream: stream.truncate(32*1024**2)
            features = ','.join(('64bit','extent','metadata_csum' if csum else '^metadata_csum,^uninit_bg',
                '^orphan_file','metadata_csum_seed' if seed else '^metadata_csum_seed'))
            run('mke2fs','-q','-F','-t','ext4','-b',bs,'-I','256','-N','8192','-O',features,image)
            names = [f'file{i:05d}.txt' for i in range(files)] + SPECIAL
            algorithm = {0:'legacy',1:'half_md4',2:'tea'}[version]
            commands = [f'set_super_value def_hash_version {algorithm}', f'set_super_value flags {signedness}', 'mkdir /indexed']
            commands += [f'write /dev/null "/indexed/{name}"' for name in names]
            edits = work/'populate.txt'; edits.write_text('\n'.join(commands)+'\n')
            run('debugfs','-w','-f',edits,image)
            run('e2fsck','-fyD',image,accepted=(0,1))
            fsck, errors = run('e2fsck','-fn',image)
            mapping, _ = run('debugfs','-R','imap /indexed',image)
            match = re.search(r'Inode (\d+).*?located at block (\d+), offset (0x[0-9a-fA-F]+)',mapping,re.S)
            if not match: raise ValueError(mapping)
            number, table, slot = int(match[1]), int(match[2]), int(match[3],16)
            with image.open('rb') as stream:
                stream.seek(1024); superblock = stream.read(1024)
                stream.seek(table*bs+slot); raw = stream.read(256)
                count = struct.unpack_from('<I',raw,4)[0]//bs
                blocks = []
                for logical in range(count):
                    address, _ = run('debugfs','-R',f'bmap /indexed {logical}',image)
                    home = int(address.strip())
                    stream.seek(home*bs); blocks.append(stream.read(bs))
            if blocks[0][30] or blocks[0][28] != version or len(blocks) < 10:
                raise ValueError(f'Expected depth0 hash{version}, got depth{blocks[0][30]} hash{blocks[0][28]} blocks{len(blocks)}')
            entries = {}
            for block in blocks[1:]:
                offset, limit = 0, bs-(12 if csum else 0)
                while offset < limit:
                    ino, length, size, kind = struct.unpack_from('<IHBB',block,offset)
                    if ino: entries[block[offset+8:offset+8+size].decode('utf-8')] = ino
                    offset += length
            if set(entries) != set(names): raise ValueError('Linux fixture lost a name')
            record = dict(schema=1, profile=label, origin='Linux e2fsprogs indexed directory',
                bytes=bs, ino=number, block_count=len(blocks), entries=entries,
                super=base64.b64encode(superblock).decode(), inode=base64.b64encode(raw).decode(),
                blocks=base64.b64encode(b''.join(blocks)).decode(), e2fsck=fsck+errors,
                mountable_images_retained=False)
            destination.write_text(json.dumps(record))
            print(f'{label}: extracted {len(blocks)} logical blocks and {len(entries)} Linux names; fsck clean', flush=True)

def check(keep_samples=False):
    from build_lookup_host import build_host
    samples = [OUT/f'linux-{profile}.json' for profile in PROFILES]
    fixtures = []
    for profile,sample in zip(PROFILES,samples):
        if sample.is_symlink() or sample.stat().st_nlink != 1:
            raise ValueError('Expected a plain producer-owned sample')
        encoded = sample.read_bytes(); fixture = json.loads(encoded)
        if (fixture.get('schema') != 1 or fixture.get('origin') != 'Linux e2fsprogs indexed directory' or
            fixture.get('profile') != profile):
            raise ValueError('Unknown fixture ownership')
        fixtures.append((encoded,fixture))
    reports = []
    try:
        dll = C.CDLL(str(build_host()))
        u32, ptr = C.c_uint32, C.c_void_p
        dll.TestLookup.restype = u32
        dll.TestLookup.argtypes = [ptr,ptr,u32,ptr,u32,ptr,u32,u32,C.c_int32,ptr,ptr,ptr,ptr]
        dll.TestLookupHash.restype = u32
        dll.TestLookupHash.argtypes = [ptr,ptr,u32]
        dll.TestLookupChecksum.argtypes = [ptr,ptr,u32,ptr,C.c_ubyte]
        for sample,(encoded,fixture) in zip(samples,fixtures):
            sb, raw, original = [base64.b64decode(fixture[field]) for field in ('super','inode','blocks')]
            bs, number = fixture['bytes'], fixture['ino']
            def lookup(name, mode, blocks=original, superblock=sb, fault=-1):
                name = name.encode('utf-8') if isinstance(name,str) else name
                inode, reads, length = u32(),u32(),u32()
                canonical = C.create_string_buffer(256)
                data = [C.create_string_buffer(bytes(value)) for value in (superblock,raw,blocks,name)]
                status = dll.TestLookup(data[0],data[1],number,data[2],len(blocks)//bs,data[3],len(name),
                    mode,fault,C.byref(inode),C.byref(reads),canonical,C.byref(length))
                if any(buffer.raw[:len(value)] != value for buffer,value in zip(data,(superblock,raw,blocks,name))):
                    raise ValueError('Lookup changed caller-owned metadata')
                return status,inode.value,canonical.raw[:length.value],reads.value
            def checksum(block, root=False):
                target = (C.c_ubyte*len(block)).from_buffer(block)
                dll.TestLookupChecksum(C.create_string_buffer(sb),C.create_string_buffer(raw),number,target,root)
            names = sorted(fixture['entries'])
            selected = names[::max(1,len(names)//64)] + SPECIAL
            before, after = [], []
            for name in selected:
                old, new = lookup(name,0),lookup(name,1)
                if old[:3] != new[:3] or new[0] or new[1] != fixture['entries'][name]:
                    raise ValueError(f'Exact lookup identity changed: {name} {old} {new}')
                probe = lookup(name,2)
                if probe[0] or probe[1] != new[1] or probe[3] != 2:
                    raise ValueError(f'Expected root+one-leaf exact lookup: {name} {probe}')
                before.append(old[3]); after.append(new[3])
            fallbacks = [('CASETWIN',0xc0000035,None),
                ('mäKINEN-日本.TXT',0,'Mäkinen-日本.txt'),
                ('äPFEL.TXT',0,'Äpfel.txt'),('not-present.txt',0xc0000034,None)]
            for name,expected,canonical_name in fallbacks:
                old,new = lookup(name,0),lookup(name,1)
                if old[:3] != new[:3]: raise ValueError(f'Fold/miss fallback changed: {name}')
                if new[0] != expected or lookup(name,2)[0] != 0xc0000225:
                    raise ValueError(f'Expected the ordinary fallback result: {name} {new}')
                if canonical_name and (new[1] != fixture['entries'][canonical_name] or
                    new[2] != canonical_name.encode('utf-8')):
                    raise ValueError(f'Folded lookup changed canonical identity: {name}')
            # Empty collision leaves are valid after deletions. The exact
            # target lives beyond two continuation boundaries with hash|1.
            target = b'collision-target.txt'
            hash_value = dll.TestLookupHash(C.create_string_buffer(sb),target,len(target))
            root = bytearray(original[:bs]); struct.pack_into('<H',root,34,3)
            for i, logical in enumerate((1,2,3)):
                struct.pack_into('<I',root,36+i*8,logical)
                if i: struct.pack_into('<I',root,32+i*8,hash_value|1)
            checksum(root,True)
            tail = 12 if struct.unpack_from('<I',sb,100)[0]&0x400 else 0
            leaves = []
            for i in range(3):
                leaf = bytearray(bs)
                struct.pack_into('<IHBB',leaf,0,fixture['entries']['CaseTwin'] if i==2 else 0,bs-tail,len(target) if i==2 else 0,1 if i==2 else 0)
                if i==2: leaf[8:8+len(target)] = target
                if tail: struct.pack_into('<IHBBI',leaf,bs-12,0,12,0,0xde,0)
                checksum(leaf); leaves.append(leaf)
            collision = bytes(root)+b''.join(leaves)
            old,new = lookup(target,0,collision),lookup(target,1,collision)
            if old[:3] != new[:3] or new[0] or new[3] != 4:
                raise ValueError(f'Collision continuation was skipped: {old} {new}')
            corruptions = []
            for offset, value in ((30,1),(29,0),(28,6),(34,0),(32,0)):
                changed = bytearray(original); changed[offset] = value
                corruptions.append(changed)
            duplicate = bytearray(original)
            duplicate[44:48] = duplicate[36:40]
            root_image = bytearray(duplicate[:bs]); checksum(root_image,True); duplicate[:bs] = root_image
            corruptions.append(duplicate)
            leaf_number = entry_offset = None
            for logical in range(1,len(original)//bs):
                offset = 0
                while offset < bs-tail:
                    ino,length,size,kind = struct.unpack_from('<IHBB',original,logical*bs+offset)
                    if ino and original[logical*bs+offset+8:logical*bs+offset+8+size] == b'CaseTwin':
                        leaf_number,entry_offset = logical,offset
                    offset += length
            if leaf_number is None: raise ValueError('Missing exact fixture target')
            broken = bytearray(original); struct.pack_into('<H',broken,leaf_number*bs+entry_offset+4,0)
            leaf_image = bytearray(broken[leaf_number*bs:(leaf_number+1)*bs])
            checksum(leaf_image); broken[leaf_number*bs:(leaf_number+1)*bs] = leaf_image
            corruptions.append(broken)
            for changed in corruptions:
                if lookup('CaseTwin',2,changed)[0] != 0xc0000225:
                    raise ValueError('Malformed/unsupported root used the hint')
                if lookup('CaseTwin',0,changed)[:3] != lookup('CaseTwin',1,changed)[:3]:
                    raise ValueError('Unsupported layout fallback changed lookup')
            bad_checksums = []
            if tail:
                broken = bytearray(original); broken[bs-1] ^= 1; bad_checksums.append(broken)
                broken = bytearray(original); broken[(leaf_number+1)*bs-1] ^= 1; bad_checksums.append(broken)
            for changed in bad_checksums:
                if lookup('CaseTwin',2,changed)[0] != 0xc0000032:
                    raise ValueError('Confirmed bad checksum did not report corruption')
                status,inode,_,_ = lookup('CaseTwin',1,changed)
                if status != 0xc0000032 or inode:
                    raise ValueError('Confirmed bad checksum fell back to unchecked scan')
                if lookup('CaseTwin',0,changed)[0]:
                    raise ValueError('Checksum case did not exercise the unchecked baseline acceptance')
            if lookup('CaseTwin',2,fault=0)[0] != 0xc0000225:
                raise ValueError('Failed index read produced an exact hit')
            if lookup('CaseTwin',0,fault=0)[:3] != lookup('CaseTwin',1,fault=0)[:3]:
                raise ValueError('I/O failure fallback changed status')
            if lookup('CaseTwin',0,fault=leaf_number)[:3] != lookup('CaseTwin',1,fault=leaf_number)[:3]:
                raise ValueError('Leaf I/O failure fallback changed status')
            reports.append(dict(profile=fixture['profile'], sample_sha256=hashlib.sha256(encoded).hexdigest(),
                linux_fixture_e2fsck=fixture['e2fsck'],
                directory_entries=len(names), directory_blocks=len(original)//bs, exact_cases=len(selected),
                linear_block_lookups=sum(before), indexed_block_lookups=sum(after),
                mean_linear=sum(before)/len(before), mean_indexed=sum(after)/len(after),
                collision_continuation='passed', case_fold_and_ambiguity='passed',
                valid_layout_fallback_cases=len(fallbacks),
                confirmed_bad_checksums_rejected=len(bad_checksums),
                malformed_or_unsupported_cases=len(corruptions), bounds_and_fallback='passed'))
    finally:
        if not keep_samples:
            for sample in samples: sample.unlink(missing_ok=True)
    (OUT/'lookup-results.json').write_text(json.dumps(reports,indent=2))
    print(json.dumps(reports,indent=2))

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('step',choices=('prepare','check'))
    parser.add_argument('--keep-samples',action='store_true')
    args = parser.parse_args()
    if args.step == 'prepare': prepare()
    else: check(args.keep_samples)
