"""Compile the actual linear directory enumerator and test it using RAM blocks."""
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build
sys.path.insert(0, str(ROOT / 'tests'))
from journal_replay import crc32c

SUCCESS = 0
OVERFLOW = 0x80000005
NO_MORE = 0x80000006
NO_SUCH = 0xc000000f
CORRUPT = 0xc0000032
DATA_ERROR = 0xc000009c
IO_ERROR = 0xc0000185
UNSUCCESSFUL = 0xc0000001
RESTART, SINGLE, INDEX = 1, 2, 4
INFO_LENGTH = {1: 64, 2: 68, 3: 94, 12: 12, 37: 104, 38: 80}


def compile_host(output, legacy=False):
    output.mkdir(parents=True, exist_ok=True)
    vc, sdk = build.msvc(), build.windows_sdk()
    wdk = build.windows_wdk(sdk)
    compiler = vc / 'bin/Hostx64/x64'
    km = wdk / 'Include' / build.KIT / 'km'
    includes = [build.SOURCE / 'include', build.SOURCE / 'include/linux', km, km / 'crt',
                sdk / 'Include' / build.KIT / 'shared', vc / 'include']
    flags = ['/nologo', '/c', '/O2', '/Oi', '/Gy', '/Zl', '/GS-', '/D_AMD64_', '/DAMD64',
             '/D_WIN64', '/D_WIN32_WINNT=0x0A00', '/DNTDDI_VERSION=0x0A000008', '/D__KERNEL__',
             '/DUNICODE', '/D_UNICODE', '/DNDEBUG', '/DWINNT=1', '/wd4996']
    sources = [ROOT / 'tests/directory_query_host.c', build.SOURCE / 'dir_cursor.c',
               build.SOURCE / 'ext4/ext4_csum.c', build.SOURCE / 'ext4/inode_codec.c',
               build.SOURCE / 'ext4/super_csum.c']
    if legacy:
        # Reconstruct only the former per-dirent fetch portion, leaving the
        # current formatter and surrounding query logic identical. This is a
        # measured read-call comparison, not an archived full-driver baseline.
        source = (build.SOURCE / 'dirctl.c').read_text()
        first = source.index('            const EXT4_DIR_RECORD *record;', source.index('cursor.Read = ReadDirectoryBlock;'))
        last = source.index('            if (!pDir->inode', first)
        former = '''            pDir = (PEXT2_DIR_ENTRY2)directoryBlock;
            RtlZeroMemory(pDir, sizeof(EXT2_DIR_ENTRY2));
            Status = Ext2ReadInode(IrpContext, Vcb, Mcb, ByteOffset, pDir,
                                    sizeof(EXT2_DIR_ENTRY2), FALSE, &EntrySize);
            if (!NT_SUCCESS(Status)) __leave;
            RecLen = pDir->rec_len ? ext3_rec_len_from_disk(pDir->rec_len) :
                BLOCK_SIZE - (ByteOffset & (BLOCK_SIZE - 1));

'''
        clone = output / 'dirctl_per_record.c'
        clone.write_text(source[:first] + former + source[last:])
        flags += [f'/DHOST_DIRCTL_SOURCE="{clone.as_posix()}"']
    subprocess.run([compiler / 'cl.exe', *flags, *[f'/I{x}' for x in includes], *sources], cwd=output, check=True)
    dll = output / 'directory-query.dll'
    lib = sdk / 'Lib' / build.KIT / 'um/x64'
    subprocess.run([compiler / 'link.exe', '/nologo', '/dll', '/noentry', '/nodefaultlib', '/opt:ref',
                    f'/out:{dll}', *[output / (p.stem + '.obj') for p in sources], lib / 'ntdll.lib',
                    lib / 'kernel32.lib', vc / 'lib/x64/vcruntime.lib', vc / 'lib/x64/libcmt.lib',
                    sdk / 'Lib' / build.KIT / 'ucrt/x64/ucrt.lib'], cwd=output, check=True)
    return C.WinDLL(str(dll))


def directory(entries, block_size=4096, checksums=False):
    """Standard ext4 dirents, with every record confined to its logical block."""
    blocks, block, previous, locations = [], bytearray(), None, []
    capacity = block_size - 12 if checksums else block_size
    def finish(block, previous):
        struct.pack_into('<H', block, previous + 4, capacity - previous)
        block = bytes(block) + bytes(capacity - len(block))
        if checksums:
            checksum = crc32c(bytes(range(16)) + struct.pack('<II', 11, 0) + block)
            block += struct.pack('<IHBBI', 0, 12, 0, 0xde, checksum)
        return block
    for inode, name in entries:
        name = name.encode('ascii')
        record = (8 + len(name) + 3) & ~3
        if len(block) + record > capacity:
            blocks.append(finish(block, previous))
            block, previous = bytearray(), None
        locations.append(len(blocks) * block_size + len(block))
        previous = len(block)
        block += struct.pack('<IHBB', inode, record, len(name), 1) + name + bytes(record - 8 - len(name))
    if block:
        blocks.append(finish(block, previous))
    return b''.join(blocks), locations


class Harness:
    def __init__(self, dll):
        self.dll = dll
        signatures = {'HostDirectoryReset': ([C.c_void_p, C.c_uint32, C.c_uint32, C.c_ubyte], None),
                      'HostDirectoryInode': ([C.c_uint32, C.c_uint64, C.c_uint32], None),
                      'HostDirectoryBlocks': ([C.c_uint32, C.c_uint64], None),
                      'HostDirectoryLink': ([C.c_uint32, C.c_uint32, C.c_uint32, C.c_uint32, C.c_ubyte, C.c_ubyte], None),
                      'HostDirectoryOpeningIdentity': ([C.c_uint32, C.c_uint32, C.c_uint32], None),
                      'HostDirectoryLinkIdentity': ([C.c_uint32, C.c_uint32, C.c_uint32], None),
                      'HostDirectoryLinkMetric': ([C.c_uint32], C.c_uint32),
                      'HostDirectoryChecksums': ([C.c_uint32], None),
                      'HostDirectoryIndex': ([C.c_ubyte, C.c_ubyte, C.c_int], None),
                      'HostDirectoryDxChange': ([], None),
                      'HostDirectoryReadFault': ([C.c_uint32, C.c_uint32], None),
                      'HostDirectoryFailInode': ([C.c_uint32], None),
                      'HostDirectoryFillBegin': ([C.c_void_p, C.c_uint32, C.c_uint32, C.c_ubyte], None),
                      'HostDirectoryFill': ([C.c_char_p, C.c_int, C.c_uint32, C.c_uint32], C.c_int),
                      'HostDirectoryFillStatus': ([], C.c_uint32),
                      'HostDirectoryFillFinish': ([], C.c_uint32),
                      'HostDirectoryQuery': ([C.c_void_p, C.c_uint32, C.c_ubyte, C.c_uint32, C.c_uint32, C.c_wchar_p], C.c_uint32)}
        for name, (args, ret) in signatures.items():
            getattr(dll, name).argtypes = args
            getattr(dll, name).restype = ret
        for suffix in ('Position', 'Information', 'Fetches', 'FetchBytes', 'InodeLoads', 'Lookups', 'Allocations', 'Decodes',
                       'DxCalls', 'DxReleases', 'DxRefills', 'InodeFlags'):
            fn = getattr(dll, 'HostDirectory' + suffix)
            fn.argtypes = []
            fn.restype = C.c_uint64 if suffix in ('Position', 'Information') else C.c_uint32

    def reset(self, image, entries, block_size=4096, root=False):
        self.image = C.create_string_buffer(image)
        self.dll.HostDirectoryReset(self.image, len(image), block_size, root)
        self.dll.HostDirectoryInode(2 if root else 11, 0, 0o40755)
        for inode, name in entries:
            self.dll.HostDirectoryInode(inode, inode * 113 + 7, 0o100644)

    def query(self, length=65536, flags=0, fi=2, index=0, pattern=None):
        # Canary checks detect writes outside the declared buffer, including
        # partial-name output when the first record cannot fit in full.
        storage = C.create_string_buffer(b'\xa7' * (length + 64))
        status = self.dll.HostDirectoryQuery(storage, length, flags, fi, index, pattern)
        assert storage.raw[length:length + 64] == b'\xa7' * 64
        actual = self.dll.HostDirectoryInformation()
        assert actual <= length
        return status, storage.raw[:actual]

    def position(self): return self.dll.HostDirectoryPosition()


def unpack(data, fi=2, partial=False):
    records, offset = [], 0
    while offset < len(data):
        header = INFO_LENGTH[fi]
        assert len(data) - offset >= header
        step, index = struct.unpack_from('<II', data, offset)
        name_length = struct.unpack_from('<I', data, offset + (8 if fi == 12 else 60))[0]
        available = min(name_length, len(data) - offset - header)
        assert available % 2 == 0
        if not partial: assert name_length == available
        name = data[offset + header:offset + header + available].decode('utf-16le')
        row = dict(name=name, index=index, name_bytes=name_length)
        if fi != 12:
            size, allocation, attributes = struct.unpack_from('<qqI', data, offset + 40)
            row.update(size=size, allocation=allocation, attributes=attributes)
        records.append(row)
        if not step: break
        assert step % 8 == 0 and step >= header + available and offset + step < len(data)
        offset += step
    return records


def main():
    output = ROOT / 'build/directory-query-check'
    output.mkdir(parents=True, exist_ok=True)
    lock = output / 'runner.lock'
    with lock.open('x') as stream: stream.write(str(os.getpid()))
    try:
        dll = compile_host(output / 'current')
        h = Harness(dll)
        entries = [(20 + i, f'file-{i:04d}.bin') for i in range(600)]
        image, offsets = directory(entries)
        h.reset(image, entries)
        status, data = h.query()
        rows = unpack(data)
        assert status == SUCCESS and [x['name'] for x in rows] == [x[1] for x in entries]
        assert [x['index'] for x in rows] == offsets
        assert all(x['size'] == inode * 113 + 7 for x, (inode, _) in zip(rows, entries))
        assert all(x['allocation'] == (x['size'] + 4095) // 4096 * 4096 for x in rows)
        logical_total = sum(x['size'] for x in rows)
        allocation_total = sum(x['allocation'] for x in rows)
        bulk_fetches = dll.HostDirectoryFetches()
        assert bulk_fetches == len(image) // 4096
        assert h.query()[0] == NO_MORE
        baseline = Harness(compile_host(output / 'former-per-record', legacy=True))
        baseline.reset(image, entries)
        former_status, former_data = baseline.query()
        assert former_status == SUCCESS and former_data == data
        former_fetches = baseline.dll.HostDirectoryFetches()
        assert former_fetches == len(entries)
        # Resume on exactly one full record: no duplicate or skipped dirents.
        h.reset(image, entries)
        names, queries = [], 0
        while True:
            status, data = h.query(104)
            queries += 1
            if status == NO_MORE: break
            assert status == SUCCESS
            names += [x['name'] for x in unpack(data)]
            assert queries <= 601
        assert names == [x[1] for x in entries]
        small_fetches = dll.HostDirectoryFetches()
        # Restart, single entry, and explicit directory byte-offset semantics.
        h.reset(image, entries)
        assert unpack(h.query(flags=SINGLE)[1])[0]['name'] == entries[0][1]
        assert unpack(h.query(flags=SINGLE)[1])[0]['name'] == entries[1][1]
        assert unpack(h.query(flags=RESTART | SINGLE)[1])[0]['name'] == entries[0][1]
        assert unpack(h.query(flags=INDEX | SINGLE, index=offsets[300])[1])[0]['name'] == entries[300][1]
        # Each supported information class, including directory names only.
        for fi in INFO_LENGTH:
            h.reset(image, entries)
            status, data = h.query(flags=SINGLE, fi=fi)
            assert status == SUCCESS and unpack(data, fi)[0]['name'] == entries[0][1]
            if fi == 12: assert dll.HostDirectoryInodeLoads() == 0 and dll.HostDirectoryLookups() == 0
            h.reset(image, entries)
            class_rows = []
            while True:
                status, data = h.query(512, fi=fi)
                if status == NO_MORE: break
                assert status == SUCCESS
                class_rows += unpack(data, fi)
                assert len(class_rows) <= len(entries)
            assert [x['name'] for x in class_rows] == [x[1] for x in entries]
            assert [x['index'] for x in class_rows] == offsets
            if fi != 12: assert sum(x['size'] for x in class_rows) == logical_total
            else: assert dll.HostDirectoryInodeLoads() == 0 and dll.HostDirectoryLookups() == 0
        geometry_fetches = {}
        for block_size in (1024, 2048, 4096):
            sized_image, sized_offsets = directory(entries, block_size)
            h.reset(sized_image, entries, block_size=block_size)
            status, data = h.query()
            assert status == SUCCESS and [x['index'] for x in unpack(data)] == sized_offsets
            fetched = dll.HostDirectoryFetches()
            assert fetched == len(sized_image) // block_size
            geometry_fetches[block_size] = fetched
        # Overflow returns a truncated first record and leaves its position for
        # a later adequate buffer. Too-short headers return no bytes.
        long_entries = [(33, 'a' * 255), (34, 'next')]
        long_image, _ = directory(long_entries)
        h.reset(long_image, long_entries)
        status, data = h.query(80)
        assert status == OVERFLOW and len(data) == 80 and h.position() == 0
        partial = unpack(data, partial=True)[0]
        assert partial['name'] == 'a' * 6 and partial['name_bytes'] == 510
        assert unpack(h.query(flags=SINGLE)[1])[0]['name'] == 'a' * 255
        h.reset(long_image, long_entries)
        assert h.query(67) == (OVERFLOW, b'') and h.position() == 0
        for fi, header in INFO_LENGTH.items():
            h.reset(long_image, long_entries)
            status, data = h.query(header + 12, fi=fi)
            assert status == OVERFLOW and h.position() == 0
            assert unpack(data, fi, partial=True)[0]['name_bytes'] == 510
            assert unpack(h.query(flags=SINGLE, fi=fi)[1], fi)[0]['name'] == 'a' * 255
        h.reset(image, entries)
        status, data = h.query(pattern='file-0300.bin')
        assert status == SUCCESS and [x['name'] for x in unpack(data)] == ['file-0300.bin']
        h.reset(image, entries)
        assert h.query(pattern='missing')[0] == NO_SUCH
        # Attribute and total-size accounting used by recursive folder size.
        special = [(40, 'folder'), (41, '.hidden'), (42, 'readonly'), (43, 'link')]
        special_image, _ = directory(special)
        h.reset(special_image, special)
        dll.HostDirectoryInode(40, 4096, 0o40755)
        dll.HostDirectoryInode(42, 123, 0o100444)
        dll.HostDirectoryInode(43, 9, 0o120777)
        rows = unpack(h.query()[1])
        assert rows[0]['attributes'] & 0x10 and rows[0]['size'] == 0
        assert rows[1]['attributes'] & 2 and rows[2]['attributes'] & 1
        assert rows[3]['attributes'] & 0x400 and rows[3]['size'] == 9
        # Production record formatting resolves a symlink only for a local
        # directory-type hint. The resolver is mocked here; independent path
        # and guest tests exercise actual link decoding and traversal.
        links = [(70, 'bin'), (71, 'file-link'), (72, 'dangling'), (73, 'private-link')]
        link_image, _ = directory(links)
        for cached in (False, True):
            for fi in INFO_LENGTH:
                h.reset(link_image, links)
                for slot, (number, name) in enumerate(links):
                    dll.HostDirectoryInode(number, 7 + slot, 0o120777)
                    dll.HostDirectoryLink(slot, number, 0o40755 if slot in (0, 3) else 0o100644,
                        0 if slot < 2 else (0xc0000034 if slot == 2 else 0xc0000022), cached, True)
                dll.HostDirectoryOpeningIdentity(2, 1000, 100)
                status, data = h.query(fi=fi)
                assert status == SUCCESS
                link_rows = unpack(data, fi)
                assert [row['name'] for row in link_rows] == [name for _, name in links]
                if fi == 12:
                    assert dll.HostDirectoryLinkMetric(0) == 0
                    assert dll.HostDirectoryInodeLoads() == 0 and dll.HostDirectoryLookups() == 0
                    continue
                assert [row['size'] for row in link_rows] == [7, 8, 9, 10]
                assert all(row['attributes'] & 0x400 for row in link_rows)
                assert [bool(row['attributes'] & 0x10) for row in link_rows] == [True, False, False, False]
                assert [dll.HostDirectoryLinkMetric(i) for i in range(4)] == [4, 1000, 100, 2]
                assert dll.HostDirectoryLinkMetric(4) == 0x410  # Shared cached hint is untouched.
                assert dll.HostDirectoryLinkMetric(5) == dll.HostDirectoryLinkMetric(6) == 1
                if fi in (2, 3, 37, 38):
                    assert struct.unpack_from('<I', data, 64)[0] == 0xa000000c
                if fi in (37, 38):
                    assert struct.unpack_from('<q', data, 96 if fi == 37 else 72)[0] == 70
        h.reset(link_image, links)
        dll.HostDirectoryInode(70, 7, 0o120777)
        dll.HostDirectoryLink(0, 70, 0o40755, 0, True, True)
        dll.HostDirectoryOpeningIdentity(0, 0, 0)
        unknown = unpack(h.query(flags=SINGLE)[1])[0]
        assert unknown['attributes'] & 0x400 and not unknown['attributes'] & 0x10
        assert dll.HostDirectoryLinkMetric(0) == 0
        h.reset(link_image, links)
        dll.HostDirectoryInode(70, 7, 0o120777)
        dll.HostDirectoryLink(0, 70, 0o40700, 0, True, False)
        dll.HostDirectoryLinkIdentity(0, 1000, 2000)
        dll.HostDirectoryOpeningIdentity(2, 1000, 100)
        assert unpack(h.query(flags=SINGLE)[1])[0]['attributes'] & 0x10
        dll.HostDirectoryOpeningIdentity(2, 0xffffffff, 0xffffffff)
        assert not unpack(h.query(flags=SINGLE | RESTART)[1])[0]['attributes'] & 0x10
        dll.HostDirectoryOpeningIdentity(1, 0xffffffff, 0xffffffff)
        assert unpack(h.query(flags=SINGLE | RESTART)[1])[0]['attributes'] & 0x10
        assert dll.HostDirectoryLinkMetric(4) == 0x400
        assert dll.HostDirectoryLinkMetric(5) == dll.HostDirectoryLinkMetric(6) == 1
        h.reset(image, entries)
        dll.HostDirectoryInode(20, 1 << 40, 0o100644)
        dll.HostDirectoryBlocks(20, 16)
        first = unpack(h.query(flags=SINGLE)[1])[0]
        assert first['size'] == 1 << 40 and first['allocation'] == 8192
        # Deleted/free slots are consumed without inode loads or fake entries.
        free_image, _ = directory([(0, 'unused'), (44, 'kept')])
        h.reset(free_image, [(44, 'kept')])
        assert [x['name'] for x in unpack(h.query()[1])] == ['kept']
        assert dll.HostDirectoryInodeLoads() == 1
        invalid = []
        for description, mutate in (
            ('zero record length', lambda x: struct.pack_into('<H', x, 4, 0)),
            ('short record', lambda x: struct.pack_into('<H', x, 4, 4)),
            ('unaligned record', lambda x: struct.pack_into('<H', x, 4, 13)),
            ('cross-block record', lambda x: struct.pack_into('<H', x, 4, 4100)),
            ('name outside record', lambda x: struct.pack_into('<H', x, 4, 8)),
            ('invalid inode', lambda x: struct.pack_into('<I', x, 0, 8192)),
            ('live nameless record', lambda x: x.__setitem__(6, 0)),
        ):
            corrupt = bytearray(image)
            mutate(corrupt)
            h.reset(bytes(corrupt), entries)
            status, data = h.query()
            assert status == CORRUPT and not data and h.position() == 0, (description, hex(status))
            invalid.append(description)
        h.reset(image, entries)
        assert h.query(flags=INDEX, index=1)[0] == CORRUPT
        corrupt = bytearray(image)
        struct.pack_into('<H', corrupt, 4096 + 4, 0)
        h.reset(bytes(corrupt), entries)
        status, prefix = h.query()
        assert status == CORRUPT and len(unpack(prefix)) > 0  # Prefix remains terminated.
        h.reset(image[:7], entries)
        assert h.query()[0] == CORRUPT
        h.reset(image, entries)
        dll.HostDirectoryReadFault(1, 0)
        assert h.query()[0] == DATA_ERROR
        h.reset(image, entries)
        dll.HostDirectoryReadFault(0, 1)
        assert h.query()[0] == IO_ERROR
        # Metadata errors cannot turn into a successful skipped name. Preserve
        # and terminate any valid prefix, then resume at the exact failed entry.
        for failed_index in (0, 3):
            h.reset(image, entries)
            dll.HostDirectoryFailInode(entries[failed_index][0])
            status, prefix = h.query()
            assert status == UNSUCCESSFUL
            assert [x['name'] for x in unpack(prefix)] == [x[1] for x in entries[:failed_index]]
            assert h.position() == offsets[failed_index]
            assert h.query() == (UNSUCCESSFUL, b'') and h.position() == offsets[failed_index]
            dll.HostDirectoryFailInode(0)
            status, data = h.query()
            assert status == SUCCESS
            assert [x['name'] for x in unpack(data)] == [x[1] for x in entries[failed_index:]]
        h.reset(image, entries)
        dll.HostDirectoryFailInode(20)
        status, data = h.query(fi=12)
        assert status == SUCCESS and len(unpack(data, 12)) == 600
        assert dll.HostDirectoryInodeLoads() == 0
        # Independently construct standard metadata_csum leaf tails and CRCs;
        # link the production ext4_csum/inode_codec/super_csum implementations.
        checksum_image, _ = directory(entries, checksums=True)
        checksum_seed = crc32c(bytes(range(16)))
        h.reset(checksum_image, entries)
        dll.HostDirectoryChecksums(checksum_seed)
        status, data = h.query()
        assert status == SUCCESS and [x['name'] for x in unpack(data)] == [x[1] for x in entries]
        assert dll.HostDirectoryFetches() == len(checksum_image) // 4096
        checksum_rejections = []
        for description, offset in [('first-leaf single-bit payload', 32),
                                     ('later-leaf single-bit payload', 4096 + 32),
                                     ('tail magic', 4096 - 5), ('tail reserved', 4096 - 12),
                                     ('tail checksum', 4096 - 1)]:
            corrupt = bytearray(checksum_image)
            corrupt[offset] ^= 1
            h.reset(bytes(corrupt), entries)
            dll.HostDirectoryChecksums(checksum_seed)
            assert h.query()[0] == CORRUPT, description
            checksum_rejections.append(description)
        h.reset(checksum_image[:4095], entries)
        dll.HostDirectoryChecksums(checksum_seed)
        assert h.query()[0] == CORRUPT
        h.reset(checksum_image, entries)
        dll.HostDirectoryChecksums(checksum_seed)
        dll.HostDirectoryReadFault(1, 0)
        assert h.query()[0] == CORRUPT
        # Exercise the actual common callback used by indexed enumeration too:
        # one fixed UTF-16 scratch buffer, one decode and zero pool allocations
        # per name. This does not pretend to test the htree index traversal.
        h.reset(image, entries)
        fill_buffer = C.create_string_buffer(65536)
        dll.HostDirectoryFillBegin(fill_buffer, len(fill_buffer), 2, 0)
        for (inode, name), offset in zip(entries, offsets):
            assert dll.HostDirectoryFill(name.encode(), len(name), offset, inode) == 0
            assert dll.HostDirectoryFillStatus() == SUCCESS
        filled = dll.HostDirectoryFillFinish()
        assert [x['name'] for x in unpack(fill_buffer.raw[:filled])] == [x[1] for x in entries]
        assert dll.HostDirectoryAllocations() == 0 and dll.HostDirectoryDecodes() == len(entries)
        for invalid_length in (0, 256, -1):
            dll.HostDirectoryFillBegin(fill_buffer, len(fill_buffer), 2, 0)
            assert dll.HostDirectoryFill(b'x' * 256, invalid_length, 0, 20) < 0
            assert dll.HostDirectoryFillStatus() == CORRUPT
        # Root dot suppression and the valid empty-root wildcard fallback.
        dots = [(2, '.'), (2, '..'), (50, 'child')]
        dot_image, _ = directory(dots)
        h.reset(dot_image, dots, root=True)
        assert [x['name'] for x in unpack(h.query()[1])] == ['child']
        h.reset(dot_image, dots)
        assert [x['name'] for x in unpack(h.query()[1])] == ['.', '..', 'child']
        empty_image, _ = directory(dots[:2])
        h.reset(empty_image, dots[:2], root=True)
        assert [x['name'] for x in unpack(h.query()[1])] == ['.']
        assert h.query()[0] == NO_MORE
        # Production HTREE routing is compiled in; its traversal alone is a
        # deterministic mock. Feature advertisement does not index a directory.
        one_image, _ = directory(entries[:3])
        h.reset(one_image, entries[:3])
        dll.HostDirectoryIndex(1, 0, 0)
        assert len(unpack(h.query()[1])) == 3
        assert dll.HostDirectoryDxCalls() == 0 and dll.HostDirectoryFetches() == 1
        h.reset(image, entries)
        dll.HostDirectoryIndex(1, 1, 0)
        assert unpack(h.query()[1])[0]['name'] == 'indexed'
        assert dll.HostDirectoryDxCalls() == 1 and dll.HostDirectoryFetches() == 0
        # A too-small first buffer leaves the cookie at zero with cached htree
        # names. Restart must release that state even though the cookie did not
        # change, then refill from the current namespace. Plain continuation and
        # explicit-index precedence must retain their former behavior.
        h.reset(image, entries)
        dll.HostDirectoryIndex(1, 1, 0)
        assert h.query(length=60)[0] == OVERFLOW and h.position() == 0
        assert dll.HostDirectoryDxRefills() == 1
        dll.HostDirectoryDxChange()
        assert unpack(h.query()[1])[0]['name'] == 'indexed'
        assert dll.HostDirectoryDxReleases() == 0 and dll.HostDirectoryDxRefills() == 1
        assert unpack(h.query(flags=RESTART)[1])[0]['name'] == 'changed'
        assert dll.HostDirectoryDxReleases() == 1 and dll.HostDirectoryDxRefills() == 2
        # This path starts and ends at zero: no position-change heuristic can
        # substitute for releasing the cached tree on the explicit restart.
        h.reset(image, entries)
        dll.HostDirectoryIndex(1, 1, 0)
        assert h.query(length=60)[0] == OVERFLOW and h.position() == 0
        dll.HostDirectoryDxChange()
        assert unpack(h.query(flags=RESTART)[1])[0]['name'] == 'changed'
        assert dll.HostDirectoryDxReleases() == 1 and dll.HostDirectoryDxRefills() == 2
        h.reset(image, entries)
        dll.HostDirectoryIndex(1, 1, 0)
        assert h.query(length=60)[0] == OVERFLOW
        dll.HostDirectoryDxChange()
        assert unpack(h.query(flags=RESTART | INDEX, index=0)[1])[0]['name'] == 'indexed'
        assert dll.HostDirectoryDxReleases() == 0
        h.reset(image, entries)
        dll.HostDirectoryIndex(1, 1, -4094)  # ERR_BAD_DX_DIR, no linear fallback.
        assert h.query()[0] == CORRUPT
        assert dll.HostDirectoryDxCalls() == 1 and dll.HostDirectoryFetches() == 0
        assert dll.HostDirectoryInodeFlags() & 0x1000
        h.reset(image, entries)
        dll.HostDirectoryIndex(0, 1, 0)
        assert h.query()[0] == CORRUPT and dll.HostDirectoryDxCalls() == 0
        result = dict(actual_native_query_directory=True, actual_native_record_formatter=True,
                      directory_entries=len(entries), logical_directory_blocks=len(image) // 4096,
                      enumerated_logical_bytes=logical_total, enumerated_allocated_bytes=allocation_total,
                      block_size_fetches=geometry_fetches,
                      bulk_block_fetches=bulk_fetches, small_buffer_fetches=small_fetches,
                      former_per_record_fetches=former_fetches,
                      former_comparison='compiled reconstructed previous per-dirent read portion; current formatter and query semantics',
                      small_buffer_queries=queries, six_information_classes=True,
                      resume_flags=['restart', 'single', 'explicit index'],
                      first_oversize_name_resume=True, lengths_allocation_attributes=True,
                      common_indexed_fill_callback_entries=600, common_fill_name_pool_allocations=0,
                      common_fill_name_decodes=600, names_only_inode_loads_and_lookups=0,
                      symlink_directory_hints_from_opening_identity=True,
                      symlink_inode_size_id_and_tag_preserved=True,
                      dangling_denied_and_unknown_identity_links_visible=True,
                      symlink_hints_do_not_modify_shared_mcb=True,
                      warm_symlink_hint_changes_with_handle_identity=True,
                      root_dot_and_empty_root_behavior=True,
                      nonindexed_dir_index_feature_uses_linear=True, indexed_routing_and_bad_index_refusal=True,
                      explicit_indexed_restart_releases_cached_names_at_zero_cookie=True,
                      indexed_continuation_and_explicit_index_precedence_preserved=True,
                      independently_generated_valid_metadata_csum_leaves=True,
                      checksum_leaf_rejections=checksum_rejections + ['partial leaf', 'short transfer'],
                      invalid_records_refused=invalid + ['unaligned position'], read_faults_refused=True,
                      inode_load_failures_preserve_error_prefix_and_exact_resume=True,
                      source_sha256={str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                                     for p in [build.SOURCE / 'dirctl.c', build.SOURCE / 'dir_cursor.c',
                                               build.SOURCE / 'ext4/ext4_csum.c', build.SOURCE / 'ext4/inode_codec.c',
                                               build.SOURCE / 'ext4/super_csum.c']},
                      restrictions=['RAM block/inode and kernel-service mocks', 'htree traversal mocked; real routing tested',
                                    'ASCII charset mock', 'no live kernel scheduling or Explorer GUI'],
                      physical_devices_used=False, disk_images_created=False)
        (output / 'report.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result))
    finally:
        lock.unlink()


if __name__ == '__main__': main()
