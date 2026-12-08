"""Windows host tests. Run after tools/build.py. --report reuses a saved superblock."""
import argparse
import base64
import ctypes as C
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid

from build_host import ROOT, build_host

U32, U8, I32, I64, PTR = C.c_uint32, C.c_ubyte, C.c_int32, C.c_int64, C.c_void_p
NO_ID = 0xffffffff
REPORT = None


class Ids(C.Structure):
    _fields_ = [("uid", U32), ("gid", U32)]


class Row(C.Structure):
    _fields_ = [("ids", Ids), ("length", U32), ("sid", U8 * 68)]


class UnicodeString(C.Structure):
    _fields_ = [("length", C.c_ushort), ("maximum", C.c_ushort), ("buffer", PTR)]


class NameTests(unittest.TestCase):
    def encode(self, text):
        raw = text.encode("utf-16-le", errors="surrogatepass")
        source = C.create_string_buffer(raw)
        name = UnicodeString(len(raw), len(raw), C.cast(source, PTR))
        target, length = C.create_string_buffer(255), U32()
        status = DLL.Ext4NamespaceName(C.byref(name), target, C.byref(length))
        return status, target.raw[:length.value]

    def test_utf8_namespace_and_reader_roundtrip(self):
        for text in ("Mäkinen-日本-😀.txt", "Ωμέγα", "漢" * 85, "😀" * 63):
            with self.subTest(text=text[:24]):
                status, encoded = self.encode(text)
                self.assertEqual(status, 0)
                self.assertEqual(encoded, text.encode("utf-8"))
                raw = text.encode("utf-16-le")
                source, disk, decoded = C.create_string_buffer(raw), C.create_string_buffer(1024), C.create_string_buffer(1024)
                disk_bytes, decoded_bytes = U32(1024), U32(1024)
                self.assertEqual(DLL.TestUtf8Roundtrip(source, len(raw), disk, C.byref(disk_bytes),
                    decoded, C.byref(decoded_bytes)), 0)
                self.assertEqual(disk.raw[:disk_bytes.value], encoded)
                self.assertEqual(decoded.raw[:decoded_bytes.value], raw)

    def test_invalid_unicode_names_and_encoding(self):
        for text in ("漢" * 86, "😀" * 64, "\ud800", "\udc00", "bad\ud800x",
                     "", ".", "..", "a/b", "a\\b", "a:b", "a\0b"):
            self.assertLess(self.encode(text)[0], 0)
        for invalid in (b"\x80", b"\xc0\xaf", b"\xed\xa0\x80", b"\xf4\x90\x80\x80"):
            self.assertFalse(DLL.Ext4Utf8NamesEqual(invalid, len(invalid), invalid, len(invalid)))

    def test_unicode_case_lookup(self):
        for a, b, expected in (("Mäkinen", "MÄKINEN", True), ("日本😀", "日本😀", True),
                                ("ɐ", "Ɐ", True), ("é", "e\u0301", False), ("東京", "京都", False)):
            first, second = a.encode("utf-8"), b.encode("utf-8")
            self.assertEqual(bool(DLL.Ext4Utf8NamesEqual(first, len(first), second, len(second))), expected)


def row(rid=1001, uid=1000, gid=1000):
    sid = bytes([1, 2, 0, 0, 0, 0, 0, 5]) + struct.pack("<II", 21, rid)
    record = Row(Ids(uid, gid), len(sid))
    record.sid[:len(sid)] = sid
    return record


def prototype(name, result, *args):
    func = getattr(DLL, name)
    func.restype = result
    func.argtypes = args
    return func


def crc32c(data, crc=0xffffffff):
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82f63b78 if crc & 1 else 0)
    return crc


def make_fs(path, block_size):
    program = shutil.which("mke2fs")
    if not program:
        raise RuntimeError("mke2fs is required for the image checks")
    size = 32 * 1024 * 1024
    with path.open("wb") as stream:
        stream.truncate(size)
    env = os.environ.copy()
    config = Path(program).with_name("mke2fs.conf")
    if config.exists():
        env["MKE2FS_CONFIG"] = str(config)
    subprocess.run([program, "-q", "-F", "-t", "ext4", "-b", str(block_size), "-I", "256",
                    "-O", "64bit,extent,metadata_csum", path], env=env, check=True)
    with path.open("rb") as stream:
        stream.seek(1024)
        return stream.read(1024), size


class AtomicityTests(unittest.TestCase):
    def test_scsi_flush_requires_good_complete_target_response(self):
        check = prototype("Ext4CheckScsiFlushResult", I32, PTR, U32, U32)
        packet = bytearray(120)
        struct.pack_into('<H', packet, 0, 56)
        packet[6], packet[8], packet[36] = 10, 2, 0x35
        struct.pack_into('<I', packet, 32, 56)
        def result(data=packet, returned=56, capacity=120):
            return check(C.create_string_buffer(bytes(data)), returned, capacity)
        self.assertEqual(result(), 0)
        for value in range(1, 256):
            changed = packet.copy(); changed[2] = value
            self.assertLess(result(changed), 0)
        for returned in range(56):
            self.assertLess(result(returned=returned), 0)
        for offset, value in ((0, 55), (6, 16), (8, 0), (12, 1), (24, 56),
                              (32, 55), (36, 0x91), (37, 2), (45, 1)):
            changed = packet.copy(); changed[offset] = value
            self.assertLess(result(changed), 0)
        changed = packet.copy(); changed[7] = 64
        self.assertLess(result(changed), 0)  # Advertised sense was not returned.
        self.assertEqual(result(changed, returned=120), 0)
        changed[56] = 0x70
        self.assertLess(result(changed, returned=120), 0)
        changed[7] = 65
        self.assertLess(result(changed, returned=120), 0)
        self.assertLess(result(returned=121), 0)
        self.assertLess(result(capacity=55), 0)
        self.assertLess(check(None, 56, 120), 0)

    def test_ata_flush_requires_device_completion(self):
        check = prototype("Ext4CheckAtaFlushResult", I32, U8, U32)
        self.assertEqual(check(0x50, 0), 0)
        self.assertEqual(check(0x40, 0), 0)
        for value in (0x00, 0x80, 0xea, 0x51, 0x70, 0x58, 0xd0):
            self.assertLess(check(value, 0), 0)
        self.assertLess(check(0x50, 512), 0)

    def test_primary_superblock_atomicity(self):
        check = prototype("Ext4CheckAtomicGeometry", I32, U32, U32, U32, C.c_uint64, C.c_uint64, U32, U8)
        size = 64 * 1024**2
        self.assertLess(check(512, 512, 0, 1024**2, size, 4096, True), 0)
        for block in (1024, 2048, 4096):
            self.assertEqual(check(512, 4096, 0, 1024**2, size, block, True), 0)
        self.assertEqual(check(4096, 4096, 0, 1024**2, size, 4096, True), 0)
        self.assertEqual(check(512, 1024, 0, 1024**2, size, 4096, True), 0)
        for logical, physical, device, start, length, block in (
                (512, 4096, 0, 2560, size, 4096),  # checksum crosses physical boundary
                (512, 4096, 0, 512, size, 4096),  # partition shares physical sector with neighbor
                (512, 4096, 0, 1024**2, size - 512, 4096),
                (4096, 4096, 0, 1024**2, size, 1024),
                (512, 4096, 0xffffffff, 1024**2, size, 4096),
                (512, 0, 0, 1024**2, size, 4096),
                (512, 3072, 0, 1024**2, size, 4096)):
            self.assertLess(check(logical, physical, device, start, length, block, True), 0)


class MountTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory(dir=ROOT / "build/tests") as directory:
            cls.images = {b: make_fs(Path(directory) / f"{b}.raw", b) for b in (1024, 2048, 4096)}

    def check(self, data, size, sector=512):
        result = (U32 * 5)()
        status = DLL.Ext2CheckMount(C.create_string_buffer(data), sector, size, result)
        return status, tuple(result)

    def test_three_e2fsprogs_block_sizes(self):
        for block, (data, size) in self.images.items():
            with self.subTest(block=block):
                status, result = self.check(data, size)
                self.assertEqual(status, 0)
                self.assertEqual(result[:3], (block, 256, 64))

    def test_header_integrity_and_partition_bounds(self):
        data, size = self.images[4096]
        for offset in (56, 120, 1020):
            damaged = bytearray(data)
            damaged[offset] ^= 16
            self.assertLess(self.check(bytes(damaged), size)[0], 0)
        self.assertLess(self.check(data, size - 4096)[0], 0)
        self.assertLess(self.check(data, size, 513)[0], 0)
        self.assertLess(self.check(self.images[1024][0], size, 4096)[0], 0)

    def test_consistent_but_unsupported_or_dirty_headers(self):
        data, size = self.images[4096]
        for offset, fmt, value in [(58, "H", 0), (58, "H", 3), (232, "I", 12),
                (32, "I", 0), (88, "H", 510), (254, "H", 32),
                (96, "I", struct.unpack_from("<I", data, 96)[0] | 4),
                (96, "I", struct.unpack_from("<I", data, 96)[0] | 0x20000),
                *[(100, "I", struct.unpack_from("<I", data, 100)[0] | bit)
                  for bit in (0x200, 0x8000, 0x10000)]]:
            with self.subTest(offset=offset, value=value):
                changed = bytearray(data)
                struct.pack_into("<" + fmt, changed, offset, value)
                struct.pack_into("<I", changed, 1020, crc32c(changed[:1020]))
                self.assertLess(self.check(bytes(changed), size)[0], 0)

    def test_recorded_partition(self):
        if not REPORT: self.skipTest("no saved partition header supplied")
        entry = json.loads(REPORT.read_text(encoding="utf-8-sig"))
        raw = base64.b64decode(entry["SuperblockBase64"], validate=True)
        self.assertEqual(len(raw), 1024)
        status, _ = self.check(raw, entry["PartitionBytes"], entry["SectorBytes"])
        self.assertEqual(status, 0)

    def test_explicit_seed_survives_uuid_change(self):
        append = prototype("TestAppendInode", I32, PTR, PTR, U32, U32, U32, U32, U32)
        image = ROOT / "build/tests/ext4-native-seeded-orphan-2k.vhd"
        if not image.exists():
            self.skipTest("generate the 2 KiB seeded fixture with tests/make_fixture.py")
        with image.open("rb") as stream:
            stream.seek(1024**2)
            disk = stream.read(64 * 1024**2)
        sb = bytearray(disk[1024:2048])
        table = struct.unpack_from("<I", disk, 2048 + 8)[0] * 2048
        root = disk[table + 256:table + 512]
        directory_block = struct.unpack_from("<I", root, 40 + 12 + 8)[0] * 2048
        offset, ino = 0, None
        while offset < 2048:
            number, length, size = struct.unpack_from("<IHB", disk, directory_block + offset)
            self.assertGreaterEqual(length, 8)
            if disk[directory_block + offset + 8:directory_block + offset + 8 + size] == b"group.txt":
                ino = number
                break
            offset += length
        self.assertIsNotNone(ino)
        self.assertLess(ino, struct.unpack_from("<I", sb, 40)[0])
        inode_offset = table + (ino - 1) * 256
        raw = bytearray(disk[inode_offset:inode_offset + 256])
        sb[104:120] = uuid.uuid4().bytes
        struct.pack_into("<I", sb, 1020, crc32c(sb[:1020]))
        out = C.create_string_buffer(bytes(raw), 256)
        self.assertEqual(append(C.create_string_buffer(bytes(sb)), out, 256, ino, 6, 8, 1796126400), 0)
        result = bytearray(out.raw)
        self.assertEqual(result[160:], raw[160:])
        provided = struct.unpack_from("<H", result, 124)[0] | struct.unpack_from("<H", result, 130)[0] << 16
        result[124:126] = bytes(2)
        result[130:132] = bytes(2)
        checksum = crc32c(struct.pack("<II", ino, struct.unpack_from("<I", result, 100)[0]),
                          struct.unpack_from("<I", sb, 624)[0])
        self.assertEqual(provided, crc32c(result, checksum))
        struct.pack_into("<I", sb, 96, struct.unpack_from("<I", sb, 96)[0] & ~0x2000)
        struct.pack_into("<I", sb, 1020, crc32c(sb[:1020]))
        self.assertLess(append(C.create_string_buffer(bytes(sb)), C.create_string_buffer(bytes(raw)),
                               256, ino, 6, 8, 1796126400), 0)

    def test_linux_orphan_blocks(self):
        check = prototype("Ext4CheckOrphanBlock", I32, PTR, U32, U32, C.c_uint64, PTR, U32)
        image = ROOT / "build/tests/ext4-native-seeded-orphan-2k.vhd"
        if not image.exists(): self.skipTest("generate the seeded orphan-file fixture with tests/make_fixture.py")
        with image.open("rb") as stream:
            stream.seek(1024**2)
            disk = stream.read(64 * 1024**2)
        sb = disk[1024:2048]
        ino = struct.unpack_from("<I", sb, 640)[0]
        for invalid_inode in (0, struct.unpack_from("<I", sb, 224)[0], struct.unpack_from("<I", sb, 0)[0] + 1):
            bad = bytearray(sb)
            struct.pack_into("<I", bad, 640, invalid_inode)
            struct.pack_into("<I", bad, 1020, crc32c(bad[:1020]))
            self.assertLess(self.check(bytes(bad), len(disk))[0], 0)
        table = struct.unpack_from("<I", disk, 2048 + 8)[0] * 2048
        raw = disk[table + (ino - 1) * 256:table + ino * 256]
        generation = struct.unpack_from("<I", raw, 100)[0]
        first = struct.unpack_from("<I", raw, 60)[0]
        block = bytearray(disk[first * 2048:(first + 1) * 2048])
        self.assertEqual(check(C.create_string_buffer(sb), ino, generation, first,
                               C.create_string_buffer(bytes(block)), 2048), 0)
        for bound_ino, bound_generation, home in ((ino + 1, generation, first),
                                                  (ino, generation + 1, first), (ino, generation, first + 1)):
            self.assertLess(check(C.create_string_buffer(sb), bound_ino, bound_generation, home,
                                   C.create_string_buffer(bytes(block)), 2048), 0)
        damaged = bytearray(block)
        damaged[-1] ^= 1
        self.assertLess(check(C.create_string_buffer(sb), ino, generation, first,
                               C.create_string_buffer(bytes(damaged)), 2048), 0)
        struct.pack_into("<I", block, 0, ino + 1)
        seed = crc32c(struct.pack("<IIQ", ino, generation, first), struct.unpack_from("<I", sb, 624)[0])
        struct.pack_into("<I", block, 2044, crc32c(block[:-8], seed))
        self.assertEqual(check(C.create_string_buffer(sb), ino, generation, first,
                               C.create_string_buffer(bytes(block)), 2048), C.c_int32(0xc0000806).value)

    def test_windows_recognizes_disposable_vhd(self):
        image = ROOT / "build/tests/ext4-native.vhd"
        if not image.exists(): self.skipTest("disposable VHD has not been generated")
        class Type(C.Structure):
            _fields_ = [("device", U32), ("vendor", U8 * 16)]
        api = C.WinDLL("virtdisk")
        api.OpenVirtualDisk.argtypes = [PTR, C.c_wchar_p, U32, U32, PTR, PTR]
        api.GetVirtualDiskInformation.argtypes = [PTR, PTR, PTR, PTR]
        typ = Type(2, (U8 * 16).from_buffer_copy(uuid.UUID("ec984aec-a0f9-47e9-901f-71415a66345b").bytes_le))
        handle, params = PTR(), (U32 * 2)(1, 1)
        err = api.OpenVirtualDisk(C.byref(typ), str(image), 0x80000, 0, params, C.byref(handle))
        if err: raise C.WinError(err)
        try:
            info = C.create_string_buffer(128)
            struct.pack_into("<I", info, 0, 1)
            size = U32(C.sizeof(info))
            err = api.GetVirtualDiskInformation(handle, C.byref(size), info, None)
            if err: raise C.WinError(err)
            self.assertEqual(struct.unpack_from("<Q", info, 8)[0], image.stat().st_size - 512)
        finally:
            C.windll.kernel32.CloseHandle(handle)


class MapTests(unittest.TestCase):
    def setUp(self):
        DLL.TestResetStore()
        self.assertEqual(DLL.Ext2InitializeUserMap(None), 0)

    def tearDown(self):
        DLL.Ext2DestroyUserMap()

    def change(self, value, remove=False):
        size = C.c_size_t()
        return DLL.TestUserControl(2 if remove else 0, C.byref(value), C.sizeof(value), 0, C.byref(size))

    def rows(self):
        result = (Row * 128)()
        size = C.c_size_t()
        self.assertEqual(DLL.TestUserControl(1, result, 0, C.sizeof(result), C.byref(size)), 0)
        return [(r.ids.uid, r.ids.gid) for r in result[:size.value // C.sizeof(Row)]]

    def lookup(self, record):
        ids = Ids(NO_ID, NO_ID)
        DLL.Ext2LookupIds(record.sid, C.byref(ids))
        return ids.uid, ids.gid

    def test_migrate_provisioned_map_once(self):
        mapped = row(10, 1000, 1000)
        DLL.Ext2DestroyUserMap()
        DLL.TestProvisionLegacy(C.byref(mapped))
        self.assertEqual(DLL.Ext2InitializeUserMap(None), 0)
        self.assertEqual(self.lookup(mapped), (1000, 1000))
        self.assertEqual(self.change(mapped, True), 0)
        DLL.Ext2DestroyUserMap()
        self.assertEqual(DLL.Ext2InitializeUserMap(None), 0)
        self.assertEqual(self.rows(), [])

    def test_insert_replace_restart_and_unmap(self):
        a, b = row(10), row(2, 70001, 80002)
        self.assertEqual(self.lookup(a), (NO_ID, NO_ID))
        self.assertEqual(self.change(a), 0)
        self.assertEqual(self.change(b), 0)
        self.assertEqual(self.change(b), 0)
        a.ids = Ids(65536, 0)
        self.assertEqual(self.change(a), 0)
        DLL.Ext2DestroyUserMap()
        self.assertEqual(DLL.Ext2InitializeUserMap(None), 0)
        self.assertCountEqual(self.rows(), [(65536, 0), (70001, 80002)])
        self.assertEqual(self.lookup(a), (65536, 0))
        self.assertEqual(self.change(b, True), 0)
        self.assertEqual(self.lookup(b), (NO_ID, NO_ID))
        self.assertEqual(self.change(a, True), 0)
        self.assertEqual(self.rows(), [])
        self.assertLess(self.change(a, True), 0)

    def test_reject_invalid_ids_and_truncated_sids(self):
        for value in (row(uid=0), row(uid=NO_ID), row(gid=NO_ID)):
            self.assertLess(self.change(value), 0)
        for length in (0, 7, 9, 15, 69):
            r = row()
            r.length = length
            self.assertLess(self.change(r), 0)
        self.assertEqual(self.rows(), [])

    def test_failed_registry_update_keeps_old_mapping(self):
        r = row()
        self.assertEqual(self.change(r), 0)
        r.ids = Ids(123, 456)
        DLL.TestFailNextSave()
        self.assertLess(self.change(r), 0)
        self.assertEqual(self.lookup(r), (1000, 1000))
        DLL.Ext2DestroyUserMap()
        self.assertEqual(DLL.Ext2InitializeUserMap(None), 0)
        self.assertEqual(self.rows(), [(1000, 1000)])

    def test_reject_corrupt_persisted_list(self):
        DLL.Ext2DestroyUserMap()
        data = bytes(row()) * 2
        DLL.TestCorruptStore(C.create_string_buffer(data), len(data))
        self.assertLess(DLL.Ext2InitializeUserMap(None), 0)
        DLL.TestResetStore()
        self.assertEqual(DLL.Ext2InitializeUserMap(None), 0)

    def test_parallel_updates_and_short_output(self):
        records = [row(i, i + 1, i) for i in range(64)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(list(pool.map(self.change, records)), [0] * len(records))
        size = C.c_size_t(999)
        self.assertLess(DLL.TestUserControl(1, None, 0, 0, C.byref(size)), 0)
        self.assertEqual(size.value, 0)
        self.assertEqual(len(self.rows()), 64)


class AccessTests(unittest.TestCase):
    def test_windows_roles_with_enabled_and_deny_only_groups(self):
        class Group(C.Structure):
            _fields_ = [("sid", PTR), ("attributes", U32)]

        class Request(C.Structure):
            _fields_ = [("desired", U32), ("self_sid", PTR), ("types", PTR),
                        ("type_count", U32), ("args", PTR)]

        class Reply(C.Structure):
            _fields_ = [("length", U32), ("granted", C.POINTER(U32)),
                        ("sacl", PTR), ("error", C.POINTER(U32))]

        def sid(*subauth):
            return C.create_string_buffer(bytes([1, len(subauth), 0, 0, 0, 0, 0, 5]) +
                                          struct.pack("<" + "I" * len(subauth), *subauth))

        authz = C.WinDLL("authz", use_last_error=True)
        def api(name, *types):
            fn = getattr(authz, "Authz" + name)
            fn.argtypes, fn.restype = types, C.c_int
            def invoke(*args):
                if not fn(*args): raise C.WinError(C.get_last_error())
            return invoke

        manager_init = api("InitializeResourceManager", U32, PTR, PTR, PTR, C.c_wchar_p, PTR)
        context_init = api("InitializeContextFromSid", U32, PTR, PTR, PTR, I64, PTR, PTR)
        groups_add = api("AddSidsToContext", PTR, PTR, U32, PTR, U32, PTR)
        check = api("AccessCheck", U32, PTR, PTR, PTR, PTR, PTR, U32, PTR, PTR)
        free_context = api("FreeContext", PTR)
        manager = PTR()
        system, admins, authenticated, user = sid(18), sid(32, 544), sid(11), sid(21, 1, 2, 3, 1100)
        self.assertEqual(DLL.Ext2InitializeOpenPolicy(system, admins, authenticated), 0)
        manager_init(1, None, None, None, "ext4 host tests", C.byref(manager))
        try:
            for principal, groups, expected in [(system, [], 1), (user, [(authenticated, 4)], 2),
                    (user, [(authenticated, 4), (admins, 0x10)], 2),
                    (user, [(authenticated, 4), (admins, 4)], 1)]:
                context, combined = PTR(), PTR()
                context_init(2, principal, manager, None, 0, None, C.byref(context))
                try:
                    if groups:
                        added = (Group * len(groups))(*[Group(C.cast(s, PTR), attrs) for s, attrs in groups])
                        groups_add(context, added, len(groups), None, 0, C.byref(combined))
                    request = Request(0x02000000)
                    granted, error = U32(), U32()
                    reply = Reply(1, C.pointer(granted), None, C.pointer(error))
                    check(0, combined if groups else context, C.byref(request), None,
                          DLL.Ext2OpenDescriptor(), None, 0, C.byref(reply), None)
                    role = 1 if granted.value & 1 else granted.value & 2
                    self.assertEqual(role, expected)
                finally:
                    if combined.value: free_context(combined)
                    free_context(context)
        finally:
            api("FreeResourceManager", PTR)(manager)

    def test_owner_group_other_precedence(self):
        for mode, uid, gid, mask, grant in [
                (0o600, 1000, 99, 4, True), (0o600, 1001, 1000, 4, False),
                (0o004, 1000, 1000, 4, False), (0o004, 99, 1000, 4, False),
                (0o040, 99, 1000, 4, True), (0o004, NO_ID, NO_ID, 4, True),
                (0o640, NO_ID, NO_ID, 4, False), (0o710, 99, 1000, 1, True),
                (0o710, 99, 1000, 5, False), (0o755, 10, 10, 5, True)]:
            with self.subTest(mode=oct(mode), uid=uid, gid=gid, mask=mask):
                self.assertEqual(bool(DLL.TestMode(uid, gid, 1000, 1000, stat.S_IFREG | mode, 0, mask)), grant)
        self.assertFalse(DLL.TestMode(1000, 1000, 1000, 1000, stat.S_IFLNK | 0o777, 0, 4))
        self.assertFalse(DLL.TestMode(1000, 1000, 1000, 1000, stat.S_IFDIR | 0o777, 1, 1))

    def test_open_options(self):
        read, execute, write, open_existing = 0x120089, 0x1200a0, 2, 1 << 24
        accept = DLL.Ext2PublicOpenAllowed
        self.assertTrue(accept(read | execute, open_existing, 0, 0))
        for desired, opt, flags, ea in [(write, open_existing, 0, 0), (read, 2 << 24, 0, 0),
                (read, open_existing | 0x1000, 0, 0), (read, open_existing | 0x2000, 0, 0),
                (read, open_existing, 4, 0), (read, open_existing, 0, 8)]:
            self.assertFalse(accept(desired, opt, flags, ea))

    def test_writable_open_permissions(self):
        read, write, execute = 0x120089, 0x120116, 0x1200a0
        accept = DLL.Ext4WritableOpenAllowed
        for desired in (read, write, read | write, execute, write | 0x10000):
            self.assertTrue(accept(desired, 1 << 24, 0, 0))
        for disposition in (2, 3, 4, 5):
            self.assertTrue(accept(write, disposition << 24, 0, 0))
        self.assertFalse(accept(write, 0, 0, 0))
        for disposition in (4, 5):
            for insufficient in (read, execute, 0x10000, 4):
                self.assertFalse(accept(insufficient, disposition << 24, 0, 0))
            self.assertFalse(accept(write, (disposition << 24) | 1, 0, 0))
        for denied in (0x40000, 0x80000, 0x40):
            self.assertFalse(accept(write | denied, 1 << 24, 0, 0))
        for options, flags, ea in ((0x1000, 0, 0), (0x2000, 0, 0), (0, 2, 0), (0, 0, 8)):
            self.assertFalse(accept(write, (1 << 24) | options, flags, ea))
        self.assertTrue(accept(write, 1 << 24, 4, 0))
        self.assertTrue(accept(0x40, 1 << 24, 4, 0))
        self.assertFalse(accept(write | 0x10000, 1 << 24, 4, 0))
        for disposition in (0, 2, 3, 4, 5):
            self.assertFalse(accept(write, disposition << 24, 4, 0))
        self.assertEqual(DLL.Ext4RequiredMode(read, 0), 4)
        self.assertEqual(DLL.Ext4RequiredMode(write, 0), 2)
        self.assertEqual(DLL.Ext4RequiredMode(read | write, 0), 6)
        self.assertEqual(DLL.Ext4RequiredMode(read, 1), 5)
        self.assertEqual(DLL.Ext4RequiredMode(execute, 0), 1)
        self.assertTrue(DLL.TestMode(1000, 1000, 1000, 1000, stat.S_IFREG | 0o600, 0, 6))
        self.assertFalse(DLL.TestMode(1000, 1000, 1000, 1000, stat.S_IFREG | 0o400, 0, 2))
        self.assertFalse(DLL.TestMode(NO_ID, NO_ID, 1000, 1000, stat.S_IFREG | 0o644, 0, 2))

    def test_writable_inode_feature_guards(self):
        allowed = DLL.TestWritableInode
        self.assertTrue(allowed(stat.S_IFREG | 0o600, 1, 0x800c8, 0, 0))
        for mode, links, flags, acl, xattr in ((stat.S_IFDIR | 0o700, 1, 0, 0, 0),
                (stat.S_IFREG | 0o4600, 1, 0, 0, 0), (stat.S_IFREG | 0o2600, 1, 0, 0, 0),
                (stat.S_IFREG | 0o600, 2, 0, 0, 0), (stat.S_IFREG | 0o600, 1, 0, 1, 0),
                (stat.S_IFREG | 0o600, 1, 0, 0, 123)):
            self.assertFalse(allowed(mode, links, flags, acl, xattr))
        for flag in (0x10, 0x20, 0x800, 0x4000, 0x100000, 0x10000000):
            self.assertFalse(allowed(stat.S_IFREG | 0o600, 1, flag, 0, 0))

    def test_reserved_inode_numbers(self):
        header = bytearray(1024)
        struct.pack_into('<I', header, 0, 1024)
        struct.pack_into('<I', header, 84, 11)
        for offset, number in ((224, 18), (576, 19), (580, 20), (616, 21), (620, 22), (640, 23)):
            struct.pack_into('<I', header, offset, number)
        disk = C.create_string_buffer(bytes(header))
        for number in (0, 1, 2, 8, 10, 18, 19, 20, 21, 22, 23, 1025):
            self.assertFalse(DLL.Ext4UserInodeNumber(disk, number))
        for number in (11, 12, 24, 1024):
            self.assertTrue(DLL.Ext4UserInodeNumber(disk, number))


class CacheTests(unittest.TestCase):
    def test_guest_read_harness_on_workspace_filesystem(self):
        from read_fixture import check_public_reads, MARKER, PATTERN, SIZE
        with tempfile.TemporaryDirectory(dir=ROOT / "build/tests") as temp:
            root = Path(temp)
            (root / "ext4-win-fixture").write_bytes(MARKER)
            source = root / "payload.bin"
            source.write_bytes(PATTERN * (SIZE // len(PATTERN)))
            (root / "alias.bin").hardlink_to(source)
            check_public_reads(root)

    def test_direct_io_range_and_failure_propagation(self):
        offset = 0x100000000 + 4096
        for cached, write, irql, result, length, status, calls, flags in [
            (1, 0, 0, 0, 4096, 0, 1, 1), (1, 1, 0, 0, 4096, 0, 1, 0),
            (1, 1, 0, 0x115, 4096, 0xc0000243, 1, 0),
            (1, 1, 0, 0xc0000185, 4096, 0xc0000185, 1, 0),
            (1, 0, 1, 0, 4096, 0xc00000d8, 0, 0),
            (0, 0, 0, 0, 4096, 0, 0, 0), (1, 0, 0, 0, 0, 0, 0, 0)]:
            observed, observed_offset = (U32 * 3)(), I64()
            actual = DLL.TestRange(cached, write, irql, result, offset, length, observed, C.byref(observed_offset))
            self.assertEqual(actual & NO_ID, status)
            self.assertEqual(tuple(observed), (calls, flags, length if calls else 0))
            self.assertEqual(observed_offset.value, offset if calls else 0)


class CliTests(unittest.TestCase):
    def test_format_authorization_protection_and_bounded_io(self):
        import build
        sdk, vc = build.windows_sdk(), build.msvc()
        out = ROOT / "build/tests"
        build.build_cli(vc / "bin/Hostx64/x64", vc, sdk, build.windows_wdk(sdk), out, out,
                        ROOT / "tests/formatcli.cpp", "check-formatcli.exe")
        subprocess.run([out / "check-formatcli.exe"], check=True)

    def test_native_mount_manager_and_stable_partition_selection(self):
        import build
        sdk, vc = build.windows_sdk(), build.msvc()
        out = ROOT / "build/tests"
        build.build_cli(vc / "bin/Hostx64/x64", vc, sdk, build.windows_wdk(sdk), out, out,
                        ROOT / "tests/mountmgr.cpp", "check-mountmgr.exe")
        subprocess.run([out / "check-mountmgr.exe"], check=True)

    def invoke(self, *args):
        return subprocess.run([ROOT / "build/x64/ext4ctl.exe", *args], capture_output=True, encoding="utf-8")

    def test_usage_and_invalid_maps(self):
        self.assertIn("users map", self.invoke("--help").stdout)
        self.assertEqual(self.invoke("users", "map", "x", "--uid", "1").returncode, 2)
        for uid, gid in [("0", "1"), ("-1", "1"), ("1", "4294967295"), ("1000x", "0")]:
            r = self.invoke("users", "map", "x", "--uid", uid, "--gid", gid)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("UID", r.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, add_help=False)
    parser.add_argument("--report", type=Path)
    opts, rest = parser.parse_known_args()
    REPORT = opts.report
    DLL = C.WinDLL(str(build_host()))
    prototype("Ext2CheckMount", I32, PTR, U32, I64, PTR)
    prototype("Ext2InitializeUserMap", I32, PTR)
    prototype("Ext2DestroyUserMap", None)
    prototype("TestResetStore", None)
    prototype("TestFailNextSave", None)
    prototype("TestCorruptStore", I32, PTR, U32)
    prototype("TestUserControl", I32, U32, PTR, U32, U32, PTR)
    prototype("Ext2LookupIds", None, PTR, PTR)
    prototype("TestMode", U8, U32, U32, U32, U32, C.c_ushort, U8, U32)
    prototype("Ext2PublicOpenAllowed", U8, U32, U32, U8, U32)
    prototype("Ext4WritableOpenAllowed", U8, U32, U32, U8, U32)
    prototype("Ext4NamespaceName", I32, PTR, PTR, PTR)
    prototype("Ext4Utf8NamesEqual", C.c_int, PTR, U32, PTR, U32)
    prototype("TestUtf8Roundtrip", I32, PTR, U32, PTR, PTR, PTR, PTR)
    prototype("Ext4RequiredMode", U32, U32, U8)
    prototype("TestWritableInode", U8, C.c_ushort, C.c_ushort, U32, U8, C.c_uint64)
    prototype("Ext4UserInodeNumber", U8, PTR, U32)
    prototype("Ext2InitializeOpenPolicy", I32, PTR, PTR, PTR)
    prototype("Ext2OpenDescriptor", PTR)
    prototype("TestRange", I32, U8, U8, U8, I32, I64, U32, PTR, PTR)
    unittest.main(argv=[sys.argv[0], *rest], verbosity=2)
