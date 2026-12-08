"""Physical-trace regressions use only byte arrays and in-memory blklogwrites logs."""
import io
import struct
import unittest

from check_lab_super_trace import check_events, crc32c, JBD2, LABEL, PARTITION
from check_write_trace import read_log
from super_crc_neutral import neutral

BS = 4096


def encoded(before, *, recover=None, free_blocks=None):
    candidate = bytearray(before)
    if recover is not None:
        value = struct.unpack_from('<I', candidate, 96)[0]
        struct.pack_into('<I', candidate, 96, (value | 4) if recover else (value & ~4))
    if free_blocks is not None:
        struct.pack_into('<I', candidate, 12, free_blocks)
    struct.pack_into('<I', candidate, 1020, crc32c(candidate[:1020]))
    return neutral(before, candidate)


def commit(sequence, checksums=True):
    block = bytearray(BS)
    struct.pack_into('>III', block, 0, JBD2, 2, sequence)
    if checksums:
        struct.pack_into('>I', block, 16, crc32c(bytes(range(16)) + block))
    return bytes(block)


def fixture(features=0x13, compatible=0, readonly=0):
    image = bytearray(16 * BS)
    sb = bytearray(1024)
    struct.pack_into('<I', sb, 4, 16)
    struct.pack_into('<I', sb, 12, 12)
    struct.pack_into('<I', sb, 16, 100)
    struct.pack_into('<I', sb, 24, 2)
    struct.pack_into('<H', sb, 56, 0xef53)
    struct.pack_into('<I', sb, 96, 0xc2)
    struct.pack_into('<I', sb, 100, 0x443)
    sb[104:120], sb[120:136], sb[136:141] = bytes(range(16)), LABEL, b'/lab\0'
    sb[373] = 1
    struct.pack_into('<I', sb, 1020, crc32c(sb[:1020]))
    image[1024:2048] = sb
    struct.pack_into('>III', image, 2 * BS, JBD2, 4, 0)
    struct.pack_into('>I', image, 2 * BS + 12, BS)
    struct.pack_into('>I', image, 2 * BS + 16, 4)
    struct.pack_into('>I', image, 2 * BS + 20, 1)
    struct.pack_into('>I', image, 2 * BS + 24, 1)
    struct.pack_into('>III', image, 2 * BS + 36, compatible, features, readonly)
    image[2 * BS + 48:2 * BS + 64] = bytes(range(16))
    struct.pack_into('>I', image, 2 * BS + 64, 1)
    if features & (8 | 16):
        image[2 * BS + 80] = 4
        struct.pack_into('>I', image, 2 * BS + 252, crc32c(image[2 * BS:2 * BS + 1024]))
    dirty = encoded(sb, recover=True)
    allocated = encoded(dirty, free_blocks=11)
    allocated_again = encoded(allocated, free_blocks=10)
    clean = encoded(allocated_again, recover=False)
    def boundary(sequence, start):
        header = bytearray(image[2 * BS:2 * BS + 512])
        struct.pack_into('>II', header, 24, sequence, start)
        return (2 * BS, bytes(header), 0)
    events = [(1024, dirty[:512], 0), boundary(1, 1), (3 * BS, commit(1, features & (8 | 16)), 0),
              (1024, allocated[:512], 0), boundary(2, 0), boundary(2, 1), (3 * BS, commit(2, features & (8 | 16)), 0),
              (1024, allocated_again[:512], 0), boundary(3, 0), (1024, clean[:512], 0), (0, b'', 1)]
    layout = dict(bytes=BS, journal=[2, 3, 4, 5], logical_sector_bytes=512,
                  physical_sector_bytes=512, partition_offset_bytes=PARTITION, partition_bytes=len(image))
    final = replay(image, events)
    return bytes(image), final, layout, events


def replay(image, events):
    image = bytearray(image)
    for offset, payload, _ in events:
        if payload:
            image[offset:offset + len(payload)] = payload
    return bytes(image)


class MemoryLog:
    def __init__(self, events):
        self.data = struct.pack('<QQQI', 0x6a736677736872, 1, len(events), 512).ljust(512, b'\0')
        for offset, payload, flags in events:
            header = struct.pack('<QQQQ', (PARTITION + offset) // 512, len(payload) // 512, flags, 0)
            self.data += header.ljust(512, b'\0') + payload

    def open(self, mode):
        return io.BytesIO(self.data)


class PhysicalSuperTraceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original, cls.final, cls.layout, cls.events = fixture()

    def check(self, events=None, final=None, layout=None):
        # Exercise the actual blklogwrites decoder rather than invented rows.
        events = self.events if events is None else events
        decoded = read_log(MemoryLog(events))
        return check_events(self.original, self.final if final is None else final,
                            self.layout if layout is None else layout, decoded)

    def test_valid_physical_trace_and_crc32c(self):
        self.assertEqual(crc32c(b'123456789'), 0x1cf96d7c)
        result = self.check()
        self.assertEqual(result['allocation_transaction_ids'], [1, 2])
        self.assertEqual((result['clean_to_dirty'], result['dirty_to_clean']), (1, 1))
        self.assertTrue(result['final_guest_equality'])

    def test_metadata_csum_with_classic_journal_without_commit_checksums(self):
        # The real mke2fs lab source has ext4 metadata_csum and JBD2 flags 0.
        # Revoke/64-bit classic journals are also supported by the writer.
        for features in (0, 1, 2, 3):
            with self.subTest(features=features):
                original, final, layout, events = fixture(features=features)
                result = check_events(original, final, layout, read_log(MemoryLog(events)))
                self.assertEqual(result['allocation_transaction_ids'], [1, 2])
                self.assertEqual(result['journal_checksum_mode'], 'none')
                self.assertEqual(result['commit_checksum_validation'], 'not present in this journal format')
                self.assertTrue(result['all_intermediate_primary_crcs_valid'])
                self.assertEqual(result['forbidden_second_sector_transfers'], 0)
                # The physical second-sector prohibition applies unchanged.
                broken = [*events[:-1], (1536, original[1536:2048], 0), events[-1]]
                with self.assertRaisesRegex(ValueError, 'forbidden second superblock sector'):
                    check_events(original, replay(original, broken), layout, read_log(MemoryLog(broken)))
                damaged = bytearray(events[0][1])
                damaged[44] ^= 1
                broken = [(1024, bytes(damaged), 0), *events[1:]]
                with self.assertRaisesRegex(ValueError, 'CRC32C is invalid at an intermediate physical write'):
                    check_events(original, replay(original, broken), layout, read_log(MemoryLog(broken)))

    def test_both_supported_journal_checksum_versions_validate_commits(self):
        for features, mode in ((0xb, 'v2-crc32c'), (0x13, 'v3-crc32c')):
            with self.subTest(features=features):
                original, final, layout, events = fixture(features=features)
                self.assertEqual(check_events(original, final, layout, events)['journal_checksum_mode'], mode)
                block = bytearray(events[2][1])
                block[16] ^= 1
                broken = [*events[:2], (3 * BS, bytes(block), 0), *events[3:]]
                with self.assertRaisesRegex(ValueError, 'preceding observed commit header'):
                    check_events(original, replay(original, broken), layout, broken)

    def test_unsupported_journal_features_fail_closed(self):
        for options in (dict(compatible=1), dict(compatible=2), dict(readonly=1),
                        dict(features=0x18), dict(features=4), dict(features=0x20), dict(features=0x40)):
            with self.subTest(options=options):
                original, final, layout, events = fixture(**options)
                with self.assertRaisesRegex(ValueError, 'Unsupported JBD2 feature combination'):
                    check_events(original, final, layout, events)

    def test_initial_journal_checksum_and_midtrace_feature_change_are_rejected(self):
        original = bytearray(self.original)
        original[2 * BS + 252] ^= 1
        with self.assertRaisesRegex(ValueError, 'JBD2 superblock CRC32C'):
            check_events(original, self.final, self.layout, self.events)
        original, final, layout, events = fixture(features=0)
        header = bytearray(events[1][1])
        struct.pack_into('>I', header, 40, 0x10)
        changed = [events[0], (2 * BS, bytes(header), 0), *events[2:]]
        with self.assertRaisesRegex(ValueError, 'Journal format, identity or active-log geometry changed'):
            check_events(original, replay(original, changed), layout, changed)

    def test_classic_commit_requires_an_actual_header_transfer(self):
        original, final, layout, events = fixture(features=0)
        original = bytearray(original)
        original[3 * BS:4 * BS] = commit(1, checksums=False)
        tail_only = [*events[:2], (3 * BS + 512, bytes(512), 0), *events[3:]]
        with self.assertRaisesRegex(ValueError, 'preceding observed commit header'):
            check_events(original, replay(original, tail_only), layout, tail_only)

    def test_identical_second_sector_write_is_forbidden(self):
        events = [*self.events[:-1], (1536, self.original[1536:2048], 0), self.events[-1]]
        with self.assertRaisesRegex(ValueError, 'forbidden second superblock sector'):
            self.check(events)

    def test_full_superblock_transfer_is_forbidden_even_with_frozen_tail(self):
        first = self.events[0]
        events = [(1024, first[1] + self.original[1536:2048], 0), *self.events[1:]]
        with self.assertRaisesRegex(ValueError, 'forbidden second superblock sector'):
            self.check(events)

    def test_broken_split_update_fails_before_later_checksum_repair(self):
        natural = bytearray(self.original[1024:2048])
        struct.pack_into('<I', natural, 96, struct.unpack_from('<I', natural, 96)[0] | 4)
        struct.pack_into('<I', natural, 1020, crc32c(natural[:1020]))
        broken = [(1024, bytes(natural[:512]), 0), (1536, bytes(natural[512:]), 0), *self.events[1:]]
        with self.assertRaisesRegex(ValueError, 'CRC32C is invalid at an intermediate physical write'):
            self.check(broken)

    def test_transfer_starting_before_primary_is_not_missed(self):
        events = [(512, self.original[512:1024] + self.events[0][1], 0), *self.events[1:]]
        with self.assertRaisesRegex(ValueError, 'not exactly its first sector'):
            self.check(events)

    def test_cross_block_transfer_can_introduce_a_commit(self):
        first_commit = (3 * BS - 512, b'x' * 512 + commit(1)[:512], 0)
        events = [*self.events[:2], first_commit, *self.events[3:]]
        result = self.check(events, replay(self.original, events))
        self.assertEqual(result['allocation_transaction_ids'], [1, 2])

    def test_multiple_allocations_require_distinct_observed_commits(self):
        events = [*self.events[:6], (3 * BS, commit(1), 0), *self.events[7:]]
        with self.assertRaisesRegex(ValueError, 'multiple distinct allocation transactions'):
            self.check(events, replay(self.original, events))

    def test_invalid_start_geometry_and_final_equality_fail(self):
        corrupt = bytearray(self.original)
        corrupt[1224] ^= 1
        with self.assertRaisesRegex(ValueError, 'CRC32C'):
            check_events(corrupt, self.final, self.layout, self.events)
        wrong = dict(self.layout, physical_sector_bytes=4096)
        with self.assertRaisesRegex(ValueError, '512n/block geometry'):
            self.check(layout=wrong)
        final = bytearray(self.final)
        final[-1] ^= 1
        with self.assertRaisesRegex(ValueError, 'final guest partition'):
            self.check(final=final)


if __name__ == '__main__':
    unittest.main()
