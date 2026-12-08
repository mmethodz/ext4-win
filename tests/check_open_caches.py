"""Actual-source cache regressions/counts and explicitly scoped host timings.

No image/device/driver is opened. Metadata reads are an in-memory adapter;
real-token cases switch only this test thread's own duplicated/restricted token.
"""
import argparse
from contextlib import contextmanager
import ctypes as C
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import platform
import statistics
import struct
import time
import unittest

from build_open_cache_host import ROOT, build_host

U32, U64, I32, U8, PTR = C.c_uint32, C.c_uint64, C.c_int32, C.c_ubyte, C.c_void_p
NO_ID = 0xffffffff


class Ids(C.Structure):
    _fields_ = [('uid', U32), ('gid', U32)]


class Counts(C.Structure):
    _fields_ = [(name, U64) for name in ('acl_checks', 'stats_queries', 'user_queries',
        'restricted_checks', 'sid_lookups', 'token_allocations', 'inode_allocations',
        'metadata_reads', 'crc_checks', 'acl_scans')]


class Inode(C.Structure):
    _fields_ = [(name, U32) for name in ('uid', 'gid', 'mode', 'needs_acl', 'has_default_acl', 'generation', 'private_preserved')] + [('size', U64)]


class InodeStats(C.Structure):
    _fields_ = [(name, U64) for name in ('hits', 'misses', 'stores', 'rejected_stores', 'invalidations', 'epoch')] + [
        (name, U32) for name in ('slots', 'bytes', 'writers')]


def prototype(name, result, *args):
    function = getattr(DLL, name)
    function.restype, function.argtypes = result, args
    return function


def counts():
    result = Counts()
    DLL.TestCacheCounts(C.byref(result))
    return {name: getattr(result, name) for name, _ in Counts._fields_}


def token(index=0, identity=100, modified=1000, role=2, restricted=0, rid=1100, fail=0):
    DLL.TestToken(index, identity, modified, role, restricted, rid, fail)


def subject(primary=0, client=NO_ID, level=2, baseline=0):
    ids = Ids()
    role = DLL.TestSubject(primary, client, level, baseline, C.byref(ids))
    return role, ids.uid, ids.gid


def raw(volume=0, ino=12, uid=1000, gid=1000, mode=0o100600, acl=0, generation=7, size=12345, corrupt=0):
    DLL.TestInodeRaw(volume, ino, uid, gid, mode, acl, generation, size, corrupt)


def read(volume=0, ino=12, baseline=0):
    result = Inode()
    ok = DLL.TestInodeRead(volume, ino, baseline, C.byref(result))
    return bool(ok), result


def inode_stats(volume=0):
    result = InodeStats()
    DLL.TestInodeStats(volume, C.byref(result))
    return {name: getattr(result, name) for name, _ in InodeStats._fields_}


class WindowsTokens:
    """Real Windows tokens; changes are restricted to newly duplicated objects."""
    def __init__(self):
        self.api = C.WinDLL('advapi32', use_last_error=True)
        self.kernel = C.WinDLL('kernel32', use_last_error=True)
        self.kernel.CloseHandle.argtypes = [PTR]
        self.api.OpenProcessToken.argtypes = [PTR, U32, C.POINTER(PTR)]
        self.api.IsTokenRestricted.argtypes = [PTR]
        self.api.DuplicateTokenEx.argtypes = [PTR, U32, PTR, U32, U32, C.POINTER(PTR)]
        self.api.CreateRestrictedToken.argtypes = [PTR, U32, U32, PTR, U32, PTR, U32, PTR, C.POINTER(PTR)]
        self.api.SetThreadToken.argtypes = [PTR, PTR]
        self.api.GetTokenInformation.argtypes = [PTR, U32, PTR, U32, C.POINTER(U32)]
        self.api.LookupPrivilegeValueW.argtypes = [C.c_wchar_p, C.c_wchar_p, PTR]
        self.api.AdjustTokenPrivileges.argtypes = [PTR, C.c_int, PTR, U32, PTR, C.POINTER(U32)]
        self.primary, self.normal, self.restricted = PTR(), PTR(), PTR()
        self.check(self.api.OpenProcessToken(PTR(-1), 0x0a, C.byref(self.primary)))
        try:
            if self.api.IsTokenRestricted(self.primary):
                raise unittest.SkipTest('The host sandbox primary token is already restricted; use a normal Windows token for the real switching comparison')
            self.check(self.api.DuplicateTokenEx(self.primary, 0x2e, None, 2, 2, C.byref(self.normal)))
            class Group(C.Structure):
                _fields_ = [('sid', PTR), ('attributes', U32)]
            everyone = C.create_string_buffer(bytes([1, 1, 0, 0, 0, 0, 0, 1]) + bytes(4))
            restriction = Group(C.cast(everyone, PTR), 0)
            self.check(self.api.CreateRestrictedToken(self.normal, 1, 0, None, 0, None,
                        1, C.byref(restriction), C.byref(self.restricted)))
        except BaseException:
            self.close()
            raise

    @staticmethod
    def check(value):
        if not value:
            raise C.WinError(C.get_last_error())

    def close(self):
        self.api.RevertToSelf()
        for handle in (self.restricted, self.normal, self.primary):
            if handle.value:
                self.kernel.CloseHandle(handle)
                handle.value = None

    @contextmanager
    def impersonate(self, handle):
        self.check(self.api.SetThreadToken(None, handle))
        try:
            yield
        finally:
            self.check(self.api.RevertToSelf())

    def statistics(self, handle):
        buffer, size = C.create_string_buffer(128), U32()
        self.check(self.api.GetTokenInformation(handle, 10, buffer, len(buffer), C.byref(size)))
        return {'token_id': struct.unpack_from('<Q', buffer.raw, 0)[0],
                'modified_id': struct.unpack_from('<Q', buffer.raw, 48)[0]}

    @contextmanager
    def changed_privilege(self):
        luid = C.create_string_buffer(8)
        self.check(self.api.LookupPrivilegeValueW(None, 'SeChangeNotifyPrivilege', luid))
        desired = C.create_string_buffer(struct.pack('<I', 1) + luid.raw + struct.pack('<I', 0))
        previous, size = C.create_string_buffer(128), U32()
        C.set_last_error(0)
        self.check(self.api.AdjustTokenPrivileges(self.normal, False, desired, len(previous), previous, C.byref(size)))
        if C.get_last_error() == 1300:
            raise unittest.SkipTest('The duplicated token has no adjustable SeChangeNotifyPrivilege')
        try:
            yield
        finally:
            self.check(self.api.AdjustTokenPrivileges(self.normal, False, previous, 0, None, None))


class IdentityTests(unittest.TestCase):
    def setUp(self):
        DLL.Ext2DestroyUserMap()
        self.assertEqual(DLL.TestCacheInitialize(), 0)
        token()
        self.assertEqual(DLL.TestMapToken(0, 1000, 1000, 0), 0)
        DLL.TestResetCacheCounts()

    def test_hot_identity_skips_acl_sid_and_user_queries(self):
        for _ in range(20):
            self.assertEqual(subject(), (2, 1000, 1000))
        result = counts()
        self.assertEqual((result['acl_checks'], result['sid_lookups'], result['user_queries']), (1, 1, 1))
        self.assertEqual(result['stats_queries'], 20)

    def test_modified_token_does_not_reuse_root_or_public_grant(self):
        token(role=1)
        self.assertEqual(subject()[0], 1)
        token(modified=1001, role=0)
        self.assertEqual(subject()[0], 0)
        token(modified=1002, role=2)
        self.assertEqual(subject(), (2, 1000, 1000))
        self.assertEqual(counts()['acl_checks'], 3)

    def test_impersonation_effective_token_and_level_are_keys(self):
        token(0, role=1)
        token(1, identity=101, role=2)
        self.assertEqual(subject()[0], 1)
        self.assertEqual(subject(client=1), (2, 1000, 1000))
        self.assertEqual(subject(client=1, level=0)[0], 0)
        self.assertEqual(subject(client=1, level=1)[0], 2)
        previous = counts()['acl_checks']
        token(0, identity=100, modified=2000, role=1)
        self.assertEqual(subject(client=1, level=1)[0], 2)
        self.assertEqual(counts()['acl_checks'], previous + 1)

    def test_restricted_check_stays_live_on_a_warm_key(self):
        self.assertEqual(subject()[0], 2)
        token(restricted=1)
        self.assertEqual(subject()[0], 0)
        self.assertEqual(counts()['acl_checks'], 1)

    def test_successful_remap_and_remove_invalidate_cached_ids(self):
        self.assertEqual(subject(), (2, 1000, 1000))
        generation = DLL.Ext4IdentityGeneration()
        self.assertEqual(DLL.TestMapToken(0, 2000, 3000, 0), 0)
        self.assertGreater(DLL.Ext4IdentityGeneration(), generation)
        self.assertEqual(subject(), (2, 2000, 3000))
        self.assertEqual(DLL.TestMapToken(0, 0, 0, 1), 0)
        self.assertEqual(subject(), (2, NO_ID, NO_ID))
        self.assertEqual(DLL.TestMapToken(0, 4000, 4000, 0), 0)
        self.assertEqual(subject(), (2, 4000, 4000))

    def test_failed_save_and_noop_leave_valid_mapping_and_generation(self):
        self.assertEqual(subject(), (2, 1000, 1000))
        generation = DLL.Ext4IdentityGeneration()
        DLL.TestFailNextSave()
        self.assertLess(DLL.TestMapToken(0, 2000, 2000, 0), 0)
        self.assertEqual(DLL.Ext4IdentityGeneration(), generation)
        self.assertEqual(subject(), (2, 1000, 1000))
        self.assertEqual(DLL.TestMapToken(0, 1000, 1000, 0), 0)
        self.assertEqual(DLL.Ext4IdentityGeneration(), generation)

    def test_statistics_failure_falls_back_without_caching(self):
        token(fail=1)
        for _ in range(3):
            self.assertEqual(subject(), (2, 1000, 1000))
        self.assertEqual(counts()['acl_checks'], 3)

    def test_cache_collisions_do_not_cross_token_identity(self):
        for index in range(100):
            token(index, identity=index + 1, modified=index + 10000, role=1 if index % 2 else 2, rid=2000 + index)
        for _ in range(3):
            for index in range(100):
                self.assertEqual(subject(primary=index)[0], 1 if index % 2 else 2)

    def test_high_luid_words_are_not_dropped(self):
        token(identity=1, modified=2, role=1)
        self.assertEqual(subject()[0], 1)
        token(identity=(1 << 32) + 1, modified=2, role=0)
        self.assertEqual(subject()[0], 0)
        token(identity=1, modified=(1 << 32) + 2, role=2)
        self.assertEqual(subject()[0], 2)

    def test_identity_remap_with_warm_inode_rechecks_permissions(self):
        DLL.TestInodeInitialize(0, 256, 0); raw()
        ok, node = read()
        self.assertTrue(ok)
        role, uid, gid = subject()
        self.assertTrue(DLL.TestMode(uid, gid, node.uid, node.gid, node.mode, node.needs_acl, 4))
        self.assertEqual(DLL.TestMapToken(0, 2000, 2000, 0), 0)
        role, uid, gid = subject()
        self.assertEqual((role, uid), (2, 2000))
        self.assertTrue(read()[0])
        self.assertFalse(DLL.TestMode(uid, gid, node.uid, node.gid, node.mode, node.needs_acl, 4))
        self.assertEqual(counts()['metadata_reads'], 1)

    def test_parallel_remap_never_returns_a_torn_id_pair(self):
        def reader():
            for _ in range(500):
                if subject() not in ((2, 1000, 1000), (2, 2000, 2000)):
                    return False
            return True
        def writer():
            for i in range(100):
                value = 1000 if i % 2 == 0 else 2000
                if DLL.TestMapToken(0, value, value, 0):
                    return False
            return True
        with ThreadPoolExecutor(max_workers=5) as pool:
            tasks = [pool.submit(reader) for _ in range(4)] + [pool.submit(writer)]
            self.assertTrue(all(task.result() for task in tasks))
        self.assertEqual(subject(), (2, 2000, 2000))

    def test_explicit_invalidation_and_driver_reinitialization(self):
        subject()
        DLL.Ext4InvalidateIdentityCache()
        subject()
        self.assertEqual(counts()['acl_checks'], 2)
        DLL.Ext2DestroyUserMap()
        self.assertEqual(DLL.TestCacheInitialize(), 0)
        self.assertEqual(subject()[1:], (NO_ID, NO_ID))

    def test_real_effective_token_switch_and_revert(self):
        real = WindowsTokens()
        try:
            with real.impersonate(real.normal):
                normal = DLL.TestRealSubject(0, C.byref(Ids()))
                baseline = DLL.TestRealSubject(1, C.byref(Ids()))
                self.assertEqual(normal, baseline)
                if normal == 0:
                    self.skipTest('The host token cannot pass either baseline role ACL; use a normal Windows token for the real switching comparison')
                self.assertIn(normal, (1, 2))
            with real.impersonate(real.restricted):
                self.assertEqual(DLL.TestRealSubject(0, C.byref(Ids())), 0)
            with real.impersonate(real.normal):
                self.assertEqual(DLL.TestRealSubject(0, C.byref(Ids())), normal)
            self.assertIn(DLL.TestRealSubject(0, C.byref(Ids())), (1, 2))
        finally:
            real.close()

    def test_real_token_modified_id_forces_fresh_access_check(self):
        real = WindowsTokens()
        try:
            with real.impersonate(real.normal):
                role = DLL.TestRealSubject(0, C.byref(Ids()))
                before, checks = real.statistics(real.normal), counts()['acl_checks']
                with real.changed_privilege():
                    after = real.statistics(real.normal)
                    self.assertEqual(before['token_id'], after['token_id'])
                    self.assertNotEqual(before['modified_id'], after['modified_id'])
                    self.assertEqual(DLL.TestRealSubject(0, C.byref(Ids())), role)
                    self.assertEqual(counts()['acl_checks'], checks + 1)
        finally:
            real.close()


class InodeTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(DLL.TestInodeInitialize(0, 256, 0))
        self.assertTrue(DLL.TestInodeInitialize(1, 256, 0))
        raw()
        DLL.TestResetCacheCounts()

    def test_hot_loader_avoids_allocation_read_crc_and_acl_scan(self):
        for _ in range(30):
            ok, node = read()
            self.assertTrue(ok)
            self.assertEqual((node.uid, node.gid, node.generation, node.size, node.private_preserved), (1000, 1000, 7, 12345, 1))
        result = counts()
        for field in ('inode_allocations', 'metadata_reads', 'crc_checks', 'acl_scans'):
            self.assertEqual(result[field], 1)
        self.assertEqual(inode_stats()['hits'], 29)

    def test_fresh_permission_check_for_every_identity_and_acl(self):
        self.assertTrue(read()[0])
        self.assertTrue(DLL.TestMode(1000, 1000, 1000, 1000, 0o100600, 0, 4))
        self.assertFalse(DLL.TestMode(2000, 2000, 1000, 1000, 0o100600, 0, 4))
        for acl in (1, 2):
            DLL.TestInodeAction(0, 1)
            raw(acl=acl)
            DLL.TestInodeAction(0, 2)
            ok, node = read()
            self.assertTrue(ok)
            self.assertEqual(node.needs_acl, 1)
            self.assertFalse(DLL.TestMode(1000, 1000, node.uid, node.gid, node.mode, node.needs_acl, 4))

    def test_default_acl_flag_is_separate_and_invalidated_with_metadata(self):
        DLL.TestInodeAction(0,1)
        raw(mode=0o40755,acl=3)
        DLL.TestInodeAction(0,2)
        for _ in range(2):
            ok,node=read()
            self.assertTrue(ok)
            self.assertEqual((node.needs_acl,node.has_default_acl),(0,1))
            self.assertTrue(DLL.TestMode(1000,1000,node.uid,node.gid,node.mode,node.needs_acl,5))
        DLL.TestInodeAction(0,1)
        raw(mode=0o40755,acl=0)
        DLL.TestInodeAction(0,2)
        for _ in range(2):
            ok,node=read()
            self.assertTrue(ok)
            self.assertEqual((node.needs_acl,node.has_default_acl),(0,0))

    def test_mutation_and_inode_reuse_cannot_stale_grant(self):
        self.assertTrue(read()[0])
        DLL.TestInodeAction(0, 1)
        raw(uid=2000, gid=2000, mode=0o100000, generation=99, size=20)
        self.assertFalse(DLL.TestInodeCached(0, 12))
        DLL.TestInodeAction(0, 2)
        ok, node = read()
        self.assertTrue(ok)
        self.assertEqual((node.uid, node.mode, node.generation, node.size), (2000, 0o100000, 99, 20))
        self.assertFalse(DLL.TestMode(1000, 1000, node.uid, node.gid, node.mode, node.needs_acl, 4))

    def test_stale_inflight_store_and_overlapping_writers(self):
        epoch = DLL.TestInodeEpoch(0)
        DLL.TestInodeAction(0, 1)
        DLL.TestInodeAction(0, 1)
        DLL.TestInodeStore(0, 12, epoch, 0)
        self.assertFalse(DLL.TestInodeCached(0, 12))
        DLL.TestInodeAction(0, 2)
        self.assertEqual(DLL.TestInodeEpoch(0), 0)
        DLL.TestInodeAction(0, 2)
        DLL.TestInodeStore(0, 12, epoch, 0)
        self.assertFalse(DLL.TestInodeCached(0, 12))
        self.assertGreaterEqual(inode_stats()['rejected_stores'], 2)
        self.assertTrue(read()[0])

    def test_corrupt_miss_is_not_cached_or_negative_cached(self):
        raw(corrupt=1)
        self.assertFalse(read()[0])
        self.assertEqual(inode_stats()['stores'], 0)
        raw()
        self.assertTrue(read()[0])
        self.assertEqual(counts()['metadata_reads'], 2)

    def test_volume_isolation_remount_and_removal_flags(self):
        self.assertTrue(read()[0])
        raw(volume=1, uid=3000)
        self.assertEqual(read(volume=1)[1].uid, 3000)
        for blocked in range(1, 6):
            DLL.TestInodeFlags(0, blocked)
            self.assertFalse(DLL.TestInodeCached(0, 12))
        DLL.TestInodeFlags(0, 0)
        self.assertTrue(DLL.TestInodeInitialize(0, 256, 0))
        self.assertFalse(DLL.TestInodeCached(0, 12))

    def test_memory_bound_collision_eviction_and_allocation_fallback(self):
        self.assertTrue(read()[0])
        stats = inode_stats()
        self.assertLessEqual(stats['bytes'], 128 * 1024)
        self.assertLessEqual(stats['slots'], 256)
        raw(ino=12 + stats['slots'], uid=4000)
        self.assertTrue(read(ino=12 + stats['slots'])[0])
        self.assertFalse(DLL.TestInodeCached(0, 12))
        self.assertFalse(DLL.TestInodeInitialize(0, 256, 1))
        self.assertTrue(read()[0])
        self.assertTrue(read()[0])
        self.assertEqual(inode_stats()['slots'], 0)

    def test_production_pool_wrapper_and_cache_nx_initialization(self):
        # WDK constants: NonPagedPool=0, PagedPool=1, NonPagedPoolNx=512;
        # POOL_FLAG_NON_PAGED=0x40, POOL_FLAG_PAGED=0x100.
        for pool, expected in ((0, 0x40), (1, 0x100), (512, 0x40), (0x7fffffff, 0)):
            flags = U64()
            self.assertEqual(bool(DLL.TestPoolAllocation(pool, C.byref(flags))), bool(expected))
            self.assertEqual(flags.value, expected)
        self.assertTrue(DLL.TestInodeInitialize(0, 256, 0))
        self.assertEqual(DLL.TestPoolLastFlags(), 0x40)
        self.assertGreater(inode_stats()['slots'], 0)
        self.assertTrue(read()[0])
        self.assertTrue(DLL.TestInodeCached(0, 12))

    def test_null_safe_cache_statistics(self):
        result = InodeStats()
        C.memset(C.byref(result), 0xa5, C.sizeof(result))
        DLL.TestInodeStats(NO_ID, C.byref(result))
        self.assertEqual(bytes(result), bytes(C.sizeof(result)))
        DLL.TestInodeStats(0, None)
        DLL.TestInodeStats(NO_ID, None)

    def test_poison_stays_disabled_until_reinitialization(self):
        self.assertTrue(read()[0])
        DLL.TestInodeAction(0, 4)
        self.assertFalse(DLL.TestInodeCached(0, 12))
        DLL.TestInodeAction(0, 0)
        self.assertFalse(DLL.TestInodeCached(0, 12))
        self.assertTrue(read()[0])
        self.assertFalse(DLL.TestInodeCached(0, 12))
        self.assertTrue(DLL.TestInodeInitialize(0, 256, 0))
        self.assertTrue(read()[0])
        self.assertTrue(DLL.TestInodeCached(0, 12))

    def test_inode_sizes_remain_bounded_and_unbalanced_writer_stays_poisoned(self):
        for size in (128, 256, 512, 1024, 2048, 4096):
            self.assertTrue(DLL.TestInodeInitialize(0, size, 0))
            raw()
            self.assertTrue(read()[0])
            self.assertTrue(read()[0])
            self.assertLessEqual(inode_stats()['bytes'], 128 * 1024)
        DLL.TestInodeAction(0, 2)  # End without Begin must disable caching, not underflow.
        self.assertFalse(DLL.TestInodeCached(0, 12))
        DLL.TestInodeAction(0, 1); DLL.TestInodeAction(0, 2)
        self.assertFalse(DLL.TestInodeCached(0, 12))
        DLL.TestInodeAction(0, 0)
        self.assertFalse(DLL.TestInodeCached(0, 12))
        self.assertTrue(read()[0])
        self.assertFalse(DLL.TestInodeCached(0, 12))

    def test_parallel_hits_return_independent_decoded_records(self):
        self.assertTrue(read()[0])
        def reader(_):
            for _ in range(100):
                ok, node = read()
                if not ok or node.private_preserved != 1 or node.generation != 7:
                    return False
            return True
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertTrue(all(pool.map(reader, range(16))))

    def test_actual_lower_loader_failures_return_false(self):
        for mode, expected, releases in ((0, False, 0), (1, False, 1), (2, True, 1), (3, False, 1)):
            freed, untouched = U32(), U32()
            self.assertEqual(bool(DLL.TestLoadBufferFailure(mode, C.byref(freed), C.byref(untouched))), expected)
            self.assertEqual(freed.value, releases)
            if mode in (0, 1):
                self.assertEqual(untouched.value, 1)


def measured(call, iterations, prepare):
    samples, totals = [], []
    observed = None
    for _ in range(5):
        prepare()
        DLL.TestResetCacheCounts()
        start = time.perf_counter_ns()
        totals.append(call(iterations))
        samples.append(time.perf_counter_ns() - start)
        observed = counts()
    return {'iterations': iterations, 'median_ns_per_operation': statistics.median(samples) / iterations,
            'samples_ns': samples, 'counts': observed, 'result_totals': totals}


def benchmark():
    DLL.Ext2DestroyUserMap(); DLL.TestCacheInitialize(); token(); DLL.TestMapToken(0, 1000, 1000, 0)
    output = {'scope': 'Actual production cache/access/loader bodies in host DLL; not mounted filesystem throughput.',
              'modeled': ['Registry is memory-only; ERESOURCE adapter serializes reads.',
                          'Synthetic-token ACLs are modeled; metadata I/O is a memory copy.',
                          'Kernel token-information allocation is represented by Win32 size/data queries plus HeapAlloc.',
                          'Kernel subject locks/IRQL are not reproduced; inode lookaside allocation is represented by HeapAlloc.',
                          'Inode baseline is the identical production loader with only cache calls bypassed.'],
              'real': ['Windows token queries and AccessCheck in real-token tests.',
                       'Actual thread impersonation and restriction on newly duplicated tokens.',
                       'Production CRC32C, inode decoding, ACL scan and cache bookkeeping.']}
    output['synthetic_identity'] = {
        'baseline': measured(lambda n: DLL.TestRunSubjects(0, NO_ID, 2, 1, n), 100000, lambda: None),
        'cached': measured(lambda n: DLL.TestRunSubjects(0, NO_ID, 2, 0, n), 100000, DLL.Ext4InvalidateIdentityCache)}
    token(role=1)
    output['synthetic_root_identity'] = {
        'baseline': measured(lambda n: DLL.TestRunSubjects(0, NO_ID, 2, 1, n), 100000, lambda: None),
        'cached': measured(lambda n: DLL.TestRunSubjects(0, NO_ID, 2, 0, n), 100000, DLL.Ext4InvalidateIdentityCache),
        'note': 'Modeled ACL only: shows the new statistics allocation on the old allocation-free root branch; not a real elevated token timing.'}
    real = None
    try:
        real = WindowsTokens()
        with real.impersonate(real.normal):
            if DLL.TestRealSubject(1, C.byref(Ids())) == 0:
                raise unittest.SkipTest('The host token cannot pass the baseline role ACL; public-role timing requires a normal Windows token')
            output['real_impersonation_identity'] = {
                'token': real.statistics(real.normal),
                'baseline': measured(lambda n: DLL.TestRunRealSubjects(1, n), 10000, lambda: None),
                'cached': measured(lambda n: DLL.TestRunRealSubjects(0, n), 10000, DLL.Ext4InvalidateIdentityCache),
                'note': 'Client impersonation token used directly; no per-AccessCheck primary-token duplication.'}
    except unittest.SkipTest as error:
        output['real_impersonation_identity'] = {'skipped': str(error)}
    finally:
        if real is not None:
            real.close()
    DLL.TestInodeInitialize(0, 256, 0); raw()
    output['inode_loader_memory_backing'] = {
        'baseline': measured(lambda n: DLL.TestRunInodes(0, 12, 1, n), 100000, lambda: None),
        'cached': measured(lambda n: DLL.TestRunInodes(0, 12, 0, n), 100000, lambda: DLL.TestInodeAction(0, 0))}
    return output


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--no-build', action='store_true')
    parser.add_argument('--output',type=Path,default=ROOT/'build/open-cache-tests')
    parser.add_argument('--no-benchmark',action='store_true')
    args = parser.parse_args()
    DLL = C.WinDLL(str(args.output/'open-cache-checks.dll' if args.no_build else build_host(args.output)))
    for name in ('TestResetCacheCounts', 'Ext2DestroyUserMap', 'Ext4InvalidateIdentityCache', 'TestFailNextSave'):
        prototype(name, None)
    prototype('TestCacheInitialize', I32)
    prototype('TestCacheCounts', None, PTR)
    prototype('TestToken', None, U32, U64, U64, U32, U32, U32, U32)
    prototype('TestSubject', U32, U32, U32, U32, U32, PTR)
    prototype('TestMapToken', I32, U32, U32, U32, U32)
    prototype('TestRealSubject', U32, U32, PTR)
    prototype('Ext4IdentityGeneration', U64)
    prototype('TestRunSubjects', U64, U32, U32, U32, U32, U32)
    prototype('TestRunRealSubjects', U64, U32, U32)
    prototype('TestInodeInitialize', U8, U32, U32, U32)
    prototype('TestInodeRaw', None, U32, U32, U32, U32, C.c_ushort, U32, U32, U64, U32)
    prototype('TestInodeRead', U8, U32, U32, U32, PTR)
    prototype('TestInodeAction', None, U32, U32)
    prototype('TestInodeFlags', None, U32, U32)
    prototype('TestInodeEpoch', U64, U32)
    prototype('TestInodeStore', None, U32, U32, U64, U32)
    prototype('TestInodeStats', None, U32, PTR)
    prototype('TestInodeCached', U8, U32, U32)
    prototype('TestRunInodes', U64, U32, U32, U32, U32)
    prototype('TestLoadBufferFailure', U8, U32, PTR, PTR)
    prototype('TestPoolAllocation', U8, U32, PTR)
    prototype('TestPoolLastFlags', U64)
    prototype('TestMode', U8, U32, U32, U32, U32, C.c_ushort, U8, U32)
    suite = unittest.defaultTestLoader.loadTestsFromModule(__import__(__name__))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    report = {'tests': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
              'skipped': [(str(test), reason) for test, reason in result.skipped],
              'host': {'platform': platform.platform(), 'python': platform.python_version(),
                       'perf_counter_resolution_seconds': time.get_clock_info('perf_counter').resolution}}
    if result.wasSuccessful() and not args.no_benchmark:
        report['benchmarks'] = benchmark()
    (args.output/'report.json').write_text(json.dumps(report, indent=2))
    raise SystemExit(0 if result.wasSuccessful() else 1)
