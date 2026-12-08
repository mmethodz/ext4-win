// SPDX-License-Identifier: GPL-2.0-only
#include "../tools/ext4format.h"
#include <cstdio>
#include <cstring>
#include <vector>

struct Target {
    std::uint64_t Bytes = 64ull * 1024 * 1024;
    unsigned Writes = 0, Flushes = 0, FailWrite = 0, FailFlush = 0;
    bool Published = false, RangeError = false;
};
static bool write(void* opaque, std::uint64_t offset, const void* data, std::uint32_t bytes) {
    auto& t = *static_cast<Target*>(opaque);
    if (!bytes || bytes > 1024 * 1024 || offset % 4096 || bytes % 4096 ||
        offset > t.Bytes || bytes > t.Bytes - offset) { t.RangeError = true; return false; }
    if (++t.Writes == t.FailWrite) return false;
    if (!offset) {
        const auto* p = static_cast<const unsigned char*>(data);
        t.Published = p[1024 + 56] == 0x53 && p[1024 + 57] == 0xef;
        if (t.Published && t.Flushes != 2) { t.RangeError = true; return false; }
    }
    return true;
}
static bool flush(void* opaque) {
    auto& t = *static_cast<Target*>(opaque);
    return ++t.Flushes != t.FailFlush;
}
static bool execute(Target& target, std::uint32_t physical = 4096) {
    ext4format::Io io;
    io.Bytes = target.Bytes; io.LogicalSector = 512; io.PhysicalAtomic = physical;
    io.Context = &target; io.Write = write; io.Flush = flush;
    ext4format::Options options;
    options.Uuid[0] = 1;
    ext4format::Plan plan; std::string error;
    const bool success = ext4format::Format(io, options, plan, error);
    if (!success && error.empty()) target.RangeError = true;
    return success;
}
int main() {
    ext4format::Io nvme{};
    nvme.Bytes = 64ull * 1024 * 1024;
    nvme.LogicalSector = 512;
    nvme.PhysicalAtomic = 4096;
    nvme.OmitMetadataChecksums = true;
    ext4format::Options settings{};
    settings.Uuid[0] = 1;
    ext4format::Plan plan;
    std::string error;
    if (!ext4format::PlanFormat(nvme, settings, plan, error) || plan.MetadataChecksums ||
        (plan.RoCompat & 0x400)) return 7;
    Target baseline;
    if (!execute(baseline) || !baseline.Published || baseline.RangeError || baseline.Flushes != 3) return 1;
    for (unsigned fail = 1; fail <= baseline.Writes; ++fail) {
        Target t; t.FailWrite = fail;
        if (execute(t) || t.RangeError || t.Writes != fail || t.Published) return 2;
    }
    for (unsigned fail = 1; fail <= 3; ++fail) {
        Target t; t.FailFlush = fail;
        if (execute(t) || t.RangeError || t.Flushes != fail || (fail < 3 && t.Published)) return 3;
    }
    for (const auto physical : {0u, 256u, 513u, 8192u}) {
        Target t;
        if (execute(t, physical) || t.Writes || t.Flushes) return 4;
    }
    for (const auto bytes : {0ull, 31ull * 1024 * 1024, 64ull * 1024 * 1024 + 1}) {
        Target t; t.Bytes = bytes;
        if (execute(t) || t.Writes || t.Flushes) return 5;
    }
    // Exercise all sparse-super/GDT copy calculations at a practical disk size
    // without allocating a correspondingly large backing image in this test.
    Target large; large.Bytes = 480ull * 1024 * 1024 * 1024;
    if (!execute(large) || large.RangeError || !large.Published) return 6;
    std::printf("Formatter bounded I/O, %u write-failure points, 3 flush failures, invalid geometry and 480 GiB layout passed.\n", baseline.Writes);
    return 0;
}
