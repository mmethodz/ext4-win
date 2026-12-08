// SPDX-License-Identifier: GPL-2.0-only
// Standard ext4 serialization. Format definitions: Linux Documentation/filesystems/ext4.
// No imported formatter, Windows device opens, filesystem driver or external executable.
#include "ext4format.h"
#include <algorithm>
#include <cstring>
#include <limits>
#include <new>
#include <vector>

namespace ext4format {
namespace {
constexpr std::uint32_t BS = 4096, BPG = BS * 8, IPG = 8192, ISIZE = 256;
constexpr std::uint32_t ITABLE = IPG * ISIZE / BS;
using Block = std::array<std::uint8_t, BS>;
using Super = std::array<std::uint8_t, 1024>;
using Inode = std::array<std::uint8_t, ISIZE>;

void le16(std::uint8_t* b, std::uint16_t v) { b[0] = static_cast<std::uint8_t>(v); b[1] = static_cast<std::uint8_t>(v >> 8); }
void le32(std::uint8_t* b, std::uint32_t v) { le16(b, static_cast<std::uint16_t>(v)); le16(b + 2, static_cast<std::uint16_t>(v >> 16)); }
void be32(std::uint8_t* b, std::uint32_t v) { b[0] = static_cast<std::uint8_t>(v >> 24); b[1] = static_cast<std::uint8_t>(v >> 16); b[2] = static_cast<std::uint8_t>(v >> 8); b[3] = static_cast<std::uint8_t>(v); }
std::uint32_t crc(std::uint32_t value, const void* data, std::size_t length) {
    const auto* p = static_cast<const std::uint8_t*>(data);
    for (std::size_t i = 0; i < length; ++i) {
        value ^= p[i];
        for (unsigned bit = 0; bit < 8; ++bit) value = (value >> 1) ^ ((0u - (value & 1u)) & 0x82f63b78u);
    }
    return value;
}
std::uint32_t crcNumber(std::uint32_t value, std::uint32_t number) {
    std::uint8_t b[4]; le32(b, number); return crc(value, b, sizeof(b));
}
bool power(std::uint32_t n) { return n && !(n & (n - 1)); }
bool purePower(std::uint32_t group, std::uint32_t base) {
    while (group > 1 && group % base == 0) group /= base;
    return group == 1;
}
bool backup(std::uint32_t group) { return group <= 1 || purePower(group, 3) || purePower(group, 5) || purePower(group, 7); }
std::uint32_t prefix(const Plan& p, std::uint32_t group) { return backup(group) ? 1 + p.DescriptorBlocks : 0; }
std::uint32_t groupBlocks(const Plan& p, std::uint32_t group) {
    return static_cast<std::uint32_t>(std::min<std::uint64_t>(BPG, p.Blocks - std::uint64_t(group) * BPG));
}
void setBit(Block& b, std::uint32_t bit) { b[bit / 8] |= static_cast<std::uint8_t>(1u << (bit % 8)); }
void bitmap(const Plan& p, std::uint32_t group, Block& blocks, Block& inodes) {
    blocks.fill(0); inodes.fill(0);
    const auto owned = prefix(p, group) + 2 + ITABLE + (group == 0 ? 1 + p.JournalBlocks : 0);
    for (std::uint32_t i = 0; i < owned; ++i) setBit(blocks, i);
    for (auto i = groupBlocks(p, group); i < BPG; ++i) setBit(blocks, i);
    for (auto i = IPG; i < BPG; ++i) setBit(inodes, i);
    if (!group) for (std::uint32_t i = 0; i < 10; ++i) setBit(inodes, i);
}
Inode inode(const Options& o, std::uint32_t number, std::uint32_t physical,
            std::uint32_t count, bool directory, bool sums) {
    Inode b{};
    if (count) {
        le16(b.data(), directory ? 0040755 : 0100600);
        const auto uid = directory ? o.RootUid : 0, gid = directory ? o.RootGid : 0;
        le16(b.data() + 2, static_cast<std::uint16_t>(uid));
        le16(b.data() + 24, static_cast<std::uint16_t>(gid));
        le16(b.data() + 120, static_cast<std::uint16_t>(uid >> 16));
        le16(b.data() + 122, static_cast<std::uint16_t>(gid >> 16));
        le32(b.data() + 4, count * BS);
        le32(b.data() + 8, o.UnixTime); le32(b.data() + 12, o.UnixTime); le32(b.data() + 16, o.UnixTime);
        le16(b.data() + 26, directory ? 2 : 1);
        le32(b.data() + 28, count * (BS / 512));
        le32(b.data() + 32, 0x80000); // EXT4_EXTENTS_FL, initialized depth-zero extent
        le16(b.data() + 40, 0xf30a); le16(b.data() + 42, 1); le16(b.data() + 44, 4);
        le16(b.data() + 56, static_cast<std::uint16_t>(count));
        le32(b.data() + 60, physical);
        le16(b.data() + 128, 32); le32(b.data() + 144, o.UnixTime);
    }
    if (sums) {
        auto value = crc(~0u, o.Uuid.data(), o.Uuid.size());
        value = crcNumber(value, number); value = crcNumber(value, 0); // inode generation
        value = crc(value, b.data(), b.size());
        le16(b.data() + 124, static_cast<std::uint16_t>(value));
        // Reserved zero-mode inodes have no extra inode space, hence only low checksum.
        if (count) le16(b.data() + 130, static_cast<std::uint16_t>(value >> 16));
    }
    return b;
}
Super superblock(const Plan& p, const Options& o, const Inode& journal, std::uint32_t group) {
    Super b{};
    le32(b.data(), p.Inodes); le32(b.data() + 4, static_cast<std::uint32_t>(p.Blocks));
    le32(b.data() + 12, static_cast<std::uint32_t>(p.FreeBlocks)); le32(b.data() + 16, p.FreeInodes);
    le32(b.data() + 24, 2); le32(b.data() + 28, 2); le32(b.data() + 32, BPG); le32(b.data() + 36, BPG); le32(b.data() + 40, IPG);
    le32(b.data() + 48, o.UnixTime); le16(b.data() + 54, 0xffff); le16(b.data() + 56, 0xef53);
    le16(b.data() + 58, 1); le16(b.data() + 60, 2); // clean; remount-ro on errors
    le32(b.data() + 64, o.UnixTime); le32(b.data() + 76, 1); // Linux OS=0; dynamic revision=1
    le32(b.data() + 84, 11); le16(b.data() + 88, ISIZE);
    le16(b.data() + 90, static_cast<std::uint16_t>(group));
    le32(b.data() + 92, p.Compat); le32(b.data() + 96, p.Incompat); le32(b.data() + 100, p.RoCompat);
    std::copy(o.Uuid.begin(), o.Uuid.end(), b.begin() + 104);
    std::copy(o.Label.begin(), o.Label.end(), b.begin() + 120);
    le32(b.data() + 224, 8); // internal journal, matching filesystem UUID
    std::copy(o.Uuid.begin(), o.Uuid.end(), b.begin() + 236); // directory hash seed
    b[252] = 1; b[253] = 1; le16(b.data() + 254, 64);
    le32(b.data() + 256, 0x0c); // user xattrs and POSIX ACL mount defaults
    le32(b.data() + 264, o.UnixTime);
    std::copy(journal.begin() + 40, journal.begin() + 100, b.begin() + 268);
    le32(b.data() + 332, p.JournalBlocks * BS); // s_jnl_blocks[16], low i_size
    le16(b.data() + 348, 32); le16(b.data() + 350, 32);
    b[373] = p.MetadataChecksums ? 1 : 0;
    if (p.MetadataChecksums) le32(b.data() + 1020, crc(~0u, b.data(), 1020));
    return b;
}
}

bool PlanFormat(const Io& io, const Options& options, Plan& output, std::string& error) {
    error.clear(); output = Plan{};
    if (!power(io.LogicalSector) || !power(io.PhysicalAtomic) || io.LogicalSector < 512 ||
        io.LogicalSector > BS || io.PhysicalAtomic < io.LogicalSector || io.PhysicalAtomic > BS ||
        io.Bytes % io.PhysicalAtomic || io.Bytes < 32ull * 1024 * 1024) {
        error = "Formatting requires at least 32 MiB and verified, aligned 512-byte through 4 KiB storage geometry."; return false;
    }
    if (options.Label.size() > 16 || options.Label.find('\0') != std::string::npos ||
        std::all_of(options.Uuid.begin(), options.Uuid.end(), [](std::uint8_t v) { return v == 0; })) {
        error = "A nonzero filesystem UUID and a label of at most 16 UTF-8 bytes are required."; return false;
    }
    Plan p;
    p.Blocks = io.Bytes / BS;
    if (p.Blocks > std::numeric_limits<std::uint32_t>::max()) {
        error = "This driver currently supports at most 2^32-1 filesystem blocks."; return false;
    }
    for (;;) {
        p.Groups = static_cast<std::uint32_t>((p.Blocks + BPG - 1) / BPG);
        p.DescriptorBlocks = (p.Groups + BS / 64 - 1) / (BS / 64);
        const auto last = p.Groups - 1;
        if (groupBlocks(p, last) > prefix(p, last) + 2 + ITABLE + 32) break;
        p.Blocks = std::uint64_t(last) * BPG;
    }
    p.Inodes = p.Groups * IPG; p.FreeInodes = p.Inodes - 10;
    p.JournalBlocks = static_cast<std::uint32_t>(std::min<std::uint64_t>(8192, std::max<std::uint64_t>(1024, p.Blocks / 64)));
    p.FreeBlocks = p.Blocks;
    for (std::uint32_t group = 0; group < p.Groups; ++group)
        p.FreeBlocks -= prefix(p, group) + 2 + ITABLE;
    p.FreeBlocks -= 1 + p.JournalBlocks;
    p.MetadataChecksums = io.PhysicalAtomic >= 1024 && !io.OmitMetadataChecksums;
    p.Compat = 0x4; // has_journal
    p.Incompat = 0x2 | 0x40 | 0x80; // filetype, extents, 64bit
    p.RoCompat = 0x1 | 0x2 | 0x40 | (p.MetadataChecksums ? 0x400 : 0); // sparse_super, large_file, extra_isize, metadata_csum
    // Match stock ext4's journal setup: without metadata_csum Linux disables
    // v2/v3 journal checksums; 64bit tags follow the 64bit filesystem feature.
    p.JournalIncompat = p.MetadataChecksums ? 0x13 : 0x3;
    output = p; return true;
}

bool Format(const Io& io, const Options& options, Plan& output, std::string& error) {
    if (!PlanFormat(io, options, output, error)) return false;
    if (!io.Write || !io.Flush) { error = "Missing bounded write or durable flush callback."; return false; }
    const auto& p = output;
    const auto write = [&](std::uint64_t block, const void* bytes, std::uint32_t length) {
        if (block >= p.Blocks || length % BS || length > (p.Blocks - block) * BS) {
            error = "Internal formatter range check failed."; return false;
        }
        const auto* cursor = static_cast<const std::uint8_t*>(bytes);
        while (length) {
            const auto part = std::min<std::uint32_t>(length, 1024 * 1024);
            if (!io.Write(io.Context, block * BS, cursor, part)) {
                error = "Target write failed at byte " + std::to_string(block * BS) + "."; return false;
            }
            block += part / BS; cursor += part; length -= part;
        }
        return true;
    };
    const auto flush = [&]() {
        if (io.Flush(io.Context)) return true;
        error = "The target did not acknowledge a durable format flush."; return false;
    };
    try {
        Block zero{};
        // Remove the old primary signature before publishing any newly allocated metadata.
        if (!write(0, zero.data(), BS) || !flush()) return false;
        const auto rootBlock = prefix(p, 0) + 2 + ITABLE;
        const auto journalBlock = rootBlock + 1;
        const auto root = inode(options, 2, rootBlock, 1, true, p.MetadataChecksums);
        const auto journal = inode(options, 8, journalBlock, p.JournalBlocks, false, p.MetadataChecksums);
        std::vector<std::uint8_t> descriptors(std::size_t(p.DescriptorBlocks) * BS);
        Block blockBits{}, inodeBits{};
        const auto seed = crc(~0u, options.Uuid.data(), options.Uuid.size());
        std::vector<std::uint8_t> tableImage(std::size_t(ITABLE) * BS);
        for (std::uint32_t group = 0; group < p.Groups; ++group) {
            bitmap(p, group, blockBits, inodeBits);
            auto* d = descriptors.data() + std::size_t(group) * 64;
            const auto first = group * BPG, start = prefix(p, group);
            const auto owned = start + 2 + ITABLE + (group == 0 ? 1 + p.JournalBlocks : 0);
            le32(d, first + start); le32(d + 4, first + start + 1); le32(d + 8, first + start + 2);
            le16(d + 12, static_cast<std::uint16_t>(groupBlocks(p, group) - owned));
            le16(d + 14, static_cast<std::uint16_t>(IPG - (group == 0 ? 10 : 0)));
            le16(d + 16, group == 0 ? 1 : 0);
            // bg_flags is meaningful only with metadata_csum or gdt_csum.
            le16(d + 18, p.MetadataChecksums ? 4 : 0); // tables fully zeroed
            if (p.MetadataChecksums)
                le16(d + 28, static_cast<std::uint16_t>(IPG - (group == 0 ? 10 : 0)));
            if (p.MetadataChecksums) {
                const auto bc = crc(seed, blockBits.data(), BS), ic = crc(seed, inodeBits.data(), IPG / 8);
                le16(d + 24, static_cast<std::uint16_t>(bc)); le16(d + 56, static_cast<std::uint16_t>(bc >> 16));
                le16(d + 26, static_cast<std::uint16_t>(ic)); le16(d + 58, static_cast<std::uint16_t>(ic >> 16));
                const auto dc = crc(crcNumber(seed, group), d, 64);
                le16(d + 30, static_cast<std::uint16_t>(dc));
            }
            if (!write(first + start, blockBits.data(), BS) || !write(first + start + 1, inodeBits.data(), BS)) return false;
            if (!group) {
                for (std::uint32_t number = 1; number <= 10; ++number) {
                    const auto entry = number == 2 ? root : number == 8 ? journal : inode(options, number, 0, 0, false, p.MetadataChecksums);
                    std::copy(entry.begin(), entry.end(), tableImage.begin() + (number - 1) * ISIZE);
                }
            }
            for (std::uint32_t block = 0; block < ITABLE; block += 256)
                if (!write(first + start + 2 + block, tableImage.data() + std::size_t(block) * BS, 256 * BS)) return false;
            if (!group) std::fill(tableImage.begin(), tableImage.begin() + 10 * ISIZE, std::uint8_t{0});
        }
        Block directory{};
        le32(directory.data(), 2); le16(directory.data() + 4, 12); directory[6] = 1; directory[7] = 2; directory[8] = '.';
        le32(directory.data() + 12, 2); le16(directory.data() + 16, static_cast<std::uint16_t>(BS - 12 - (p.MetadataChecksums ? 12 : 0)));
        directory[18] = 2; directory[19] = 2; directory[20] = '.'; directory[21] = '.';
        if (p.MetadataChecksums) {
            le16(directory.data() + BS - 8, 12); directory[BS - 5] = 0xde;
            auto value = crcNumber(crcNumber(seed, 2), 0);
            value = crc(value, directory.data(), BS - 12);
            le32(directory.data() + BS - 4, value);
        }
        if (!write(rootBlock, directory.data(), BS)) return false;
        // Zero every journal payload block: stale transactions from a previous filesystem must not survive.
        for (std::uint32_t block = 1; block < p.JournalBlocks;) {
            const auto count = std::min<std::uint32_t>(256, p.JournalBlocks - block);
            if (!write(journalBlock + block, tableImage.data(), count * BS)) return false;
            block += count;
        }
        Block jsb{};
        be32(jsb.data(), 0xc03b3998); be32(jsb.data() + 4, 4); // JBD2_SUPERBLOCK_V2
        be32(jsb.data() + 12, BS); be32(jsb.data() + 16, p.JournalBlocks); be32(jsb.data() + 20, 1);
        be32(jsb.data() + 24, 1); be32(jsb.data() + 40, p.JournalIncompat);
        std::copy(options.Uuid.begin(), options.Uuid.end(), jsb.begin() + 48);
        be32(jsb.data() + 64, 1);
        if (p.MetadataChecksums) {
            jsb[80] = 4; // JBD2_CRC32C_CHKSUM
            be32(jsb.data() + 252, crc(~0u, jsb.data(), 1024));
        }
        if (!write(journalBlock, jsb.data(), BS)) return false;
        for (std::uint32_t group = 0; group < p.Groups; ++group) {
            if (!backup(group)) continue;
            const auto first = std::uint64_t(group) * BPG;
            if (!write(first + 1, descriptors.data(), p.DescriptorBlocks * BS)) return false;
            if (group) {
                const auto sb = superblock(p, options, journal, group);
                Block image{}; std::copy(sb.begin(), sb.end(), image.begin());
                if (!write(first, image.data(), BS)) return false;
            }
        }
        if (!flush()) return false;
        const auto sb = superblock(p, options, journal, 0);
        Block primary{}; std::copy(sb.begin(), sb.end(), primary.begin() + 1024);
        return write(0, primary.data(), BS) && flush();
    } catch (const std::bad_alloc&) {
        error = "Insufficient memory for the format descriptor table."; return false;
    }
}
}
