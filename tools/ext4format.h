// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <array>
#include <cstdint>
#include <string>

// The caller owns an exclusive regular image or a locked, dismounted partition.
// All offsets are relative to that handle; this engine never opens a pathname.
// PhysicalAtomic is independently verified lower-storage atomicity. The caller
// verifies that target byte zero starts an atomic sector (including disk offset
// and controller alignment), and that every sector belongs to this partition.
namespace ext4format {
struct Io {
    std::uint64_t Bytes = 0;
    std::uint32_t LogicalSector = 0;
    std::uint32_t PhysicalAtomic = 0;
    void* Context = nullptr;
    bool (*Write)(void*, std::uint64_t, const void*, std::uint32_t) = nullptr;
    bool (*Flush)(void*) = nullptr;
    // A qualified transport can support 512-byte writes without establishing
    // that its reported larger physical size is atomic across power loss.
    bool OmitMetadataChecksums = false;
};
struct Options {
    std::array<std::uint8_t, 16> Uuid{}; // RFC 4122 wire bytes, not Windows GUID memory order
    std::string Label;                 // UTF-8, at most 16 bytes, no embedded NUL
    std::uint32_t RootUid = 0;
    std::uint32_t RootGid = 0;
    std::uint32_t UnixTime = 0;
};
struct Plan {
    std::uint64_t Blocks = 0;
    std::uint64_t FreeBlocks = 0;
    std::uint32_t Inodes = 0;
    std::uint32_t FreeInodes = 0;
    std::uint32_t BlockBytes = 4096;
    std::uint32_t JournalBlocks = 0;
    std::uint32_t Groups = 0;
    std::uint32_t DescriptorBlocks = 0;
    std::uint32_t InodesPerGroup = 8192;
    std::uint32_t Compat = 0;
    std::uint32_t Incompat = 0;
    std::uint32_t RoCompat = 0;
    std::uint32_t JournalIncompat = 0;
    bool MetadataChecksums = false;
};
bool PlanFormat(const Io&, const Options&, Plan&, std::string& error);
bool Format(const Io&, const Options&, Plan&, std::string& error);
}
