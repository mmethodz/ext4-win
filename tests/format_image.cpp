// SPDX-License-Identifier: GPL-2.0-only
// Disposable regular-image adapter for the native formatter and Linux oracle.
#include "../tools/ext4format.h"
#define NOMINMAX
#include <windows.h>
#include <cstdio>
#include <ctime>
#include <limits>

static bool writeImage(void* context, std::uint64_t offset, const void* data, std::uint32_t count) {
    LARGE_INTEGER at{}; at.QuadPart = static_cast<LONGLONG>(offset);
    DWORD done = 0;
    return SetFilePointerEx(static_cast<HANDLE>(context), at, nullptr, FILE_BEGIN) &&
        WriteFile(static_cast<HANDLE>(context), data, count, &done, nullptr) && done == count;
}
static bool flushImage(void* context) { return FlushFileBuffers(static_cast<HANDLE>(context)) != 0; }
int wmain(int argc, wchar_t** argv) {
    if (argc != 4) { std::fprintf(stderr, "format_image NEW_IMAGE MiB PHYSICAL_ATOMIC_BYTES\n"); return 2; }
    wchar_t* end = nullptr;
    const auto mib = _wcstoui64(argv[2], &end, 10);
    if (!mib || *end || mib > std::numeric_limits<std::uint64_t>::max() / (1024 * 1024)) return 2;
    const auto physical = wcstoul(argv[3], &end, 10);
    if (*end || physical > std::numeric_limits<std::uint32_t>::max()) return 2;
    ext4format::Options options;
    options.Uuid = {0x93,0xd4,0x24,0x35,0xb6,0xc7,0x48,0x99,0xaa,0xbb,0x13,0x24,0x35,0x46,0x57,0x68};
    options.Label = "NATIVEFORMAT";
    options.UnixTime = static_cast<std::uint32_t>(std::time(nullptr));
    ext4format::Io io;
    io.Bytes = mib * 1024 * 1024; io.LogicalSector = 512; io.PhysicalAtomic = static_cast<std::uint32_t>(physical);
    ext4format::Plan plan; std::string error;
    if (!ext4format::PlanFormat(io, options, plan, error)) { std::fprintf(stderr, "%s\n", error.c_str()); return 1; }
    HANDLE image = CreateFileW(argv[1], GENERIC_READ | GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (image == INVALID_HANDLE_VALUE) { std::fprintf(stderr, "Create image error %lu\n", GetLastError()); return 1; }
    LARGE_INTEGER size{}; size.QuadPart = static_cast<LONGLONG>(io.Bytes);
    if (!SetFilePointerEx(image, size, nullptr, FILE_BEGIN) || !SetEndOfFile(image)) { CloseHandle(image); return 1; }
    io.Context = image; io.Write = writeImage; io.Flush = flushImage;
    const bool success = ext4format::Format(io, options, plan, error);
    CloseHandle(image);
    if (!success) { std::fprintf(stderr, "%s\n", error.c_str()); return 1; }
    std::printf("blocks=%llu groups=%u inodes=%u free_blocks=%llu journal=%u metadata_csum=%u\n",
        static_cast<unsigned long long>(plan.Blocks), plan.Groups, plan.Inodes,
        static_cast<unsigned long long>(plan.FreeBlocks), plan.JournalBlocks, plan.MetadataChecksums ? 1u : 0u);
    return 0;
}
