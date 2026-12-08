// SPDX-License-Identifier: GPL-2.0-only
// Exercise format authorization, identity, encoding and boundary rules without opening media.
#define wmain Ext4CliMain
#include "../tools/ext4ctl.cpp"
#undef wmain

void gptGuardTests() {
    auto put32 = [](std::vector<BYTE>& bytes, size_t at, DWORD value) { memcpy(bytes.data() + at, &value, sizeof(value)); };
    auto put64 = [](std::vector<BYTE>& bytes, size_t at, ULONGLONG value) { memcpy(bytes.data() + at, &value, sizeof(value)); };
    auto crc = [&](std::vector<BYTE>& bytes) { put32(bytes, 16, 0); put32(bytes, 16, formatGptCrc(bytes.data(), 92)); };
    auto header = [&](bool alternate) {
        std::vector<BYTE> bytes(512);
        memcpy(bytes.data(), "EFI PART", 8); put32(bytes, 8, 0x10000); put32(bytes, 12, 92);
        put64(bytes, 24, alternate ? 2047 : 1); put64(bytes, 32, alternate ? 1 : 2047);
        put64(bytes, 40, 34); put64(bytes, 48, 2014); bytes[56] = 1;
        put64(bytes, 72, alternate ? 2015 : 2); put32(bytes, 80, 128); put32(bytes, 84, 128); crc(bytes);
        return bytes;
    };
    auto primary = header(false), alternate = header(true);
    FormatGptSnapshot snapshot;
    snapshot.primary = formatGptHeader(primary, 1, 512, 2048);
    snapshot.alternate = formatGptHeader(alternate, 2047, 512, 2048);
    snapshot.sector = 512; snapshot.diskBytes = 1048576;
    snapshot.entries.resize(16384); snapshot.alternateEntries = snapshot.entries; snapshot.mbr.resize(512);
    formatGptRetypeEligible(snapshot); formatGptCheckChange(snapshot, snapshot, false);
    for (unsigned kind = 0; kind < 4; ++kind) {
        auto invalid = primary;
        if (kind == 0) invalid[40] ^= 1; // Header checksum mismatch.
        if (kind == 1) { put64(invalid, 72, ~0ull); crc(invalid); }
        if (kind == 2) { put32(invalid, 80, MAXDWORD); crc(invalid); }
        if (kind == 3) { put32(invalid, 84, 0); crc(invalid); }
        bool denied = false;
        try { formatGptHeader(invalid, 1, 512, 2048); } catch (const Error&) { denied = true; }
        if (!denied) throw Error{L"Malformed GPT header geometry was admitted."};
    }
    auto noncanonical = snapshot; noncanonical.primary.first = noncanonical.alternate.first = 2048;
    bool denied = false;
    try { formatGptRetypeEligible(noncanonical); } catch (const Error&) { denied = true; }
    if (!denied) throw Error{L"Unsafe noncanonical GPT type change was admitted."};
    auto changed = snapshot;
    memcpy(changed.entries.data(), &linuxData, sizeof(linuxData));
    memcpy(changed.alternateEntries.data(), &linuxData, sizeof(linuxData));
    DWORD entriesCrc = formatGptCrc(changed.entries.data(), changed.primary.arrayBytes);
    for (auto* item : {&changed.primary, &changed.alternate}) { put32(item->bytes, 88, entriesCrc); crc(item->bytes); }
    formatGptCheckChange(snapshot, changed, true);
    changed.entries[200] ^= 1; // A neighboring partition record or reserved byte must not change.
    denied = false;
    try { formatGptCheckChange(snapshot, changed, true); } catch (const Error&) { denied = true; }
    if (!denied) throw Error{L"GPT change modified bytes beyond the authorized target type."};

    // Exercise the real bounded read path on a disposable regular file, including
    // the observed Windows failure: valid header CRC, wrong pointed-to array.
    FormatDiskTarget windows{}; windows.disk.Data1 = 1;
    auto& part = windows.partition;
    part.PartitionStyle = PARTITION_STYLE_GPT; part.PartitionNumber = 1;
    part.Gpt.PartitionType = linuxData; part.Gpt.PartitionId.Data1 = 2;
    part.StartingOffset.QuadPart = 80 * 512; part.PartitionLength.QuadPart = 21 * 512;
    windows.partitions.push_back(part);
    std::vector<BYTE> entries(16384);
    memcpy(entries.data(), &part.Gpt.PartitionType, 16); memcpy(entries.data() + 16, &part.Gpt.PartitionId, 16);
    put64(entries, 32, 80); put64(entries, 40, 100);
    primary = header(false); alternate = header(true);
    for (auto* item : {&primary, &alternate}) {
        put64(*item, 40, 64); // Valid GPT with a gap between the entry array and usable LBAs.
        put32(*item, 88, formatGptCrc(entries.data(), entries.size())); crc(*item);
    }
    std::vector<BYTE> disk(1048576);
    auto populate = [&] {
        memcpy(disk.data() + 512, primary.data(), 512); memcpy(disk.data() + 2047 * 512, alternate.data(), 512);
        memcpy(disk.data() + 2 * 512, entries.data(), entries.size());
        memcpy(disk.data() + 2015 * 512, entries.data(), entries.size());
    };
    populate();
    wchar_t tempDir[MAX_PATH]{}, tempName[MAX_PATH]{};
    if (!GetTempPathW(_countof(tempDir), tempDir) || !GetTempFileNameW(tempDir, L"e4g", 0, tempName)) fail(L"Create GPT guard test file");
    Handle file(CreateFileW(tempName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                            FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr));
    if (file.value == INVALID_HANDLE_VALUE) { DWORD error = GetLastError(); DeleteFileW(tempName); fail(L"Open GPT guard test file", error); }
    auto persist = [&] {
        LARGE_INTEGER zero{}; DWORD used = 0;
        if (!SetFilePointerEx(file.value, zero, nullptr, FILE_BEGIN) ||
            !WriteFile(file.value, disk.data(), static_cast<DWORD>(disk.size()), &used, nullptr) || used != disk.size())
            fail(L"Write disposable GPT guard test data");
    };
    FormatIo target; target.logical = 512; target.diskBytes = disk.size();
    persist();
    auto valid = formatReadGpt(file.value, target, windows);
    if (valid.primary.array != 2 || valid.primary.first != 64) throw Error{L"Valid noncanonical Linux GPT was not read correctly."};
    put64(primary, 72, 32); crc(primary); populate(); persist();
    denied = false;
    try { formatReadGpt(file.value, target, windows); } catch (const Error&) { denied = true; }
    if (!denied) throw Error{L"GPT pointed-array CRC corruption was not detected."};
    primary = header(false); put64(primary, 40, 64);
    put32(primary, 88, formatGptCrc(entries.data(), entries.size())); crc(primary); populate();
    disk[2015 * 512 + 200] ^= 1; persist();
    denied = false;
    try { formatReadGpt(file.value, target, windows); } catch (const Error&) { denied = true; }
    if (!denied) throw Error{L"Alternate GPT array corruption was not detected."};
}

int wmain() {
    try {
        gptGuardTests();
        if (parseLetter(L"R:\\") != L'R' || parseLetter(L"r:/") != L'R') throw Error{L"Root-path unmount compatibility failed."};
        for (const auto& path : {L"R:\\file", L"R:relative", L"\\\\server\\share", L"R::"}) {
            bool deniedPath = false;
            try { parseLetter(path); } catch (const Error&) { deniedPath = true; }
            if (!deniedPath) throw Error{L"An arbitrary path was accepted as an unmount drive letter."};
        }
        STORAGE_DEVICE_DESCRIPTOR diskProfile{}; diskProfile.BusType = BusTypeNvme;
        ext4format::Io profile{}; profile.LogicalSector = 512; profile.PhysicalAtomic = 4096;
        formatStorageProfile(diskProfile, profile);
        if (!profile.OmitMetadataChecksums || profile.PhysicalAtomic != 4096) throw Error{L"NVMe profile changed real geometry or enabled metadata checksums."};
        profile.Bytes = 64ull * 1024 * 1024;
        ext4format::Options profileOptions{}; profileOptions.Uuid[0] = 1;
        ext4format::Plan profilePlan; std::string profileError;
        if (!ext4format::PlanFormat(profile, profileOptions, profilePlan, profileError) || profilePlan.MetadataChecksums ||
            profilePlan.RoCompat != 0x43 || profilePlan.JournalIncompat != 3 || profile.PhysicalAtomic != 4096)
            throw Error{L"NVMe dry-run layout did not select checksum-free ext4 with unchanged reported geometry."};
        profile.LogicalSector = 4096; bool unqualifiedNvme = false;
        try { formatStorageProfile(diskProfile, profile); } catch (const Error&) { unqualifiedNvme = true; }
        if (!unqualifiedNvme) throw Error{L"Unqualified logical-4K NVMe format was admitted."};
        diskProfile.BusType = BusTypeSata; formatStorageProfile(diskProfile, profile);
        if (profile.OmitMetadataChecksums || profile.PhysicalAtomic != 4096) throw Error{L"SATA metadata checksum profile changed."};
        const std::wstring id = L"f2eaaa35-29a6-42c6-a280-a6acabc733db";
        auto device = parseFormatOptions({L"format", L"--partition-id", id, L"--dry-run"});
        if (!device.device || !device.dry || device.confirmed) throw Error{L"Preview authorization changed."};
        auto execute = parseFormatOptions({L"format", L"--partition-id", id, L"--confirm-partition", id});
        if (!execute.confirmed || execute.confirmation != execute.partition) throw Error{L"Explicit format authorization failed."};
        auto image = parseFormatOptions({L"format", L"--image", L"new.raw", L"--size", L"64MiB", L"--root-uid", L"0"});
        if (image.device || image.bytes != 64ull * 1024 * 1024 || image.uid) throw Error{L"Image option parsing failed."};
        for (const auto& args : {
                std::vector<std::wstring>{L"format"},
                {L"format", L"--partition-id", id, L"--image", L"new.raw"},
                {L"format", L"--partition-id", id, L"--confirm-partition", L"00000000-0000-0000-0000-000000000001"},
                {L"format", L"--partition-id", id, L"--size", L"64M"},
                {L"format", L"--partition-id", id, L"--overwrite-image"},
                {L"format", L"--partition-id", id, L"--logical-sector", L"512"},
                {L"format", L"--image", L"new.raw", L"--confirm-partition", id},
                {L"format", L"--image", L"new.raw", L"--dry-run", L"--dry-run"},
                {L"format", L"--image", L"new.raw", L"--size", L"9223372036854775807T"},
                {L"format", L"--image", L"new.raw", L"--root-uid", L"4294967295"},
                {L"format", L"--partition-id", L"00000000-0000-0000-0000-000000000000"}}) {
            bool denied = false;
            try { parseFormatOptions(args); } catch (const Error&) { denied = true; }
            if (!denied) throw Error{L"Invalid or mismatched format authorization was admitted."};
        }
        if (formatUtf8(L"äö").size() != 4) throw Error{L"Format label UTF-8 encoding failed."};
        bool longLabel = false;
        try { formatUtf8(L"12345678901234567"); } catch (const Error&) { longLabel = true; }
        if (!longLabel) throw Error{L"Oversized volume label was admitted."};
        PARTITION_INFORMATION_EX part{};
        part.PartitionStyle = PARTITION_STYLE_GPT; part.PartitionNumber = 3;
        part.StartingOffset.QuadPart = 1048576; part.PartitionLength.QuadPart = 67108864;
        part.Gpt.PartitionType = linuxData; part.Gpt.PartitionId = parseGuid(id);
        formatCheckPartition(part, parseGuid(id)); formatCheckSame(part, part);
        auto changed = part; changed.StartingOffset.QuadPart += 4096;
        bool moved = false;
        try { formatCheckSame(part, changed); } catch (const Error&) { moved = true; }
        if (!moved) throw Error{L"A changed partition extent was admitted."};
        changed = part; changed.Gpt.PartitionType = parseGuid(L"c12a7328-f81f-11d2-ba4b-00a0c93ec93b");
        bool system = false;
        try { formatCheckPartition(changed, parseGuid(id)); } catch (const Error&) { system = true; }
        if (!system) throw Error{L"EFI partition was admitted as a format target."};
        FormatIo target; target.bytes = 67108864;
        BYTE block[4096]{};
        for (const auto& range : {std::pair<ULONGLONG,DWORD>{67108864,4096}, {1,4096}, {0,1}, {~0ull,4096}}) {
            if (FormatIo::write(&target, range.first, block, range.second) || target.error != ERROR_INVALID_PARAMETER || target.started)
                throw Error{L"Formatter admitted an out-of-range or unaligned write."};
        }
        print(L"Format target authorization, GPT protections, UTF-8 labels and bounded I/O passed without opening media.\n");
        return 0;
    } catch (const Error& error) { print(error.message + L"\n", STD_ERROR_HANDLE); return 1; }
}
