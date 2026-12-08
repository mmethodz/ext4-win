// SPDX-License-Identifier: GPL-2.0-only
// Read-only GPT validation. This code never repairs or writes partition metadata.
DWORD formatGpt32(const BYTE* data) { DWORD value; memcpy(&value, data, sizeof(value)); return value; }
ULONGLONG formatGpt64(const BYTE* data) { ULONGLONG value; memcpy(&value, data, sizeof(value)); return value; }
DWORD formatGptCrc(const BYTE* data, size_t count) {
    DWORD value = ~0u;
    for (size_t i = 0; i < count; ++i) {
        value ^= data[i];
        for (unsigned bit = 0; bit < 8; ++bit) value = (value >> 1) ^ (0xedb88320u & (0u - (value & 1u)));
    }
    return ~value;
}
std::vector<BYTE> formatGptRead(HANDLE disk, ULONGLONG offset, DWORD bytes, ULONGLONG diskBytes, DWORD sector) {
    if (!bytes || offset > diskBytes || bytes > diskBytes - offset || offset % sector || bytes % sector)
        throw Error{L"GPT read is outside the verified disk or is not sector aligned."};
    std::vector<BYTE> storage(static_cast<size_t>(bytes) + 4096);
    auto address = (reinterpret_cast<uintptr_t>(storage.data()) + 4095) & ~static_cast<uintptr_t>(4095);
    auto aligned = reinterpret_cast<BYTE*>(address);
    LARGE_INTEGER position{}; position.QuadPart = static_cast<LONGLONG>(offset); DWORD got = 0;
    if (!SetFilePointerEx(disk, position, nullptr, FILE_BEGIN) || !ReadFile(disk, aligned, bytes, &got, nullptr))
        fail(L"Read authoritative GPT from the verified physical disk");
    if (got != bytes) throw Error{L"The authoritative GPT read was incomplete."};
    return {aligned, aligned + bytes};
}

struct FormatGptHeader {
    std::vector<BYTE> bytes;
    ULONGLONG here = 0, other = 0, first = 0, last = 0, array = 0;
    DWORD count = 0, entryBytes = 0, arrayBytes = 0, arraySectors = 0;
    GUID disk{};
};
FormatGptHeader formatGptHeader(std::vector<BYTE> bytes, ULONGLONG expected, DWORD sector, ULONGLONG sectors) {
    if (bytes.size() != sector || memcmp(bytes.data(), "EFI PART", 8) || formatGpt32(bytes.data() + 8) != 0x10000 ||
        formatGpt32(bytes.data() + 12) < 92 || formatGpt32(bytes.data() + 12) > sector || formatGpt32(bytes.data() + 20))
        throw Error{L"Invalid primary or alternate GPT header."};
    DWORD crc = formatGpt32(bytes.data() + 16), size = formatGpt32(bytes.data() + 12);
    std::fill(bytes.begin() + 16, bytes.begin() + 20, static_cast<BYTE>(0));
    if (formatGptCrc(bytes.data(), size) != crc) throw Error{L"Primary or alternate GPT header checksum failed."};
    memcpy(bytes.data() + 16, &crc, sizeof(crc));
    FormatGptHeader header;
    header.here = formatGpt64(bytes.data() + 24); header.other = formatGpt64(bytes.data() + 32);
    header.first = formatGpt64(bytes.data() + 40); header.last = formatGpt64(bytes.data() + 48);
    memcpy(&header.disk, bytes.data() + 56, sizeof(header.disk));
    header.array = formatGpt64(bytes.data() + 72); header.count = formatGpt32(bytes.data() + 80);
    header.entryBytes = formatGpt32(bytes.data() + 84);
    if (header.here != expected || header.other >= sectors || header.other == header.here ||
        header.first > header.last || header.first < 2 || header.last >= sectors - 1 || header.disk == GUID{} ||
        !header.count || header.entryBytes < 128 || (header.entryBytes & (header.entryBytes - 1)) ||
        header.entryBytes > 4096 || header.count > (4 * 1024 * 1024u) / header.entryBytes)
        throw Error{L"Unsupported or out-of-range GPT header geometry."};
    header.arrayBytes = header.count * header.entryBytes;
    header.arraySectors = (header.arrayBytes + sector - 1) / sector;
    if (header.array < 2 || header.array >= sectors || header.arraySectors > sectors - header.array ||
        (expected == 1 ? header.array + header.arraySectors > header.first :
                         header.array <= header.last || header.array + header.arraySectors > expected))
        throw Error{L"GPT entry array overlaps data, a header, or the end of the disk."};
    header.bytes = std::move(bytes); return header;
}

struct FormatGptSnapshot {
    FormatGptHeader primary, alternate;
    std::vector<BYTE> mbr, entries, alternateEntries;
    size_t target = 0;
    DWORD sector = 0;
    ULONGLONG diskBytes = 0;
};

FormatGptSnapshot formatReadGpt(HANDLE disk, const FormatIo& target, const FormatDiskTarget& windows) {
    const DWORD sector = target.logical;
    if (sector < 512 || sector > 4096 || (sector & (sector - 1)) || target.diskBytes % sector || target.diskBytes / sector < 68)
        throw Error{L"Unsupported physical GPT sector geometry."};
    const auto sectors = target.diskBytes / sector;
    FormatGptSnapshot snapshot;
    snapshot.sector = sector; snapshot.diskBytes = target.diskBytes;
    snapshot.mbr = formatGptRead(disk, 0, sector, target.diskBytes, sector);
    snapshot.primary = formatGptHeader(formatGptRead(disk, sector, sector, target.diskBytes, sector), 1, sector, sectors);
    snapshot.alternate = formatGptHeader(formatGptRead(disk, (sectors - 1) * sector, sector, target.diskBytes, sector), sectors - 1, sector, sectors);
    const auto& a = snapshot.primary; const auto& b = snapshot.alternate;
    if (a.other != b.here || b.other != a.here || a.disk != b.disk || a.disk != windows.disk ||
        a.first != b.first || a.last != b.last || a.count != b.count || a.entryBytes != b.entryBytes ||
        formatGpt32(a.bytes.data() + 12) != formatGpt32(b.bytes.data() + 12) ||
        memcmp(a.bytes.data() + 92, b.bytes.data() + 92, formatGpt32(a.bytes.data() + 12) - 92) ||
        formatGpt32(a.bytes.data() + 88) != formatGpt32(b.bytes.data() + 88))
        throw Error{L"Primary, alternate and Windows GPT identities disagree."};
    snapshot.entries = formatGptRead(disk, a.array * sector, a.arraySectors * sector, target.diskBytes, sector);
    snapshot.alternateEntries = formatGptRead(disk, b.array * sector, b.arraySectors * sector, target.diskBytes, sector);
    if (formatGptCrc(snapshot.entries.data(), a.arrayBytes) != formatGpt32(a.bytes.data() + 88) ||
        formatGptCrc(snapshot.alternateEntries.data(), b.arrayBytes) != formatGpt32(b.bytes.data() + 88) ||
        memcmp(snapshot.entries.data(), snapshot.alternateEntries.data(), a.arrayBytes))
        throw Error{L"Primary or alternate GPT entry-array checksum failed, or their declared arrays disagree. Formatting refused; no GPT repair is attempted."};
    using Id = std::array<BYTE,16>;
    std::map<Id, const PARTITION_INFORMATION_EX*> pending;
    for (const auto& part : windows.partitions) {
        if (part.PartitionStyle != PARTITION_STYLE_GPT || part.Gpt.PartitionType == GUID{}) continue;
        Id id{}; memcpy(id.data(), &part.Gpt.PartitionId, id.size());
        if (!pending.emplace(id, &part).second) throw Error{L"Windows returned duplicate GPT partition identities."};
    }
    std::vector<std::pair<ULONGLONG,ULONGLONG>> extents;
    unsigned foundTarget = 0;
    for (DWORD i = 0; i < a.count; ++i) {
        const auto* entry = snapshot.entries.data() + static_cast<size_t>(i) * a.entryBytes;
        GUID type{}, id{}; memcpy(&type, entry, sizeof(type)); memcpy(&id, entry + 16, sizeof(id));
        if (type == GUID{}) continue;
        const auto first = formatGpt64(entry + 32), last = formatGpt64(entry + 40);
        if (id == GUID{} || first < a.first || first > last || last > a.last)
            throw Error{L"Invalid GPT partition identity or extent in the authoritative entry array."};
        Id key{}; memcpy(key.data(), &id, key.size()); auto match = pending.find(key);
        if (match == pending.end()) throw Error{L"Windows partition layout and the authoritative GPT entries disagree."};
        const auto& part = *match->second;
        if (part.Gpt.PartitionType != type || part.StartingOffset.QuadPart < 0 || part.PartitionLength.QuadPart <= 0 ||
            static_cast<ULONGLONG>(part.StartingOffset.QuadPart) != first * sector ||
            static_cast<ULONGLONG>(part.PartitionLength.QuadPart) != (last - first + 1) * sector ||
            part.Gpt.Attributes != formatGpt64(entry + 48) || memcmp(part.Gpt.Name, entry + 56, sizeof(part.Gpt.Name)))
            throw Error{L"Windows partition type, extent, attributes or name differs from the authoritative GPT."};
        pending.erase(match); extents.emplace_back(first, last);
        if (id == windows.partition.Gpt.PartitionId) { snapshot.target = static_cast<size_t>(i) * a.entryBytes; ++foundTarget; }
    }
    if (!pending.empty() || foundTarget != 1) throw Error{L"The target GPT identity is missing or ambiguous on disk."};
    std::sort(extents.begin(), extents.end());
    for (size_t i = 1; i < extents.size(); ++i)
        if (extents[i].first <= extents[i-1].second) throw Error{L"Overlapping GPT partition extents are not eligible for formatting."};
    return snapshot;
}

void formatGptRetypeEligible(const FormatGptSnapshot& gpt) {
    if (gpt.primary.array != 2 || gpt.primary.first != gpt.primary.array + gpt.primary.arraySectors ||
        gpt.alternate.array != gpt.alternate.last + 1 ||
        gpt.alternate.array + gpt.alternate.arraySectors != gpt.alternate.here)
        throw Error{L"This Windows GPT type-change path is not qualified for the entry-array placement or usable-LBA range on this disk. No formatting was started. Use an existing Linux-data partition or prepare a canonical GPT layout first; no raw GPT repair is attempted."};
}

void formatGptCheckChange(const FormatGptSnapshot& before, const FormatGptSnapshot& after, bool retype) {
    auto expected = before;
    if (retype) {
        memcpy(expected.entries.data() + expected.target, &linuxData, sizeof(linuxData));
        memcpy(expected.alternateEntries.data() + expected.target, &linuxData, sizeof(linuxData));
        DWORD crc = formatGptCrc(expected.entries.data(), expected.primary.arrayBytes);
        for (auto* header : {&expected.primary, &expected.alternate}) {
            memcpy(header->bytes.data() + 88, &crc, sizeof(crc));
            std::fill(header->bytes.begin() + 16, header->bytes.begin() + 20, static_cast<BYTE>(0));
            DWORD headerCrc = formatGptCrc(header->bytes.data(), formatGpt32(header->bytes.data() + 12));
            memcpy(header->bytes.data() + 16, &headerCrc, sizeof(headerCrc));
        }
    }
    if (before.sector != after.sector || before.diskBytes != after.diskBytes || before.target != after.target ||
        expected.mbr != after.mbr || expected.primary.bytes != after.primary.bytes || expected.alternate.bytes != after.alternate.bytes ||
        expected.entries != after.entries || expected.alternateEntries != after.alternateEntries)
        throw Error{L"GPT changed beyond the authorized target partition type and its checksums. Keep the disk unmounted; no raw GPT repair is attempted."};
}
