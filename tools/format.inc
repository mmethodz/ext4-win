// SPDX-License-Identifier: GPL-2.0-only
// Included in ext4ctl's private namespace. The formatter only sees a bounded target.
struct FormatOptions {
    std::wstring image, label;
    GUID partition{}, confirmation{};
    bool device = false, confirmed = false, dry = false, overwrite = false;
    ULONGLONG bytes = 0;
    DWORD logical = 512, physical = 4096, uid = 0, gid = 0;
};

ULONGLONG formatSize(std::wstring text) {
    size_t digits = 0;
    ULONGLONG result = 0, multiplier = 1;
    while (digits < text.size() && text[digits] >= L'0' && text[digits] <= L'9') {
        unsigned value = text[digits++] - L'0';
        if (result > (static_cast<ULONGLONG>(MAXLONGLONG) - value) / 10)
            throw Error{L"Format size exceeds the Windows file-offset range."};
        result = result * 10 + value;
    }
    if (!digits) throw Error{L"Specify a positive decimal size, optionally followed by K, M, G or T (binary units)."};
    auto suffix = text.substr(digits);
    if (!suffix.empty()) {
        if (suffix == L"K" || suffix == L"k" || suffix == L"KiB") multiplier = 1ull << 10;
        else if (suffix == L"M" || suffix == L"m" || suffix == L"MiB") multiplier = 1ull << 20;
        else if (suffix == L"G" || suffix == L"g" || suffix == L"GiB") multiplier = 1ull << 30;
        else if (suffix == L"T" || suffix == L"t" || suffix == L"TiB") multiplier = 1ull << 40;
        else throw Error{L"Unknown size suffix; use K, M, G or T (binary units)."};
    }
    if (!result || result > static_cast<ULONGLONG>(MAXLONGLONG) / multiplier)
        throw Error{L"Format size must be positive and fit a Windows file offset."};
    return result * multiplier;
}

FormatOptions parseFormatOptions(const std::vector<std::wstring>& args) {
    FormatOptions options;
    std::vector<std::wstring> seen;
    for (size_t i = 1; i < args.size(); ++i) {
        auto flag = args[i];
        if (std::find(seen.begin(), seen.end(), flag) != seen.end()) throw Error{L"Duplicate format option: " + flag};
        seen.push_back(flag);
        if (flag == L"--dry-run") { options.dry = true; continue; }
        if (flag == L"--overwrite-image") { options.overwrite = true; continue; }
        if (i + 1 == args.size()) throw Error{L"Missing value for " + flag};
        auto value = args[++i];
        if (flag == L"--partition-id") { options.partition = parseGuid(value); options.device = true; }
        else if (flag == L"--confirm-partition") { options.confirmation = parseGuid(value); options.confirmed = true; }
        else if (flag == L"--image") options.image = value;
        else if (flag == L"--size") options.bytes = formatSize(value);
        else if (flag == L"--label") options.label = value;
        else if (flag == L"--root-uid") options.uid = parseId(value, false);
        else if (flag == L"--root-gid") options.gid = parseId(value, false);
        else if (flag == L"--logical-sector" || flag == L"--physical-sector") {
            ULONGLONG number = formatSize(value);
            if (number > MAXDWORD) throw Error{L"Sector size exceeds the supported range."};
            (flag == L"--logical-sector" ? options.logical : options.physical) = static_cast<DWORD>(number);
        } else throw Error{L"Unknown format option: " + flag};
    }
    if (options.device == !options.image.empty()) throw Error{L"Choose exactly one --partition-id or --image target."};
    if (options.device && (options.partition == GUID{} || options.overwrite || options.bytes ||
        std::find(seen.begin(), seen.end(), L"--logical-sector") != seen.end() ||
        std::find(seen.begin(), seen.end(), L"--physical-sector") != seen.end()))
        throw Error{L"Partition size and geometry come from Windows; image-only options cannot override them."};
    if (!options.device && options.confirmed) throw Error{L"--confirm-partition requires --partition-id."};
    if (options.confirmed && options.confirmation != options.partition)
        throw Error{L"--confirm-partition must exactly match the target GPT partition GUID."};
    return options;
}

std::string formatUtf8(const std::wstring& text) {
    if (text.empty()) return {};
    int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
                                   nullptr, 0, nullptr, nullptr);
    if (!bytes || bytes > 16) throw Error{L"The ext4 volume label must be valid Unicode and fit 16 UTF-8 bytes."};
    std::string result(bytes, '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
                             result.data(), bytes, nullptr, nullptr)) fail(L"Encode ext4 volume label");
    return result;
}

std::wstring formatErrorText(const std::string& text) {
    if (text.empty()) return L"The ext4 formatter could not prepare the target.";
    int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (!size) return L"The ext4 formatter reported an invalid error message.";
    std::wstring result(size, L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), result.data(), size);
    return result;
}

struct FormatIo {
    HANDLE handle = INVALID_HANDLE_VALUE;
    ULONGLONG base = 0, bytes = 0, diskBytes = 0;
    DWORD alignment = 4096, logical = 512, error = 0;
    bool started = false;
    nativeformatbarrier::Transport barrier = nativeformatbarrier::Transport::File;
    STORAGE_BUS_TYPE bus = BusTypeUnknown;
    std::vector<BYTE> buffer;
    static bool write(void* context, uint64_t offset, const void* data, uint32_t count) {
        auto& self = *static_cast<FormatIo*>(context);
        if (!count || offset > self.bytes || count > self.bytes - offset || offset % self.logical || count % self.logical) {
            self.error = ERROR_INVALID_PARAMETER; SetLastError(self.error); return false;
        }
        self.buffer.resize(static_cast<size_t>(count) + self.alignment);
        auto address = (reinterpret_cast<uintptr_t>(self.buffer.data()) + self.alignment - 1) &
                       ~(static_cast<uintptr_t>(self.alignment) - 1);
        auto aligned = reinterpret_cast<BYTE*>(address);
        memcpy(aligned, data, count);
        LARGE_INTEGER position{}; position.QuadPart = static_cast<LONGLONG>(self.base + offset);
        DWORD written = 0;
        if (!SetFilePointerEx(self.handle, position, nullptr, FILE_BEGIN)) { self.error = GetLastError(); return false; }
        self.started = true;
        if (!WriteFile(self.handle, aligned, count, &written, nullptr)) self.error = GetLastError();
        else if (written != count) self.error = ERROR_WRITE_FAULT;
        else return true;
        SetLastError(self.error); return false;
    }
    static bool flush(void* context) {
        auto& self = *static_cast<FormatIo*>(context);
        return nativeformatbarrier::Flush(self.handle, self.barrier, self.error);
    }
};

PARTITION_INFORMATION_EX formatPartitionInfo(HANDLE handle) {
    auto bytes = ioctl(handle, IOCTL_DISK_GET_PARTITION_INFO_EX, nullptr, 0,
                       sizeof(PARTITION_INFORMATION_EX), L"Read format target GPT identity");
    if (bytes.size() < sizeof(PARTITION_INFORMATION_EX)) throw Error{L"Incomplete format target partition identity."};
    PARTITION_INFORMATION_EX info{}; memcpy(&info, bytes.data(), sizeof(info)); return info;
}

void formatCheckPartition(const PARTITION_INFORMATION_EX& info, const GUID& expected) {
    const GUID basic = {0xebd0a0a2,0xb9e5,0x4433,{0x87,0xc0,0x68,0xb6,0xb7,0x26,0x99,0xc7}};
    if (info.PartitionStyle != PARTITION_STYLE_GPT || info.Gpt.PartitionId != expected || !info.PartitionNumber ||
        info.StartingOffset.QuadPart < 0 || info.PartitionLength.QuadPart <= 0)
        throw Error{L"The selected handle does not identify the requested GPT partition and extent."};
    if (info.Gpt.PartitionType != linuxData && info.Gpt.PartitionType != basic)
        throw Error{L"Formatting requires an ordinary GPT Linux-data or Microsoft Basic Data partition. EFI, MSR, recovery and other system partition types are protected."};
    if (info.IsServicePartition || (info.Gpt.Attributes & (GPT_ATTRIBUTE_PLATFORM_REQUIRED | GPT_BASIC_DATA_ATTRIBUTE_READ_ONLY)))
        throw Error{L"The selected partition is system-required, a service partition, or read-only."};
}

void formatCheckSame(const PARTITION_INFORMATION_EX& before, const PARTITION_INFORMATION_EX& after) {
    formatCheckPartition(after, before.Gpt.PartitionId);
    if (before.PartitionNumber != after.PartitionNumber || before.StartingOffset.QuadPart != after.StartingOffset.QuadPart ||
        before.PartitionLength.QuadPart != after.PartitionLength.QuadPart || before.Gpt.PartitionType != after.Gpt.PartitionType ||
        before.Gpt.Attributes != after.Gpt.Attributes || memcmp(before.Gpt.Name, after.Gpt.Name, sizeof(before.Gpt.Name)))
        throw Error{L"The GPT target changed during format preparation. Nothing further will be written."};
}

void formatCheckSystem(const GUID& expected) {
    wchar_t windows[MAX_PATH]{}, mount[MAX_PATH]{}, volume[MAX_PATH]{};
    if (!GetWindowsDirectoryW(windows, _countof(windows)) ||
        !GetVolumePathNameW(windows, mount, _countof(mount)) ||
        !GetVolumeNameForVolumeMountPointW(mount, volume, _countof(volume))) fail(L"Identify the running Windows system volume");
    std::wstring path(volume); if (!path.empty() && path.back() == L'\\') path.pop_back();
    auto system = openDevice(path, 0);
    auto info = formatPartitionInfo(system.value);
    if (info.PartitionStyle == PARTITION_STYLE_GPT && info.Gpt.PartitionId == expected)
        throw Error{L"Formatting the running Windows system partition is prohibited."};
}

void formatRequireAdministrator() {
    HANDLE raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) fail(L"Query format process token");
    Handle token(raw); TOKEN_ELEVATION elevation{}; DWORD bytes = 0;
    if (!GetTokenInformation(token.value, TokenElevation, &elevation, sizeof(elevation), &bytes)) fail(L"Query administrator elevation");
    if (!elevation.TokenIsElevated) throw Error{L"Open an elevated shell to format an existing partition. Image formatting does not require elevation."};
}

struct FormatDiskTarget { GUID disk; PARTITION_INFORMATION_EX partition; std::vector<PARTITION_INFORMATION_EX> partitions; };

FormatDiskTarget formatReadDiskTarget(HANDLE disk, const Partition& selected) {
    STORAGE_DEVICE_NUMBER number{};
    auto device = ioctl(disk, IOCTL_STORAGE_GET_DEVICE_NUMBER, nullptr, 0, sizeof(number), L"Verify format disk identity");
    if (device.size() < sizeof(number)) throw Error{L"Incomplete format disk identity."};
    memcpy(&number, device.data(), sizeof(number));
    if (number.DeviceNumber != selected.disk) throw Error{L"The target disk changed during format preparation."};
    auto layout = ioctl(disk, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, nullptr, 0, 4096, L"Verify target GPT on the opened disk handle");
    const size_t header = offsetof(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry);
    if (layout.size() < header) throw Error{L"Incomplete format disk GPT layout."};
    auto info = reinterpret_cast<const DRIVE_LAYOUT_INFORMATION_EX*>(layout.data());
    if (info->PartitionStyle != PARTITION_STYLE_GPT || info->PartitionCount > (layout.size() - header) / sizeof(PARTITION_INFORMATION_EX))
        throw Error{L"Invalid format disk GPT layout."};
    unsigned matches = 0;
    PARTITION_INFORMATION_EX matched{};
    for (DWORD i = 0; i < info->PartitionCount; ++i) {
        auto& part = info->PartitionEntry[i];
        if (part.PartitionStyle == PARTITION_STYLE_GPT && part.Gpt.PartitionId == selected.id) {
            matched = part; ++matches;
        }
    }
    if (matches != 1) throw Error{L"The opened physical disk does not contain exactly the verified GPT target."};
    if (matched.PartitionNumber != selected.number) throw Error{L"The target GPT partition number changed during discovery. Retry by its GUID."};
    formatCheckPartition(matched, selected.id);
    return {info->Gpt.DiskId, matched, {info->PartitionEntry, info->PartitionEntry + info->PartitionCount}};
}

GUID formatCheckDiskTarget(HANDLE disk, const Partition& selected, const PARTITION_INFORMATION_EX& expected) {
    const auto target = formatReadDiskTarget(disk, selected);
    formatCheckSame(expected, target.partition);
    return target.disk;
}

#include "format_gpt.inc"

void formatStorageProfile(const STORAGE_DEVICE_DESCRIPTOR& device, ext4format::Io& io) {
    if (device.DeviceType != 0 || device.RemovableMedia)
        throw Error{L"Physical formatting requires a qualified fixed direct-access device."};
    io.OmitMetadataChecksums = device.BusType == BusTypeNvme;
    if (io.OmitMetadataChecksums && io.LogicalSector != 512)
        throw Error{L"The qualified NVMe format path requires 512-byte logical sectors and checksum-free ext4. No formatting was started."};
}

void formatGeometry(HANDLE disk, FormatIo& target, ext4format::Io& io) {
    auto length = ioctl(disk, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, sizeof(GET_LENGTH_INFORMATION), L"Read target disk length");
    if (length.size() < sizeof(GET_LENGTH_INFORMATION)) throw Error{L"Incomplete disk length."};
    GET_LENGTH_INFORMATION size{}; memcpy(&size, length.data(), sizeof(size));
    if (size.Length.QuadPart <= 0 || target.base > static_cast<ULONGLONG>(size.Length.QuadPart) ||
        target.bytes > static_cast<ULONGLONG>(size.Length.QuadPart) - target.base)
        throw Error{L"The requested partition extent is outside its verified disk."};
    target.diskBytes = size.Length.QuadPart;
    STORAGE_PROPERTY_QUERY deviceQuery{}; deviceQuery.PropertyId = StorageDeviceProperty; deviceQuery.QueryType = PropertyStandardQuery;
    auto deviceBytes = ioctl(disk, IOCTL_STORAGE_QUERY_PROPERTY, &deviceQuery, sizeof(deviceQuery), 4096, L"Identify the physical format storage profile");
    if (deviceBytes.size() < sizeof(STORAGE_DEVICE_DESCRIPTOR)) throw Error{L"Incomplete physical format device descriptor."};
    const auto* device = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(deviceBytes.data());
    if (device->Version < sizeof(*device) || device->Size < sizeof(*device)) throw Error{L"Invalid physical format device descriptor."};
    target.bus = device->BusType;
    STORAGE_PROPERTY_QUERY query{}; query.PropertyId = StorageAccessAlignmentProperty; query.QueryType = PropertyStandardQuery;
    STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR alignment{};
    FILE_STORAGE_INFO fileStorage{};
    const bool haveFileStorage = !!GetFileInformationByHandleEx(disk, FileStorageInfo, &fileStorage, sizeof(fileStorage));
    try {
        auto descriptor = ioctl(disk, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query),
                                sizeof(STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR), L"Query physical/logical format geometry");
        if (descriptor.size() < sizeof(alignment)) throw Error{L"Incomplete storage alignment descriptor."};
        memcpy(&alignment, descriptor.data(), sizeof(alignment));
        if (alignment.Version < sizeof(alignment) || alignment.Size < sizeof(alignment))
            throw Error{L"Invalid storage alignment descriptor."};
    } catch (const Error& error) {
        // Some fixed USB/SCSI devices explicitly do not implement alignment properties.
        // Accept their conservative 512n report only when the independent storage data agrees.
        if (error.code != ERROR_INVALID_FUNCTION && error.code != ERROR_NOT_SUPPORTED && error.code != ERROR_CALL_NOT_IMPLEMENTED) throw;
        constexpr DWORD required = STORAGE_INFO_FLAGS_ALIGNED_DEVICE | STORAGE_INFO_FLAGS_PARTITION_ALIGNED_ON_DEVICE;
        if (!haveFileStorage || fileStorage.LogicalBytesPerSector != 512 || fileStorage.PhysicalBytesPerSectorForAtomicity != 512 ||
            (fileStorage.Flags & required) != required ||
            (fileStorage.ByteOffsetForSectorAlignment != 0 && fileStorage.ByteOffsetForSectorAlignment != STORAGE_INFO_OFFSET_UNKNOWN) ||
            (fileStorage.ByteOffsetForPartitionAlignment != 0 && fileStorage.ByteOffsetForPartitionAlignment != STORAGE_INFO_OFFSET_UNKNOWN))
            throw Error{L"No corroborated, aligned fixed-512 storage report is available for this device."};
        if (device->DeviceType != 0 || device->RemovableMedia ||
            (device->BusType != BusTypeUsb && device->BusType != BusTypeScsi && device->BusType != BusTypeSas))
            throw Error{L"Legacy geometry fallback requires a fixed direct-access USB/SCSI/SAS device."};
        auto geometry = ioctl(disk, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0, 4096, L"Corroborate legacy disk sector size");
        if (geometry.size() < offsetof(DISK_GEOMETRY_EX, Data)) throw Error{L"Incomplete legacy disk geometry."};
        const auto* actual = reinterpret_cast<const DISK_GEOMETRY_EX*>(geometry.data());
        if (actual->Geometry.BytesPerSector != 512 || actual->DiskSize.QuadPart != size.Length.QuadPart)
            throw Error{L"Legacy disk geometry disagrees with the verified fixed-512 target."};
        alignment.BytesPerLogicalSector = alignment.BytesPerPhysicalSector = 512;
    }
    io.LogicalSector = alignment.BytesPerLogicalSector;
    io.PhysicalAtomic = alignment.BytesPerPhysicalSector;
    formatStorageProfile(*device, io);
    if (haveFileStorage &&
        ((fileStorage.LogicalBytesPerSector && fileStorage.LogicalBytesPerSector != io.LogicalSector) ||
         (fileStorage.PhysicalBytesPerSectorForAtomicity && fileStorage.PhysicalBytesPerSectorForAtomicity != io.PhysicalAtomic) ||
         (fileStorage.ByteOffsetForSectorAlignment != 0 && fileStorage.ByteOffsetForSectorAlignment != STORAGE_INFO_OFFSET_UNKNOWN) ||
         (fileStorage.ByteOffsetForPartitionAlignment != 0 && fileStorage.ByteOffsetForPartitionAlignment != STORAGE_INFO_OFFSET_UNKNOWN)))
        throw Error{L"Windows FileStorageInfo contradicts the device's atomic geometry or alignment."};
    if (!io.LogicalSector || !io.PhysicalAtomic || (io.LogicalSector & (io.LogicalSector - 1)) ||
        (io.PhysicalAtomic & (io.PhysicalAtomic - 1)) || io.LogicalSector > 4096 || io.PhysicalAtomic > 4096 ||
        io.PhysicalAtomic < io.LogicalSector || alignment.BytesOffsetForSectorAlignment ||
        target.base % io.PhysicalAtomic || target.bytes % io.LogicalSector)
        throw Error{L"The target must expose aligned 512-byte through 4096-byte logical/physical sectors."};
    target.logical = io.LogicalSector; target.alignment = (std::max)(4096u, io.PhysicalAtomic);
}

void formatPrintPlan(const FormatOptions& options, const ext4format::Io& io, const ext4format::Plan& plan) {
    print(L"ext4 format plan: " + std::to_wstring(io.Bytes) + L" bytes, logical sector " + std::to_wstring(io.LogicalSector) +
          L", physical sector " + std::to_wstring(io.PhysicalAtomic) + L", block " + std::to_wstring(plan.BlockBytes) + L".\n");
    print(L"Blocks " + std::to_wstring(plan.Blocks) + L", groups " + std::to_wstring(plan.Groups) +
          L", inodes " + std::to_wstring(plan.Inodes) + L", journal blocks " + std::to_wstring(plan.JournalBlocks) +
          L"; metadata_csum=" + (plan.MetadataChecksums ? L"yes" : L"no") + L".\n");
    print(L"Label: " + options.label + L"; root UID/GID " + std::to_wstring(options.uid) + L"/" + std::to_wstring(options.gid) + L".\n");
    std::wostringstream flags;
    flags << std::hex << L"Features: compat=0x" << plan.Compat << L", incompat=0x" << plan.Incompat
          << L", ro_compat=0x" << plan.RoCompat << L", JBD2 incompat=0x" << plan.JournalIncompat << L".\n";
    print(flags.str());
}

int formatCommand(const std::vector<std::wstring>& args) {
    if (args == std::vector<std::wstring>{L"format", L"--help"}) { print(usage); return 0; }
    auto options = parseFormatOptions(args);
    ext4format::Options settings{};
    settings.Label = formatUtf8(options.label); settings.RootUid = options.uid; settings.RootGid = options.gid;
    FILETIME now{}; GetSystemTimeAsFileTime(&now);
    ULONGLONG seconds = ((static_cast<ULONGLONG>(now.dwHighDateTime) << 32) | now.dwLowDateTime) / 10000000ull - 11644473600ull;
    if (seconds > MAXDWORD) throw Error{L"The current time exceeds the formatter's Unix timestamp range."};
    settings.UnixTime = static_cast<DWORD>(seconds);
    GUID uuid{}; if (FAILED(CoCreateGuid(&uuid))) throw Error{L"Generate ext4 filesystem UUID failed."};
    settings.Uuid = {static_cast<BYTE>(uuid.Data1 >> 24), static_cast<BYTE>(uuid.Data1 >> 16),
                     static_cast<BYTE>(uuid.Data1 >> 8), static_cast<BYTE>(uuid.Data1),
                     static_cast<BYTE>(uuid.Data2 >> 8), static_cast<BYTE>(uuid.Data2),
                     static_cast<BYTE>(uuid.Data3 >> 8), static_cast<BYTE>(uuid.Data3),
                     uuid.Data4[0], uuid.Data4[1], uuid.Data4[2], uuid.Data4[3], uuid.Data4[4], uuid.Data4[5], uuid.Data4[6], uuid.Data4[7]};
    FormatIo target;
    ext4format::Io io{}; io.Context = &target; io.Write = FormatIo::write; io.Flush = FormatIo::flush;
    ext4format::Plan plan{}; std::string reason;
    auto prepare = [&] {
        io.Bytes = target.bytes;
        if (!ext4format::PlanFormat(io, settings, plan, reason)) throw Error{formatErrorText(reason)};
        formatPrintPlan(options, io, plan);
    };
    auto execute = [&] {
        try {
            if (!ext4format::Format(io, settings, plan, reason)) {
                if (target.error) fail(L"Format ext4: " + formatErrorText(reason), target.error);
                throw Error{L"Format ext4: " + formatErrorText(reason)};
            }
        } catch (const Error& error) {
            if (!target.started) throw;
            throw Error{error.message + L"\nFormatting began but did not complete. The target may contain an incomplete filesystem; keep it unmounted and resolve the error before formatting again.", error.code};
        } catch (const std::exception&) {
            throw Error{target.started ? L"Formatting stopped after writes began. The target may contain an incomplete filesystem; keep it unmounted." : L"Unable to allocate formatter resources."};
        }
    };
    if (options.device) {
        unsigned skipped = 0; auto parts = discover(skipped, true);
        auto match = [&](const Partition& p) { return p.gpt && p.id == options.partition; };
        if (std::count_if(parts.begin(), parts.end(), match) != 1)
            throw Error{L"Expected exactly one connected GPT partition with this GUID."};
        auto selected = *std::find_if(parts.begin(), parts.end(), match);
        const auto diskPath = L"\\\\.\\PhysicalDrive" + std::to_wstring(selected.disk);
        PARTITION_INFORMATION_EX expected{};
        GUID expectedDisk{};
        FormatGptSnapshot initialGpt;
        {
            auto disk = openDevice(diskPath, GENERIC_READ);
            const auto view = formatReadDiskTarget(disk.value, selected);
            expected = view.partition; expectedDisk = view.disk;
            formatCheckSystem(options.partition);
            target.base = expected.StartingOffset.QuadPart; target.bytes = expected.PartitionLength.QuadPart;
            formatGeometry(disk.value, target, io);
            initialGpt = formatReadGpt(disk.value, target, view);
            if (expected.Gpt.PartitionType != linuxData) formatGptRetypeEligible(initialGpt);
        }
        print(L"Target GPT " + guidText(options.partition) + L", current disk " + std::to_wstring(selected.disk) +
              L" partition " + std::to_wstring(selected.number) + L", offset " + std::to_wstring(target.base) + L".\n");
        prepare();
        const auto preflightLogical = io.LogicalSector, preflightPhysical = io.PhysicalAtomic;
        const auto preflightBus = target.bus; const bool preflightOmitChecksums = io.OmitMetadataChecksums;
        if (options.dry) { print(L"Dry run: no writes, lock, dismount, partition changes or image creation were requested.\n"); return 0; }
        if (!options.confirmed) throw Error{L"Formatting destroys existing data. To execute this target, repeat with --confirm-partition " + guidText(options.partition)};
        formatRequireAdministrator();
        auto locked = openPartition(selected, GENERIC_READ | GENERIC_WRITE);
        formatCheckSame(expected, formatPartitionInfo(locked.value));
        ioctl(locked.value, FSCTL_LOCK_VOLUME, nullptr, 0, 0, L"Lock format target exclusively (close open files and unmount other consumers)");
        auto disk = openDevice(diskPath, GENERIC_READ | GENERIC_WRITE);
        if (formatCheckDiskTarget(disk.value, selected, expected) != expectedDisk)
            throw Error{L"The GPT disk identity changed during format preparation."};
        formatCheckSame(expected, formatPartitionInfo(locked.value));
        formatGeometry(disk.value, target, io);
        if (io.LogicalSector != preflightLogical || io.PhysicalAtomic != preflightPhysical ||
            target.bus != preflightBus || io.OmitMetadataChecksums != preflightOmitChecksums)
            throw Error{L"The target storage geometry changed after the format preview."};
        const auto lockedView = formatReadDiskTarget(disk.value, selected);
        auto lockedGpt = formatReadGpt(disk.value, target, lockedView);
        formatGptCheckChange(initialGpt, lockedGpt, false);
        ioctl(disk.value, IOCTL_DISK_IS_WRITABLE, nullptr, 0, 0, L"Verify target disk is writable");
        DWORD barrierError = ERROR_SUCCESS;
        if (!nativeformatbarrier::Probe(disk.value, target.barrier, barrierError))
            fail(L"Verify status-bearing physical format durability barrier before modifying data", barrierError);
        MountIdentity oldIdentity;
        bool haveIdentity = false;
        try { oldIdentity = identity(locked.value); haveIdentity = true; }
        catch (const Error&) { /* RAW and unannounced partitions may have no Mount Manager identity. */ }
        ioctl(locked.value, FSCTL_DISMOUNT_VOLUME, nullptr, 0, 0, L"Dismount the locked format target");
        if (formatCheckDiskTarget(disk.value, selected, expected) != expectedDisk)
            throw Error{L"The GPT disk identity changed before formatting."};
        target.handle = disk.value;
        execute();
        formatGptCheckChange(lockedGpt, formatReadGpt(disk.value, target, formatReadDiskTarget(disk.value, selected)), false);
        if (expected.Gpt.PartitionType != linuxData) {
            try {
                // The old filesystem is no longer live, and the complete ext4 image is durable.
                if (formatCheckDiskTarget(disk.value, selected, expected) != expectedDisk)
                    throw Error{L"The GPT disk identity changed after formatting."};
                SET_PARTITION_INFORMATION_EX change{}; change.PartitionStyle = PARTITION_STYLE_GPT;
                change.Gpt = expected.Gpt; change.Gpt.PartitionType = linuxData;
                ioctl(locked.value, IOCTL_DISK_SET_PARTITION_INFO_EX, &change, sizeof(change), 0,
                      L"Set this locked partition's Linux-data type while preserving its GUID and extent");
                expected.Gpt.PartitionType = linuxData;
                if (formatCheckDiskTarget(disk.value, selected, expected) != expectedDisk)
                    throw Error{L"The GPT disk identity changed after setting its Linux-data type."};
                if (!nativeformatbarrier::Flush(disk.value, target.barrier, barrierError))
                    fail(L"Persist Linux-data partition type", barrierError);
                formatGptCheckChange(lockedGpt, formatReadGpt(disk.value, target, formatReadDiskTarget(disk.value, selected)), true);
            } catch (const Error& error) {
                throw Error{L"The ext4 filesystem was written, but updating or verifying its GPT Linux-data type failed. Keep the target unmounted. " + error.message, error.code};
            }
        }
        if (haveIdentity) {
            try {
                auto manager = openDevice(MOUNTMGR_DOS_DEVICE_NAME, GENERIC_READ | GENERIC_WRITE);
                for (const auto& point : readPoints(manager.value)) {
                    if (driveName(point.name) && point.id == oldIdentity.id && sameName(point.device, oldIdentity.device)) {
                        deletePoint(manager.value, point);
                        print(L"Removed previous drive letter " + point.name.substr(12) + L".\n");
                    }
                }
            } catch (const Error& error) { print(L"Formatted successfully; previous mount point cleanup failed: " + error.message + L"\n", STD_ERROR_HANDLE); }
        }
        try { UCHAR unused[16]{}; enroll(options.partition, unused, false); }
        catch (const Error& error) { print(L"Formatted successfully; previous startup enrollment cleanup failed: " + error.message + L"\n", STD_ERROR_HANDLE); }
    } else {
        // A regular file is never accepted as a device escape hatch.
        auto prefix = options.image;
        std::transform(prefix.begin(), prefix.end(), prefix.begin(), [](wchar_t c) { return static_cast<wchar_t>(towupper(c)); });
        if (prefix.rfind(L"\\\\.\\", 0) == 0 || prefix.rfind(L"\\\\?\\GLOBALROOT", 0) == 0 ||
            prefix.rfind(L"\\DEVICE\\", 0) == 0 || prefix.rfind(L"\\??\\", 0) == 0 ||
            (prefix.rfind(L"\\\\?\\", 0) == 0 && prefix.rfind(L"\\\\?\\UNC\\", 0) != 0 &&
             !(prefix.size() > 6 && prefix[4] >= L'A' && prefix[4] <= L'Z' && prefix[5] == L':' && prefix[6] == L'\\')))
            throw Error{L"--image accepts regular filesystem files; use --partition-id for devices."};
        DWORD attributes = GetFileAttributesW(options.image.c_str());
        bool exists = attributes != INVALID_FILE_ATTRIBUTES;
        if (!exists && GetLastError() != ERROR_FILE_NOT_FOUND && GetLastError() != ERROR_PATH_NOT_FOUND) fail(L"Inspect image path");
        if (exists && (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)))
            throw Error{L"The image target must be an ordinary file, not a directory or reparse point."};
        if (exists && !options.overwrite && !options.dry) throw Error{L"The image already exists. --overwrite-image explicitly authorizes replacing its filesystem."};
        Handle image(INVALID_HANDLE_VALUE);
        if (exists) {
            image.value = CreateFileW(options.image.c_str(), options.dry ? GENERIC_READ : GENERIC_READ | GENERIC_WRITE,
                                      options.dry ? FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE : 0, nullptr,
                                      exists ? OPEN_EXISTING : CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, nullptr);
            if (image.value == INVALID_HANDLE_VALUE) fail(L"Open exclusive image target");
            BY_HANDLE_FILE_INFORMATION file{};
            if (GetFileType(image.value) != FILE_TYPE_DISK || !GetFileInformationByHandle(image.value, &file) ||
                (file.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)))
                throw Error{L"The image handle does not identify an ordinary filesystem file."};
            if (exists) {
                ULONGLONG size = (static_cast<ULONGLONG>(file.nFileSizeHigh) << 32) | file.nFileSizeLow;
                if (options.bytes && options.bytes != size) throw Error{L"--size cannot resize an existing image. Create a new image path instead."};
                options.bytes = size;
            }
        }
        if (!options.bytes) throw Error{L"A new raw ext4 image requires --size BYTES[K|M|G|T]."};
        target.bytes = options.bytes; target.logical = options.logical;
        io.LogicalSector = options.logical; io.PhysicalAtomic = options.physical;
        print(L"Raw image: " + options.image + (exists ? L" (replace existing filesystem).\n" : L" (new file).\n"));
        prepare();
        if (options.dry) { print(L"Dry run: no writes, lock, dismount, partition changes or image creation were requested.\n"); return 0; }
        if (!exists) {
            image.value = CreateFileW(options.image.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                      CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, nullptr);
            if (image.value == INVALID_HANDLE_VALUE) fail(L"Create exclusive new raw image");
            BY_HANDLE_FILE_INFORMATION file{};
            if (GetFileType(image.value) != FILE_TYPE_DISK || !GetFileInformationByHandle(image.value, &file) ||
                (file.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)))
                throw Error{L"The new image handle does not identify an ordinary filesystem file."};
            DWORD ignored = 0;
            if (!DeviceIoControl(image.value, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0, &ignored, nullptr))
                print(L"Sparse image allocation is unavailable; Windows will provision the file normally.\n");
            LARGE_INTEGER end{}; end.QuadPart = options.bytes;
            if (!SetFilePointerEx(image.value, end, nullptr, FILE_BEGIN) || !SetEndOfFile(image.value)) fail(L"Size new raw ext4 image");
        }
        target.handle = image.value; execute();
    }
    print(L"Formatted ext4 UUID " + guidText(uuid).substr(1, 36) + L".\n");
    if (options.device) print(L"Mount with ext4ctl mount --partition-id " + guidText(options.partition) + L" --letter LETTER --read-write [--permanent].\n");
    else print(L"Created a raw filesystem image; no partition table was added.\n");
    return 0;
}
