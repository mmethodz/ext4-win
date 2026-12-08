// SPDX-License-Identifier: GPL-2.0-only
// Included in ext4ctl's private namespace. The service only re-announces
// opted-in volume identities. Mount Manager owns all persistent letters.
const wchar_t enrollmentKey[] = L"SYSTEM\\CurrentControlSet\\Services\\Ext2Fsd\\Parameters\\AnnouncedVolumes";

struct Key {
    HKEY value = nullptr;
    ~Key() { if (value) RegCloseKey(value); }
};

struct Point {
    std::wstring name, device;
    std::vector<BYTE> id;
};

std::vector<BYTE> ioctl(HANDLE h, DWORD code, const void* input, size_t inBytes,
                        DWORD capacity, const wchar_t* action) {
    std::vector<BYTE> out(capacity);
    for (;;) {
        DWORD used = 0;
        if (DeviceIoControl(h, code, const_cast<void*>(input), static_cast<DWORD>(inBytes), out.data(),
                            static_cast<DWORD>(out.size()), &used, nullptr)) {
            if (used > out.size()) throw Error{L"Invalid device response."};
            out.resize(used);
            return out;
        }
        DWORD error = GetLastError();
        if (!capacity || (error != ERROR_MORE_DATA && error != ERROR_INSUFFICIENT_BUFFER) ||
            out.size() >= 4 * 1024 * 1024) fail(action, error);
        out.resize(out.size() * 2);
    }
}

Handle openDevice(const std::wstring& name, DWORD access) {
    HANDLE h = CreateFileW(name.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) fail(L"Open " + name);
    return Handle(h);
}

Handle openPartition(const Partition& p, DWORD access = GENERIC_READ) {
    return openDevice(L"\\\\?\\GLOBALROOT\\Device\\Harddisk" + std::to_wstring(p.disk) +
                      L"\\Partition" + std::to_wstring(p.number), access);
}

EXT4_VOLUME_ROW boundVolume(HANDLE h) {
    EXT4_VOLUME_ROW row{};
    auto b = ioctl(h, EXT4CTL_VOLUME_INFO, nullptr, 0, sizeof(row), L"Verify native ext4 volume");
    if (b.size() != sizeof(row)) throw Error{L"The selected volume is not served by this driver version."};
    memcpy(&row, b.data(), sizeof(row));
    if (row.Signature != EXT4CTL_VOLUME_SIGNATURE) throw Error{L"Incompatible native volume identity response."};
    return row;
}

GUID boundPartition(HANDLE h) {
    PARTITION_INFORMATION_EX p{};
    auto b = ioctl(h, IOCTL_DISK_GET_PARTITION_INFO_EX, nullptr, 0, sizeof(p), L"Verify GPT partition identity");
    if (b.size() < sizeof(p)) throw Error{L"Incomplete GPT partition identity."};
    memcpy(&p, b.data(), sizeof(p));
    if (p.PartitionStyle != PARTITION_STYLE_GPT || p.Gpt.PartitionType != linuxData)
        throw Error{L"The selected handle does not identify a GPT Linux-data partition."};
    return p.Gpt.PartitionId;
}

std::vector<BYTE> mountdevValue(HANDLE h, DWORD code) {
    auto bytes = ioctl(h, code, nullptr, 0, 512, L"Query the storage volume's Mount Manager identity");
    USHORT length;
    if (bytes.size() < sizeof(length)) throw Error{L"Missing Mount Manager identity."};
    memcpy(&length, bytes.data(), sizeof(length));
    if (!length || length > bytes.size() - sizeof(length)) throw Error{L"Invalid Mount Manager identity."};
    return {bytes.begin() + sizeof(length), bytes.begin() + sizeof(length) + length};
}

std::wstring wideBytes(const BYTE* data, size_t size) {
    if (size % sizeof(wchar_t)) throw Error{L"Invalid Windows device name length."};
    std::wstring text(size / sizeof(wchar_t), L'\0');
    if (size) memcpy(text.data(), data, size);
    return text;
}

bool sameName(const std::wstring& a, const std::wstring& b) {
    return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_EQUAL;
}

std::vector<Point> readPoints(HANDLE manager) {
    MOUNTMGR_MOUNT_POINT all{};
    auto data = ioctl(manager, IOCTL_MOUNTMGR_QUERY_POINTS, &all, sizeof(all), 4096,
                      L"Read Windows Mount Manager records");
    const size_t header = offsetof(MOUNTMGR_MOUNT_POINTS, MountPoints);
    if (data.size() < header) throw Error{L"Incomplete Mount Manager reply."};
    auto points = reinterpret_cast<const MOUNTMGR_MOUNT_POINTS*>(data.data());
    if (points->Size < header || points->Size > data.size() ||
        points->NumberOfMountPoints > (points->Size - header) / sizeof(MOUNTMGR_MOUNT_POINT))
        throw Error{L"Invalid Mount Manager record count."};
    auto field = [&](ULONG off, USHORT len) {
        if (off > points->Size || len > points->Size - off) throw Error{L"Invalid Mount Manager field."};
        return data.data() + off;
    };
    std::vector<Point> result;
    for (ULONG i = 0; i < points->NumberOfMountPoints; ++i) {
        auto& p = points->MountPoints[i];
        auto id = field(p.UniqueIdOffset, p.UniqueIdLength);
        result.push_back({wideBytes(field(p.SymbolicLinkNameOffset, p.SymbolicLinkNameLength), p.SymbolicLinkNameLength),
                          wideBytes(field(p.DeviceNameOffset, p.DeviceNameLength), p.DeviceNameLength),
                          {id, id + p.UniqueIdLength}});
    }
    return result;
}

USHORT fieldLength(size_t bytes) {
    if (bytes > USHRT_MAX) throw Error{L"Mount Manager name is too long."};
    return static_cast<USHORT>(bytes);
}

struct MountIdentity { std::wstring device; std::vector<BYTE> id; };
MountIdentity identity(HANDLE volume) {
    auto name = mountdevValue(volume, IOCTL_MOUNTDEV_QUERY_DEVICE_NAME);
    return {wideBytes(name.data(), name.size()), mountdevValue(volume, IOCTL_MOUNTDEV_QUERY_UNIQUE_ID)};
}

void announce(HANDLE mgr, const MountIdentity& target, const std::vector<Point>& points) {
    for (const auto& p : points) {
        if (p.id == target.id && !sameName(p.device, target.device))
            throw Error{L"Another online volume has the same Mount Manager ID."};
    }
    if (std::any_of(points.begin(), points.end(), [&](const auto& p) {
                return p.id == target.id && sameName(p.device, target.device); })) return;
    const USHORT len = fieldLength(target.device.size() * 2);
    std::vector<BYTE> data(offsetof(MOUNTMGR_TARGET_NAME, DeviceName) + len);
    auto msg = reinterpret_cast<MOUNTMGR_TARGET_NAME*>(data.data());
    msg->DeviceNameLength = len;
    memcpy(msg->DeviceName, target.device.data(), len);
    ioctl(mgr, IOCTL_MOUNTMGR_VOLUME_ARRIVAL_NOTIFICATION, data.data(), data.size(), 0,
          L"Announce previously hidden storage volume to Mount Manager");
}

void createPoint(HANDLE mgr, const std::wstring& letter, const MountIdentity& target) {
    const USHORT linkBytes = fieldLength(letter.size() * 2), nameBytes = fieldLength(target.device.size() * 2);
    std::vector<BYTE> buf(sizeof(MOUNTMGR_CREATE_POINT_INPUT) + linkBytes + nameBytes);
    auto in = reinterpret_cast<MOUNTMGR_CREATE_POINT_INPUT*>(buf.data());
    in->SymbolicLinkNameOffset = sizeof(*in);
    in->SymbolicLinkNameLength = linkBytes;
    in->DeviceNameOffset = fieldLength(sizeof(*in) + linkBytes);
    in->DeviceNameLength = nameBytes;
    memcpy(buf.data() + in->SymbolicLinkNameOffset, letter.data(), linkBytes);
    memcpy(buf.data() + in->DeviceNameOffset, target.device.data(), nameBytes);
    const auto action = L"Assign " + letter + L" to " + target.device;
    ioctl(mgr, IOCTL_MOUNTMGR_CREATE_POINT, buf.data(), buf.size(), 0, action.c_str());
}

void deletePoint(HANDLE mgr, const Point& point) {
    const USHORT linkBytes = fieldLength(point.name.size() * 2), idBytes = fieldLength(point.id.size());
    std::vector<BYTE> buf(sizeof(MOUNTMGR_MOUNT_POINT) + linkBytes + idBytes);
    auto in = reinterpret_cast<MOUNTMGR_MOUNT_POINT*>(buf.data());
    in->SymbolicLinkNameOffset = sizeof(*in); in->SymbolicLinkNameLength = linkBytes;
    in->UniqueIdOffset = sizeof(*in) + linkBytes; in->UniqueIdLength = idBytes;
    memcpy(buf.data() + in->SymbolicLinkNameOffset, point.name.data(), linkBytes);
    memcpy(buf.data() + in->UniqueIdOffset, point.id.data(), idBytes);
    ioctl(mgr, IOCTL_MOUNTMGR_DELETE_POINTS, buf.data(), buf.size(), 262144, L"Remove this volume's drive letter");
}

struct Enrollment {
    UCHAR uuid[16];
    ULONG flags;
};
static_assert(sizeof(Enrollment) == 20);
constexpr ULONG writableEnrollment = 1;

bool decodeEnrollment(const BYTE* data, DWORD bytes, Enrollment& result) {
    if (bytes != 16 && bytes != sizeof(result)) return false;
    result = {};
    memcpy(result.uuid, data, 16);
    if (bytes == sizeof(result)) memcpy(&result.flags, data + 16, sizeof(result.flags));
    return !(result.flags & ~writableEnrollment);
}

void enroll(const GUID& guid, const UCHAR (&uuid)[16], bool add, bool writable = false) {
    Key key;
    LONG rc;
    if (add) rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, enrollmentKey, 0, nullptr, 0, KEY_SET_VALUE,
                                  nullptr, &key.value, nullptr);
    else rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, enrollmentKey, 0, KEY_SET_VALUE, &key.value);
    if (!add && rc == ERROR_FILE_NOT_FOUND) return;
    if (rc != ERROR_SUCCESS) fail(L"Open volume enrollment", rc);
    const auto name = guidText(guid);
    Enrollment record{};
    memcpy(record.uuid, uuid, sizeof(record.uuid));
    record.flags = writable ? writableEnrollment : 0;
    rc = add ? RegSetValueExW(key.value, name.c_str(), 0, REG_BINARY, reinterpret_cast<const BYTE*>(&record), sizeof(record)) :
               RegDeleteValueW(key.value, name.c_str());
    if (rc != ERROR_SUCCESS && !(rc == ERROR_FILE_NOT_FOUND && !add)) fail(L"Update volume enrollment", rc);
}

bool driveName(const std::wstring& name) {
    return name.size() == 14 && sameName(name.substr(0,12), L"\\DosDevices\\") &&
           name[12] >= L'A' && name[12] <= L'Z' && name[13] == L':';
}

wchar_t parseLetter(const std::wstring& text) {
    if (text.empty() || text.size() > 3 || (text.size() >= 2 && text[1] != L':') ||
        (text.size() == 3 && text[2] != L'\\' && text[2] != L'/'))
        throw Error{L"Enter one drive letter, for example L:."};
    wchar_t letter = text[0];
    if (letter >= L'a' && letter <= L'z') letter -= L'a' - L'A';
    if (letter < L'A' || letter > L'Z') throw Error{L"Drive letters are A through Z."};
    return letter;
}

GUID parseGuid(std::wstring text) {
    GUID id{};
    if (text.size() == 36) text = L"{" + text + L"}";
    if (text.size() != 38 || FAILED(CLSIDFromString(text.c_str(), &id))) throw Error{L"Invalid GPT partition GUID."};
    return id;
}

Partition selectPartition(const std::vector<Partition>& parts, GUID id) {
    auto matches = [&](const auto& p) { return p.gpt && p.id == id; };
    if (std::count_if(parts.begin(), parts.end(), matches) != 1)
        throw Error{L"Expected exactly one connected Linux-data partition with this GUID."};
    return *std::find_if(parts.begin(), parts.end(), matches);
}

struct MountOptions {
    bool permanent = false;
    bool writable = false;
};

MountOptions parseMountOptions(const std::vector<std::wstring>& args) {
    if (args.size() < 5 || args[1] != L"--partition-id" || args[3] != L"--letter")
        throw Error{usage};
    MountOptions options;
    for (size_t i = 5; i < args.size(); ++i) {
        if (args[i] == L"--permanent" && !options.permanent) options.permanent = true;
        else if (args[i] == L"--read-write" && !options.writable) options.writable = true;
        else throw Error{usage};
    }
    return options;
}

void requestWrites(HANDLE driver, const EXT4_WRITE_REQUEST& request) {
    ioctl(driver, EXT4CTL_REQUEST_WRITE, &request, sizeof(request), 0, L"Request native ext4 read/write mount");
}

std::wstring formatWriteDiagnostic(const EXT4_WRITE_DIAGNOSTIC& diagnostic) {
    const wchar_t* phase = L"unknown";
    switch (diagnostic.Phase) {
        case EXT4_DIAG_REQUESTED: phase = L"requested"; break;
        case EXT4_DIAG_MOUNT_GEOMETRY: phase = L"mount geometry"; break;
        case EXT4_DIAG_RECOVERY: phase = L"journal recovery"; break;
        case EXT4_DIAG_JOURNAL_START: phase = L"journal session start"; break;
        case EXT4_DIAG_ATOMIC_GEOMETRY: phase = L"atomic I/O geometry"; break;
        case EXT4_DIAG_ATOMIC_READ: phase = L"atomic read"; break;
        case EXT4_DIAG_ATOMIC_WRITE: phase = L"atomic write"; break;
        case EXT4_DIAG_COMPLETE: phase = L"complete"; break;
    }
    std::wostringstream message;
    message << L"Native mount phase=" << phase << L" (" << diagnostic.Phase << L"), NTSTATUS=0x"
            << std::hex << std::setw(8) << std::setfill(L'0') << static_cast<ULONG>(diagnostic.Status)
            << std::dec << L", block=" << diagnostic.BlockBytes << L", sector=" << diagnostic.SectorBytes
            << L", alignment_mask=" << diagnostic.AlignmentMask << L".\n";
    if (diagnostic.Phase == EXT4_DIAG_ATOMIC_GEOMETRY)
        message << L"Geometry query: reported atomic unit=" << diagnostic.TransferBytes
                << L" bytes, queried partition offset=" << diagnostic.ByteOffset;
    else if (diagnostic.Phase == EXT4_DIAG_MOUNT_GEOMETRY)
        message << L"Mount geometry validation";
    else
        message << L"Transfer offset=" << diagnostic.ByteOffset << L", bytes=" << diagnostic.TransferBytes;
    message << L", partition offset=" << diagnostic.PartitionOffset
            << L", partition bytes=" << diagnostic.PartitionBytes << L".\n";
    if (diagnostic.Phase == EXT4_DIAG_ATOMIC_GEOMETRY && diagnostic.Status == static_cast<LONG>(0xc00000bbu) &&
        diagnostic.Reserved == EXT4_DIAG_REASON_CHECKSUM_ATOMIC_TOO_SMALL && diagnostic.TransferBytes &&
        diagnostic.TransferBytes < EXT4_DIAG_CHECKSUM_SUPERBLOCK_BYTES) {
        message << L"Windows reports a " << diagnostic.TransferBytes << L"-byte power-fail atomic write unit; "
                << L"the checksummed ext4 primary superblock requires a " << EXT4_DIAG_CHECKSUM_SUPERBLOCK_BYTES
                << L"-byte atomic write. Writable activation was refused before starting a journal write session.\n"
                << L"This failed activation did not assign the requested drive letter or change its startup enrollment.\n";
    }
    return message.str();
}

void printWriteDiagnostic(HANDLE driver) {
    EXT4_WRITE_DIAGNOSTIC diagnostic{};
    DWORD used = 0;
    if (!DeviceIoControl(driver, EXT4CTL_WRITE_DIAGNOSTICS, nullptr, 0,
            &diagnostic, sizeof(diagnostic), &used, nullptr) ||
        used != sizeof(diagnostic) || diagnostic.Version != 1) return;
    print(formatWriteDiagnostic(diagnostic), STD_ERROR_HANDLE);
}

EXT4_VOLUME_ROW beginWrites(HANDLE volume, const EXT4_WRITE_REQUEST& request, EXT4_VOLUME_ROW row, bool keepLocked = false) {
    if (!row.ReadOnly && !keepLocked) return row;
    ioctl(volume, FSCTL_LOCK_VOLUME, nullptr, 0, 0, L"Lock ext4 volume before enabling writes");
    bool started = false;
    try {
        if (row.ReadOnly) {
            ioctl(volume, EXT4CTL_BEGIN_WRITE, &request, sizeof(request), 0, L"Start native ext4 journal session");
            started = true;
        }
        row = boundVolume(volume);
        if (row.ReadOnly) throw Error{L"The driver did not enable native writes."};
    } catch (...) {
        DWORD used = 0;
        if (started && !DeviceIoControl(volume, FSCTL_DISMOUNT_VOLUME, nullptr, 0, nullptr, 0, &used, nullptr))
            print(L"Failed to dismount the new write session after activation failed.\n", STD_ERROR_HANDLE);
        DeviceIoControl(volume, FSCTL_UNLOCK_VOLUME, nullptr, 0, nullptr, 0, &used, nullptr);
        throw;
    }
    if (!keepLocked) ioctl(volume, FSCTL_UNLOCK_VOLUME, nullptr, 0, 0, L"Unlock ext4 volume after enabling writes");
    return row;
}

struct WriteMountLock {
    HANDLE volume;
    bool held = false;
    bool started = false;
    ~WriteMountLock() {
        if (!held) return;
        DWORD used = 0;
        if (started && !DeviceIoControl(volume, FSCTL_DISMOUNT_VOLUME, nullptr, 0, nullptr, 0, &used, nullptr))
            print(L"Failed to dismount the new write session after mount setup failed.\n", STD_ERROR_HANDLE);
        DeviceIoControl(volume, FSCTL_UNLOCK_VOLUME, nullptr, 0, nullptr, 0, &used, nullptr);
    }
    void release() {
        if (!held) return;
        ioctl(volume, FSCTL_UNLOCK_VOLUME, nullptr, 0, 0, L"Unlock registered ext4 volume");
        held = false;
    }
};

int mountCommand(const std::vector<std::wstring>& args) {
    bool add = args[0] == L"mount";
    if (!add && args.size() != 2) { print(usage, STD_ERROR_HANDLE); return 2; }
    MountOptions options = add ? parseMountOptions(args) : MountOptions{};
    const bool permanent = options.permanent;
    wchar_t letter = parseLetter(add ? args[4] : args[1]);
    std::wstring dos = std::wstring(1, letter) + L":", link = L"\\DosDevices\\" + dos;
    GUID selected{};
    if (add) selected = parseGuid(args[2]);
    auto driver = control(true);
    unsigned skipped = 0;
    EXT4_WRITE_REQUEST request{};
    request.PartitionId = selected;
    if (options.writable) {
        wchar_t occupied[512];
        if (QueryDosDeviceW(dos.c_str(), occupied, _countof(occupied)) || GetLastError() != ERROR_FILE_NOT_FOUND)
            throw Error{L"Unmount the selected drive letter before requesting read/write access."};
        selectPartition(discover(skipped), selected);
        requestWrites(driver.value, request);
    }
    try {
        auto h = add ? openPartition(selectPartition(discover(skipped), selected), permanent && !options.writable ? GENERIC_READ : GENERIC_READ | GENERIC_WRITE) :
                       openDevice(L"\\\\.\\" + dos, GENERIC_READ | GENERIC_WRITE);
        auto row = boundVolume(h.value);
        WriteMountLock writeLock{h.value};
        const GUID actual = boundPartition(h.value);
        if (add && actual != selected) throw Error{L"The partition changed during discovery. Retry the mount."};
        if (options.writable) {
            memcpy(request.ExpectedUuid, row.Uuid, sizeof(request.ExpectedUuid));
            writeLock.started = !!row.ReadOnly;
            row = beginWrites(h.value, request, row, true);
            writeLock.held = true;
        } else if (add && !row.ReadOnly) {
            throw Error{L"The volume is already writable. Unmount it before requesting a read-only mount."};
        }
        ULONG desired = add ? letter : 0;
        bool temporaryLetterChanged = false;
        if (add && !permanent) {
            if (row.TemporaryLetter != desired) {
                wchar_t name[512];
                if (QueryDosDeviceW(dos.c_str(), name, _countof(name)) || GetLastError() != ERROR_FILE_NOT_FOUND)
                    throw Error{L"The drive letter is already assigned."};
            }
            ioctl(h.value, EXT4CTL_TEMP_LETTER, &desired, sizeof(desired), 0, L"Create temporary global drive letter");
            temporaryLetterChanged = row.TemporaryLetter != desired;
        } else {
            auto mgr = openDevice(MOUNTMGR_DOS_DEVICE_NAME, GENERIC_READ | GENERIC_WRITE);
            auto points = readPoints(mgr.value);
            if (!add && row.TemporaryLetter == static_cast<ULONG>(letter)) {
                ioctl(h.value, FSCTL_LOCK_VOLUME, nullptr, 0, 0, L"Lock ext4 volume. Close open files");
                if (!FlushFileBuffers(h.value)) fail(L"Flush ext4 volume");
                ioctl(h.value, EXT4CTL_TEMP_LETTER, &desired, sizeof(desired), 0, L"Remove temporary drive letter");
                ioctl(h.value, FSCTL_DISMOUNT_VOLUME, nullptr, 0, 0, L"Dismount ext4 volume");
                temporaryLetterChanged = true;
            } else {
                auto target = identity(h.value);
                auto findLetter = [&]() { return std::find_if(points.begin(), points.end(),
                    [&](const auto& p) { return sameName(p.name, link); }); };
                auto existing = findLetter();
                if (existing != points.end() && (existing->id != target.id || !sameName(existing->device, target.device)))
                    throw Error{L"Mount Manager has already assigned this letter to another volume."};
                if (add) {
                    bool created = false;
                    bool removed = false;
                    Point previous{};
                    if (row.TemporaryLetter == static_cast<ULONG>(letter))
                        throw Error{L"Unmount the temporary letter before making it permanent."};
                    if (existing == points.end()) {
                        wchar_t occupied[512];
                        if (QueryDosDeviceW(dos.c_str(), occupied, _countof(occupied)) || GetLastError() != ERROR_FILE_NOT_FOUND)
                            throw Error{L"The drive letter is already assigned."};
                        announce(mgr.value, target, points);
                        points = readPoints(mgr.value);
                        existing = findLetter();
                        if (existing != points.end() && (existing->id != target.id || !sameName(existing->device, target.device)))
                            throw Error{L"The drive letter was assigned during volume arrival."};
                    }
                    try {
                        if (existing == points.end()) {
                            // Arrival can immediately give this volume a different letter.
                            // Mount Manager permits one persistent letter per volume.
                            for (const auto& p : points) {
                                if (p.id == target.id && sameName(p.device, target.device) && driveName(p.name)) {
                                    if (!previous.name.empty()) throw Error{L"Volume has multiple registered drive letters."};
                                    previous = p;
                                }
                            }
                            if (!previous.name.empty()) {
                                deletePoint(mgr.value, previous);
                                removed = true;
                            }
                            createPoint(mgr.value, link, target);
                            created = true;
                        }
                        points = readPoints(mgr.value);
                        existing = findLetter();
                        if (existing == points.end() || existing->id != target.id || !sameName(existing->device, target.device))
                            throw Error{L"Mount Manager did not confirm the requested drive letter."};
                        enroll(actual, row.Uuid, true, options.writable);
                    } catch (const Error& error) {
                        try {
                            if (created) deletePoint(mgr.value, {link, target.device, target.id});
                            if (removed) createPoint(mgr.value, previous.name, target);
                        } catch (const Error& rollback) {
                            throw Error{error.message + L" Could not restore the previous mount points. " + rollback.message};
                        }
                        throw;
                    }
                } else {
                    if (existing == points.end()) throw Error{L"This letter is not managed by ext4ctl or Mount Manager."};
                    ioctl(h.value, FSCTL_LOCK_VOLUME, nullptr, 0, 0, L"Lock ext4 volume. Close open files");
                    if (!FlushFileBuffers(h.value)) fail(L"Flush ext4 volume");
                    deletePoint(mgr.value, *existing);
                    points = readPoints(mgr.value);
                    if (std::none_of(points.begin(), points.end(), [&](const auto& p) {return p.id == target.id && driveName(p.name);}))
                        enroll(actual, row.Uuid, false);
                    ioctl(h.value, FSCTL_DISMOUNT_VOLUME, nullptr, 0, 0, L"Dismount ext4 volume");
                }
            }
        }
        writeLock.release();
        ext4shell::temporaryLetterChanged(add, letter, temporaryLetterChanged);
        print(add ? L"Mounted " + formatUuid(row.Uuid) + L" on " + dos + (permanent ? L" (permanent)" : L" (temporary)") +
                    (row.ReadOnly ? L", read-only.\n" : L", read/write.\n") : L"Unmounted " + dos + L".\n");
        return 0;
    } catch (const Error&) {
        if (options.writable) printWriteDiagnostic(driver.value);
        throw;
    }
}

HANDLE serviceStop, serviceScan;
SERVICE_STATUS_HANDLE serviceHandle;
void serviceState(DWORD state, DWORD error = NO_ERROR) {
    SERVICE_STATUS status{};
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS; status.dwCurrentState = state;
    status.dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    status.dwWin32ExitCode = error;
    SetServiceStatus(serviceHandle, &status);
}

void reportServiceError(const std::wstring& message) {
    HANDLE log = RegisterEventSourceW(nullptr, L"Ext4Mount");
    if (!log) return;
    auto item = message.c_str();
    ReportEventW(log, EVENTLOG_WARNING_TYPE, 0, 1, nullptr, 1, 0, &item, nullptr);
    DeregisterEventSource(log);
}

bool awaitingStorage(DWORD code) {
    return code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND || code == ERROR_NOT_READY ||
           code == ERROR_DEV_NOT_EXIST || code == ERROR_DEVICE_NOT_CONNECTED || code == ERROR_BUSY ||
           code == ERROR_SHARING_VIOLATION || code == ERROR_RETRY;
}

bool restoreArrivals() {
    Key key;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, enrollmentKey, 0, KEY_QUERY_VALUE, &key.value);
    if (rc == ERROR_FILE_NOT_FOUND) return false;
    if (rc != ERROR_SUCCESS) fail(L"Read registered ext4 identities", rc);
    unsigned skipped;
    auto parts = discover(skipped);
    bool pending = false;
    for (DWORD i = 0;; ++i) {
        wchar_t name[64]{}; DWORD chars = _countof(name), bytes = sizeof(Enrollment), type = 0;
        BYTE stored[sizeof(Enrollment)]{};
        Enrollment expected{};
        rc = RegEnumValueW(key.value, i, name, &chars, nullptr, &type, stored, &bytes);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc == ERROR_MORE_DATA) continue;
        if (rc != ERROR_SUCCESS) fail(L"Enumerate registered ext4 identities", rc);
        if (type != REG_BINARY || !decodeEnrollment(stored, bytes, expected)) continue;
        try {
            GUID id = parseGuid(name);
            if (std::none_of(parts.begin(), parts.end(), [&](const auto& p) {return p.gpt && p.id == id;})) continue;
            const bool writable = !!(expected.flags & writableEnrollment);
            auto driver = control(writable);
            EXT4_WRITE_REQUEST request{};
            request.PartitionId = id;
            memcpy(request.ExpectedUuid, expected.uuid, sizeof(request.ExpectedUuid));
            if (writable) requestWrites(driver.value, request);
            auto h = openPartition(selectPartition(parts, id), writable ? GENERIC_READ | GENERIC_WRITE : GENERIC_READ);
            auto row = boundVolume(h.value);
            WriteMountLock writeLock{h.value};
            if (boundPartition(h.value) != id || memcmp(row.Uuid, expected.uuid, sizeof(expected.uuid)))
                throw Error{L"Enrolled partition has a different filesystem identity."};
            if (writable && row.ReadOnly) {
                row = beginWrites(h.value, request, row, true);
                writeLock.held = writeLock.started = true;
            }
            else if (!writable && !row.ReadOnly) throw Error{L"Enrolled read-only volume is already writable."};
            auto mgr = openDevice(MOUNTMGR_DOS_DEVICE_NAME, GENERIC_READ | GENERIC_WRITE);
            announce(mgr.value, identity(h.value), readPoints(mgr.value));
            writeLock.release();
        } catch (const Error& e) {
            if (awaitingStorage(e.code)) pending = true;
            else reportServiceError(std::wstring(name) + L" " + e.message);
        }
    }
    return pending;
}

DWORD WINAPI serviceControl(DWORD ctl, DWORD, LPVOID, LPVOID) {
    if (ctl == SERVICE_CONTROL_STOP || ctl == SERVICE_CONTROL_SHUTDOWN) SetEvent(serviceStop);
    return NO_ERROR;
}
DWORD CALLBACK diskArrival(HCMNOTIFICATION, PVOID, CM_NOTIFY_ACTION action, PCM_NOTIFY_EVENT_DATA, DWORD) {
    if (action == CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL) SetEvent(serviceScan);
    return ERROR_SUCCESS;
}
void WINAPI serviceMain(DWORD, LPWSTR*) {
    serviceHandle = RegisterServiceCtrlHandlerExW(L"Ext4Mount", serviceControl, nullptr);
    if (!serviceHandle) return;
    Handle stop(CreateEventW(nullptr, TRUE, FALSE, nullptr)), scan(CreateEventW(nullptr, FALSE, TRUE, nullptr));
    serviceStop = stop.value; serviceScan = scan.value;
    if (!serviceStop || !serviceScan) { serviceState(SERVICE_STOPPED, GetLastError()); return; }
    CM_NOTIFY_FILTER filter{}; filter.cbSize = sizeof(filter);
    filter.FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE;
    const GUID interfaces[]{GUID_DEVINTERFACE_DISK, GUID_DEVINTERFACE_PARTITION, GUID_DEVINTERFACE_VOLUME};
    HCMNOTIFICATION registrations[_countof(interfaces)]{};
    for (size_t i = 0; i < _countof(interfaces); ++i) {
        filter.u.DeviceInterface.ClassGuid = interfaces[i];
        if (CM_Register_Notification(&filter, nullptr, diskArrival, &registrations[i]) != CR_SUCCESS) {
            for (size_t j = 0; j < i; ++j) CM_Unregister_Notification(registrations[j]);
            serviceState(SERVICE_STOPPED, ERROR_SERVICE_DEPENDENCY_FAIL); return;
        }
    }
    serviceState(SERVICE_RUNNING);
    HANDLE events[]{serviceStop, serviceScan};
    DWORD delay = INFINITE;
    for (;;) {
        DWORD wait = WaitForMultipleObjects(2, events, FALSE, delay);
        if (wait == WAIT_OBJECT_0 || wait == WAIT_FAILED) break;
        bool pending = false;
        try { pending = restoreArrivals(); } catch (const Error& e) { reportServiceError(e.message); }
          catch (const std::exception&) { reportServiceError(L"Volume discovery ran out of resources."); }
        // A SCSI disk can expose its GPT while its partition is still offline.
        // Retry only while an enrolled partition is present and not yet openable.
        if (!pending) delay = INFINITE;
        else if (wait != WAIT_TIMEOUT) delay = 2000;
        else delay = (std::min)(delay * 2, 30000UL);
    }
    for (auto registration : registrations) CM_Unregister_Notification(registration);
    serviceState(SERVICE_STOPPED);
}
int runMountService() {
    wchar_t name[] = L"Ext4Mount";
    SERVICE_TABLE_ENTRYW services[] = {{name, serviceMain}, {nullptr, nullptr}};
    if (!StartServiceCtrlDispatcherW(services)) {
        DWORD error = GetLastError();
        if (error == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) { print(usage); return 0; }
        fail(L"Connect to the Windows service controller", error);
    }
    return 0;
}
