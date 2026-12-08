// SPDX-License-Identifier: GPL-2.0-only
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <sddl.h>
#include <setupapi.h>
#include <initguid.h>
#include <ntddstor.h>
#include <winternl.h>
#include <mountdev.h>
#include <objbase.h>
#include <cfgmgr32.h>
#include "shell_notify.h"
#include <array>
#include "ext4ctl.h"
#include <algorithm>
#include <cstdio>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <limits>
#include <cwctype>
#include <map>
#include "ext4format.h"
#include "format_barrier.h"

namespace {
const wchar_t usage[] =
    L"ext4ctl users map ACCOUNT --uid N --gid N\n"
    L"ext4ctl users unmap ACCOUNT\n"
    L"ext4ctl users list\n"
    L"ext4ctl volumes list\n"
    L"ext4ctl mount --partition-id GUID --letter L [--permanent] [--read-write]\n"
    L"ext4ctl unmount L:\n"
    L"ext4ctl format --partition-id GUID [--label NAME] --dry-run\n"
    L"ext4ctl format --partition-id GUID --confirm-partition GUID [--label NAME]\n"
    L"ext4ctl format --image PATH --size BYTES[K|M|G|T] [--label NAME] [--dry-run]\n"
    L"  Existing images require --overwrite-image; --size cannot resize them.\n"
    L"  Format options: --root-uid N --root-gid N; image geometry:\n"
    L"  --logical-sector N --physical-sector N (defaults 512 and 4096).\n"
    L"  Find GPT GUIDs in PowerShell: Get-Partition -DiskNumber N |\n"
    L"    Select PartitionNumber,Guid,Size,GptType\n";

struct Error { std::wstring message; DWORD code = ERROR_SUCCESS; };
void fail(const std::wstring& operation, DWORD code = GetLastError()) {
    wchar_t buffer[512]{};
    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code,
                   0, buffer, _countof(buffer), nullptr);
    throw Error{operation + L" (" + std::to_wstring(code) + L") " + buffer, code};
}

void print(const std::wstring& message, DWORD stream = STD_OUTPUT_HANDLE) {
    HANDLE out = GetStdHandle(stream);
    DWORD mode, used;
    if (GetConsoleMode(out, &mode)) {
        WriteConsoleW(out, message.data(), static_cast<DWORD>(message.size()), &used, nullptr);
    } else {
        int size = WideCharToMultiByte(CP_UTF8, 0, message.c_str(), -1, nullptr, 0, nullptr, nullptr);
        std::string utf8(size, '\0');
        WideCharToMultiByte(CP_UTF8, 0, message.c_str(), -1, utf8.data(), size, nullptr, nullptr);
        if (size > 1) WriteFile(out, utf8.data(), size - 1, &used, nullptr);
    }
}

struct Handle {
    HANDLE value;
    explicit Handle(HANDLE h) : value(h) {}
    Handle(Handle&& other) noexcept : value(other.value) { other.value = INVALID_HANDLE_VALUE; }
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
};

struct Devices {
    HDEVINFO value;
    ~Devices() { if (value != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(value); }
};

std::wstring sidText(PSID sid) {
    LPWSTR text;
    if (!ConvertSidToStringSidW(sid, &text)) fail(L"Format account SID");
    std::wstring result(text);
    LocalFree(text);
    return result;
}

std::wstring accountName(PSID sid) {
    DWORD nameSize = 0, domainSize = 0;
    SID_NAME_USE type;
    LookupAccountSidW(nullptr, sid, nullptr, &nameSize, nullptr, &domainSize, &type);
    if (!nameSize) return sidText(sid);
    std::vector<wchar_t> name(nameSize), domain(domainSize + 1);
    if (!LookupAccountSidW(nullptr, sid, name.data(), &nameSize, domain.data(), &domainSize, &type))
        return sidText(sid);
    return (domainSize ? std::wstring(domain.data()) + L"\\" : L"") + name.data();
}

EXT4_USER_MAP resolveUser(const std::wstring& account, bool allowSid) {
    EXT4_USER_MAP row{};
    if (allowSid && account.rfind(L"S-1-", 0) == 0) {
        PSID sid;
        if (!ConvertStringSidToSidW(account.c_str(), &sid)) fail(L"Read SID");
        row.SidBytes = GetLengthSid(sid);
        BOOL copied = CopySid(sizeof(row.Sid), row.Sid, sid);
        LocalFree(sid);
        if (!copied) fail(L"Copy SID");
        return row;
    }
    SID_NAME_USE type;
    DWORD domainSize = 0;
    LookupAccountNameW(nullptr, account.c_str(), nullptr, &row.SidBytes, nullptr, &domainSize, &type);
    if (!row.SidBytes || row.SidBytes > sizeof(row.Sid)) fail(L"Resolve Windows account " + account);
    std::vector<wchar_t> domain(domainSize + 1);
    if (!LookupAccountNameW(nullptr, account.c_str(), row.Sid, &row.SidBytes,
                            domain.data(), &domainSize, &type)) fail(L"Resolve Windows account " + account);
    if (type != SidTypeUser) throw Error{L"Specify an individual Windows user account."};
    return row;
}

ULONG parseId(const std::wstring& value, bool uid) {
    if (value.empty()) throw Error{L"Enter a decimal UID and GID."};
    ULONG n = 0;
    for (wchar_t c : value) {
        if (c < L'0' || c > L'9' || n > (EXT4CTL_NO_ID - 1u - (c - L'0')) / 10u)
            throw Error{L"UIDs and GIDs must be decimal integers up to 4294967294."};
        n = n * 10u + (c - L'0');
    }
    if (uid && n == 0) throw Error{L"UID 0 is reserved for the elevated administrator and SYSTEM roles."};
    return n;
}

Handle control(bool write, bool optional = false) {
    Handle h(CreateFileW(L"\\\\.\\Ext2Fsd", GENERIC_READ | (write ? GENERIC_WRITE : 0),
                         FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr));
    if (h.value == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        if (!optional || (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND)) {
            if (error == ERROR_ACCESS_DENIED) throw Error{L"Open an elevated shell to access the ext4 driver."};
            fail(L"Open ext4 driver. Install and start Ext2Fsd", error);
        }
    }
    HANDLE raw = h.value;
    h.value = INVALID_HANDLE_VALUE;
    return Handle(raw);
}

template<typename Row> std::vector<Row> listRows(HANDLE driver, DWORD code) {
    std::vector<Row> rows(16);
    for (;;) {
        DWORD bytes = 0;
        if (DeviceIoControl(driver, code, nullptr, 0, rows.data(),
                            static_cast<DWORD>(rows.size() * sizeof(Row)), &bytes, nullptr)) {
            if (bytes % sizeof(Row) || bytes > rows.size() * sizeof(Row)) throw Error{L"Invalid driver response."};
            rows.resize(bytes / sizeof(Row));
            return rows;
        }
        DWORD error = GetLastError();
        if (error != ERROR_INSUFFICIENT_BUFFER && error != ERROR_MORE_DATA) fail(L"List driver records", error);
        if (rows.size() >= 65536) throw Error{L"Driver record list exceeds the supported response size."};
        rows.resize(rows.size() * 2);
    }
}

std::wstring formatUuid(const UCHAR (&id)[16]) {
    std::wostringstream out;
    out << std::hex << std::setfill(L'0');
    for (size_t i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) out << L'-';
        out << std::setw(2) << static_cast<unsigned>(id[i]);
    }
    return out.str();
}

// Windows exposes the partition table through disk interfaces even without a drive letter.
// The Linux data GUID and MBR type are hints. They do not identify the filesystem.
const GUID linuxData = {0x0fc63daf,0x8483,0x4772,{0x8e,0x79,0x3d,0x69,0xd8,0x47,0x7d,0xe4}};

struct Partition { DWORD disk, number; GUID id; bool gpt; };
std::wstring guidText(const GUID& guid) {
    wchar_t result[40]{};
    StringFromGUID2(guid, result, _countof(result));
    return result;
}

std::vector<Partition> discover(unsigned& inaccessible, bool allGpt = false) {
    std::vector<Partition> parts;
    Devices devices{SetupDiGetClassDevsW(&GUID_DEVINTERFACE_DISK, nullptr, nullptr,
                                         DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)};
    if (devices.value == INVALID_HANDLE_VALUE) fail(L"Enumerate disk interfaces");
    inaccessible = 0;
    for (DWORD i = 0;; ++i) {
        SP_DEVICE_INTERFACE_DATA iface{};
        iface.cbSize = sizeof(iface);
        if (!SetupDiEnumDeviceInterfaces(devices.value, nullptr, &GUID_DEVINTERFACE_DISK, i, &iface)) {
            if (GetLastError() == ERROR_NO_MORE_ITEMS) break;
            fail(L"Enumerate disk");
        }
        DWORD bytes = 0;
        SetupDiGetDeviceInterfaceDetailW(devices.value, &iface, nullptr, 0, &bytes, nullptr);
        if (!bytes) fail(L"Read disk interface length");
        std::vector<BYTE> path(bytes);
        auto detail = reinterpret_cast<SP_DEVICE_INTERFACE_DETAIL_DATA_W*>(path.data());
        detail->cbSize = sizeof(*detail);
        if (!SetupDiGetDeviceInterfaceDetailW(devices.value, &iface, detail, bytes, nullptr, nullptr))
            fail(L"Read disk interface path");
        Handle disk(CreateFileW(detail->DevicePath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                OPEN_EXISTING, 0, nullptr));
        STORAGE_DEVICE_NUMBER number{};
        if (disk.value == INVALID_HANDLE_VALUE ||
            !DeviceIoControl(disk.value, IOCTL_STORAGE_GET_DEVICE_NUMBER, nullptr, 0, &number,
                             sizeof(number), &bytes, nullptr)) { ++inaccessible; continue; }
        std::vector<BYTE> layout(4096);
        while (!DeviceIoControl(disk.value, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, nullptr, 0,
                                layout.data(), static_cast<DWORD>(layout.size()), &bytes, nullptr)) {
            DWORD error = GetLastError();
            if ((error == ERROR_INSUFFICIENT_BUFFER || error == ERROR_MORE_DATA) && layout.size() < 4*1024*1024) {
                layout.resize(layout.size() * 2);
                continue;
            }
            if (error != ERROR_NOT_READY && error != ERROR_NO_MEDIA_IN_DRIVE) ++inaccessible;
            bytes = 0;
            break;
        }
        const size_t header = offsetof(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry);
        if (bytes < header) continue;
        auto info = reinterpret_cast<const DRIVE_LAYOUT_INFORMATION_EX*>(layout.data());
        if (info->PartitionCount > (bytes - header) / sizeof(PARTITION_INFORMATION_EX))
            throw Error{L"Windows returned an incomplete partition table."};
        for (DWORD j = 0; j < info->PartitionCount; ++j) {
            const auto& p = info->PartitionEntry[j];
            bool linuxType = (p.PartitionStyle == PARTITION_STYLE_GPT && p.Gpt.PartitionType == linuxData) ||
                             (p.PartitionStyle == PARTITION_STYLE_MBR && p.Mbr.PartitionType == 0x83);
            if ((!linuxType && !(allGpt && p.PartitionStyle == PARTITION_STYLE_GPT)) || !p.PartitionNumber) continue;
            bool gpt = p.PartitionStyle == PARTITION_STYLE_GPT;
            parts.push_back({number.DeviceNumber, p.PartitionNumber, gpt ? p.Gpt.PartitionId : GUID{}, gpt});
        }
    }
    return parts;
}

#include "mountpoints.inc"
#include "format.inc"

void volumes() {
    std::vector<EXT4_VOLUME_ROW> mounted;
    auto driver = control(false, true);
    if (driver.value != INVALID_HANDLE_VALUE) mounted = listRows<EXT4_VOLUME_ROW>(driver.value, EXT4CTL_LIST_VOLUMES);
    else print(L"Driver offline. Showing partition-table candidates.\n");
    unsigned skipped;
    auto parts = discover(skipped);
    std::vector<Point> points;
    if (!mounted.empty()) {
        auto manager = openDevice(MOUNTMGR_DOS_DEVICE_NAME, 0);
        points = readPoints(manager.value);
    }
    print(L"DISK\tPARTITION\tSTATUS\n");
    for (const auto& row : mounted) {
        if (row.Signature != EXT4CTL_VOLUME_SIGNATURE) throw Error{L"Incompatible native volume record."};
        auto p = std::find_if(parts.begin(), parts.end(), [&](const auto& candidate) {
            return candidate.disk == row.DiskNumber && candidate.number == row.PartitionNumber;
        });
        std::wstring details;
        if (row.TemporaryLetter) details += L"  " + std::wstring(1, static_cast<wchar_t>(row.TemporaryLetter)) + L": (temporary)";
        if (p != parts.end()) {
            if (p->gpt) details += L"  GPT " + guidText(p->id);
            try {
                auto volume = openPartition(*p);
                auto target = identity(volume.value);
                for (const auto& point : points) {
                    if (point.id == target.id && sameName(point.device, target.device) && driveName(point.name))
                        details += L"  " + point.name.substr(12) + L" (Mount Manager)";
                }
            } catch (const Error& e) { print(e.message + L"\n", STD_ERROR_HANDLE); }
        }
        print((row.DiskNumber == MAXDWORD ? L"?" : std::to_wstring(row.DiskNumber)) +
              L"\t" + std::to_wstring(row.PartitionNumber) + L"\tmounted " +
              (row.ReadOnly ? L"ro " : L"rw ") + std::to_wstring(row.BlockBytes) + L" B  " +
              formatUuid(row.Uuid) + details + L"\n");
    }
    for (const auto& p : parts) {
        bool active = std::any_of(mounted.begin(), mounted.end(), [&](const auto& v) {
            return v.DiskNumber == p.disk && v.PartitionNumber == p.number;
        });
        if (active) continue;
        print(std::to_wstring(p.disk) + L"\t" + std::to_wstring(p.number) +
              L"\tLinux data partition (filesystem unverified) " +
              (p.gpt ? guidText(p.id) : L"MBR") + L"\n");
    }
    if (skipped) print(L"Partition metadata unavailable for " + std::to_wstring(skipped) + L" disk(s).\n",
                       STD_ERROR_HANDLE);
}
}

int wmain(int argc, wchar_t** argv) {
    try {
        std::vector<std::wstring> args(argv + 1, argv + argc);
        if (args.empty() || args == std::vector<std::wstring>{L"--service"}) return runMountService();
        if (args == std::vector<std::wstring>{L"--help"}) { print(usage); return 0; }
        if (args[0] == L"mount" || args[0] == L"unmount") return mountCommand(args);
        if (args[0] == L"format") return formatCommand(args);
        if (args == std::vector<std::wstring>{L"volumes", L"list"}) { volumes(); return 0; }
        if (args == std::vector<std::wstring>{L"users", L"list"}) {
            auto driver = control(false);
            auto users = listRows<EXT4_USER_MAP>(driver.value, EXT4CTL_LIST_USERS);
            print(L"ACCOUNT\tUID\tGID\tSID\n");
            for (auto& user : users) {
                if (user.SidBytes < 8 || user.SidBytes > sizeof(user.Sid) ||
                    user.SidBytes != 8u + 4u * user.Sid[1] || !IsValidSid(user.Sid))
                    throw Error{L"Driver returned an invalid account record."};
                print(accountName(user.Sid) + L"\t" + std::to_wstring(user.Ids.Uid) + L"\t" +
                      std::to_wstring(user.Ids.Gid) + L"\t" + sidText(user.Sid) + L"\n");
            }
            return 0;
        }
        bool remove = args.size() == 3 && args[0] == L"users" && args[1] == L"unmap";
        bool map = args.size() == 7 && args[0] == L"users" && args[1] == L"map";
        if (!remove && !map) { print(usage, STD_ERROR_HANDLE); return 2; }
        EXT4_IDS ids{};
        if (map) {
            if (args[3] == L"--gid" && args[5] == L"--uid") {
                std::swap(args[3], args[5]); std::swap(args[4], args[6]);
            }
            if (args[3] != L"--uid" || args[5] != L"--gid") { print(usage, STD_ERROR_HANDLE); return 2; }
            ids = {parseId(args[4], true), parseId(args[6], false)};
        }
        auto row = resolveUser(args[2], remove);
        row.Ids = ids;
        auto driver = control(true);
        DWORD bytes;
        if (!DeviceIoControl(driver.value, remove ? EXT4CTL_REMOVE_USER : EXT4CTL_SET_USER,
                             &row, sizeof(row), nullptr, 0, &bytes, nullptr)) fail(L"Update account mapping");
        print(remove ? L"Removed mapping.\n" : L"Mapped " + accountName(row.Sid) + L" to UID " +
              std::to_wstring(ids.Uid) + L", GID " + std::to_wstring(ids.Gid) + L".\n");
        return 0;
    } catch (const Error& e) { print(e.message + L"\n", STD_ERROR_HANDLE); return 1; }
      catch (const std::exception&) { print(L"Unable to allocate command resources.\n", STD_ERROR_HANDLE); return 1; }
}
