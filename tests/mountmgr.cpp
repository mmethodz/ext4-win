// SPDX-License-Identifier: GPL-2.0-only
// Exercise the real read-only Mount Manager query without creating a mount point.
#define wmain Ext4CliMain
#include "../tools/ext4ctl.cpp"
#undef wmain
int wmain() {
    try {
        auto normal = parseMountOptions({L"mount", L"--partition-id", L"id", L"--letter", L"R"});
        if (normal.writable || normal.permanent) throw Error{L"Default mount options changed."};
        for (auto options : {
                std::vector<std::wstring>{L"mount", L"--partition-id", L"id", L"--letter", L"R", L"--permanent", L"--read-write"},
                std::vector<std::wstring>{L"mount", L"--partition-id", L"id", L"--letter", L"R", L"--read-write", L"--permanent"}}) {
            auto parsed = parseMountOptions(options);
            if (!parsed.writable || !parsed.permanent) throw Error{L"Writable persistent mount options failed."};
        }
        try { parseMountOptions({L"mount", L"--partition-id", L"id", L"--letter", L"R", L"--read-write", L"--read-write"}); return 1; }
        catch (const Error&) {}
        BYTE legacy[16]{}; Enrollment decoded{};
        if (!decodeEnrollment(legacy, sizeof(legacy), decoded) || decoded.flags)
            throw Error{L"Legacy enrollment no longer defaults to read-only."};
        Enrollment writable{}; writable.flags = writableEnrollment; writable.uuid[0] = 45;
        if (!decodeEnrollment(reinterpret_cast<const BYTE*>(&writable), sizeof(writable), decoded) ||
            decoded.flags != writableEnrollment || decoded.uuid[0] != 45)
            throw Error{L"Writable enrollment decoding failed."};
        writable.flags = 2;
        if (decodeEnrollment(reinterpret_cast<const BYTE*>(&writable), sizeof(writable), decoded) ||
            decodeEnrollment(legacy, 15, decoded)) throw Error{L"Invalid enrollment accepted."};
        wchar_t systemDir[MAX_PATH]{}, actual[4096]{};
        if (!GetSystemDirectoryW(systemDir, _countof(systemDir))) fail(L"Get system directory");
        std::wstring letter(systemDir, 2);
        if (!QueryDosDeviceW(letter.c_str(), actual, _countof(actual))) fail(L"Query system drive");
        auto manager = openDevice(MOUNTMGR_DOS_DEVICE_NAME, 0);
        auto points = readPoints(manager.value);
        auto point = std::find_if(points.begin(), points.end(), [&](const auto& p) {
            return sameName(p.name, L"\\DosDevices\\" + letter) && sameName(p.device, actual) && !p.id.empty();
        });
        if (point == points.end() || !driveName(point->name)) throw Error{L"System drive identity did not match."};
        // An already registered identity is a read-only no-op, even with no write-capable handle.
        announce(INVALID_HANDLE_VALUE, {point->device, point->id}, points);
        auto id = parseGuid(L"f2eaaa35-29a6-42c6-a280-a6acabc733db");
        Partition p{18, 3, id, true};
        if (selectPartition({p}, id).disk != 18) throw Error{L"Partition identity lookup failed."};
        p.disk = 2;
        if (selectPartition({p}, id).disk != 2) throw Error{L"Disk renumbering failed."};
        try { selectPartition({p, p}, id); return 1; } catch (const Error&) {}
        try { announce(INVALID_HANDLE_VALUE, {L"\\Device\\ext4-duplicate", point->id}, points);
              return 1; } catch (const Error&) {}
        print(L"Mount Manager returned the system letter, device name and stable ID. Disk renumbering and clone checks passed.\n");
        return 0;
    } catch (const Error& e) { print(e.message + L"\n", STD_ERROR_HANDLE); return 1; }
}
