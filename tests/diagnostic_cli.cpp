// SPDX-License-Identifier: GPL-2.0-only
// Pure diagnostic rendering: no driver, device, registry or mount operations.
#define wmain Ext4CliMain
#include "../tools/ext4ctl.cpp"
#undef wmain

static_assert(sizeof(EXT4_WRITE_DIAGNOSTIC) == 72, "Control ABI size changed");
static_assert(offsetof(EXT4_WRITE_DIAGNOSTIC, Reserved) == 28, "Legacy reason slot moved");
static_assert(offsetof(EXT4_WRITE_DIAGNOSTIC, ByteOffset) == 32, "Control ABI offsets changed");

int wmain() {
    try {
        EXT4_WRITE_DIAGNOSTIC row{};
        row.Version = 1; row.Phase = EXT4_DIAG_ATOMIC_GEOMETRY; row.Status = static_cast<LONG>(0xc00000bbu);
        row.BlockBytes = 4096; row.SectorBytes = 512; row.TransferBytes = 512;
        row.PartitionOffset = 1048576; row.PartitionBytes = 67108864;
        row.Reserved = EXT4_DIAG_REASON_CHECKSUM_ATOMIC_TOO_SMALL;
        auto known = formatWriteDiagnostic(row);
        for (auto wanted : {L"512-byte power-fail atomic write unit", L"1024-byte atomic write",
                            L"before starting a journal write session", L"did not assign the requested drive letter"})
            if (known.find(wanted) == std::wstring::npos) throw Error{L"Missing precise guard explanation."};
        if (known.find(L"Transfer offset=") != std::wstring::npos) throw Error{L"Geometry diagnostic implies a transfer."};
        for (ULONG reason : {EXT4_DIAG_REASON_NONE, 999u}) {
            row.Reserved = reason;
            auto text = formatWriteDiagnostic(row);
            if (text.find(L"checksummed ext4") != std::wstring::npos || text.find(L"failed activation") != std::wstring::npos ||
                text.find(L"Transfer offset=") != std::wstring::npos)
                throw Error{L"Legacy or unknown geometry reason was overinterpreted."};
        }
        row.Reserved = EXT4_DIAG_REASON_CHECKSUM_ATOMIC_TOO_SMALL;
        for (auto status : {static_cast<LONG>(0xc0000182u), static_cast<LONG>(0xc0000185u)}) {
            row.Status = status;
            if (formatWriteDiagnostic(row).find(L"checksummed ext4") != std::wstring::npos)
                throw Error{L"Other admission status was mistaken for the checksum guard."};
        }
        row.Status = static_cast<LONG>(0xc00000bbu); row.TransferBytes = 0;
        if (formatWriteDiagnostic(row).find(L"checksummed ext4") != std::wstring::npos)
            throw Error{L"Missing geometry was interpreted as a known unit."};
        row.TransferBytes = 1024;
        if (formatWriteDiagnostic(row).find(L"checksummed ext4") != std::wstring::npos)
            throw Error{L"A sufficient unit was described as too small."};
        row.TransferBytes = 4096;
        for (ULONG phase : {EXT4_DIAG_ATOMIC_READ, EXT4_DIAG_ATOMIC_WRITE}) {
            row.Phase = phase;
            auto text = formatWriteDiagnostic(row);
            if (text.find(L"Transfer offset=0, bytes=4096") == std::wstring::npos ||
                text.find(L"failed activation") != std::wstring::npos)
                throw Error{L"Actual I/O diagnostic changed or was misclassified."};
        }
        row.Phase = EXT4_DIAG_MOUNT_GEOMETRY;
        if (formatWriteDiagnostic(row).find(L"Transfer offset=") != std::wstring::npos)
            throw Error{L"Mount geometry diagnostic implies a transfer."};
        print(L"Fixed 72-byte ABI and 10 diagnostic rendering/selection checks passed without device or host-state operations.\n");
        return 0;
    } catch (const Error& error) { print(error.message + L"\n", STD_ERROR_HANDLE); return 1; }
}
