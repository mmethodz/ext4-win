// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <windows.h>
#include <shlobj.h>

namespace ext4shell {
using ChangeNotify = void (WINAPI*)(LONG, UINT, LPCVOID, LPCVOID);

// Kernel-created DOS links do not issue DefineDosDevice's shell broadcast.
// Notify the interactive caller's shell after a committed temporary-letter
// change. Mount Manager already reports persistent changes. FLUSHNOWAIT starts
// delivery before this short-lived CLI exits without waiting for Explorer/UI.
// https://learn.microsoft.com/windows/win32/api/shlobj_core/nf-shlobj_core-shchangenotify
inline void temporaryLetterChanged(bool added, wchar_t letter, bool changed,
                                   ChangeNotify notify = SHChangeNotify) {
    if (!changed) return;
    const wchar_t root[]{letter, L':', L'\\', L'\0'};
    notify(added ? SHCNE_DRIVEADD : SHCNE_DRIVEREMOVED,
           SHCNF_PATHW | SHCNF_FLUSHNOWAIT, root, nullptr);
}
}
