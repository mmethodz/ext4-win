// SPDX-License-Identifier: GPL-2.0-only
// Capture the real notification helper's API calls without touching drive
// letters or broadcasting any host shell/device-change events.
#include "../tools/shell_notify.h"
#include <cstdio>
#include <string>
#include <vector>

namespace {
struct Event { LONG type; UINT flags; std::wstring root; bool secondNull; };
std::vector<Event> events;
void WINAPI capture(LONG type, UINT flags, LPCVOID first, LPCVOID second) {
    events.push_back({type, flags, static_cast<const wchar_t*>(first), second == nullptr});
}
}

int wmain() {
    ext4shell::temporaryLetterChanged(true, L'R', true, capture);
    ext4shell::temporaryLetterChanged(false, L'Z', true, capture);
    // Unchanged/idempotent letters and Mount Manager paths do not notify.
    ext4shell::temporaryLetterChanged(true, L'R', false, capture);
    ext4shell::temporaryLetterChanged(false, L'Z', false, capture);
    if (events.size() != 2 || events[0].type != SHCNE_DRIVEADD || events[0].root != L"R:\\" ||
        events[1].type != SHCNE_DRIVEREMOVED || events[1].root != L"Z:\\") return 1;
    for (const auto& event : events) {
        if (event.flags != (SHCNF_PATHW | SHCNF_FLUSHNOWAIT) || !event.secondNull) return 2;
    }
    std::puts("Shell drive add/remove root paths, Unicode/nonblocking flush flags and no-op suppression passed; no notifications broadcast.");
    return 0;
}
