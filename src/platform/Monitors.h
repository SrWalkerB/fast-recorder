#pragma once

#include <Windows.h>

#include <string>
#include <vector>

namespace fastrecord::platform {

struct MonitorInfo {
    HMONITOR handle{};
    // Stable across restarts and reordering, so it can be saved as a preference.
    std::wstring id;
    // Model name reported by the monitor, or empty.
    std::wstring name;
    RECT bounds{};
    bool primary{false};
};

// Lists the connected monitors from left to right.
std::vector<MonitorInfo> listMonitors();

} // namespace fastrecord::platform
