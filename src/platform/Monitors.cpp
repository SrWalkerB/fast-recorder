#include "platform/Monitors.h"

#include <algorithm>
#include <map>
#include <tuple>

namespace fastrecord::platform {

namespace {

// Model names keyed by GDI device name (\\.\DISPLAY1).
std::map<std::wstring, std::wstring> friendlyNames() {
    std::map<std::wstring, std::wstring> names;
    UINT32 pathCount = 0;
    UINT32 modeCount = 0;
    if (GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &pathCount, &modeCount) != ERROR_SUCCESS) {
        return names;
    }
    std::vector<DISPLAYCONFIG_PATH_INFO> paths(pathCount);
    std::vector<DISPLAYCONFIG_MODE_INFO> modes(modeCount);
    if (QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &pathCount, paths.data(), &modeCount,
            modes.data(), nullptr) != ERROR_SUCCESS) {
        return names;
    }
    paths.resize(pathCount);
    for (const auto& path : paths) {
        DISPLAYCONFIG_SOURCE_DEVICE_NAME source{};
        source.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME;
        source.header.size = sizeof(source);
        source.header.adapterId = path.sourceInfo.adapterId;
        source.header.id = path.sourceInfo.id;
        DISPLAYCONFIG_TARGET_DEVICE_NAME target{};
        target.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME;
        target.header.size = sizeof(target);
        target.header.adapterId = path.targetInfo.adapterId;
        target.header.id = path.targetInfo.id;
        if (DisplayConfigGetDeviceInfo(&source.header) == ERROR_SUCCESS &&
            DisplayConfigGetDeviceInfo(&target.header) == ERROR_SUCCESS) {
            names.emplace(source.viewGdiDeviceName, target.monitorFriendlyDeviceName);
        }
    }
    return names;
}

BOOL CALLBACK collectMonitor(HMONITOR monitor, HDC, LPRECT, LPARAM parameter) {
    MONITORINFOEXW info{};
    info.cbSize = sizeof(info);
    if (!GetMonitorInfoW(monitor, &info)) {
        return TRUE;
    }
    MonitorInfo entry;
    entry.handle = monitor;
    entry.name = info.szDevice; // replaced by the model name in listMonitors()
    entry.bounds = info.rcMonitor;
    entry.primary = (info.dwFlags & MONITORINFOF_PRIMARY) != 0;
    DISPLAY_DEVICEW device{};
    device.cb = sizeof(device);
    const bool hasPath = EnumDisplayDevicesW(
        info.szDevice, 0, &device, EDD_GET_DEVICE_INTERFACE_NAME) != FALSE;
    entry.id = hasPath && device.DeviceID[0] != L'\0' ? device.DeviceID : info.szDevice;
    reinterpret_cast<std::vector<MonitorInfo>*>(parameter)->push_back(std::move(entry));
    return TRUE;
}

} // namespace

std::vector<MonitorInfo> listMonitors() {
    std::vector<MonitorInfo> monitors;
    EnumDisplayMonitors(nullptr, nullptr, collectMonitor, reinterpret_cast<LPARAM>(&monitors));
    const auto names = friendlyNames();
    for (auto& monitor : monitors) {
        const auto found = names.find(monitor.name);
        monitor.name = found == names.end() ? std::wstring{} : found->second;
    }
    std::sort(monitors.begin(), monitors.end(), [](const MonitorInfo& left, const MonitorInfo& right) {
        return std::tie(left.bounds.left, left.bounds.top) <
            std::tie(right.bounds.left, right.bounds.top);
    });
    return monitors;
}

} // namespace fastrecord::platform
