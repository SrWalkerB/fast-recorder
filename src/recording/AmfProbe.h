#pragma once

#include <string>

namespace fastrecord::recording {

struct AmfProbeResult {
    bool runtimeLibraryFound{false};
    bool sdkBindingsCompiled{false};
    bool contextInitialized{false};
    bool h264Supported{false};
    bool av1Supported{false};
    std::wstring description;
};

AmfProbeResult probeAmf();

// Last successful probeAmf() of this process, probing only when there is none.
// A probe costs 100-400 ms, too much to repeat on every recording.
AmfProbeResult knownAmfCapability();

} // namespace fastrecord::recording

