#include <cstddef>
#include <cstdint>

#include "waymark/agent.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const std::string_view input(reinterpret_cast<const char*>(data), size);
    const std::string_view mode = WAYMARK_FUZZ_MODE;
    try {
        if (mode == "config") {
            static_cast<void>(waymark::parse_config(input, "/fixture"));
        } else {
            static_cast<void>(waymark::compare_version(mode, input, "1.0.0"));
        }
    } catch (const std::exception&) {
    }
    return 0;
}
