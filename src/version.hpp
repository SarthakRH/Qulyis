#pragma once

#include <array>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace waymark::detail {

struct Version {
    enum class Scheme { deb, rpm, semver };
    Scheme scheme;
    std::optional<std::string> epoch;
    std::string version;
    std::string release;
    std::array<std::string, 3> core;
    std::vector<std::string> prerelease;
};

Version parse_version(std::string_view ecosystem, std::string_view input);
int compare(const Version& lhs, const Version& rhs);

}  // namespace waymark::detail
