#include "version.hpp"

#include <algorithm>
#include <stdexcept>

#include "waymark/agent.hpp"

namespace waymark {
namespace {

bool digit(char c) { return c >= '0' && c <= '9'; }
bool letter(char c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }
bool alnum(char c) { return digit(c) || letter(c); }

bool all(std::string_view text, bool (*predicate)(char)) {
    return !text.empty() && std::ranges::all_of(text, predicate);
}

bool semver_identifier(char c) { return alnum(c) || c == '-'; }
bool deb_upstream(char c) {
    return alnum(c) || c == '.' || c == '+' || c == '-' || c == ':' || c == '~';
}
bool deb_revision(char c) { return alnum(c) || c == '.' || c == '+' || c == '~'; }
bool rpm_part(char c) {
    return alnum(c) || c == '.' || c == '_' || c == '+' || c == '~' || c == '^';
}

[[noreturn]] void invalid_version() { throw std::invalid_argument("malformed version"); }

int lexical(std::string_view a, std::string_view b) { return (a > b) - (a < b); }

int numeric(std::string_view a, std::string_view b) {
    a.remove_prefix(std::min(a.find_first_not_of('0'), a.size()));
    b.remove_prefix(std::min(b.find_first_not_of('0'), b.size()));
    if (a.size() != b.size()) {
        return a.size() < b.size() ? -1 : 1;
    }
    return lexical(a, b);
}

void validate_semver_number(std::string_view value) {
    if (!all(value, digit) || (value.size() > 1 && value.front() == '0')) {
        invalid_version();
    }
}

std::vector<std::string> semver_ids(std::string_view value, bool prerelease) {
    std::vector<std::string> result;
    while (true) {
        const auto dot = value.find('.');
        const auto id = value.substr(0, dot);
        if (!all(id, semver_identifier)) {
            invalid_version();
        }
        if (prerelease && all(id, digit)) {
            validate_semver_number(id);
        }
        if (prerelease) {
            result.emplace_back(id);
        }
        if (dot == std::string_view::npos) {
            return result;
        }
        value.remove_prefix(dot + 1);
    }
}

detail::Version parse_semver(std::string_view value) {
    detail::Version parsed{};
    parsed.scheme = detail::Version::Scheme::semver;
    const auto build = value.find('+');
    if (build != std::string_view::npos) {
        semver_ids(value.substr(build + 1), false);
        value = value.substr(0, build);
    }
    const auto dash = value.find('-');
    if (dash != std::string_view::npos) {
        parsed.prerelease = semver_ids(value.substr(dash + 1), true);
        value = value.substr(0, dash);
    }
    for (size_t index = 0; index < parsed.core.size(); ++index) {
        const auto dot = value.find('.');
        const auto part = value.substr(0, dot);
        validate_semver_number(part);
        parsed.core[index] = part;
        const bool final = index + 1 == parsed.core.size();
        if ((dot == std::string_view::npos) != final) {
            invalid_version();
        }
        if (!final) {
            value.remove_prefix(dot + 1);
        }
    }
    return parsed;
}

int deb_order(char c) {
    if (c == '~') {
        return -1;
    }
    if (c == '\0' || digit(c)) {
        return 0;
    }
    return letter(c) ? c : c + 256;
}

template <typename Predicate>
std::string_view consume(std::string_view& value, Predicate match) {
    const auto end = std::ranges::find_if_not(value, match);
    const auto count = static_cast<size_t>(end - value.begin());
    const auto run = value.substr(0, count);
    value.remove_prefix(count);
    return run;
}

int deb_part(std::string_view a, std::string_view b) {
    while (!a.empty() || !b.empty()) {
        while ((!a.empty() && !digit(a.front())) || (!b.empty() && !digit(b.front()))) {
            const char x = a.empty() ? '\0' : a.front();
            const char y = b.empty() ? '\0' : b.front();
            if (const int order = deb_order(x) - deb_order(y); order != 0) {
                return order < 0 ? -1 : 1;
            }
            if (!a.empty()) {
                a.remove_prefix(1);
            }
            if (!b.empty()) {
                b.remove_prefix(1);
            }
        }
        if (const int order = numeric(consume(a, digit), consume(b, digit)); order != 0) {
            return order;
        }
    }
    return 0;
}

int rpm_compare(std::string_view a, std::string_view b) {
    const auto separator = [](char c) { return !alnum(c) && c != '~' && c != '^'; };
    while (true) {
        consume(a, separator);
        consume(b, separator);
        const char x = a.empty() ? '\0' : a.front();
        const char y = b.empty() ? '\0' : b.front();
        if (x == '~' || y == '~') {
            if (x != y) {
                return x == '~' ? -1 : 1;
            }
            a.remove_prefix(1);
            b.remove_prefix(1);
            continue;
        }
        if (x == '^' || y == '^') {
            if (x == '\0' || y == '\0') {
                return x == '\0' ? -1 : 1;
            }
            if (x != y) {
                return x == '^' ? -1 : 1;
            }
            a.remove_prefix(1);
            b.remove_prefix(1);
            continue;
        }
        if (a.empty() || b.empty()) {
            return static_cast<int>(b.empty()) - static_cast<int>(a.empty());
        }
        if (digit(x) != digit(y)) {
            return digit(x) ? 1 : -1;
        }
        if (const int order = digit(x) ? numeric(consume(a, digit), consume(b, digit))
                                       : lexical(consume(a, letter), consume(b, letter));
            order != 0) {
            return order;
        }
    }
}

int semver_compare(const detail::Version& a, const detail::Version& b) {
    for (size_t i = 0; i < a.core.size(); ++i) {
        if (const int order = numeric(a.core[i], b.core[i]); order != 0) {
            return order;
        }
    }
    if (a.prerelease.empty() != b.prerelease.empty()) {
        return a.prerelease.empty() ? 1 : -1;
    }
    for (size_t i = 0; i < std::min(a.prerelease.size(), b.prerelease.size()); ++i) {
        const auto& x = a.prerelease[i];
        const auto& y = b.prerelease[i];
        const bool xn = all(x, digit);
        const bool yn = all(y, digit);
        if (xn != yn) {
            return xn ? -1 : 1;
        }
        if (const int order = xn ? numeric(x, y) : lexical(x, y); order != 0) {
            return order;
        }
    }
    return (a.prerelease.size() > b.prerelease.size()) -
           (a.prerelease.size() < b.prerelease.size());
}

}  // namespace

namespace detail {

Version parse_version(std::string_view ecosystem, std::string_view input) {
    if (input.empty() || input.size() > 1024) {
        invalid_version();
    }
    if (ecosystem == "semver") {
        return parse_semver(input);
    }
    if (ecosystem != "deb" && ecosystem != "rpm") {
        throw std::invalid_argument("unsupported version ecosystem");
    }
    const bool deb = ecosystem == "deb";
    Version parsed{};
    parsed.scheme = deb ? Version::Scheme::deb : Version::Scheme::rpm;
    const auto colon = input.find(':');
    if (colon != std::string_view::npos) {
        const auto epoch = input.substr(0, colon);
        if (!all(epoch, digit)) {
            invalid_version();
        }
        parsed.epoch = std::string(epoch);
        input.remove_prefix(colon + 1);
    }
    const auto dash = input.rfind('-');
    if (dash != std::string_view::npos) {
        const auto release = input.substr(dash + 1);
        if (!all(release, deb ? deb_revision : rpm_part)) {
            invalid_version();
        }
        parsed.release = release;
        input = input.substr(0, dash);
    } else if (deb) {
        parsed.release = "0";
    }
    if (!all(input, deb ? deb_upstream : rpm_part) || (deb && !digit(input.front()))) {
        invalid_version();
    }
    parsed.version = input;
    return parsed;
}

int compare(const Version& lhs, const Version& rhs) {
    if (lhs.scheme != rhs.scheme) {
        throw std::invalid_argument("version ecosystem mismatch");
    }
    if (lhs.scheme == Version::Scheme::semver) {
        return semver_compare(lhs, rhs);
    }
    if (const int order = numeric(lhs.epoch.value_or("0"), rhs.epoch.value_or("0")); order != 0) {
        return order;
    }
    const auto compare_part = lhs.scheme == Version::Scheme::deb ? deb_part : rpm_compare;
    if (const int order = compare_part(lhs.version, rhs.version); order != 0) {
        return order;
    }
    return compare_part(lhs.release, rhs.release);
}

}  // namespace detail

int compare_version(std::string_view ecosystem, std::string_view a, std::string_view b) {
    return detail::compare(detail::parse_version(ecosystem, a),
                           detail::parse_version(ecosystem, b));
}

}  // namespace waymark
