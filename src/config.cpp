#include <algorithm>
#include <fstream>
#include <set>
#include <stdexcept>

#include "waymark/agent.hpp"

namespace waymark {
namespace {
constexpr size_t config_limit = 65536;

[[noreturn]] void invalid(std::string_view field, std::string_view reason) {
    throw std::runtime_error("configuration invalid: " + std::string(field) + ": " +
                             std::string(reason));
}

void fields(const Json& object, std::string_view name,
            std::initializer_list<std::string_view> allowed) {
    if (!object.is_object()) {
        invalid(name, "expected an object");
    }
    for (const auto& [key, value] : object.items()) {
        if (std::find(allowed.begin(), allowed.end(), key) == allowed.end()) {
            invalid(name, "unrecognized field");
        }
    }
}

std::string str(const Json& object, const char* field, std::string fallback = {},
                bool required = false) {
    auto it = object.find(field);
    if (it == object.end()) {
        if (required) {
            invalid(field, "required");
        }
        return fallback;
    }
    if (!it->is_string()) {
        invalid(field, "expected a string");
    }
    auto value = it->get<std::string>();
    if (value.empty() || value.size() > 4096 || value.find('\0') != std::string::npos) {
        invalid(field, "empty, oversized, or contains NUL");
    }
    return value;
}

unsigned number(const Json& object, const char* field, unsigned fallback, unsigned min,
                unsigned max) {
    auto it = object.find(field);
    if (it == object.end()) {
        return fallback;
    }
    if (!it->is_number_integer() || *it < Json(min) || *it > Json(max)) {
        invalid(field, "expected an integer within the supported range");
    }
    return it->get<unsigned>();
}

bool identifier(std::string_view id) {
    return !id.empty() && id.size() <= 64 && std::all_of(id.begin(), id.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
               c == '_' || c == '-' || c == '.';
    });
}

fs::path path(const Json& object, const char* key, const fs::path& base, bool required = false) {
    const auto value = str(object, key, {}, required);
    if (value.empty()) {
        return {};
    }
    const fs::path raw(value);
    for (const auto& component : raw) {
        if (component == "..") {
            invalid(key, "parent components are prohibited");
        }
    }
    return (base / raw).lexically_normal();
}

bool below(const fs::path& candidate, const fs::path& ancestor) {
    const auto [remaining, end] =
        std::mismatch(ancestor.begin(), ancestor.end(), candidate.begin(), candidate.end());
    return remaining == ancestor.end();
}

std::vector<std::string> exclusions(const Json& root) {
    auto values = root.value("exclude", Json::array());
    if (!values.is_array() || values.size() > 128) {
        invalid("exclude", "expected at most 128 relative paths");
    }
    std::set<std::string> result;
    for (const auto& entry : values) {
        if (!entry.is_string()) {
            invalid("exclude", "expected a relative path");
        }
        const auto value = entry.get<std::string>();
        if (value.empty() || value.size() > 4096 || value.find('\0') != std::string::npos ||
            value.front() == '/' || value.back() == '/' || value.find("//") != std::string::npos) {
            invalid("exclude", "expected a relative path with nonempty components");
        }
        for (const auto& part : fs::path(value)) {
            if (part == "." || part == "..") {
                invalid("exclude", "dot and parent components are prohibited");
            }
        }
        result.insert(value);
    }
    return {result.begin(), result.end()};
}

void disjoint(const fs::path& a, const fs::path& b) {
    if (below(a, b) || below(b, a)) {
        invalid("watch_roots", "monitored, state, and secret paths overlap");
    }
}
}  // namespace

Config parse_config(std::string_view text, const fs::path& base) {
    if (text.size() > config_limit) {
        invalid("document", "exceeds 64 KiB");
    }
    std::vector<std::set<std::string>> keys;
    const auto check = [&](int depth, Json::parse_event_t event, Json& value) {
        if (depth > 12) {
            invalid("document", "nesting limit exceeded");
        }
        if (event == Json::parse_event_t::object_start) {
            keys.emplace_back();
        } else if (event == Json::parse_event_t::object_end) {
            keys.pop_back();
        } else if (event == Json::parse_event_t::key &&
                   !keys.back().insert(value.get<std::string>()).second) {
            invalid("document", "duplicate key");
        }
        return true;
    };
    Json raw;
    try {
        raw = Json::parse(text, check);
    } catch (const Json::parse_error& error) {
        invalid("document", "invalid JSON at byte " + std::to_string(error.byte));
    }
    fields(raw, "document",
           {"schema_version", "watch_roots", "state_dir", "baseline_key", "hashing", "inventory",
            "reporting", "schedule"});
    if (number(raw, "schema_version", 0, 1, 1) != 1) {
        invalid("schema_version", "required");
    }

    Config config;
    config.state_dir = path(raw, "state_dir", base, true);
    config.baseline_key = path(raw, "baseline_key", base);
    const auto roots = raw.value("watch_roots", Json::array());
    if (!roots.is_array() || roots.empty() || roots.size() > 64) {
        invalid("watch_roots", "expected 1–64 roots");
    }
    std::set<std::string> ids;
    for (const auto& item : roots) {
        fields(item, "watch_roots entry", {"id", "path", "exclude"});
        Root root{str(item, "id", {}, true), path(item, "path", base, true), exclusions(item)};
        if (!identifier(root.id) || !ids.insert(root.id).second) {
            invalid("id", "invalid or duplicate root identifier");
        }
        disjoint(root.path, config.state_dir);
        if (!config.baseline_key.empty()) {
            disjoint(root.path, config.baseline_key);
        }
        for (const auto& existing : config.roots) {
            disjoint(root.path, existing.path);
        }
        config.roots.push_back(std::move(root));
    }

    const auto hash = raw.value("hashing", Json::object());
    fields(hash, "hashing",
           {"workers", "queue_capacity", "cache_capacity", "max_entries", "deadline_seconds",
            "full_rehash_every", "max_file_bytes"});
    auto& h = config.hashing;
    h.workers = number(hash, "workers", h.workers, 1, 16);
    h.queue_capacity = number(hash, "queue_capacity", h.queue_capacity, 1, 4096);
    h.cache_capacity = number(hash, "cache_capacity", h.cache_capacity, 0, 100000);
    h.max_entries = number(hash, "max_entries", h.max_entries, 1, 100000);
    h.deadline_seconds = number(hash, "deadline_seconds", h.deadline_seconds, 1, 120);
    h.full_rehash_every = number(hash, "full_rehash_every", h.full_rehash_every, 1, 10000);
    h.max_file_bytes =
        number(hash, "max_file_bytes", static_cast<unsigned>(h.max_file_bytes), 1, 1073741824);

    const auto inventory = raw.value("inventory", Json::object());
    fields(inventory, "inventory",
           {"collector", "scanner", "packages_fixture", "advisories_fixture", "ecosystem",
            "timeout_seconds", "max_findings", "feed_max_age_hours"});
    auto& i = config.inventory;
    i.collector = path(inventory, "collector", base);
    i.scanner = path(inventory, "scanner", base);
    i.packages_fixture = path(inventory, "packages_fixture", base);
    i.advisories_fixture = path(inventory, "advisories_fixture", base);
    if ((!i.collector.empty() && !i.packages_fixture.empty()) ||
        (!i.scanner.empty() && !i.advisories_fixture.empty()) ||
        (!i.advisories_fixture.empty() && i.packages_fixture.empty())) {
        invalid("inventory", "select one inventory source and one advisory source");
    }
    i.ecosystem = str(inventory, "ecosystem", i.ecosystem);
    const std::set<std::string> ecosystems{"auto", "deb", "rpm", "homebrew"};
    if (!ecosystems.contains(i.ecosystem)) {
        invalid("ecosystem", "expected auto, deb, rpm, or homebrew");
    }
    i.timeout_seconds = number(inventory, "timeout_seconds", i.timeout_seconds, 1, 60);
    i.max_findings = number(inventory, "max_findings", i.max_findings, 1, 4096);
    i.feed_max_age_hours = number(inventory, "feed_max_age_hours", i.feed_max_age_hours, 1, 720);

    const auto reporting = raw.value("reporting", Json::object());
    fields(reporting, "reporting",
           {"mode", "url", "agent_id", "key_id", "key_file", "ca_file", "max_rows", "max_bytes",
            "timeout_seconds"});
    auto& r = config.reporting;
    r.mode = str(reporting, "mode", r.mode);
    if (r.mode != "local" && r.mode != "https") {
        invalid("mode", "expected local or https");
    }
    r.url = str(reporting, "url", {}, r.mode == "https");
    r.agent_id = str(reporting, "agent_id", {}, r.mode == "https");
    r.key_id = str(reporting, "key_id", {}, r.mode == "https");
    r.key_file = path(reporting, "key_file", base, r.mode == "https");
    r.ca_file = path(reporting, "ca_file", base);
    if (r.mode == "local" && reporting.size() > reporting.count("mode")) {
        invalid("reporting", "remote options require https mode");
    }
    if (r.mode == "https") {
        const auto authority = r.url.find('/', 8);
        if (!r.url.starts_with("https://") || authority == 8 || r.url.size() <= 8 ||
            r.url.find_first_of("@#?\\ \r\n\t") != std::string::npos || !identifier(r.agent_id) ||
            !identifier(r.key_id)) {
            invalid("reporting", "expected an HTTPS URL and safe agent and key identifiers");
        }
        if (r.key_file == config.baseline_key) {
            invalid("key_file", "reporting and baseline keys must be distinct");
        }
        for (const auto& root : config.roots) {
            disjoint(root.path, r.key_file);
        }
    }
    r.max_rows = number(reporting, "max_rows", r.max_rows, 1, 10000);
    r.max_bytes = number(reporting, "max_bytes", r.max_bytes, 1024, 67108864);
    r.timeout_seconds = number(reporting, "timeout_seconds", r.timeout_seconds, 1, 30);

    const auto schedule = raw.value("schedule", Json::object());
    fields(schedule, "schedule", {"interval_seconds", "debounce_seconds", "shutdown_seconds"});
    config.interval_seconds =
        number(schedule, "interval_seconds", config.interval_seconds, 1, 86400);
    config.debounce_seconds = number(schedule, "debounce_seconds", config.debounce_seconds, 0, 30);
    config.shutdown_seconds = number(schedule, "shutdown_seconds", config.shutdown_seconds, 1, 120);
    return config;
}

Config load_config(const fs::path& file) {
    std::ifstream input(file, std::ios::binary);
    if (!input) {
        invalid("file", "could not open");
    }
    std::string buffer(config_limit + 1, '\0');
    input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    if (input.bad()) {
        invalid("file", "read failed");
    }
    buffer.resize(static_cast<size_t>(input.gcount()));
    return parse_config(buffer, fs::absolute(file).parent_path());
}
}  // namespace waymark
