#include <fcntl.h>
#include <openssl/evp.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <queue>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

#include "posix.hpp"
#include "version.hpp"
#include "waymark/agent.hpp"

namespace waymark {
namespace {

constexpr size_t max_json_bytes = 16 * 1024 * 1024;
constexpr size_t max_package_count = 50000;
constexpr uint64_t max_archive_bytes = 2ULL * 1024 * 1024 * 1024;
constexpr std::string_view collector_version = "5.24.1";
constexpr std::string_view scanner_version = "0.122.1";
constexpr std::string_view sbom_version = "16.1.13";
constexpr std::string_view sbom_schema =
    "https://raw.githubusercontent.com/anchore/syft/v1.57.2/schema/json/schema-16.1.13.json";

class InventoryError : public std::runtime_error {
   public:
    explicit InventoryError(const char* category) : std::runtime_error(category) {}
};

class TemporaryDirectory {
   public:
    TemporaryDirectory(const fs::path& parent, std::string_view pattern) {
        auto path = (parent / pattern).string();
        if (mkdtemp(path.data()) == nullptr) {
            throw InventoryError("state_unavailable");
        }
        path_ = std::move(path);
    }
    ~TemporaryDirectory() {
        std::error_code ec;
        fs::remove_all(path_, ec);
    }
    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;
    const fs::path& path() const { return path_; }

   private:
    fs::path path_;
};

Json parse_json(std::string_view value) {
    try {
        return Json::parse(value, [](int depth, Json::parse_event_t, Json&) {
            if (depth > 32) {
                throw InventoryError("payload_depth_exceeded");
            }
            return true;
        });
    } catch (const Json::exception&) {
        throw InventoryError("bad_json");
    }
}

template <typename Reader>
void read_regular(const fs::path& path, uint64_t limit, const std::atomic_bool& stop,
                  Reader consume) {
    const posix::Fd fd(open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
    struct stat metadata {};
    if (fd.get() < 0 || fstat(fd.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode)) {
        throw InventoryError("source_unavailable");
    }
    if (metadata.st_size < 0 || static_cast<uint64_t>(metadata.st_size) > limit) {
        throw InventoryError("source_size_limit");
    }
    std::array<char, 64 * 1024> buffer{};
    uint64_t total = 0;
    while (!stop.load()) {
        const auto count = read(fd.get(), buffer.data(), buffer.size());
        if (count == 0) {
            return;
        }
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            throw InventoryError("source_read_failed");
        }
        const auto size = static_cast<size_t>(count);
        total += size;
        if (total > limit) {
            throw InventoryError("source_size_limit");
        }
        consume(std::string_view(buffer.data(), size));
    }
    throw InventoryError("cancelled");
}

std::string read_text(const fs::path& path, size_t limit, const std::atomic_bool& stop) {
    std::string data;
    read_regular(path, limit, stop, [&](std::string_view part) { data.append(part); });
    return data;
}

void write_all(int fd, std::string_view bytes) {
    while (!bytes.empty()) {
        const auto count = write(fd, bytes.data(), bytes.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            throw InventoryError("state_write_failed");
        }
        bytes.remove_prefix(static_cast<size_t>(count));
    }
}

void write_private(const fs::path& path, std::string_view bytes, bool durable = false) {
    const posix::Fd fd(open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    if (fd.get() < 0) {
        throw InventoryError("state_write_failed");
    }
    write_all(fd.get(), bytes);
    if (durable && fsync(fd.get()) != 0) {
        throw InventoryError("state_sync_failed");
    }
}

std::string text_field(const Json& object, const char* name, bool optional = false) {
    if (!object.is_object()) {
        throw InventoryError("bad_inventory_fields");
    }
    const auto field = object.find(name);
    if (optional && (field == object.end() || field->is_null())) {
        return {};
    }
    if (field == object.end() || !field->is_string()) {
        throw InventoryError("bad_inventory_fields");
    }
    auto result = field->get<std::string>();
    if ((!optional && result.empty()) || result.size() > 1024 ||
        std::ranges::any_of(result, [](unsigned char c) { return c < 0x20 || c == 0x7f; })) {
        throw InventoryError("bad_inventory_fields");
    }
    return result;
}

Json status(std::string_view name, std::string_view reason = {}) {
    Json result = {{"status", name}};
    if (!reason.empty()) {
        result["reason"] = reason;
    }
    return result;
}

void command_ok(const ProcessResult& result) {
    if (!result.error.empty()) {
        if (result.error == "process_timeout" || result.error == "process_cancelled" ||
            result.error == "process_output_limit") {
            throw InventoryError(result.error.c_str());
        }
        throw InventoryError("subprocess_failed");
    }
    if (result.exit_code != 0) {
        throw InventoryError("source_unavailable");
    }
}

std::vector<std::string> environment(const fs::path& state) {
    return {"PATH=/usr/bin:/bin",
            "LC_ALL=C",
            "HOME=" + state.string(),
            "TMPDIR=" + state.string(),
            "XDG_CONFIG_HOME=" + state.string(),
            "XDG_CACHE_HOME=" + state.string()};
}

std::vector<std::string> scanner_environment(const Config& config, const fs::path& cache) {
    auto env = environment(config.state_dir);
    env.insert(env.end(),
               {"GRYPE_DB_AUTO_UPDATE=false", "GRYPE_CHECK_FOR_APP_UPDATE=false",
                "GRYPE_DB_VALIDATE_BY_HASH_ON_START=true", "GRYPE_DB_VALIDATE_AGE=true",
                "GRYPE_DB_REQUIRE_UPDATE_CHECK=false", "GRYPE_EXTERNAL_SOURCES_ENABLE=false",
                "GRYPE_DB_CACHE_DIR=" + cache.string(),
                "GRYPE_DB_MAX_ALLOWED_BUILT_AGE=" +
                    std::to_string(config.inventory.feed_max_age_hours) + "h"});
    return env;
}

ProcessResult run_scanner(const Config& config, const fs::path& cache,
                          const std::vector<std::string>& args, Seconds timeout, size_t max_bytes,
                          const std::atomic_bool& stop) {
    TemporaryDirectory temporary(config.state_dir, "scanner-XXXXXX");
    const auto config_path = temporary.path() / "scanner.yaml";
    write_private(config_path, "{}\n");
    std::vector<std::string> command{"--config", config_path.string()};
    command.insert(command.end(), args.begin(), args.end());
    return run_process(config.inventory.scanner, command, scanner_environment(config, cache),
                       timeout, max_bytes, stop);
}

Json query(const Config& config, std::string_view sql, const std::atomic_bool& stop) {
    const auto result =
        run_process(config.inventory.collector,
                    {"--json", "--disable_extensions", "--disable_events", std::string(sql)},
                    environment(config.state_dir), Seconds(config.inventory.timeout_seconds),
                    max_json_bytes, stop);
    command_ok(result);
    if (result.err.find("Failed to open the dpkg database") != std::string::npos ||
        result.err.find("Failed to list the packages") != std::string::npos ||
        result.err.find("Permission denied") != std::string::npos) {
        throw InventoryError("collector_coverage_failure");
    }
    auto rows = parse_json(result.out);
    if (!rows.is_array() || rows.size() > max_package_count) {
        throw InventoryError("bad_collector_rows");
    }
    return rows;
}

std::string native_ecosystem(const Json& os) {
#ifdef __APPLE__
    (void)os;
    return "homebrew";
#else
    const auto id = text_field(os, "id", true);
    const auto like = text_field(os, "id_like", true);
    if (id == "debian" || id == "ubuntu" || like.find("debian") != std::string::npos) {
        return "deb";
    }
    if (id == "fedora" || id == "rhel" || id == "centos" || id == "rocky" || id == "almalinux" ||
        id == "amzn" || id == "opensuse-leap" || id == "sles" ||
        like.find("fedora") != std::string::npos || like.find("rhel") != std::string::npos ||
        like.find("suse") != std::string::npos) {
        return "rpm";
    }
    return {};
#endif
}

void populate_release(Json& os, const std::atomic_bool& stop) {
#ifndef __APPLE__
    // The collector's platform can be normalized to RHEL for related distros.
    // Keep the original ID and VERSION_ID for distro-specific advisory matching.
    std::error_code ec;
    const auto path = fs::canonical("/etc/os-release", ec);
    if (ec) {
        throw InventoryError("distro_metadata_unavailable");
    }
    std::istringstream lines(read_text(path, 64 * 1024, stop));
    std::string line;
    while (std::getline(lines, line)) {
        const auto equals = line.find('=');
        if (equals == std::string::npos) {
            continue;
        }
        const auto key = line.substr(0, equals);
        auto value = line.substr(equals + 1);
        if (value.size() > 1 && (value.front() == '"' || value.front() == '\'') &&
            value.back() == value.front()) {
            value = value.substr(1, value.size() - 2);
        }
        if (key == "ID") {
            os["id"] = value;
        } else if (key == "VERSION_ID") {
            os["version_id"] = value;
        } else if (key == "ID_LIKE") {
            os["id_like"] = value;
        }
    }
#else
    (void)stop;
    os["version_id"] = os.at("version");
#endif
    text_field(os, "id");
    text_field(os, "version_id");
}

std::optional<uint32_t> epoch_value(const Json& row) {
    const auto field = row.find("epoch");
    if (field == row.end() || field->is_null()) {
        return std::nullopt;
    }
    if (field->is_number_integer()) {
        if (*field < 0 || *field > UINT32_MAX) {
            throw InventoryError("bad_package_epoch");
        }
        return field->get<uint32_t>();
    }
    const auto value = text_field(row, "epoch", true);
    if (value.empty()) {
        return std::nullopt;
    }
    uint32_t epoch{};
    const auto finish = value.data() + value.size();
    const auto parsed = std::from_chars(value.data(), finish, epoch);
    if (parsed.ec != std::errc{} || parsed.ptr != finish) {
        throw InventoryError("bad_package_epoch");
    }
    return epoch;
}

Json normalize_package(const Json& row, const Json& os, std::string_view ecosystem) {
    const auto name = text_field(row, "name");
    const auto version = text_field(row, "version");
    auto arch = text_field(row, "architecture", true);
    if (ecosystem != "homebrew" && arch.empty()) {
        throw InventoryError("bad_package_architecture");
    }
    auto distro = text_field(row, "distro", true);
    auto release = text_field(row, "distro_release", true);
    if (distro.empty()) {
        distro = text_field(os, "id", true);
    }
    if (release.empty()) {
        release = text_field(os, "version_id", true);
    }
    Json package = {{"ecosystem", ecosystem}, {"name", name},     {"version", version},
                    {"architecture", arch},   {"distro", distro}, {"distro_release", release}};
    if (ecosystem == "rpm") {
        const auto epoch = epoch_value(row);
        package["epoch"] = epoch ? Json(*epoch) : Json(nullptr);
        package["release"] = text_field(row, "release");
        package["source"] = text_field(row, "source", true);
        package["installed_version"] = (epoch ? std::to_string(*epoch) + ":" : "") + version + "-" +
                                       package.at("release").get<std::string>();
    } else if (ecosystem == "deb") {
        auto source = text_field(row, "source", true);
        auto source_version = text_field(row, "source_version", true);
        const auto source_split = source.find(" (");
        if (source_split != std::string::npos && source.ends_with(')')) {
            source_version = source.substr(source_split + 2, source.size() - source_split - 3);
            source.resize(source_split);
        }
        package["source"] = source;
        package["source_version"] = source_version;
        package["installed_version"] = version;
    } else if (ecosystem == "homebrew" || ecosystem == "semver") {
        package["installed_version"] = version;
        if (ecosystem == "homebrew") {
            package["type"] = text_field(row, "type", true);
        }
    } else {
        throw InventoryError("unsupported_package_ecosystem");
    }
    return package;
}

Json collect_packages(const Config& config, const Json& os, std::string_view ecosystem,
                      const std::atomic_bool& stop) {
    std::string_view sql;
    if (ecosystem == "deb") {
        std::error_code ec;
        if (!fs::is_regular_file("/var/lib/dpkg/status", ec)) {
            throw InventoryError("package_database_unavailable");
        }
        sql =
            "SELECT name,version,arch AS architecture,source FROM deb_packages "
            "WHERE status IN ('installed','install ok installed','hold ok installed')";
    } else if (ecosystem == "rpm") {
        sql =
            "SELECT name,version,release,source,arch AS architecture,"
            "CAST(epoch AS TEXT) AS epoch FROM rpm_packages";
    } else if (ecosystem == "homebrew") {
        sql = "SELECT name,version,type FROM homebrew_packages";
    } else {
        throw InventoryError("unsupported_package_ecosystem");
    }
    Json packages = Json::array();
    for (const auto& row : query(config, sql, stop)) {
        packages.push_back(normalize_package(row, os, ecosystem));
    }
    return packages;
}

using PackageKey = std::tuple<std::string, std::string, std::string, std::string>;

PackageKey key_for(const Json& value) {
    return {text_field(value, "ecosystem"), text_field(value, "distro", true),
            text_field(value, "distro_release", true), text_field(value, "name")};
}

struct KeyHash {
    size_t operator()(const PackageKey& key) const {
        size_t seed = 0;
        std::apply(
            [&](const auto&... fields) {
                ((seed ^=
                  std::hash<std::string>{}(fields) + 0x9e3779b9U + (seed << 6U) + (seed >> 2U)),
                 ...);
            },
            key);
        return seed;
    }
};

int severity_rank(std::string_view severity) {
    std::string folded(severity);
    std::ranges::transform(folded, folded.begin(), [](char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 'a' - 'A') : c;
    });
    constexpr std::array<std::string_view, 6> order{"unknown", "negligible", "low",
                                                    "medium",  "high",       "critical"};
    const auto at = std::ranges::find(order, folded);
    return at == order.end() ? 0 : static_cast<int>(at - order.begin());
}

struct Finding {
    Json value;
    int rank;
    std::string key;
};

bool better(const Finding& a, const Finding& b) {
    return a.rank == b.rank ? a.key < b.key : a.rank > b.rank;
}

class Findings {
   public:
    explicit Findings(size_t capacity) : capacity_(capacity) {}
    void add(const Json& package, std::string_view id, std::string_view severity,
             std::string_view source, std::string_view name_space = {}) {
        Json record = {{"package", package},
                       {"installed_version", package.at("installed_version")},
                       {"advisory_id", id},
                       {"severity", severity},
                       {"scanner_source", source}};
        if (!name_space.empty()) {
            record["advisory_namespace"] = name_space;
        }
        const auto key = record.dump();
        ++candidate_count_;
        if (retained_.contains(key)) {
            return;
        }
        Finding candidate{std::move(record), severity_rank(severity), key};
        if (queue_.size() >= capacity_) {
            truncated_ = true;
            if (!better(candidate, queue_.top())) {
                return;
            }
            retained_.erase(queue_.top().key);
            queue_.pop();
        }
        retained_.insert(candidate.key);
        queue_.push(std::move(candidate));
    }
    void finish(InventoryResult& result) {
        std::vector<Json> descending;
        while (!queue_.empty()) {
            descending.push_back(queue_.top().value);
            queue_.pop();
        }
        for (auto it = descending.rbegin(); it != descending.rend(); ++it) {
            result.findings.push_back(std::move(*it));
        }
        auto& coverage = result.coverage["advisories"];
        if (truncated_) {
            coverage["status"] = "degraded";
            coverage["reason"] = "finding_limit";
        }
        coverage["matched_candidates"] = candidate_count_;
        coverage["reported_count"] = result.findings.size();
        coverage["truncated"] = truncated_;
    }

   private:
    size_t capacity_;
    size_t candidate_count_ = 0;
    bool truncated_ = false;
    std::priority_queue<Finding, std::vector<Finding>, decltype(&better)> queue_{better};
    std::unordered_set<std::string> retained_;
};

struct Range {
    std::optional<detail::Version> lower, upper;
    bool lower_inclusive, upper_inclusive;
    std::string id, severity;
};

void match_curated(const Config& config, const Json& packages, Findings& findings,
                   InventoryResult& result, const std::atomic_bool& stop) {
    const auto contents = read_text(config.inventory.advisories_fixture, max_json_bytes, stop);
    const auto fixture = parse_json(contents);
    const auto& rows = fixture.at("advisories");
    if (fixture.at("schema_version") != 1 || !rows.is_array() || rows.size() > max_package_count) {
        throw InventoryError("bad_advisory_fixture");
    }
    std::unordered_map<PackageKey, std::vector<Range>, KeyHash> index;
    for (const auto& row : rows) {
        auto key = PackageKey{text_field(row, "ecosystem"), text_field(row, "distro", true),
                              text_field(row, "release", true), text_field(row, "name")};
        const auto& ecosystem = std::get<0>(key);
        if (ecosystem != "deb" && ecosystem != "rpm" && ecosystem != "semver") {
            throw InventoryError("unsupported_advisory_ecosystem");
        }
        const auto lower = text_field(row, "lower", true);
        const auto upper = text_field(row, "upper", true);
        Range range{std::nullopt,
                    std::nullopt,
                    row.value("lower_inclusive", true),
                    row.value("upper_inclusive", false),
                    text_field(row, "advisory_id"),
                    text_field(row, "severity")};
        if (!lower.empty()) {
            range.lower = detail::parse_version(ecosystem, lower);
        }
        if (!upper.empty()) {
            range.upper = detail::parse_version(ecosystem, upper);
        }
        if (range.lower && range.upper && detail::compare(*range.lower, *range.upper) > 0) {
            throw InventoryError("inverted_advisory_range");
        }
        index[std::move(key)].push_back(std::move(range));
    }
    for (const auto& package : packages) {
        const auto key = key_for(package);
        const auto& ecosystem = std::get<0>(key);
        if (ecosystem == "homebrew") {
            continue;
        }
        const auto version =
            detail::parse_version(ecosystem, text_field(package, "installed_version"));
        const auto bucket = index.find(key);
        if (bucket == index.end()) {
            continue;
        }
        for (const auto& range : bucket->second) {
            if (stop.load()) {
                throw InventoryError("cancelled");
            }
            if (range.lower) {
                const auto order = detail::compare(version, *range.lower);
                if (order < 0 || (order == 0 && !range.lower_inclusive)) {
                    continue;
                }
            }
            if (range.upper) {
                const auto order = detail::compare(version, *range.upper);
                if (order > 0 || (order == 0 && !range.upper_inclusive)) {
                    continue;
                }
            }
            findings.add(package, range.id, range.severity, "curated-fixture");
        }
    }
    result.provenance["scanner"] = {
        {"source", "curated-fixture"}, {"authoritative", false}, {"sha256", sha256(contents)}};
}

class FeedLock {
   public:
    FeedLock(const fs::path& parent, std::string_view name, bool exclusive, Seconds timeout,
             const std::atomic_bool& stop)
        : fd_(open((parent / name).c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
                   0600)) {
        struct stat metadata {};
        if (fd_.get() < 0 || fstat(fd_.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
            metadata.st_uid != geteuid() || (metadata.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
            throw InventoryError("feed_lock_unavailable");
        }
        const auto expires = std::chrono::steady_clock::now() + timeout;
        while (!stop.load()) {
            if (flock(fd_.get(), (exclusive ? LOCK_EX : LOCK_SH) | LOCK_NB) == 0) {
                return;
            }
            if (errno != EWOULDBLOCK && errno != EINTR) {
                throw InventoryError("feed_lock_unavailable");
            }
            if (std::chrono::steady_clock::now() >= expires) {
                throw InventoryError("feed_busy");
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
        throw InventoryError("cancelled");
    }

   private:
    posix::Fd fd_;
};

bool hex_digest(std::string_view value) {
    return value.size() == 64 && std::ranges::all_of(value, [](char c) {
               return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
           });
}

void stage_verified_archive(const fs::path& archive, const fs::path& target,
                            std::string_view expected, const std::atomic_bool& stop) {
    if (!hex_digest(expected)) {
        throw InventoryError("trusted_sha256_required");
    }
    const posix::Fd output(open(target.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    if (output.get() < 0) {
        throw InventoryError("state_write_failed");
    }
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(),
                                                                    &EVP_MD_CTX_free);
    if (!context || EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) != 1) {
        throw InventoryError("digest_failed");
    }
    read_regular(archive, max_archive_bytes, stop, [&](std::string_view block) {
        if (EVP_DigestUpdate(context.get(), block.data(), block.size()) != 1) {
            throw InventoryError("digest_failed");
        }
        write_all(output.get(), block);
    });
    std::array<unsigned char, 32> digest{};
    unsigned size = 0;
    if (EVP_DigestFinal_ex(context.get(), digest.data(), &size) != 1 || size != digest.size()) {
        throw InventoryError("digest_failed");
    }
    constexpr std::string_view hex = "0123456789abcdef";
    std::string actual;
    for (const auto part : digest) {
        actual += hex[part >> 4];
        actual += hex[part & 15];
    }
    if (actual != expected) {
        throw InventoryError("feed_archive_digest_mismatch");
    }
}

std::chrono::sys_seconds parse_built(std::string_view value) {
    if (value.size() != 20 || value[4] != '-' || value[7] != '-' || value[10] != 'T' ||
        value[13] != ':' || value[16] != ':' || value[19] != 'Z') {
        throw InventoryError("bad_feed_timestamp");
    }
    auto number = [&](size_t start, size_t width) {
        const auto first = value.data() + start;
        const auto last = first + width;
        unsigned result = 0;
        const auto parsed = std::from_chars(first, last, result);
        if (parsed.ec != std::errc{} || parsed.ptr != last) {
            throw InventoryError("bad_feed_timestamp");
        }
        return result;
    };
    using namespace std::chrono;
    const auto y = static_cast<int>(number(0, 4));
    const year_month_day date{year(y), month(number(5, 2)), day(number(8, 2))};
    const auto hour = number(11, 2);
    const auto minute = number(14, 2);
    const auto second = number(17, 2);
    if (!date.ok() || y < 1970 || hour > 23 || minute > 59 || second > 59) {
        throw InventoryError("bad_feed_timestamp");
    }
    return sys_days(date) + hours(hour) + minutes(minute) + seconds(second);
}

long long feed_age(const Config& config, std::string_view built) {
    const auto age =
        std::chrono::duration_cast<Seconds>(std::chrono::system_clock::now() - parse_built(built));
    if (age < Seconds(-300)) {
        throw InventoryError("future_feed");
    }
    if (age > std::chrono::hours(config.inventory.feed_max_age_hours)) {
        throw InventoryError("feed_expired");
    }
    return std::max(0LL, static_cast<long long>(age.count()));
}

bool generation_name(std::string_view value) {
    return value.size() == 10 && value.starts_with("gen-") &&
           std::ranges::all_of(value.substr(4), [](char c) {
               return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
           });
}

Json load_feed_manifest(const fs::path& home, const std::atomic_bool& stop) {
    const auto path = home / "active.json";
    std::error_code ec;
    if (!fs::exists(path, ec) && !ec) {
        return {{"schema_version", 1},
                {"current", nullptr},
                {"previous", nullptr},
                {"last_update", "none"}};
    }
    auto manifest = parse_json(read_text(path, 8192, stop));
    if (manifest.at("schema_version") != 1 || !manifest.contains("current") ||
        !manifest.contains("previous")) {
        throw InventoryError("bad_feed_manifest");
    }
    return manifest;
}

void sync_directory(const fs::path& path) {
    const posix::Fd fd(open(path.c_str(), posix::directory_flags));
    if (!fd || (fsync(fd.get()) != 0 && errno != EINVAL && errno != ENOTSUP)) {
        throw InventoryError("state_sync_failed");
    }
}

void publish_manifest(const fs::path& home, const Json& manifest) {
    TemporaryDirectory writing(home, "manifest-XXXXXX");
    const auto temporary_path = writing.path() / "active.json";
    write_private(temporary_path, manifest.dump(), true);
    fs::rename(temporary_path, home / "active.json");
    sync_directory(home);
}

Json validated_db(const Config& config, const fs::path& cache, Seconds timeout,
                  const std::atomic_bool& stop) {
    const auto output =
        run_scanner(config, cache, {"db", "status", "-o", "json"}, timeout, 64 * 1024, stop);
    if (!output.error.empty()) {
        command_ok(output);
    }
    if (output.out.empty()) {
        throw InventoryError("feed_validation_failed");
    }
    const auto document = parse_json(output.out);
    if (!text_field(document, "error", true).empty() || output.exit_code != 0) {
        throw InventoryError("feed_validation_failed");
    }
    const auto built = text_field(document, "built");
    const auto schema = text_field(document, "schemaVersion");
    const std::string_view model =
        schema.starts_with('v') ? std::string_view(schema).substr(1) : schema;
    if (!model.starts_with("6.") && model != "6") {
        throw InventoryError("unsupported_feed_schema");
    }
    return {{"built", built}, {"db_schema", schema}, {"age_seconds", feed_age(config, built)}};
}

std::string verify_scanner(const Config& config, const fs::path& cache, Seconds timeout,
                           const std::atomic_bool& stop) {
    const auto output =
        run_scanner(config, cache, {"version", "-o", "json"}, timeout, 64 * 1024, stop);
    command_ok(output);
    const auto version = text_field(parse_json(output.out), "version");
    if (version != scanner_version) {
        throw InventoryError("unexpected_scanner_version");
    }
    return version;
}

struct Feed {
    fs::path cache;
    Json provenance;
};

Feed verify_generation(const Config& config, const fs::path& home, const Json& generation,
                       const std::atomic_bool& stop) {
    if (generation.is_null()) {
        throw InventoryError("feed_unavailable");
    }
    const auto name = text_field(generation, "generation");
    const auto digest = text_field(generation, "archive_sha256");
    if (!generation_name(name) || !hex_digest(digest)) {
        throw InventoryError("bad_feed_manifest");
    }
    const auto built = text_field(generation, "built");
    feed_age(config, built);
    const auto cache = home / name;
    auto validated = validated_db(config, cache, Seconds(config.inventory.timeout_seconds), stop);
    if (validated.at("built") != built || validated.at("db_schema") != generation.at("db_schema")) {
        throw InventoryError("feed_metadata_mismatch");
    }
    validated["generation"] = name;
    validated["archive_sha256"] = digest;
    validated["selection"] = "current";
    return {cache, std::move(validated)};
}

Feed select_feed(const Config& config, const fs::path& home, const std::atomic_bool& stop) {
    const auto manifest = load_feed_manifest(home, stop);
    try {
        auto feed = verify_generation(config, home, manifest.at("current"), stop);
        if (manifest.value("last_update", "") == "rejected") {
            feed.provenance["selection"] = "fallback_after_rejected_update";
        }
        return feed;
    } catch (const InventoryError& primary) {
        if (stop.load() || manifest.at("previous").is_null()) {
            throw;
        }
        try {
            auto feed = verify_generation(config, home, manifest.at("previous"), stop);
            feed.provenance["selection"] = "previous_generation";
            feed.provenance["current_failure"] = primary.what();
            return feed;
        } catch (const InventoryError&) {
            throw primary;
        }
    }
}

void prune_feed_dirs(const fs::path& home, const Json& manifest) {
    const auto referenced = [&](const char* key, const std::string& candidate) {
        const auto& slot = manifest.at(key);
        return !slot.is_null() && slot.value("generation", "") == candidate;
    };
    std::error_code ec;
    for (fs::directory_iterator it(home, ec), end; !ec && it != end; it.increment(ec)) {
        const auto name = it->path().filename().string();
        if (generation_name(name) && !referenced("current", name) &&
            !referenced("previous", name)) {
            std::error_code ignored;
            fs::remove_all(it->path(), ignored);
        }
    }
}

Json sbom_artifact(const Json& package, const std::string& id) {
    const auto& name = package.at("name");
    const auto& version = package.at("version");
    const auto& architecture = package.at("architecture");
    const auto& type = package.at("ecosystem");
    const auto& source = package.at("source");
    Json metadata;
    std::string metadata_type;
    if (type == "deb") {
        // Leave unknown source versions empty. The matcher can use the binary version.
        metadata = {{"package", name},
                    {"version", version},
                    {"source", source},
                    {"sourceVersion", package.at("source_version")},
                    {"architecture", architecture},
                    {"maintainer", ""},
                    {"installedSize", 0},
                    {"files", Json::array()}};
        metadata_type = "dpkg-db-entry";
    } else {
        metadata = {{"name", name},
                    {"version", version},
                    {"epoch", package.at("epoch")},
                    {"architecture", architecture},
                    {"release", package.at("release")},
                    {"sourceRpm", source},
                    {"size", 0},
                    {"vendor", ""},
                    {"files", Json::array()}};
        metadata_type = "rpm-db-entry";
    }
    return {{"id", id},
            {"name", name},
            {"version", package.at("installed_version")},
            {"type", type},
            {"foundBy", "waymark-inventory"},
            {"locations", Json::array()},
            {"licenses", Json::array()},
            {"language", ""},
            {"cpes", Json::array()},
            {"purl", ""},
            {"metadataType", metadata_type},
            {"metadata", std::move(metadata)}};
}

Json make_sbom(const Json& os, const std::string& distro, const std::string& release) {
    Json family = Json::array();
    if (distro == text_field(os, "id", true)) {
        std::istringstream items(text_field(os, "id_like", true));
        for (std::string item; items >> item;) {
            family.push_back(item);
        }
    }
    return {{"artifacts", Json::array()},
            {"artifactRelationships", Json::array()},
            {"source",
             {{"id", "waymark-inventory"},
              {"name", "inventory"},
              {"version", "1"},
              {"type", "directory"},
              {"metadata", {{"path", "/"}}}}},
            {"distro",
             {{"id", distro},
              {"idLike", std::move(family)},
              {"versionID", release},
              {"name", distro},
              {"version", release}}},
            {"descriptor",
             {{"name", "waymark"}, {"version", "0.1.0"}, {"configuration", Json::object()}}},
            {"schema", {{"version", sbom_version}, {"url", sbom_schema}}}};
}

void scan_packages(const Config& config, const Feed& feed, const Json& os,
                   const std::string& distro, const std::string& release,
                   const std::vector<const Json*>& packages, Findings& findings,
                   const std::atomic_bool& stop) {
    auto sbom = make_sbom(os, distro, release);
    std::unordered_map<std::string, const Json*> by_id;
    for (const auto* package : packages) {
        const auto id = sha256(package->dump());
        if (by_id.emplace(id, package).second) {
            sbom.at("artifacts").push_back(sbom_artifact(*package, id));
        }
    }
    TemporaryDirectory temporary(config.state_dir, "scan-XXXXXX");
    const auto path = temporary.path() / "inventory.json";
    const auto bytes = sbom.dump();
    if (bytes.size() > max_json_bytes) {
        throw InventoryError("sbom_size_limit");
    }
    write_private(path, bytes);

    const auto output =
        run_scanner(config, feed.cache, {"sbom:" + path.string(), "-o", "json"},
                    Seconds(config.inventory.timeout_seconds), max_json_bytes, stop);
    command_ok(output);
    const auto document = parse_json(output.out);
    const auto& description = document.at("descriptor");
    if (text_field(description, "version") != scanner_version) {
        throw InventoryError("unexpected_scanner_version");
    }
    const auto& db = description.at("db").at("status");
    if (db.at("built") != feed.provenance.at("built") ||
        db.at("schemaVersion") != feed.provenance.at("db_schema") ||
        !text_field(db, "error", true).empty()) {
        throw InventoryError("feed_metadata_mismatch");
    }
    if (text_field(document.at("distro"), "name", true).empty()) {
        throw InventoryError("distro_not_recognized_by_scanner");
    }
    const auto& matches = document.at("matches");
    if (!matches.is_array()) {
        throw InventoryError("bad_scanner_output");
    }
    for (const auto& row : matches) {
        const auto& vulnerability = row.at("vulnerability");
        const auto& artifact = row.at("artifact");
        const auto id = text_field(artifact, "id");
        const auto package = by_id.find(id);
        if (package == by_id.end() || artifact.at("name") != package->second->at("name") ||
            artifact.at("version") != package->second->at("installed_version")) {
            throw InventoryError("scanner_package_mismatch");
        }
        findings.add(*package->second, text_field(vulnerability, "id"),
                     text_field(vulnerability, "severity"), "grype",
                     text_field(vulnerability, "namespace", true));
    }
}

void scan_advisories(const Config& config, InventoryResult& result, Findings& findings,
                     const std::atomic_bool& stop) {
    const auto& packages = result.inventory.at("packages");
    const auto& os = result.inventory.at("os");
    bool homebrew = result.coverage.at("packages").value("ecosystem", "") == "homebrew";
    std::map<std::pair<std::string, std::string>, std::vector<const Json*>> groups;
    for (const auto& package : packages) {
        const auto type = text_field(package, "ecosystem");
        if (type == "homebrew") {
            homebrew = true;
            continue;
        }
        if (type != "deb" && type != "rpm") {
            throw InventoryError("unsupported_advisory_ecosystem");
        }
        groups[{text_field(package, "distro"), text_field(package, "distro_release")}].push_back(
            &package);
        if (groups.size() > 4) {
            throw InventoryError("too_many_distro_groups");
        }
    }
    if (homebrew && groups.empty()) {
        result.coverage["advisories"] =
            status("unsupported", "homebrew_advisory_coverage_unverified");
        return;
    }
    if (groups.empty()) {
        groups[{text_field(os, "id"), text_field(os, "version_id")}] = {};
    }
    if (config.inventory.scanner.empty()) {
        throw InventoryError("scanner_not_configured");
    }
    const auto home = config.state_dir / "feed";
    const FeedLock lock(config.state_dir, "feed.lock", false,
                        Seconds(config.inventory.timeout_seconds), stop);
    auto feed = select_feed(config, home, stop);
    result.provenance["feed"] = feed.provenance;
    result.provenance["scanner"] = {{"source", "grype"},
                                    {"version", scanner_version},
                                    {"sbom_schema", sbom_version},
                                    {"authoritative", true}};
    for (const auto& [identity, group] : groups) {
        scan_packages(config, feed, os, identity.first, identity.second, group, findings, stop);
    }
    if (homebrew) {
        result.coverage["advisories"]["homebrew"] =
            status("unsupported", "homebrew_advisory_coverage_unverified");
    }
}

Json fixture_packages(const Json& fixture, const Json& os) {
    const auto& rows = fixture.at("packages");
    if (!rows.is_array() || rows.size() > max_package_count) {
        throw InventoryError("bad_package_fixture");
    }
    Json packages = Json::array();
    for (const auto& row : rows) {
        packages.push_back(normalize_package(row, os, text_field(row, "ecosystem")));
    }
    return packages;
}

void load_fixture(const Config& config, InventoryResult& result, const std::atomic_bool& stop) {
    try {
        const auto contents = read_text(config.inventory.packages_fixture, max_json_bytes, stop);
        const auto fixture = parse_json(contents);
        const auto& os = fixture.at("os");
        text_field(os, "id");
        text_field(os, "version_id");
        result.inventory["packages"] = fixture_packages(fixture, os);
        result.inventory["os"] = os;
        result.coverage["os"] = status("complete");
        result.coverage["ports"] = status("not_configured", "package_fixture_only");
        result.coverage["packages"] = status("complete");
        if (!result.inventory["packages"].empty() &&
            std::ranges::all_of(result.inventory["packages"], [](const Json& package) {
                return package.at("ecosystem") == "homebrew";
            })) {
            result.coverage["packages"]["ecosystem"] = "homebrew";
        }
        result.provenance["collector"] = {{"source", "fixture"}, {"sha256", sha256(contents)}};
    } catch (const InventoryError& error) {
        result.coverage["packages"] = status("degraded", error.what());
    } catch (const Json::exception&) {
        result.coverage["packages"] = status("degraded", "bad_package_fixture");
    }
}

void collect_live(const Config& config, InventoryResult& result, const std::atomic_bool& stop) {
    if (config.inventory.collector.empty()) {
        return;
    }
    try {
        const auto rows = query(config, "SELECT version FROM osquery_info", stop);
        if (rows.size() != 1 || text_field(rows.front(), "version") != collector_version) {
            throw InventoryError("unexpected_collector_version");
        }
        const auto collected = std::chrono::duration_cast<Seconds>(
            std::chrono::system_clock::now().time_since_epoch());
        result.provenance["collector"] = {{"source", "osquery"},
                                          {"version", collector_version},
                                          {"collected_at_unix", collected.count()}};
    } catch (const InventoryError& error) {
        for (const auto* area : {"os", "ports", "packages"}) {
            result.coverage[area] = status("degraded", error.what());
        }
        return;
    }
    auto& inventory = result.inventory;
    try {
        auto rows = query(config,
                          "SELECT name,version,platform AS id,platform_like AS id_like,arch,"
                          "codename,build FROM os_version",
                          stop);
        if (rows.size() != 1) {
            throw InventoryError("os_metadata_unavailable");
        }
        inventory["os"] = rows.front();
        populate_release(inventory["os"], stop);
        result.coverage["os"] = status("complete");
    } catch (const InventoryError& error) {
        result.coverage["os"] = status("degraded", error.what());
    }

    try {
        inventory["ports"] = query(config,
                                   "SELECT DISTINCT port,protocol FROM listening_ports "
                                   "WHERE port>0 ORDER BY port,protocol LIMIT 4097",
                                   stop);
        auto& ports = inventory["ports"];
        if (ports.size() > 4096) {
            ports.erase(4096);
            result.coverage["ports"] = status("degraded", "port_count_limit");
        } else {
            result.coverage["ports"] = status("complete");
        }
    } catch (const InventoryError& error) {
        result.coverage["ports"] = status("degraded", error.what());
    }

    try {
        auto ecosystem = config.inventory.ecosystem;
        if (ecosystem == "auto") {
            ecosystem = native_ecosystem(inventory["os"]);
        }
        if (ecosystem.empty()) {
            result.coverage["packages"] = status("unsupported", "package_ecosystem_unverified");
            return;
        }
        inventory["packages"] = collect_packages(config, inventory.at("os"), ecosystem, stop);
        result.coverage["packages"] = status("complete");
        result.coverage["packages"]["ecosystem"] = ecosystem;
    } catch (const InventoryError& error) {
        result.coverage["packages"] = status("degraded", error.what());
    }
}

}  // namespace

InventoryResult inventory_scan(const Config& config, const std::atomic_bool& stop) {
    InventoryResult result{
        Json{{"os", Json::object()}, {"ports", Json::array()}, {"packages", Json::array()}},
        Json{{"os", status("not_configured")},
             {"ports", status("not_configured")},
             {"packages", status("not_configured")},
             {"advisories", status("not_configured")}},
        Json::object(), Json::array()};
    try {
        if (config.inventory.packages_fixture.empty()) {
            collect_live(config, result, stop);
        } else {
            load_fixture(config, result, stop);
        }
    } catch (const Json::exception&) {
        result.coverage["packages"] = status("degraded", "bad_collector_output");
    }

    const auto& packages = result.coverage.at("packages");
    if (packages.at("status") != "complete") {
        if (packages.at("status") != "not_configured") {
            result.coverage["advisories"] = status("degraded", "package_inventory_unavailable");
        }
        return result;
    }
    try {
        Findings findings(std::max(1U, config.inventory.max_findings));
        result.coverage["advisories"] = status("complete");
        if (config.inventory.advisories_fixture.empty()) {
            scan_advisories(config, result, findings, stop);
        } else {
            match_curated(config, result.inventory.at("packages"), findings, result, stop);
            if (packages.value("ecosystem", "") == "homebrew") {
                result.coverage["advisories"] =
                    status("unsupported", "homebrew_advisory_coverage_unverified");
            }
        }
        findings.finish(result);
    } catch (const InventoryError& error) {
        result.coverage["advisories"] = status("degraded", error.what());
    } catch (const Json::exception&) {
        result.coverage["advisories"] = status("degraded", "bad_advisory_output");
    } catch (const std::invalid_argument&) {
        result.coverage["advisories"] = status("degraded", "malformed_package_or_range_version");
    } catch (const fs::filesystem_error&) {
        result.coverage["advisories"] = status("degraded", "state_unavailable");
    }
    return result;
}

void update_feed(const Config& config, const fs::path& archive, std::string_view expected_sha256,
                 const std::atomic_bool& stop) {
    if (config.inventory.scanner.empty()) {
        throw InventoryError("scanner_not_configured");
    }
    const auto timeout = Seconds(config.inventory.timeout_seconds);
    const FeedLock import_lock(config.state_dir, "feed-update.lock", true, timeout, stop);
    const auto home = config.state_dir / "feed";
    if (mkdir(home.c_str(), 0700) != 0 && errno != EEXIST) {
        throw InventoryError("state_unavailable");
    }
    struct stat metadata {};
    if (lstat(home.c_str(), &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
        metadata.st_uid != geteuid() || (metadata.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        throw InventoryError("feed_directory_not_private");
    }

    // Hydration runs privately while scanners continue reading the selected generation.
    constexpr auto import_timeout = Seconds(300);
    TemporaryDirectory stage(home, "stage-XXXXXX");
    TemporaryDirectory input(home, "archive-XXXXXX");
    const auto archive_copy = input.path() / archive.filename();
    Json generation;
    try {
        stage_verified_archive(archive, archive_copy, expected_sha256, stop);
        verify_scanner(config, stage.path(), timeout, stop);
        const auto imported =
            run_scanner(config, stage.path(), {"db", "import", archive_copy.string()},
                        import_timeout, 1 * 1024 * 1024, stop);
        command_ok(imported);
        generation = validated_db(config, stage.path(), import_timeout, stop);
    } catch (...) {
        try {
            const FeedLock lock(config.state_dir, "feed.lock", true, timeout, stop);
            auto manifest = load_feed_manifest(home, stop);
            manifest["last_update"] = "rejected";
            publish_manifest(home, manifest);
        } catch (...) {
            // Preserve the import failure if the status marker could not be saved.
        }
        throw;
    }

    const FeedLock lock(config.state_dir, "feed.lock", true, timeout, stop);
    auto manifest = load_feed_manifest(home, stop);
    const auto& current = manifest.at("current");
    if (!current.is_null() &&
        parse_built(text_field(generation, "built")) < parse_built(text_field(current, "built"))) {
        manifest["last_update"] = "rejected";
        publish_manifest(home, manifest);
        throw InventoryError("feed_generation_regression");
    }
    const auto name = "gen-" + stage.path().filename().string().substr(6);
    generation.erase("age_seconds");
    generation["generation"] = name;
    generation["archive_sha256"] = expected_sha256;
    prune_feed_dirs(home, manifest);
    fs::rename(stage.path(), home / name);
    sync_directory(home);
    manifest["previous"] = manifest.at("current");
    manifest["current"] = std::move(generation);
    manifest["last_update"] = "activated";
    publish_manifest(home, manifest);
    prune_feed_dirs(home, manifest);
}

}  // namespace waymark
