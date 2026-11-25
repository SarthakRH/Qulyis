#pragma once
#include <atomic>
#include <chrono>
#include <filesystem>
#include <memory>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace waymark {
using Json = nlohmann::json;
namespace fs = std::filesystem;
using Seconds = std::chrono::seconds;

struct Root {
    std::string id;
    fs::path path;
    std::vector<std::string> exclude;
    bool operator==(const Root&) const = default;
};

struct Hashing {
    unsigned workers = 2;
    unsigned queue_capacity = 256;
    unsigned cache_capacity = 4096;
    unsigned max_entries = 100000;
    unsigned deadline_seconds = 30;
    unsigned full_rehash_every = 20;
    uint64_t max_file_bytes = 52428800;
};

struct InventoryOptions {
    fs::path collector, scanner, packages_fixture, advisories_fixture;
    std::string ecosystem = "auto";
    unsigned timeout_seconds = 10;
    unsigned max_findings = 1024;
    unsigned feed_max_age_hours = 168;
};

struct ReportOptions {
    std::string mode = "local", url, agent_id, key_id;
    fs::path key_file, ca_file;
    unsigned max_rows = 128, max_bytes = 16777216, timeout_seconds = 5;
};

struct Config {
    std::vector<Root> roots;
    fs::path state_dir, baseline_key;
    Hashing hashing;
    InventoryOptions inventory;
    ReportOptions reporting;
    unsigned interval_seconds = 60, debounce_seconds = 1, shutdown_seconds = 15;
};

struct ProcessResult {
    int exit_code = -1;
    std::string out, err, error;
};
ProcessResult run_process(const fs::path& executable, const std::vector<std::string>& args,
                          const std::vector<std::string>& environment, Seconds timeout,
                          size_t max_bytes, const std::atomic_bool& stop);

struct InventoryResult {
    Json inventory, coverage, provenance, findings;
};
InventoryResult inventory_scan(const Config&, const std::atomic_bool&);
void update_feed(const Config&, const fs::path& archive, std::string_view expected_sha256,
                 const std::atomic_bool&);
int compare_version(std::string_view ecosystem, std::string_view a, std::string_view b);

struct IntegrityResult {
    Json files = Json::array(), coverage = Json::object(), counters = Json::object();
    bool complete = true;
};
class Integrity {
   public:
    explicit Integrity(const Hashing&);
    ~Integrity();
    IntegrityResult scan(const std::vector<Root>&, const std::atomic_bool&);

   private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

struct Wake {
    bool dirty = false, overflow = false, reload = false, stop = false;
    bool degraded = false;
};
class Watcher {
   public:
    explicit Watcher(const std::vector<Root>&);
    ~Watcher();
    Wake wait(std::chrono::milliseconds);

   private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
void prepare_signals();
void apply_process_limits();
Json resource_usage();

std::string sha256(std::string_view);
std::string read_private_key(const fs::path&);
class State {
   public:
    explicit State(const fs::path&);
    ~State();
    std::string instance_id();
    bool has_capacity(const ReportOptions&);
    Json commit_report(const ReportOptions&, const Json&);
    Json baseline_changes(const Config&, const IntegrityResult&);
    void approve_baseline(const Config&, const IntegrityResult&, bool replace);
    // Runs one attempt if eligible. Use a separate State connection in the delivery thread.
    void deliver(const ReportOptions&, const std::atomic_bool&);

   private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

Config parse_config(std::string_view text, const fs::path& base);
Config load_config(const fs::path&);
}  // namespace waymark
