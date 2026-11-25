#include <curl/curl.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <csignal>
#include <ctime>
#include <future>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <thread>

#include "waymark/agent.hpp"

namespace {
using namespace waymark;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

std::string timestamp() {
    const auto now = std::time(nullptr);
    std::tm utc{};
    gmtime_r(&now, &utc);
    char buffer[32]{};
    std::strftime(buffer, sizeof buffer, "%Y-%m-%dT%H:%M:%SZ", &utc);
    return buffer;
}

void log(std::string_view level, std::string_view event, Json detail = Json::object()) {
    static std::mutex output;
    detail["timestamp"] = timestamp();
    detail["level"] = level;
    detail["component"] = "service";
    detail["event"] = event;
    const std::lock_guard lock(output);
    std::cerr << detail.dump() << '\n';
}

class Lock {
   public:
    explicit Lock(const fs::path& state) {
        if (fs::canonical(state.parent_path()) != state.parent_path()) {
            throw std::runtime_error("state parent must be canonical");
        }
        if (::mkdir(state.c_str(), 0700) != 0 && errno != EEXIST) {
            throw std::runtime_error("state unavailable: create a private service state directory");
        }
        struct stat info {};
        if (::lstat(state.c_str(), &info) != 0 || !S_ISDIR(info.st_mode) ||
            info.st_uid != ::geteuid() || (info.st_mode & 077) != 0) {
            throw std::runtime_error(
                "state directory must be private and owned by the service account");
        }
        fd_ = ::open((state / "agent.lock").c_str(),
                     O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
        if (fd_ < 0) {
            throw std::runtime_error("state lock unavailable");
        }
        if (::fstat(fd_, &info) != 0 || !S_ISREG(info.st_mode) || info.st_nlink != 1 ||
            info.st_uid != ::geteuid() || (info.st_mode & 077) != 0) {
            fail("state lock must be private and owned by the service account");
        }
        if (::flock(fd_, LOCK_EX | LOCK_NB) != 0) {
            fail("state is already locked by an agent");
        }
        const auto pid = std::to_string(::getpid()) + "\n";
        if (::ftruncate(fd_, 0) != 0 ||
            ::write(fd_, pid.data(), pid.size()) != static_cast<ssize_t>(pid.size())) {
            fail("state lock PID write failed");
        }
    }
    ~Lock() { ::close(fd_); }
    Lock(const Lock&) = delete;
    Lock& operator=(const Lock&) = delete;

   private:
    [[noreturn]] void fail(const char* reason) {
        ::close(fd_);
        throw std::runtime_error(reason);
    }
    int fd_ = -1;
};

struct CurlRuntime {
    CurlRuntime() {
        if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
            throw std::runtime_error("network runtime unavailable");
        }
    }
    ~CurlRuntime() { curl_global_cleanup(); }
};

void preflight(const Config& config) {
    for (const auto& root : config.roots) {
        if (fs::canonical(root.path) != root.path) {
            throw std::runtime_error("monitored root contains a symlink or noncanonical component");
        }
    }
    if (fs::canonical(config.state_dir) != config.state_dir) {
        throw std::runtime_error("state path contains a symlink or noncanonical component");
    }
    if (!config.baseline_key.empty()) {
        const auto baseline = read_private_key(config.baseline_key);
        if (config.reporting.mode == "https" &&
            baseline == read_private_key(config.reporting.key_file)) {
            throw std::runtime_error("baseline and reporting keys must differ");
        }
    } else if (config.reporting.mode == "https") {
        static_cast<void>(read_private_key(config.reporting.key_file));
    }
}

class ReportOutputError : public std::runtime_error {
   public:
    ReportOutputError() : std::runtime_error("report output unavailable") {}
};

void emit(const Json& report) {
    std::cout.clear();
    std::cout << report.dump(-1, ' ', false, Json::error_handler_t::replace) << std::endl;
    if (!std::cout) {
        throw ReportOutputError();
    }
}

void scan(State& state, const Config& config, Integrity& integrity, unsigned generation,
          const std::atomic_bool& stop) {
    const auto start = timestamp();
    const auto id = state.instance_id();
    const auto unique = sha256(id + ":" + std::to_string(Clock::now().time_since_epoch().count()));
    auto files = integrity.scan(config.roots, stop);
    auto inventory = inventory_scan(config, stop);
    auto baseline = state.baseline_changes(config, files);
    Json report{
        {"schema_version", 1},
        {"scan_id", unique},
        {"instance_id", id},
        {"started_at", start},
        {"finished_at", timestamp()},
        {"config_generation", generation},
        {"complete",
         files.complete && !stop.load() &&
             inventory.coverage.value("packages", Json::object()).value("status", "") ==
                 "complete" &&
             inventory.coverage.value("advisories", Json::object()).value("status", "") ==
                 "complete"},
        {"interrupted", stop.load()},
        {"inventory", std::move(inventory.inventory)},
        {"coverage",
         {{"files", std::move(files.coverage)}, {"inventory", std::move(inventory.coverage)}}},
        {"provenance", std::move(inventory.provenance)},
        {"files", std::move(files.files)},
        {"findings",
         {{"files", baseline.value("findings", Json::array())},
          {"advisories", std::move(inventory.findings)}}},
        {"baseline", std::move(baseline)},
        {"counters", std::move(files.counters)},
        {"resources", resource_usage()}};
    emit(state.commit_report(config.reporting, report));
}

bool same_stream(const Config& a, const Config& b) {
    return a.state_dir == b.state_dir && a.reporting.mode == b.reporting.mode &&
           a.reporting.agent_id == b.reporting.agent_id && a.reporting.url == b.reporting.url;
}

class DeliveryThread {
   public:
    explicit DeliveryThread(std::atomic_bool& cancelled) : cancelled_(cancelled) {}
    ~DeliveryThread() { finish(); }
    void finish() {
        cancelled_.store(true);
        if (worker.joinable()) {
            worker.join();
        }
    }
    std::thread worker;

   private:
    std::atomic_bool& cancelled_;
};

void serve(const fs::path& file, Config initial) {
    prepare_signals();
    auto config = std::make_shared<const Config>(std::move(initial));
    preflight(*config);
    unsigned generation = 1;
    auto watcher = std::make_unique<Watcher>(config->roots);
    auto integrity = std::make_shared<Integrity>(config->hashing);
    State state(config->state_dir);
    std::mutex delivery_mutex;
    auto delivery_config = config;
    std::atomic_bool cancelled = false;
    std::atomic_bool delivery_stopped = false;
    DeliveryThread delivery(delivery_stopped);
    if (config->reporting.mode == "https") {
        delivery.worker = std::thread([&, directory = config->state_dir] {
            try {
                State sender(directory);
                bool reported_error = false;
                while (!delivery_stopped.load()) {
                    try {
                        std::shared_ptr<const Config> settings;
                        {
                            const std::lock_guard lock(delivery_mutex);
                            settings = delivery_config;
                        }
                        sender.deliver(settings->reporting, delivery_stopped);
                        reported_error = false;
                    } catch (const std::exception&) {
                        if (!reported_error) {
                            log("error", "delivery_degraded");
                        }
                        reported_error = true;
                    }
                    for (int step = 0; step < 5 && !delivery_stopped.load(); ++step) {
                        std::this_thread::sleep_for(100ms);
                    }
                }
            } catch (const std::exception&) {
                log("error", "delivery_state_unavailable");
            }
        });
    }

    std::future<void> job;
    auto next = Clock::now();
    bool backpressure = false;
    std::optional<std::chrono::steady_clock::time_point> shutdown;
    log("info", "watch_started", {{"config_generation", generation}});
    while (true) {
        if (job.valid() && job.wait_for(0ms) == std::future_status::ready) {
            try {
                job.get();
            } catch (const ReportOutputError&) {
                log("error", "report_output_unavailable", {{"config_generation", generation}});
            } catch (const std::exception&) {
                log("error", "scan_failed", {{"config_generation", generation}});
            }
        }
        if (shutdown && !job.valid()) {
            break;
        }
        if (shutdown && Clock::now() >= *shutdown) {
            log("error", "shutdown_deadline_exceeded");
            std::_Exit(1);
        }

        Wake wake{};
        try {
            wake = watcher->wait(100ms);
        } catch (const std::exception&) {
            log("error", "watch_unavailable");
            cancelled.store(true);
            delivery_stopped.store(true);
            delivery.finish();
            throw;
        }
        if (wake.stop && !shutdown) {
            cancelled.store(true);
            delivery_stopped.store(true);
            shutdown = Clock::now() + Seconds(config->shutdown_seconds);
        }
        if (shutdown) {
            continue;
        }
        if (wake.overflow || wake.degraded) {
            log("warning", wake.overflow ? "watch_overflow" : "watch_degraded",
                {{"config_generation", generation}});
        }
        if (wake.dirty || wake.overflow) {
            next = std::min(next, Clock::now() + Seconds(config->debounce_seconds));
        }
        if (wake.reload) {
            try {
                auto candidate = std::make_shared<const Config>(load_config(file));
                if (!same_stream(*candidate, *config)) {
                    throw std::runtime_error(
                        "state path and report stream require a service restart");
                }
                preflight(*candidate);
                auto new_watch = std::make_unique<Watcher>(candidate->roots);
                auto new_integrity = std::make_shared<Integrity>(candidate->hashing);
                watcher = std::move(new_watch);
                integrity = std::move(new_integrity);
                config = std::move(candidate);
                {
                    const std::lock_guard lock(delivery_mutex);
                    delivery_config = config;
                }
                ++generation;
                next = Clock::now();
                log("info", "config_activated", {{"config_generation", generation}});
            } catch (const std::exception& error) {
                log("warning", "config_rejected",
                    {{"config_generation", generation}, {"reason", error.what()}});
            }
        }
        if (!job.valid() && Clock::now() >= next) {
            bool capacity = false;
            try {
                capacity = state.has_capacity(config->reporting);
            } catch (const std::exception&) {
                log("error", "outbox_state_unavailable");
            }
            if (capacity) {
                if (backpressure) {
                    log("info", "outbox_recovered");
                }
                backpressure = false;
                next = Clock::now() + Seconds(config->interval_seconds);
                job = std::async(std::launch::async,
                                 [&state, &cancelled, config, integrity, generation] {
                                     scan(state, *config, *integrity, generation, cancelled);
                                 });
            } else {
                if (!backpressure) {
                    log("warning", "outbox_backpressure");
                }
                backpressure = true;
                next = Clock::now() + 1s;
            }
        }
    }
    delivery.finish();
    log("info", "service_stopped");
}

[[noreturn]] void usage() {
    throw std::runtime_error(
        "usage: waymark config check | scan --once | serve | baseline init | baseline accept | "
        "feed update [--archive PATH --sha256 HEX], with --config PATH");
}

int run(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--version") {
        std::cout << "Waymark 0.1.0\n";
        return 0;
    }
    if (argc < 4) {
        usage();
    }
    const std::string_view command = argv[1];
    int first_option = 2;
    std::string_view action;
    if (command != "serve") {
        action = argv[2];
        first_option = 3;
    }
    fs::path config_file, archive;
    std::string digest;
    for (int index = first_option; index + 1 < argc; index += 2) {
        const std::string_view option = argv[index];
        if (option == "--config" && config_file.empty()) {
            config_file = argv[index + 1];
        } else if (command == "feed" && option == "--archive" && archive.empty()) {
            archive = argv[index + 1];
        } else if (command == "feed" && option == "--sha256" && digest.empty()) {
            digest = argv[index + 1];
        } else {
            usage();
        }
    }
    const bool baseline = command == "baseline" && (action == "init" || action == "accept");
    const bool once = command == "scan" && action == "--once";
    const bool feed =
        command == "feed" && action == "update" && !archive.empty() && !digest.empty();
    const bool check = command == "config" && action == "check";
    if (config_file.empty() || (argc - first_option) % 2 != 0 ||
        !(baseline || once || feed || check || command == "serve")) {
        usage();
    }
    config_file = fs::absolute(config_file).lexically_normal();
    auto config = load_config(config_file);
    if (check) {
        emit({{"status", "valid"}, {"schema_version", 1}});
        return 0;
    }
    ::umask(0077);
    apply_process_limits();
    const CurlRuntime curl;
    const Lock lock(config.state_dir);
    if (command == "serve") {
        serve(config_file, std::move(config));
        return 0;
    }
    preflight(config);
    const std::atomic_bool stop = false;
    if (feed) {
        update_feed(config, archive, digest, stop);
        emit({{"status", "activated"}});
        return 0;
    }
    State state(config.state_dir);
    Integrity integrity(config.hashing);
    if (once) {
        scan(state, config, integrity, 1, stop);
    } else {
        state.approve_baseline(config, integrity.scan(config.roots, stop), action == "accept");
        emit({{"status", "approved"}});
    }
    return 0;
}
}  // namespace

int main(int argc, char** argv) {
    try {
        if (std::signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
            throw std::runtime_error("could not handle broken report pipes");
        }
        return run(argc, argv);
    } catch (const std::exception& error) {
        log("error", "command_failed", {{"reason", error.what()}});
        return 1;
    }
}
