#include <dirent.h>
#include <poll.h>
#include <pthread.h>
#include <spawn.h>
#include <sys/resource.h>
#include <sys/wait.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <csignal>
#include <fstream>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <thread>

#include "posix.hpp"
#include "waymark/agent.hpp"

#ifdef __linux__
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/signalfd.h>
#elif defined(__APPLE__)
#include <CoreServices/CoreServices.h>
#include <dispatch/dispatch.h>
#include <sys/event.h>
#endif

namespace waymark {
namespace {

using posix::fail;
using posix::Fd;
using Clock = std::chrono::steady_clock;

sigset_t service_signals() {
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGTERM);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGHUP);
    return signals;
}

void checked(int error, std::string_view operation) {
    if (error != 0) {
        fail(operation, error);
    }
}

void flag(int fd, int get, int set, int bit) {
    const int existing = fcntl(fd, get);
    if (existing == -1 || fcntl(fd, set, existing | bit) == -1) {
        fail("set descriptor flags");
    }
}

std::array<Fd, 2> make_pipe() {
    std::array<int, 2> ids{};
#ifdef __linux__
    if (pipe2(ids.data(), O_CLOEXEC) == -1) {
        fail("create subprocess pipe");
    }
#else
    if (pipe(ids.data()) == -1) {
        fail("create subprocess pipe");
    }
#endif
    std::array<Fd, 2> result{Fd(ids[0]), Fd(ids[1])};
    for (auto& fd : result) {
        if (fd.get() <= STDERR_FILENO) {
            Fd moved(fcntl(fd.get(), F_DUPFD_CLOEXEC, STDERR_FILENO + 1));
            if (!moved) {
                fail("move pipe above standard descriptors");
            }
            fd = std::move(moved);
        }
#ifndef __linux__
        flag(fd.get(), F_GETFD, F_SETFD, FD_CLOEXEC);
#endif
    }
    flag(result[0].get(), F_GETFL, F_SETFL, O_NONBLOCK);
    return result;
}

class SpawnActions {
   public:
    SpawnActions() {
        checked(posix_spawn_file_actions_init(&actions), "create spawn file actions");
    }
    ~SpawnActions() { posix_spawn_file_actions_destroy(&actions); }
    SpawnActions(const SpawnActions&) = delete;
    SpawnActions& operator=(const SpawnActions&) = delete;
    posix_spawn_file_actions_t actions;
};

class SpawnAttributes {
   public:
    SpawnAttributes() { checked(posix_spawnattr_init(&attributes), "create spawn attributes"); }
    ~SpawnAttributes() { posix_spawnattr_destroy(&attributes); }
    SpawnAttributes(const SpawnAttributes&) = delete;
    SpawnAttributes& operator=(const SpawnAttributes&) = delete;
    posix_spawnattr_t attributes;
};

class Child {
   public:
    explicit Child(pid_t pid) : pid_(pid) {}
    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;
    ~Child() {
        if (pid_ > 0) {
            terminate_and_reap();
        }
    }

    std::optional<int> poll_exit() {
        siginfo_t status{};
        if (waitid(P_PID, static_cast<id_t>(pid_), &status, WEXITED | WNOHANG | WNOWAIT) != 0) {
            if (errno == EINTR) {
                return std::nullopt;
            }
            // ECHILD means another reaper owns this process and the PID cannot be signaled.
            if (errno == ECHILD) {
                pid_ = -1;
            }
            fail("inspect subprocess exit");
        }
        if (status.si_pid == 0) {
            return std::nullopt;
        }
        const auto exit_code =
            status.si_code == CLD_EXITED ? status.si_status : 128 + status.si_status;
        terminate_and_reap();
        return exit_code;
    }

   private:
    void terminate_and_reap() noexcept {
        // The unreaped leader reserves the process group ID while descendants are terminated.
        kill(-pid_, SIGKILL);
        int status = 0;
        while (waitpid(pid_, &status, 0) == -1 && errno == EINTR) {
        }
        pid_ = -1;
    }

    pid_t pid_;
};

std::vector<char*> c_arguments(std::vector<std::string>& strings) {
    std::vector<char*> values;
    values.reserve(strings.size() + 1);
    for (auto& text : strings) {
        if (text.find(char{}) != text.npos) {
            fail("subprocess argument contains NUL", EINVAL);
        }
        values.push_back(text.data());
    }
    values.push_back(nullptr);
    return values;
}

constexpr auto max_poll_slice = std::chrono::milliseconds(50);
int poll_delay(Clock::time_point deadline) {
    const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
    return static_cast<int>(
        std::clamp(remaining, std::chrono::milliseconds(0), max_poll_slice).count());
}

#ifdef __linux__
constexpr uint32_t watch_mask = IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO |
                                IN_CLOSE_WRITE | IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF |
                                IN_UNMOUNT | IN_ONLYDIR;
constexpr uint32_t structural_mask = IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO;
constexpr uint32_t invalidated_mask = IN_IGNORED | IN_MOVE_SELF | IN_DELETE_SELF | IN_UNMOUNT;
struct WatchBudget {
    unsigned directories = 8192;
    unsigned entries = 100000;
    Clock::time_point deadline = Clock::now() + Seconds(3);

    bool available() const { return directories != 0 && entries != 0 && Clock::now() < deadline; }
};

void epoll_add(int queue, int fd) {
    epoll_event event{};
    event.events = EPOLLIN;
    event.data.fd = fd;
    if (epoll_ctl(queue, EPOLL_CTL_ADD, fd, &event) == -1) {
        fail("register event descriptor");
    }
}

struct DirClose {
    void operator()(DIR* dir) const noexcept { closedir(dir); }
};

struct WatchScope {
    bool recursive = false;
    std::set<std::string, std::less<>> children;
};
using WatchScopes = std::map<int, WatchScope>;

int register_watch(int events, const Fd& directory) {
    const auto proc_path = "/proc/self/fd/" + std::to_string(directory.get());
    return inotify_add_watch(events, proc_path.c_str(), watch_mask);
}

bool excluded_directory(const Root& root, const std::string& relative) {
    return std::any_of(root.exclude.begin(), root.exclude.end(), [&](const std::string& path) {
        return relative == path || (relative.size() > path.size() && relative[path.size()] == '/' &&
                                    relative.starts_with(path));
    });
}

void watch_tree(int events, Fd root, const Root& config, const std::string& relative,
                unsigned depth, WatchBudget& budget, bool& degraded, WatchScopes& scopes) {
    if (depth >= 64 || !budget.available()) {
        degraded = true;
        return;
    }
    --budget.directories;
    const int descriptor = register_watch(events, root);
    if (descriptor == -1) {
        degraded = true;
        return;
    }
    scopes[descriptor].recursive = true;
    DIR* stream = fdopendir(root.get());
    if (stream == nullptr) {
        degraded = true;
        return;
    }
    root.release();
    const std::unique_ptr<DIR, DirClose> owned(stream);
    while (budget.available()) {
        errno = 0;
        const dirent* entry = readdir(stream);
        if (entry == nullptr) {
            degraded |= errno != 0;
            return;
        }
        const std::string_view name(entry->d_name);
        if (name == "." || name == "..") {
            continue;
        }
        --budget.entries;
        if (entry->d_type != DT_DIR && entry->d_type != DT_UNKNOWN) {
            continue;
        }
        const auto path = relative.empty() ? std::string(name) : relative + "/" + std::string(name);
        if (excluded_directory(config, path)) {
            continue;
        }
        Fd child(openat(dirfd(stream), entry->d_name, posix::directory_flags));
        if (child) {
            watch_tree(events, std::move(child), config, path, depth + 1, budget, degraded, scopes);
        } else if (errno != ENOENT && errno != ENOTDIR && errno != ELOOP) {
            degraded = true;
        }
    }
    degraded = true;
}
#endif

}  // namespace

ProcessResult run_process(const fs::path& executable, const std::vector<std::string>& args,
                          const std::vector<std::string>& environment, Seconds timeout,
                          size_t max_bytes, const std::atomic_bool& stop) {
    ProcessResult result;
    if (!executable.is_absolute() || timeout <= Seconds::zero() || max_bytes == 0) {
        result.error = "process_invalid_options";
        return result;
    }
    if (stop.load()) {
        result.error = "process_cancelled";
        return result;
    }
    try {
        auto stdout_pipe = make_pipe();
        auto stderr_pipe = make_pipe();
        SpawnActions actions;
        checked(posix_spawn_file_actions_addopen(&actions.actions, STDIN_FILENO, "/dev/null",
                                                 O_RDONLY, 0),
                "redirect subprocess standard input");
        checked(
            posix_spawn_file_actions_adddup2(&actions.actions, stdout_pipe[1].get(), STDOUT_FILENO),
            "redirect subprocess standard output");
        checked(
            posix_spawn_file_actions_adddup2(&actions.actions, stderr_pipe[1].get(), STDERR_FILENO),
            "redirect subprocess standard error");
        for (const auto* pipe : {&stdout_pipe, &stderr_pipe}) {
            for (const auto& fd : *pipe) {
                checked(posix_spawn_file_actions_addclose(&actions.actions, fd.get()),
                        "close inherited pipe");
            }
        }
#ifdef __GLIBC__
#if __GLIBC_PREREQ(2, 34)
        checked(posix_spawn_file_actions_addclosefrom_np(&actions.actions, STDERR_FILENO + 1),
                "close remaining child descriptors");
#endif
#endif
        SpawnAttributes attributes;
        short flags = POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF;
#ifdef __APPLE__
        flags |= POSIX_SPAWN_CLOEXEC_DEFAULT;
#endif
        sigset_t mask;
        sigemptyset(&mask);
        auto defaults = service_signals();
        sigaddset(&defaults, SIGPIPE);
        checked(posix_spawnattr_setflags(&attributes.attributes, flags), "set spawn flags");
        checked(posix_spawnattr_setpgroup(&attributes.attributes, 0), "create subprocess group");
        checked(posix_spawnattr_setsigmask(&attributes.attributes, &mask),
                "unblock subprocess signals");
        checked(posix_spawnattr_setsigdefault(&attributes.attributes, &defaults),
                "reset subprocess signals");
        std::vector<std::string> argv{executable.string()};
        argv.insert(argv.end(), args.begin(), args.end());
        auto env = environment;
        auto argv_raw = c_arguments(argv);
        auto env_raw = c_arguments(env);
        pid_t pid = 0;
        const auto deadline = Clock::now() + timeout;
        checked(posix_spawn(&pid, argv.front().c_str(), &actions.actions, &attributes.attributes,
                            argv_raw.data(), env_raw.data()),
                "spawn configured executable");
        Child child(pid);
        stdout_pipe[1].reset();
        stderr_pipe[1].reset();

        std::array<pollfd, 2> pipes{pollfd{stdout_pipe[0].get(), POLLIN, 0},
                                    pollfd{stderr_pipe[0].get(), POLLIN, 0}};
        std::array<std::string*, 2> buffers{&result.out, &result.err};
        std::array<char, 8192> buffer{};
        size_t total = 0;
        while (!stop.load() && Clock::now() < deadline) {
            if (pipes[0].fd == -1 && pipes[1].fd == -1) {
                if (const auto exit = child.poll_exit()) {
                    result.exit_code = *exit;
                    return result;
                }
            }
            if (poll(pipes.data(), pipes.size(), poll_delay(deadline)) == -1) {
                if (errno == EINTR) {
                    continue;
                }
                fail("poll subprocess pipes");
            }
            for (size_t index = 0; index < pipes.size(); ++index) {
                auto& current = pipes[index];
                if (current.revents == 0) {
                    continue;
                }
                const auto count = read(current.fd, buffer.data(), buffer.size());
                if (count == 0) {
                    current.fd = -1;
                } else if (count > 0) {
                    const auto length = static_cast<size_t>(count);
                    if (length > max_bytes - total) {
                        result.error = "process_output_limit";
                        return result;
                    }
                    total += length;
                    buffers[index]->append(buffer.data(), length);
                } else if (errno != EAGAIN && errno != EINTR) {
                    fail("read subprocess output");
                }
            }
        }
        result.error = stop.load() ? "process_cancelled" : "process_timeout";
    } catch (const std::system_error&) {
        result.error = "process_unavailable";
    }
    return result;
}

void apply_process_limits() {
    struct rlimit files {};
    if (getrlimit(RLIMIT_NOFILE, &files) != 0) {
        fail("read descriptor limit");
    }
    files.rlim_cur = std::min<rlim_t>(files.rlim_cur, 1024);
    if (setrlimit(RLIMIT_NOFILE, &files) != 0) {
        fail("apply descriptor limit");
    }
}

Json resource_usage() {
    Json counters{{"effective_uid", geteuid()}};
    struct rlimit files {};
    if (getrlimit(RLIMIT_NOFILE, &files) == 0) {
        counters["open_files_soft"] = files.rlim_cur;
        counters["open_files_hard"] = files.rlim_max;
    }
    struct rlimit cores {};
    if (getrlimit(RLIMIT_CORE, &cores) == 0) {
        counters["core_bytes_soft"] = cores.rlim_cur;
    }
    struct rusage stats {};
    if (getrusage(RUSAGE_SELF, &stats) == 0) {
#ifdef __linux__
        counters["peak_rss_bytes"] = static_cast<uint64_t>(stats.ru_maxrss) * 1024;
#else
        counters["peak_rss_bytes"] = stats.ru_maxrss;
#endif
    }
#ifdef __linux__
    std::ifstream status("/proc/self/status");
    std::string line;
    while (std::getline(status, line)) {
        if (line.starts_with("VmRSS:")) {
            std::istringstream value(line.substr(6));
            uint64_t kib = 0;
            if (value >> kib) {
                counters["rss_bytes"] = kib * 1024;
            }
            break;
        }
    }
#endif
    return counters;
}

#ifdef __linux__
void prepare_signals() {
    auto mask = service_signals();
    checked(pthread_sigmask(SIG_BLOCK, &mask, nullptr), "block service signals");
}

struct Watcher::Impl {
    explicit Impl(const std::vector<Root>& configured_roots)
        : roots(configured_roots), queue(epoll_create1(EPOLL_CLOEXEC)) {
        if (!queue) {
            fail("create event queue");
        }
        auto mask = service_signals();
        signal_fd = Fd(signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC));
        if (!signal_fd) {
            fail("subscribe to service signals");
        }
        epoll_add(queue.get(), signal_fd.get());
        refresh(true);
    }

    void refresh(bool startup) {
        Fd candidate(inotify_init1(IN_CLOEXEC | IN_NONBLOCK));
        if (!candidate) {
            fail("create directory watcher");
        }
        bool incomplete = false;
        WatchBudget budget;
        WatchScopes candidate_scopes;
        for (const auto& root : roots) {
            // Parent notifications cover replacements and restorations of a watched root.
            try {
                if (root.path.has_parent_path() && root.path.parent_path() != root.path) {
                    auto parent = posix::open_directory(root.path.parent_path().native());
                    const int descriptor = register_watch(candidate.get(), parent);
                    if (descriptor == -1) {
                        incomplete = true;
                    } else {
                        candidate_scopes[descriptor].children.insert(root.path.filename().native());
                    }
                }
                auto directory = posix::open_directory(root.path.native());
                const int descriptor = register_watch(candidate.get(), directory);
                if (descriptor == -1) {
                    fail("register watched root");
                }
                candidate_scopes[descriptor].recursive = true;
                watch_tree(candidate.get(), std::move(directory), root, {}, 0, budget, incomplete,
                           candidate_scopes);
            } catch (const std::system_error&) {
                if (startup) {
                    throw;
                }
                incomplete = true;
            }
        }
        epoll_add(queue.get(), candidate.get());
        events = std::move(candidate);
        scopes = std::move(candidate_scopes);
        degraded = incomplete;
    }

    void drain_events(Wake& wake) {
        alignas(inotify_event) std::array<char, 16384> buffer{};
        bool refresh_needed = false;
        // Bound each drain so a write flood cannot starve signals or the scheduler.
        for (unsigned iteration = 0; iteration < 8; ++iteration) {
            const auto count = read(events.get(), buffer.data(), buffer.size());
            if (count == -1 && (errno == EAGAIN || errno == EINTR)) {
                break;
            }
            if (count <= 0) {
                fail("read directory events");
            }
            size_t offset = 0;
            while (offset < static_cast<size_t>(count)) {
                const auto* event = reinterpret_cast<const inotify_event*>(buffer.data() + offset);
                offset += sizeof(inotify_event) + event->len;
                if ((event->mask & IN_Q_OVERFLOW) != 0) {
                    wake.dirty = true;
                    wake.overflow = true;
                    continue;
                }
                const auto watch = scopes.find(event->wd);
                const bool invalidated = (event->mask & invalidated_mask) != 0;
                const bool structural =
                    (event->mask & IN_ISDIR) != 0 && (event->mask & structural_mask) != 0;
                if (watch == scopes.end() || (!watch->second.recursive && !invalidated &&
                                              !(structural && event->len != 0 &&
                                                watch->second.children.contains(event->name)))) {
                    continue;
                }
                wake.dirty = true;
                refresh_needed |= invalidated || structural;
            }
        }
        if (wake.overflow || refresh_needed) {
            try {
                refresh(false);
            } catch (const std::system_error&) {
                degraded = true;
            }
        }
    }

    Wake wait(std::chrono::milliseconds timeout) {
        Wake wake;
        std::array<epoll_event, 4> ready{};
        const auto delay = static_cast<int>(
            std::clamp<int64_t>(timeout.count(), 0, std::numeric_limits<int>::max()));
        const int count =
            epoll_wait(queue.get(), ready.data(), static_cast<int>(ready.size()), delay);
        if (count == -1 && errno != EINTR) {
            fail("wait on service events");
        }
        for (int index = 0; index < count; ++index) {
            if (ready[static_cast<size_t>(index)].data.fd == signal_fd.get()) {
                for (unsigned iteration = 0; iteration < 8; ++iteration) {
                    signalfd_siginfo info{};
                    if (read(signal_fd.get(), &info, sizeof(info)) != sizeof(info)) {
                        break;
                    }
                    wake.reload |= info.ssi_signo == SIGHUP;
                    wake.stop |= info.ssi_signo == SIGTERM || info.ssi_signo == SIGINT;
                }
            }
        }
        for (int index = 0; !wake.stop && index < count; ++index) {
            if (ready[static_cast<size_t>(index)].data.fd == events.get()) {
                drain_events(wake);
            }
        }
        if (degraded) {
            const auto now = Clock::now();
            if (!wake.stop && now >= retry_at) {
                retry_at = now + Seconds(5);
                wake.dirty = true;
                try {
                    refresh(false);
                } catch (const std::system_error&) {
                    degraded = true;
                }
            }
        }
        wake.degraded = degraded;
        return wake;
    }

    std::vector<Root> roots;
    Fd queue, signal_fd, events;
    WatchScopes scopes;
    bool degraded = false;
    Clock::time_point retry_at{};
};

#elif defined(__APPLE__)
namespace {

volatile sig_atomic_t reload_write_fd = -1;
volatile sig_atomic_t stop_write_fd = -1;
std::array<Fd, 2> reload_pipe, stop_pipe;

void notify_signal(int signal) {
    const int saved = errno;
    const unsigned char byte = 1;
    const int destination = static_cast<int>(signal == SIGHUP ? reload_write_fd : stop_write_fd);
    if (destination >= 0) {
        const auto ignored = write(destination, &byte, 1);
        static_cast<void>(ignored);
    }
    errno = saved;
}

void wake_pipe(int fd) noexcept {
    const unsigned char byte = 1;
    const auto ignored = write(fd, &byte, 1);
    static_cast<void>(ignored);
}

void drain_pipe(int fd) noexcept {
    std::array<unsigned char, 256> bytes{};
    const auto ignored = read(fd, bytes.data(), bytes.size());
    static_cast<void>(ignored);
}

}  // namespace

void prepare_signals() {
    if (stop_pipe[0]) {
        return;
    }
    auto reload = make_pipe();
    auto stop = make_pipe();
    flag(reload[1].get(), F_GETFL, F_SETFL, O_NONBLOCK);
    flag(stop[1].get(), F_GETFL, F_SETFL, O_NONBLOCK);
    reload_pipe = std::move(reload);
    stop_pipe = std::move(stop);
    reload_write_fd = reload_pipe[1].get();
    stop_write_fd = stop_pipe[1].get();
    struct sigaction handler {};
    handler.sa_handler = notify_signal;
    handler.sa_mask = service_signals();
    for (const auto signal : {SIGTERM, SIGINT, SIGHUP}) {
        if (sigaction(signal, &handler, nullptr) != 0) {
            fail("subscribe to service signals");
        }
    }
}

struct Watcher::Impl {
    explicit Impl(const std::vector<Root>& configured_roots)
        : roots(configured_roots), notifications(make_pipe()) {
        flag(notifications[1].get(), F_GETFL, F_SETFL, O_NONBLOCK);
        queue = dispatch_queue_create("waymark.watch", DISPATCH_QUEUE_SERIAL);
        if (queue == nullptr) {
            throw std::bad_alloc();
        }
        try {
            refresh();
        } catch (...) {
            dispatch_release(queue);
            throw;
        }
    }

    ~Impl() {
        close_stream(stream);
        dispatch_release(queue);
    }

    void refresh() {
        CFMutableArrayRef paths =
            CFArrayCreateMutable(kCFAllocatorDefault, 0, &kCFTypeArrayCallBacks);
        if (paths == nullptr) {
            throw std::bad_alloc();
        }
        const std::unique_ptr<__CFArray, decltype(&CFRelease)> owned_paths(paths, CFRelease);
        for (const auto& root : roots) {
            auto directory = posix::open_directory(root.path.native());
            const auto& path = root.path.native();
            CFStringRef text = CFStringCreateWithBytes(
                kCFAllocatorDefault, reinterpret_cast<const UInt8*>(path.data()),
                static_cast<CFIndex>(path.size()), kCFStringEncodingUTF8, false);
            if (text == nullptr) {
                throw std::runtime_error("watched root path is not UTF-8");
            }
            CFArrayAppendValue(paths, text);
            CFRelease(text);
        }
        FSEventStreamContext context{};
        context.info = this;
        const auto candidate = FSEventStreamCreate(
            kCFAllocatorDefault, &callback, &context, paths, kFSEventStreamEventIdSinceNow, 0.1,
            kFSEventStreamCreateFlagWatchRoot | kFSEventStreamCreateFlagNoDefer |
                kFSEventStreamCreateFlagFileEvents);
        if (candidate == nullptr) {
            throw std::runtime_error("cannot create file event stream");
        }
        FSEventStreamSetDispatchQueue(candidate, queue);
        if (!FSEventStreamStart(candidate)) {
            FSEventStreamInvalidate(candidate);
            FSEventStreamRelease(candidate);
            throw std::runtime_error("cannot start file event stream");
        }
        const auto prior = std::exchange(stream, candidate);
        if (prior != nullptr) {
            close_stream(prior);
        }
        degraded = false;
    }

    void close_stream(FSEventStreamRef closing) {
        FSEventStreamStop(closing);
        FSEventStreamInvalidate(closing);
        // Drain any callback already queued before the object and wake descriptors are released.
        dispatch_sync_f(queue, nullptr, [](void*) {});
        FSEventStreamRelease(closing);
    }

    static void callback(ConstFSEventStreamRef, void* context, size_t count, void*,
                         const FSEventStreamEventFlags flags[],
                         const FSEventStreamEventId[]) noexcept {
        auto& self = *static_cast<Impl*>(context);
        unsigned pending = 1;
        constexpr auto lost =
            kFSEventStreamEventFlagMustScanSubDirs | kFSEventStreamEventFlagUserDropped |
            kFSEventStreamEventFlagKernelDropped | kFSEventStreamEventFlagRootChanged |
            kFSEventStreamEventFlagEventIdsWrapped;
        for (size_t index = 0; index < count; ++index) {
            if ((flags[index] & lost) != 0) {
                pending |= 2;
            }
            if ((flags[index] & kFSEventStreamEventFlagRootChanged) != 0) {
                pending |= 4;
            }
        }
        if (self.pending_flags.fetch_or(pending) == 0) {
            wake_pipe(self.notifications[1].get());
        }
    }

    Wake wait(std::chrono::milliseconds timeout) {
        Wake wake;
        std::array<pollfd, 3> ready{pollfd{notifications[0].get(), POLLIN, 0},
                                    pollfd{reload_pipe[0].get(), POLLIN, 0},
                                    pollfd{stop_pipe[0].get(), POLLIN, 0}};
        const auto delay = static_cast<int>(
            std::clamp<int64_t>(timeout.count(), 0, std::numeric_limits<int>::max()));
        if (poll(ready.data(), ready.size(), delay) == -1 && errno != EINTR) {
            fail("wait on service events");
        }
        if ((ready[2].revents & POLLIN) != 0) {
            drain_pipe(ready[2].fd);
            wake.stop = true;
            return wake;
        }
        if ((ready[1].revents & POLLIN) != 0) {
            drain_pipe(ready[1].fd);
            wake.reload = true;
        }
        if ((ready[0].revents & POLLIN) != 0) {
            drain_pipe(ready[0].fd);
        }
        const auto pending = pending_flags.exchange(0);
        wake.dirty = pending != 0;
        wake.overflow = (pending & 2) != 0;
        const auto now = Clock::now();
        if ((pending & 4) != 0 || (degraded && now >= retry_at)) {
            wake.dirty = true;
            retry_at = now + Seconds(5);
            try {
                refresh();
            } catch (const std::runtime_error&) {
                degraded = true;
            }
        }
        wake.degraded = degraded;
        return wake;
    }

    std::vector<Root> roots;
    std::array<Fd, 2> notifications;
    std::atomic_uint pending_flags{0};
    dispatch_queue_t queue = nullptr;
    FSEventStreamRef stream = nullptr;
    bool degraded = false;
    Clock::time_point retry_at{};
};
#endif

Watcher::Watcher(const std::vector<Root>& roots) : impl_(std::make_unique<Impl>(roots)) {}
Watcher::~Watcher() = default;
Wake Watcher::wait(std::chrono::milliseconds timeout) { return impl_->wait(timeout); }

}  // namespace waymark
