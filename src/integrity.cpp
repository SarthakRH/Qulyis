#include <dirent.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <condition_variable>
#include <deque>
#include <list>
#include <map>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <unordered_map>
#include <unordered_set>

#include "posix.hpp"
#include "waymark/agent.hpp"
#ifdef __linux__
#include <linux/openat2.h>
#include <sys/syscall.h>
#endif

namespace waymark {
#ifdef WAYMARK_TEST_FIM_INTERLOCK
namespace test {
void before_hash_queue(const Root& root, std::string_view relative);
}
#endif
namespace {

using posix::Fd;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

constexpr size_t max_relative_length = 4096;
constexpr unsigned max_depth = 64;
constexpr size_t hash_block_size = 64 * 1024;

bool valid_component(std::string_view part) {
    return !part.empty() && part != "." && part != ".." && part.find(char{}) == part.npos;
}

bool valid_utf8(std::string_view bytes) {
    unsigned remaining = 0;
    unsigned minimum = 0;
    unsigned value = 0;
    for (const unsigned char byte : bytes) {
        if (remaining != 0) {
            if ((byte & 0xc0U) != 0x80U) {
                return false;
            }
            value = (value << 6U) | (byte & 0x3fU);
            --remaining;
            if (remaining == 0 &&
                (value < minimum || value > 0x10ffffU || (value >= 0xd800U && value <= 0xdfffU))) {
                return false;
            }
        } else if (byte <= 0x7fU) {
            continue;
        } else if (byte >= 0xc2U && byte <= 0xdfU) {
            remaining = 1;
            minimum = 0x80U;
            value = byte & 0x1fU;
        } else if (byte >= 0xe0U && byte <= 0xefU) {
            remaining = 2;
            minimum = 0x800U;
            value = byte & 0x0fU;
        } else if (byte >= 0xf0U && byte <= 0xf4U) {
            remaining = 3;
            minimum = 0x10000U;
            value = byte & 0x07U;
        } else {
            return false;
        }
    }
    return remaining == 0;
}

class Exclusions {
   public:
    explicit Exclusions(const std::vector<std::string>& paths) {
        for (std::string_view path : paths) {
            auto* node = &root_;
            while (!path.empty()) {
                const auto separator = path.find('/');
                const auto part = path.substr(0, separator);
                if (!valid_component(part)) {
                    throw std::invalid_argument("invalid exclusion component");
                }
                node = &node->children[std::string(part)];
                if (separator == path.npos) {
                    break;
                }
                path.remove_prefix(separator + 1);
            }
            node->excluded = true;
        }
    }

    bool matches(std::string_view path) const {
        const auto* node = &root_;
        while (!path.empty()) {
            const auto separator = path.find('/');
            const auto it = node->children.find(path.substr(0, separator));
            if (it == node->children.end()) {
                return false;
            }
            node = &it->second;
            if (node->excluded || separator == path.npos) {
                return node->excluded;
            }
            path.remove_prefix(separator + 1);
        }
        return false;
    }

   private:
    struct Node {
        bool excluded = false;
        std::map<std::string, Node, std::less<>> children;
    };
    Node root_;
};

bool path_allowed(std::string_view path) {
    if (path.empty() || path.size() > max_relative_length || path.back() == '/') {
        return false;
    }
    while (!path.empty()) {
        const auto separator = path.find('/');
        if (!valid_component(path.substr(0, separator))) {
            return false;
        }
        if (separator == path.npos) {
            return true;
        }
        path.remove_prefix(separator + 1);
    }
    return false;
}

Fd open_relative_fallback(int root, std::string_view path) {
    Fd parent;
    int current = root;
    while (true) {
        const auto slash = path.find('/');
        const std::string component(path.substr(0, slash));
        if (slash == path.npos) {
            return Fd(openat(current, component.c_str(), posix::file_flags));
        }
        Fd child(openat(current, component.c_str(), posix::directory_flags));
        if (!child) {
            return child;
        }
        parent = std::move(child);
        current = parent.get();
        path.remove_prefix(slash + 1);
    }
}

Fd open_relative(int root, const std::string& path) {
    if (!path_allowed(path)) {
        errno = EINVAL;
        return Fd();
    }
#ifdef __linux__
#ifndef WAYMARK_TEST_OPENAT_FALLBACK
    struct open_how options {};
    options.flags = posix::file_flags;
    options.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    Fd file(static_cast<int>(syscall(SYS_openat2, root, path.c_str(), &options, sizeof(options))));
    if (file || (errno != ENOSYS && errno != EPERM && errno != EINVAL && errno != E2BIG)) {
        return file;
    }
#endif
#endif
    return open_relative_fallback(root, path);
}

struct Fingerprint {
    dev_t device;
    ino_t inode;
    off_t size;
    time_t mtime;
    long mtime_ns;
    time_t ctime;
    long ctime_ns;
    bool operator==(const Fingerprint&) const = default;
};

Fingerprint fingerprint(const struct stat& info) {
#ifdef __APPLE__
    const auto& mt = info.st_mtimespec;
    const auto& ct = info.st_ctimespec;
#else
    const auto& mt = info.st_mtim;
    const auto& ct = info.st_ctim;
#endif
    return {info.st_dev, info.st_ino, info.st_size, mt.tv_sec, mt.tv_nsec, ct.tv_sec, ct.tv_nsec};
}

class HashCache {
   public:
    explicit HashCache(size_t capacity) : capacity_(capacity) {}

    std::optional<std::string> find(const std::string& key, const Fingerprint& revision) {
        std::scoped_lock lock(mutex_);
        const auto match = index_.find(key);
        if (match == index_.end() || match->second->revision != revision) {
            return std::nullopt;
        }
        recency_.splice(recency_.begin(), recency_, match->second);
        return match->second->digest;
    }

    bool insert(const std::string& key, const Fingerprint& revision, const std::string& digest) {
        if (capacity_ == 0) {
            return false;
        }
        std::scoped_lock lock(mutex_);
        if (const auto existing = index_.find(key); existing != index_.end()) {
            existing->second->revision = revision;
            existing->second->digest = digest;
            recency_.splice(recency_.begin(), recency_, existing->second);
            return false;
        }
        recency_.push_front({key, revision, digest});
        try {
            index_.emplace(key, recency_.begin());
        } catch (...) {
            recency_.pop_front();
            throw;
        }
        if (index_.size() > capacity_) {
            index_.erase(recency_.back().key);
            recency_.pop_back();
            return true;
        }
        return false;
    }

    void clear() {
        std::scoped_lock lock(mutex_);
        index_.clear();
        recency_.clear();
    }

   private:
    struct Entry {
        std::string key;
        Fingerprint revision;
        std::string digest;
    };

    size_t capacity_;
    std::mutex mutex_;
    std::list<Entry> recency_;
    std::unordered_map<std::string, std::list<Entry>::iterator> index_;
};

struct RootStats {
    size_t files = 0, skipped = 0;
    std::map<std::string, size_t, std::less<>> errors;
};

struct Scan {
    Scan(const std::atomic_bool& stopped, Clock::time_point end) : stop(stopped), deadline(end) {}

    bool cancelled() const { return stop.load() || Clock::now() >= deadline; }

    void error(size_t root, std::string_view reason) {
        std::scoped_lock lock(mutex);
        ++roots[root].errors[std::string(reason)];
    }

    const std::atomic_bool& stop;
    Clock::time_point deadline;
    std::mutex mutex;
    std::condition_variable finished;
    size_t pending = 0;
    size_t entries = 0, queue_peak = 0, producer_waits = 0, duplicates = 0;
    size_t hits = 0, misses = 0, evictions = 0;
    uint64_t bytes_hashed = 0;
    std::vector<RootStats> roots;
    std::unordered_set<std::string> submitted;
    IntegrityResult result;
};

struct Job {
    Scan* scan;
    std::shared_ptr<Fd> directory;
    size_t index;
    std::string root_id, path, key;
};

struct DirClose {
    void operator()(DIR* dir) const noexcept { closedir(dir); }
};

std::string hex_digest(const std::array<unsigned char, 32>& digest) {
    const auto* alphabet = "0123456789abcdef";
    std::string hex;
    hex.reserve(digest.size() * 2);
    for (const auto byte : digest) {
        hex.push_back(alphabet[byte >> 4U]);
        hex.push_back(alphabet[byte & 0xfU]);
    }
    return hex;
}

std::optional<std::string> hash_contents(int fd, Scan& scan, uint64_t max_bytes,
                                         std::array<unsigned char, hash_block_size>& buffer,
                                         uint64_t& bytes, std::string_view& error) {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(),
                                                                    EVP_MD_CTX_free);
    if (!context || EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) != 1) {
        error = "digest_error";
        return std::nullopt;
    }
    const auto starting_bytes = bytes;
    while (!scan.cancelled()) {
        const auto available = max_bytes - (bytes - starting_bytes);
        const auto count =
            read(fd, buffer.data(),
                 static_cast<size_t>(std::min<uint64_t>(buffer.size(), available + 1)));
        if (count == 0) {
            std::array<unsigned char, 32> digest{};
            unsigned length = 0;
            if (EVP_DigestFinal_ex(context.get(), digest.data(), &length) != 1 ||
                length != digest.size()) {
                error = "digest_error";
                return std::nullopt;
            }
            return hex_digest(digest);
        }
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            error = "read_failed";
            return std::nullopt;
        }
        if (static_cast<uint64_t>(count) > available) {
            error = "size_limit";
            return std::nullopt;
        }
        if (EVP_DigestUpdate(context.get(), buffer.data(), static_cast<size_t>(count)) != 1) {
            error = "digest_error";
            return std::nullopt;
        }
        bytes += static_cast<uint64_t>(count);
    }
    error = "deadline_or_cancelled";
    return std::nullopt;
}

}  // namespace

struct Integrity::Impl {
    explicit Impl(const Hashing& options) : settings(options), cache(options.cache_capacity) {
        if (settings.workers == 0 || settings.queue_capacity == 0 || settings.max_entries == 0 ||
            settings.max_file_bytes == 0 || settings.max_file_bytes == UINT64_MAX) {
            throw std::invalid_argument("invalid integrity resource limits");
        }
        workers.reserve(settings.workers);
        try {
            for (unsigned index = 0; index < settings.workers; ++index) {
                workers.emplace_back([this] { worker(); });
            }
        } catch (...) {
            join_workers();
            throw;
        }
    }

    ~Impl() { join_workers(); }

    void join_workers() {
        {
            const std::scoped_lock lock(tasks_mutex);
            closing = true;
        }
        available.notify_all();
        for (auto& worker : workers) {
            worker.join();
        }
    }

    bool queue(Job job) {
        auto& scan = *job.scan;
        if (!scan.submitted.insert(job.key).second) {
            ++scan.duplicates;
            return true;
        }
        std::unique_lock lock(tasks_mutex);
        if (tasks.size() >= settings.queue_capacity) {
            ++scan.producer_waits;
        }
        while (tasks.size() >= settings.queue_capacity && !scan.cancelled()) {
            space.wait_for(lock, 25ms);
        }
        if (scan.cancelled()) {
            return false;
        }
        tasks.push_back(std::move(job));
        {
            std::scoped_lock result_lock(scan.mutex);
            ++scan.pending;
        }
        scan.queue_peak = std::max(scan.queue_peak, tasks.size());
        lock.unlock();
        available.notify_one();
        return true;
    }

    void worker() {
        std::array<unsigned char, hash_block_size> buffer{};
        while (true) {
            std::unique_lock lock(tasks_mutex);
            available.wait(lock, [this] { return closing || !tasks.empty(); });
            if (tasks.empty()) {
                return;
            }
            auto job = std::move(tasks.front());
            tasks.pop_front();
            lock.unlock();
            space.notify_one();
            try {
                hash(job, buffer);
            } catch (const std::exception&) {
                job.scan->error(job.index, "worker_failure");
            }
            const std::scoped_lock result_lock(job.scan->mutex);
            if (--job.scan->pending == 0) {
                job.scan->finished.notify_one();
            }
        }
    }

    void hash(const Job& job, std::array<unsigned char, hash_block_size>& buffer) {
        auto& scan = *job.scan;
        uint64_t bytes = 0;
        bool evicted = false;
        bool hit = false;
        bool attempted = false;
        std::optional<std::string> digest;
        std::string_view error = "unstable";
        for (unsigned attempt = 0; attempt < 2 && !scan.cancelled(); ++attempt) {
            Fd file = open_relative(job.directory->get(), job.path);
            if (!file) {
                error = errno == EACCES ? "access_denied" : "open_failed";
                break;
            }
            struct stat before {};
            if (fstat(file.get(), &before) != 0 || !S_ISREG(before.st_mode)) {
                error = "changed_type";
                break;
            }
            if (before.st_size < 0 ||
                static_cast<uint64_t>(before.st_size) > settings.max_file_bytes) {
                error = "size_limit";
                break;
            }
            const auto revision = fingerprint(before);
            digest = cache.find(job.key, revision);
            hit = digest.has_value();
            if (!digest) {
                attempted = true;
                digest =
                    hash_contents(file.get(), scan, settings.max_file_bytes, buffer, bytes, error);
            }
            if (!digest) {
                break;
            }
            struct stat after {
            }, current{};
            auto reopened = open_relative(job.directory->get(), job.path);
            if (fstat(file.get(), &after) == 0 && fingerprint(after) == revision && reopened &&
                fstat(reopened.get(), &current) == 0 && fingerprint(current) == revision) {
                if (!hit) {
                    evicted = cache.insert(job.key, revision, *digest);
                }
                break;
            }
            error = "unstable";
            digest.reset();
        }
        const std::scoped_lock lock(scan.mutex);
        auto& stats = scan.roots[job.index];
        scan.bytes_hashed += bytes;
        scan.hits += hit && digest.has_value();
        scan.misses += attempted;
        scan.evictions += evicted;
        if (digest) {
            scan.result.files.push_back(
                {{"root_id", job.root_id}, {"path", job.path}, {"sha256", *digest}});
            ++stats.files;
        } else {
            ++stats.errors[std::string(scan.cancelled() ? "deadline_or_cancelled" : error)];
        }
    }

    void walk(Scan& scan, size_t index, const Root& root, const Exclusions& exclude,
              const std::shared_ptr<Fd>& anchor, Fd directory, std::string_view prefix,
              unsigned depth) {
        if (depth >= max_depth) {
            scan.error(index, "depth_limit");
            return;
        }
        struct stat before {};
        if (fstat(directory.get(), &before) != 0) {
            scan.error(index, "directory_stat_failed");
            return;
        }
        DIR* stream = fdopendir(directory.get());
        if (stream == nullptr) {
            scan.error(index, "directory_unreadable");
            return;
        }
        directory.release();
        const std::unique_ptr<DIR, DirClose> owned(stream);
        while (!scan.cancelled()) {
            errno = 0;
            const auto* entry = readdir(stream);
            if (entry == nullptr) {
                if (errno != 0) {
                    scan.error(index, "directory_read_failed");
                }
                struct stat after {};
                if (fstat(dirfd(stream), &after) != 0 ||
                    fingerprint(before) != fingerprint(after)) {
                    scan.error(index, "directory_changed");
                }
                return;
            }
            const std::string_view name(entry->d_name);
            if (name == "." || name == "..") {
                continue;
            }
            if (scan.entries >= settings.max_entries) {
                scan.error(index, "entry_limit");
                return;
            }
            ++scan.entries;
            const auto relative =
                prefix.empty() ? std::string(name) : std::string(prefix) + "/" + std::string(name);
            if (exclude.matches(relative)) {
                continue;
            }
            if (!valid_component(name) || relative.size() > max_relative_length ||
                !valid_utf8(name)) {
                scan.error(index, "unsupported_path");
                continue;
            }
            struct stat info {};
            if (fstatat(dirfd(stream), entry->d_name, &info, AT_SYMLINK_NOFOLLOW) != 0) {
                scan.error(index, "entry_stat_failed");
            } else if (S_ISDIR(info.st_mode)) {
                Fd child(openat(dirfd(stream), entry->d_name, posix::directory_flags));
                if (child) {
                    walk(scan, index, root, exclude, anchor, std::move(child), relative, depth + 1);
                } else {
                    scan.error(index, "directory_unreadable");
                }
            } else if (S_ISREG(info.st_mode)) {
#ifdef WAYMARK_TEST_FIM_INTERLOCK
                test::before_hash_queue(root, relative);
#endif
                const auto key = root.id + char{} + relative;
                if (!queue({&scan, anchor, index, root.id, relative, key})) {
                    break;
                }
            } else {
                const std::scoped_lock lock(scan.mutex);
                ++scan.roots[index].skipped;
            }
        }
        scan.error(index, "deadline_or_cancelled");
    }

    IntegrityResult scan(const std::vector<Root>& roots, const std::atomic_bool& stop) {
        const std::scoped_lock only_scan(scan_mutex);
        ++generation;
        const bool rehash =
            settings.full_rehash_every != 0 && generation % settings.full_rehash_every == 0;
        if (rehash) {
            cache.clear();
        }
        Scan current(stop, Clock::now() + Seconds(settings.deadline_seconds));
        current.roots.resize(roots.size());
        std::vector<std::shared_ptr<Fd>> anchors(roots.size());
        for (size_t index = 0; index < roots.size(); ++index) {
            const auto& root = roots[index];
            try {
                if (current.cancelled()) {
                    current.error(index, "deadline_or_cancelled");
                    continue;
                }
                const Exclusions exclude(root.exclude);
                auto anchor = std::make_shared<Fd>(posix::open_directory(root.path.native()));
                anchors[index] = anchor;
                Fd traverse(openat(anchor->get(), ".", posix::directory_flags));
                if (!traverse) {
                    current.error(index, "root_unreadable");
                    continue;
                }
                walk(current, index, root, exclude, anchor, std::move(traverse), {}, 0);
            } catch (const std::system_error&) {
                current.error(index, "root_unreadable");
            } catch (...) {
                // A job holds a pointer into this scan. Keep its lifetime until all queued work
                // retires.
                std::unique_lock lock(current.mutex);
                current.finished.wait(lock, [&] { return current.pending == 0; });
                throw;
            }
        }
        {
            std::unique_lock lock(current.mutex);
            current.finished.wait(lock, [&] { return current.pending == 0; });
        }
        for (size_t index = 0; index < roots.size(); ++index) {
            const auto& anchor = anchors[index];
            if (anchor) {
                try {
                    const auto here = posix::open_directory(roots[index].path.native());
                    struct stat original {
                    }, observed{};
                    if (fstat(anchor->get(), &original) != 0 || fstat(here.get(), &observed) != 0 ||
                        original.st_dev != observed.st_dev || original.st_ino != observed.st_ino) {
                        current.error(index, "root_replaced");
                    }
                } catch (const std::system_error&) {
                    current.error(index, "root_replaced");
                }
            }
            const auto& stats = current.roots[index];
            const bool complete = stats.errors.empty();
            current.result.complete &= complete;
            current.result.coverage[roots[index].id] = {
                {"status", complete ? "complete" : "incomplete"},
                {"files", stats.files},
                {"skipped_nonregular", stats.skipped},
                {"errors", stats.errors}};
        }
        std::sort(current.result.files.begin(), current.result.files.end(),
                  [](const Json& a, const Json& b) {
                      if (a.at("root_id") != b.at("root_id")) {
                          return a.at("root_id") < b.at("root_id");
                      }
                      return a.at("path") < b.at("path");
                  });
        current.result.counters = {{"bytes_hashed", current.bytes_hashed},
                                   {"cache_hits", current.hits},
                                   {"cache_misses", current.misses},
                                   {"cache_evictions", current.evictions},
                                   {"queue_peak", current.queue_peak},
                                   {"queue_producer_waits", current.producer_waits},
                                   {"deduplicated_paths", current.duplicates},
                                   {"entries_seen", current.entries},
                                   {"full_rehash", rehash}};
        return std::move(current.result);
    }

    Hashing settings;
    HashCache cache;
    std::mutex scan_mutex, tasks_mutex;
    std::condition_variable available, space;
    std::deque<Job> tasks;
    uint64_t generation = 0;
    bool closing = false;
    std::vector<std::thread> workers;
};

Integrity::Integrity(const Hashing& settings) : impl_(std::make_unique<Impl>(settings)) {}
Integrity::~Integrity() = default;
IntegrityResult Integrity::scan(const std::vector<Root>& roots, const std::atomic_bool& stop) {
    return impl_->scan(roots, stop);
}

}  // namespace waymark
