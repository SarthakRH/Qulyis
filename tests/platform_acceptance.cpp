#include <gtest/gtest.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <stdexcept>

#include "waymark/agent.hpp"

namespace waymark::test {
namespace {

std::function<void(const Root&, std::string_view)> interlock;

}

void before_hash_queue(const Root& root, std::string_view relative) {
    if (interlock) {
        interlock(root, relative);
    }
}
}  // namespace waymark::test

namespace {

using namespace waymark;
using namespace std::chrono_literals;

class Scratch {
   public:
    Scratch() {
        auto pattern =
            (fs::canonical(fs::temp_directory_path()) / "waymark-platform-XXXXXX").string();
        if (mkdtemp(pattern.data()) == nullptr) {
            throw std::runtime_error("mkdtemp failed");
        }
        path = pattern;
    }

    ~Scratch() {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }

    Scratch(const Scratch&) = delete;
    Scratch& operator=(const Scratch&) = delete;
    fs::path path;
};

void write_file(const fs::path& path, std::string_view contents) {
    std::ofstream output(path, std::ios::binary);
    output << contents;
    output.close();
    if (!output) {
        throw std::runtime_error("fixture write failed");
    }
}

TEST(PlatformAcceptance, ResistsComponentReplacementWithSymlinkDuringTraversal) {
    const Scratch scratch;
    const auto watched = scratch.path / "watched";
    const auto outside = scratch.path / "outside";
    fs::create_directories(watched / "component");
    fs::create_directory(outside);
    write_file(watched / "component" / "inside", "approved");
    write_file(outside / "inside", "outside sentinel");
    write_file(watched / "control", "known control");

    const Root root{"fixture", watched, {"old-component"}};
    const std::atomic_bool stop(false);
    Integrity integrity(Hashing{});
    const auto before = integrity.scan({root}, stop);
    ASSERT_TRUE(before.complete) << before.coverage;
    ASSERT_EQ(before.files.size(), 2U);

    bool replaced = false;
    test::interlock = [&](const Root&, std::string_view relative) {
        if (!replaced && relative == "component/inside") {
            fs::rename(watched / "component", watched / "old-component");
            fs::create_directory_symlink(outside, watched / "component");
            replaced = true;
        }
    };
    struct ResetInterlock {
        ~ResetInterlock() { test::interlock = {}; }
    } reset;
    const auto after = integrity.scan({root}, stop);
    ASSERT_TRUE(replaced);
    EXPECT_FALSE(after.complete) << after.coverage;
    EXPECT_EQ(after.coverage.at("fixture").at("status"), "incomplete");
    const auto outside_digest = sha256("outside sentinel");
    for (const auto& record : after.files) {
        EXPECT_NE(record.at("path"), "component/inside");
        EXPECT_NE(record.at("sha256"), outside_digest);
    }
    ASSERT_EQ(after.files.size(), 1U);
    EXPECT_EQ(after.files.front().at("path"), "control");
}

bool subtree_coverage_is_incomplete(const fs::path& root) {
    const std::atomic_bool stop(false);
    Integrity integrity(Hashing{});
    const auto scan = integrity.scan({Root{"fixture", root, {}}}, stop);
    return !scan.complete &&
           scan.coverage.at("fixture").at("errors").contains("directory_unreadable") &&
           scan.files.size() == 1 && scan.files.front().at("path") == "readable";
}

TEST(PlatformAcceptance, UnreadableSubtreeProducesIncompleteCoverage) {
    const Scratch scratch;
    const auto root = scratch.path / "watched";
    const auto unreadable = root / "locked";
    fs::create_directories(unreadable);
    write_file(unreadable / "hidden", "approved contents");
    write_file(root / "readable", "control");
    ASSERT_EQ(chmod(scratch.path.c_str(), 0755), 0);
    ASSERT_EQ(chmod(root.c_str(), 0755), 0);
    ASSERT_EQ(chmod(unreadable.c_str(), 0000), 0);
    struct RestoreMode {
        fs::path path;
        ~RestoreMode() { chmod(path.c_str(), 0700); }
    } restore{unreadable};
    if (geteuid() != 0) {
        EXPECT_TRUE(subtree_coverage_is_incomplete(root));
        return;
    }
    const pid_t child = fork();
    ASSERT_NE(child, -1);
    if (child == 0) {
        if (setgid(65534) != 0 || setuid(65534) != 0) {
            _exit(2);
        }
        _exit(subtree_coverage_is_incomplete(root) ? 0 : 1);
    }
    int status = 0;
    ASSERT_EQ(waitpid(child, &status, 0), child);
    ASSERT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 0);
}

#ifdef __linux__
TEST(PlatformAcceptance, NativeInotifyQueueOverflowReconciles) {
    unsigned limit = 0;
    std::ifstream("/proc/sys/fs/inotify/max_queued_events") >> limit;
    if (limit == 0 || limit > 65536) {
        GTEST_SKIP() << "Native test requires max_queued_events in the range 1 through 65536";
    }
    const Scratch scratch;
    const auto watched = scratch.path / "watched";
    fs::create_directory(watched);
    const Root root{"fixture", watched, {}};
    prepare_signals();
    Watcher watcher({root});
    const auto churn = watched / "churn";
    // Each iteration emits distinct event masks, preventing adjacent event coalescing.
    for (unsigned index = 0; index <= limit / 2 + 64; ++index) {
        write_file(churn, "temporary");
        ASSERT_TRUE(fs::remove(churn));
    }
    write_file(watched / "survivor", "reconcile this content");

    bool overflow = false;
    for (unsigned attempt = 0; attempt < 32; ++attempt) {
        const auto wake = watcher.wait(0ms);
        if (wake.overflow) {
            EXPECT_TRUE(wake.dirty);
            overflow = true;
            break;
        }
    }
    ASSERT_TRUE(overflow) << "No IN_Q_OVERFLOW from inotify";
    const std::atomic_bool stop(false);
    Integrity integrity(Hashing{});
    const auto report = integrity.scan({root}, stop);
    ASSERT_TRUE(report.complete) << report.coverage;
    ASSERT_EQ(report.files.size(), 1U);
    EXPECT_EQ(report.files.front().at("path"), "survivor");
    EXPECT_EQ(report.files.front().at("sha256"), sha256("reconcile this content"));
}
#endif

}  // namespace
