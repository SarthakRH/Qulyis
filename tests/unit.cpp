#include <gtest/gtest.h>

#include <csignal>

#include "waymark/agent.hpp"

using namespace waymark;

TEST(Config, RejectsInvalidCandidates) {
    const auto base = fs::path("/fixture");
    EXPECT_NO_THROW(parse_config(
        R"({"schema_version":1,"state_dir":"state","watch_roots":[{"id":"work","path":"root"}]})",
        base));
    EXPECT_THROW(
        parse_config(
            R"({"schema_version":1,"state_dir":"root/state","watch_roots":[{"id":"work","path":"root"}]})",
            base),
        std::exception);
    EXPECT_THROW(parse_config(R"({"schema_version":1,"schema_version":1})", base), std::exception);
    EXPECT_THROW(
        parse_config(
            R"({"schema_version":1,"state_dir":"state","watch_roots":[{"id":"work","path":"root","exclude":["a/../b"]}]})",
            base),
        std::exception);
    EXPECT_THROW(
        parse_config(
            R"({"schema_version":1,"state_dir":"state","watch_roots":[{"id":"work","path":"root"}],"hashing":{"workers":-1}})",
            base),
        std::exception);
}

TEST(Version, OrdersEcosystemsIndependently) {
    EXPECT_LT(compare_version("deb", "1.0~rc1-1", "1.0-1"), 0);
    EXPECT_EQ(compare_version("deb", "0:1.0-1", "1.0-1"), 0);
    EXPECT_GT(compare_version("deb", "1:1.0-1", "2.0-1"), 0);
    EXPECT_LT(compare_version("rpm", "1.0~rc-1", "1.0-1"), 0);
    EXPECT_LT(compare_version("rpm", "1.0-1", "1.0^git-1"), 0);
    EXPECT_LT(compare_version("rpm", "1.0-1", "1.0-2"), 0);
    EXPECT_LT(compare_version("semver", "1.0.0-rc.2", "1.0.0-rc.11"), 0);
    EXPECT_EQ(compare_version("semver", "1.0.0+aa", "1.0.0+bb"), 0);
    EXPECT_THROW(compare_version("semver", "01.0.0", "1.0.0"), std::exception);
}

TEST(Digest, KnownSha256) {
    EXPECT_EQ(sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

TEST(Process, CapturesAndTimesOut) {
    const std::atomic_bool stop = false;
    const auto ok = run_process("/bin/sh", {"-c", "printf out; printf err >&2"},
                                {"PATH=/usr/bin:/bin"}, Seconds(2), 1024, stop);
    EXPECT_EQ(ok.out, "out");
    EXPECT_EQ(ok.err, "err");
    EXPECT_EQ(ok.exit_code, 0);
    const auto start = std::chrono::steady_clock::now();
    const auto bad = run_process("/bin/sh", {"-c", "sleep 10 & wait"}, {"PATH=/usr/bin:/bin"},
                                 Seconds(1), 1024, stop);
    EXPECT_FALSE(bad.error.empty());
    EXPECT_LT(std::chrono::steady_clock::now() - start, Seconds(4));
}

namespace {
struct IgnoreSigpipe {
    IgnoreSigpipe() : previous(std::signal(SIGPIPE, SIG_IGN)) {}
    ~IgnoreSigpipe() { std::signal(SIGPIPE, previous); }
    void (*previous)(int);
};
}  // namespace

TEST(Process, EarlyExitingChildIsReapedWithoutError) {
    const IgnoreSigpipe ignore;  // The daemon ignores SIGPIPE; children must not depend on it.
    const std::atomic_bool stop = false;
    const auto result = run_process("/bin/sh", {"-c", "exit 3"}, {"PATH=/usr/bin:/bin"}, Seconds(5),
                                    1024, stop);
    EXPECT_TRUE(result.error.empty()) << result.error;
    EXPECT_EQ(result.exit_code, 3);
}

TEST(Process, ChildGetsDefaultSigpipeWhenParentIgnoresIt) {
    const IgnoreSigpipe ignore;
    const std::atomic_bool stop = false;
    // `head` exits after one line; `yes` must die quietly from SIGPIPE. If the ignored disposition
    // leaked into the child, `yes` would report "Broken pipe" on stderr.
    const auto result = run_process("/bin/sh", {"-c", "yes | head -n 1"}, {"PATH=/usr/bin:/bin"},
                                    Seconds(5), 1024, stop);
    EXPECT_TRUE(result.error.empty()) << result.error;
    EXPECT_EQ(result.exit_code, 0);
    EXPECT_EQ(result.out, "y\n");
    EXPECT_EQ(result.err, "");
}

TEST(Process, OutputLimitWithLiveWriterDoesNotKillParent) {
    const IgnoreSigpipe ignore;
    const std::atomic_bool stop = false;
    const auto result = run_process("/bin/sh", {"-c", "yes"}, {"PATH=/usr/bin:/bin"}, Seconds(5),
                                    4096, stop);
    EXPECT_EQ(result.error, "process_output_limit");
}
