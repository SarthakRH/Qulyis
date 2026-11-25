#pragma once

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <string_view>
#include <system_error>
#include <utility>

namespace waymark::posix {

class Fd {
   public:
    Fd() = default;
    explicit Fd(int value) noexcept : value_(value) {}
    ~Fd() { reset(); }
    Fd(Fd&& rhs) noexcept : value_(std::exchange(rhs.value_, -1)) {}
    Fd& operator=(Fd&& rhs) noexcept {
        if (this != &rhs) {
            reset();
            value_ = std::exchange(rhs.value_, -1);
        }
        return *this;
    }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    int get() const noexcept { return value_; }
    explicit operator bool() const noexcept { return value_ >= 0; }
    int release() noexcept { return std::exchange(value_, -1); }
    void reset() noexcept {
        if (value_ >= 0) {
            const int saved = errno;
            close(value_);
            errno = saved;
            value_ = -1;
        }
    }

   private:
    int value_ = -1;
};

[[noreturn]] inline void fail(std::string_view operation, int error = errno) {
    throw std::system_error(error, std::generic_category(), std::string(operation));
}

inline constexpr int directory_flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;
inline constexpr int file_flags = O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW;

// Resolve absolute root components from a trusted descriptor without crossing symlinks.
// Callers receive a read-only handle anchored to the object reached at open time.
inline Fd open_directory(std::string_view path) {
    if (path.empty() || path.front() != '/') {
        fail("root path must be absolute", EINVAL);
    }
    Fd fd(open("/", directory_flags));
    if (!fd) {
        fail("open filesystem root");
    }
    path.remove_prefix(1);
    while (!path.empty()) {
        const auto separator = path.find('/');
        const auto part = path.substr(0, separator);
        if (part.empty() || part == "." || part == ".." || part.find(char{}) != part.npos) {
            fail("unsafe root component", EINVAL);
        }
        fd = Fd(openat(fd.get(), std::string(part).c_str(), directory_flags));
        if (!fd) {
            fail("open root component");
        }
        if (separator == path.npos) {
            break;
        }
        path.remove_prefix(separator + 1);
    }
    return fd;
}

}  // namespace waymark::posix
