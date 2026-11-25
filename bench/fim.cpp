#include <sys/resource.h>

#include <iostream>
#include <stdexcept>

#include "waymark/agent.hpp"

using namespace waymark;

int main(int argc, char** argv) {
    if (argc != 4) {
        std::cerr << "usage: fim_bench ROOT WORKERS warm|cold\n";
        return 2;
    }
    try {
        const std::atomic_bool stop = false;
        const std::vector<Root> roots{{"benchmark", fs::canonical(argv[1]), {}}};
        auto hashing = Hashing{};
        hashing.workers = static_cast<unsigned>(std::stoul(argv[2]));
        hashing.deadline_seconds = 120;
        Integrity integrity(hashing);
        if (std::string_view(argv[3]) == "warm" && !integrity.scan(roots, stop).complete) {
            throw std::runtime_error("priming scan incomplete");
        }
        const auto start = std::chrono::steady_clock::now();
        const auto result = integrity.scan(roots, stop);
        const auto elapsed =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - start);
        if (!result.complete) {
            throw std::runtime_error("timed scan incomplete");
        }
        rusage usage{};
        if (getrusage(RUSAGE_SELF, &usage) != 0) {
            throw std::runtime_error("resource measurement failed");
        }
        auto peak = usage.ru_maxrss;
#ifdef __APPLE__
        peak /= 1024;
#endif
        std::cout << Json{{"seconds", elapsed.count()},
                          {"files", result.files.size()},
                          {"peak_rss_kib", peak},
                          {"counters", result.counters}}
                         .dump()
                  << '\n';
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
