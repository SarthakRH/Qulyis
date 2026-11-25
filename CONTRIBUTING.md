# Contributing to Waymark

Build and verify from the project root.

```sh
cmake --preset ci
cmake --build --preset ci
ctest --preset ci --output-on-failure --no-tests=error
clang-format-18 --dry-run --Werror include/waymark/*.hpp src/*.cpp src/*.hpp tests/*.cpp bench/*.cpp
clang-tidy-18 -p build/ci src/*.cpp
```

Use Clang 18 for independent sanitizer and fuzz runs.

```sh
CXX=clang++-18 cmake --preset asan-ubsan
cmake --build --preset asan-ubsan
ASAN_OPTIONS=abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ctest --preset asan-ubsan --output-on-failure
CXX=clang++-18 cmake --preset tsan
cmake --build --preset tsan
TSAN_OPTIONS=halt_on_error=1 ctest --preset tsan --output-on-failure
CXX=clang++-18 cmake --preset fuzz
cmake --build --preset fuzz --target fuzz_config fuzz_deb fuzz_rpm fuzz_semver
bash scripts/fuzz-check.sh 10000 build/fuzz/evidence
```

Use C++20 RAII and the checked-in clang-format style. Keep OS and SQLite
headers out of the core config and version logic. Integration tests create
synthetic state and watched trees on temporary native filesystems. TLS tests
stay on loopback. Service, debug and mount tests require a disposable host and
explicitly scoped privileges. Keep host inventories, secret material, private
keys, crash cores and reports with real user paths out of test uploads.

Before opening a milestone PR, review changed normal CLI flows, fail-closed
paths and shutdown, resource ownership and bounds, protected paths, source and
feed provenance, and compatibility for persisted state. Attach the commands,
runner and commit, bounded evidence, and unresolved cases. Re-run exact
failures and the integrated suite after changes.
