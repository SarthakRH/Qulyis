cmake_minimum_required(VERSION 3.25)
project(Waymark VERSION 0.1.0 LANGUAGES CXX)
include(CTest)
include(FetchContent)

if(NOT CMAKE_SYSTEM_NAME MATCHES "^(Linux|Darwin)$")
  message(FATAL_ERROR "Use a Linux or macOS build host. See README.md for Windows setup.")
endif()
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(WAYMARK_SANITIZER "" CACHE STRING "One of address,undefined or thread")
option(WAYMARK_FUZZ "Build Clang libFuzzer harnesses" OFF)
if(WAYMARK_SANITIZER)
  add_compile_options(-fno-omit-frame-pointer "-fsanitize=${WAYMARK_SANITIZER}")
  add_link_options("-fsanitize=${WAYMARK_SANITIZER}")
endif()

find_package(Threads REQUIRED)
find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)
find_package(SQLite3 REQUIRED)
find_package(CURL REQUIRED)
find_package(nlohmann_json 3.11.3 EXACT QUIET)
if(NOT nlohmann_json_FOUND)
  FetchContent_Declare(nlohmann_json
    URL https://codeload.github.com/nlohmann/json/tar.gz/refs/tags/v3.11.3
    URL_HASH SHA256=0d8ef5af7f9794e3263480193c491549b2ba6cc74bb018906202ada498a79406
    DOWNLOAD_EXTRACT_TIMESTAMP FALSE)
  set(JSON_BuildTests OFF CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(nlohmann_json)
endif()

add_library(waymark_core STATIC src/config.cpp src/version.cpp)
target_include_directories(waymark_core PUBLIC include)
target_link_libraries(waymark_core PUBLIC nlohmann_json::nlohmann_json)
add_library(waymark_runtime STATIC src/platform.cpp src/integrity.cpp src/inventory.cpp src/state.cpp)
target_link_libraries(waymark_runtime PUBLIC waymark_core Threads::Threads OpenSSL::Crypto
  SQLite::SQLite3 CURL::libcurl)
if(APPLE)
  find_library(CORE_SERVICES CoreServices REQUIRED)
  target_link_libraries(waymark_runtime PUBLIC "${CORE_SERVICES}")
endif()
add_executable(waymark src/main.cpp)
target_link_libraries(waymark PRIVATE waymark_runtime)
foreach(target waymark waymark_core waymark_runtime)
  target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic
    "-ffile-prefix-map=${CMAKE_SOURCE_DIR}=."
    "-ffile-prefix-map=${CMAKE_BINARY_DIR}=./build")
endforeach()

if(BUILD_TESTING)
  find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)
  find_package(GTest 1.14.0 EXACT QUIET)
  if(NOT GTest_FOUND)
    FetchContent_Declare(googletest
      URL https://codeload.github.com/google/googletest/tar.gz/refs/tags/v1.14.0
      URL_HASH SHA256=8ad598c73ad796e0d8280b082cebd82a630d73e73cd3c70057938a6501bba5d7
      DOWNLOAD_EXTRACT_TIMESTAMP FALSE)
    FetchContent_MakeAvailable(googletest)
  endif()
  add_executable(fim_bench bench/fim.cpp)
  target_link_libraries(fim_bench PRIVATE waymark_runtime)
  add_executable(unit_tests tests/unit.cpp)
  target_link_libraries(unit_tests PRIVATE waymark_runtime GTest::gtest_main)
  add_test(NAME unit COMMAND unit_tests)
  set_tests_properties(unit PROPERTIES LABELS "portable" TIMEOUT 30)
  add_test(NAME integration COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_SOURCE_DIR}/tests/integration.py" "$<TARGET_FILE:waymark>")
  set_tests_properties(integration PROPERTIES LABELS "native;integration" TIMEOUT 120)
  add_executable(platform_acceptance tests/platform_acceptance.cpp src/integrity.cpp)
  target_link_libraries(platform_acceptance PRIVATE waymark_runtime GTest::gtest_main)
  target_compile_definitions(platform_acceptance PRIVATE WAYMARK_TEST_FIM_INTERLOCK=1 WAYMARK_TEST_OPENAT_FALLBACK=1)
  add_test(NAME platform_acceptance COMMAND platform_acceptance)
  set_tests_properties(platform_acceptance PROPERTIES LABELS "native;integration" TIMEOUT 90)
  add_test(NAME delivery COMMAND "${Python3_EXECUTABLE}" -B
    "${CMAKE_SOURCE_DIR}/tests/test_receiver.py" --agent "$<TARGET_FILE:waymark>")
  set_tests_properties(delivery PROPERTIES LABELS "native;integration" TIMEOUT 120)
endif()

if(WAYMARK_FUZZ)
  if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "Fuzzing requires Clang")
  endif()
  foreach(mode config deb rpm semver)
    add_executable(fuzz_${mode} tests/fuzz.cpp src/config.cpp src/version.cpp)
    target_link_libraries(fuzz_${mode} PRIVATE nlohmann_json::nlohmann_json)
    target_include_directories(fuzz_${mode} PRIVATE include)
    target_compile_definitions(fuzz_${mode} PRIVATE WAYMARK_FUZZ_MODE="${mode}")
    target_compile_options(fuzz_${mode} PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_${mode} PRIVATE -fsanitize=fuzzer,address,undefined)
  endforeach()
endif()

install(TARGETS waymark RUNTIME DESTINATION bin)
install(PROGRAMS scripts/fetch.py scripts/receiver.py DESTINATION share/waymark/tools)
install(FILES scripts/dependencies.json DESTINATION share/waymark/tools)
install(FILES config/example.json config/schema.json DESTINATION share/waymark/config)
install(FILES README.md THIRD_PARTY_NOTICES.md CHANGELOG.md docs/reporting.md
  scripts/dependencies.json DESTINATION share/waymark)
if(APPLE)
  install(FILES packaging/io.waymark.agent.plist DESTINATION share/waymark/service)
else()
  install(FILES packaging/waymark.service packaging/crash-debug.conf DESTINATION share/waymark/service)
endif()



