<div align="center">

# Waymark

**A foreground endpoint agent that watches files, inventories packages, checks them against a verified advisory snapshot, and ships authenticated reports.**

[![Waymark verification](https://github.com/SarthakRH/Qulyis/actions/workflows/verify.yml/badge.svg)](https://github.com/SarthakRH/Qulyis/actions/workflows/verify.yml)
![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C?logo=cplusplus&logoColor=white)
![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS-222?logo=linux&logoColor=white)
![Version](https://img.shields.io/badge/version-0.1.0-2ea44f)
![Schema](https://img.shields.io/badge/report%20%26%20config-schema%20v1-8957e5)

<img src="docs/images/pipeline-flow.svg" alt="Animated Waymark data flow" width="100%">

</div>

---

## Table of contents

- [What it does](#what-it-does)
- [See it run](#see-it-run)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Configuration and approval workflow](#configuration-and-approval-workflow)
- [Feed updates](#feed-updates)
- [Service setup and recovery](#service-setup-and-recovery)
- [Security model](#security-model)
- [Verification and evidence](#verification-and-evidence)
- [Limitations](#limitations)
- [Project layout](#project-layout)
- [Contributing](#contributing)

---

## What it does

Waymark runs in the foreground and reports changes against an **explicitly approved file baseline**. It also inventories installed packages and checks supported Linux ecosystems against a **verified local advisory snapshot**.

| Capability | What you get |
| --- | --- |
| 🗂️ **File integrity monitoring** | Native file notifications (inotify / FSEvents) schedule reconciliation. Files are opened read-only through directory descriptors, symlinks are never followed, and metadata is re-checked around streaming hashes. |
| 📦 **Package inventory** | Native DEB and RPM collectors on Linux. Homebrew inventory is reported, with vulnerability matching explicitly marked `unsupported` until a verified source exists. |
| 🛡️ **Advisory matching** | Matches installed packages against a per-scan, verified advisory database generation. A trusted snapshot digest gates every activation. |
| ✍️ **Authenticated baseline** | Baseline bytes are HMAC-protected. Changes are only accepted through an explicit `baseline accept` after a complete scan. |
| 📡 **Signed, replay-safe delivery** | Reports go through a durable SQLite outbox over HTTPS with per-agent HMAC. Queued envelopes survive restarts and receiver outages. |
| 🧯 **Bounded by design** | Bounded hash pool, bounded queues, systemd CPU/memory/descriptor limits, and a launchd job with its own resource bounds. |

## See it run

These captures are rendered from the real logs in [`release/evidence/`](release/evidence). The replay is an animated SVG, so it plays directly in the README.

**Live replay of the CI test run** (animated):

<img src="docs/images/terminal-demo.svg" alt="Animated replay of the ctest run" width="100%">

**Test suite, captured from `ubuntu-ctest.log`:**

<img src="docs/images/terminal-ctest.svg" alt="ctest output: 4 of 4 suites passed" width="820">

**Inventory acceptance against a real verified feed snapshot:**

<img src="docs/images/terminal-acceptance.svg" alt="Inventory acceptance output with exit 0" width="900">

> Waymark is a command-line agent, so these are terminal captures rather than GUI screenshots. There is no graphical interface to photograph.

## Architecture

```mermaid
flowchart LR
    W[Native file notifications] --> S[Scheduler]
    C[Validated config generation] --> S
    S --> F[Descriptor traversal and bounded hash pool]
    S --> P[Package inventory and verified advisory adapter]
    F --> B[Authenticated baseline comparison]
    B --> D[SQLite report transaction]
    P --> D
    D --> H[HTTPS delivery and durable receiver]
```

File notifications only **schedule** reconciliation. The scanner opens files read-only through directory descriptors, refuses to follow symlinks and checks metadata around streaming. Exclusions match on path components. Paths with malformed UTF-8 degrade coverage instead of being silently skipped.

- **Cache reuse** uses file identity and change timestamps, with periodic full rehashes.
- **Deletions** are only inferred after a complete traversal.
- **Traversal** uses `openat2` where available and a component-by-component `openat` fallback. macOS uses the fallback.
- **Known edges:** mount changes, rename races and blocking filesystems can affect snapshot and shutdown boundaries.

The Linux scanner uses a verified per-scan advisory database generation. A separate fixture scanner exercises typed version parsing and range matching. It indexes ranges by ecosystem, distro, release and package, with construction expected in O(M) and matching in O(N + Σ K<sub>i</sub>) across retrieved buckets, before version comparison and result ordering.

## Quick start

### Build (Linux, from Windows via WSL2)

Use an Ubuntu 24.04 WSL2 distribution for local Linux work. Keep the checkout on the Linux filesystem for watcher and private-state tests, since Windows-mounted directories have different permissions and event semantics.

```sh
cd /path/to/Qulyis
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build libssl-dev libsqlite3-dev libcurl4-openssl-dev libgtest-dev nlohmann-json3-dev python3
cmake --preset ci
cmake --build --preset ci --parallel 4
ctest --preset ci --output-on-failure --no-tests=error
```

On **macOS 15**, use the Xcode command-line tools, install Ninja and OpenSSL 3, and pass the OpenSSL prefix as `OPENSSL_ROOT_DIR`. The build can fetch pinned JSON and test-library sources when matching system packages are absent. Dependency versions and troubleshooting are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

### Runtime dependencies

- OpenSSL 3
- SQLite
- libcurl

Linux packages target the Ubuntu 24.04 library ABI. The macOS build uses system SQLite and curl plus a separately installed OpenSSL 3. Collection and advisory executables are installed separately, so you control their versions.

## Configuration and approval workflow

Copy the [configuration example](config/example.json) and set **absolute** paths for watched roots, the state directory and protected key files. Use canonical paths, including the real path of a macOS system-directory alias. For deliberate temporary fixtures, relative paths are resolved against the configuration file.

Requirements:

- The state directory is owned by the service account with mode `0700`.
- Baseline and reporting keys are separate raw random keys, owned by the account, mode `0600` or stricter.
- Start in local mode and inspect coverage in the JSON report.

```sh
waymark config check --config /etc/waymark/config.json
waymark scan --once --config /etc/waymark/config.json
waymark baseline init --config /etc/waymark/config.json
waymark serve --config /etc/waymark/config.json
```

After investigating intended changes, stop the service and run `waymark baseline accept` under its account. Both approval commands require a complete file scan. If an approved baseline fails authentication, investigate and re-enroll through [Reporting and state](docs/reporting.md).

## Feed updates

Obtain the snapshot URL and SHA-256 from a trusted publisher or an authenticated, freshness-checked mirror. Download into an agent-owned staging directory, then activate under the service account. Waymark keeps the previous valid snapshot for a bounded fallback window. Check the reported digest, build time and coverage after every activation.

```sh
python3 scripts/fetch.py feed "$FEED_URL" "$FEED_SHA256" "$STAGE/feed.tar.zst"
waymark feed update --config /etc/waymark/config.json --archive "$STAGE/feed.tar.zst" --sha256 "$FEED_SHA256"
```

## Service setup and recovery

- **Linux** ships a systemd unit. Provision a dedicated `waymark` account and group, install the binary at `/usr/local/bin/waymark`, install config and credential files, then enable the unit. State lives in `/var/lib/waymark`. The unit sets a 50% CPU quota, a 192 MiB memory pressure threshold, a 256 MiB memory ceiling, 1,024 open descriptors and a 20-second stop timeout.
- **macOS** ships a launchd job for `_waymark`. Provision the account locally, create private state and log directories, and review canonical paths before installing. The job declares a lower scheduling priority, descriptor bounds and a stop timeout.
- **Reload:** send `SIGHUP` or use the systemd reload action to validate a replacement and reconcile after the watch cutover. Changing state locations or the report destination requires an intentional restart and the stream procedure in [Reporting and state](docs/reporting.md).
- **Backups:** stop the agent before backing up or restoring SQLite state, and protect report and baseline data in backups. A receiver that already advanced past a restored sender needs operator recovery. Budget outbox space for outages.

## Security model

**Threats considered:** hostile paths and config, feed corruption, outages, replay and resource exhaustion.

**Controls:**

- No-follow descriptor resolution for every file operation
- Validation plus size limits on config and feed input
- Trusted snapshot digests before any feed activates
- HTTPS and per-agent HMAC on the report stream
- Durable replay state and bounded queues

**Out of scope:** a compromised kernel, a privileged administrator or stolen keys defeat host-local trust. HMAC protects baseline bytes against edits by parties without the key, but detecting rollback to an older valid baseline requires an independent generation store.

## Verification and evidence

Evidence from the Debian 12 WSL2 re-verification and the Ubuntu 24.04 runs is kept in [`release/evidence/`](release/evidence). Highlights from [`debian-verification-summary.txt`](release/evidence/debian-verification-summary.txt):

- **CI preset ctest:** 4/4 suites passed (unit, integration, platform acceptance, delivery).
- **Regression check:** a SIGPIPE regression test fails when the `sigaddset(SIGPIPE)` line is removed and passes with it.
- **ASan / UBSan / TSan:** 4/4 each.
- **Reproducible packaging:** two independent release builds produce byte-identical artifacts.
- **Fuzzing:** libFuzzer ran config, DEB, RPM and semver targets for 20,000 runs each with no crashes.
- **Static checks:** `clang-format` and `clang-tidy` are clean.

Not yet run locally: the systemd service test, the core-dump lab, benchmarks and macOS. macOS runs on hosted CI (`macos-15`) through the workflow in [`.github/workflows/verify.yml`](.github/workflows/verify.yml).

## Limitations

- **Homebrew advisory matching** reports `unsupported` until an eligible verified source and end-to-end match evidence exist. Homebrew inventory is tracked separately.
- macOS resource limits, protected-path visibility and launchd behaviour must be confirmed on each target.
- Deployment defaults need verification for the service account and for root.
- Baseline rollback protection requires an external trust domain.
- Use a supported publisher snapshot with a trusted digest, and review its data terms.

## Project layout

```text
include/waymark/   public agent header
src/               config, integrity, inventory, platform, state, version, main
tests/             unit, fuzz, integration, platform and service acceptance tests
bench/             file-integrity benchmark and measurement script
scripts/           feed fetch, packaging, fuzz check, receiver reference
config/            example configuration and JSON schema
packaging/         systemd unit, launchd plist, crash-debug config
release/evidence/  captured verification logs and reports
docs/              reporting contract and receiver first-run notes
```

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Keep host inventories, secret material and private keys out of commits. Run the `ci` preset tests before opening a pull request.

---

<div align="center">

Changelog: [CHANGELOG.md](CHANGELOG.md) · Third-party notices: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)

</div>
