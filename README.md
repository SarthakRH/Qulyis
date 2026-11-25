# Waymark

Waymark runs in the foreground and reports changes against an approved file
baseline. It also inventories packages and checks supported Linux ecosystems
against a verified local advisory snapshot. Version 0.1.0 uses report and config
schema version 1.

## Build from Windows

Use an existing Ubuntu 24.04 WSL2 distribution for local Linux work, or run the
verification workflow from a private GitHub repository you control. The workflow
targets `ubuntu-24.04` and Apple silicon `macos-15` and uploads per-run evidence.
Runner setup and release credentials are managed by the repository owner.
For local WSL work, run the following in the Ubuntu shell.

```sh
cd /mnt/d/Qulyis
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build libssl-dev libsqlite3-dev libcurl4-openssl-dev libgtest-dev nlohmann-json3-dev python3
cmake --preset ci
cmake --build --preset ci --parallel 4
ctest --preset ci --output-on-failure --no-tests=error
```

Use a temporary directory on the Linux filesystem for private state and watcher
tests. Windows-mounted directories can have different permissions and event
semantics. On macOS 15, use Xcode command-line tools and install Ninja and
OpenSSL 3. Pass the OpenSSL prefix as `OPENSSL_ROOT_DIR`. The build can fetch the
pinned JSON and test-library sources if the matching system packages are absent.

The runtime needs OpenSSL 3, SQLite and libcurl. Linux packages target the
Ubuntu 24.04 library ABI. The macOS build uses system SQLite and curl and a
separately installed OpenSSL 3. Operators install the collection and advisory
executables separately. See [Upstream dependencies](THIRD_PARTY_NOTICES.md) for
versions, install commands and troubleshooting.

## Run

Copy the [configuration example](config/example.json) and set absolute paths
for the watched roots, separate state directory and protected key files. Use
canonical paths, including the real path of a macOS system-directory alias.
For deliberate temporary fixtures, paths are interpreted relative to the
configuration file. Keep the state directory owned by the service account with
mode 0700. Baseline and reporting key files must contain separate raw random
keys, be owned by the account, and be mode 0600 or stricter. Start in local mode
and inspect coverage in the JSON report.

```sh
waymark config check --config /etc/waymark/config.json
waymark scan --once --config /etc/waymark/config.json
waymark baseline init --config /etc/waymark/config.json
waymark serve --config /etc/waymark/config.json
```

After investigating intended changes, stop the service and run
`waymark baseline accept --config /etc/waymark/config.json` under its account.
Both approval commands require a complete file scan. If an approved baseline
fails authentication, investigate and re-enroll through the procedures in
[Reporting and state](docs/reporting.md).

For a feed update, obtain the snapshot URL and SHA-256 from a trusted publisher
or an authenticated, freshness-checked mirror. Download into an agent-owned
staging directory and run the activation command under the service account.
Waymark retains a previous valid snapshot for a bounded fallback window. Check
the reported snapshot digest, build time and coverage after each activation.

```sh
python3 scripts/fetch.py feed "$FEED_URL" "$FEED_SHA256" "$STAGE/feed.tar.zst"
waymark feed update --config /etc/waymark/config.json --archive "$STAGE/feed.tar.zst" --sha256 "$FEED_SHA256"
```

## Service setup and recovery

- Linux ships a systemd unit. Provision a dedicated `waymark` account and group,
  install the binary at `/usr/local/bin/waymark`, install the configuration and
  credential files, then install and enable the unit. Its working state is
  `/var/lib/waymark`. Grant the account traversal and read rights to approved
  roots. The unit sets a 50% CPU quota, 192 MiB memory pressure threshold,
  256 MiB memory ceiling, 1,024 open descriptors and a 20-second stop timeout.
- macOS ships a launchd job for `_waymark`. Provision the account and group
  locally, create its private state and log directories, and review the
  configured canonical paths before installing the job. Use a separate,
  restricted directory for service reports. Test path visibility and account
  grants on the deployment OS. The job declares a lower scheduling priority,
  descriptor bounds and a stop timeout. See the verification handoff before
  relying on macOS deployment.
- Send `SIGHUP` or use the systemd reload action to validate a replacement and
  reconcile after the watch cutover. State locations and report destination or
  identity changes require an intentional restart and the stream procedure in
  the reporting documentation. Keep queued envelopes and the old receiver keys
  during rotation. Feed and baseline maintenance take the agent lock and
  require the service to release it.
- Stop the agent before backing up or restoring SQLite state. Protect report
  and baseline data in backups. A receiver that already advanced past a
  restored sender requires operator recovery. Budget outbox space for outages.
  See [Reporting and state](docs/reporting.md).

## Architecture and scope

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

File notifications schedule reconciliation. The scanner opens files read-only
through directory descriptors, refuses to follow symlinks and checks file
metadata around streaming. Exclusions use path components. Paths with malformed
UTF-8 degrade coverage. File identities and change timestamps allow cache
reuse, with periodic full rehashes. A complete traversal is required to infer
deletion. Linux uses `openat2` where available and a component-by-component
`openat` fallback. macOS uses the component fallback. Mount changes, rename
races and blocking filesystems can affect snapshot and shutdown boundaries.

The ordinary Linux scanner uses a verified per-scan advisory database
generation. The separate fixture scanner exercises typed version parsing and
range matching. It indexes ranges by ecosystem, distro, release and package.
Construction is expected O(M). Matching N packages is expected
O(N + sum(K_i)) across retrieved buckets, before version comparison and result
ordering. Use curated fixtures for deterministic development, and a verified
Linux advisory source for deployment.

Threats include hostile paths and config, feed corruption, outage, replay and
resource exhaustion. Controls include no-follow descriptor resolution,
validation plus size limits, trusted snapshot digests, HTTPS and per-agent
HMAC, durable replay state and bounded queues. A compromised kernel, privileged
administrator or stolen keys defeats host-local trust. HMAC protects baseline
bytes against edits by parties without its key. Detecting rollback to an older
valid baseline requires an independent generation store.

See the [verification handoff](docs/VERIFICATION.md) for coverage, measurements,
profile evidence and artifact status. See the [debugging log](docs/DEBUGGING.md)
for observed failures and reproductions.

## Limitations and next steps

Homebrew inventory and advisory coverage are tracked separately. Homebrew
advisory matching reports `unsupported` pending an eligible verified source
and end-to-end match evidence. Confirm macOS resource limits, protected-path
visibility and launchd behavior on the target. Deployment defaults require
service-account and root-specific verification. Baseline rollback protection
requires an external trust domain. Use a supported publisher snapshot with a
trusted digest and review its data terms.
