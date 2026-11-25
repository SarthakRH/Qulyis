#!/usr/bin/env bash
# T08 runs a transient service against a synthetic, read-only watched tree.
set -euo pipefail

if [[ $# != 1 || ! -x "$1" ]]; then
    echo "usage: sudo bash tests/service_acceptance.sh /path/to/waymark" >&2
    exit 2
fi
if [[ $EUID != 0 || "$(ps -p 1 -o comm=)" != systemd || ! -r /sys/fs/cgroup/cgroup.controllers ]]; then
    echo "BLOCKED: test requires root, systemd PID 1 and cgroup v2" >&2
    exit 77
fi

fixture=$(mktemp -d /run/waymark-service-XXXXXXXX)
unit=${fixture##*/}
state="/var/lib/$unit"
if [[ -e $state || -L $state ]]; then
    rmdir -- "$fixture"
    echo "Concurrent state directory exists for this fixture" >&2
    exit 2
fi
service_pid=
completed=false
cleanup() {
    systemctl stop "$unit.service" >/dev/null 2>&1 || true
    if [[ -n $service_pid ]]; then
        wait "$service_pid" 2>/dev/null || true
    fi
    if [[ $completed == false && -f "$fixture/service.log" ]]; then
        cat "$fixture/service.log" >&2
    fi
    rm -rf -- "$fixture" "$state"
}
trap cleanup EXIT

echo "T08 Linux transient unit=$unit kernel=$(uname -r) architecture=$(uname -m)"
echo "fixture binary SHA-256 $(sha256sum "$1" | cut -d ' ' -f 1)"
chmod 0755 "$fixture"
install -m 0755 "$1" "$fixture/waymark"
mkdir -m 0755 "$fixture/watched"
printf 'synthetic service sentinel\n' > "$fixture/watched/probe"
chmod 0666 "$fixture/watched/probe"
digest=$(sha256sum "$fixture/watched/probe" | cut -d ' ' -f 1)
printf '{"os":{"id":"ubuntu","version_id":"24.04"},"packages":[]}\n' > "$fixture/packages.json"
printf '{"schema_version":1,"advisories":[]}\n' > "$fixture/advisories.json"
cat > "$fixture/config.json" <<EOF
{
    "schema_version": 1,
    "state_dir": "$state",
    "watch_roots": [{"id":"service-fixture","path":"$fixture/watched","exclude":[]}],
    "inventory": {"packages_fixture":"$fixture/packages.json","advisories_fixture":"$fixture/advisories.json"},
    "reporting": {"mode":"local"},
    "schedule": {"interval_seconds":120,"shutdown_seconds":5}
}
EOF

cat > "$fixture/inside.sh" <<'EOF'
set -euo pipefail
fixture=$1
uid=$(id -u)
echo "uid=$uid gid=$(id -g) account=$(id -un)"
[[ $uid != 0 && "$(id -un)" == nobody ]]
limits=$(grep -E '^(CapEff|NoNewPrivs):' /proc/self/status)
printf '%s\n' "$limits"
grep -Eq '^CapEff:[[:space:]]+0+$' <<< "$limits"
grep -Eq '^NoNewPrivs:[[:space:]]+1$' <<< "$limits"
group=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)
read -r quota period < "$group/cpu.max"
mem_high=$(cat "$group/memory.high")
mem_max=$(cat "$group/memory.max")
task_max=$(cat "$group/pids.max")
printf 'cpu.max=%s %s memory.high=%s memory.max=%s pids.max=%s\n' \
    "$quota" "$period" "$mem_high" "$mem_max" "$task_max"
[[ $quota != max && $((quota * 2)) == "$period" ]]
[[ $mem_high == 201326592 && $mem_max == 268435456 && $task_max == 64 ]]
nice=$(ps -o ni= -p "$$")
io=$(ionice -p "$$")
nofile=$(ulimit -n)
core=$(ulimit -c)
printf 'nice=%s io=%s nofile=%s core=%s\n' "$nice" "$io" "$nofile" "$core"
(( nice == 10 ))
[[ $io == 'best-effort: prio 6' && $nofile == 1024 && $core == 0 ]]
mount_options=$(findmnt -T "$fixture/watched" -n -o VFS-OPTIONS)
echo "watched_mount=$mount_options"
grep -Eq '(^|,)ro(,|$)' <<< "$mount_options"
python3 - "$fixture/watched/probe" <<'PY'
import errno
import os
import sys
try:
    fd = os.open(sys.argv[1], os.O_WRONLY)
except OSError as error:
    if error.errno != errno.EROFS:
        raise
    print("synthetic write open rejected with EROFS", flush=True)
else:
    os.close(fd)
    raise RuntimeError("synthetic watched mount permitted a write open")
PY
exec "$fixture/waymark" serve --config "$fixture/config.json"
EOF

# Use a dedicated transient service process under a pre-existing unprivileged account.
# The effective values match packaging/waymark.service. The fixture state and root are unique.
systemd-run --wait --pipe --collect --unit "$unit" --service-type=exec \
    -p User=nobody -p Group=nogroup -p "StateDirectory=$unit" -p StateDirectoryMode=0700 \
    -p "RuntimeDirectory=$unit-runtime" -p RuntimeDirectoryMode=0700 -p UMask=0077 \
    -p NoNewPrivileges=yes -p CapabilityBoundingSet= -p ProtectSystem=strict -p ProtectHome=read-only \
    -p PrivateTmp=yes -p RestrictSUIDSGID=yes -p "ReadOnlyPaths=$fixture/watched" \
    -p Nice=10 -p IOSchedulingClass=best-effort -p IOSchedulingPriority=6 -p CPUQuota=50% \
    -p MemoryHigh=192M -p MemoryMax=256M -p TasksMax=64 -p LimitNOFILE=1024 -p LimitCORE=0 \
    -p TimeoutStopSec=20s -- /bin/bash "$fixture/inside.sh" "$fixture" \
    > "$fixture/service.log" 2>&1 &
service_pid=$!

ready=false
for attempt in {1..100}; do
    if grep -q "$digest" "$fixture/service.log" 2>/dev/null; then
        ready=true
        break
    fi
    if ! kill -0 "$service_pid" 2>/dev/null; then
        break
    fi
    sleep 0.2
done
if [[ $ready != true ]]; then
    echo "FAIL: did not receive a daemon report with the expected synthetic hash" >&2
    exit 1
fi
systemctl stop "$unit.service"
wait "$service_pid"
[[ "$(sha256sum "$fixture/watched/probe" | cut -d ' ' -f 1)" == "$digest" ]]
python3 - "$fixture/service.log" "$digest" <<'PY'
import json
from pathlib import Path
import sys

records = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()
           if line.startswith("{")]
reports = [item for item in records if "scan_id" in item and "files" in item]
assert len(reports) == 1, len(reports)
report = reports[0]
assert report["complete"] is True
assert report["resources"]["effective_uid"] != 0
assert report["resources"]["open_files_soft"] == 1024
assert report["resources"]["core_bytes_soft"] == 0
assert report["coverage"]["files"]["service-fixture"]["status"] == "complete"
assert report["files"] == [{"root_id": "service-fixture", "path": "probe", "sha256": sys.argv[2]}]
print("verified a complete report and synthetic file digest from the restricted daemon")
PY
cat "$fixture/service.log"
completed=true
echo "PASS: T08 Linux transient service limits and read-only watched path"
