#!/usr/bin/env bash
set -euo pipefail
runs=${1:?expected iteration count}
output=${2:?expected output directory}
mkdir -p "$output"
output="$(cd "$output" && pwd)"
corpora="$(mktemp -d)"
trap 'rm -rf "$corpora"' EXIT
for parser in config deb rpm semver; do
    mkdir "$corpora/$parser"
    printf '%s' '???:/-01..x' > "$corpora/$parser/malformed"
    python3 -c 'import sys; sys.stdout.write("9" * 70000)' > "$corpora/$parser/oversized"
done
printf '%s' '{"schema_version":1,"state_dir":"state","watch_roots":[{"id":"data","path":"root"}]}' > "$corpora/config/complete"
printf '%s' '0:1.0~rc1-1' > "$corpora/deb/revision"
printf '%s' '1:1.0^next-1.el9' > "$corpora/rpm/release"
printf '%s' '1.0.0-rc.5+build' > "$corpora/semver/prerelease"
for parser in config deb rpm semver; do
    "build/fuzz/fuzz_$parser" -seed=16477 -runs="$runs" -max_len=70500         -artifact_prefix="$output/$parser-" "$corpora/$parser" 2>&1 | tee "$output/fuzz-$parser.log"
done
