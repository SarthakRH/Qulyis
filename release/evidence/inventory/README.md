# Native inventory and feed evidence

Ubuntu 24.04 in WSL2 on x86_64 ran the real pinned collector and scanner.
The inventory acceptance harness completed with exit code 0. The Linux test
tree contained synthetic files, a temporary DPkg status database, and a
temporary RPM database populated with a metadata-only fixture. This exercised
the live DEB collector against its temporary database and native scanner
cataloging for both ecosystems. RPM adapter inputs were typed fixtures.

The run used the integrated worktree source before its first Git commit.
The tested Debug executable SHA-256 was
`8ff7566716737f4806c8960f000d2bc3ba333b5d3628ce645a9c48ace03cbc45`.
The verified feed pin is in [verified-feed.json](verified-feed.json).

```sh
cmake -S . -B build/inventory-ci -G Ninja -DBUILD_TESTING=OFF -DCMAKE_BUILD_TYPE=Debug
cmake --build build/inventory-ci -j 2
python3 tests/inventory_acceptance.py \
  --agent build/inventory-ci/waymark \
  --collector build/upstream/osqueryi --scanner build/upstream/grype \
  --archive build/inventory-evidence/feed.tar.zst \
  --sha256 fdf0cdec0b112f6769c3fd38cd5f992a3bb6162a4ab2fe30d639d14ae41ea8a9 \
  --evidence build/inventory-evidence/native-fix2 \
  --keep-work /var/tmp/waymark-inventory-accept-01
```

[native-parity.json](native-parity.json) records identical normalized findings
between native-cataloged and adapted fixtures. The selected Debian advisory
was Medium severity and the selected RPM advisory was High severity.
Each target advisory was absent at its corresponding fixed version. The
full feed reported distinct advisories that affect those fixed versions.

[version-reference.json](version-reference.json) records 12 of 12 agreements
with the native package managers and 7 of 12 with collector collations.

[native-success.log](native-success.log) closes the archive rejection, last
verified generation fallback, installed database corruption, expired manifest
fixture and recovery cases. [age-policy.json](age-policy.json) records the same
real snapshot under a one-hour age policy. [offline.json](offline.json)
records a scan in an unshared Linux network namespace with loopback as the
sole interface. The expected advisory remained present.

Homebrew and live inventory on an RPM-based OS require their own native runs.
This evidence describes the Linux inventory and feed portions of T01 and T07.
