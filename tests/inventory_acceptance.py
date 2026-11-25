#!/usr/bin/env python3
"""Native scanner and collector evidence with metadata-only package fixtures."""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile


def run(command, *, env=None, timeout=90, expected=0):
    result = subprocess.run([str(arg) for arg in command], env=env, timeout=timeout,
                            text=True, capture_output=True, check=False)
    if result.returncode != expected:
        raise AssertionError((command[1:], result.returncode, result.stderr[-2000:],
                              result.stdout[-2000:]))
    return result


def dump(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def fixture_config(path):
    watched = path / "watched"
    watched.mkdir(mode=0o755)
    (watched / "sentinel.txt").write_text("synthetic inventory test\n")
    state = path / "state"
    state.mkdir(mode=0o700)
    return {
        "schema_version": 1,
        "watch_roots": [{"id": "fixture", "path": str(watched)}],
        "state_dir": str(state),
        "reporting": {"mode": "local"},
        "inventory": {"timeout_seconds": 60, "max_findings": 4096},
    }


def os_release(root, distro, version, name, more=""):
    etc = root / "etc"
    etc.mkdir(parents=True)
    (etc / "os-release").write_text(
        f"ID={distro}\nVERSION_ID={version}\nNAME=\"{name}\"\nVERSION=\"{version}\"\n{more}"
    )


def make_deb_fixture(root, version, collector):
    os_release(root, "debian", "12", "Debian GNU/Linux", "VERSION_CODENAME=bookworm\n")
    database = root / "var/lib/dpkg"
    (database / "updates").mkdir(parents=True)
    (database / "status").write_text(
        f"Package: libssl3\nStatus: install ok installed\nPriority: optional\n"
        f"Section: libs\nInstalled-Size: 1\nMaintainer: Fixtures <fixture@example.invalid>\n"
        f"Architecture: amd64\nSource: openssl\nVersion: {version}\n"
        "Description: synthetic metadata only\n\n"
    )
    sql = (
        "SELECT name,version,arch AS architecture,source FROM deb_packages WHERE admindir = "
        f"'{str(database).replace(chr(39), chr(39) * 2)}' AND status IN ('installed','install ok installed','hold ok installed')"
    )
    rows = json.loads(run([collector, "--json", "--disable_events", "--disable_extensions", sql]).stdout)
    assert len(rows) == 1, rows
    assert rows[0]["name"] == "libssl3" and rows[0]["source"] == "openssl", rows
    assert rows[0]["version"] == version, rows
    return {"os": {"id": "debian", "version_id": "12"},
            "packages": [{"ecosystem": "deb", **rows[0]}]}


def make_rpm_fixture(root, release):
    os_release(root, "rhel", "9", "Red Hat Enterprise Linux", 'PLATFORM_ID="platform:el9"\n')
    tree = root / "build"
    tree.mkdir()
    spec = tree / "curl.spec"
    spec.write_text(f"""Name: curl
Version: 7.76.1
Release: {release}
Epoch: 0
Summary: Synthetic package metadata
License: MIT
%description
Contains a synthetic text marker.
%install
mkdir -p %{{buildroot}}/usr/share/waymark-fixture
echo fixture > %{{buildroot}}/usr/share/waymark-fixture/marker.txt
%files
/usr/share/waymark-fixture/marker.txt
""")
    run(["rpmbuild", "-bb", "--define", f"_topdir {tree}", "--target", "x86_64", spec])
    package, = (tree / "RPMS").glob("*/*.rpm")
    database = root / "var/lib/rpm"
    database.mkdir(parents=True)
    run(["rpm", "--dbpath", database, "--initdb"])
    run(["rpm", "--dbpath", database, "-i", "--justdb", "--nodeps", "--noscripts", package])
    shutil_target = root / "catalog"
    shutil_target.mkdir()
    (root / "etc").rename(shutil_target / "etc")
    (root / "var").rename(shutil_target / "var")
    rpm_file = {
        "ecosystem": "rpm", "name": "curl", "version": "7.76.1", "release": release,
        "epoch": 0, "architecture": "x86_64", "source": f"curl-7.76.1-{release}.src.rpm",
    }
    return {"os": {"id": "rhel", "version_id": "9"}, "packages": [rpm_file]}, shutil_target


def normalized_match(match):
    return (
        match["artifact"]["name"], match["artifact"]["version"],
        match["vulnerability"]["id"], match["vulnerability"]["severity"],
    )


def normalized_finding(finding):
    return (
        finding["package"]["name"], finding["installed_version"],
        finding["advisory_id"], finding["severity"],
    )


def scan(agent, config_path):
    result = run([agent, "scan", "--once", "--config", config_path])
    return json.loads(result.stdout)


def assert_advisory(args, config, folder, fixture, reference, env, expected_ids, vulnerable):
    fixture_path = folder / "packages.json"
    config_path = folder / "test.json"
    dump(fixture_path, fixture)
    config["inventory"]["packages_fixture"] = str(fixture_path)
    dump(config_path, config)
    report = scan(args.agent, config_path)
    dump(args.evidence / f"{folder.name}-report.json", report)
    assert report["complete"], report["coverage"]
    assert report["provenance"]["feed"]["archive_sha256"] == args.sha256, report["provenance"]
    assert report["provenance"]["scanner"]["version"] == "0.122.1", report["provenance"]
    assert report["files"][0]["sha256"] == hashlib.sha256(b"synthetic inventory test\n").hexdigest()
    converted = {normalized_finding(item) for item in report["findings"]["advisories"]}
    output = run([args.scanner, "--config", Path(env["HOME"]) / "scanner.yaml", f"dir:{reference}", "-o", "json"], env=env)
    native = {normalized_match(item) for item in json.loads(output.stdout)["matches"]}
    assert converted == native, {"adapter_only": sorted(converted-native),
                                 "reference_only": sorted(native-converted)}
    expected = sorted(item for item in converted if item[2] in expected_ids)
    assert bool(expected) == vulnerable, {"expected_ids": sorted(expected_ids),
                                          "findings": sorted(converted)}
    return {"case": folder.name, "matched": len(converted), "expected_matches": expected}


def exercise_feed(args, config_path, state):
    feed_file = state / "feed/active.json"
    anchor = json.loads(feed_file.read_text())
    bad_file = config_path.with_name("invalid.tar.zst")
    bad_file.write_bytes(b"intentionally corrupt archive\n")
    command = [args.agent, "feed", "update", "--config", config_path, "--archive", bad_file,
               "--sha256", args.sha256]
    rejected = run(command, expected=1)
    assert "feed_archive_digest_mismatch" in rejected.stderr, rejected.stderr
    rejected_manifest = json.loads(feed_file.read_text())
    assert rejected_manifest["current"] == anchor["current"], rejected_manifest
    fallback = scan(args.agent, config_path)
    assert fallback["provenance"]["feed"]["selection"] == "fallback_after_rejected_update"
    assert fallback["complete"], fallback["coverage"]

    generation = state / "feed" / anchor["current"]["generation"]
    db, = generation.rglob("vulnerability.db")
    with db.open("r+b") as output:
        prefix = output.read(16)
        output.seek(0)
        output.write(b"\x00" * len(prefix))
    try:
        damaged = scan(args.agent, config_path)
        assert damaged["coverage"]["inventory"]["advisories"]["reason"] == "feed_validation_failed"
        assert damaged["findings"]["advisories"] == []
    finally:
        with db.open("r+b") as output:
            output.write(prefix)

    # Inject an expired cached manifest while retaining a real valid database.
    expired_manifest = json.loads(feed_file.read_text())
    expired_manifest["current"]["built"] = "2000-01-01T12:00:00Z"
    dump(feed_file, expired_manifest)
    try:
        expired = scan(args.agent, config_path)
        assert expired["coverage"]["inventory"]["advisories"]["reason"] == "feed_expired"
        assert expired["findings"]["advisories"] == []
    finally:
        dump(feed_file, anchor)
    recovered = scan(args.agent, config_path)
    assert recovered["complete"], recovered["coverage"]

    for name, result in (("archive-rejected-fallback", fallback), ("db-corrupted", damaged),
                         ("feed-expired-fixture", expired), ("feed-recovered", recovered)):
        dump(args.evidence / f"{name}.json", result)


def exercise_version_reference(args, path, config):
    comparisons = {
        "deb": [
            ("1.0-1", "0:1.0-1"), ("1:1.0-1", "2.0-1"),
            ("1.0~rc1-1", "1.0-1"), ("1.0-1~bpo1", "1.0-1"),
            ("1.0-1+b2", "1.0-1+b10"), ("1.0-00", "1.0-0"),
        ],
        "rpm": [
            ("1.0-1", "0:1.0-1"), ("1:1.0-1", "2.0-1"),
            ("1.0~rc1-1", "1.0-1"), ("1.0^git1-1", "1.0-1"),
            ("1.0^git1-1", "1.0.1-1"), ("1.0-05.el9", "1.0-5.el9"),
        ],
    }
    packages, ranges, evidence = [], [], []
    for ecosystem, pairs in comparisons.items():
        distro, distro_release = ("debian", "12") if ecosystem == "deb" else ("rhel", "9")
        for index, (lhs, rhs) in enumerate(pairs):
            name = f"{ecosystem}-{index}"
            ecosystem_fields = {"ecosystem": ecosystem, "distro": distro, "name": name}
            package = {
                **ecosystem_fields, "version": lhs, "architecture": "amd64",
                "distro_release": distro_release,
            }
            if ecosystem == "deb":
                lt = subprocess.run(["dpkg", "--compare-versions", lhs, "lt", rhs], check=False)
                eq = subprocess.run(["dpkg", "--compare-versions", lhs, "eq", rhs], check=False)
                assert lt.returncode in (0, 1) and eq.returncode in (0, 1)
                order = -1 if lt.returncode == 0 else (0 if eq.returncode == 0 else 1)
            else:
                code = (f'local x, y = rpm.ver("{lhs}"), rpm.ver("{rhs}"); '
                        'print(x < y and -1 or (x == y and 0 or 1))')
                order = int(run(["rpm", "--eval", "%{lua:" + code + "}"]).stdout)
                prefix, separator, suffix = lhs.partition(":")
                package["epoch"] = int(prefix) if separator else None
                package["version"], package["release"] = (suffix if separator else lhs).rsplit("-", 1)
                package["architecture"] = "x86_64"
            packages.append(package)
            sql = (
                f"SELECT CASE WHEN '{lhs}' COLLATE version_{'dpkg' if ecosystem == 'deb' else 'rhel'} "
                f"< '{rhs}' THEN -1 WHEN '{lhs}' COLLATE version_{'dpkg' if ecosystem == 'deb' else 'rhel'} "
                f"= '{rhs}' THEN 0 ELSE 1 END AS ordering"
            )
            collector_order = int(json.loads(run([args.collector, "--json", sql]).stdout)[0]["ordering"])
            evidence.append({"name": name, "lhs": lhs, "rhs": rhs, "reference_order": order,
                             "collector_order": collector_order})
            for relation, bounds in (
                ("lt", {"upper": rhs}),
                ("eq", {"lower": rhs, "upper": rhs, "upper_inclusive": True}),
                ("gt", {"lower": rhs, "lower_inclusive": False}),
            ):
                ranges.append({**ecosystem_fields, "release": distro_release, **bounds,
                               "advisory_id": f"{name}-{relation}", "severity": "Medium"})

    config_path = path / "version-config.json"
    package_file = path / "version-packages.json"
    advisory_file = path / "version-advisories.json"
    dump(package_file, {"os": {"id": "debian", "version_id": "12"}, "packages": packages})
    dump(advisory_file, {"schema_version": 1, "advisories": ranges})
    demo = dict(config)
    demo["inventory"] = {"packages_fixture": str(package_file), "advisories_fixture": str(advisory_file)}
    dump(config_path, demo)
    report = scan(args.agent, config_path)
    assert report["complete"], report["coverage"]
    observed = {item["advisory_id"] for item in report["findings"]["advisories"]}
    relation_for = {-1: "lt", 0: "eq", 1: "gt"}
    expected = {f"{entry['name']}-{relation_for[entry['reference_order']]}" for entry in evidence}
    assert observed == expected, (observed, expected, evidence)
    dump(args.evidence / "version-reference.json", {
        "package_manager_cases": evidence,
        "collector_agreement": sum(row["reference_order"] == row["collector_order"] for row in evidence),
        "curated_agreement": len(observed),
    })


def test_linux(args, path):
    config = fixture_config(path)
    config["inventory"]["scanner"] = str(args.scanner)
    config_path = path / "config.json"
    dump(config_path, config)
    setup = run([args.agent, "feed", "update", "--config", config_path, "--archive",
                 args.archive, "--sha256", args.sha256], timeout=320)
    state = Path(config["state_dir"])
    manifest = json.loads((state / "feed/active.json").read_text())
    feed = manifest["current"]
    env = {
        "PATH": os.defpath, "HOME": str(path), "TMPDIR": str(path),
        "GRYPE_DB_CACHE_DIR": str(state / "feed" / feed["generation"]),
        "GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false",
        "GRYPE_DB_VALIDATE_BY_HASH_ON_START": "true", "GRYPE_EXTERNAL_SOURCES_ENABLE": "false",
    }
    (path / "scanner.yaml").write_text("{}\n")
    evidence = []
    for name, version, vulnerable in (
        ("deb-vulnerable", "3.0.11-1~deb12u2", True),
        ("deb-fixed", "3.0.13-1~deb12u1", False),
    ):
        root = path / name
        root.mkdir()
        packages = make_deb_fixture(root / "catalog", version, args.collector)
        evidence.append(assert_advisory(args, config, root, packages, root / "catalog", env,
                                        {"CVE-2024-0727"}, vulnerable))
    for name, release, vulnerable in (
        ("rpm-vulnerable", "23.el9_2.1", True),
        ("rpm-fixed", "26.el9_3.2", False),
    ):
        root = path / name
        root.mkdir()
        packages, reference = make_rpm_fixture(root, release)
        evidence.append(assert_advisory(args, config, root, packages, reference, env,
                                        {"CVE-2023-38545", "RHSA-2023:5763", "RHSA-2023:6745"},
                                        vulnerable))

    dump(args.evidence / "native-parity.json", {
        "started_at": args.started_at, "platform": platform.platform(),
        "feed": feed, "setup": json.loads(setup.stdout), "cases": evidence,
    })
    print(json.dumps(evidence), flush=True)
    print("T01 native DEB collector fixture, RPM metadata fixture and native scanner parity passed",
          flush=True)
    exercise_version_reference(args, path, config)
    print("Native DEB/RPM package-manager version reference comparison passed", flush=True)
    exercise_feed(args, path / "deb-vulnerable/test.json", state)
    print("T07 real archive rejection, prior fallback, local DB corruption, synthetic expiry and recovery passed",
          flush=True)


def test_macos(args, path):
    config = fixture_config(path)
    config["inventory"]["collector"] = str(args.collector)
    config_path = path / "config.json"
    dump(config_path, config)
    report = scan(args.agent, config_path)
    coverage = report["coverage"]["inventory"]
    assert coverage["packages"]["status"] == "complete" and coverage["packages"]["ecosystem"] == "homebrew", coverage
    assert coverage["advisories"]["status"] == "unsupported", coverage
    actual = report["inventory"]["packages"]
    assert any(row["ecosystem"] == "homebrew" and row["name"] == args.formula for row in actual), actual
    dump(args.evidence / "homebrew-coverage.json", {
        "platform": platform.platform(), "collector": report["provenance"]["collector"],
        "coverage": coverage, "package_count": len(actual), "detected_formula": args.formula,
    })
    print("T01 native Homebrew inventory passed, advisory matching unsupported", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent", required=True, type=Path)
    parser.add_argument("--collector", required=True, type=Path)
    parser.add_argument("--scanner", type=Path)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--formula", default="openssl@3")
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--keep-work", type=Path, help="retain synthetic scratch files in a new directory")
    args = parser.parse_args()
    for attr in ("agent", "collector", "scanner", "archive", "evidence"):
        if getattr(args, attr) is not None:
            setattr(args, attr, getattr(args, attr).resolve())
    args.started_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    args.evidence.mkdir(parents=True, exist_ok=True)
    def exercise(path):
        path = path.resolve()  # remove macOS /var -> /private/var before watcher opens
        path.chmod(0o755)  # the collector may open its fixture db as nobody
        if platform.system() == "Darwin":
            test_macos(args, path)
        elif args.scanner and args.archive and args.sha256:
            test_linux(args, path)
        else:
            parser.error("Linux native acceptance requires scanner, archive, and sha256")

    if args.keep_work is not None:
        args.keep_work.mkdir()
        exercise(args.keep_work)
    else:
        with tempfile.TemporaryDirectory(prefix="waymark-inventory-") as temporary:
            exercise(Path(temporary))

if __name__ == "__main__":
    main()
