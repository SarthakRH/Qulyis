"""Exercise the installed CLI and real watcher with synthetic files and advisories."""

import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time

BIN = Path(sys.argv[1]).resolve()


def dump(path, value):
    staged = path.with_suffix(".new")
    staged.write_text(json.dumps(value), encoding="utf-8")
    staged.replace(path)


def launch(config, *action, good=True):
    result = subprocess.run([BIN, *action, "--config", config], capture_output=True, text=True, timeout=20)
    if good:
        assert result.returncode == 0, (action, result.stderr)
        return json.loads(result.stdout)
    assert result.returncode != 0, (action, result.stdout)
    return json.loads(result.stderr.splitlines()[-1])


def fixture(path):
    root = path / "root"
    root.mkdir()
    state = path / "state"
    state.mkdir(mode=0o700)
    key = path / "baseline.key"
    key.write_bytes(b"A" * 32)
    key.chmod(0o600)
    packages = path / "packages.json"
    advisories = path / "advisories.json"
    dump(packages, {"os": {"id": "debian", "version_id": "12"}, "packages": [
        {"ecosystem": "deb", "name": "example", "version": "1.0-1", "architecture": "amd64"},
        {"ecosystem": "deb", "name": "example", "version": "1.1-1", "architecture": "arm64"},
        {"ecosystem": "rpm", "distro": "fedora", "distro_release": "40", "name": "rpm-example",
         "version": "3.0", "epoch": "0", "release": "2.fc40", "architecture": "x86_64"},
        {"ecosystem": "rpm", "distro": "fedora", "distro_release": "40", "name": "rpm-example",
         "version": "3.0", "epoch": "0", "release": "3.fc40", "architecture": "aarch64"},
    ]})
    dump(advisories, {"schema_version": 1, "advisories": [
        {"ecosystem": "deb", "distro": "debian", "release": "12", "name": "example",
         "advisory_id": "TEST-DEB-1", "severity": "High", "upper": "1.1-1"},
        {"ecosystem": "rpm", "distro": "fedora", "release": "40", "name": "rpm-example",
         "advisory_id": "TEST-RPM-1", "severity": "Medium", "upper": "0:3.0-3.fc40"},
    ]})
    config = {
        "schema_version": 1,
        "watch_roots": [{"id": "fixture", "path": str(root), "exclude": ["ignored"]}],
        "state_dir": str(state),
        "baseline_key": str(key),
        "hashing": {"workers": 2, "queue_capacity": 1, "cache_capacity": 8, "max_file_bytes": 4096},
        "inventory": {"packages_fixture": str(packages), "advisories_fixture": str(advisories)},
        "reporting": {"mode": "local"},
        "schedule": {"interval_seconds": 90, "debounce_seconds": 0, "shutdown_seconds": 5},
    }
    file = path / "config.json"
    dump(file, config)
    return file, config, root


class Running:
    def __init__(self, path, config):
        self.logs = (path / "logs.jsonl").open("w+")
        self.process = subprocess.Popen([BIN, "serve", "--config", config], stdout=subprocess.PIPE,
                                        stderr=self.logs, bufsize=0)
        self.selector = selectors.DefaultSelector()
        self.selector.register(self.process.stdout, selectors.EVENT_READ)
        self.buffer = bytearray()

    def report(self, predicate=lambda report: True):
        until = time.monotonic() + 12
        while time.monotonic() < until:
            if b"\n" in self.buffer:
                line, _, self.buffer = self.buffer.partition(b"\n")
                report = json.loads(line)
                if predicate(report):
                    return report
                continue
            if self.selector.select(timeout=max(0, until - time.monotonic())):
                data = os.read(self.process.stdout.fileno(), 65536)
                if not data:
                    break
                self.buffer.extend(data)
        self.logs.seek(0)
        raise AssertionError(("no matching report", self.logs.read()))

    def close(self):
        start = time.monotonic()
        try:
            self.process.send_signal(signal.SIGTERM)
            assert self.process.wait(timeout=7) == 0
            assert time.monotonic() - start < 7
        finally:
            if self.process.poll() is None:
                self.process.kill()
                self.process.wait()
            self.selector.close()
            self.process.stdout.close()
            self.logs.seek(0)
            logs = self.logs.read()
            self.logs.close()
        return logs


def check_broken_report_pipe(path, config):
    with (path / "broken-output.log").open("w+") as log:
        process = subprocess.Popen([BIN, "serve", "--config", config],
                                   stdout=subprocess.PIPE, stderr=log)
        process.stdout.close()
        try:
            until = time.monotonic() + 6
            while time.monotonic() < until:
                assert process.poll() is None, "closed report pipe stopped the daemon"
                if "report_output_unavailable" in (path / "broken-output.log").read_text():
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("daemon did not surface failed report output")
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
                assert process.wait(timeout=7) == 0


def main():
    with tempfile.TemporaryDirectory(prefix="waymark-native-") as directory:
        path = Path(directory).resolve()
        file, config, root = fixture(path)
        (root / "original").write_bytes(b"abc")
        (root / "stable").write_bytes(b"stable")
        (root / "ignored").mkdir()
        (root / "ignored" / "outside-coverage").write_bytes(b"ignored")
        assert launch(file, "config", "check")["status"] == "valid"
        first = launch(file, "scan", "--once")
        assert first["complete"], first["coverage"]
        assert any(item["sha256"] == hashlib.sha256(b"abc").hexdigest() for item in first["files"])
        advisory = first["findings"]["advisories"]
        assert sorted(item["advisory_id"] for item in advisory) == ["TEST-DEB-1", "TEST-RPM-1"], advisory
        assert {item["severity"].lower() for item in advisory} == {"high", "medium"}
        print("T01 fixture: vulnerable and fixed DEB/RPM cases and SHA-256 asserted", flush=True)
        launch(file, "baseline", "init")
        running = Running(path, file)
        try:
            running.report()
            rejected = launch(file, "scan", "--once", good=False)
            assert "locked" in rejected["reason"]
            start = time.monotonic()
            (root / "nested").mkdir()
            (root / "nested" / "new").write_bytes(b"new")
            (root / "original").rename(root / "renamed")
            (root / "stable").write_bytes(b"changed")
            report = running.report(lambda item: len(item["findings"]["files"]) == 4)
            assert report["complete"]
            changes = {(item["path"], item["kind"]) for item in report["findings"]["files"]}
            assert changes == {("nested/new", "created"), ("renamed", "created"),
                               ("original", "deleted"), ("stable", "modified")}, changes
            (root / "nested" / "new").unlink()
            assert running.report(lambda item: len(item["findings"]["files"]) == 3)["complete"]
            print(f"T02 native: rename, create, modify, delete in {time.monotonic()-start:.3f}s", flush=True)
            old_generation = report["config_generation"]
            file.write_text("{invalid", encoding="utf-8")
            running.process.send_signal(signal.SIGHUP)
            time.sleep(0.4)
            (root / "another").write_bytes(b"changed")
            report = running.report(lambda item: any(x["path"] == "another" for x in item["files"]))
            assert report["config_generation"] == old_generation
            assert report["counters"]["cache_hits"] >= 2, report["counters"]
            dump(file, config)
            running.process.send_signal(signal.SIGHUP)
            assert running.report(lambda item: item["config_generation"] > old_generation)["complete"]

            for index in range(150):
                (root / f"burst-{index}").write_bytes(bytes(4096))
            report = running.report(lambda item: len(item["files"]) >= 153)
            assert report["counters"]["queue_peak"] <= 1
            assert report["counters"]["cache_evictions"] > 0
            print(f"T04 native pressure counters: {json.dumps(report['counters'], sort_keys=True)}", flush=True)
        finally:
            logs = running.close()
        assert all(event in logs for event in ("watch_started", "config_rejected", "config_activated", "service_stopped")), logs
        print("T05 native: exclusive lock, bad and good SIGHUP, SIGTERM", flush=True)

        launch(file, "baseline", "accept")
        sentinel = path / "sentinel"
        sentinel.write_bytes(b"SENTINEL CONTENT")
        (root / "link").symlink_to(sentinel)
        os.mkfifo(root / "fifo")
        (root / "large").write_bytes(b"Z" * 4097)
        (root / "burst-1").unlink()
        report = launch(file, "scan", "--once")
        assert not report["complete"]
        assert not any(item["path"] in {"link", "fifo", "large"} for item in report["files"])
        assert not any(item["kind"] == "deleted" for item in report["findings"]["files"])
        print("T03 native: symlink, FIFO, oversized file and false-delete suppression", flush=True)

        state = Path(config["state_dir"])
        database = next(state.glob("*.sqlite*"))
        with sqlite3.connect(database) as conn:
            names = {x[0] for x in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            assert "baseline" in names, names
            conn.execute("DELETE FROM baseline")
        print("T07 fixture: approved baseline and incomplete comparison exercised", flush=True)
        check_broken_report_pipe(path, file)
        print("T09 regression: closed stdout pipe leaves service running", flush=True)


if __name__ == "__main__":
    main()

