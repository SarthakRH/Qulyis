"""Verify the pinned collector through a one-shot scan on a native host."""

import json
import platform
from pathlib import Path
import subprocess
import sys
import tempfile


with tempfile.TemporaryDirectory(prefix="waymark-collector-") as folder:
    path = Path(folder).resolve()
    root = path / "fixture"
    root.mkdir()
    (root / "sample").write_bytes(b"sample")
    config = path / "config.json"
    config.write_text(json.dumps({
        "schema_version": 1,
        "state_dir": str(path / "state"),
        "watch_roots": [{"id": "fixture", "path": str(root)}],
        "inventory": {"collector": str(Path(sys.argv[2]).resolve() / "osqueryi")},
    }), encoding="utf-8")
    run = subprocess.run([sys.argv[1], "scan", "--once", "--config", config],
                         check=True, capture_output=True, text=True, timeout=50)
    report = json.loads(run.stdout)
    coverage = report["coverage"]["inventory"]
    assert coverage["packages"]["status"] == "complete", coverage
    assert coverage["os"]["status"] == "complete", coverage
    if platform.system() == "Darwin":
        assert coverage["advisories"]["status"] == "unsupported", coverage
    # Retain coverage, counts, and provenance only. Host package/port rows are not test data.
    safe = {"coverage": coverage, "provenance": report["provenance"],
            "package_count": len(report["inventory"]["packages"])}
    Path(sys.argv[3]).write_text(json.dumps(safe, indent=2) + "\n", encoding="utf-8")
