"""Create a synthetic file corpus and measure the cold/warm hashing pipeline."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--profile", type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve()
    with tempfile.TemporaryDirectory(prefix="waymark-corpus-") as folder:
        root = Path(folder).resolve()
        sizes = (4096, 65536, 1048576)
        counts = (384, 96, 32)
        for size, count in zip(sizes, counts):
            target = root / str(size)
            target.mkdir()
            for index in range(count):
                data = hashlib.shake_256(f"{size}:{index}".encode()).digest(size)
                (target / str(index)).write_bytes(data)
        measurements = []
        for worker in (1, 4):
            for temperature in ("cold", "warm"):
                rows = []
                for _ in range(7):
                    run = subprocess.run([binary, root, str(worker), temperature], check=True,
                                         text=True, capture_output=True, timeout=125)
                    rows.append(json.loads(run.stdout))
                rates = [r["files"] / r["seconds"] for r in rows]
                hits = [r["counters"]["cache_hits"] / r["files"] for r in rows]
                measurements.append({
                    "workers": worker, "cache": temperature, "trials": rows,
                    "median_seconds": statistics.median(r["seconds"] for r in rows),
                    "median_files_per_second": statistics.median(rates),
                    "median_bytes_hashed": statistics.median(r["counters"]["bytes_hashed"] for r in rows),
                    "median_hit_rate": statistics.median(hits),
                    "median_peak_rss_kib": statistics.median(r["peak_rss_kib"] for r in rows),
                })
        profile = None
        if args.profile:
            profile = subprocess.run(
                ["valgrind", "--tool=callgrind", f"--callgrind-out-file={args.profile}",
                 binary, root, "4", "cold"], check=True, text=True,
                capture_output=True, timeout=125
            ).stderr
        report = {
            "os": platform.platform(), "machine": platform.machine(), "cores": os.cpu_count(),
            "physical_memory_bytes": os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES"),
            "corpus": dict(zip(sizes, counts)), "repetitions": 7, "measurements": measurements,
            "os_page_cache": "Unflushed; corpus generated immediately before runs",
            "rss_scope": "Standalone pipeline process; includes warm preparation if selected",
            "profile_stderr": profile,
        }
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
