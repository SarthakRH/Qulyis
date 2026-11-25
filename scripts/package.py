#!/usr/bin/env python3
"""Create a deterministic unsigned Waymark release archive from a CMake install tree."""

import argparse
import gzip
import hashlib
from pathlib import Path
import tarfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--epoch", type=int, required=True)
    arguments = parser.parse_args()
    if not (arguments.stage / "bin/waymark").is_file():
        parser.error("stage lacks bin/waymark")
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    with arguments.output.open("wb") as raw, gzip.GzipFile(
        filename="", fileobj=raw, mode="wb", mtime=arguments.epoch
    ) as stream, tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for path in sorted(arguments.stage.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            item = archive.gettarinfo(str(path), arcname=str(path.relative_to(arguments.stage)))
            item.uid = item.gid = 0
            item.uname = item.gname = ""
            item.mtime = arguments.epoch
            item.mode = 0o755 if item.name.startswith("bin/") else 0o644
            with path.open("rb") as content:
                archive.addfile(item, content)
    with arguments.output.open("rb") as artifact:
        digest = hashlib.file_digest(artifact, "sha256").hexdigest()
    arguments.output.with_suffix(arguments.output.suffix + ".sha256").write_text(
        f"{digest}  {arguments.output.name}\n", encoding="ascii"
    )


if __name__ == "__main__":
    main()
