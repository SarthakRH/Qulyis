#!/usr/bin/env python3
"""Fetch and verify a Waymark dependency or an explicitly pinned advisory snapshot."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import tarfile
import tempfile
import time
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


def checked_download(url, digest, destination, size_limit):
    if urlsplit(url).scheme != "https" or not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("expected an HTTPS source and a trusted lowercase SHA-256")
    checksum = hashlib.sha256()
    count = 0
    deadline = time.monotonic() + 240
    with urlopen(Request(url, headers={"User-Agent": "waymark-fetch/0.1"}), timeout=15) as response, destination.open("xb") as output:
        if urlsplit(response.geturl()).scheme != "https":
            raise ValueError("download redirected outside HTTPS")
        while chunk := response.read(1024 * 1024):
            count += len(chunk)
            if count > size_limit or time.monotonic() > deadline:
                raise ValueError("download exceeded its size or time limit")
            checksum.update(chunk)
            output.write(chunk)
    if checksum.hexdigest() != digest:
        raise ValueError("download checksum mismatch")


def install(output):
    lock = json.loads(Path(__file__).with_name("dependencies.json").read_text())
    machine = platform.machine()
    target = platform.system().lower() + "-" + {"arm64": "aarch64", "AMD64": "x86_64"}.get(machine, machine)
    output.mkdir(parents=True, exist_ok=True)
    names = {"collector": ("osqueryi", "osqueryd"), "scanner": ("grype",)}
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        stage = Path(temporary)
        for role, release in lock["upstream"].items():
            if target not in release["assets"]:
                raise ValueError(f"no pinned {role} asset for {target}")
            filename, digest = release["assets"][target]
            archive = stage / filename
            checked_download(release["base_url"] + filename, digest, archive, 128 * 1024**2)
            with tarfile.open(archive, "r:gz") as source:
                binary = None
                for candidate in names[role]:
                    binary = next(
                        (m for m in source.getmembers()
                         if m.isfile() and PurePosixPath(m.name).name == candidate
                         and m.size <= 512 * 1024**2), None
                    )
                    if binary is not None:
                        break
                if binary is None:
                    raise ValueError(f"verified archive lacks {role} executable")
                # An osqueryd binary must retain the osqueryi invocation name in shell mode.
                final_name = names[role][0]
                target_file = stage / final_name
                with source.extractfile(binary) as stream, target_file.open("xb") as destination:
                    shutil.copyfileobj(stream, destination)
                target_file.chmod(0o755)
                os.replace(target_file, output / final_name)
            print(f"{role} {release['version']} {digest}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    tools = sub.add_parser("tools")
    tools.add_argument("directory", type=Path)
    feed = sub.add_parser("feed")
    feed.add_argument("url")
    feed.add_argument("sha256")
    feed.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.command == "tools":
        install(args.directory)
    else:
        with tempfile.TemporaryDirectory(dir=args.output.parent) as temporary:
            stage = Path(temporary) / "archive"
            checked_download(args.url, args.sha256, stage, 3 * 1024**3)
            os.replace(stage, args.output)


if __name__ == "__main__":
    main()

