"""Waymark HTTPS receiver with transactional sequence enforcement."""

from __future__ import annotations

import argparse
import base64
import binascii
from contextlib import closing
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import ssl
import stat
import struct
from typing import Any

MAX_PAYLOAD = 8 * 1024 * 1024
MAX_BASE64 = 4 * ((MAX_PAYLOAD + 2) // 3)
MAX_ENVELOPE = MAX_BASE64 + 2048
MAX_SEQUENCE = 2**63 - 1
DOMAIN = b"waymark/report/v1\x00"
IDENTITY = re.compile(r"[a-zA-Z0-9_.-]{1,128}\Z", flags=re.ASCII)
SEQUENCE = re.compile(r"[1-9][0-9]{0,18}\Z", flags=re.ASCII)
DIGEST = re.compile(r"[0-9a-f]{64}\Z", flags=re.ASCII)
FIELDS = {"version", "agent_id", "key_id", "sequence", "payload_b64", "hmac_sha256"}


class Rejected(ValueError):
    def __init__(self, status: int, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


def strict_json(data: bytes) -> Any:
    def unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate field")
            result[key] = value
        return result

    def invalid_constant(_: str) -> Any:
        raise ValueError("invalid JSON number")

    return json.loads(
        data.decode("utf-8", errors="strict"),
        object_pairs_hook=unique_keys,
        parse_constant=invalid_constant,
    )


def signed_bytes(agent_id: str, key_id: str, seq: str, payload: bytes) -> bytes:
    fields = (b"1", agent_id.encode("ascii"), key_id.encode("ascii"), seq.encode("ascii"), payload)
    return DOMAIN + b"".join(struct.pack(">I", len(value)) + value for value in fields)


def verify(keys: dict[tuple[str, str], bytes], packet: bytes) -> tuple[str, int, str, bytes]:
    import hmac

    if not 0 < len(packet) <= MAX_ENVELOPE:
        raise Rejected(413, "bad_envelope_size")
    try:
        envelope = strict_json(packet)
    except (ValueError, RecursionError) as error:
        raise Rejected(400, "invalid_envelope") from error

    if not isinstance(envelope, dict) or envelope.keys() != FIELDS:
        raise Rejected(400, "invalid_envelope")
    if type(envelope["version"]) is not int or envelope["version"] != 1:
        raise Rejected(400, "unsupported_version")
    if not all(isinstance(envelope[key], str) for key in FIELDS - {"version"}):
        raise Rejected(400, "invalid_envelope")

    agent_id, key_id = envelope["agent_id"], envelope["key_id"]
    sequence, signature, encoded = envelope["sequence"], envelope["hmac_sha256"], envelope["payload_b64"]
    if (
        not IDENTITY.fullmatch(agent_id)
        or not IDENTITY.fullmatch(key_id)
        or not SEQUENCE.fullmatch(sequence)
        or int(sequence) > MAX_SEQUENCE
        or not DIGEST.fullmatch(signature)
        or not 0 < len(encoded) <= MAX_BASE64
    ):
        raise Rejected(400, "invalid_envelope_field")
    key = keys.get((agent_id, key_id))
    if key is None:
        raise Rejected(401, "unauthenticated")
    try:
        payload = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as error:
        raise Rejected(400, "bad_payload_encoding") from error
    if not 0 < len(payload) <= MAX_PAYLOAD:
        raise Rejected(413, "bad_payload_size")
    expected = hmac.digest(key, signed_bytes(agent_id, key_id, sequence, payload), "sha256").hex()
    if not hmac.compare_digest(expected, signature):
        raise Rejected(401, "unauthenticated")
    try:
        report = strict_json(payload)
    except (ValueError, RecursionError) as error:
        raise Rejected(400, "bad_report_json") from error
    if (
        not isinstance(report, dict)
        or type(report.get("schema_version")) is not int
        or report["schema_version"] != 1
        or report.get("sequence") != sequence
    ):
        raise Rejected(400, "bad_report_schema")
    return agent_id, int(sequence), hashlib.sha256(payload).hexdigest(), payload


class Store:
    def __init__(self, path: Path) -> None:
        self.path = path
        with closing(self.connect()) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1):
                raise ValueError("unsupported receiver schema")
            conn.executescript(
                """
                BEGIN IMMEDIATE;
                CREATE TABLE IF NOT EXISTS accepted (
                    agent_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL CHECK (sequence > 0),
                    digest TEXT NOT NULL,
                    payload BLOB NOT NULL,
                    PRIMARY KEY (agent_id, sequence)
                ) WITHOUT ROWID;
                PRAGMA user_version=1;
                COMMIT;
                """
            )

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=1, isolation_level=None)
        try:
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA trusted_schema=OFF")
        except BaseException:
            conn.close()
            raise
        return conn

    def accept(self, report: tuple[str, int, str, bytes]) -> dict[str, str]:
        agent_id, seq, digest, payload = report
        with closing(self.connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT sequence,digest FROM accepted WHERE agent_id=? ORDER BY sequence DESC LIMIT 1",
                (agent_id,),
            ).fetchone()
            head = row[0] if row else 0
            if row and seq == head and digest != row[1]:
                raise Rejected(409, "sequence_conflict")
            if seq < head:
                raise Rejected(409, "stale_sequence")
            if seq > head + 1:
                raise Rejected(409, "unexpected_sequence")
            if seq == head + 1:
                conn.execute(
                    "INSERT INTO accepted(agent_id, sequence, digest, payload) VALUES (?, ?, ?, ?)",
                    report,
                )
            conn.commit()
        return {"sequence": str(seq), "payload_sha256": digest}


class Server(HTTPServer):
    def __init__(
        self,
        address: tuple[str, int],
        store: Store,
        keys: dict[tuple[str, str], bytes],
        tls: ssl.SSLContext,
        drop_first_ack: bool = False,
    ) -> None:
        self.store = store
        self.keys = keys
        self.drop_first_ack = drop_first_ack
        self.tls = tls
        super().__init__(address, Handler)

    def get_request(self) -> tuple[socket.socket, Any]:
        conn, address = super().get_request()
        try:
            conn.settimeout(5)
            return self.tls.wrap_socket(conn, server_side=True), address
        except OSError:
            conn.close()
            raise


class Handler(BaseHTTPRequestHandler):
    server: Server

    def log_message(self, fmt: str, *args: Any) -> None:
        # Request lines and client data can contain sensitive information.
        pass

    def reply(self, status: int, body: dict[str, str]) -> None:
        packet = json.dumps(body, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(packet)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(packet)

    def do_POST(self) -> None:  # noqa: N802 - standard-library hook
        self.close_connection = True
        if self.path != "/v1/reports":
            self.reply(404, {"error": "unknown_route"})
            return
        try:
            lengths = self.headers.get_all("Content-Length", [])
            if (
                len(lengths) != 1
                or not re.fullmatch(r"[0-9]{1,9}", lengths[0], flags=re.ASCII)
                or self.headers.get("Transfer-Encoding") is not None
                or self.headers.get_content_type() != "application/json"
            ):
                raise Rejected(400, "invalid_request")
            size = int(lengths[0])
            if not 0 < size <= MAX_ENVELOPE:
                raise Rejected(413, "bad_envelope_size")
            body = self.rfile.read(size)
            if len(body) != size:
                raise Rejected(400, "incomplete_request")
            ack = self.server.store.accept(verify(self.server.keys, body))
        except Rejected as error:
            self.reply(error.status, {"error": error.reason})
            return
        except sqlite3.Error:
            self.reply(503, {"error": "receiver_storage_unavailable"})
            return
        except OSError:
            return
        if self.server.drop_first_ack:
            self.server.drop_first_ack = False
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        self.reply(200, ack)


def read_key(path: Path) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or not 32 <= info.st_size <= 4096
        ):
            raise ValueError("key must be owner-only and contain 32–4096 bytes")
        key = stream.read(4097)
        if len(key) != info.st_size:
            raise ValueError("key changed during read")
        return key


def tls_context(cert: Path, key: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    return context


def main() -> None:
    parser = argparse.ArgumentParser(description="Waymark report receiver")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--cert", type=Path, required=True)
    parser.add_argument("--tls-key", type=Path, required=True)
    parser.add_argument("--agent-key", nargs=3, metavar=("AGENT_ID", "KEY_ID", "FILE"), action="append", required=True)
    parser.add_argument("--fixture-drop-first-ack", action="store_true")
    args = parser.parse_args()
    if args.fixture_drop_first_ack and args.bind != "127.0.0.1":
        parser.error("fixture acknowledgment loss requires IPv4 loopback")
    os.umask(0o077)
    try:
        info = args.db.parent.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or args.db.is_symlink()
        ):
            raise ValueError("receiver database requires an owner-only directory")
        keys = {}
        for agent_id, key_id, name in args.agent_key:
            if (
                not IDENTITY.fullmatch(agent_id)
                or not IDENTITY.fullmatch(key_id)
                or (agent_id, key_id) in keys
            ):
                raise ValueError("invalid or duplicate agent key registration")
            keys[(agent_id, key_id)] = read_key(Path(name))
        with Server(
            (args.bind, args.port),
            Store(args.db),
            keys,
            tls_context(args.cert, args.tls_key),
            args.fixture_drop_first_ack,
        ) as receiver:
            print(json.dumps({"event": "listening", "port": receiver.server_port}), flush=True)
            receiver.serve_forever()
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"receiver start or storage failed: {type(error).__name__}\n")


if __name__ == "__main__":
    main()
