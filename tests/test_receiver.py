"""Synthetic protocol and TLS loopback tests for the reference receiver."""

import argparse
import base64
from contextlib import closing, contextmanager
import hashlib
import hmac
from http.client import HTTPSConnection, RemoteDisconnected
import importlib.util
import json
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("waymark_receiver", ROOT / "scripts/receiver.py")
receiver = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(receiver)
KEY = b"\x80" * 32
KEY2 = b"\x81" * 32
KEYS = {("lab", "old"): KEY, ("lab", "new"): KEY2}
IDENTITY = "lab"
AGENT = None


def packet(sequence, *, key_id="old", key=KEY, scan_id="probe"):
    report = {
        "schema_version": 1,
        "sequence": str(sequence),
        "scan_id": scan_id,
    }
    payload = json.dumps(report, sort_keys=True).encode()
    fields = [b"1", IDENTITY.encode(), key_id.encode(), str(sequence).encode(), payload]
    body = b"waymark/report/v1\x00"
    for field in fields:
        body += struct.pack("!I", len(field)) + field
    envelope = {
        "version": 1,
        "agent_id": IDENTITY,
        "key_id": key_id,
        "sequence": str(sequence),
        "payload_b64": base64.b64encode(payload).decode(),
        "hmac_sha256": hmac.new(key, body, hashlib.sha256).hexdigest(),
    }
    return json.dumps(envelope).encode(), hashlib.sha256(payload).hexdigest()


def generate_certificate(directory):
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("test requires an OpenSSL certificate generator")
    cert, key = directory / "cert.pem", directory / "tls-key.pem"
    config = directory / "openssl.cnf"
    config.write_text(
        "[req]\nprompt=no\ndistinguished_name=subject\nx509_extensions=ext\n"
        "[subject]\nCN=localhost\n[ext]\nsubjectAltName=IP:127.0.0.1\n",
        encoding="ascii",
    )
    subprocess.run(
        [
            openssl, "req", "-x509", "-nodes", "-newkey", "rsa:2048",
            "-days", "1", "-keyout", str(key), "-out", str(cert), "-config", str(config),
        ],
        check=True,
        capture_output=True,
        timeout=30,
    )
    return cert, key


class ProtocolTest(unittest.TestCase):
    def test_restart_sequence_and_rotated_key(self):
        with tempfile.TemporaryDirectory() as work:
            db = Path(work) / "receiver.sqlite3"
            first, digest = packet(1)
            store = receiver.Store(db)
            self.assertEqual(
                store.accept(receiver.verify(KEYS, first)),
                {"sequence": "1", "payload_sha256": digest},
            )
            store = receiver.Store(db)
            reordered = json.dumps(json.loads(first), indent=4, sort_keys=True).encode()
            self.assertEqual(store.accept(receiver.verify(KEYS, reordered))["sequence"], "1")
            conflicting, _ = packet(1, scan_id="conflict")
            with self.assertRaisesRegex(receiver.Rejected, "sequence_conflict"):
                store.accept(receiver.verify(KEYS, conflicting))
            future, _ = packet(3)
            with self.assertRaisesRegex(receiver.Rejected, "unexpected_sequence"):
                store.accept(receiver.verify(KEYS, future))
            second, _ = packet(2, key=KEY2, key_id="new")
            self.assertEqual(store.accept(receiver.verify(KEYS, second))["sequence"], "2")
            with self.assertRaisesRegex(receiver.Rejected, "stale_sequence"):
                store.accept(receiver.verify(KEYS, first))
            with closing(sqlite3.connect(db)) as conn:
                self.assertEqual(
                    conn.execute("SELECT sequence FROM accepted ORDER BY sequence").fetchall(),
                    [(1,), (2,)],
                )

    def test_tamper_and_malformed_envelope_rejected(self):
        original, _ = packet(1)
        modified = json.loads(original)
        modified["payload_b64"] = base64.b64encode(b"changed").decode("ascii")
        with self.assertRaisesRegex(receiver.Rejected, "unauthenticated"):
            receiver.verify(KEYS, json.dumps(modified).encode())
        excessive, _ = packet(2**63)
        with self.assertRaisesRegex(receiver.Rejected, "invalid_envelope_field"):
            receiver.verify(KEYS, excessive)
        duplicate = original[:-1] + b', "version": 1}'
        with self.assertRaisesRegex(receiver.Rejected, "invalid_envelope"):
            receiver.verify(KEYS, duplicate)
        with self.assertRaisesRegex(receiver.Rejected, "bad_envelope_size"):
            receiver.verify(KEYS, b"x" * (receiver.MAX_ENVELOPE + 1))

    @unittest.skipUnless(shutil.which("openssl"), "certificate generator unavailable")
    def test_tls_lost_ack_restart_replay(self):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            db = directory / "receiver.sqlite3"
            cert, key = generate_certificate(directory)
            client_tls = ssl.create_default_context(cafile=str(cert))
            server_tls = receiver.tls_context(cert, key)

            @contextmanager
            def server(drop_ack):
                with receiver.Server(
                    ("127.0.0.1", 0), receiver.Store(db), KEYS, server_tls, drop_ack
                ) as service:
                    thread = threading.Thread(target=service.serve_forever)
                    thread.start()
                    try:
                        yield service.server_port
                    finally:
                        service.shutdown()
                        thread.join()

            def post(port, payload, context=client_tls):
                with closing(HTTPSConnection("127.0.0.1", port, context=context, timeout=3)) as conn:
                    conn.request("POST", "/v1/reports", payload, {"Content-Type": "application/json"})
                    response = conn.getresponse()
                    return response.status, json.loads(response.read())

            first, digest = packet(1)
            with server(True) as port:
                with self.assertRaises(ssl.SSLCertVerificationError):
                    post(port, first, ssl.create_default_context())
                with self.assertRaises(RemoteDisconnected):
                    post(port, first)
            with server(False) as port:
                self.assertEqual(
                    post(port, first), (200, {"sequence": "1", "payload_sha256": digest})
                )
                newer, _ = packet(2)
                self.assertEqual(post(port, newer)[0], 200)
                self.assertEqual(post(port, first), (409, {"error": "stale_sequence"}))
                modified = json.loads(newer)
                modified["hmac_sha256"] = "0" * 64
                self.assertEqual(
                    post(port, json.dumps(modified).encode()), (401, {"error": "unauthenticated"})
                )
            with closing(sqlite3.connect(db)) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM accepted").fetchone(), (2,))


class SenderTest(unittest.TestCase):
    def test_baseline_tamper_stops_comparison_and_approval(self):
        if AGENT is None:
            self.skipTest("native baseline path requires --agent")
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            watch, state = root / "watch", root / "state"
            watch.mkdir()
            monitored = watch / "sample"
            monitored.write_text("approved", encoding="ascii")
            secret = root / "baseline.key"
            secret.write_bytes(KEY2)
            secret.chmod(0o600)
            config = root / "agent.json"
            config.write_text(
                json.dumps({
                    "schema_version": 1,
                    "watch_roots": [{"id": "sample", "path": str(watch)}],
                    "state_dir": str(state),
                    "baseline_key": str(secret),
                }), encoding="utf-8",
            )

            def invoke(*args):
                result = subprocess.run(
                    [str(AGENT), *args, "--config", str(config)],
                    capture_output=True, timeout=15,
                )
                return result

            enrollment = invoke("baseline", "init")
            self.assertEqual(enrollment.returncode, 0, enrollment.stderr.decode())
            first = invoke("scan", "--once")
            self.assertEqual(first.returncode, 0, first.stderr.decode())
            self.assertEqual(json.loads(first.stdout)["baseline"]["status"], "complete")
            monitored.write_text("changed", encoding="ascii")
            with closing(sqlite3.connect(state / "state.sqlite3")) as conn:
                conn.execute("UPDATE baseline SET document=document || ' '")
                conn.commit()
            second = invoke("scan", "--once")
            self.assertEqual(second.returncode, 0, second.stderr.decode())
            report = json.loads(second.stdout)
            self.assertEqual(report["baseline"]["status"], "bad_integrity")
            self.assertEqual(report["findings"]["files"], [])
            denied = invoke("baseline", "accept")
            self.assertNotEqual(denied.returncode, 0)
            self.assertIn(b"baseline authentication failed", denied.stderr)

    def test_outbox_survives_sender_and_receiver_restart(self):
        if AGENT is None:
            self.skipTest("native sender path requires --agent")
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            watch, state = root / "watch", root / "state"
            watch.mkdir()
            (watch / "sample.txt").write_bytes(b"known synthetic data")
            cert, tls_key = generate_certificate(root)
            key = root / "report.key"
            key.write_bytes(KEY)
            key.chmod(0o600)
            send_db, recv_db = state / "state.sqlite3", root / "receiver.sqlite3"
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            config = root / "agent.json"
            config.write_text(
                json.dumps({
                    "schema_version": 1,
                    "watch_roots": [{"id": "sample", "path": str(watch)}],
                    "state_dir": str(state),
                    "reporting": {
                        "mode": "https",
                        "url": f"https://127.0.0.1:{port}/v1/reports",
                        "agent_id": IDENTITY,
                        "key_id": "old",
                        "key_file": str(key),
                        "ca_file": str(cert),
                        "max_rows": 1,
                        "timeout_seconds": 2,
                    },
                    "schedule": {"interval_seconds": 1, "shutdown_seconds": 5},
                }), encoding="utf-8",
            )

            @contextmanager
            def run_logged(command, label):
                output = root / f"{label}.stdout"
                errors = root / f"{label}.stderr"
                with output.open("wb") as out, errors.open("wb") as err:
                    process = subprocess.Popen(command, stdout=out, stderr=err)
                    try:
                        yield process
                    except BaseException as failure:
                        diagnostic = (
                            f"{label} exit code at failure: {process.poll()}\n"
                            + errors.read_bytes()[-4096:].decode(errors="replace")
                        )
                        if hasattr(failure, "add_note"):
                            failure.add_note(diagnostic)
                        else:
                            print(diagnostic, file=sys.stderr)
                        raise
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            try:
                                process.wait(timeout=8)
                            except subprocess.TimeoutExpired:
                                process.kill()
                                process.wait(timeout=3)

            def query(path, sql):
                if not path.exists():
                    return []
                try:
                    with closing(sqlite3.connect(path, timeout=0.1)) as conn:
                        return conn.execute(sql).fetchall()
                except sqlite3.OperationalError as error:
                    if "no such table" in str(error) or "database is locked" in str(error):
                        return []
                    raise

            def wait_for(description, predicate, *processes):
                deadline = time.monotonic() + 12
                while time.monotonic() < deadline:
                    for process in processes:
                        self.assertIsNone(process.poll(), f"process quit during: {description}")
                    value = predicate()
                    if value:
                        return value
                    time.sleep(0.05)
                self.fail(f"deadline exceeded: {description}")

            def pending():
                return query(
                    send_db, "SELECT sequence,digest,envelope,attempts,retry_at FROM outbox"
                )

            def accepted():
                return query(recv_db, "SELECT sequence,digest,payload FROM accepted ORDER BY sequence")

            agent = [str(AGENT), "serve", "--config", str(config)]
            receiver_cli = [
                sys.executable, "-B", str(ROOT / "scripts/receiver.py"), "--port", str(port),
                "--db", str(recv_db), "--cert", str(cert), "--tls-key", str(tls_key),
                "--agent-key", IDENTITY, "old", str(key),
            ]

            with run_logged(agent, "sender-before-restart") as sender:
                def first_failure():
                    rows = pending()
                    return rows[0] if rows and rows[0][3] >= 1 else None

                original = wait_for("offline retry state persisted", first_failure, sender)
                self.assertEqual(original[0], 1)
                self.assertGreaterEqual(original[4], int(time.time()))
                wait_for(
                    "full outbox blocked report production",
                    lambda: b'"event":"outbox_backpressure"' in
                    (root / "sender-before-restart.stderr").read_bytes(),
                    sender,
                )
                with run_logged(
                    receiver_cli + ["--fixture-drop-first-ack"], "receiver-before-restart"
                ) as server:
                    first = wait_for("receiver committed before dropping ACK", accepted, sender, server)
                    self.assertEqual([(row[0], row[1]) for row in first], [(1, original[1])])
                    def lost_ack_retry():
                        rows = pending()
                        return rows if rows and rows[0][3] > original[3] else None

                    after_ack_loss = wait_for(
                        "lost acknowledgment schedules durable retry", lost_ack_retry, sender, server
                    )
                    self.assertEqual([row[:3] for row in after_ack_loss], [original[:3]])
                    sender.terminate()
                    self.assertEqual(sender.wait(timeout=8), 0)

            with run_logged(receiver_cli, "receiver-after-restart") as server:
                with run_logged(agent, "sender-after-restart") as sender:
                    rows = wait_for(
                        "queued report acknowledged and sequence two accepted",
                        lambda: result if len(result := accepted()) >= 2 else None,
                        sender, server,
                    )
                    self.assertEqual([row[0] for row in rows[:2]], [1, 2])
                    self.assertEqual(rows[0], first[0])
                    self.assertIn(
                        b'"event":"outbox_recovered"',
                        (root / "sender-after-restart.stderr").read_bytes(),
                    )
                    payload = json.loads(rows[0][2])
                    self.assertEqual(payload["sequence"], "1")
                    self.assertEqual(
                        payload["files"][0]["sha256"],
                        hashlib.sha256(b"known synthetic data").hexdigest(),
                    )
                    sender.terminate()
                    self.assertEqual(sender.wait(timeout=8), 0)

                client_tls = ssl.create_default_context(cafile=str(cert))

                def post(body):
                    with closing(
                        HTTPSConnection("127.0.0.1", port, context=client_tls, timeout=3)
                    ) as conn:
                        conn.request(
                            "POST", "/v1/reports", body, {"Content-Type": "application/json"}
                        )
                        response = conn.getresponse()
                        return response.status, json.loads(response.read())

                self.assertEqual(post(original[2]), (409, {"error": "stale_sequence"}))
                malicious = json.loads(original[2])
                malicious["hmac_sha256"] = "0" * 64
                self.assertEqual(
                    post(json.dumps(malicious)), (401, {"error": "unauthenticated"})
                )
                self.assertEqual(len([row for row in accepted() if row[0] == 1]), 1)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(add_help=False)
    cli.add_argument("--agent", type=Path)
    arguments, unittest_options = cli.parse_known_args()
    if arguments.agent:
        AGENT = arguments.agent.resolve(strict=True)
    unittest.main(argv=[sys.argv[0], *unittest_options], verbosity=2)
