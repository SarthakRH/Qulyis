# Reporting and baseline operations

## Enrollment

Run the agent and receiver under dedicated accounts. Give each account an owner-only directory with mode 0700 for its database. Provision an independent, random reporting key for each enrolled agent and a separate random baseline key. Use owner-only regular files containing 32–4096 raw bytes. Keep keys outside monitored roots. For a loopback test, a one-day certificate with an IP subject alternative name of 127.0.0.1 can be trusted explicitly with the agent's `reporting.ca_file`. For deployment, use a certificate trusted by the agent and a hostname present in its subject alternative name.

The reference receiver supports one listening process and a local SQLite database. Restrict network access to enrolled clients at the deployment boundary and provision disk monitoring and backups for the receiver. Its retained report rows contain potentially sensitive inventories. Restrict their access and avoid copying them into logs. Start it as the receiver account with the following command.

```sh
python3 scripts/receiver.py --bind 127.0.0.1 --port 9443 \
  --db /var/lib/waymark-receiver/receiver.sqlite3 \
  --cert /etc/waymark-receiver/server.pem --tls-key /etc/waymark-receiver/server.key \
  --agent-key lab k1 /etc/waymark-receiver/lab.hmac
```

Set the agent's reporting mode to `https` and use the destination `https://127.0.0.1:9443/v1/reports` for loopback. Supply the same agent and key IDs and the corresponding key file. Repeat `--agent-key` to register multiple agents or multiple key IDs during rotation.

## Wire and disk format

The outer JSON envelope has fields `version`, `agent_id`, `key_id`, `sequence`, `payload_b64`, and `hmac_sha256`. Protocol version is the JSON integer 1. The sequence is a canonical decimal string in 1 through 9223372036854775807. IDs use ASCII letters, digits, periods, underscores, or hyphens. The payload is exact UTF-8 JSON bytes transported as standard padded base64. The HMAC is lowercase hexadecimal HMAC-SHA-256 over the ASCII prefix `waymark/report/v1`, a zero byte, then the version string `1`, agent ID, key ID, sequence string, and original payload in that order. Every field has a four-byte unsigned big-endian length followed by its bytes. Payloads are capped at 8 MiB.

The receiver authenticates before applying replay rules. It stores every accepted payload and SHA-256 in SQLite and derives the replay watermark from the latest durable sequence. It acknowledges a retry of the latest sequence if the payload digest matches and rejects conflicting, earlier, and future sequences. Its JSON acknowledgment has `sequence` and `payload_sha256`. Retry verification uses the same stable envelope even after both processes restart.

The sender commits a scan checkpoint, sequence, and immutable envelope in one SQLite transaction. Local mode follows a separate sequence and saves the latest local checkpoint. The daemon attempts one remote envelope at a time, oldest first. Connection failures, timeout, HTTP 408, 425, 429, and 5xx trigger a durably scheduled capped retry with jitter. A bounded Retry-After can lengthen that delay. Other responses and successful HTTP responses missing the matching acknowledgment block the stream. TLS peer and hostname verification are always enabled.

Baseline approval validates a complete file traversal and stores a signed document with the schema version, approval generation, instance identity, digest algorithm, canonical scope, and records sorted by root ID and path. Approving a replacement requires a verified prior baseline. A generation rollback using a previously valid baseline document or complete database backup requires separate trusted generation tracking to detect. External generation tracking remains a deployment gap.

## Rotation and recovery

1. Register the new key ID on the receiver while leaving the old key registered. Update the sender's key reference and reload. Keep the old receiver key active until all old envelopes have drained.
2. After an outage, preserve the sender and receiver databases and WAL files. Reconnect to the same receiver and allow the sender to drain in order. Backpressure clears when capacity returns.
3. For a permanent rejection or restored database, stop the sender and preserve SQLite-consistent backups of both sides. Determine the receiver's latest durable sequence and digest and compare with the queued head. Restore mutually consistent state from an authorized backup, or enroll an isolated private sender state directory under a fresh agent ID and key. A sequence gap cannot be repaired by deleting an individual envelope.
4. If baseline authentication fails, comparisons stay disabled. Investigate and preserve evidence before re-enrolling. Explicitly approve a new baseline under an authorized, protected key or restore a verified synchronized snapshot according to your incident policy.

Run the synthetic protocol checks with `python3 -B tests/test_receiver.py`. Add `--agent PATH` to run the C++ sender through disconnected delivery, restart, acknowledgment loss, and replay against a TLS loopback receiver. The lab receiver option `--fixture-drop-first-ack` intentionally closes one loopback connection after its commit.
