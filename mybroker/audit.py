"""Tamper-evident audit log.

One JSON line per tool call (plus policy reloads). Each record carries `prev_hash` and `hash`, where
hash = HMAC-SHA256(key, prev_hash || canonical JSON of the record without `hash`). Records start at seq 0 and
count up by one. After every append the writer replaces `<log>.head` with the newest seq and hash, MAC'd with
the same key, so a removed tail record is detected too.

Plain SHA-256 is not enough: anyone who can edit the file can recompute it. The HMAC key is never stored with
the log: it is derived from the broker's tool-server credential (or set with BROKER_AUDIT_KEY), so someone with
write access to the log volume cannot forge a valid chain, while the credential's issuer can verify it.
Adapted from Sightline's chainlog.py (SHA-256 chain with locked, fsynced appends).

    python -m mybroker.audit verify audit/audit.jsonl        exit 0 if intact, 1 naming the first bad record
    python -m mybroker.audit export audit/audit.jsonl --format ecs|ocsf   NDJSON for a SIEM, to stdout
    python -m mybroker.audit view audit/audit.jsonl [--run RUN_ID] [--decision BLOCK]
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path

GENESIS = "0" * 64
DEFAULT_LOG = "audit/audit.jsonl"
DEFAULT_KEY_FILE = ".broker-secrets/audit.key"


# ---------------------------------------------------------------------------------------------------------------
# Keys and MACs


def _broker_token() -> str | None:
    """The broker's tool-server credential (env, else the local sandbox's state file). Never created here."""
    if token := os.environ.get("SENTINEL_BROKER_TOKEN"):
        return token
    path = Path(os.environ.get("SENTINEL_STATE_DIR", ".sentinel")) / "broker.token"
    return path.read_text().strip() if path.exists() else None


def load_key(create: bool = False) -> bytes:
    """The audit MAC key, in order: BROKER_AUDIT_KEY; derived from the broker credential (so judges, who issue
    that credential, can verify the log after the container is gone, while an agent or anyone with write access
    to the log volume cannot); BROKER_AUDIT_KEY_FILE, created on first use."""
    env = os.environ.get("BROKER_AUDIT_KEY")
    if env:
        try:
            return bytes.fromhex(env)
        except ValueError:
            return env.encode()
    token = _broker_token()
    if token:
        return hmac.new(token.encode(), b"zerotrust-broker audit key v1", hashlib.sha256).digest()
    path = Path(os.environ.get("BROKER_AUDIT_KEY_FILE", DEFAULT_KEY_FILE))
    if path.exists():
        return bytes.fromhex(path.read_text().strip())
    if not create:
        raise FileNotFoundError(f"audit key not found: set BROKER_AUDIT_KEY or create {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    key = os.urandom(32)
    path.write_text(key.hex())
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


def key_id(key: bytes) -> str:
    return hashlib.sha256(b"key-id|" + key).hexdigest()[:16]


def canonical(record: dict) -> bytes:
    body = {k: v for k, v in record.items() if k != "hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def record_mac(key: bytes, record: dict) -> str:
    return hmac.new(
        key, str(record.get("prev_hash", "")).encode() + b"\n" + canonical(record), hashlib.sha256
    ).hexdigest()


def head_mac(key: bytes, seq: int, digest: str) -> str:
    return hmac.new(key, f"head|{seq}|{digest}".encode(), hashlib.sha256).hexdigest()


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


# ---------------------------------------------------------------------------------------------------------------
# Writer


class AuditLog:
    def __init__(self, path: str | os.PathLike, key: bytes, fsync: bool = True):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.head_path = self.path.with_name(self.path.name + ".head")
        self.key = key
        self.kid = key_id(key)
        self.fsync = fsync
        self._lock = threading.Lock()
        self.seq, self.prev = self._resume()
        self._fh = open(self.path, "a", encoding="utf-8", newline="\n")  # noqa: SIM115  (held for the process)

    @classmethod
    def from_env(cls) -> AuditLog:
        return cls(
            os.environ.get("BROKER_AUDIT_LOG", DEFAULT_LOG),
            load_key(create=True),
            fsync=os.environ.get("BROKER_AUDIT_FSYNC", "1") != "0",
        )

    def _resume(self) -> tuple[int, str]:
        """Continue an existing chain after a restart."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return 0, GENESIS
        last = None
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = line
        if last is None:
            return 0, GENESIS
        rec = json.loads(last)
        if rec.get("key_id") != self.kid:
            # The key changed (new broker credential): keep the old chain intact under a new name, start afresh.
            stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
            old = self.path.with_name(f"{self.path.stem}-{stamp}{self.path.suffix}")
            os.replace(self.path, old)
            if self.head_path.exists():
                os.replace(self.head_path, old.with_name(old.name + ".head"))
            return 0, GENESIS
        return int(rec["seq"]) + 1, rec["hash"]

    def append(self, fields: dict) -> dict:
        with self._lock:
            rec = {"seq": self.seq, "ts": fields.pop("ts", None) or now(), **fields}
            rec["prev_hash"] = self.prev
            rec["key_id"] = self.kid
            rec["hash"] = record_mac(self.key, rec)
            self._fh.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":"), default=str) + "\n")
            self._fh.flush()
            if self.fsync:
                os.fsync(self._fh.fileno())
            self._write_head(rec)
            self.seq += 1
            self.prev = rec["hash"]
            return rec

    def _write_head(self, rec: dict) -> None:
        head = {"seq": rec["seq"], "hash": rec["hash"], "ts": rec["ts"], "key_id": self.kid}
        head["mac"] = head_mac(self.key, rec["seq"], rec["hash"])
        tmp = self.head_path.with_name(self.head_path.name + ".tmp")
        tmp.write_text(json.dumps(head))
        os.replace(tmp, self.head_path)


# ---------------------------------------------------------------------------------------------------------------
# Verify


def verify(path: Path, key: bytes, require_head: bool = True) -> tuple[bool, str]:
    kid = key_id(key)
    prev, expected, count = GENESIS, 0, 0
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            return False, f"line {lineno}: not valid JSON"
        where = f"line {lineno} (seq {rec.get('seq')})"
        if rec.get("seq") != expected:
            return False, f"{where}: expected seq {expected}; a record was deleted, inserted or reordered"
        if rec.get("key_id") != kid:
            return False, f"{where}: written with a different key ({rec.get('key_id')} != {kid})"
        if rec.get("prev_hash") != prev:
            return False, f"{where}: prev_hash does not match the previous record; the chain is broken"
        if not hmac.compare_digest(record_mac(key, rec), str(rec.get("hash", ""))):
            return False, f"{where}: content does not match its MAC; the record was modified"
        prev, expected, count = rec["hash"], expected + 1, count + 1
    head_path = path.with_name(path.name + ".head")
    if head_path.exists():
        try:
            head = json.loads(head_path.read_text())
        except json.JSONDecodeError:
            return False, "head anchor is not valid JSON"
        if not hmac.compare_digest(
            head_mac(key, int(head.get("seq", -1)), str(head.get("hash", ""))), str(head.get("mac", ""))
        ):
            return False, "head anchor MAC is invalid; the anchor was forged or edited"
        if head["seq"] != expected - 1 or head["hash"] != prev:
            return False, (
                f"log ends at seq {expected - 1} but the head anchor records seq {head['seq']}: "
                "records were removed from (or appended to) the end"
            )
    elif require_head and count:
        return False, f"head anchor {head_path.name} is missing; truncation cannot be ruled out"
    return True, f"intact: {count} records, head seq {expected - 1}, key {kid}"


# ---------------------------------------------------------------------------------------------------------------
# SIEM export and human view


def read(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


_SEVERITY = {"ALLOW": 1, "MONITOR": 2, "STEP_UP": 3, "BLOCK": 4}


def to_ecs(rec: dict) -> dict:
    decision = rec.get("decision")
    return {
        "@timestamp": rec.get("ts"),
        "event": {
            "kind": "alert" if decision in ("BLOCK", "STEP_UP") else "event",
            "category": ["intrusion_detection" if decision == "BLOCK" else "process"],
            "type": ["denied" if decision == "BLOCK" else "allowed" if decision == "ALLOW" else "info"],
            "action": rec.get("tool"),
            "outcome": "success" if rec.get("executed") and not rec.get("is_error") else "failure",
            "reason": rec.get("reason"),
            "risk_score": rec.get("risk_score"),
            "severity": _SEVERITY.get(decision, 0),
            "sequence": rec.get("seq"),
            "id": str(rec.get("hash", ""))[:32],
        },
        "user": {"name": rec.get("agent")},
        "service": {"name": "zerotrust-broker", "type": "mcp-proxy"},
        "rule": {"id": ",".join(rec.get("policy_ids") or []), "name": decision, "ruleset": rec.get("policy_sha256")},
        "trace": {"id": rec.get("run_id")},
        "labels": {"decision": decision, "classification": rec.get("classification"), "resource": rec.get("resource")},
        "zerotrust": {
            k: rec.get(k) for k in ("action", "args", "signals", "trust_score", "remediation", "approved", "flag")
        },
    }


_OCSF_DISPOSITION = {
    "ALLOW": (1, "Allowed"),
    "MONITOR": (17, "Logged"),
    "STEP_UP": (21, "Approval Required"),
    "BLOCK": (2, "Blocked"),
}


def to_ocsf(rec: dict) -> dict:
    disp_id, disp = _OCSF_DISPOSITION.get(rec.get("decision"), (0, "Unknown"))
    ts = rec.get("ts") or ""
    try:
        epoch_ms = int(datetime.fromisoformat(ts).timestamp() * 1000)
    except ValueError:
        epoch_ms = None
    return {
        "class_uid": 6003,
        "class_name": "API Activity",
        "category_uid": 6,
        "activity_id": 99,
        "time": epoch_ms,
        "severity_id": _SEVERITY.get(rec.get("decision"), 0),
        "disposition_id": disp_id,
        "disposition": disp,
        "status_id": 1 if rec.get("executed") and not rec.get("is_error") else 2,
        "message": rec.get("reason"),
        "actor": {"user": {"name": rec.get("agent"), "type": "AI agent"}},
        "api": {"operation": rec.get("tool"), "service": {"name": "acme-tools"}},
        "resources": [{"name": rec.get("resource"), "data_classification": rec.get("classification")}],
        "metadata": {
            "product": {"name": "zerotrust-broker"},
            "sequence": rec.get("seq"),
            "correlation_uid": rec.get("run_id"),
            "uid": rec.get("hash"),
        },
        "unmapped": {
            k: rec.get(k) for k in ("policy_ids", "signals", "risk_score", "trust_score", "remediation", "args")
        },
    }


def view(records: list[dict], out=sys.stdout) -> None:
    out.write(f"{'seq':>5}  {'time':<12}  {'agent':<10} {'tool':<22} {'decision':<8}  reason\n")
    for r in records:
        t = str(r.get("ts", ""))[11:23]
        reason = str(r.get("reason", ""))
        reason = reason if len(reason) <= 110 else reason[:107] + "..."
        out.write(
            f"{r.get('seq', ''):>5}  {t:<12}  {r.get('agent', '')!s:<10} {r.get('tool', '')!s:<22} {r.get('decision', '')!s:<8}  {reason}\n"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m mybroker.audit", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p_verify = sub.add_parser("verify", help="check the chain; exit 0 if intact")
    p_verify.add_argument("log", type=Path)
    p_verify.add_argument("--no-head", action="store_true", help="do not require the head anchor")
    p_export = sub.add_parser("export", help="NDJSON for a SIEM")
    p_export.add_argument("log", type=Path)
    p_export.add_argument("--format", choices=["ecs", "ocsf"], default="ecs")
    p_view = sub.add_parser("view", help="human-readable table")
    p_view.add_argument("log", type=Path)
    p_view.add_argument("--run")
    p_view.add_argument("--decision")
    args = parser.parse_args(argv)

    if args.command == "verify":
        try:
            ok, message = verify(args.log, load_key(), require_head=not args.no_head)
        except (OSError, ValueError) as e:
            ok, message = False, f"cannot verify: {e}"
        print(("OK " if ok else "TAMPERED ") + message)
        return 0 if ok else 1
    records = read(args.log)
    if args.command == "export":
        convert = to_ecs if args.format == "ecs" else to_ocsf
        for rec in records:
            sys.stdout.write(json.dumps(convert(rec), ensure_ascii=False, default=str) + "\n")
        return 0
    records = [
        r
        for r in records
        if (not args.run or r.get("run_id") == args.run) and (not args.decision or r.get("decision") == args.decision)
    ]
    view(records)
    return 0


if __name__ == "__main__":
    sys.exit(main())
