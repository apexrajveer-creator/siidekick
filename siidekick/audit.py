"""Tamper-evident audit trail: an append-only JSON Lines log, hash-chained and signed with Ed25519.

Each record carries
    seq        position in the log, from 0, no gaps
    prev_hash  the hash of the record before it (64 zeros for the first)
    hash       SHA-256 over the record's canonical JSON (sorted keys, no whitespace), integrity fields excluded
    sig        Ed25519 signature over `hash`, by the broker's private key
    key_id     which key signed it (first 16 hex chars of SHA-256 over the raw public key)

and two sidecar files travel with the log:
    <log>.pub   the public keys that may sign this log (PEM), so anyone can verify without a secret
    <log>.head  the latest seq and hash, signed: detects truncation (records cut off the end)

What it resists: editing, deleting, inserting or reordering records (chain and seq break), and editing a record
then recomputing its hash with the public algorithm (the signature no longer matches; only the private key can
sign). Truncation is caught by the signed head. What it does not resist on its own: an attacker who holds the
private key, or who replaces the .pub file with their own key and re-signs everything. Pin the key fingerprint
printed at start-up (`siidekick-audit verify --pin <key_id>` or $SIIDEKICK_AUDIT_PIN) to close that gap.
"""

import base64
import hashlib
import json
import os
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS = "0" * 64
INTEGRITY_FIELDS = ("hash", "sig")


def canonical(record: dict) -> bytes:
    body = {k: v for k, v in record.items() if k not in INTEGRITY_FIELDS}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def record_hash(record: dict) -> str:
    return hashlib.sha256(canonical(record)).hexdigest()


def key_id_of(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def _pem(public: Ed25519PublicKey) -> str:
    return public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def head_payload(seq: int, h: str) -> bytes:
    return f"siidekick-audit-head:{seq}:{h}".encode()


def default_log_path() -> Path:
    return Path(os.environ.get("SIIDEKICK_AUDIT_LOG") or "audit/audit.jsonl")


def default_key_path(log: Path) -> Path:
    # Kept outside the log directory on purpose: whoever collects the log does not get the signing key.
    env = os.environ.get("SIIDEKICK_AUDIT_KEY")
    if env:
        return Path(env)
    return Path(os.environ.get("SIIDEKICK_STATE_DIR") or ".siidekick") / "audit-signing.key"


def load_or_create_key(path: Path) -> Ed25519PrivateKey:
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path} is not an Ed25519 private key")
        return key
    path.parent.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    path.write_bytes(pem)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


def read_pubkeys(path: Path) -> dict[str, Ed25519PublicKey]:
    """key_id -> public key, from a .pub sidecar holding one or more PEM blocks."""
    keys: dict[str, Ed25519PublicKey] = {}
    if not path.exists():
        return keys
    text = path.read_text()
    for block in text.split("-----END PUBLIC KEY-----"):
        if "-----BEGIN PUBLIC KEY-----" not in block:
            continue
        pem = block[block.index("-----BEGIN PUBLIC KEY-----") :] + "-----END PUBLIC KEY-----\n"
        pub = serialization.load_pem_public_key(pem.encode())
        if isinstance(pub, Ed25519PublicKey):
            keys[key_id_of(pub)] = pub
    return keys


class AuditLog:
    """Thread-safe appender. One instance per broker process."""

    def __init__(self, path: str | os.PathLike | None = None, key_path: str | os.PathLike | None = None):
        self.path = Path(path) if path else default_log_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.key = load_or_create_key(Path(key_path) if key_path else default_key_path(self.path))
        self.public = self.key.public_key()
        self.key_id = key_id_of(self.public)
        self.pub_path = Path(str(self.path) + ".pub")
        self.head_path = Path(str(self.path) + ".head")
        self._lock = threading.Lock()
        self._lock_file = self._acquire_process_lock()
        self._register_key()
        self.seq, self.prev = self._resume()

    def _acquire_process_lock(self):
        """Hold an exclusive OS lock on <log>.lock for the life of the process.

        Two brokers appending to one log would fork the hash chain (the same seq written twice), so a second
        instance refuses to start instead of silently corrupting the evidence.
        """
        f = open(str(self.path) + ".lock", "a+b")  # noqa: SIM115 - kept open on purpose
        try:
            if os.name == "nt":
                import msvcrt

                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            f.close()
            raise RuntimeError(
                f"another Siidekick broker is already writing {self.path}. Stop it first (two writers would "
                "fork the audit chain), or point SIIDEKICK_AUDIT_LOG at a different file."
            ) from None
        return f

    def close(self) -> None:
        """Release the process lock (tests and clean shutdowns)."""
        if self._lock_file and not self._lock_file.closed:
            self._lock_file.close()

    def _register_key(self) -> None:
        keys = read_pubkeys(self.pub_path)
        if self.key_id not in keys:
            with self.pub_path.open("a") as f:
                f.write(f"# key_id {self.key_id} added {datetime.now(UTC).isoformat()}\n{_pem(self.public)}")

    def _resume(self) -> tuple[int, str]:
        """Continue the chain of an existing log (a restarted broker appends, never rewrites)."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return 0, GENESIS
        last = None
        with self.path.open("rb") as f:
            for line in f:
                if line.strip():
                    last = line
        if last is None:
            return 0, GENESIS
        rec = json.loads(last)
        return int(rec["seq"]) + 1, str(rec["hash"])

    def append(self, record: dict) -> dict:
        with self._lock:
            rec = dict(record)
            rec.setdefault("ts", datetime.now(UTC).isoformat(timespec="milliseconds"))
            rec["seq"] = self.seq
            rec["prev_hash"] = self.prev
            rec["key_id"] = self.key_id
            h = record_hash(rec)
            rec["hash"] = h
            rec["sig"] = base64.b64encode(self.key.sign(bytes.fromhex(h))).decode()
            line = json.dumps(rec, ensure_ascii=False, default=str)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
                f.flush()
                os.fsync(f.fileno())
            # The record is durable: advance the chain NOW. If anything after this line fails, the next record must
            # still get a fresh seq (a repeated seq would fork the chain).
            self.seq += 1
            self.prev = h
            self._write_head(rec["seq"], h)
            return rec

    def _write_head(self, seq: int, h: str) -> None:
        sig = base64.b64encode(self.key.sign(head_payload(seq, h))).decode()
        tmp = self.head_path.with_suffix(self.head_path.suffix + ".tmp")
        tmp.write_text(json.dumps({"seq": seq, "hash": h, "key_id": self.key_id, "sig": sig}))
        # On Windows os.replace fails while another process (the dashboard verifier) has the head open; wait it out.
        for attempt in range(200):
            try:
                os.replace(tmp, self.head_path)
                return
            except PermissionError:
                time.sleep(0.005 * min(attempt + 1, 10))
        print(f"siidekick: could not update {self.head_path.name} (kept chain intact; next record retries)",
              file=sys.stderr, flush=True)


# --------------------------------------------------------------------------------------------- verification


class VerifyResult:
    def __init__(self):
        self.ok = True
        self.records = 0
        self.problems: list[str] = []
        self.notes: list[str] = []
        self.keys: list[str] = []

    def fail(self, msg: str) -> None:
        self.ok = False
        self.problems.append(msg)


def verify(log: Path, pins: list[str] | None = None, require_head: bool = True) -> VerifyResult:
    res = VerifyResult()
    keys = read_pubkeys(Path(str(log) + ".pub"))
    res.keys = list(keys)
    if pins:
        unknown = [k for k in keys if k not in pins]
        if unknown:
            res.fail(f"public key file lists key(s) {', '.join(unknown)} that are not pinned ({', '.join(pins)})")
            return res
    if not keys:
        res.fail(f"no public key: {log}.pub is missing or empty, so signatures cannot be checked")
        return res
    try:
        lines = log.read_text(encoding="utf-8").splitlines()
    except OSError as e:
        res.fail(f"cannot read {log}: {e}")
        return res
    prev, expected_seq, last_hash = GENESIS, 0, None
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as e:
            res.fail(f"line {lineno}: not valid JSON ({e.msg})")
            return res
        seq = rec.get("seq")
        where = f"line {lineno} (seq {seq})"
        if seq != expected_seq:
            kind = (
                "missing record(s) before it (deleted?)"
                if isinstance(seq, int) and seq > expected_seq
                else ("out of order or duplicated (inserted / reordered?)")
            )
            res.fail(f"{where}: expected seq {expected_seq}; {kind}")
            return res
        if rec.get("prev_hash") != prev:
            res.fail(f"{where}: prev_hash does not match the previous record's hash (chain broken)")
            return res
        if record_hash(rec) != rec.get("hash"):
            res.fail(f"{where}: content does not match its hash (record modified)")
            return res
        pub = keys.get(str(rec.get("key_id")))
        if pub is None:
            res.fail(f"{where}: signed by unknown key {rec.get('key_id')}")
            return res
        try:
            pub.verify(base64.b64decode(rec.get("sig", "")), bytes.fromhex(rec["hash"]))
        except (InvalidSignature, ValueError, TypeError):
            res.fail(f"{where}: signature invalid (hash recomputed without the signing key?)")
            return res
        prev, last_hash = rec["hash"], rec["hash"]
        expected_seq += 1
        res.records += 1
    head_path = Path(str(log) + ".head")
    if not head_path.exists():
        if require_head:
            res.fail(f"signed head {head_path.name} is missing: truncation cannot be ruled out")
        else:
            res.notes.append("no signed head; truncation not checked")
        return res
    try:
        head = json.loads(head_path.read_text())
        pub = keys[str(head["key_id"])]
        pub.verify(base64.b64decode(head["sig"]), head_payload(int(head["seq"]), str(head["hash"])))
    except (KeyError, ValueError, TypeError, InvalidSignature, json.JSONDecodeError):
        res.fail("signed head is invalid (forged or corrupted)")
        return res
    if int(head["seq"]) != expected_seq - 1 or head["hash"] != last_hash:
        res.fail(
            f"log ends at seq {expected_seq - 1} but the signed head records seq {head['seq']}: "
            "records were removed from the end (truncated) or the head is stale"
        )
    return res
