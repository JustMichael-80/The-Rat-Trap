"""Single-writer signed evidence store. No network access."""
from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from . import __version__

DOMAIN = b"local-agent-audit/event/v1\x00"
NATIVE_DOMAIN = b"local-agent-audit/event/v2\x00"
MAX_BLOB = 16 * 1024 * 1024


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def record_bytes(record):
    """Native records sign exact body bytes, avoiding cross-language float/Unicode re-encoding."""
    return canonical(record.get("_sealed", record))


def record_hash(record):
    return digest(record_bytes(record))


def decode_record(envelope, metadata):
    public = Ed25519PublicKey.from_public_bytes(base64.b64decode(metadata["public_key"], validate=True))
    if set(envelope) == {"body_b64", "signature"}:
        raw = base64.b64decode(envelope["body_b64"], validate=True)
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("Duplicate key in sealed body")
                result[key] = value
            return result
        body = json.loads(raw, object_pairs_hook=unique)
        public.verify(base64.b64decode(envelope["signature"], validate=True), NATIVE_DOMAIN + raw)
        if body["schema"] != "agent-audit.event.v2":
            raise ValueError("Native event schema mismatch")
        return {"body": body, "signature": envelope["signature"], "_sealed": envelope}
    if set(envelope) != {"body", "signature"} or envelope["body"]["schema"] != "agent-audit.event.v1":
        raise ValueError("Unknown sealed record format")
    public.verify(base64.b64decode(envelope["signature"], validate=True), DOMAIN + canonical(envelope["body"]))
    return envelope


def utc():
    return datetime.now(timezone.utc).isoformat()


def atomic_write(path: Path, data: bytes, mode=0o600):
    import tempfile
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(prefix=".write-", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        dirfd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def load_json(path):
    return json.loads(Path(path).read_bytes())


def read_verified(root: Path, anchor: Path | None = None):
    """Verify signatures, all referenced evidence, contiguous sequence, and pinned checkpoint."""
    meta = load_json(root / "identity.json")
    events = []
    previous = "0" * 64
    checked = set()
    with (root / "events.jsonl").open("rb") as stream:
        for expected, line in enumerate(stream, 1):
            if not line.endswith(b"\n"):
                raise ValueError("Incomplete log record; preserve the file and inspect it before recovery")
            envelope = json.loads(line)
            if canonical(envelope) + b"\n" != line:
                raise ValueError("Noncanonical or altered log bytes")
            record = decode_record(envelope, meta)
            body = record["body"]
            if body["seq"] != expected or body["prev_hash"] != previous:
                raise ValueError("Broken sequence or hash chain")
            if body["log_id"] != meta["log_id"]:
                raise ValueError("Wrong log identity or schema")
            for sha in body.get("evidence", []):
                if not isinstance(sha, str) or len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
                    raise ValueError("Invalid evidence identifier")
                if sha not in checked:
                    blob = root / "evidence" / sha
                    if blob.is_symlink() or digest(blob.read_bytes()) != sha:
                        raise ValueError("Missing or altered evidence: " + sha)
                    checked.add(sha)
            previous = digest(line[:-1])
            events.append(record)
    if not events or events[0]["body"]["kind"] != "genesis":
        raise ValueError("Missing genesis record")
    if anchor is not None:
        pin = load_json(anchor)
        if pin["public_key"] != meta["public_key"] or pin["log_id"] != meta["log_id"]:
            raise ValueError("Checkpoint identity does not match")
        seq = pin["seq"]
        if not isinstance(seq, int) or seq < 1 or seq > len(events):
            raise ValueError("Log truncated before checkpoint")
        if record_hash(events[seq - 1]) != pin["hash"]:
            raise ValueError("Checkpoint history does not match")
    return meta, events


class Store:
    def __init__(self, root: Path, anchor: Path):
        self.root, self.anchor = root.resolve(), anchor.resolve()
        self.lock = (self.root / ".writer.lock").open("a+b")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.meta, self.events = read_verified(self.root, self.anchor)
            self.key = Ed25519PrivateKey.from_private_bytes((self.root / "signing.key").read_bytes())
            pub = base64.b64encode(self.key.public_key().public_bytes_raw()).decode()
            if pub != self.meta["public_key"]:
                raise ValueError("Signing key does not match pinned identity")
            self._file = (self.root / "events.jsonl").open("ab", buffering=0)
            self._size = (self.root / "events.jsonl").stat().st_size
        except BaseException:
            self.lock.close()
            raise

    @classmethod
    def initialize(cls, root: Path, anchor: Path):
        import uuid
        root, anchor = root.resolve(), anchor.resolve()
        if root.exists() or anchor.exists():
            raise ValueError("Refusing to replace an existing store or checkpoint")
        root.mkdir(parents=True, mode=0o700)
        (root / "evidence").mkdir(mode=0o700)
        key = Ed25519PrivateKey.generate()
        meta = {"log_id": str(uuid.uuid4()), "public_key": base64.b64encode(
            key.public_key().public_bytes_raw()).decode(), "created_utc": utc()}
        atomic_write(root / "identity.json", canonical(meta) + b"\n")
        atomic_write(root / "signing.key", key.private_bytes_raw())
        body = {"schema": "agent-audit.event.v1", "seq": 1, "prev_hash": "0" * 64,
                "log_id": meta["log_id"], "captured_utc": utc(), "kind": "genesis",
                "project": "", "session": "", "data": {"version": __version__}, "evidence": []}
        rec = {"body": body, "signature": base64.b64encode(key.sign(DOMAIN + canonical(body))).decode()}
        atomic_write(root / "events.jsonl", canonical(rec) + b"\n")
        atomic_write(anchor, canonical({**meta, "seq": 1, "hash": digest(canonical(rec))}) + b"\n")
        return cls(root, anchor)

    def close(self):
        if hasattr(self, "_file"):
            self._file.close()
        self.lock.close()

    def approve_constraint(self, project, review_seq, proposal_index, approval):
        raise PermissionError("Legacy stores cannot authorize sensitive actions; the protected macOS helper is required")

    def put(self, data: bytes):
        if len(data) > MAX_BLOB:
            raise ValueError("Evidence exceeds 16 MiB; record a capture gap instead")
        sha = digest(data)
        path = self.root / "evidence" / sha
        if path.exists():
            if path.is_symlink() or digest(path.read_bytes()) != sha:
                raise ValueError("Existing evidence was altered")
        else:
            atomic_write(path, data)
        return sha

    def append(self, kind, project="", session="", data=None, evidence=()):
        # Fail closed if another process changed/truncated the open log.
        if (self.root / "events.jsonl").stat().st_size != self._size:
            raise ValueError("Log size changed outside recorder; refusing to append")
        body = {"schema": "agent-audit.event.v1", "seq": len(self.events) + 1,
                "prev_hash": record_hash(self.events[-1]), "log_id": self.meta["log_id"],
                "captured_utc": utc(), "kind": kind, "project": project, "session": session,
                "data": data or {}, "evidence": sorted(set(evidence))}
        rec = {"body": body, "signature": base64.b64encode(self.key.sign(DOMAIN + canonical(body))).decode()}
        raw = canonical(rec) + b"\n"
        # A short write or checkpoint failure is fatal; the service must stop rather than retry blindly.
        count = self._file.write(raw)
        if count != len(raw):
            raise OSError("Short append")
        os.fsync(self._file.fileno())
        self._size += len(raw)
        self.events.append(rec)
        atomic_write(self.anchor, canonical(self.checkpoint()) + b"\n")
        return body

    def checkpoint(self):
        return {**self.meta, "seq": len(self.events), "hash": record_hash(self.events[-1])}

    def verify(self):
        meta, events = read_verified(self.root, self.anchor)
        if meta != self.meta or events != self.events:
            raise ValueError("On-disk log changed outside recorder")
        return self.checkpoint()

    def blob(self, sha):
        data = (self.root / "evidence" / sha).read_bytes()
        if digest(data) != sha:
            raise ValueError("Evidence altered")
        return data

    def bodies(self, project=None, kind=None):
        return [r["body"] for r in self.events if
                (project is None or r["body"]["project"] == project) and
                (kind is None or r["body"]["kind"] == kind)]
