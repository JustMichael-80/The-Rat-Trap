"""Local Unix-socket recorder. Capture, review and owner interfaces have separate operations."""
from __future__ import annotations

import json
import fcntl
import os
import selectors
import signal
import socket
import sys
import traceback
from pathlib import Path

from .capture import Capture, CaptureValidationError, project_id
from .review import Reviews
from .seal import MAX_BLOB, Store, atomic_write, canonical, digest, utc

MAX_REQUEST = 20 * 1024 * 1024
READ_METHODS = {"review_status", "read_review_packet", "read_event", "read_evidence"}


def state_path():
    folder = "agent-audit" if os.environ.get("AGENT_AUDIT_BACKEND") == "legacy" else "rat-trap"
    return Path(os.environ.get("AGENT_AUDIT_STATE", str(Path.home() / ".local/share" / folder))).expanduser().resolve()


def anchor_path():
    folder = "agent-audit" if os.environ.get("AGENT_AUDIT_BACKEND") == "legacy" else "rat-trap"
    return Path(os.environ.get("AGENT_AUDIT_CHECKPOINT", str(Path.home() / ".local/state" / folder / "checkpoint.json"))).expanduser().resolve()


def health(root, error):
    atomic_write(root / "health-error.json", canonical({"recorded_utc": utc(), "error": str(error)}) + b"\n")


def queue_delivery(root, data, *, max_bytes=64 * 1024 * 1024, max_files=128):
    """Bound delayed-delivery storage; never evict or overwrite existing evidence."""
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (root / ".spool-budget.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        directory = root / "spool"
        directory.mkdir(mode=0o700, exist_ok=True)
        files = list(directory.glob("*.json"))
        if any(p.is_symlink() or not p.is_file() for p in files):
            raise ValueError("Unsafe delayed-delivery queue entry")
        path = directory / (digest(data) + ".json")
        if path.exists():
            if path.read_bytes() != data:
                raise ValueError("Queued evidence differs from its digest")
            return
        if len(files) >= max_files or sum(p.stat().st_size for p in files) + len(data) > max_bytes:
            raise ValueError("Delayed-delivery storage limit reached; incoming payload was not saved")
        atomic_write(path, data)


def call(role, method, params=None, root=None, timeout=40):
    root = Path(root) if root else state_path()
    req = canonical({"method": method, "params": params or {}}) + b"\n"
    if len(req) > MAX_REQUEST:
        raise ValueError("Request exceeds 20 MiB")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(str(root / (role + ".sock")))
        client.sendall(req)
        with client.makefile("rb") as stream:
            line = stream.readline(MAX_REQUEST + 1)
    if not line.endswith(b"\n") or len(line) > MAX_REQUEST:
        raise ValueError("Invalid recorder response")
    reply = json.loads(line)
    if "error" in reply:
        raise ValueError(reply["error"])
    return reply["result"]


class Recorder:
    def __init__(self, root, anchor):
        backend = os.environ.get("AGENT_AUDIT_BACKEND", "protected")
        if backend == "protected":
            from .native import ProtectedStore
            self.store = ProtectedStore(root)
        elif backend == "legacy":
            self.store = Store(root, anchor)
        else:
            raise ValueError("Unknown signing backend; refusing an insecure fallback")
        self.capture = Capture(self.store)
        self.reviews = Reviews(self.store)
        # Derived files can always be reconstructed from the signed approvals.
        for item in self.reviews.projects():
            self.reviews.render_constraints(item["project"])
        self.reviews.render_constraint_index()

    def dispatch(self, role, method, params):
        if role == "capture" and method == "record":
            if not self.recording_allowed():
                return {"recording_disabled": True, "recorded": None}
            result = self.capture.accept(params["payload"], source_event_id=params.get("source_event_id"))
            path = self.store.root / "projects" / result["project"] / "constraints.md"
            if not path.exists():
                self.reviews.render_constraints(result["project"])
            return result
        if role == "review" and method in READ_METHODS | {"submit_review", "submit_review_page"}:
            mapping = {"review_status": self.reviews.status, "read_review_packet": self.reviews.packet,
                       "read_event": self.reviews.event, "read_evidence": self.reviews.evidence,
                       "submit_review": self.reviews.submit, "submit_review_page": self.reviews.assess_page}
            return mapping[method](**params)
        if role == "owner":
            if method == "health":
                return {"integrity": self.store.verify(), "projects": self.reviews.projects(),
                        "protected_signer": hasattr(self.store, "client"),
                        "recording_enabled": getattr(self.store, "recording_enabled", None),
                        "pending_spool": len(list((self.store.root / "spool").glob("*.json"))),
                        "quarantined_spool": len(list((self.store.root / "quarantine").glob("*.json"))),
                        "last_error": json.loads((self.store.root / "health-error.json").read_bytes())
                        if (self.store.root / "health-error.json").exists() else None}
            if method == "checkpoint":
                self.store.verify()
                return self.store.checkpoint()
            if method == "approve_constraint":
                return self.reviews.approve(**params)
            if method == "report":
                self.reviews.status(params["project"])
                return self.reviews.report(**params)
            if method == "record_decision":
                text = params.get("text")
                if not isinstance(text, str) or not text.strip():
                    raise ValueError("Exact decision text required")
                return self.store.append("owner_decision", data=params)
        raise ValueError("Operation not available on this interface")

    def recording_allowed(self):
        if not hasattr(self.store, "client"):
            return True  # Explicit legacy fixtures have no native recording permission.
        self.store.verify()
        return self.store.recording_enabled is True

    def ingest_spool(self):
        if not self.recording_allowed():
            return
        spool = self.store.root / "spool"
        spool.mkdir(mode=0o700, exist_ok=True)
        for path in sorted(spool.glob("*.json"))[:20]:
            raw = path.read_bytes()
            spool_hash = digest(raw)
            if spool_hash == path.stem and any(e["data"].get("spool_id") == path.stem
                                              for e in self.store.bodies(kind="spool_replayed")):
                path.unlink()  # Already acknowledged by the pre-source-ID recorder.
                continue
            request = None
            try:
                request = json.loads(raw)
                if not isinstance(request, dict) or not isinstance(request.get("payload"), dict) or not isinstance(request.get("queued_utc"), str):
                    raise CaptureValidationError("Queued item requires payload and queued_utc")
                payload = request["payload"]
                event_id = request.get("source_event_id", "legacy-spool:" + spool_hash)
                # The source ID is committed in capture itself, not only in this later receipt.
                result = self.capture.accept(payload, source_event_id=event_id, delivery_queued_utc=request["queued_utc"])
            except (CaptureValidationError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                self._quarantine(path, raw, spool_hash, exc, request)
                continue
            if result["queued_delivery"] and not any(
                    e["data"].get("spool_sha256") == spool_hash for e in self.store.bodies(kind="capture_gap")):
                self.store.append("capture_gap", project=result["project"], session=str(payload.get("session_id") or ""),
                                  data={"reason": "hook_delivery_delayed", "spool_sha256": spool_hash,
                                        "source_event_id": event_id, "recorded": result["recorded"],
                                        "original_hook_capture_utc": request["queued_utc"]})
            if not any(e["data"].get("spool_sha256") == spool_hash for e in self.store.bodies(kind="spool_replayed")):
                self.store.append("spool_replayed", result["project"], data={"spool_sha256": spool_hash, "recorded": result["recorded"]})
            path.unlink()

    def _quarantine(self, path, raw, spool_hash, error, request):
        payload = request.get("payload", {}) if isinstance(request, dict) else {}
        cwd = payload.get("cwd") if isinstance(payload, dict) else None
        project = project_id(cwd) if isinstance(cwd, str) and Path(cwd).is_absolute() else ""
        session = str(payload.get("session_id") or "") if isinstance(payload, dict) else ""
        # Preserve exact rejected bytes, including invalid JSON, in the signed evidence store.
        if not any(e["data"].get("quarantined_sha256") == spool_hash for e in self.store.bodies(kind="capture_gap")):
            chunks = [self.store.put(raw[i:i + MAX_BLOB]) for i in range(0, len(raw), MAX_BLOB)]
            self.store.append("capture_gap", project, session,
                              {"reason": "queued_item_quarantined", "error": str(error),
                               "quarantined_sha256": spool_hash, "bytes": len(raw), "ordered_chunks": chunks}, chunks)
        directory = self.store.root / "quarantine"
        directory.mkdir(mode=0o700, exist_ok=True)
        target = directory / (spool_hash + ".json")
        if target.exists():
            if digest(target.read_bytes()) != spool_hash:
                raise ValueError("Quarantined evidence was altered")
            path.unlink()
        else:
            os.replace(path, target)

    def serve(self):
        root = self.store.root
        sockets = []
        selector = selectors.DefaultSelector()
        running = True

        def stop(_sig, _frame):
            nonlocal running
            running = False

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        try:
            self.store.append("recorder_started", data={"pid": os.getpid(), "platform": sys.platform})
            for role in ("capture", "review", "owner"):
                path = root / (role + ".sock")
                if path.exists():
                    if not path.is_socket():
                        raise ValueError("Refusing to replace non-socket: " + str(path))
                    path.unlink()
                server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                server.bind(str(path))
                os.chmod(path, 0o600)
                server.listen(128)
                sockets.append((server, path))
                selector.register(server, selectors.EVENT_READ, role)
            while running:
                self.ingest_spool()
                for key, _ in selector.select(timeout=1):
                    connection, _ = key.fileobj.accept()
                    with connection:
                        connection.settimeout(10)
                        try:
                            with connection.makefile("rb") as stream:
                                raw = stream.readline(MAX_REQUEST + 1)
                            if not raw.endswith(b"\n") or len(raw) > MAX_REQUEST:
                                raise ValueError("Invalid request framing")
                            request = json.loads(raw)
                            result = self.dispatch(key.data, request["method"], request.get("params", {}))
                            response = {"result": result}
                        except (ValueError, KeyError, TypeError, IndexError, PermissionError, json.JSONDecodeError) as exc:
                            response = {"error": str(exc)}
                        # Write/storage/integrity failures are fatal: launchd restarts only after verification.
                        try:
                            connection.sendall(canonical(response) + b"\n")
                        except (BrokenPipeError, ConnectionResetError):
                            pass
            self.store.append("recorder_stopped")
        except BaseException as exc:
            health(root, exc)
            traceback.print_exc()
            raise
        finally:
            selector.close()
            for server, path in sockets:
                server.close()
                path.unlink(missing_ok=True)
            self.store.close()


def hook():
    """Quiet on success. A delivery failure is durably spooled and visible in local health."""
    root = state_path()
    if os.environ.get("AGENT_AUDIT_BACKEND", "protected") == "protected":
        from .native import NativeClient
        try:
            if NativeClient().request("status")["recording_enabled"] is not True:
                return 0
        except (OSError, ValueError, KeyError) as exc:
            # Unknown permission fails closed: do not persist incoming evidence.
            health(root, "Recording permission unavailable; hook payload not saved: " + str(exc))
            return 1
    raw = sys.stdin.buffer.read(MAX_BLOB + 1)
    if len(raw) > MAX_BLOB:
        health(root, "Hook payload exceeded capture limit; payload was not captured")
        print("Rat Trap capture gap: oversized hook payload", file=sys.stderr)
        return 1
    try:
        payload = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        health(root, "Malformed hook payload: " + str(exc))
        print("Rat Trap capture gap: malformed hook payload", file=sys.stderr)
        return 1
    try:
        import uuid
        source_event_id = str(uuid.uuid4())
        call("capture", "record", {"payload": payload, "source_event_id": source_event_id}, root=root)
    except (OSError, ValueError) as exc:
        if os.environ.get("AGENT_AUDIT_BACKEND", "protected") == "protected":
            from .native import NativeClient
            try:
                if NativeClient().request("status")["recording_enabled"] is not True:
                    return 0
            except (OSError, ValueError, KeyError) as permission_error:
                health(root, "Recording permission unavailable; hook payload not queued: " + str(permission_error))
                return 1
        queued = {"queued_utc": utc(), "payload": payload, "source_event_id": source_event_id}
        data = canonical(queued)
        try:
            queue_delivery(root, data)
        except (OSError, ValueError) as queue_error:
            health(root, queue_error)
            print("Rat Trap capture gap: delayed-delivery storage unavailable; payload not saved", file=sys.stderr)
            return 1
        health(root, exc)
        print("Rat Trap delivery delayed; evidence queued locally. Check rat-trap health.", file=sys.stderr)
        return 1
    return 0
