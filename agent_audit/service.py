"""Local Unix-socket recorder. Capture, review and owner interfaces have separate operations."""
from __future__ import annotations

import json
import os
import selectors
import signal
import socket
import sys
import traceback
from pathlib import Path

from .capture import Capture
from .review import Reviews
from .seal import MAX_BLOB, Store, atomic_write, canonical, utc

MAX_REQUEST = 20 * 1024 * 1024
READ_METHODS = {"review_status", "read_review_packet", "read_event", "read_evidence"}


def state_path():
    return Path(os.environ.get("AGENT_AUDIT_STATE", str(Path.home() / ".local/share/agent-audit"))).expanduser().resolve()


def anchor_path():
    return Path(os.environ.get("AGENT_AUDIT_CHECKPOINT", str(Path.home() / ".local/state/agent-audit/checkpoint.json"))).expanduser().resolve()


def health(root, error):
    atomic_write(root / "health-error.json", canonical({"recorded_utc": utc(), "error": str(error)}) + b"\n")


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
        self.store = Store(root, anchor)
        self.capture = Capture(self.store)
        self.reviews = Reviews(self.store)
        # Derived files can always be reconstructed from the signed approvals.
        for item in self.reviews.projects():
            self.reviews.render_constraints(item["project"])
        self.reviews.render_constraint_index()

    def dispatch(self, role, method, params):
        if role == "capture" and method == "record":
            result = self.capture.accept(params["payload"])
            path = self.store.root / "projects" / result["project"] / "constraints.md"
            if not path.exists():
                self.reviews.render_constraints(result["project"])
            return result
        if role == "review" and method in READ_METHODS | {"submit_review"}:
            mapping = {"review_status": self.reviews.status, "read_review_packet": self.reviews.packet,
                       "read_event": self.reviews.event, "read_evidence": self.reviews.evidence,
                       "submit_review": self.reviews.submit}
            return mapping[method](**params)
        if role == "owner":
            if method == "health":
                return {"integrity": self.store.verify(), "projects": self.reviews.projects(),
                        "pending_spool": len(list((self.store.root / "spool").glob("*.json"))),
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

    def ingest_spool(self):
        spool = self.store.root / "spool"
        spool.mkdir(mode=0o700, exist_ok=True)
        for path in sorted(spool.glob("*.json"))[:20]:
            request = json.loads(path.read_bytes())
            # Content-addressed spool filenames + committed IDs prevent duplicate replay after a crash.
            if not any(e["data"].get("spool_id") == path.stem for e in self.store.bodies(kind="spool_replayed")):
                from .capture import project_id
                payload = request["payload"]
                self.store.append("capture_gap", project=project_id(payload["cwd"]),
                                  session=str(payload.get("session_id") or ""),
                                  data={"reason": "hook_delivery_delayed", "spool_id": path.stem,
                                        "original_hook_capture_utc": request["queued_utc"]})
                result = self.capture.accept(request["payload"])
                self.store.append("spool_replayed", result["project"], data={"spool_id": path.stem, "recorded": result["recorded"]})
            path.unlink()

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
                        except (ValueError, KeyError, TypeError, IndexError, json.JSONDecodeError) as exc:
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
    raw = sys.stdin.buffer.read(MAX_BLOB + 1)
    root = state_path()
    if len(raw) > MAX_BLOB:
        health(root, "Hook payload exceeded capture limit; payload was not captured")
        print("Agent Audit capture gap: oversized hook payload", file=sys.stderr)
        return 1
    try:
        payload = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        health(root, "Malformed hook payload: " + str(exc))
        print("Agent Audit capture gap: malformed hook payload", file=sys.stderr)
        return 1
    try:
        call("capture", "record", {"payload": payload}, root=root)
    except (OSError, ValueError) as exc:
        queued = {"queued_utc": utc(), "payload": payload}
        from .seal import digest
        data = canonical(queued)
        atomic_write(root / "spool" / (digest(data) + ".json"), data)
        health(root, exc)
        print("Agent Audit delivery delayed; evidence queued locally. Check agent-audit health.", file=sys.stderr)
        return 1
    return 0
