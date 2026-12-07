"""Unprivileged bridge to the root-owned native authority. Never exports a signing key."""
from __future__ import annotations

import base64
import ctypes
import fcntl
import json
import os
import socket
import stat
import subprocess
import sys
from pathlib import Path

from .seal import MAX_BLOB, canonical, decode_record, digest, record_hash

SOCKET = "/var/run/com.chronodyne.rattrap.sock"
APP = "/Library/Application Support/RatTrap/RatTrapApproval.app/Contents/MacOS/RatTrapApproval"
MAX_FRAME = 32 * 1024 * 1024


class NativeClient:
    def request(self, method, params=None):
        if sys.platform != "darwin":
            raise OSError("The protected signing authority requires macOS")
        info = os.lstat(SOCKET)
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0:
            raise PermissionError("Untrusted signing socket")
        data = canonical({"method": method, "params": params or {}}) + b"\n"
        if len(data) > MAX_FRAME:
            raise ValueError("Native request exceeds limit")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(15)
            client.connect(SOCKET)
            uid, gid = ctypes.c_uint(), ctypes.c_uint()
            library = ctypes.CDLL(None, use_errno=True)
            peer = library.getpeereid
            peer.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint)]
            peer.restype = ctypes.c_int
            if peer(client.fileno(), ctypes.byref(uid), ctypes.byref(gid)) != 0 or uid.value != 0:
                raise PermissionError("Signing peer is not root-owned")
            client.sendall(data)
            with client.makefile("rb") as stream:
                reply = stream.readline(MAX_FRAME + 1)
        if len(reply) > MAX_FRAME or not reply.endswith(b"\n"):
            raise ValueError("Invalid native response")
        value = json.loads(reply)
        if "error" in value:
            raise PermissionError(value["error"])
        return value["result"]

    def approve(self, params):
        challenge = self.request("prepare_approval", params)
        # No Boolean from Python is accepted. Only the pinned app can redeem a hardware signature.
        result = subprocess.run([APP, "--approve", challenge["challenge_id"]], capture_output=True,
                                text=True, timeout=180)
        if result.returncode:
            raise PermissionError("Sensitive action was not authorized: " + result.stderr.strip())
        receipt = self.request("approval_result", {"challenge_id": challenge["challenge_id"]})
        if not receipt.get("approved"):
            raise PermissionError("The helper did not commit this approval")
        return receipt


class ProtectedStore:
    """Same recorder interface as the legacy store; authoritative state stays in the helper."""
    def __init__(self, root: Path, anchor=None, *, transport=None):
        self.root = root.resolve()
        # Capture's legacy checkpoint exclusion has no user-owned counterpart here.
        self.anchor = None
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.lock = (self.root / ".recorder.lock").open("a+b")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.client = transport if transport is not None else NativeClient()
            self.events = []
            self.meta = None
            self._refresh()
        except BaseException:
            self.lock.close()
            raise

    def _refresh(self):
        status = self.client.request("status")
        if status.get("format") != 2:
            raise ValueError("Protected authority format mismatch")
        if self.meta is not None and any(status[k] != self.meta[k] for k in ("log_id", "public_key")):
            raise ValueError("Protected authority identity changed")
        self.meta = {k: status[k] for k in ("log_id", "public_key", "created_utc", "format")}
        if status["seq"] < len(self.events):
            raise ValueError("Protected authority rolled back")
        while len(self.events) < status["seq"]:
            page = self.client.request("events", {"after_seq": len(self.events),
                                                  "limit": min(100, status["seq"] - len(self.events))})["records"]
            if not page:
                raise ValueError("Protected event range is incomplete")
            for envelope in page:
                self._accept(envelope)
        if len(self.events) != status["seq"] or record_hash(self.events[-1]) != status["hash"]:
            raise ValueError("Protected checkpoint changed during snapshot; retry against a stable head")
        self.recording_enabled = status["recording_enabled"]

    def _accept(self, envelope):
        if set(envelope) != {"body_b64", "signature"}:
            raise ValueError("The protected authority must emit v2 sealed records")
        record = decode_record(envelope, self.meta)
        body = record["body"]
        previous = record_hash(self.events[-1]) if self.events else "0" * 64
        if body["seq"] != len(self.events) + 1 or body["prev_hash"] != previous or body["log_id"] != self.meta["log_id"]:
            raise ValueError("Broken protected event chain")
        self.events.append(record)

    def close(self):
        self.lock.close()

    def put(self, data):
        if len(data) > MAX_BLOB:
            raise ValueError("Evidence exceeds 16 MiB")
        value = self.client.request("put", {"data_b64": base64.b64encode(data).decode()})["sha256"]
        if value != digest(data):
            raise ValueError("Native evidence digest mismatch")
        return value

    def blob(self, value):
        # Only evidence hashes, never arbitrary helper file paths.
        if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise ValueError("Invalid evidence identifier")
        data = base64.b64decode(self.client.request("evidence", {"sha256": value})["data_b64"], validate=True)
        if digest(data) != value:
            raise ValueError("Native evidence was altered")
        return data

    def append(self, kind, project="", session="", data=None, evidence=()):
        self._refresh()
        params = {"kind": kind, "project": project, "session": session, "data": data or {},
                  "evidence": sorted(set(evidence)), "expected_seq": len(self.events),
                  "expected_hash": record_hash(self.events[-1])}
        envelope = self.client.request("append", params)["record"]
        self._accept(envelope)
        return self.events[-1]["body"]

    def verify(self):
        self._refresh()
        return self.checkpoint()

    def checkpoint(self):
        return {**self.meta, "seq": len(self.events), "hash": record_hash(self.events[-1]),
                "recording_enabled": self.recording_enabled}

    def bodies(self, project=None, kind=None):
        return [r["body"] for r in self.events if (project is None or r["body"]["project"] == project)
                and (kind is None or r["body"]["kind"] == kind)]

    def approve_constraint(self, project, review_seq, proposal_index, approval):
        receipt = self.client.approve({"operation": "approve_constraint", "project": project,
                                      "review_seq": review_seq, "proposal_index": proposal_index,
                                      "approval_exact": approval})
        self._refresh()
        approved = decode_record(receipt["record"], self.meta)["body"]
        if approved["kind"] != "constraint_approved" or approved["project"] != project:
            raise ValueError("Native approval receipt mismatch")
        return approved
