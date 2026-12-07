"""Bridge/format tests. Fixture signatures do not claim OS authorization or root ownership."""
import base64
import json
import os
import stat
import tempfile
import unittest
import io
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent_audit.native import NativeClient, ProtectedStore
from agent_audit.seal import NATIVE_DOMAIN, canonical, decode_record, digest, read_verified, record_hash


class FormatFixture:
    def __init__(self):
        self.key = Ed25519PrivateKey.generate()
        self.meta = {"log_id": "test-log", "public_key": base64.b64encode(self.key.public_key().public_bytes_raw()).decode(),
                     "created_utc": "2026-12-06T00:00:00Z", "format": 2}
        self.records = []
        self.evidence = {}
        self.add("genesis", "", {})

    def add(self, kind, project, data):
        previous = digest(canonical(self.records[-1])) if self.records else "0" * 64
        body = {"schema": "agent-audit.event.v2", "seq": len(self.records) + 1, "prev_hash": previous,
                "log_id": self.meta["log_id"], "captured_utc": self.meta["created_utc"], "kind": kind,
                "project": project, "session": "fixture", "data": data, "evidence": []}
        # Deliberately not Python's canonical body representation: signatures must cover exact bytes.
        raw = json.dumps(body, ensure_ascii=False, indent=2).encode()
        envelope = {"body_b64": base64.b64encode(raw).decode(),
                    "signature": base64.b64encode(self.key.sign(NATIVE_DOMAIN + raw)).decode()}
        self.records.append(envelope)
        return envelope

    def request(self, method, params=None):
        params = params or {}
        if method == "status":
            return {**self.meta, "seq": len(self.records), "hash": digest(canonical(self.records[-1])), "recording_enabled": False}
        if method == "events":
            return {"records": self.records[params["after_seq"]:params["after_seq"] + params["limit"]]}
        if method == "append":
            assert params["expected_seq"] == len(self.records)
            assert params["expected_hash"] == digest(canonical(self.records[-1]))
            return {"record": self.add(params["kind"], params["project"], params["data"])}
        if method == "put":
            data = base64.b64decode(params["data_b64"])
            self.evidence[digest(data)] = data
            return {"sha256": digest(data)}
        if method == "evidence":
            return {"data_b64": base64.b64encode(self.evidence[params["sha256"]]).decode()}
        raise AssertionError(method)

    def approve(self, params):
        raise PermissionError("No human authorized this fixture")


class NativeBridgeCase(unittest.TestCase):
    def test_exact_native_body_bytes_roundtrip_and_offline_verification(self):
        fixture = FormatFixture()
        fixture.add("review_completed", "a" * 24, {"float": 1.0, "text": "雪/café"})
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "evidence").mkdir()
            (root / "identity.json").write_bytes(canonical(fixture.meta))
            (root / "events.jsonl").write_bytes(b"".join(canonical(e) + b"\n" for e in fixture.records))
            pin = root / "pin.json"
            pin.write_bytes(canonical(fixture.request("status")))
            _, records = read_verified(root, pin)
            self.assertEqual(records[-1]["body"]["data"]["text"], "雪/café")
            self.assertEqual(record_hash(records[-1]), digest(canonical(fixture.records[-1])))
            self.assertFalse((root / "signing.key").exists())

    def test_native_record_tampering_is_rejected(self):
        fixture = FormatFixture()
        envelope = dict(fixture.records[0])
        envelope["body_b64"] = base64.b64encode(b"{}").decode()
        with self.assertRaises(InvalidSignature):
            decode_record(envelope, fixture.meta)

    def test_duplicate_json_fields_cannot_hide_native_action(self):
        fixture = FormatFixture()
        raw = b'{"schema":"agent-audit.event.v2","kind":"capture","kind":"constraint_approved"}'
        envelope = {"body_b64": base64.b64encode(raw).decode(),
                    "signature": base64.b64encode(fixture.key.sign(NATIVE_DOMAIN + raw)).decode()}
        with self.assertRaises(ValueError):
            decode_record(envelope, fixture.meta)

    def test_protected_store_uses_receipts_and_never_a_private_key(self):
        fixture = FormatFixture()
        with tempfile.TemporaryDirectory() as temp:
            store = ProtectedStore(Path(temp), transport=fixture)
            try:
                store.append("review_opened", "a" * 24, data={"review_id": "fixture"})
                self.assertEqual(store.verify()["seq"], 2)
                self.assertFalse(hasattr(store, "key"))
                sha = store.put(b"original bytes")
                self.assertEqual(store.blob(sha), b"original bytes")
                with self.assertRaises(PermissionError):
                    store.approve_constraint("a" * 24, 2, 0, "Pretend this string is permission")
                with self.assertRaises(ValueError):
                    store.blob("../signing.key")
            finally:
                store.close()

    def test_rollback_and_identity_swap_are_rejected(self):
        fixture = FormatFixture()
        fixture.add("review_opened", "a" * 24, {})
        with tempfile.TemporaryDirectory() as temp:
            store = ProtectedStore(Path(temp), transport=fixture)
            try:
                fixture.records.pop()
                with self.assertRaises(ValueError):
                    store.verify()
                fixture.meta["log_id"] = "replacement-log"
                with self.assertRaises(ValueError):
                    store.verify()
            finally:
                store.close()

    def test_user_owned_socket_is_not_trusted_as_native_authority(self):
        with patch("agent_audit.native.os.lstat", return_value=SimpleNamespace(st_uid=501, st_mode=stat.S_IFSOCK)), \
             patch("agent_audit.native.sys.platform", "darwin"):
            with self.assertRaises(PermissionError):
                NativeClient().request("status")

    def test_production_init_does_not_create_a_plaintext_key(self):
        from agent_audit.cli import main
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"AGENT_AUDIT_STATE": temp}), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["init"]), 1)
            self.assertEqual(list(Path(temp).iterdir()), [])

    def test_install_does_not_start_recording_without_native_authorization(self):
        from agent_audit.cli import main
        with patch.dict(os.environ, {"AGENT_AUDIT_BACKEND": "protected"}), \
             patch("agent_audit.native.NativeClient.request", return_value={"recording_enabled": False}), \
             patch("agent_audit.cli.launch_service") as launch, patch("agent_audit.cli.install_integrations") as integrations, \
             redirect_stderr(io.StringIO()):
            self.assertEqual(main(["install"]), 1)
            launch.assert_not_called()
            integrations.assert_not_called()

    def test_protected_file_snapshot_uses_no_legacy_anchor(self):
        from agent_audit.capture import Capture
        fixture = FormatFixture()
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp).resolve()
            work = base / "work"
            work.mkdir()
            target = work / "sample.py"
            target.write_bytes(b"assert True\n")
            store = ProtectedStore(base / "views", transport=fixture)
            try:
                snapshot = Capture(store)._file(target, work, "a" * 24, "fixture")
                self.assertEqual(store.blob(snapshot["sha256"]), target.read_bytes())
            finally:
                store.close()

    def test_disabled_hook_does_not_read_or_queue_payload(self):
        from agent_audit.service import hook
        with tempfile.TemporaryDirectory() as temp, \
             patch.dict(os.environ, {"AGENT_AUDIT_STATE": temp, "AGENT_AUDIT_BACKEND": "protected"}), \
             patch("agent_audit.native.NativeClient.request", return_value={"recording_enabled": False}), \
             patch("agent_audit.service.sys.stdin") as source, patch("agent_audit.service.call") as deliver:
            self.assertEqual(hook(), 0)
            source.buffer.read.assert_not_called()
            deliver.assert_not_called()
            self.assertEqual(list(Path(temp).iterdir()), [])

    def test_disabled_recorder_does_not_process_capture_or_pending_spool(self):
        from agent_audit.service import Recorder
        fixture = FormatFixture()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = ProtectedStore(root, transport=fixture)
            rec = object.__new__(Recorder)
            rec.store = store
            spool = root / "spool"
            spool.mkdir()
            queued = spool / "pending.json"
            queued.write_bytes(b"pending evidence must remain untouched")
            try:
                self.assertEqual(rec.dispatch("capture", "record", {"payload": {}}), {"recording_disabled": True, "recorded": None})
                rec.ingest_spool()
                self.assertTrue(queued.exists())
                self.assertEqual(len(fixture.records), 1)
                self.assertEqual(fixture.evidence, {})
            finally:
                store.close()

    def test_hook_revoked_permission_prevents_delivery_failure_spooling(self):
        from agent_audit.service import hook
        with tempfile.TemporaryDirectory() as temp, \
             patch.dict(os.environ, {"AGENT_AUDIT_STATE": temp, "AGENT_AUDIT_BACKEND": "protected"}), \
             patch("agent_audit.native.NativeClient.request", side_effect=[{"recording_enabled": True}, {"recording_enabled": False}]), \
             patch("agent_audit.service.sys.stdin", SimpleNamespace(buffer=io.BytesIO(b'{"prompt":"must not queue"}'))), \
             patch("agent_audit.service.call", side_effect=OSError("delivery failed")):
            self.assertEqual(hook(), 0)
            self.assertEqual(list(Path(temp).iterdir()), [])

    def test_unknown_recording_permission_fails_closed_without_reading_payload(self):
        from agent_audit.service import hook
        with tempfile.TemporaryDirectory() as temp, \
             patch.dict(os.environ, {"AGENT_AUDIT_STATE": temp, "AGENT_AUDIT_BACKEND": "protected"}), \
             patch("agent_audit.native.NativeClient.request", side_effect=OSError("helper unavailable")), \
             patch("agent_audit.service.sys.stdin") as source:
            self.assertEqual(hook(), 1)
            source.buffer.read.assert_not_called()
            self.assertFalse((Path(temp) / "spool").exists())
            self.assertIn("payload not saved", (Path(temp) / "health-error.json").read_text())

    @unittest.skipUnless(os.environ.get("RATTRAP_INTEROP_DIR"), "requires exported real Swift fixture")
    def test_real_swift_produced_log_verifies_in_python(self):
        root = Path(os.environ["RATTRAP_INTEROP_DIR"])
        _, records = read_verified(root, root / "checkpoint.json")
        self.assertEqual(records[-1]["body"]["data"]["unicode"], "雪 / café")
        self.assertEqual(records[-1]["body"]["data"]["float"], 1)
        self.assertFalse((root / "signing.key").exists())
