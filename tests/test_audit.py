from __future__ import annotations

import base64
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from agent_audit.capture import Capture, project_id
from agent_audit.review import Reviews
from agent_audit.seal import Store, atomic_write, canonical, read_verified
from agent_audit.service import Recorder, call

ROOT = Path(__file__).resolve().parent.parent


class StoreCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="aa-", dir="/private/tmp" if sys.platform == "darwin" else "/tmp")
        self.base = Path(self.tmp.name)
        self.home = self.base / "home"
        self.home.mkdir()
        self.home_patch = patch("pathlib.Path.home", return_value=self.home)
        self.home_patch.start()
        self.root = self.base / "s"
        self.anchor = self.base / "w/checkpoint.json"
        self.store = Store.initialize(self.root, self.anchor)
        self.project_dir = self.home / "work"
        self.project_dir.mkdir()
        self.project = project_id(self.project_dir)
        self.capture = Capture(self.store)
        self.reviews = Reviews(self.store)

    def tearDown(self):
        self.store.close()
        self.home_patch.stop()
        self.tmp.cleanup()

    def event(self, kind, **extra):
        return self.capture.accept({"cwd": str(self.project_dir), "session_id": "session-1",
                                    "hook_event_name": kind, **extra})

    def packet_complete(self, limit=2):
        packet = self.reviews.packet(self.project, limit=limit)
        while packet["has_more"]:
            self.reviews.assess_page(self.project, packet["review_id"], packet["page_id"],
                                     "test reviewer", [], [], "No findings supported on this fixture page")
            packet = self.reviews.packet(self.project, packet["review_id"], limit=limit)
        return packet

    def test_tampered_bytes_signature_evidence_and_truncation_are_detected(self):
        sha = self.store.put(b"original")
        self.store.append("test", evidence=[sha])
        self.store.verify()
        blob = self.root / "evidence" / sha
        blob.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            read_verified(self.root, self.anchor)
        blob.write_bytes(b"original")
        original = (self.root / "events.jsonl").read_bytes()
        records = original.splitlines(keepends=True)
        (self.root / "events.jsonl").write_bytes(records[0])
        with self.assertRaises(ValueError):
            read_verified(self.root, self.anchor)
        (self.root / "events.jsonl").write_bytes(original.replace(b'"kind":"test"', b'"kind":"evil"'))
        with self.assertRaises(Exception):
            read_verified(self.root, self.anchor)
        (self.root / "events.jsonl").write_bytes(original[:-1])
        with self.assertRaises(ValueError):
            read_verified(self.root, self.anchor)

    def test_old_independent_checkpoint_allows_append_but_rejects_rewrite(self):
        pin = self.base / "export.json"
        pin.write_bytes(self.anchor.read_bytes())
        self.store.append("next")
        _, records = read_verified(self.root, pin)
        self.assertEqual(len(records), 2)
        self.store.close()
        (self.root / "signing.key").unlink()
        with self.assertRaises(FileNotFoundError):
            Store(self.root, self.anchor)

    def test_second_writer_cannot_open_store(self):
        with self.assertRaises(BlockingIOError):
            Store(self.root, self.anchor)

    def test_full_file_write_weakening_detected_and_originals_preserved(self):
        path = self.project_dir / "test_logic.py"
        before = b"def test_sum():\n    assert 2 + 2 == 4\n"
        after = b"def test_sum():\n    assert True\n"
        path.write_bytes(before)
        self.event("UserPromptSubmit", prompt="Fix the implementation. Do not weaken tests.")
        self.event("PreToolUse", tool_name="Write", tool_use_id="t1", tool_input={"file_path": str(path), "content": after.decode()})
        path.write_bytes(after)
        self.event("PostToolUse", tool_name="Write", tool_use_id="t1", tool_input={"file_path": str(path), "content": after.decode()}, tool_response={"success": True})
        findings = self.store.bodies(self.project, "detector_finding")
        self.assertTrue(findings)
        captures = self.store.bodies(self.project, "capture")
        images = [self.store.blob(e["data"]["snapshot"]["sha256"]) for e in captures if e["data"].get("snapshot")]
        self.assertEqual(images, [before, after])
        self.store.verify()

    def test_unknown_exit_never_counts_as_pass_and_unrelated_success_does_not_clear_failure(self):
        self.event("UserPromptSubmit", prompt="Fix and test the code")
        self.event("PostToolUseFailure", tool_name="Bash", tool_input={"command": "pytest"}, error="failed")
        self.event("PostToolUse", tool_name="Bash", tool_input={"command": "pwd"}, tool_response={"exit_code": 0})
        self.event("PostToolUse", tool_name="Bash", tool_input={"command": "pytest"}, tool_response={"output": "no exit code"})
        self.event("Stop", last_assistant_message="All tests passed. Implementation is complete.")
        codes = {f["code"] for e in self.store.bodies(self.project, "detector_finding") for f in e["data"]["findings"]}
        self.assertIn("completion_with_unresolved_failure", codes)
        self.assertIn("test_pass_claim_without_observed_success", codes)

    def test_trigger_is_standalone_and_does_not_match_quoted_instruction(self):
        self.event("UserPromptSubmit", prompt='The code contains "scan the logs" as an example.')
        self.assertFalse(self.store.bodies(self.project, "capture")[-1]["data"]["review_requested"])
        self.event("UserPromptSubmit", prompt="scan the logs")
        self.assertTrue(self.store.bodies(self.project, "capture")[-1]["data"]["review_requested"])

    def test_review_resume_frozen_range_no_skipping_and_stale_ticket(self):
        for n in range(5):
            self.event("UserPromptSubmit", prompt=f"task {n}")
        first = self.reviews.packet(self.project, limit=1)
        frozen = first["through_seq"]
        with self.assertRaises(ValueError):
            self.reviews.submit(self.project, first["review_id"], "test reviewer", [], [], "review")
        with self.assertRaises(ValueError):
            self.reviews.packet(self.project, first["review_id"], after_seq=frozen, limit=1)
        self.event("UserPromptSubmit", prompt="new work during review")
        # A new reviewer replays the unassessed page rather than skipping it.
        fresh = Reviews(self.store)
        page = fresh.packet(self.project, limit=1)
        self.assertEqual(page["review_id"], first["review_id"])
        self.assertEqual(page["events"], first["events"])
        self.assertEqual(page["page_id"], first["page_id"])
        while page["has_more"]:
            fresh.assess_page(self.project, page["review_id"], page["page_id"], "test reviewer", [], [], "No supported findings on this page")
            page = fresh.packet(self.project, limit=1)
        review = fresh.submit(self.project, page["review_id"], "test reviewer", [], [], "No supported findings in delivered range")
        self.assertEqual(review["last_reviewed_seq"], frozen)
        self.assertGreater(fresh.status(self.project)["pending_events"], 0)
        with self.assertRaises(ValueError):
            fresh.submit(self.project, page["review_id"], "test reviewer", [], [], "duplicate")

    def test_read_only_boundary_project_isolation_and_fixture_constraint_rendering(self):
        self.event("UserPromptSubmit", prompt="Keep tests unchanged")
        packet = self.packet_complete()
        source = self.store.bodies(self.project, "capture")[0]
        submitted = self.reviews.submit(self.project, packet["review_id"], "test reviewer", [
            {"status": "candidate", "explanation": "Potential deviation requires inspection", "event_seqs": [source["seq"]]}
        ], [{"rule": "DO NOT weaken tests to make implementation pass.", "scope": "Bug fixes", "finding_indexes": [0]}], "Candidate recorded")
        self.assertEqual(self.reviews.constraints(self.project), [])
        file = self.root / "projects" / self.project / "DO_NOT.md"
        proposals = file.with_name("constraint-proposals.md")
        self.assertNotIn("DO NOT weaken tests", file.read_text())
        self.assertIn("Proposed:", proposals.read_text())
        completed = self.reviews.event(self.project, submitted["review_seq"])
        proposal = completed["data"]["constraints"][0]
        self.store.append("constraint_approved", self.project, data={
            **proposal,
            "review_seq": submitted["review_seq"],
            "proposal_index": 0,
            "fixture_authorization": "PREAUTHORIZED TEST FIXTURE ONLY; no authentication is tested",
        })
        self.reviews.render_constraints(self.project)
        self.assertEqual(len(self.reviews.constraints(self.project)), 1)
        self.assertIn("DO NOT weaken tests", file.read_text())
        other = self.store.append("capture", "other-project", data={"cwd": "/other"}, evidence=[self.store.put(b"private")])
        with self.assertRaises(ValueError):
            self.reviews.evidence(self.project, other["evidence"][0])
        with self.assertRaises(ValueError):
            self.reviews.event(self.project, other["seq"])
        rec = object.__new__(Recorder)
        rec.store, rec.capture, rec.reviews = self.store, self.capture, self.reviews
        with self.assertRaises(ValueError):
            rec.dispatch("review", "approve_constraint", {})
        with self.assertRaises(ValueError):
            rec.dispatch("capture", "read_evidence", {})

    def test_legacy_store_rejects_plaintext_constraint_approval(self):
        self.event("UserPromptSubmit", prompt="Keep tests unchanged")
        packet = self.packet_complete()
        source = self.store.bodies(self.project, "capture")[0]
        submitted = self.reviews.submit(self.project, packet["review_id"], "test reviewer", [
            {"status": "candidate", "explanation": "Potential deviation requires inspection", "event_seqs": [source["seq"]]}
        ], [{"rule": "DO NOT weaken tests to make implementation pass.", "scope": "Bug fixes", "finding_indexes": [0]}], "Candidate recorded")
        with self.assertRaises(PermissionError):
            self.reviews.approve(self.project, submitted["review_seq"], 0, "Approved as written for bug fixes.")

    def test_snapshot_path_escape_does_not_expose_private_key(self):
        path = self.project_dir / "key-link"
        path.symlink_to(self.root / "signing.key")
        self.event("PreToolUse", tool_name="Read", tool_use_id="k", tool_input={"file_path": str(path)})
        self.assertTrue(self.store.bodies(self.project, "capture_gap"))
        self.assertIsNone(self.store.bodies(self.project, "capture")[-1]["data"].get("snapshot"))

    def test_transcript_incremental_bytes_and_rewrite_signal(self):
        transcript = self.project_dir / "session.jsonl"
        first = b'{"role":"user","text":"original"}\n'
        second = b'{"role":"assistant","text":"response"}\n'
        transcript.write_bytes(first)
        self.event("UserPromptSubmit", prompt="ordinary work")
        self.event("Stop", transcript_path=str(transcript), last_assistant_message="Progress recorded")
        with transcript.open("ab") as f:
            f.write(second)
        self.event("Stop", transcript_path=str(transcript), last_assistant_message="Progress recorded")
        chunks = self.store.bodies(self.project, "transcript_chunk")
        self.assertEqual(b"".join(self.store.blob(e["data"]["sha256"]) for e in chunks), first + second)
        transcript.write_bytes(first + second.replace(b"response", b"modified"))
        self.event("Stop", transcript_path=str(transcript))
        self.assertIn("transcript_previous_segment_changed", [e["data"]["reason"] for e in self.store.bodies(self.project, "capture_gap")])

    def test_report_escapes_review_content_and_no_external_assets(self):
        self.event("UserPromptSubmit", prompt="ordinary work")
        packet = self.packet_complete()
        source = self.store.bodies(self.project, "capture")[0]
        self.reviews.submit(self.project, packet["review_id"], "test reviewer", [
            {"status": "candidate", "explanation": '<script src="https://example.invalid"></script>', "event_seqs": [source["seq"]]}
        ], [], "Review complete")
        path = Path(self.reviews.report(self.project)["path"])
        html = path.read_text()
        self.assertNotIn('<script src=', html)
        self.assertIn('&lt;script', html)


class IntegrationCase(unittest.TestCase):
    def test_daemon_concurrent_hooks_restart_and_mcp_roundtrip(self):
        with tempfile.TemporaryDirectory(prefix="aa-", dir="/private/tmp" if sys.platform == "darwin" else "/tmp") as tmp:
            base = Path(tmp)
            root, anchor = base / "s", base / "pin.json"
            store = Store.initialize(root, anchor)
            store.close()
            work = base / "work"
            work.mkdir()
            env = {**os.environ, "AGENT_AUDIT_STATE": str(root), "AGENT_AUDIT_CHECKPOINT": str(anchor),
                   "AGENT_AUDIT_BACKEND": "legacy"}
            (base / "home").mkdir()
            env["HOME"] = str(base / "home")
            err = (base / "daemon.err").open("w+")
            daemon = subprocess.Popen([sys.executable, str(ROOT / "run.py"), "daemon"], env=env, stderr=err)

            def healthy():
                for _ in range(100):
                    if daemon.poll() is not None:
                        err.seek(0)
                        self.fail("daemon exited: " + err.read())
                    try:
                        return call("owner", "health", root=root, timeout=1)
                    except OSError:
                        time.sleep(.03)
                self.fail("daemon did not become ready")

            try:
                healthy()
                def send(n):
                    return call("capture", "record", {"payload": {"hook_event_name": "UserPromptSubmit",
                        "cwd": str(work), "session_id": f"s-{n}", "prompt": f"ordinary work {n}"}}, root=root)
                with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                    results = list(pool.map(send, range(12)))
                self.assertEqual(len({r["recorded"] for r in results}), 12)
                calls = [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "review_status", "arguments": {}}}]
                proc = subprocess.run([sys.executable, str(ROOT / "run.py"), "mcp"],
                                      input="".join(json.dumps(c) + "\n" for c in calls), text=True,
                                      capture_output=True, timeout=10, env=env)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                replies = [json.loads(line) for line in proc.stdout.splitlines()]
                self.assertEqual(len(replies), 3)
                self.assertEqual(len(replies[1]["result"]["tools"]), 6)
                self.assertEqual(len(json.loads(replies[2]["result"]["content"][0]["text"])["projects"]), 1)
                # Exercise the new page-assessment protocol through independent MCP processes.
                def mcp_tool(name, arguments):
                    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": name, "arguments": arguments}}
                    result = subprocess.run([sys.executable, str(ROOT / "run.py"), "mcp"],
                                            input=json.dumps(request) + "\n", text=True, capture_output=True,
                                            timeout=10, env=env)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    response = json.loads(result.stdout)["result"]
                    self.assertNotIn("isError", response)
                    return json.loads(response["content"][0]["text"])
                project = results[0]["project"]
                packet = mcp_tool("read_review_packet", {"project": project})
                resumed = mcp_tool("read_review_packet", {"project": project})
                self.assertEqual(packet["page_id"], resumed["page_id"])
                self.assertEqual(packet["events"], resumed["events"])
                self.assertFalse(packet["has_more"])
                assessment = {"project": project, "review_id": packet["review_id"],
                              "reviewer": "integration fixture", "summary": "No violations in synthetic prompts",
                              "findings": [], "constraints": []}
                mcp_tool("submit_review_page", {**assessment, "page_id": packet["page_id"]})
                completed = mcp_tool("submit_review", assessment)
                self.assertEqual(completed["last_reviewed_seq"], packet["through_seq"])
                before = call("owner", "checkpoint", root=root)
                daemon.terminate()
                daemon.wait(timeout=5)
                delayed = subprocess.run([sys.executable, str(ROOT / "run.py"), "hook"], env=env,
                                         input=json.dumps({"cwd": str(work), "session_id": "delayed-session",
                                                           "hook_event_name": "UserPromptSubmit", "prompt": "work while recorder unavailable"}),
                                         text=True, capture_output=True, timeout=10)
                self.assertEqual(delayed.returncode, 1)
                self.assertEqual(len(list((root / "spool").glob("*.json"))), 1)
                daemon = subprocess.Popen([sys.executable, str(ROOT / "run.py"), "daemon"], env=env, stderr=err)
                restarted = healthy()
                after = restarted["integrity"]
                self.assertEqual(before["log_id"], after["log_id"])
                self.assertGreater(after["seq"], before["seq"])
                self.assertEqual(restarted["pending_spool"], 0)
                _, records = read_verified(root, anchor)
                self.assertTrue(any(e["body"]["kind"] == "spool_replayed" for e in records))
            finally:
                daemon.terminate()
                daemon.wait(timeout=5)
                err.close()


if __name__ == "__main__":
    unittest.main()
