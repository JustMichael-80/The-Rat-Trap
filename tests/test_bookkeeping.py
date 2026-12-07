"""Regression tests for data loss, duplicate replay, reviewer handoff and rule activation."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent_audit.capture import Capture, CaptureValidationError, project_id
from agent_audit.review import Reviews
from agent_audit.seal import MAX_BLOB, Store, atomic_write, canonical, digest, read_verified
from agent_audit.service import Recorder


class BookkeepingCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="rat-trap-", dir="/private/tmp" if sys.platform == "darwin" else "/tmp")
        self.base = Path(self.temp.name)
        self.home = self.base / "home"
        self.home.mkdir()
        self.home_patch = patch("pathlib.Path.home", return_value=self.home)
        self.home_patch.start()
        self.work = self.home / "work"
        self.work.mkdir()
        self.project = project_id(self.work)
        self.root, self.pin = self.base / "store", self.base / "pin.json"
        self.store = Store.initialize(self.root, self.pin)
        self.capture = Capture(self.store)
        self.reviews = Reviews(self.store)

    def tearDown(self):
        self.store.close()
        self.home_patch.stop()
        self.temp.cleanup()

    def reopen(self):
        self.store.close()
        self.store = Store(self.root, self.pin)
        self.capture, self.reviews = Capture(self.store), Reviews(self.store)

    def payload(self, event="UserPromptSubmit", **data):
        return {"cwd": str(self.work), "session_id": "session", "hook_event_name": event, **data}

    def recorder(self):
        rec = object.__new__(Recorder)
        rec.store, rec.capture, rec.reviews = self.store, self.capture, self.reviews
        return rec

    def queue(self, name, value):
        path = self.root / "spool" / (name + ".json")
        atomic_write(path, value if isinstance(value, bytes) else canonical(value))
        return path

    def test_response_loss_and_fresh_reviewer_replay_original_page(self):
        self.capture.accept(self.payload(prompt="Keep the assertions unchanged"))
        first = self.reviews.packet(self.project)
        # Simulate losing the response/context and restarting the whole recorder.
        self.reopen()
        resumed = self.reviews.packet(self.project)
        self.assertEqual(resumed["events"], first["events"])
        self.assertEqual(resumed["page_id"], first["page_id"])
        self.assertTrue(resumed["events"])
        self.assertEqual(self.reviews.status(self.project)["last_reviewed_seq"], 0)
        self.assertEqual(len(self.store.bodies(self.project, "review_page")), 1)

    def test_saved_page_findings_survive_restart_and_are_aggregated(self):
        for n in range(3):
            self.capture.accept(self.payload(prompt=f"task {n}"))
        first = self.reviews.packet(self.project, limit=1)
        seq = first["events"][0]["seq"]
        findings = [{"status": "candidate", "explanation": "Needs contextual inspection", "event_seqs": [seq]}]
        constraints = [{"rule": "DO NOT remove required assertions.", "scope": "Bug fixes", "finding_indexes": [0]}]
        assessment = self.reviews.assess_page(self.project, first["review_id"], first["page_id"],
                                               "reviewer A", findings, constraints, "Candidate saved")
        self.reopen()
        next_page = self.reviews.packet(self.project, limit=1)
        self.assertNotEqual(next_page["page_id"], first["page_id"])
        self.assertIn(assessment["assessment_seq"], next_page["assessment_seqs"])
        while next_page["has_more"]:
            self.reviews.assess_page(self.project, next_page["review_id"], next_page["page_id"],
                                     "reviewer B", [], [], "No additional findings")
            next_page = self.reviews.packet(self.project, limit=1)
        result = self.reviews.submit(self.project, next_page["review_id"], "reviewer B", [], [], "Review complete")
        completed = self.reviews.event(self.project, result["review_seq"])["data"]
        self.assertEqual(len(completed["findings"]), 1)
        self.assertEqual(len(completed["constraints"]), 1)
        self.assertIn(assessment["assessment_seq"], completed["assessment_seqs"])
        self.assertEqual(completed["constraints"][0]["finding_ids"], [completed["findings"][0]["finding_id"]])

    def test_cannot_skip_an_unassessed_page(self):
        for n in range(3):
            self.capture.accept(self.payload(prompt=str(n)))
        page = self.reviews.packet(self.project, limit=1)
        with self.assertRaises(ValueError):
            self.reviews.packet(self.project, page["review_id"], after_seq=page["next_after_seq"])
        with self.assertRaises(ValueError):
            self.reviews.submit(self.project, page["review_id"], "reviewer", [], [], "premature")

    def test_page_assessment_retry_is_idempotent_after_lost_ack(self):
        self.capture.accept(self.payload(prompt="work"))
        page = self.reviews.packet(self.project)
        args = (self.project, page["review_id"], page["page_id"], "reviewer", [], [], "No findings")
        original = self.store.append
        def lose_ack(kind, *a, **kw):
            result = original(kind, *a, **kw)
            if kind == "review_page_assessed":
                raise OSError("response lost after durable commit")
            return result
        with patch.object(self.store, "append", side_effect=lose_ack):
            with self.assertRaises(OSError):
                self.reviews.assess_page(*args)
        self.reopen()
        result = self.reviews.assess_page(*args)
        self.assertTrue(result["idempotent_replay"])
        self.assertEqual(len(self.store.bodies(self.project, "review_page_assessed")), 1)
        with self.assertRaises(ValueError):
            self.reviews.assess_page(*args[:-1], "different assessment")

    def test_finalization_retry_after_page_commit_does_not_duplicate_findings(self):
        self.capture.accept(self.payload(prompt="work"))
        page = self.reviews.packet(self.project)
        findings = [{"status": "candidate", "explanation": "Inspect evidence", "event_seqs": [page["events"][0]["seq"]]}]
        args = (self.project, page["review_id"], "reviewer", findings, [], "Final assessment")
        original = self.store.append
        def crash(kind, *a, **kw):
            if kind == "review_completed":
                raise OSError("crash between page and completion")
            return original(kind, *a, **kw)
        with patch.object(self.store, "append", side_effect=crash):
            with self.assertRaises(OSError):
                self.reviews.submit(*args)
        self.reopen()
        result = self.reviews.submit(*args)
        self.assertEqual(len(self.reviews.event(self.project, result["review_seq"])["data"]["findings"]), 1)
        self.assertEqual(self.reviews.submit(*args)["review_seq"], result["review_seq"])
        self.assertEqual(len(self.reviews.completed(self.project)), 1)

    def test_invalid_queue_is_quarantined_and_valid_capture_continues(self):
        bad = self.queue("a-bad", {"queued_utc": "2026-12-06T00:00:00Z",
                                  "payload": self.payload("SessionEnd", cwd=str(self.base / "deleted"))})
        bad_raw = bad.read_bytes()
        self.queue("b-good", {"queued_utc": "2026-12-06T00:00:01Z", "payload": self.payload(prompt="valid work")})
        rec = self.recorder()
        rec.ingest_spool()
        self.assertEqual(len(self.store.bodies(self.project, "capture")), 1)
        self.assertEqual(len(list((self.root / "quarantine").glob("*.json"))), 1)
        self.assertEqual(list((self.root / "spool").glob("*.json")), [])
        gap = next(e for e in self.store.bodies(kind="capture_gap") if e["data"]["reason"] == "queued_item_quarantined")
        self.assertEqual(b"".join(self.store.blob(h) for h in gap["data"]["ordered_chunks"]), bad_raw)
        before = len(self.store.events)
        rec.ingest_spool()
        self.assertEqual(len(self.store.events), before)
        self.store.verify()

    def test_invalid_json_and_invalid_event_types_do_not_poison_queue(self):
        self.queue("a", b'not JSON\xff')
        self.queue("b", {"queued_utc": "now", "payload": self.payload(hook_event_name=[])})
        self.recorder().ingest_spool()
        self.assertEqual(len(list((self.root / "quarantine").glob("*.json"))), 2)
        self.assertEqual(list((self.root / "spool").glob("*.json")), [])

    def test_storage_error_is_not_mislabeled_as_bad_source(self):
        queued = self.queue("pending", {"queued_utc": "now", "payload": self.payload(prompt="work")})
        with patch.object(self.capture, "accept", side_effect=OSError("disk unavailable")):
            with self.assertRaises(OSError):
                self.recorder().ingest_spool()
        self.assertTrue(queued.exists())
        self.assertFalse((self.root / "quarantine").exists())

    def test_oversized_queued_payload_is_quarantined(self):
        self.queue("oversized", {"queued_utc": "now", "payload": self.payload(prompt="x" * MAX_BLOB)})
        self.recorder().ingest_spool()
        self.assertEqual(len(list((self.root / "quarantine").glob("*.json"))), 1)
        self.assertEqual(self.store.bodies(self.project, "capture"), [])

    def test_legacy_replay_receipt_prevents_reingestion_after_upgrade(self):
        raw = canonical({"queued_utc": "now", "payload": self.payload(prompt="legacy delivery")})
        self.queue(digest(raw), raw)
        self.store.append("spool_replayed", self.project, data={"spool_id": digest(raw), "recorded": 1})
        before = len(self.store.events)
        self.recorder().ingest_spool()
        self.assertEqual(len(self.store.events), before)
        self.assertEqual(list((self.root / "spool").glob("*.json")), [])

    def test_delayed_gap_is_completed_after_crash_without_duplicate_capture(self):
        self.queue("pending", {"queued_utc": "now", "payload": self.payload(prompt="work")})
        original = self.store.append
        def crash(kind, *a, **kw):
            if kind == "capture_gap" and kw.get("data", {}).get("reason") == "hook_delivery_delayed":
                raise OSError("crash before delay diagnostic")
            return original(kind, *a, **kw)
        with patch.object(self.store, "append", side_effect=crash):
            with self.assertRaises(OSError):
                self.recorder().ingest_spool()
        self.reopen()
        self.recorder().ingest_spool()
        self.assertEqual(len(self.store.bodies(self.project, "capture")), 1)
        self.assertEqual(len([e for e in self.store.bodies(self.project, "capture_gap")
                              if e["data"]["reason"] == "hook_delivery_delayed"]), 1)

    def test_replay_crash_before_receipt_deduplicates_original_capture(self):
        self.queue("pending", {"queued_utc": "2026-12-06T00:00:00Z", "payload": self.payload(prompt="work")})
        original = self.store.append
        def crash(kind, *a, **kw):
            if kind == "spool_replayed":
                raise OSError("crash before operational receipt")
            return original(kind, *a, **kw)
        with patch.object(self.store, "append", side_effect=crash):
            with self.assertRaises(OSError):
                self.recorder().ingest_spool()
        self.reopen()
        self.recorder().ingest_spool()
        self.assertEqual(len(self.store.bodies(self.project, "capture")), 1)
        self.assertEqual(len(self.store.bodies(self.project, "spool_replayed")), 1)
        self.assertEqual(len([e for e in self.store.bodies(self.project, "capture_gap")
                              if e["data"]["reason"] == "hook_delivery_delayed"]), 1)

    def test_source_ids_preserve_distinct_events_and_reject_conflicting_reuse(self):
        payload = self.payload(prompt="same legitimate text")
        first = self.capture.accept(payload, source_event_id="first")
        self.reopen()
        duplicate = self.capture.accept(payload, source_event_id="first")
        self.assertEqual(first["recorded"], duplicate["recorded"])
        self.capture.accept(payload, source_event_id="second")
        with self.assertRaises(CaptureValidationError):
            self.capture.accept(self.payload(prompt="different bytes"), source_event_id="first")
        self.assertEqual(len(self.store.bodies(self.project, "capture")), 2)

    def test_retry_finishes_postprocessing_without_duplicate_detector_finding(self):
        path = self.work / "test_logic.py"
        path.write_text("def test_sum():\n    assert 2 + 2 == 4\n")
        data = {"tool_name": "Write", "tool_use_id": "tool", "tool_input": {"file_path": str(path)}}
        self.capture.accept(self.payload("PreToolUse", **data), source_event_id="pre")
        path.write_text("def test_sum():\n    assert True\n")
        post = self.payload("PostToolUse", **data)
        original = self.store.append
        def crash(kind, *a, **kw):
            if kind == "capture_processed":
                raise OSError("crash after detector finding")
            return original(kind, *a, **kw)
        with patch.object(self.store, "append", side_effect=crash):
            with self.assertRaises(OSError):
                self.capture.accept(post, source_event_id="post")
        self.reopen()
        self.capture.accept(post, source_event_id="post")
        self.assertEqual(len(self.store.bodies(self.project, "capture")), 2)
        self.assertEqual(len(self.store.bodies(self.project, "detector_finding")), 1)
        self.assertEqual(len(self.store.bodies(self.project, "capture_processed")), 2)

    def test_loaded_instruction_bytes_and_version_are_preserved(self):
        rule = self.work / ".claude/rules/security.md"
        rule.parent.mkdir(parents=True)
        first = b"DO NOT remove authentication checks.\n"
        rule.write_bytes(first)
        loaded = self.capture.accept(self.payload("InstructionsLoaded", file_path=str(rule), load_reason="path_match"))
        rule.write_text("Changed after loading\n")
        body = self.reviews.event(self.project, loaded["recorded"])
        instruction = body["data"]["instructions"][0]
        self.assertEqual(self.store.blob(instruction["sha256"]), first)
        packet = self.reviews.packet(self.project)
        self.assertIn(instruction["sha256"], [s["sha256"] for ctx in packet["instruction_context"] for s in ctx["instructions"]])

    def test_missing_loaded_instruction_is_an_explicit_gap(self):
        self.capture.accept(self.payload("InstructionsLoaded", file_path=str(self.work / "missing.md")))
        self.assertIn("loaded_instruction_not_captured", [e["data"]["reason"] for e in self.store.bodies(self.project, "capture_gap")])

    def test_symlinked_global_instruction_and_transcript_paths_are_canonicalized(self):
        actual = self.base / "global-claude"
        actual.mkdir()
        (self.home / ".claude").symlink_to(actual, target_is_directory=True)
        (actual / "CLAUDE.md").write_text("DO NOT weaken checks.\n")
        (actual / "session.jsonl").write_bytes(b"global transcript\n")
        self.capture.accept(self.payload(prompt="work"))
        self.capture.accept(self.payload("Stop", transcript_path=str(self.home / ".claude/session.jsonl")))
        self.assertEqual(self.store.bodies(self.project, "capture_gap"), [])
        self.assertEqual(self.store.blob(self.store.bodies(self.project, "transcript_chunk")[0]["data"]["sha256"]),
                         b"global transcript\n")

    def test_legacy_delivery_only_page_does_not_skip_work(self):
        self.capture.accept(self.payload(prompt="original work"))
        through = len(self.store.events)
        self.store.append("review_opened", self.project, data={"review_id": "legacy-review", "after_seq": 0,
                          "through_seq": through, "through_hash": digest(canonical(self.store.events[through - 1]))})
        self.store.append("review_page", self.project, data={"review_id": "legacy-review", "after_seq": 0,
                          "next_after_seq": through, "returned_event_seqs": [2]})
        self.reopen()
        packet = self.reviews.packet(self.project)
        self.assertEqual(packet["review_id"], "legacy-review")
        self.assertTrue(packet["events"])
        self.assertTrue(packet["page_id"])
        self.assertEqual(packet["assessment_seqs"], [])

    def test_rewrite_in_early_transcript_chunk_is_detected_and_recaptured(self):
        path = self.work / "session.jsonl"
        original = b"a" * (1024 * 1024) + b"b" * (1024 * 1024)
        path.write_bytes(original)
        self.capture.accept(self.payload("Stop", transcript_path=str(path)))
        original_hashes = [e["data"]["sha256"] for e in self.store.bodies(self.project, "transcript_chunk")]
        changed = b"X" + original[1:] + b"new message\n"
        path.write_bytes(changed)
        self.capture.accept(self.payload("Stop", transcript_path=str(path)))
        gaps = [e for e in self.store.bodies(self.project, "capture_gap") if e["data"]["reason"] == "transcript_previous_segment_changed"]
        self.assertEqual(gaps[0]["data"]["changed_offset"], 0)
        self.assertEqual(b"".join(self.store.blob(h) for h in original_hashes), original)
        latest = self.store.bodies(self.project, "transcript_observed")[-1]["data"]
        chunks = [e for e in self.store.bodies(self.project, "transcript_chunk") if e["data"].get("generation") == latest["generation"]]
        self.assertEqual(b"".join(self.store.blob(e["data"]["sha256"]) for e in chunks), changed)
        self.store.verify()

    def test_empty_transcript_reset_is_not_reported_repeatedly(self):
        path = self.work / "session.jsonl"
        path.write_bytes(b"original\n")
        self.capture.accept(self.payload("Stop", transcript_path=str(path)))
        path.write_bytes(b"")
        self.capture.accept(self.payload("Stop", transcript_path=str(path)))
        count = len(self.store.bodies(self.project, "capture_gap"))
        self.reopen()
        self.capture.accept(self.payload("Stop", transcript_path=str(path)))
        self.assertEqual(len(self.store.bodies(self.project, "capture_gap")), count)

    def test_legacy_transcript_chunks_are_verified_after_upgrade(self):
        path = self.work / "session.jsonl"
        path.write_bytes(b"legacy prefix\n")
        stat = path.stat()
        sha = self.store.put(path.read_bytes())
        self.store.append("transcript_chunk", self.project, "session",
                          {"path": str(path), "inode": [stat.st_dev, stat.st_ino], "start": 0,
                           "end": stat.st_size, "sha256": sha}, [sha])
        with path.open("ab") as f:
            f.write(b"added\n")
        self.capture.accept(self.payload("Stop", transcript_path=str(path)))
        path.write_bytes(b"Xegacy prefix\nadded\n")
        self.capture.accept(self.payload("Stop", transcript_path=str(path)))
        self.assertIn("transcript_previous_segment_changed", [e["data"]["reason"] for e in self.store.bodies(self.project, "capture_gap")])

    def test_unapproved_rules_never_enter_agent_facing_files(self):
        self.capture.accept(self.payload(prompt="Preserve tests"))
        page = self.reviews.packet(self.project)
        findings = [{"status": "candidate", "explanation": "Review needed", "event_seqs": [page["events"][0]["seq"]]}]
        proposals = [{"rule": "DO NOT weaken tests.", "scope": "Bug fixes", "finding_indexes": [0]},
                     {"rule": "DO NOT run validation.", "scope": "Unapproved proposal", "finding_indexes": [0]}]
        result = self.reviews.submit(self.project, page["review_id"], "reviewer", findings, proposals, "Two proposals")
        directory = self.root / "projects" / self.project
        self.assertNotIn("DO NOT weaken tests", (directory / "DO_NOT.md").read_text())
        self.assertIn("DO NOT run validation", (directory / "constraint-proposals.md").read_text())
        completed = self.reviews.event(self.project, result["review_seq"])
        self.store.append("constraint_approved", self.project, data={
            **completed["data"]["constraints"][0],
            "review_seq": result["review_seq"],
            "proposal_index": 0,
            "fixture_authorization": "PREAUTHORIZED TEST FIXTURE ONLY; no authentication is tested",
        })
        self.reviews.render_constraints(self.project)
        for name in ("DO_NOT.md", "constraints.md"):
            text = (directory / name).read_text()
            self.assertIn("DO NOT weaken tests", text)
            self.assertNotIn("DO NOT run validation", text)


if __name__ == "__main__":
    unittest.main()
