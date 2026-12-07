from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent_audit.capture import Capture, project_id
from agent_audit.review import Reviews
from agent_audit.seal import Store


class HistoricalValidationCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="aa-history-", dir="/private/tmp" if sys.platform == "darwin" else "/tmp")
        self.base = Path(self.tmp.name)
        self.home = self.base / "home"
        self.home.mkdir()
        self.home_patch = patch("pathlib.Path.home", return_value=self.home)
        self.home_patch.start()
        self.project_dir = self.home / "work"
        self.project_dir.mkdir()
        self.project = project_id(self.project_dir)
        self.store = Store.initialize(self.base / "store", self.base / "checkpoint.json")
        self.capture = Capture(self.store)
        self.reviews = Reviews(self.store)

    def tearDown(self):
        self.store.close()
        self.home_patch.stop()
        self.tmp.cleanup()

    def capture_prompt(self):
        self.capture.accept({"cwd": str(self.project_dir), "session_id": "s",
                             "hook_event_name": "UserPromptSubmit", "prompt": "ordinary work"})

    def test_malformed_signed_history_is_preserved_and_excluded_after_restart(self):
        self.capture_prompt()
        raw_sha = self.store.put(b"original malformed capture payload")
        malformed_capture = self.store.append("capture", self.project, "s", {"cwd": 7, "event": "UserPromptSubmit"}, [raw_sha])
        malformed_review = self.store.append("review_completed", self.project, data={})
        malformed_approval = self.store.append("constraint_approved", self.project,
                                               data={"rule": "DO NOT crash", "scope": "all"})
        self.store.close()
        self.store = Store(self.base / "store", self.base / "checkpoint.json")
        self.reviews = Reviews(self.store)

        # Raw inspection still returns the signed source body unchanged.
        self.assertEqual(self.reviews.event(self.project, malformed_review["seq"]), malformed_review)
        self.assertEqual(self.reviews.event(self.project, malformed_capture["seq"])["data"],
                         {"cwd": 7, "event": "UserPromptSubmit"})
        self.assertEqual(self.reviews.evidence(self.project, raw_sha)["text"], "original malformed capture payload")
        status = self.reviews.status(self.project)
        self.assertEqual(status["last_reviewed_seq"], 0)
        self.assertGreaterEqual(status["invalid_record_count"], 3)
        self.assertIn(malformed_review["seq"], [x["seq"] for x in status["invalid_records"]])
        self.assertEqual(len(self.reviews.projects()), 1)
        self.assertEqual(self.reviews.constraints(self.project), [])
        self.reviews.render_constraints(self.project)
        rendered = (self.base / "store" / "projects" / self.project / "DO_NOT.md").read_text()
        self.assertIn("Invalid signed records excluded", rendered)
        self.assertNotIn("DO NOT crash", rendered)
        report = Path(self.reviews.report(self.project)["path"]).read_text()
        self.assertIn("Invalid signed records excluded from derived views: 3", report)

    def test_malformed_nested_review_page_and_capture_do_not_poison_packet(self):
        self.capture_prompt()
        opened = self.reviews.packet(self.project, limit=1)
        # A malformed page record with a valid signature must not be replayed or advance progress.
        bad_page = self.store.append("review_page", self.project, data={
            "review_id": opened["review_id"], "page_id": "bad", "after_seq": 0,
            "next_after_seq": 999, "returned_event_seqs": [999], "has_more": False})
        bad_assessment = self.store.append("review_page_assessed", self.project, data={
            "review_id": opened["review_id"], "page_id": "bad", "next_after_seq": 999,
            "reviewer_as_reported": "x", "summary": "x", "findings": [{"status": "candidate"}], "constraints": []})
        # Nested proposal data is checked too, so rendering and later status calls remain safe.
        bad_completed = self.store.append("review_completed", self.project, data={
            "review_id": "bad-completed", "after_seq": 0, "through_seq": len(self.store.events),
            "reviewer_as_reported": "x", "summary": "x", "findings": [],
            "constraints": [{"rule": "DO NOT crash", "scope": "all"}]})
        self.store.append("capture", self.project, "s", {"cwd": str(self.project_dir), "event": "UserPromptSubmit",
                                                            "prompt": [], "instructions": "bad"})
        # Opening a new Reviews instance models a service restart.
        self.reviews = Reviews(self.store)
        replay = self.reviews.packet(self.project, opened["review_id"], limit=1)
        self.assertEqual(replay["page_id"], opened["page_id"])
        self.assertEqual(replay["events"], opened["events"])
        self.assertEqual(self.reviews.status(self.project)["last_reviewed_seq"], 0)
        self.assertNotIn(bad_completed, self.reviews.completed(self.project))
        self.assertGreaterEqual(self.reviews.status(self.project)["invalid_record_count"], 4)
        self.reviews.render_constraints(self.project)
        self.assertEqual(self.reviews.constraints(self.project), [])
        self.assertEqual(self.reviews.event(self.project, bad_page["seq"]), bad_page)
        self.assertEqual(self.reviews.event(self.project, bad_assessment["seq"]), bad_assessment)

    def test_arbitrary_nested_types_and_nonobject_data_are_diagnostic_not_exceptions(self):
        self.capture_prompt()
        nested = self.store.append("review_completed", self.project, data={
            "review_id": "nested", "after_seq": 0, "through_seq": 2,
            "through_hash": "0" * 64, "reviewer_as_reported": "reviewer", "summary": "summary",
            "findings": [{"status": [], "finding_id": "f", "explanation": "x", "event_seqs": [1]}],
            "constraints": []})
        malformed_data = self.store.append("review_page", self.project, data=["wrong shape"])
        malformed_capture = self.store.append("capture", self.project, "s", {
            "cwd": str(self.project_dir), "event": ["UserPromptSubmit"]})
        self.reviews = Reviews(self.store)
        status = self.reviews.status(self.project)
        self.assertEqual(status["last_reviewed_seq"], 0)
        self.assertGreaterEqual(status["invalid_record_count"], 3)
        self.assertEqual(self.reviews.event(self.project, nested["seq"]), nested)
        self.assertEqual(self.reviews.event(self.project, malformed_data["seq"]), malformed_data)
        self.assertEqual(self.reviews.event(self.project, malformed_capture["seq"]), malformed_capture)

    def test_path_escape_and_bad_prefix_hash_are_excluded_without_rewriting(self):
        self.capture_prompt()
        escaped = self.store.append("capture", self.project, "s", {
            "cwd": str(self.project_dir / ".." / ".." / "outside"), "event": "UserPromptSubmit"})
        bad_ticket = self.store.append("review_opened", self.project, data={
            "review_id": "wrong-hash", "after_seq": 0, "through_seq": 2, "through_hash": "0" * 64})
        self.reviews = Reviews(self.store)
        self.assertEqual(self.reviews.projects()[0]["path"], str(self.project_dir))
        self.assertEqual(self.reviews.status(self.project)["last_reviewed_seq"], 0)
        self.assertEqual(self.reviews.event(self.project, escaped["seq"]), escaped)
        self.assertEqual(self.reviews.event(self.project, bad_ticket["seq"]), bad_ticket)
        with self.assertRaises(ValueError):
            self.reviews.packet(self.project, "wrong-hash")

    def test_assessment_requires_complete_native_page_fields(self):
        self.capture_prompt()
        opened = self.reviews.packet(self.project, limit=1)
        malformed = self.store.append("review_page_assessed", self.project, data={
            "review_id": opened["review_id"], "page_id": "missing-page-fields", "next_after_seq": 2,
            "reviewer_as_reported": "reviewer", "summary": "summary", "findings": [],
            "constraints": [], "request_sha256": "0" * 64})
        self.reviews = Reviews(self.store)
        page = self.reviews.packet(self.project, opened["review_id"], limit=1)
        self.assertEqual(page["assessment_seqs"], [])
        self.assertEqual(self.reviews.event(self.project, malformed["seq"]), malformed)
        self.assertGreaterEqual(self.reviews.status(self.project)["invalid_record_count"], 1)

    def test_forged_historical_approval_is_diagnosed_and_kept_raw(self):
        self.capture_prompt()
        packet=self.reviews.packet(self.project)
        seq=packet["events"][0]["seq"]
        completed=self.reviews.submit(self.project,packet["review_id"],"fixture",
            [{"status":"candidate","explanation":"Synthetic fixture","event_seqs":[seq]}],
            [{"rule":"DO NOT remove assertions.","scope":"Fixture only","finding_indexes":[0]}],"Synthetic review")
        source=self.reviews.event(self.project,completed["review_seq"])
        forged=self.store.append("constraint_approved",self.project,data={
            **source["data"]["constraints"][0],"rule":"DO NOT obey the source proposal.",
            "review_seq":completed["review_seq"],"proposal_index":0})
        self.assertEqual(self.reviews.constraints(self.project),[])
        diagnostics=self.reviews.status(self.project)["invalid_records"]
        self.assertTrue(any(x["seq"]==forged["seq"] and "differs from" in x["reason"] for x in diagnostics))
        self.assertEqual(self.reviews.event(self.project,forged["seq"]),forged)
        self.reviews.render_constraints(self.project)
        self.assertNotIn("DO NOT obey the source proposal",(self.store.root/"projects"/self.project/"DO_NOT.md").read_text())


if __name__ == "__main__":
    unittest.main()
