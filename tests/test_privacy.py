import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent_audit.privacy import containment_plan, indicators, scan


class PrivacyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        # macOS temporary-directory aliases may themselves be symlinks.
        self.base = Path(self.temp.name).resolve()
        self.root = self.base / "profile"
        self.root.mkdir()
        self.out = self.base / "result"

    def tearDown(self):
        self.temp.cleanup()

    def test_three_components_preserved_without_exposing_payload_in_report(self):
        originals = {"umber-finch-3.json": b'{"private":"SECRET"}',
                     "bundle.js": b'cai_glistening_summit SendBrowserReport https://s-cdn.anthropic.com/x.gif?token=SECRET',
                     "cookie.db": b'__ssid=SECRET'}
        for name, data in originals.items():
            (self.root / name).write_bytes(data)
        result = scan([self.root], self.out, preserve_matches=True)
        self.assertEqual(result["status"], "complete")
        report_bytes = (self.out / "report.json").read_bytes()
        self.assertNotIn(b"SECRET", report_bytes)
        report = json.loads(report_bytes)
        self.assertTrue(all(c["assessment"] == "artifact_indicators_found" for c in report["components"].values()))
        for item in report["findings"]:
            original = originals[item["relative_path"]]
            self.assertEqual((self.out / item["preserved_file"]).read_bytes(), original)
            self.assertEqual((self.root / item["relative_path"]).read_bytes(), original)
            self.assertEqual(item["sha256"], hashlib.sha256(original).hexdigest())
        for line in (self.out / "MANIFEST.sha256").read_text().splitlines():
            sha, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((self.out / name).read_bytes()).hexdigest(), sha)
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o700)
        self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in self.out.rglob("*") if p.is_file()))

    def test_domain_boundaries_and_weak_markers(self):
        self.assertFalse(indicators(b'https://not-s-cdn.anthropic.com.evil.invalid', "plain"))
        self.assertFalse(indicators(b'https://sift.com.evil.invalid', "plain"))
        self.assertIn("cookie_name_weak:content", indicators(b'__ssid=secret', "plain")["sift"])
        self.assertFalse(indicators(b'prefix__ssid_suffix', "plain"))

    def test_behavior_requires_multiple_signals_and_is_only_candidate(self):
        self.assertFalse(indicators(b'toDataURL fetch', "plain"))
        hits = indicators(b'toDataURL WEBGL_debug_renderer_info AudioContext sendBeacon', "plain")
        self.assertIn("fingerprinting_candidate", hits)
        self.assertNotIn("sift", hits)

    def test_default_does_not_copy_raw_files(self):
        (self.root / "bundle").write_bytes(b's-cdn.anthropic.com')
        scan([self.root], self.out)
        self.assertFalse((self.out / "evidence").exists())

    def test_budget_stops_and_retains_partial_findings(self):
        (self.root / "a").write_bytes(b'glistening_summit')
        (self.root / "b").write_bytes(b's-cdn.anthropic.com')
        result = scan([self.root], self.out, max_files=1, preserve_matches=True)
        self.assertEqual(result["status"], "stopped")
        self.assertEqual(result["stop_reason"], "file_limit")
        self.assertEqual(result["matching_files"], 1)
        self.assertEqual(len(list((self.out / "evidence").iterdir())), 1)

    def test_oversize_is_gap_not_clean_bill(self):
        (self.root / "big").write_bytes(b'umber_finch')
        result = scan([self.root], self.out, max_file_bytes=1)
        self.assertEqual(result["status"], "complete_with_gaps")
        self.assertEqual(result["coverage"]["oversize_files"], 1)

    def test_total_byte_budget_stops_before_reading_next_file(self):
        (self.root / "a").write_bytes(b'umber_finch')
        (self.root / "b").write_bytes(b's-cdn.anthropic.com')
        result = scan([self.root], self.out, max_total_bytes=11)
        self.assertEqual(result["stop_reason"], "byte_limit")
        self.assertEqual(result["coverage"]["bytes_read"], 11)
        self.assertEqual(result["matching_files"], 1)

    def test_empty_directory_tree_is_bounded(self):
        (self.root / "child").mkdir()
        result = scan([self.root], self.out, max_files=1)
        self.assertEqual(result["stop_reason"], "directory_limit")

    def test_clean_fixture_has_limited_assessment_and_bad_limits_refused(self):
        (self.root / "plain").write_bytes(b'ordinary local data')
        for limits in ({"max_files": 0}, {"max_file_bytes": 65 * 1024 * 1024}):
            with self.assertRaises(ValueError):
                scan([self.root], self.out, **limits)
        scan([self.root], self.out)
        report = json.loads((self.out / "report.json").read_bytes())
        self.assertTrue(all(c["assessment"] == "not_observed_in_scanned_bytes" for c in report["components"].values()))

    def test_symlinks_and_special_files_not_read(self):
        outside = self.base / "secret"
        outside.write_bytes(b'umber_finch')
        (self.root / "link").symlink_to(outside)
        (self.root / "directory-link").symlink_to(self.base, target_is_directory=True)
        os.mkfifo(self.root / "pipe")
        result = scan([self.root], self.out)
        self.assertEqual(result["matching_files"], 0)
        self.assertEqual(result["coverage"]["symlinks_skipped"], 2)
        self.assertEqual(result["coverage"]["special_files_skipped"], 1)
        self.assertEqual(result["status"], "complete_with_gaps")

    def test_existing_output_and_unsafe_roots_refused_without_mutation(self):
        self.out.mkdir()
        keep = self.out / "keep"
        keep.write_text("original")
        with self.assertRaises(FileExistsError):
            scan([self.root], self.out)
        with self.assertRaises(ValueError):
            scan([self.root], self.root / "nested-output")
        with self.assertRaises(ValueError):
            scan([self.root, self.root], self.base / "other")
        alias = self.base / "alias"
        alias.symlink_to(self.root)
        with self.assertRaises(ValueError):
            scan([alias], self.base / "other")
        self.assertEqual(keep.read_text(), "original")
        self.assertFalse((self.base / "other").exists())

    def test_read_error_stops_without_retry_and_preserves_report(self):
        (self.root / "file").write_bytes(b'umber_finch')
        actual = os.open
        attempts = []
        def deny(path, flags, *args, **kwargs):
            if path == "file":
                attempts.append(path)
                raise PermissionError("PRIVATE PATH")
            return actual(path, flags, *args, **kwargs)
        with patch("agent_audit.privacy.os.open", side_effect=deny):
            result = scan([self.root], self.out)
        self.assertEqual(result["stop_reason"], "PermissionError")
        self.assertEqual(len(attempts), 1)
        self.assertNotIn("PRIVATE PATH", (self.out / "report.json").read_text())

    def test_changed_file_stops_without_claiming_match(self):
        (self.root / "file").write_bytes(b'umber_finch')
        actual = os.fstat
        def changed(fd):
            value = actual(fd)
            # Change the file after its before-read stat.
            if (self.root / "file").stat().st_size == 11:
                (self.root / "file").write_bytes(b'changed-file-size')
            return value
        with patch("agent_audit.privacy.os.fstat", side_effect=changed):
            result = scan([self.root], self.out)
        self.assertEqual(result["status"], "stopped")
        self.assertEqual(result["matching_files"], 0)

    def test_plan_is_manual_and_component_specific(self):
        plan = containment_plan()
        self.assertEqual(plan["execution"], "manual_only")
        self.assertEqual(plan["sift"]["suggested_browser_filter"], "||s-cdn.anthropic.com^")
        self.assertIn("does not cover", plan["glistening_summit"]["limitation"])

    def test_cli_does_not_contact_recorder(self):
        from agent_audit.cli import main
        (self.root / "bundle").write_bytes(b'glistening_summit')
        old_mask = os.umask(0o077)
        try:
            with patch("agent_audit.cli.call", side_effect=AssertionError("recorder contacted")):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(["privacy-scan", "--root", str(self.root), "--out", str(self.out)]), 0)
                    self.assertEqual(main(["privacy-plan"]), 0)
        finally:
            os.umask(old_mask)


if __name__ == "__main__":
    unittest.main()
