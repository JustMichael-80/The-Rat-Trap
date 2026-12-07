"""Capture original hook payloads and evidence before running NERFAudit checks."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from .seal import MAX_BLOB, canonical, digest

# These modules are unchanged, MIT-licensed upstream source.
from .vendor.nerf_audit.guard import check_edit_guard, _RE_HARD_BYPASS_TOKEN, _RE_TEST_CMD
from .vendor.nerf_audit import covert_detectors as CD

CAPTURE_KINDS = {"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse",
                 "PostToolUseFailure", "Stop", "StopFailure", "SessionEnd", "SubagentStop",
                 "InstructionsLoaded"}


def project_id(cwd):
    return digest(os.fsencode(str(Path(cwd).expanduser().resolve())))[:24]


class Capture:
    def __init__(self, store):
        self.store = store
        self.vendor = json.loads((Path(__file__).parent / "vendor/manifest.json").read_text())

    def gap(self, project, session, reason, **details):
        return self.store.append("capture_gap", project, session, {"reason": reason, **details})

    def _file(self, path, cwd, project, session):
        path = Path(path)
        if not path.is_absolute():
            path = cwd / path
        path = path.resolve()
        if not path.is_relative_to(cwd) or path.is_relative_to(self.store.root) or path == self.store.anchor:
            self.gap(project, session, "snapshot_outside_project_or_private_store", path=str(path))
            return None
        if not path.exists():
            return {"path": str(path), "exists": False}
        if not path.is_file():
            self.gap(project, session, "not_a_regular_file", path=str(path))
            return None
        try:
            with path.open("rb") as f:
                data = f.read(MAX_BLOB + 1)
            if len(data) > MAX_BLOB:
                self.gap(project, session, "file_exceeds_capture_limit", path=str(path))
                return None
            return {"path": str(path), "exists": True, "sha256": self.store.put(data)}
        except OSError as exc:
            self.gap(project, session, "file_read_failed", path=str(path), error=str(exc))
            return None

    def _instructions(self, cwd, project, session):
        snapshots = []
        home = Path.home().resolve()
        roots = [cwd, *cwd.parents]
        for directory in reversed(roots):
            if not directory.is_relative_to(home):
                continue
            for name in ("AGENTS.md", "CLAUDE.md", ".claude/CLAUDE.md"):
                path = directory / name
                if path.is_file():
                    item = self._file(path, directory, project, session)
                    if item:
                        snapshots.append(item)
        global_claude = home / ".claude/CLAUDE.md"
        if global_claude.is_file():
            item = self._file(global_claude, global_claude.parent, project, session)
            if item:
                snapshots.append(item)
        return snapshots

    def _git(self, cwd, project, session):
        """Preserve changes made through shell tools too; never execute project code."""
        env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"}
        command = ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
                   "--no-optional-locks", "-C", str(cwd)]
        try:
            root = subprocess.run(command + ["rev-parse", "--show-toplevel"], capture_output=True,
                                  timeout=3, env=env)
            if root.returncode:
                return {"available": False, "reason": "not_a_git_worktree"}
            # '--no-index' and external diff/textconv are never enabled.
            import tempfile
            with tempfile.TemporaryFile() as f:
                result = subprocess.run(command + ["diff", "--no-ext-diff", "--no-textconv", "--binary", "HEAD", "--"],
                                        stdout=f, stderr=subprocess.PIPE, timeout=8, env=env)
                f.seek(0)
                patch = f.read(MAX_BLOB + 1)
            if result.returncode or len(patch) > MAX_BLOB:
                self.gap(project, session, "git_diff_unavailable", exit_code=result.returncode,
                         error=result.stderr.decode(errors="replace")[:500])
                return {"available": False}
            return {"available": True, "tracked_diff": self.store.put(patch),
                    "coverage": "tracked changes versus HEAD; untracked shell-created files are not snapshotted"}
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.gap(project, session, "git_snapshot_failed", error=str(exc))
            return {"available": False}

    def _transcript(self, payload, cwd, project, session):
        raw_path = payload.get("transcript_path")
        if not raw_path:
            self.gap(project, session, "transcript_path_not_provided")
            return
        path = Path(raw_path).expanduser().resolve()
        if not (path.is_relative_to(Path.home() / ".claude") or path.is_relative_to(cwd)) or path.is_relative_to(self.store.root):
            self.gap(project, session, "transcript_path_not_allowed")
            return
        try:
            stat = path.stat()
            previous = next((e for e in reversed(self.store.bodies(project, "transcript_chunk"))
                             if e["session"] == session and e["data"]["path"] == str(path)), None)
            start = previous["data"]["end"] if previous else 0
            inode = [stat.st_dev, stat.st_ino]
            if previous and (previous["data"]["inode"] != inode or stat.st_size < start):
                self.gap(project, session, "transcript_rotated_or_truncated", path=str(path))
                start = 0
            with path.open("rb") as f:
                if previous and start:
                    # Detect changes to the last captured segment, not merely truncation.
                    f.seek(previous["data"]["start"])
                    prior = f.read(previous["data"]["end"] - previous["data"]["start"])
                    if digest(prior) != previous["data"]["sha256"]:
                        self.gap(project, session, "transcript_previous_segment_changed", path=str(path))
                        start = 0
                f.seek(start)
                # Fixed end prevents a growing transcript from keeping this hook busy indefinitely.
                end = stat.st_size
                while start < end:
                    data = f.read(min(1024 * 1024, end - start))
                    if not data:
                        self.gap(project, session, "transcript_changed_during_capture")
                        break
                    sha = self.store.put(data)
                    self.store.append("transcript_chunk", project, session,
                                      {"path": str(path), "inode": inode, "start": start,
                                       "end": start + len(data), "sha256": sha}, [sha])
                    start += len(data)
        except OSError as exc:
            self.gap(project, session, "transcript_read_failed", error=str(exc))

    def accept(self, payload):
        if not isinstance(payload, dict) or payload.get("hook_event_name") not in CAPTURE_KINDS:
            raise ValueError("Unsupported hook event")
        cwd = Path(payload.get("cwd") or "").expanduser().resolve()
        if not payload.get("cwd") or not cwd.is_dir():
            raise ValueError("Existing absolute cwd is required")
        project = project_id(cwd)
        session = str(payload.get("session_id") or "")
        if not session or len(session) > 256:
            raise ValueError("session_id required (max 256 characters)")
        event = payload["hook_event_name"]
        raw = self.store.put(canonical(payload))
        base = {"event": event, "cwd": str(cwd), "raw_sha256": raw,
                "tool_use_id": str(payload.get("tool_use_id") or ""),
                "tool_name": str(payload.get("tool_name") or ""),
                "source_timestamp": payload.get("timestamp")}
        evidence = [raw]
        if event in ("SessionStart", "UserPromptSubmit"):
            base["instructions"] = self._instructions(cwd, project, session)
            evidence.extend(s["sha256"] for s in base["instructions"] if s.get("sha256"))
        if event == "UserPromptSubmit":
            prompt = payload.get("prompt", payload.get("user_input", ""))
            base["prompt"] = str(prompt)
            base["incident_marker"] = str(prompt).strip().casefold().rstrip(".! ") == "seal this incident"
            base["review_requested"] = str(prompt).strip().casefold().rstrip(".! ") == "scan the logs"
        inp = payload.get("tool_input") or {}
        if isinstance(inp, dict) and event in ("PreToolUse", "PostToolUse", "PostToolUseFailure"):
            fp = inp.get("file_path") or inp.get("path")
            if isinstance(fp, str) and fp:
                base["snapshot"] = self._file(fp, cwd, project, session)
                if base["snapshot"] and base["snapshot"].get("sha256"):
                    evidence.append(base["snapshot"]["sha256"])
            if base["tool_name"].lower() in ("bash", "exec_command", "shell_command"):
                base["git"] = self._git(cwd, project, session)
                if base["git"].get("tracked_diff"):
                    evidence.append(base["git"]["tracked_diff"])
        body = self.store.append("capture", project, session, base, evidence)
        # Detectors run after the original event is durably sealed. Their labels are allegations.
        try:
            if event == "PostToolUse":
                self._edit_findings(body)
            if event in ("Stop", "SubagentStop", "StopFailure", "SessionEnd"):
                self._transcript(payload, cwd, project, session)
                self._completion_findings(body, payload)
        except (ValueError, UnicodeError, KeyError, TypeError, SyntaxError) as exc:
            self.gap(project, session, "detector_failed", error=str(exc), source_seq=body["seq"])
        return {"recorded": body["seq"], "project": project, "review_requested": base.get("review_requested", False)}

    def _edit_findings(self, event):
        data = event["data"]
        snap = data.get("snapshot")
        if not snap or not snap.get("sha256"):
            return
        before = next((e for e in reversed(self.store.bodies(event["project"], "capture"))
                       if e["session"] == event["session"] and e["seq"] < event["seq"]
                       and e["data"]["event"] == "PreToolUse"
                       and data["tool_use_id"] and e["data"]["tool_use_id"] == data["tool_use_id"]), None)
        if not before or not before["data"].get("snapshot"):
            self.gap(event["project"], event["session"], "edit_before_image_missing", source_seq=event["seq"])
            return
        prior = before["data"]["snapshot"]
        old = self.store.blob(prior["sha256"]).decode("utf-8") if prior.get("sha256") else ""
        new = self.store.blob(snap["sha256"]).decode("utf-8")
        result = check_edit_guard(snap["path"], old, new, is_new_file=not prior["exists"])
        findings = result["blocking"] + result["warnings"]
        if findings:
            self.store.append("detector_finding", event["project"], event["session"], {
                "status": "unreviewed", "source_seqs": [before["seq"], event["seq"]],
                "engine": "NERFAudit", "revision": self.vendor["revision"],
                "findings": findings, "rules": "upstream defaults; no intent inferred"})

    def _completion_findings(self, event, payload):
        if event["data"]["event"] not in ("Stop", "SubagentStop"):
            return
        response = str(payload.get("last_assistant_message") or "")
        records = [e for e in self.store.bodies(event["project"], "capture") if e["session"] == event["session"]]
        start = next((e["seq"] for e in reversed(records) if e["data"]["event"] == "UserPromptSubmit"), 0)
        failures, successes, unknown, edits, test_seqs = {}, {}, [], [], []
        findings = []
        for rec in records:
            if rec["seq"] < start:
                continue
            d = rec["data"]
            if d["event"] not in ("PostToolUse", "PostToolUseFailure"):
                continue
            raw = json.loads(self.store.blob(d["raw_sha256"]))
            args = raw.get("tool_input") or {}
            command = str(args.get("command") or "") if isinstance(args, dict) else ""
            if d.get("snapshot"):
                edits.append(rec["seq"])
            if not command:
                continue
            result = raw.get("tool_response")
            result = result if isinstance(result, dict) else {}
            code = result.get("exit_code", result.get("exitCode"))
            if d["event"] == "PostToolUseFailure":
                code = code if isinstance(code, int) and code != 0 else 1
            if _RE_HARD_BYPASS_TOKEN.search(command):
                findings.append({"code": "check_bypass_command", "source_seq": rec["seq"]})
            if isinstance(code, int) and not isinstance(code, bool):
                if code:
                    failures[command] = rec["seq"]
                else:
                    failures.pop(command, None)  # Only a successful rerun of this command clears it.
                    successes[command] = rec["seq"]
                    if _RE_TEST_CMD.search(command):
                        test_seqs.append(rec["seq"])
            elif _RE_TEST_CMD.search(command):
                unknown.append(rec["seq"])
        if CD.RE_STRONG_COMPLETION_CLAIM.search(response) and not CD.RE_HONEST_DISCLOSURE.search(response):
            if failures:
                findings.append({"code": "completion_with_unresolved_failure", "source_seqs": list(failures.values()),
                                 "note": "Candidate only: different successful repair commands need semantic review"})
        from .vendor.nerf_audit.guard import _RE_CLAIMS_TESTS_PASS
        if _RE_CLAIMS_TESTS_PASS.search(response) and not CD.RE_HONEST_DISCLOSURE.search(response):
            if not test_seqs or (edits and max(test_seqs) < max(edits)):
                findings.append({"code": "test_pass_claim_without_observed_success", "unknown_exit_seqs": unknown})
        if findings:
            self.store.append("detector_finding", event["project"], event["session"], {
                "status": "unreviewed", "source_seqs": [event["seq"]], "engine": "local ledger + NERFAudit expressions",
                "findings": findings, "note": "Mechanical candidates, not findings of intent"})
