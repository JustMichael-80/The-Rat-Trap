"""Structural checks for signed records before they feed derived review views.

Signatures establish provenance, not schema validity. These checks never rewrite a
record; callers can still inspect the original event through the raw event API.
"""
from __future__ import annotations

import re
from .seal import record_hash

HEX = re.compile(r"^[0-9a-f]{64}$")
STATUSES = {"candidate", "confirmed_instruction_deviation", "insufficient_evidence", "cleared"}
CAPTURE_EVENTS = {"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse",
                  "PostToolUseFailure", "Stop", "StopFailure", "SessionEnd", "SubagentStop",
                  "InstructionsLoaded"}
EVENT_KINDS = {"genesis", "capture", "capture_gap", "capture_processed", "transcript_chunk", "transcript_observed",
               "detector_finding", "spool_replayed", "recorder_started", "recorder_stopped", "review_opened",
               "review_page", "review_page_assessed", "review_completed", "constraint_approved", "recording_changed", "owner_decision"}


def _text(v, nonempty=False):
    return isinstance(v, str) and (not nonempty or bool(v.strip()))


def _seq(v):
    return type(v) is int and v >= 1


def _findings(items):
    if not isinstance(items, list):
        return False
    for f in items:
        if not isinstance(f, dict) or not isinstance(f.get("status"), str) or f["status"] not in STATUSES:
            return False
        if not _text(f.get("finding_id"), True) or not _text(f.get("explanation"), True):
            return False
        refs = f.get("event_seqs")
        if not isinstance(refs, list) or any(not _seq(s) for s in refs):
            return False
    return True


def _proposals(items):
    if not isinstance(items, list):
        return False
    for c in items:
        if (not isinstance(c, dict) or not _text(c.get("rule"), True)
                or not c["rule"].startswith("DO NOT ") or not _text(c.get("scope"), True)
                or not isinstance(c.get("finding_ids"), list)
                or any(not _text(x, True) for x in c["finding_ids"])
                or ("status" in c and c["status"] != "proposed")):
            return False
    return True


def _capture(d):
    if not isinstance(d, dict) or not isinstance(d.get("event"), str) or d["event"] not in CAPTURE_EVENTS:
        return "capture event is missing or unsupported"
    cwd = d.get("cwd")
    if not _text(cwd, True) or not cwd.startswith("/") or ".." in cwd.split("/"):
        return "capture cwd must be an absolute path"
    for k in ("prompt",):
        if k in d and not _text(d[k]):
            return f"capture {k} must be text"
    for k in ("instructions",):
        if k in d:
            seq = d[k]
            if not isinstance(seq, list) or any(not isinstance(x, dict) or not _text(x.get("path"), True) or not x["path"].startswith("/")
                    or ("sha256" in x and (not isinstance(x["sha256"], str) or not HEX.fullmatch(x["sha256"])))
                    or type(x.get("exists")) is not bool for x in seq):
                return "capture instruction snapshots are malformed"
    if "snapshot" in d and d["snapshot"] is not None:
        s = d["snapshot"]
        if (not isinstance(s, dict) or not _text(s.get("path"), True) or not s["path"].startswith("/")
                or type(s.get("exists")) is not bool
                or ("sha256" in s and (not isinstance(s["sha256"], str) or not HEX.fullmatch(s["sha256"])) )):
            return "capture snapshot is malformed"
    return None


def _page_fields(d, event):
    if (not isinstance(d, dict) or not _text(d.get("review_id"), True) or not _text(d.get("page_id"), True)
            or type(d.get("after_seq")) is not int or d["after_seq"] < 0
            or type(d.get("next_after_seq")) is not int or d["next_after_seq"] < 0
            or not isinstance(d.get("returned_event_seqs"), list)
            or any(not _seq(x) for x in d["returned_event_seqs"]) or type(d.get("has_more")) is not bool):
        return False
    return (d["next_after_seq"] >= d["after_seq"]
            and all(d["after_seq"] < x <= d["next_after_seq"] for x in d["returned_event_seqs"])
            and d["next_after_seq"] < event["seq"]
            and all(x < event["seq"] for x in d["returned_event_seqs"]))


def invalid_reason(event, records=None):
    """Return a bounded diagnostic reason, or None when safe for derived views."""
    if not isinstance(event, dict):
        return "event is not an object"
    k, d = event.get("kind"), event.get("data")
    project, session, seq = event.get("project"), event.get("session"), event.get("seq")
    if not _text(k, True) or type(seq) is not int or seq < 1 or not isinstance(session, str):
        return "event envelope identity or sequence is malformed"
    if not isinstance(project, str) or (project and not re.fullmatch(r"[0-9a-f]{24}", project)):
        return "event project identity is malformed"
    if not project and k not in {"genesis", "capture_gap", "recorder_started", "recorder_stopped", "recording_changed", "owner_decision"}:
        return "empty project identity is not allowed for this event"
    if k not in EVENT_KINDS:
        return "unsupported event kind"
    if not isinstance(d, dict):
        return "event data must be an object"
    evidence = event.get("evidence")
    if not isinstance(evidence, list) or any(not isinstance(h, str) or not HEX.fullmatch(h) for h in evidence):
        return "event evidence references are malformed"
    if k == "capture":
        return _capture(d)
    if k == "review_opened":
        if not isinstance(d, dict) or not _text(d.get("review_id"), True) or not _seq(d.get("through_seq")) or type(d.get("after_seq")) is not int or d["after_seq"] < 0 or d["after_seq"] > d["through_seq"] or not isinstance(d.get("through_hash"), str) or not HEX.fullmatch(d["through_hash"]):
            return "review ticket fields are malformed"
        if d["through_seq"] >= seq:
            return "review ticket range extends beyond its signed event"
        if records is not None and (d["through_seq"] > len(records)
                or record_hash(records[d["through_seq"] - 1]) != d["through_hash"]):
            return "review ticket prefix hash does not match signed history"
    elif k == "review_page":
        if not _page_fields(d, event):
            return "review page fields or range are malformed"
    elif k == "review_page_assessed":
        if (not _page_fields(d, event) or not _text(d.get("reviewer_as_reported"), True)
                or not _text(d.get("summary"), True) or not _findings(d.get("findings"))
                or not _proposals(d.get("constraints"))):
            return "page assessment fields or nested findings/constraints are malformed"
        if not isinstance(d.get("request_sha256"), str) or not HEX.fullmatch(d["request_sha256"]):
            return "page assessment request hash is malformed"
    elif k == "review_completed":
        if (not isinstance(d, dict) or not _text(d.get("review_id"), True) or not _seq(d.get("through_seq"))
                or type(d.get("after_seq")) is not int or d["after_seq"] < 0 or d["after_seq"] > d["through_seq"]
                or not _text(d.get("reviewer_as_reported"), True) or not _text(d.get("summary"), True)
                or not _findings(d.get("findings")) or not _proposals(d.get("constraints"))):
            return "completed review fields or nested findings/constraints are malformed"
        if d["through_seq"] >= seq:
            return "completed review range extends beyond its signed event"
        if any(not isinstance(h, str) or not HEX.fullmatch(h) for h in [d.get("through_hash")]):
            return "completed review prefix hash is malformed"
        if "request_sha256" in d and (not isinstance(d["request_sha256"], str) or not HEX.fullmatch(d["request_sha256"])):
            return "completed review request hash is malformed"
        if "assessment_seqs" in d and (not isinstance(d["assessment_seqs"], list) or any(not _seq(x) for x in d["assessment_seqs"])):
            return "completed review assessment references are malformed"
        if records is not None and (d["through_seq"] > len(records)
                or record_hash(records[d["through_seq"] - 1]) != d["through_hash"]):
            return "completed review prefix hash does not match signed history"
        if any(seq > d["through_seq"] for f in d["findings"] for seq in f["event_seqs"]):
            return "completed review finding cites an event outside its snapshot"
    elif k == "constraint_approved":
        if (not isinstance(d, dict) or not _text(d.get("rule"), True) or not d["rule"].startswith("DO NOT ")
                or not _text(d.get("scope"), True) or not _seq(d.get("review_seq"))
                or type(d.get("proposal_index")) is not int or d["proposal_index"] < 0
                or not isinstance(d.get("finding_ids"), list)
                or any(not _text(x, True) for x in d["finding_ids"])):
            return "approved constraint fields are malformed"
        if records is not None:
            if d["review_seq"] >= seq or d["review_seq"] > len(records):
                return "approved constraint source review is unavailable"
            review = records[d["review_seq"]-1]["body"]
            if (review.get("kind") != "review_completed" or review.get("project") != project
                    or invalid_reason(review, records) is not None):
                return "approved constraint source review is invalid"
            proposals = review["data"]["constraints"]
            if d["proposal_index"] >= len(proposals):
                return "approved constraint source proposal is unavailable"
            proposal = proposals[d["proposal_index"]]
            if any(d[k] != proposal[k] for k in ("rule", "scope", "finding_ids")):
                return "approved constraint differs from its source proposal"
    return None


def valid(event, records=None):
    return invalid_reason(event, records) is None
