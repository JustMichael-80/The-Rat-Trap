"""Opt-in offline artifact triage. Never runs collected code or contacts a provider."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path


CATALOG_VERSION = "2026-12-31.1"
# Names/domains are leads, not evidence that a collector executed or sent a report.
INDICATORS = {
    "umber_finch": {
        "name": "Umber Finch",
        "patterns": {"component_name": rb"umber[-_]finch"},
    },
    "glistening_summit": {
        "name": "Glistening Summit",
        "patterns": {"component_name": rb"(?:cai_)?glistening[-_]summit",
                     "browser_report_symbol": rb"\bSendBrowserReport\b"},
    },
    "sift": {
        "name": "Sift",
        "patterns": {"anthropic_proxy_hostname": rb"(?<![a-z0-9_.-])s-cdn\.anthropic\.com(?![a-z0-9_.-])",
                     "vendor_hostname": rb"(?<![a-z0-9_.-])(?:[a-z0-9-]+\.)*(?:sift\.com|siftscience\.com)(?![a-z0-9_.-])",
                     "cookie_name_weak": rb"(?<![a-z0-9_])__ssid(?![a-z0-9_])"},
    },
}
BEHAVIOR = {
    "canvas": rb"\b(?:toDataURL|getImageData)\b",
    "webgl": rb"\b(?:WEBGL_debug_renderer_info|UNMASKED_RENDERER_WEBGL)\b",
    "audio": rb"\b(?:OfflineAudioContext|AudioContext)\b",
    "transmission_api": rb"\b(?:sendBeacon|XMLHttpRequest|fetch)\b",
}


def indicators(data: bytes, filename: str) -> dict:
    """Return identifiers only; never return surrounding bytes or cookie values."""
    result = {}
    for key, item in INDICATORS.items():
        hits = []
        for tag, pattern in item["patterns"].items():
            if re.search(pattern, data, re.I):
                hits.append(tag + ":content")
            if re.search(pattern, os.fsencode(filename), re.I):
                hits.append(tag + ":filename")
        if hits:
            result[key] = hits
    # Co-occurrence in a bundle is a review lead, not a data-flow determination.
    if all(re.search(pattern, data) for pattern in BEHAVIOR.values()):
        result["fingerprinting_candidate"] = list(BEHAVIOR)
    return result


def containment_plan() -> dict:
    return {
        "schema": "rat-trap.privacy-plan.v1",
        "execution": "manual_only",
        "preserve_first": "Quit affected applications and preserve profiles, logs and app builds before changes. Matched-file copies alone are not a complete forensic image.",
        "umber_finch": {
            "action": "Keep the Desktop app closed or deny its outbound traffic with an existing outbound firewall while investigating. Preserve the installed build before updating.",
            "limitation": "No verified component-specific blocking rule is bundled. Blocking all app traffic prevents normal cloud use; it does not prevent local collection by a running process.",
        },
        "glistening_summit": {
            "action": "Keep affected Desktop/web sessions closed or isolate them pending endpoint verification. Preserve cache and local storage. Review browser-report symbols separately from execution evidence.",
            "limitation": "No verified endpoint-specific rule is bundled; the Sift rule does not cover this component.",
        },
        "sift": {
            "action": "Add the suggested rule to a supported browser blocker, then verify blocked requests and normal site operation in the Network panel.",
            "suggested_browser_filter": "||s-cdn.anthropic.com^",
            "rollback": "Remove only this newly added rule and reload.",
            "limitation": "One hostname only; other endpoints and Desktop traffic are not covered. A stored hostname is not proof of a request.",
        },
        "claude_code_separate_control": {
            "environment": {"DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1",
                            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"},
            "action": "Set in the launching environment for an explicitly chosen Claude Code session; retain prior values for rollback.",
            "limitation": "These are Claude Code controls, not controls for the three Desktop/browser collectors. Cloud prompts/context still leave the machine. Nonessential-traffic opt-out may disable updates and Remote Control; it is not an egress guarantee.",
        },
        "verification": ["Record baseline, exact change, time and rollback instructions locally.",
                         "Test one control at a time. Stop on unexpected behavior; preserve results without retrying.",
                         "Verify traffic separately; cached code, cookies and HTTP status alone do not establish report contents or provider retention."],
        "sources": ["https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude",
                    "https://trust.anthropic.com/subprocessors",
                    "https://code.claude.com/docs/en/data-usage",
                    "https://github.com/LayoutXML/Umber-Finch-check",
                    "https://support.brave.app/hc/en-us/articles/6449369961741-How-do-I-manage-adblock-filters-in-Brave"],
    }


def _write_new(path: Path, data: bytes):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def _json_bytes(value):
    return (json.dumps(value, indent=2, ensure_ascii=True) + "\n").encode()


def _plain_path(path: Path) -> Path:
    """Reject symlinked ancestors rather than silently scanning another location."""
    path = Path(os.path.abspath(path.expanduser()))
    for part in [*reversed(path.parents), path]:
        if part.is_symlink():
            raise ValueError("Symlinked paths are not supported")
    return path


def scan(roots, out, *, preserve_matches=False, max_file_bytes=16 * 1024 * 1024,
         max_total_bytes=256 * 1024 * 1024, max_files=10000):
    """Scan explicitly selected roots; write a new private report directory only.

    Reads regular files without following symlinks, with bounded memory and work.
    Stop at the first unexpected read/traversal/change error; retain partial output.
    The report is an unsigned observation, independent of the protected recorder.
    """
    if not roots or any(type(n) is not int or n < 1 for n in
                        (max_file_bytes, max_total_bytes, max_files)):
        raise ValueError("Explicit roots and positive integer limits are required")
    if max_file_bytes > 64 * 1024 * 1024 or max_total_bytes > 1024 * 1024 * 1024 or max_files > 100000:
        raise ValueError("Limits exceed supported ceilings (64 MiB/file, 1 GiB total, 100000 files)")
    if not hasattr(os, "fwalk") or not hasattr(os, "O_NOFOLLOW"):
        raise ValueError("This scanner requires POSIX fwalk and O_NOFOLLOW")
    paths = [_plain_path(Path(p)) for p in roots]
    destination = _plain_path(Path(out))
    if not destination.parent.is_dir():
        raise ValueError("Output parent must already exist")
    for i, path in enumerate(paths):
        if not path.is_dir():
            raise ValueError("Every scan root must be an existing directory")
        if destination == path or path in destination.parents:
            raise ValueError("Output must be outside every scan root")
        if any(path == prev or path in prev.parents or prev in path.parents for prev in paths[:i]):
            raise ValueError("Scan roots must not overlap")
    destination.mkdir(mode=0o700, exist_ok=False)
    if preserve_matches:
        (destination / "evidence").mkdir(mode=0o700)
    report = {
        "schema": "rat-trap.privacy-scan.v1", "catalog_version": CATALOG_VERSION,
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "integrity": "unsigned local observation; manifest hashes are not provenance or authenticity proofs",
        "roots": [{"id": i, "path": str(p)} for i, p in enumerate(paths)],
        "limits": {"max_file_bytes": max_file_bytes, "max_total_bytes": max_total_bytes, "max_files": max_files},
        "coverage": {"files_examined": 0, "directories_examined": 0, "bytes_read": 0, "oversize_files": 0,
                     "symlinks_skipped": 0, "special_files_skipped": 0},
        "findings": [], "status": "complete", "stop_reason": None,
        "preserved_matches": preserve_matches,
        "interpretation": "All findings are artifact indicators only. No component is certified absent, executed, transmitting or remediated. Packed/encrypted/compressed content is not decoded. Files may change during a live scan; this is not an atomic snapshot.",
    }
    saved = set()
    def walk_error(error):
        raise error
    try:
        for root_id, root in enumerate(paths):
            for directory, dirs, files, dirfd in os.fwalk(root, follow_symlinks=False, onerror=walk_error):
                # Bound traversal even for trees containing many empty directories.
                report["coverage"]["directories_examined"] += 1
                if report["coverage"]["directories_examined"] > max_files:
                    raise RuntimeError("directory_limit")
                depth = len(Path(directory).relative_to(root).parts)
                if depth > 64:
                    raise RuntimeError("depth_limit")
                for name in sorted(dirs):
                    if stat.S_ISLNK(os.stat(name, dir_fd=dirfd, follow_symlinks=False).st_mode):
                        report["coverage"]["symlinks_skipped"] += 1
                        dirs.remove(name)
                dirs.sort()
                for name in sorted(files):
                    coverage = report["coverage"]
                    if coverage["files_examined"] >= max_files:
                        raise RuntimeError("file_limit")
                    coverage["files_examined"] += 1
                    info = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
                    if stat.S_ISLNK(info.st_mode):
                        coverage["symlinks_skipped"] += 1
                        continue
                    if not stat.S_ISREG(info.st_mode):
                        coverage["special_files_skipped"] += 1
                        continue
                    if info.st_size > max_file_bytes:
                        coverage["oversize_files"] += 1
                        continue
                    if coverage["bytes_read"] + info.st_size > max_total_bytes:
                        raise RuntimeError("byte_limit")
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dirfd)
                    with os.fdopen(fd, "rb") as stream:
                        before = os.fstat(stream.fileno())
                        if (not stat.S_ISREG(before.st_mode)
                                or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                                != (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)):
                            raise RuntimeError("file_changed_before_read")
                        # A file can grow after stat. Never consume beyond the budgets.
                        allowance = min(max_file_bytes, max_total_bytes - coverage["bytes_read"])
                        data = stream.read(min(info.st_size, allowance))
                        after = os.fstat(stream.fileno())
                    coverage["bytes_read"] += len(data)
                    if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns) or len(data) != info.st_size:
                        raise RuntimeError("file_changed_during_read")
                    hits = indicators(data, name)
                    if not hits:
                        continue
                    sha = hashlib.sha256(data).hexdigest()
                    item = {"root_id": root_id, "relative_path": str((Path(directory) / name).relative_to(root)),
                            "sha256": sha, "size_bytes": len(data), "mtime_ns": info.st_mtime_ns,
                            "classification": "artifact_indicator", "indicators": hits}
                    if preserve_matches:
                        item["preserved_file"] = "evidence/" + sha + ".bin"
                        if sha not in saved:
                            _write_new(destination / item["preserved_file"], data)
                            saved.add(sha)
                    report["findings"].append(item)
    except (OSError, RuntimeError) as exc:
        report["status"] = "stopped"
        # Do not leak OS error strings, which may contain sensitive filenames.
        report["stop_reason"] = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
    coverage = report["coverage"]
    if report["status"] == "complete" and any(coverage[k] for k in
            ("oversize_files", "symlinks_skipped", "special_files_skipped")):
        report["status"] = "complete_with_gaps"
    report["components"] = {
        key: {"name": item["name"], "assessment": "artifact_indicators_found" if any(
            key in f["indicators"] for f in report["findings"]) else "not_observed_in_scanned_bytes"}
        for key, item in INDICATORS.items()}
    report["finished_utc"] = datetime.now(timezone.utc).isoformat()
    outputs = {"report.json": _json_bytes(report), "containment-plan.json": _json_bytes(containment_plan())}
    manifest = []
    for name, data in outputs.items():
        _write_new(destination / name, data)
        manifest.append(hashlib.sha256(data).hexdigest() + "  " + name)
    manifest.extend(sha + "  evidence/" + sha + ".bin" for sha in sorted(saved))
    _write_new(destination / "MANIFEST.sha256", ("\n".join(manifest) + "\n").encode())
    return {"output": str(destination), "status": report["status"], "stop_reason": report["stop_reason"],
            "matching_files": len(report["findings"]), "coverage": coverage,
            "warning": "Private report and optional raw evidence may contain sensitive paths, identifiers and credentials. Do not publish."}
