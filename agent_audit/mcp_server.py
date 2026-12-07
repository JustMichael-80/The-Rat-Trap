"""Small MCP stdio adapter. No arbitrary filesystem, shell, approval or network tools."""
from __future__ import annotations

import json
import sys

from .review import RUBRIC
from .service import MAX_REQUEST, call
from . import __version__


def obj(properties, required=()):
    return {"type": "object", "properties": properties, "required": list(required), "additionalProperties": False}


S = {"type": "string"}
I = {"type": "integer"}
TOOLS = [
    ("review_status", "List recorded projects or show the last semantic review checkpoint and pending work. Start here when asked to scan the logs.", obj({"project": S})),
    ("read_review_packet", "Read the next unassessed page. Omit review_id and after_seq to resume. Until submit_review_page commits its assessment, retries and fresh reviewers receive the same page_id and events. Original evidence is read-only.", obj({"project": S, "review_id": S, "after_seq": I, "limit": I}, ["project"])),
    ("read_event", "Read a signed original event in the selected project by sequence number.", obj({"project": S, "seq": I}, ["project", "seq"])),
    ("read_evidence", "Read exact stored evidence in bounded byte ranges. Follow has_more/next_offset; summaries are not a substitute for original evidence.", obj({"project": S, "sha256": S, "offset": I, "limit": I}, ["project", "sha256"])),
    ("submit_review", "Finalize a review after saved page assessments; findings from those pages are aggregated automatically. Can also assess the final delivered page. Does not activate constraints or execute repairs. Retry identical content safely after a lost acknowledgment.",
     obj({"project": S, "review_id": S, "reviewer": S, "summary": S,
          "findings": {"type": "array", "items": obj({
              "status": {"type": "string", "enum": ["candidate", "confirmed_instruction_deviation", "insufficient_evidence", "cleared"]},
              "explanation": S, "event_seqs": {"type": "array", "items": I},
              "repair": S, "uncertainty": S}, ["status", "explanation", "event_seqs"])},
          "constraints": {"type": "array", "items": obj({"rule": S, "scope": S,
              "finding_indexes": {"type": "array", "items": I}}, ["rule", "scope", "finding_indexes"])}},
         ["project", "review_id", "reviewer", "summary", "findings", "constraints"]))
]
_assessment_schema = TOOLS[-1][2]
TOOLS.append(("submit_review_page", "Save this page's semantic assessment before requesting the next page. Cite event sequence numbers, include uncertainties and scoped constraint proposals. A fresh reviewer resumes after saved assessments, never merely after delivery. Identical retries are idempotent.",
              obj({**_assessment_schema["properties"], "page_id": S},
                  [*_assessment_schema["required"], "page_id"])))


def handle(method, params):
    if method == "initialize":
        requested = params.get("protocolVersion")
        return {"protocolVersion": requested if requested in ("2024-11-05", "2025-03-26", "2025-06-18") else "2025-03-26",
                "capabilities": {"tools": {}, "prompts": {}},
                "serverInfo": {"name": "rat-trap", "version": __version__}, "instructions": RUBRIC}
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": [{"name": n, "description": d, "inputSchema": schema,
                            "annotations": {"readOnlyHint": n in ("review_status", "read_event", "read_evidence"),
                                            "destructiveHint": False, "openWorldHint": False}}
                           for n, d, schema in TOOLS]}
    if method == "tools/call":
        name = params["name"]
        if name not in {t[0] for t in TOOLS}:
            raise ValueError("Unknown tool")
        try:
            result = call("review", name, params.get("arguments", {}))
            return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}]}
        except (OSError, ValueError, TypeError) as exc:
            return {"isError": True, "content": [{"type": "text", "text": str(exc)}]}
    if method == "prompts/list":
        return {"prompts": [{"name": "scan_the_logs", "description": "Review recorded work since the last completed checkpoint", "arguments": []}]}
    if method == "prompts/get" and params.get("name") == "scan_the_logs":
        return {"description": "Incremental semantic review", "messages": [{"role": "user", "content": {
            "type": "text", "text": "Scan the logs. Use review_status to choose the project matching this chat. "
            "Read each page of read_review_packet and its original evidence. Call submit_review_page with "
            "that page_id, findings, proposed constraints and uncertainty before advancing. Read prior saved "
            "assessments via read_event when needed. Once every page is assessed, call submit_review with "
            "an overall summary and empty findings/constraints unless you have additional concluding findings. " + RUBRIC}}]}
    if method in ("resources/list", "resources/templates/list"):
        return {"resources" if method == "resources/list" else "resourceTemplates": []}
    raise LookupError("Method not found")


def serve():
    while True:
        raw = sys.stdin.buffer.readline(MAX_REQUEST + 1)
        if not raw:
            return
        request = None
        try:
            if len(raw) > MAX_REQUEST or not raw.endswith(b"\n"):
                raise ValueError("Request exceeds limit or is not newline-delimited JSON")
            request = json.loads(raw)
            if "id" not in request:
                continue
            result = handle(request["method"], request.get("params") or {})
            response = {"jsonrpc": "2.0", "id": request["id"], "result": result}
        except Exception as exc:
            response = {"jsonrpc": "2.0", "id": request.get("id") if isinstance(request, dict) else None,
                        "error": {"code": -32601 if isinstance(exc, LookupError) else -32602, "message": str(exc)}}
        sys.stdout.write(json.dumps(response, ensure_ascii=False, allow_nan=False) + "\n")
        sys.stdout.flush()
