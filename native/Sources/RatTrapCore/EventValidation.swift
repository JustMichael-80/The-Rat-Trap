import Foundation

// Validate untrusted payloads before signing; signatures attest bytes, not semantic truth.
public func validateEvent(kind: String, project: String, session: String, data: [String: Any], evidence: [String], head: Int) throws {
    func text(_ d: [String: Any], _ k: String, max: Int = 20000, empty: Bool = false) throws -> String {
        guard let s = d[k] as? String, s.utf8.count <= max, empty || !s.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw TrapError.invalid("Invalid event field: " + k)
        }
        return s
    }
    func strings(_ d: [String: Any], _ k: String) throws -> [String] {
        guard let a = d[k] as? [String], a.count <= 10000 else { throw TrapError.invalid("Invalid string array: " + k) }
        return a
    }
    func seq(_ d: [String: Any], _ k: String, zero: Bool = false) throws -> Int {
        let n = try integer(d[k]); guard n <= head, zero || n > 0 else { throw TrapError.invalid("Invalid sequence: " + k) }; return n
    }
    func seqs(_ d: [String: Any], _ k: String) throws {
        guard let a = d[k] as? [Any], a.count <= 10000 else { throw TrapError.invalid("Invalid sequence array: " + k) }
        for n in a { _ = try seq(["n": n], "n") }
    }
    func proposals(_ d: [String: Any]) throws {
        guard let a = d["constraints"] as? [[String: Any]], a.count <= 10000 else { throw TrapError.invalid("Invalid constraint proposals") }
        for c in a {
            guard try text(c, "rule").hasPrefix("DO NOT ") else { throw TrapError.invalid("Corrective rule must begin DO NOT") }
            _ = try text(c, "scope"); _ = try strings(c, "finding_ids")
            if let status = c["status"] { guard status as? String == "proposed" else { throw TrapError.invalid("Invalid proposal status") } }
        }
    }
    func findings(_ d: [String: Any]) throws {
        guard let a = d["findings"] as? [[String: Any]], a.count <= 10000 else { throw TrapError.invalid("Invalid findings") }
        for f in a {
            guard ["candidate", "cleared", "confirmed_instruction_deviation", "insufficient_evidence"].contains(try text(f, "status")) else { throw TrapError.invalid("Invalid review finding status") }
            _ = try text(f, "finding_id"); _ = try text(f, "explanation"); try seqs(f, "event_seqs")
        }
    }
    func ticket(_ d: [String: Any]) throws {
        _ = try text(d, "review_id", max: 128)
        let after = try seq(d, "after_seq", zero: true), through = try seq(d, "through_seq")
        guard after <= through else { throw TrapError.invalid("Invalid review range") }
        _ = try hex(d["through_hash"])
    }
    func page(_ d: [String: Any]) throws {
        _ = try text(d, "review_id", max: 128); _ = try text(d, "page_id", max: 128)
        let after = try seq(d, "after_seq", zero: true), next = try seq(d, "next_after_seq", zero: true)
        guard after <= next else { throw TrapError.invalid("Invalid review page range") }
        try seqs(d, "returned_event_seqs"); _ = try boolean(d["has_more"])
        for n in d["returned_event_seqs"] as! [Any] {
            let s = try integer(n); guard s > after, s <= next else { throw TrapError.invalid("Event outside page range") }
        }
    }
    func snapshot(_ d: [String: Any]) throws {
        _ = try text(d, "path", max: 4096); _ = try boolean(d["exists"])
        if let h = d["sha256"] { let hash = try hex(h); guard evidence.contains(hash) else { throw TrapError.invalid("Unreferenced snapshot evidence") } }
    }
    if !["recorder_started", "recorder_stopped", "capture_gap"].contains(kind) { _ = try hex(project, length: 24) }
    switch kind {
    case "capture":
        guard !session.isEmpty else { throw TrapError.invalid("Capture session required") }
        let event = try text(data, "event", max: 128)
        guard ["SessionStart", "SessionEnd", "UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure", "Stop", "SubagentStop", "StopFailure", "InstructionsLoaded"].contains(event), try text(data,"cwd",max:4096).hasPrefix("/") else { throw TrapError.invalid("Invalid capture event or cwd") }
        let raw = try hex(data["raw_sha256"]); guard evidence.contains(raw) else { throw TrapError.invalid("Capture lacks raw evidence reference") }
        _ = try text(data, "source_event_id", max: 128)
        for k in ["prompt", "tool_use_id", "tool_name"] where data[k] != nil { _ = try text(data,k,max:16*1024*1024,empty:true) }
        for k in ["review_requested", "incident_marker"] where data[k] != nil { _ = try boolean(data[k]) }
        if let s = data["snapshot"], !(s is NSNull) { guard let s = s as? [String:Any] else { throw TrapError.invalid("Invalid snapshot") }; try snapshot(s) }
        if let a = data["instructions"] {
            guard let a = a as? [[String:Any]], a.count <= 1000 else { throw TrapError.invalid("Invalid instructions") }
            for s in a { try snapshot(s) }
        }
    case "capture_gap": _ = try text(data, "reason")
    case "capture_processed": _ = try seq(data, "source_capture_seq")
    case "transcript_chunk", "transcript_observed":
        guard try text(data,"path",max:4096).hasPrefix("/") else { throw TrapError.invalid("Absolute transcript path required") }
        guard let inode = data["inode"] as? [Any], inode.count == 2 else { throw TrapError.invalid("Invalid transcript inode") }; for n in inode { _ = try integer(n) }; _ = try integer(data["end"])
        if let g = data["generation"] { guard g is String else { throw TrapError.invalid("Invalid transcript generation") } }
        if kind == "transcript_chunk" {
            guard try integer(data["start"]) < integer(data["end"]) else { throw TrapError.invalid("Empty transcript chunk") }
            let h = try hex(data["sha256"]); guard evidence.contains(h) else { throw TrapError.invalid("Transcript evidence required") }
        }
    case "detector_finding":
        _ = try seq(data,"source_capture_seq"); try seqs(data,"source_seqs")
        _ = try text(data,"stage"); _ = try text(data,"engine")
        guard data["findings"] is [[String:Any]] else { throw TrapError.invalid("Invalid detector findings") }
    case "spool_replayed": _ = try hex(data["spool_sha256"]); _ = try seq(data,"recorded")
    case "review_opened": try ticket(data)
    case "review_page": try page(data)
    case "review_page_assessed":
        try page(data); try findings(data); try proposals(data)
        _ = try text(data,"summary"); _ = try text(data,"reviewer_as_reported",max:300); _ = try hex(data["request_sha256"])
    case "review_completed":
        try ticket(data); try findings(data); try proposals(data)
        _ = try text(data,"summary"); _ = try text(data,"reviewer_as_reported",max:300)
        if data["request_sha256"] != nil { _ = try hex(data["request_sha256"]) }
        if data["assessment_seqs"] != nil { try seqs(data,"assessment_seqs") }
    case "recorder_started":
        if data["pid"] != nil { _ = try integer(data["pid"]) }
        if data["platform"] != nil { _ = try text(data,"platform",max:128) }
    case "recorder_stopped": break
    default: throw TrapError.invalid("Unsupported generic event kind")
    }
    if kind.hasPrefix("review_") && kind != "review_completed" { guard try json(data).count <= 1024*1024 else { throw TrapError.invalid("Review payload exceeds 1 MiB") } }
}
