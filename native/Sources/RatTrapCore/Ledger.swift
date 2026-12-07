import Foundation
import CryptoKit
import Darwin

public final class Ledger {
    public let root: URL
    public let metadata: [String: Any]
    public static let maximumEvidenceReferences = 128
    public static let maximumEvidenceVerificationBytes = 64 * 1024 * 1024
    private let evidenceReader: (URL) throws -> Data
    private let budget: StorageBudget
    public var storageLimits: StorageLimits { budget.limits }
    private let key: Curve25519.Signing.PrivateKey
    private let lockFD: Int32
    private let logFD: Int32
    public private(set) var records: [[String: String]] = []
    public private(set) var bodies: [[String: Any]] = []
    private var currentHash = String(repeating: "0", count: 64)
    public var headHash: String { currentHash }
    public var recordingEnabled: Bool { bodies.last(where: { $0["kind"] as? String == "recording_changed" }).flatMap { ($0["data"] as? [String: Any])?["enabled"] as? Bool } ?? false }
    public var checkpoint: [String: Any] { metadata.merging(["seq": records.count, "hash": headHash, "recording_enabled": recordingEnabled]) { _, new in new } }

    // Trusted in-process reader injection supports bounded-I/O tests. Never expose it through RPC.
    public static func create(at root: URL, limits: StorageLimits = StorageLimits(), evidenceReader: ((URL) throws -> Data)? = nil) throws -> Ledger {
        guard !FileManager.default.fileExists(atPath: root.path) else { throw TrapError.invalid("Refusing to replace an existing protected store") }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        // Reject inherited grants before any private key bytes exist, including during provisioning.
        try assertNoACLGrants(root.path, writeOnly: false)
        try FileManager.default.createDirectory(at: root.appendingPathComponent("evidence"), withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try FileManager.default.createDirectory(at: root.appendingPathComponent("pending"), withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let key = Curve25519.Signing.PrivateKey()
        let meta: [String: Any] = ["log_id": UUID().uuidString.lowercased(), "public_key": key.publicKey.rawRepresentation.base64EncodedString(), "created_utc": now(), "format": 2, "storage_limits": limits.dictionary]
        try secureWrite(root.appendingPathComponent("signing.key"), key.rawRepresentation)
        try secureWrite(root.appendingPathComponent("identity.json"), json(meta))
        try secureWrite(root.appendingPathComponent("events.jsonl"), Data())
        let ledger = try Ledger(at: root, allowEmpty: true, evidenceReader: evidenceReader)
        _ = try ledger.commit(kind: "genesis", project: "", session: "", data: ["version": "0.3.2", "recording_enabled": false], evidence: [])
        return ledger
    }
    public init(at root: URL, allowEmpty: Bool = false, evidenceReader: ((URL) throws -> Data)? = nil) throws {
        self.root = root
        self.evidenceReader = evidenceReader ?? { try Data(contentsOf: $0) }
        metadata = try object(Data(contentsOf: root.appendingPathComponent("identity.json")))
        guard let id = metadata["log_id"] as? String, UUID(uuidString: id) != nil,
              metadata["public_key"] is String, try integer(metadata["format"]) == 2 else { throw TrapError.invalid("Invalid protected identity") }
        budget = try StorageBudget(root: root, limits: metadata["storage_limits"] == nil ? StorageLimits() : StorageLimits.decode(metadata["storage_limits"]))
        key = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(contentsOf: root.appendingPathComponent("signing.key")))
        guard key.publicKey.rawRepresentation.base64EncodedString() == metadata["public_key"] as? String else { throw TrapError.invalid("Signer identity mismatch") }
        lockFD = open(root.appendingPathComponent("writer.lock").path, O_RDWR | O_CREAT | O_NOFOLLOW, 0o600)
        guard lockFD >= 0 else { throw POSIXError(.EIO) }
        guard flock(lockFD, LOCK_EX | LOCK_NB) == 0 else { close(lockFD); throw TrapError.invalid("Another helper owns the ledger") }
        logFD = open(root.appendingPathComponent("events.jsonl").path, O_WRONLY | O_APPEND | O_NOFOLLOW)
        guard logFD >= 0 else { close(lockFD); throw POSIXError(.EIO) }
        try reload(allowEmpty: allowEmpty)
    }
    deinit { close(logFD); close(lockFD) }
    private func reload(allowEmpty: Bool) throws {
        let log = try Data(contentsOf: root.appendingPathComponent("events.jsonl"))
        guard log.isEmpty || log.last == 10 else { throw TrapError.invalid("Incomplete protected log; explicit recovery required") }
        var previous = String(repeating: "0", count: 64)
        var checkedEvidence = Set<String>()
        for line in log.split(separator: 10) {
            let raw = Data(line)
            guard let envelope = try JSONSerialization.jsonObject(with: raw) as? [String: String], envelope.count == 2,
                  Set(envelope.keys) == Set(["body_b64", "signature"]), try json(envelope) == raw else { throw TrapError.invalid("Invalid sealed envelope") }
            let bodyBytes = try bytes(envelope["body_b64"])
            let signature = try bytes(envelope["signature"])
            guard key.publicKey.isValidSignature(signature, for: eventDomain + bodyBytes) else { throw TrapError.invalid("Protected signature mismatch") }
            let body = try object(bodyBytes)
            guard try integer(body["seq"]) == records.count + 1, body["prev_hash"] as? String == previous,
                  body["log_id"] as? String == metadata["log_id"] as? String,
                  body["schema"] as? String == "agent-audit.event.v2" else { throw TrapError.invalid("Broken protected chain") }
            for hash in (body["evidence"] as? [String] ?? []) where checkedEvidence.insert(hash).inserted { _ = try readEvidence(hash) }
            records.append(envelope); bodies.append(body); previous = sha(raw)
        }
        currentHash = previous
        guard allowEmpty || bodies.first?["kind"] as? String == "genesis" else { throw TrapError.invalid("Missing protected genesis") }
        if FileManager.default.fileExists(atPath: root.appendingPathComponent("checkpoint.json").path) {
            let pin = try object(Data(contentsOf: root.appendingPathComponent("checkpoint.json")))
            let seq = try integer(pin["seq"])
            guard seq >= 1, seq <= records.count, pin["hash"] as? String == sha(try json(records[seq - 1])) else { throw TrapError.invalid("Protected checkpoint mismatch or log truncation") }
        } else if !allowEmpty { throw TrapError.invalid("Missing protected checkpoint") }
    }
    public func put(_ data: Data) throws -> String {
        guard recordingEnabled else { throw TrapError.invalid("Recording is disabled; no evidence accepted") }
        guard data.count <= 16 * 1024 * 1024 else { throw TrapError.invalid("Evidence exceeds 16 MiB") }
        let hash = sha(data), path = root.appendingPathComponent("evidence/" + sha(data))
        if FileManager.default.fileExists(atPath: path.path) { _ = try readEvidence(hash) }
        else {
            guard budget.evidenceCount < storageLimits.evidenceFiles else { throw TrapError.invalid("Protected evidence file limit reached") }
            try budget.check(data.count, records:records.count)
            try secureWrite(path, data); budget.added(data.count); budget.addedEvidence()
        }
        return hash
    }
    public func readEvidence(_ value: String) throws -> Data {
        let hash = try hex(value)
        let path = root.appendingPathComponent("evidence/" + hash)
        var info = stat()
        guard lstat(path.path, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { throw TrapError.invalid("Missing or symlinked protected evidence") }
        guard info.st_size >= 0, info.st_size <= 16 * 1024 * 1024 else { throw TrapError.invalid("Protected evidence exceeds 16 MiB") }
        let data = try evidenceReader(path)
        guard sha(data) == hash else { throw TrapError.invalid("Protected evidence was altered") }
        return data
    }
    private func normalizedEvidence(_ references: [String]) throws -> [String] {
        guard references.count <= Self.maximumEvidenceReferences else { throw TrapError.invalid("Too many evidence references; maximum is 128") }
        let unique = Array(Set(try references.map { try hex($0) })).sorted()
        var total: Int64 = 0
        for hash in unique {
            var info = stat()
            let path = root.appendingPathComponent("evidence/" + hash)
            guard lstat(path.path,&info)==0, info.st_mode & S_IFMT == S_IFREG,
                  info.st_size >= 0, info.st_size <= 16*1024*1024 else { throw TrapError.invalid("Missing, unsafe or oversized protected evidence") }
            total += info.st_size
            guard total <= Int64(Self.maximumEvidenceVerificationBytes) else { throw TrapError.invalid("Evidence verification exceeds 64 MiB per event") }
        }
        return unique
    }
    // The authority constructs sequence, timestamps and links; callers cannot select an earlier head.
    public func append(_ params: [String: Any]) throws -> [String: String] {
        guard let kind = params["kind"] as? String,
              ["capture", "capture_gap", "capture_processed", "transcript_chunk", "transcript_observed", "detector_finding", "review_opened", "review_page", "review_page_assessed", "review_completed", "spool_replayed", "recorder_started", "recorder_stopped"].contains(kind) else { throw TrapError.invalid("Sensitive or unsupported event: use authenticated approval") }
        guard try integer(params["expected_seq"]) == records.count, params["expected_hash"] as? String == headHash else { throw TrapError.invalid("Stale protected head; refresh before retry") }
        if ["capture", "capture_gap", "capture_processed", "transcript_chunk", "transcript_observed", "detector_finding", "spool_replayed"].contains(kind) && !recordingEnabled { throw TrapError.invalid("Recording is disabled") }
        guard let project = params["project"] as? String, let session = params["session"] as? String,
              let data = params["data"] as? [String: Any], let evidence = params["evidence"] as? [String] else {
            throw TrapError.invalid("Event requires project/session strings, a data object and an evidence array")
        }
        guard evidence.count <= Self.maximumEvidenceReferences else { throw TrapError.invalid("Too many evidence references; maximum is 128") }
        try validateEvent(kind:kind,project:project,session:session,data:data,evidence:evidence,head:records.count)
        if ["review_opened","review_completed"].contains(kind) {
            let through = try integer(data["through_seq"])
            guard data["through_hash"] as? String == sha(try json(records[through-1])) else { throw TrapError.invalid("Review snapshot hash mismatch") }
        }
        return try commit(kind: kind, project: project, session: session, data: data, evidence: evidence)
    }
    func commit(kind: String, project: String, session: String, data: [String: Any], evidence: [String]) throws -> [String: String] {
        if !project.isEmpty { _ = try hex(project, length: 24) }
        guard session.utf8.count <= 1024 else { throw TrapError.invalid("Session identifier too long") }
        let uniqueEvidence = try normalizedEvidence(evidence)
        let body: [String: Any] = ["schema": "agent-audit.event.v2", "seq": records.count + 1, "prev_hash": headHash,
                                  "log_id": metadata["log_id"]!, "captured_utc": now(), "kind": kind,
                                  "project": project, "session": session, "data": data, "evidence": uniqueEvidence]
        let bodyBytes = try json(body)
        guard bodyBytes.count <= 20 * 1024 * 1024 else { throw TrapError.invalid("Event exceeds limit") }
        let envelope = ["body_b64": bodyBytes.base64EncodedString(), "signature": try key.signature(for: eventDomain + bodyBytes).base64EncodedString()]
        let line = try json(envelope) + Data([10])
        let emergency = kind == "recording_changed" && (data["enabled"] as? Bool) == false
        // Reserve room for the new checkpoint and its temporary replacement too.
        let oldCheckpoint = root.appendingPathComponent("checkpoint.json")
        let oldSize = (try? oldCheckpoint.resourceValues(forKeys:[.fileSizeKey]).fileSize) ?? 0
        try budget.check(line.count + 16384, records:records.count, addingRecord:true, emergency:emergency)
        // Refuse count/size/storage excess before content I/O; each unique blob is verified once.
        for hash in uniqueEvidence { _ = try readEvidence(hash) }
        try writeAll(logFD, line)
        guard fsync(logFD) == 0 else { throw POSIXError(.EIO) }
        records.append(envelope); bodies.append(body)
        currentHash = sha(line.dropLast())
        let pin = try json(checkpoint)
        try secureWrite(oldCheckpoint, pin)
        budget.added(line.count + pin.count - oldSize)
        return envelope
    }
    public func saveChallenge(id: String, raw: Data, emergency: Bool, at date: Date) throws -> Data {
        guard raw.count <= 128*1024 else { throw TrapError.invalid("Approval challenge exceeds 128 KiB") }
        let folder = root.appendingPathComponent("pending")
        let files = try FileManager.default.contentsOfDirectory(at:folder,includingPropertiesForKeys:[.fileSizeKey])
        var count = 0
        for file in files {
            if file.lastPathComponent.hasPrefix(".write-"), UUID(uuidString:String(file.lastPathComponent.dropFirst(7))) != nil {
                // An interrupted atomic pending write is unsigned scratch, never a sealed event.
                let size = try file.resourceValues(forKeys:[.fileSizeKey]).fileSize ?? 0
                try FileManager.default.removeItem(at:file); budget.removed(size)
                continue
            }
            guard file.pathExtension == "json", UUID(uuidString:file.deletingPathExtension().lastPathComponent) != nil else { throw TrapError.invalid("Unexpected pending approval file") }
            let bytes = try Data(contentsOf:file), value = try object(bytes)
            guard let expiry = value["expires_at"] as? Double else { throw TrapError.invalid("Invalid pending approval expiry") }
            let committed = bodies.contains { body in
                ((body["data"] as? [String:Any])?["authentication"] as? [String:Any])?["challenge_id"] as? String == file.deletingPathExtension().lastPathComponent
            }
            let event = value["event"] as? [String:Any] ?? [:]
            let payload = event["data"] as? [String:Any] ?? [:]
            let stop = value["operation"] as? String == "set_recording" && payload["enabled"] as? Bool == false
            let obsoleteStop = stop && payload["previous_enabled"] as? Bool != recordingEnabled
            if expiry < date.timeIntervalSince1970 || committed || obsoleteStop {
                // Signed approval events retain the complete challenge and signature.
                try FileManager.default.removeItem(at:file); budget.removed(bytes.count)
            } else {
                if emergency && stop { return bytes } // Reuse the bounded OFF slot; never reauthorize another action.
                count += 1
            }
        }
        guard count < storageLimits.pending + (emergency ? 1 : 0) else { throw TrapError.invalid("Pending approval limit reached; wait for challenges to expire") }
        try budget.check(raw.count,records:records.count,emergency:emergency)
        try secureWrite(folder.appendingPathComponent(id+".json"),raw); budget.added(raw.count)
        return raw
    }
    public func page(after: Int, limit: Int) throws -> [[String: String]] {
        guard after >= 0, after <= records.count, limit >= 1, limit <= 100 else { throw TrapError.invalid("Invalid event range") }
        var result: [[String: String]] = [], size = 0
        for record in records.dropFirst(after).prefix(limit) {
            let count = try json(record).count
            if size + count > 28 * 1024 * 1024 && !result.isEmpty { break }
            result.append(record); size += count
        }
        return result
    }
}
