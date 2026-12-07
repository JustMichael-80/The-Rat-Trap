import Foundation
import CryptoKit

public final class ApprovalAuthority {
    public let ledger: Ledger
    public let approvalPublicKey: P256.Signing.PublicKey
    public init(ledger: Ledger, publicKey: Data) throws {
        self.ledger = ledger
        self.approvalPublicKey = try P256.Signing.PublicKey(x963Representation: publicKey)
    }
    private func pendingPath(_ id: String) throws -> URL {
        guard let uuid = UUID(uuidString: id), uuid.uuidString.lowercased() == id else { throw TrapError.invalid("Invalid approval challenge ID") }
        return ledger.root.appendingPathComponent("pending/" + id + ".json")
    }
    private func operationEvent(_ params: [String: Any]) throws -> [String: Any] {
        guard let operation = params["operation"] as? String else { throw TrapError.invalid("Approval operation required") }
        var event: [String: Any]
        switch operation {
        case "approve_constraint":
            let project = try hex(params["project"], length: 24)
            let reviewSeq = try integer(params["review_seq"]), index = try integer(params["proposal_index"])
            guard reviewSeq > 0, reviewSeq <= ledger.bodies.count else { throw TrapError.invalid("Unknown review") }
            let review = ledger.bodies[reviewSeq - 1]
            guard review["kind"] as? String == "review_completed", review["project"] as? String == project,
                  let data = review["data"] as? [String: Any], let proposals = data["constraints"] as? [[String: Any]],
                  index < proposals.count, let text = params["approval_exact"] as? String,
                  !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, text.utf8.count <= 20000 else { throw TrapError.invalid("Invalid source proposal or approval text") }
            guard !ledger.bodies.contains(where: { body in
                let d = body["data"] as? [String: Any] ?? [:]
                return body["kind"] as? String == "constraint_approved" && body["project"] as? String == project &&
                       (d["review_seq"] as? NSNumber)?.intValue == reviewSeq && (d["proposal_index"] as? NSNumber)?.intValue == index
            }) else { throw TrapError.invalid("Constraint already approved") }
            var proposal = proposals[index]
            try validateEvent(kind:"review_completed", project:project, session:review["session"] as? String ?? "",
                              data:data, evidence:review["evidence"] as? [String] ?? [], head:reviewSeq-1)
            guard let rule = proposal["rule"] as? String, rule.hasPrefix("DO NOT "), proposal["scope"] is String,
                  proposal["finding_ids"] is [String] else { throw TrapError.invalid("Malformed authoritative proposal") }
            proposal["status"] = "active"; proposal["review_seq"] = reviewSeq; proposal["proposal_index"] = index; proposal["approval_exact"] = text
            event = ["kind": "constraint_approved", "project": project, "session": "", "data": proposal]
        case "set_recording":
            let enabled = try boolean(params["enabled"])
            event = ["kind": "recording_changed", "project": "", "session": "", "data": ["enabled": enabled, "previous_enabled": ledger.recordingEnabled]]
        default:
            throw TrapError.invalid("Unsupported sensitive operation")
        }
        return event
    }
    public func prepare(_ params: [String: Any], at date: Date = Date()) throws -> [String: Any] {
        let event = try operationEvent(params)
        let operation = params["operation"] as! String // Validated by operationEvent.
        let id = UUID().uuidString.lowercased()
        let challenge: [String: Any] = ["schema": "rat-trap.approval.v1", "challenge_id": id,
                                      "log_id": ledger.metadata["log_id"]!, "head_seq": ledger.records.count,
                                      "head_hash": ledger.headHash, "issued_at": date.timeIntervalSince1970,
                                      "expires_at": date.addingTimeInterval(120).timeIntervalSince1970,
                                      "operation": operation, "event": event, "request": params]
        let raw = try json(challenge)
        let stored = try ledger.saveChallenge(id:id, raw:raw, emergency:operation == "set_recording" && (params["enabled"] as? Bool) == false, at:date)
        let accepted = try object(stored)
        return ["challenge_id": accepted["challenge_id"]!, "challenge_b64": stored.base64EncodedString(), "challenge_sha256": sha(stored)]
    }
    public func challenge(_ id: String, at date: Date = Date()) throws -> [String: Any] {
        let path = try pendingPath(id)
        guard FileManager.default.fileExists(atPath: path.path) else { throw TrapError.invalid("Unknown approval challenge") }
        let raw = try Data(contentsOf: path)
        let value = try object(raw)
        guard let expiry = value["expires_at"] as? Double, date.timeIntervalSince1970 <= expiry else { throw TrapError.invalid("Approval expired; request a new challenge") }
        return ["challenge_id": id, "challenge_b64": raw.base64EncodedString(), "challenge_sha256": sha(raw)]
    }
    public func result(_ id: String) throws -> [String: Any] {
        _ = try pendingPath(id)
        if let index = ledger.bodies.firstIndex(where: { body in
            let data = body["data"] as? [String: Any] ?? [:]
            return (data["authentication"] as? [String: Any])?["challenge_id"] as? String == id
        }) { return ["approved": true, "record": ledger.records[index]] }
        return ["approved": false]
    }
    public func redeem(id: String, signature: Data, trustedApprovalPeer: Bool, at date: Date = Date()) throws -> [String: Any] {
        guard trustedApprovalPeer else { throw TrapError.invalid("Only the pinned native approval app may redeem approvals") }
        // A committed result is an idempotent receipt, never permission to repeat the action.
        let committed = try result(id)
        if committed["approved"] as? Bool == true { return committed }
        let path = try pendingPath(id)
        guard FileManager.default.fileExists(atPath: path.path) else { throw TrapError.invalid("Unknown approval challenge") }
        let raw = try Data(contentsOf: path), challenge = try object(raw)
        let headSeq = try integer(challenge["head_seq"])
        guard let expiry = challenge["expires_at"] as? Double, date.timeIntervalSince1970 <= expiry,
              headSeq >= 1, headSeq <= ledger.records.count,
              challenge["head_hash"] as? String == sha(try json(ledger.records[headSeq - 1])),
              challenge["log_id"] as? String == ledger.metadata["log_id"] as? String else { throw TrapError.invalid("Expired or stale approval; confirm the current action again") }
        guard let sig = try? P256.Signing.ECDSASignature(derRepresentation: signature) else { throw TrapError.invalid("Malformed approval signature") }
        guard approvalPublicKey.isValidSignature(sig, for: approvalDomain + raw) else { throw TrapError.invalid("Invalid user-presence approval signature") }
        guard let event = challenge["event"] as? [String: Any], let kind = event["kind"] as? String,
              ["constraint_approved", "recording_changed"].contains(kind), var data = event["data"] as? [String: Any] else { throw TrapError.invalid("Invalid protected operation") }
        guard let request = challenge["request"] as? [String: Any], try json(operationEvent(request)) == json(event) else { throw TrapError.invalid("The approved action's preconditions changed") }
        data["authentication"] = ["challenge_id": id, "challenge_b64": raw.base64EncodedString(),
                                  "signature_b64": signature.base64EncodedString(),
                                  "approval_public_key_b64": approvalPublicKey.x963Representation.base64EncodedString(),
                                  "mechanism": "Secure Enclave userPresence; pinned native app"]
        let record = try ledger.commit(kind: kind, project: event["project"] as? String ?? "", session: "", data: data, evidence: [])
        // Keep pending bytes as evidence of the action; replay returns only the existing receipt.
        return ["approved": true, "record": record]
    }
}
