import Foundation
import CryptoKit
import RatTrapCore
import Darwin

private struct TestFailure: Error, CustomStringConvertible {
    let description: String
}

private func expect(_ condition: @autoclosure () -> Bool, _ message: String) throws {
    guard condition() else { throw TestFailure(description: message) }
}

private func expectEqual<Value: Equatable>(_ actual: Value, _ expected: Value, _ message: String) throws {
    guard actual == expected else {
        throw TestFailure(description: "\(message): expected \(expected), got \(actual)")
    }
}

private func expectThrows(_ message: String, _ body: () throws -> Void) throws {
    do {
        try body()
    } catch {
        return
    }
    throw TestFailure(description: "\(message): expected an error")
}

// Software P-256 keys below test the verifier/protocol only. They do not simulate or certify human presence.
private final class SecurityTests {
    private(set) var directory: URL?

    func setUp() throws {
        let temporary = FileManager.default.temporaryDirectory
            .appendingPathComponent("rat-trap-native-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: temporary, withIntermediateDirectories: false)
        directory = temporary
    }

    func tearDown() throws {
        guard let directory else { return }
        try FileManager.default.removeItem(at: directory)
        self.directory = nil
    }

    func ledger() throws -> Ledger {
        guard let directory else { throw TestFailure(description: "test setup did not create a directory") }
        return try Ledger.create(at: directory.appendingPathComponent("private"))
    }

    func request(_ ledger: Ledger, kind: String = "capture", data: [String: Any] = [:], evidence: [String] = []) -> [String: Any] {
        var payload = data
        if kind == "capture" {
            payload = ["event":"UserPromptSubmit", "cwd":"/synthetic-fixture", "raw_sha256":evidence.first ?? String(repeating:"0",count:64), "source_event_id":UUID().uuidString].merging(data) { _,new in new }
        }
        return ["kind": kind, "project": String(repeating: "a", count: 24), "session": "fixture",
         "data": payload, "evidence": evidence, "expected_seq": ledger.records.count, "expected_hash": ledger.headHash]
    }

    func signature(_ prepared: [String: Any], key: P256.Signing.PrivateKey) throws -> Data {
        try key.signature(for: approvalDomain + bytes(prepared["challenge_b64"])).derRepresentation
    }

    func enable(_ ledger: Ledger) throws -> (ApprovalAuthority, P256.Signing.PrivateKey) {
        let key = P256.Signing.PrivateKey()
        let authority = try ApprovalAuthority(ledger: ledger, publicKey: key.publicKey.x963Representation)
        let prepared = try authority.prepare(["operation": "set_recording", "enabled": true])
        _ = try authority.redeem(id: prepared["challenge_id"] as! String,
                                 signature: signature(prepared, key: key), trustedApprovalPeer: true)
        return (authority, key)
    }

    func testFreshStoreIsOffAndRejectsEvidenceAndCapture() throws {
        let value = try ledger()
        try expect(!value.recordingEnabled, "fresh ledger must start with recording off")
        try expectThrows("evidence write while recording is off") { _ = try value.put(Data("must not be recorded".utf8)) }
        try expectThrows("capture append while recording is off") { _ = try value.append(request(value)) }
        try expectEqual(value.records.count, 1, "fresh ledger record count")
        guard let directory else { throw TestFailure(description: "test setup directory disappeared") }
        let evidenceCount = try FileManager.default.contentsOfDirectory(
            atPath: directory.appendingPathComponent("private/evidence").path
        ).count
        try expectEqual(evidenceCount, 0, "evidence must remain empty while recording is off")
    }

    func testSensitiveKindsCannotUseGenericAppend() throws {
        let value = try ledger()
        for kind in ["constraint_approved", "recording_changed", "owner_decision", "key_rotated", "genesis"] {
            try expectThrows("generic append of sensitive kind \(kind)") { _ = try value.append(request(value, kind: kind)) }
        }
        try expectEqual(value.records.count, 1, "sensitive generic appends must not change the ledger")
    }

    func testGenericAppendRejectsMalformedFieldTypes() throws {
        let value = try ledger()
        _ = try enable(value)

        var malformed = request(value)
        malformed["data"] = "not an object"
        try expectThrows("string data field") { _ = try value.append(malformed) }

        malformed = request(value)
        malformed["evidence"] = "not an array"
        try expectThrows("string evidence field") { _ = try value.append(malformed) }

        malformed = request(value)
        malformed["project"] = 7
        try expectThrows("numeric project field") { _ = try value.append(malformed) }

        malformed = request(value)
        malformed["session"] = true
        try expectThrows("boolean session field") { _ = try value.append(malformed) }

        malformed = request(value)
        malformed["expected_seq"] = String(value.records.count)
        try expectThrows("string expected_seq field") { _ = try value.append(malformed) }

        malformed = request(value)
        malformed["expected_hash"] = 1
        try expectThrows("numeric expected_hash field") { _ = try value.append(malformed) }

        malformed = request(value)
        malformed["kind"] = 1
        try expectThrows("numeric kind field") { _ = try value.append(malformed) }

        try expectEqual(value.records.count, 2, "malformed append requests must not change the ledger")
    }

    func testTrustedApprovalIsSingleUseAndRecordingCanBeDisabled() throws {
        let value = try ledger(), key = P256.Signing.PrivateKey()
        let authority = try ApprovalAuthority(ledger: value, publicKey: key.publicKey.x963Representation)
        try expectThrows("numeric 1 is not a Boolean recording permission") {
            _ = try authority.prepare(["operation": "set_recording", "enabled": 1])
        }
        let prepared = try authority.prepare(["operation": "set_recording", "enabled": true])
        let id = prepared["challenge_id"] as! String
        let sig = try signature(prepared, key: key)
        try expectThrows("approval from an untrusted peer") {
            _ = try authority.redeem(id: id, signature: sig, trustedApprovalPeer: false)
        }
        _ = try authority.redeem(id: id, signature: sig, trustedApprovalPeer: true)
        let count = value.records.count
        _ = try authority.redeem(id: id, signature: sig, trustedApprovalPeer: true)
        try expectEqual(value.records.count, count, "redeeming one challenge twice must not append another event")
        try expect(value.recordingEnabled, "valid approval must enable recording")
        let stop = try authority.prepare(["operation": "set_recording", "enabled": false])
        _ = try authority.redeem(id: stop["challenge_id"] as! String,
                                 signature: signature(stop, key: key), trustedApprovalPeer: true)
        try expect(!value.recordingEnabled, "valid disable approval must turn recording off")
        try expectThrows("evidence write after recording is disabled") { _ = try value.put(Data("off again".utf8)) }
    }

    func testExpiredAndWrongKeyApprovalsAreRejected() throws {
        let value = try ledger(), key = P256.Signing.PrivateKey()
        let authority = try ApprovalAuthority(ledger: value, publicKey: key.publicKey.x963Representation)
        let expired = try authority.prepare(["operation": "set_recording", "enabled": true],
                                            at: Date(timeIntervalSince1970: 0))
        try expectThrows("expired approval") {
            _ = try authority.redeem(id: expired["challenge_id"] as! String,
                                     signature: signature(expired, key: key), trustedApprovalPeer: true,
                                     at: Date(timeIntervalSince1970: 121))
        }
        let fresh = try authority.prepare(["operation": "set_recording", "enabled": true])
        try expectThrows("signature from the wrong key") {
            _ = try authority.redeem(id: fresh["challenge_id"] as! String,
                                     signature: signature(fresh, key: P256.Signing.PrivateKey()),
                                     trustedApprovalPeer: true)
        }
        try expectThrows("malformed approval signature") {
            _ = try authority.redeem(id: fresh["challenge_id"] as! String,
                                     signature: Data([1, 2, 3]), trustedApprovalPeer: true)
        }
        try expect(!value.recordingEnabled, "invalid approvals must leave recording off")
    }

    func testMutationOfActionAfterSignatureFails() throws {
        let value = try ledger(), key = P256.Signing.PrivateKey()
        let authority = try ApprovalAuthority(ledger: value, publicKey: key.publicKey.x963Representation)
        let prepared = try authority.prepare(["operation": "set_recording", "enabled": true])
        let sig = try signature(prepared, key: key), id = prepared["challenge_id"] as! String
        let path = value.root.appendingPathComponent("pending/" + id + ".json")
        var challenge = try object(Data(contentsOf: path))
        var event = challenge["event"] as! [String: Any]
        var data = event["data"] as! [String: Any]
        data["enabled"] = false
        event["data"] = data
        challenge["event"] = event
        try secureWrite(path, json(challenge))
        try expectThrows("mutated action after signature") {
            _ = try authority.redeem(id: id, signature: sig, trustedApprovalPeer: true)
        }
        try expectEqual(value.records.count, 1, "mutated challenge must not append an event")
    }

    func testUnrelatedAppendsDoNotInvalidateExactApprovedAction() throws {
        let value = try ledger(), key = P256.Signing.PrivateKey()
        let authority = try ApprovalAuthority(ledger: value, publicKey: key.publicKey.x963Representation)
        let prepared = try authority.prepare(["operation": "set_recording", "enabled": true])
        _ = try value.append(request(value, kind: "recorder_started"))
        _ = try authority.redeem(id: prepared["challenge_id"] as! String,
                                 signature: signature(prepared, key: key), trustedApprovalPeer: true)
        try expect(value.recordingEnabled, "unrelated append must not invalidate the exact approved action")
    }

    func testChangedPermissionPreconditionRequiresNewApproval() throws {
        let value = try ledger(), key = P256.Signing.PrivateKey()
        let authority = try ApprovalAuthority(ledger: value, publicKey: key.publicKey.x963Representation)
        let first = try authority.prepare(["operation": "set_recording", "enabled": true])
        let second = try authority.prepare(["operation": "set_recording", "enabled": true])
        _ = try authority.redeem(id: first["challenge_id"] as! String,
                                 signature: signature(first, key: key), trustedApprovalPeer: true)
        try expectThrows("stale precondition requires a fresh approval") {
            _ = try authority.redeem(id: second["challenge_id"] as! String,
                                     signature: signature(second, key: key), trustedApprovalPeer: true)
        }
    }

    func testConstraintComesFromAuthoritativeProposalAndCannotBeDoubleApproved() throws {
        let value = try ledger(), key = P256.Signing.PrivateKey()
        let project = String(repeating: "a", count: 24)
        let authority = try ApprovalAuthority(ledger: value, publicKey: key.publicKey.x963Representation)
        _ = try value.append(request(value, kind: "review_completed", data: [
            "review_id":"synthetic-native-review", "after_seq":0, "through_seq":value.records.count, "through_hash":value.headHash,
            "summary":"Synthetic fixture only", "reviewer_as_reported":"native fixture", "findings":[],
            "constraints": [["rule": "DO NOT weaken tests.", "scope": "Bug fixes", "finding_ids": ["finding-1"]]]
        ]))
        let prepared = try authority.prepare(["operation": "approve_constraint", "project": project,
                                              "review_seq": 2, "proposal_index": 0,
                                              "approval_exact": "Approve this rule.", "rule": "attacker substitute"])
        let challenge = try object(bytes(prepared["challenge_b64"]))
        let event = challenge["event"] as! [String: Any]
        let eventData = event["data"] as! [String: Any]
        try expectEqual(eventData["rule"] as? String, "DO NOT weaken tests.",
                        "approved constraint must come from the authoritative proposal")
        _ = try authority.redeem(id: prepared["challenge_id"] as! String,
                                 signature: signature(prepared, key: key), trustedApprovalPeer: true)
        try expectEqual(value.bodies.last?["kind"] as? String, "constraint_approved",
                        "approval must append a constraint_approved event")
        try expectThrows("duplicate approval") {
            _ = try authority.prepare(["operation": "approve_constraint", "project": project,
                                      "review_seq": 2, "proposal_index": 0, "approval_exact": "Again"])
        }
    }

    func testStaleHeadAndMissingEvidenceAreRejected() throws {
        let value = try ledger()
        _ = try enable(value)
        let stale = request(value)
        let hash = try value.put(Data("evidence".utf8))
        _ = try value.append(request(value, evidence: [hash]))
        try expectThrows("append against a stale ledger head") { _ = try value.append(stale) }
        try expectThrows("append referencing missing evidence") {
            _ = try value.append(request(value, evidence: [String(repeating: "0", count: 64)]))
        }
        try expectThrows("read evidence outside the protected evidence directory") {
            _ = try value.readEvidence("../signing.key")
        }
    }

    func testMalformedPayloadsNeverReachSignedHistory() throws {
        let value = try ledger()
        let bad: [(String,[String:Any])] = [
            ("review_completed",[:]),
            ("review_completed",["review_id":"r","after_seq":0,"through_seq":1,"through_hash":value.headHash,"summary":"s","reviewer_as_reported":"r","findings":[],"constraints":[["rule":7,"scope":"s","finding_ids":[]]]]),
            ("review_page",["review_id":"r","page_id":"p","after_seq":0,"next_after_seq":1,"returned_event_seqs":[1],"has_more":1]),
            ("transcript_chunk",["path":"/fixture","inode":[1,2],"start":4,"end":2,"sha256":String(repeating:"0",count:64)]),
            ("detector_finding",["source_capture_seq":1,"source_seqs":"invalid","stage":"edit","engine":"fixture","findings":[]])
        ]
        for (kind,data) in bad { try expectThrows("invalid payload \(kind)") { _ = try value.append(request(value,kind:kind,data:data)) } }
        try expectEqual(value.records.count,1,"rejected payloads must not be signed")
    }

    func testStorageBudgetsRejectGrowthAndReserveDisable() throws {
        guard let directory else { throw TestFailure(description:"missing directory") }
        let limits = StorageLimits(bytes:96*1024,reserve:32*1024,records:6,reservedRecords:2,evidenceFiles:1,pending:2,freeReserve:0)
        var value: Ledger? = try Ledger.create(at:directory.appendingPathComponent("bounded"),limits:limits)
        let (authority,key) = try enable(value!)
        let blob=Data(repeating:7,count:1024)
        let hash=try value!.put(blob)
        try expectEqual(try value!.put(blob),hash,"deduplicated evidence must not consume another file")
        try expectThrows("evidence count cap") { _ = try value!.put(Data([8])) }
        _ = try value!.append(request(value!,kind:"recorder_started"))
        _ = try value!.append(request(value!,kind:"recorder_stopped"))
        try expectThrows("normal record budget") { _ = try value!.append(request(value!,kind:"recorder_stopped")) }
        let off=try authority.prepare(["operation":"set_recording","enabled":false])
        _ = try authority.redeem(id:off["challenge_id"] as! String,signature:signature(off,key:key),trustedApprovalPeer:true)
        try expect(!value!.recordingEnabled,"OFF must retain reserved record capacity")
        // A second independent store below checks persistence without keeping authority's writer alive.
        value = nil
        let second = try Ledger.create(at:directory.appendingPathComponent("bytes"),limits:limits)
        let (byteAuthority,byteKey) = try enable(second)
        try expectThrows("byte budget before evidence write") { _ = try second.put(Data(repeating:9,count:64*1024)) }
        try expectEqual(try FileManager.default.contentsOfDirectory(atPath:second.root.appendingPathComponent("evidence").path).count,0,"rejected evidence creates no file")
        _ = try second.put(Data(repeating:3,count:44*1024))
        try expectThrows("normal byte budget protects OFF reserve") {
            _ = try second.append(request(second,kind:"recorder_started",data:["padding":String(repeating:"x",count:4000)]))
        }
        let byteOff=try byteAuthority.prepare(["operation":"set_recording","enabled":false])
        _ = try byteAuthority.redeem(id:byteOff["challenge_id"] as! String,signature:signature(byteOff,key:byteKey),trustedApprovalPeer:true)
        try expect(!second.recordingEnabled,"byte reserve permits OFF at normal budget exhaustion")
    }

    func testPendingApprovalsAreBoundedExpireAndKeepOffSlot() throws {
        guard let directory else { throw TestFailure(description:"missing directory") }
        let limits=StorageLimits(bytes:128*1024,reserve:32*1024,records:100,reservedRecords:4,evidenceFiles:10,pending:2,freeReserve:0)
        let value=try Ledger.create(at:directory.appendingPathComponent("pending-budget"),limits:limits)
        let key=P256.Signing.PrivateKey(), date=Date(timeIntervalSince1970:1000)
        let authority=try ApprovalAuthority(ledger:value,publicKey:key.publicKey.x963Representation)
        for _ in 0..<2 { _ = try authority.prepare(["operation":"set_recording","enabled":true],at:date) }
        try expectThrows("pending count") { _ = try authority.prepare(["operation":"set_recording","enabled":true],at:date) }
        let off=try authority.prepare(["operation":"set_recording","enabled":false],at:date)
        let reused=try authority.prepare(["operation":"set_recording","enabled":false],at:date)
        try expectEqual(off["challenge_id"] as? String,reused["challenge_id"] as? String,"OFF slot is reused rather than growing")
        let later=try authority.prepare(["operation":"set_recording","enabled":true],at:date.addingTimeInterval(121))
        try expect(later["challenge_id"] != nil,"new request after expiry")
        try expectEqual(try FileManager.default.contentsOfDirectory(atPath:value.root.appendingPathComponent("pending").path).count,1,"expired unsigned challenges pruned")
    }

    func testStorageLimitMetadataPersistsOnReopen() throws {
        guard let directory else { throw TestFailure(description:"missing directory") }
        let root=directory.appendingPathComponent("reopened-budget")
        let limits=StorageLimits(bytes:128*1024,reserve:32*1024,records:10,reservedRecords:2,evidenceFiles:3,pending:2,freeReserve:0)
        do {
            let value=try Ledger.create(at:root,limits:limits)
            try expectEqual(value.storageLimits.pending,2,"fixture budget")
            _ = try enable(value)
            for n in UInt8(1)...UInt8(3) { _ = try value.put(Data([n])) }
        }
        let scratch=root.appendingPathComponent("pending/.write-"+UUID().uuidString)
        try Data("interrupted unsigned challenge".utf8).write(to:scratch)
        let reopened=try Ledger(at:root)
        let approvalKey=P256.Signing.PrivateKey()
        let authority=try ApprovalAuthority(ledger:reopened,publicKey:approvalKey.publicKey.x963Representation)
        _ = try authority.prepare(["operation":"set_recording","enabled":false])
        try expect(!FileManager.default.fileExists(atPath:scratch.path),"interrupted unsigned pending write removed after restart")
        try expectEqual(reopened.storageLimits.evidenceFiles,3,"persistent evidence budget")
        try expectEqual(reopened.storageLimits.bytes,128*1024,"persistent byte budget")
        try expectThrows("evidence file count remains enforced after reopening") { _ = try reopened.put(Data([4])) }
    }

    func testDuplicateEvidenceIsReadOnceAndOversizedListsNeverRead() throws {
        guard let directory else { throw TestFailure(description:"missing directory") }
        var reads=0
        let value=try Ledger.create(at:directory.appendingPathComponent("reference-work"),evidenceReader:{ path in
            reads += 1; return try Data(contentsOf:path)
        })
        let (authority,key)=try enable(value)
        let hash=try value.put(Data("real immutable fixture bytes".utf8))
        let off=try authority.prepare(["operation":"set_recording","enabled":false])
        _ = try authority.redeem(id:off["challenge_id"] as! String,signature:signature(off,key:key),trustedApprovalPeer:true)
        reads=0
        _ = try value.append(request(value,kind:"review_opened",data:["review_id":"duplicates","after_seq":0,"through_seq":value.records.count,"through_hash":value.headHash],evidence:Array(repeating:hash,count:128)))
        try expectEqual(reads,1,"128 references to one real blob cause exactly one content read")
        try expectEqual(value.bodies.last?["evidence"] as? [String],[hash],"signed references are canonical and unique")
        let count=value.records.count
        reads=0
        // A now-corrupt blob must not be read at all when the request is over the count limit.
        try Data("changed fixture".utf8).write(to:value.root.appendingPathComponent("evidence/"+hash))
        do {
            _ = try value.append(request(value,kind:"recorder_started",evidence:Array(repeating:hash,count:129)))
            throw TestFailure(description:"oversized reference list accepted")
        } catch let error as TrapError { try expect(error.description.contains("Too many evidence references"),"count cap wins before content verification") }
        try expectEqual(reads,0,"rejected reference list performs no content I/O")
        try expectEqual(value.records.count,count,"rejected list does not append")
        try expectThrows("single corrupt blob still rejected") { _ = try value.append(request(value,kind:"recorder_started",evidence:[hash])) }
        try expectEqual(reads,1,"accepted-size unique references are actually verified")
    }

    func testEvidenceByteWorkIsBoundedBeforeAnyContentRead() throws {
        guard let directory else { throw TestFailure(description:"missing directory") }
        var reads=0
        let value=try Ledger.create(at:directory.appendingPathComponent("byte-work"),evidenceReader:{ _ in
            reads += 1; throw TrapError.invalid("test reader reached")
        })
        _ = try enable(value)
        var hashes:[String]=[]
        for n in UInt8(1)...UInt8(5) { hashes.append(try value.put(Data([n]))) }
        // Sparse, deliberately invalid fixtures exercise metadata preflight without large reads.
        for hash in hashes {
            let file=try FileHandle(forWritingTo:value.root.appendingPathComponent("evidence/"+hash))
            try file.truncate(atOffset:16*1024*1024);try file.close()
        }
        do {
            _ = try value.append(request(value,kind:"recorder_started",evidence:hashes))
            throw TestFailure(description:"80 MiB evidence work accepted")
        } catch let error as TrapError { try expect(error.description.contains("64 MiB"),"aggregate verification limit checked first") }
        try expectEqual(reads,0,"over-budget blobs never reach content reader")
        do {
            _ = try value.append(request(value,kind:"recorder_started",evidence:Array(hashes.prefix(4))))
            throw TestFailure(description:"test reader should stop verification")
        } catch let error as TrapError { try expectEqual(error.description,"test reader reached","64 MiB boundary passes metadata gate") }
        try expectEqual(reads,1,"boundary request reaches content validation")
        try expectEqual(value.records.count,2,"failed evidence checks never append")
    }

    func testReopenVerifiesRepeatedBlobOnceAndDetectsTampering() throws {
        guard let directory else { throw TestFailure(description:"missing directory") }
        let root=directory.appendingPathComponent("reopen-reference-work")
        var hash=""
        do {
            let value=try Ledger.create(at:root)
            _ = try enable(value)
            hash=try value.put(Data("restart evidence".utf8))
            for _ in 0..<3 { _ = try value.append(request(value,kind:"recorder_started",evidence:[hash,hash])) }
        }
        var reads=0
        do {
            let reopened=try Ledger(at:root,evidenceReader:{path in reads += 1;return try Data(contentsOf:path)})
            try expectEqual(reopened.records.count,5,"all records reload")
            try expectEqual(reads,1,"restart verifies each immutable blob once across history")
        }
        try Data("tampered restart evidence".utf8).write(to:root.appendingPathComponent("evidence/"+hash))
        try expectThrows("restart still detects modified evidence") { _ = try Ledger(at:root) }
        try Data("restart evidence".utf8).write(to:root.appendingPathComponent("evidence/"+hash))
        let restored=try Ledger(at:root)
        try expectEqual(restored.records.count,5,"failed evidence verification releases the writer lock")
    }

    func testIndependentSignerLockAndOwnershipGuard() throws {
        let value = try ledger()
        try expectThrows("second writer opening the same ledger") { _ = try Ledger(at: value.root) }
        guard let directory else { throw TestFailure(description: "test setup directory disappeared") }
        try expectThrows("untrusted store directory ownership") { try assertProtected(directory.path, directory: true) }
        try expect(value.checkpoint["private_key"] == nil, "checkpoint must not expose private key material")
        try expect(value.checkpoint["signing_key"] == nil, "checkpoint must not expose signing key material")
    }
    func testExtendedACLWriteGrantsAreRejected() throws {
        guard let directory else { throw TestFailure(description: "missing fixture directory") }
        try assertNoACLGrants(directory.path, writeOnly: true)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/chmod")
        process.arguments = ["+a", "user:\(NSUserName()) allow write,append,delete", directory.path]
        try process.run(); process.waitUntilExit()
        try expectEqual(process.terminationStatus, 0, "fixture ACL setup")
        try expectThrows("extended write grant") { try assertNoACLGrants(directory.path, writeOnly: true) }
        try expectThrows("any grant on private key path") { try assertNoACLGrants(directory.path, writeOnly: false) }
    }

    func testCorruptLogIsNotSilentlyRecovered() throws {
        guard let directory else { throw TestFailure(description: "test setup directory disappeared") }
        let privateDirectory = directory.appendingPathComponent("private")
        _ = try Ledger.create(at: privateDirectory)
        let log = privateDirectory.appendingPathComponent("events.jsonl")
        var data = try Data(contentsOf: log)
        data.removeLast()
        try data.write(to: log)
        try expectThrows("truncated protected log") { _ = try Ledger(at: privateDirectory) }
    }

    func testFixtureExportForPythonVerifier() throws {
        let value = try ledger()
        _ = try enable(value)
        let hash = try value.put(Data("exact native bytes\n".utf8))
        _ = try value.append(request(value, data: ["float": 1.0, "small": 0.000001,
                                                   "unicode": "雪 / café", "bool": true], evidence: [hash]))
        try expect(FileManager.default.fileExists(atPath: value.root.appendingPathComponent("signing.key").path),
                   "fixture ledger must contain its private signing key")
        try expect(value.checkpoint["signing_key"] == nil, "checkpoint must omit the private signing key")
        guard let output = ProcessInfo.processInfo.environment["RATTRAP_INTEROP_DIR"] else { return }
        let destination = URL(fileURLWithPath: output)
        try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: destination.appendingPathComponent("evidence"), withIntermediateDirectories: true)
        for file in ["identity.json", "events.jsonl", "checkpoint.json", "evidence/" + hash] {
            try FileManager.default.copyItem(at: value.root.appendingPathComponent(file),
                                             to: destination.appendingPathComponent(file))
        }
        try expect(!FileManager.default.fileExists(atPath: destination.appendingPathComponent("signing.key").path),
                   "Python verifier fixture must not export the private signing key")
    }
}

private enum SecurityTestRunner {
    static func main() {
        let tests: [(String, (SecurityTests) throws -> Void)] = [
            ("testFreshStoreIsOffAndRejectsEvidenceAndCapture", { try $0.testFreshStoreIsOffAndRejectsEvidenceAndCapture() }),
            ("testSensitiveKindsCannotUseGenericAppend", { try $0.testSensitiveKindsCannotUseGenericAppend() }),
            ("testGenericAppendRejectsMalformedFieldTypes", { try $0.testGenericAppendRejectsMalformedFieldTypes() }),
            ("testTrustedApprovalIsSingleUseAndRecordingCanBeDisabled", { try $0.testTrustedApprovalIsSingleUseAndRecordingCanBeDisabled() }),
            ("testExpiredAndWrongKeyApprovalsAreRejected", { try $0.testExpiredAndWrongKeyApprovalsAreRejected() }),
            ("testMutationOfActionAfterSignatureFails", { try $0.testMutationOfActionAfterSignatureFails() }),
            ("testUnrelatedAppendsDoNotInvalidateExactApprovedAction", { try $0.testUnrelatedAppendsDoNotInvalidateExactApprovedAction() }),
            ("testChangedPermissionPreconditionRequiresNewApproval", { try $0.testChangedPermissionPreconditionRequiresNewApproval() }),
            ("testConstraintComesFromAuthoritativeProposalAndCannotBeDoubleApproved", { try $0.testConstraintComesFromAuthoritativeProposalAndCannotBeDoubleApproved() }),
            ("testStaleHeadAndMissingEvidenceAreRejected", { try $0.testStaleHeadAndMissingEvidenceAreRejected() }),
            ("testMalformedPayloadsNeverReachSignedHistory", { try $0.testMalformedPayloadsNeverReachSignedHistory() }),
            ("testStorageBudgetsRejectGrowthAndReserveDisable", { try $0.testStorageBudgetsRejectGrowthAndReserveDisable() }),
            ("testPendingApprovalsAreBoundedExpireAndKeepOffSlot", { try $0.testPendingApprovalsAreBoundedExpireAndKeepOffSlot() }),
            ("testStorageLimitMetadataPersistsOnReopen", { try $0.testStorageLimitMetadataPersistsOnReopen() }),
            ("testDuplicateEvidenceIsReadOnceAndOversizedListsNeverRead", { try $0.testDuplicateEvidenceIsReadOnceAndOversizedListsNeverRead() }),
            ("testEvidenceByteWorkIsBoundedBeforeAnyContentRead", { try $0.testEvidenceByteWorkIsBoundedBeforeAnyContentRead() }),
            ("testReopenVerifiesRepeatedBlobOnceAndDetectsTampering", { try $0.testReopenVerifiesRepeatedBlobOnceAndDetectsTampering() }),
            ("testIndependentSignerLockAndOwnershipGuard", { try $0.testIndependentSignerLockAndOwnershipGuard() }),
            ("testExtendedACLWriteGrantsAreRejected", { try $0.testExtendedACLWriteGrantsAreRejected() }),
            ("testCorruptLogIsNotSilentlyRecovered", { try $0.testCorruptLogIsNotSilentlyRecovered() }),
            ("testFixtureExportForPythonVerifier", { try $0.testFixtureExportForPythonVerifier() })
        ]

        var failures = 0
        for (name, test) in tests {
            let suite = SecurityTests()
            do {
                try suite.setUp()
            } catch {
                failures += 1
                print("FAIL \(name): setup: \(error)")
                try? suite.tearDown()
                continue
            }

            do {
                try test(suite)
            } catch {
                failures += 1
                print("FAIL \(name): \(error)")
                do {
                    try suite.tearDown()
                } catch {
                    print("FAIL \(name): teardown after failure: \(error)")
                }
                continue
            }

            do {
                try suite.tearDown()
                print("PASS \(name)")
            } catch {
                failures += 1
                print("FAIL \(name): teardown: \(error)")
            }
        }

        print("\(tests.count - failures)/\(tests.count) native security checks passed")
        if failures > 0 { exit(EXIT_FAILURE) }
    }
}

@main
private enum Main {
    static func main() {
        SecurityTestRunner.main()
    }
}
