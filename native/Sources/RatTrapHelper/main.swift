import Foundation
import CryptoKit
import Darwin
import RatTrapCore

func provision(uid: UInt32) throws {
    guard geteuid() == 0, uid != 0 else { throw TrapError.invalid("Provisioning requires an administrator and a non-root operator UID") }
    try assertProtected(basePath, directory: true)
    try assertProtected("/Library/PrivilegedHelperTools/com.chronodyne.rattrap", directory: false)
    try assertProtected(approvalExecutable, directory: false)
    let configPath = URL(fileURLWithPath: basePath + "/public.json")
    guard !FileManager.default.fileExists(atPath: configPath.path), !FileManager.default.fileExists(atPath: basePath + "/private") else { throw TrapError.invalid("Refusing to overwrite provisioned keys or configuration") }
    let enrollment = try object(FileHandle.standardInput.readDataToEndOfFile())
    let publicBytes = try bytes(enrollment["approval_public_key_b64"])
    let message = enrollmentMessage(uid: uid, publicKey: publicBytes)
    guard try bytes(enrollment["enrollment_message_b64"]) == message,
          try P256.Signing.PublicKey(x963Representation: publicBytes).isValidSignature(
            P256.Signing.ECDSASignature(derRepresentation: bytes(enrollment["enrollment_signature_b64"])), for: message)
    else { throw TrapError.invalid("Invalid native enrollment proof") }
    let ledger = try Ledger.create(at: URL(fileURLWithPath: basePath + "/private"))
    var config = ledger.metadata
    config["operator_uid"] = uid
    config["approval_public_key_b64"] = publicBytes.base64EncodedString()
    config["approval_app_cdhash"] = try executableHash(approvalExecutable)
    try secureWrite(configPath, json(config))
    guard chmod(configPath.path, 0o644) == 0 else { throw POSIXError(.EIO) }
    print(String(decoding: try json(["provisioned": true, "recording_enabled": false, "log_id": ledger.metadata["log_id"]!]), as: UTF8.self))
}
func serve() throws {
    guard geteuid() == 0 else { throw TrapError.invalid("Protected helper must run as root; no user-owned fallback") }
    try assertProtected(basePath + "/public.json", directory: false)
    try assertProtected(basePath + "/private", directory: true)
    try assertProtected(basePath + "/private/signing.key", directory: false)
    try assertPrivateMode(basePath + "/private", mode: 0o700)
    try assertPrivateMode(basePath + "/private/signing.key", mode: 0o600)
    try assertPrivateMode(basePath + "/private/events.jsonl", mode: 0o600)
    try assertPrivateMode(basePath + "/private/checkpoint.json", mode: 0o600)
    try assertProtected("/Library/PrivilegedHelperTools/com.chronodyne.rattrap", directory: false)
    try assertProtected(approvalExecutable, directory: false)
    let config = try object(Data(contentsOf: URL(fileURLWithPath: basePath + "/public.json")))
    let operatorUID = try integer(config["operator_uid"])
    let ledger = try Ledger(at: URL(fileURLWithPath: basePath + "/private"))
    guard config["public_key"] as? String == ledger.metadata["public_key"] as? String,
          config["log_id"] as? String == ledger.metadata["log_id"] as? String,
          config["approval_app_cdhash"] as? String == (try executableHash(approvalExecutable)) else { throw TrapError.invalid("Protected installation identity changed") }
    let authority = try ApprovalAuthority(ledger: ledger, publicKey: bytes(config["approval_public_key_b64"]))
    let server = socket(AF_UNIX, SOCK_STREAM, 0)
    guard server >= 0 else { throw POSIXError(.EIO) }
    defer { close(server); unlink(socketPath) }
    var prior = stat()
    if lstat(socketPath, &prior) == 0 {
        guard prior.st_uid == 0, prior.st_mode & S_IFMT == S_IFSOCK else { throw TrapError.invalid("Refusing to replace an untrusted socket path") }
        guard unlink(socketPath) == 0 else { throw POSIXError(.EIO) }
    }
    var addr = try address(socketPath)
    guard withUnsafePointer(to: &addr, { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(server, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }) == 0,
          chmod(socketPath, 0o666) == 0, listen(server, 32) == 0 else { throw POSIXError(.EIO) }
    while true {
        let fd = accept(server, nil, nil)
        if fd < 0 { if errno == EINTR { continue }; throw POSIXError(.EIO) }
        defer { close(fd) }
        configure(fd)
        var uid: uid_t = 0, gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0, Int(uid) == operatorUID else { continue }
        let response: [String: Any]
        do {
            let req = try object(readFrame(fd)), params = req["params"] as? [String: Any] ?? [:]
            let result: [String: Any]
            switch req["method"] as? String {
            case "status": result = ledger.checkpoint
            case "events": result = ["records": try ledger.page(after: integer(params["after_seq"]), limit: integer(params["limit"]))]
            case "put": result = ["sha256": try ledger.put(bytes(params["data_b64"]))]
            case "evidence": result = ["data_b64": try ledger.readEvidence(hex(params["sha256"])).base64EncodedString()]
            case "append": result = ["record": try ledger.append(params)]
            case "prepare_approval": result = try authority.prepare(params)
            case "challenge": result = try authority.challenge(params["challenge_id"] as? String ?? "")
            case "approval_result": result = try authority.result(params["challenge_id"] as? String ?? "")
            case "redeem": result = try authority.redeem(id: params["challenge_id"] as? String ?? "", signature: bytes(params["signature_b64"]), trustedApprovalPeer: peerCodeHash(fd) == config["approval_app_cdhash"] as? String)
            default: throw TrapError.invalid("Unsupported helper method; no arbitrary signing, file or execution interface exists")
            }
            response = ["result": result]
        } catch let error as TrapError { response = ["error": error.description] }
        let encoded = try json(response) + Data([10])
        guard encoded.count <= maximumFrame else { throw TrapError.invalid("Helper response exceeds limit") }
        do { try writeAll(fd, encoded) } catch { /* A lost reply does not undo a durable append. */ }
    }
}
do {
    let args = Array(CommandLine.arguments.dropFirst())
    if args == ["--serve"] { try serve() }
    else if args == ["--status"] { print(String(decoding: try json(rpc("status")), as: UTF8.self)) }
    else if args.count == 3, args[0] == "--provision", args[1] == "--operator-uid", let uid = UInt32(args[2]) { try provision(uid: uid) }
    else { throw TrapError.invalid("Usage: RatTrapHelper --serve | --status | --provision --operator-uid UID") }
} catch { fputs("Rat Trap helper: \(error)\n", stderr); exit(1) }
