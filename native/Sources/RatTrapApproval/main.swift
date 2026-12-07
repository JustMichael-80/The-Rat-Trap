import AppKit
import Foundation
import CryptoKit
import LocalAuthentication
import Security
import Darwin
import RatTrapCore

func context(_ reason: String) -> LAContext {
    let value = LAContext()
    value.localizedReason = reason
    value.localizedFallbackTitle = "Use Password"
    value.touchIDAuthenticationAllowableReuseDuration = 0
    return value
}
func accessControl() throws -> SecAccessControl {
    var error: Unmanaged<CFError>?
    guard let value = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                     [.privateKeyUsage, .userPresence], &error) else {
        if let value = error?.takeRetainedValue() { throw value }
        throw TrapError.invalid("Cannot create user-presence access control")
    }
    return value
}
func approvalKey(using ctx: LAContext, ephemeral: Bool = false) throws -> SecureEnclave.P256.Signing.PrivateKey {
    guard SecureEnclave.isAvailable else { throw TrapError.invalid("Secure Enclave is unavailable; refusing an unprotected fallback key") }
    let directory = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/RatTrap")
    let path = directory.appendingPathComponent("approval-key.sealed")
    if !ephemeral && FileManager.default.fileExists(atPath: path.path) {
        return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: Data(contentsOf: path), authenticationContext: ctx)
    }
    let key = try SecureEnclave.P256.Signing.PrivateKey(compactRepresentable: false, accessControl: accessControl(), authenticationContext: ctx)
    if !ephemeral {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        // This is the Secure Enclave's encrypted key representation, not an exportable private scalar.
        try secureWrite(path, key.dataRepresentation)
    }
    return key
}
func preview(title: String, explanation: String, details: String) -> Bool {
    let alert = NSAlert()
    alert.alertStyle = .warning
    alert.messageText = title
    alert.informativeText = explanation
    alert.addButton(withTitle: "Continue to Authentication")
    alert.addButton(withTitle: "Cancel")
    let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 580, height: 260))
    let text = NSTextView(frame: scroll.bounds)
    text.isEditable = false; text.isSelectable = true
    text.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
    text.string = details
    scroll.documentView = text; scroll.hasVerticalScroller = true
    alert.accessoryView = scroll
    NSApplication.shared.setActivationPolicy(.accessory)
    NSApplication.shared.activate(ignoringOtherApps: true)
    return alert.runModal() == .alertFirstButtonReturn
}
func emit(_ value: [String: Any]) throws { print(String(decoding: try json(value), as: UTF8.self)) }
func requireProtectedApplication() throws {
    let own = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath().path
    guard own == approvalExecutable else { throw TrapError.invalid("Enrollment/approval must use the administrator-installed protected app") }
    try assertProtected(approvalExecutable, directory: false)
}
do {
    let args = Array(CommandLine.arguments.dropFirst())
    if args == ["--capabilities"] {
        var error: NSError?
        let available = LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: &error)
        try emit(["secure_enclave": SecureEnclave.isAvailable, "device_owner_authentication": available,
                  "authentication_error": error?.localizedDescription ?? "", "recording_started": false])
    } else if args == ["--authentication-test"] {
        guard preview(title: "Test Rat Trap authentication", explanation: "This checks a user-presence signing key. It does not install anything, start recording, or approve a real rule.", details: "Action: authentication self-test\nKey: ephemeral Secure Enclave P-256\nRequires: Touch ID or the macOS account password\nRecords modified: none") else {
            try emit(["cancelled": true, "recording_started": false]); exit(2)
        }
        let ctx = context("Authorize this authentication self-test")
        defer { ctx.invalidate() }
        let key = try approvalKey(using: ctx, ephemeral: true)
        let message = Data("rat-trap/authentication-self-test/v1".utf8)
        let sig = try key.signature(for: message)
        guard key.publicKey.isValidSignature(sig, for: message) else { throw TrapError.invalid("Authentication self-test signature failed") }
        try emit(["authenticated_signature_verified": true, "recording_started": false, "key_persisted": false])
    } else if args == ["--enroll"] {
        try requireProtectedApplication()
        guard getuid() != 0 else { throw TrapError.invalid("Enrollment must run in the operator's login session") }
        guard preview(title: "Enroll Rat Trap approvals", explanation: "Create a user-presence signing identity for sensitive Rat Trap actions. Recording remains disabled.", details: "Operator UID: \(getuid())\nStorage: Secure Enclave\nSensitive approvals require Touch ID or account password.\nThe administrator-installed helper will pin this public identity.") else {
            throw TrapError.invalid("Enrollment cancelled")
        }
        let ctx = context("Enroll the protected approval identity")
        defer { ctx.invalidate() }
        let key = try approvalKey(using: ctx)
        let publicBytes = key.publicKey.x963Representation
        let message = enrollmentMessage(uid: getuid(), publicKey: publicBytes)
        let signature = try key.signature(for: message)
        try emit(["approval_public_key_b64": publicBytes.base64EncodedString(), "enrollment_message_b64": message.base64EncodedString(),
                  "enrollment_signature_b64": signature.derRepresentation.base64EncodedString()])
    } else if args.count == 2 && args[0] == "--approve" {
        try requireProtectedApplication()
        let id = args[1]
        let response = try rpc("challenge", ["challenge_id": id])
        let raw = try bytes(response["challenge_b64"]), challenge = try object(raw)
        guard challenge["challenge_id"] as? String == id,
              let event = challenge["event"] as? [String: Any], let operation = challenge["operation"] as? String else { throw TrapError.invalid("Approval challenge mismatch") }
        let details = String(decoding: try JSONSerialization.data(withJSONObject: challenge, options: [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes]), as: UTF8.self)
        let title = operation == "approve_constraint" ? "Approve this corrective instruction?" : "Change Rat Trap recording?"
        guard preview(title: title, explanation: "Confirm the exact action below. Authentication authorizes only this action and log head. It cannot be reused for a different request.", details: details) else {
            try emit(["cancelled": true]); exit(2)
        }
        let ctx = context(operation == "approve_constraint" ? "Approve this corrective instruction" : "Change the recording permission")
        defer { ctx.invalidate() }
        let key = try approvalKey(using: ctx)
        // The OS gate is on private-key use, not a replaceable Boolean returned by this UI.
        let signature = try key.signature(for: approvalDomain + raw)
        let result = try rpc("redeem", ["challenge_id": id, "signature_b64": signature.derRepresentation.base64EncodedString()])
        _ = event
        try emit(result)
    } else { throw TrapError.invalid("Usage: RatTrapApproval --capabilities | --authentication-test | --enroll | --approve CHALLENGE_ID") }
} catch { fputs("Rat Trap approval: \(error)\n", stderr); exit(1) }
