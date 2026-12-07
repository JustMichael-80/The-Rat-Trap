import Foundation
import CryptoKit
import Darwin
import Security

public enum TrapError: Error, CustomStringConvertible {
    case invalid(String)
    public var description: String { switch self { case let .invalid(message): return message } }
}
public let eventDomain = Data("local-agent-audit/event/v2\0".utf8)
public let approvalDomain = Data("rat-trap/approval/v1\0".utf8)
public let socketPath = "/var/run/com.chronodyne.rattrap.sock"
public let basePath = "/Library/Application Support/RatTrap"
public let approvalExecutable = basePath + "/RatTrapApproval.app/Contents/MacOS/RatTrapApproval"
public let maximumFrame = 32 * 1024 * 1024
public func json(_ value: Any) throws -> Data {
    try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes])
}
public func object(_ data: Data) throws -> [String: Any] {
    guard let result = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { throw TrapError.invalid("Valid JSON object required") }
    return result
}
public func sha(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
public func now() -> String { ISO8601DateFormatter().string(from: Date()) }
public func bytes(_ text: Any?) throws -> Data {
    guard let text = text as? String, let data = Data(base64Encoded: text) else { throw TrapError.invalid("Invalid base64 bytes") }
    return data
}
public func integer(_ value: Any?) throws -> Int {
    guard let n = value as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(),
          n.doubleValue.isFinite, n.doubleValue == Double(n.int64Value), n.int64Value >= 0,
          n.int64Value <= Int64(Int.max) else { throw TrapError.invalid("Nonnegative integer required") }
    return n.intValue
}
public func boolean(_ value: Any?) throws -> Bool {
    guard let n = value as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else {
        throw TrapError.invalid("Boolean required")
    }
    return n.boolValue
}
public func hex(_ text: Any?, length: Int = 64) throws -> String {
    guard let s = text as? String, s.count == length, s.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { throw TrapError.invalid("Invalid hexadecimal identifier") }
    return s
}
public func writeAll(_ fd: Int32, _ data: Data) throws {
    try data.withUnsafeBytes { raw in
        var offset = 0
        while offset < raw.count {
            let count = Darwin.write(fd, raw.baseAddress!.advanced(by: offset), raw.count - offset)
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            offset += count
        }
    }
}
public func secureWrite(_ path: URL, _ data: Data) throws {
    let temp = path.deletingLastPathComponent().appendingPathComponent(".write-" + UUID().uuidString)
    let fd = open(temp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    defer { close(fd); unlink(temp.path) }
    try writeAll(fd, data)
    guard fsync(fd) == 0, rename(temp.path, path.path) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    let parent = open(path.deletingLastPathComponent().path, O_RDONLY | O_DIRECTORY)
    guard parent >= 0 else { throw POSIXError(.EIO) }
    defer { close(parent) }
    guard fsync(parent) == 0 else { throw POSIXError(.EIO) }
}
public func assertProtected(_ path: String, directory: Bool? = nil) throws {
    var current = URL(fileURLWithPath: path).standardizedFileURL
    while true {
        var info = stat()
        guard lstat(current.path, &info) == 0, info.st_uid == 0,
              info.st_mode & (S_IWGRP | S_IWOTH) == 0,
              info.st_mode & S_IFMT != S_IFLNK else { throw TrapError.invalid("Unprotected root-owned path: " + current.path) }
        try assertNoACLGrants(current.path, writeOnly: true)
        if current.path == path, let dir = directory {
            guard info.st_mode & S_IFMT == (dir ? S_IFDIR : S_IFREG) else { throw TrapError.invalid("Unexpected file type") }
        }
        if current.path == "/" { break }
        current.deleteLastPathComponent()
    }
}
public func assertNoACLGrants(_ path: String, writeOnly: Bool) throws {
    guard let acl = acl_get_file(path, ACL_TYPE_EXTENDED) else {
        // APFS reports ENOENT for an existing object without an extended ACL.
        let failure = errno
        var info = stat()
        if (failure == ENOATTR || failure == ENOENT), lstat(path, &info) == 0 { return }
        throw TrapError.invalid("Cannot inspect path access controls: " + path)
    }
    defer { acl_free(UnsafeMutableRawPointer(acl)) }
    guard acl_valid(acl) == 0 else { throw TrapError.invalid("Invalid path access controls") }
    var index: Int32 = 0
    var entry: acl_entry_t?
    while acl_get_entry(acl, index, &entry) == 0 {
        index += 1
        guard let entry = entry else { throw TrapError.invalid("Invalid access-control entry") }
        var tag = ACL_UNDEFINED_TAG
        guard acl_get_tag_type(entry, &tag) == 0 else { throw TrapError.invalid("Cannot inspect access-control tag") }
        if tag != ACL_EXTENDED_ALLOW { continue }
        if !writeOnly { throw TrapError.invalid("Private signer path has an extended access grant: " + path) }
        var permissions: acl_permset_t?
        guard acl_get_permset(entry, &permissions) == 0, let permissions = permissions else { throw TrapError.invalid("Cannot inspect access-control permissions") }
        for permission in [ACL_WRITE_DATA, ACL_APPEND_DATA, ACL_DELETE, ACL_DELETE_CHILD,
                           ACL_WRITE_ATTRIBUTES, ACL_WRITE_EXTATTRIBUTES, ACL_WRITE_SECURITY, ACL_CHANGE_OWNER] {
            if acl_get_perm_np(permissions, permission) == 1 {
                throw TrapError.invalid("Protected path has an extended write grant: " + path)
            }
        }
    }
}
public func assertPrivateMode(_ path: String, mode: mode_t) throws {
    try assertProtected(path)
    var info = stat()
    guard lstat(path, &info) == 0, info.st_mode & 0o777 == mode else { throw TrapError.invalid("Incorrect private signer permissions: " + path) }
    try assertNoACLGrants(path, writeOnly: false)
}
public func executableHash(_ path: String) throws -> String {
    var code: SecStaticCode?
    guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code = code,
          SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), nil) == errSecSuccess else { throw TrapError.invalid("Invalid approval app code signature") }
    var information: CFDictionary?
    guard SecCodeCopySigningInformation(code, [], &information) == errSecSuccess,
          let hash = (information as? [String: Any])?[kSecCodeInfoUnique as String] as? Data else { throw TrapError.invalid("Missing code identity") }
    return hash.map { String(format: "%02x", $0) }.joined()
}
public func peerCodeHash(_ fd: Int32) throws -> String {
    var token = audit_token_t()
    var size = socklen_t(MemoryLayout<audit_token_t>.size)
    guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &size) == 0 else { throw TrapError.invalid("Peer audit token unavailable") }
    let data = withUnsafeBytes(of: &token) { Data($0) }
    var code: SecCode?
    guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit as String: data] as CFDictionary, [], &code) == errSecSuccess,
          let code = code, SecCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), nil) == errSecSuccess else { throw TrapError.invalid("Untrusted approval peer") }
    var information: CFDictionary?
    var staticCode: SecStaticCode?
    guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode = staticCode,
          SecCodeCopySigningInformation(staticCode, [], &information) == errSecSuccess,
          let hash = (information as? [String: Any])?[kSecCodeInfoUnique as String] as? Data else { throw TrapError.invalid("Missing peer signature identity") }
    return hash.map { String(format: "%02x", $0) }.joined()
}
public func enrollmentMessage(uid: UInt32, publicKey: Data) -> Data {
    Data("rat-trap/enrollment/v1\0uid=\(uid)\0".utf8) + publicKey
}
