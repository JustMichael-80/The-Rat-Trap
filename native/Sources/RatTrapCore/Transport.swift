import Foundation
import Darwin

public func connectSocket(path: String = socketPath, requireRootPeer: Bool = true) throws -> Int32 {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { throw POSIXError(.EIO) }
    do {
        var addr = try address(path)
        let status = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        guard status == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        var uid: uid_t = 0, gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0, !requireRootPeer || uid == 0 else { throw TrapError.invalid("The signing authority is not root-owned") }
        configure(fd)
        return fd
    } catch { close(fd); throw error }
}
public func address(_ path: String) throws -> sockaddr_un {
    var addr = sockaddr_un(); addr.sun_family = sa_family_t(AF_UNIX)
    let bytes = Array(path.utf8) + [0]
    guard bytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else { throw TrapError.invalid("Socket path too long") }
    withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: bytes) }
    addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    return addr
}
public func configure(_ fd: Int32) {
    var flag: Int32 = 1
    _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &flag, socklen_t(MemoryLayout<Int32>.size))
    var timeout = timeval(tv_sec: 10, tv_usec: 0)
    _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
}
public func readFrame(_ fd: Int32) throws -> Data {
    var data = Data(), buffer = [UInt8](repeating: 0, count: 65536)
    while data.count <= maximumFrame {
        let count = Darwin.read(fd, &buffer, buffer.count)
        if count < 0 && errno == EINTR { continue }
        guard count > 0 else { throw TrapError.invalid("Incomplete or timed-out local request") }
        data.append(contentsOf: buffer.prefix(count))
        if let newline = data.firstIndex(of: 10) {
            guard newline == data.count - 1, data.count <= maximumFrame else { throw TrapError.invalid("Invalid local request framing") }
            return data.dropLast()
        }
    }
    throw TrapError.invalid("Local frame exceeds limit")
}
public func rpc(_ method: String, _ params: [String: Any] = [:]) throws -> [String: Any] {
    let fd = try connectSocket(); defer { close(fd) }
    try writeAll(fd, json(["method": method, "params": params]) + Data([10]))
    let reply = try object(readFrame(fd))
    if let error = reply["error"] as? String { throw TrapError.invalid(error) }
    guard let result = reply["result"] as? [String: Any] else { throw TrapError.invalid("Invalid helper response") }
    return result
}
