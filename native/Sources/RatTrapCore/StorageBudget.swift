import Foundation
import Darwin

public struct StorageLimits {
    public let bytes: Int, reserve: Int, records: Int, reservedRecords: Int, evidenceFiles: Int, pending: Int, freeReserve: Int
    public init(bytes: Int = 512*1024*1024, reserve: Int = 4*1024*1024, records: Int = 100000,
                reservedRecords: Int = 128, evidenceFiles: Int = 10000, pending: Int = 32, freeReserve: Int = 64*1024*1024) {
        self.bytes=bytes; self.reserve=reserve; self.records=records; self.reservedRecords=reservedRecords
        self.evidenceFiles=evidenceFiles; self.pending=pending; self.freeReserve=freeReserve
    }
    public var dictionary: [String:Any] { ["bytes":bytes,"reserve":reserve,"records":records,"reserved_records":reservedRecords,"evidence_files":evidenceFiles,"pending":pending,"free_reserve":freeReserve] }
    public static func decode(_ value: Any?) throws -> StorageLimits {
        guard let d = value as? [String:Any] else { throw TrapError.invalid("Invalid storage budget") }
        let limits = try StorageLimits(bytes:integer(d["bytes"]),reserve:integer(d["reserve"]),records:integer(d["records"]),reservedRecords:integer(d["reserved_records"]),evidenceFiles:integer(d["evidence_files"]),pending:integer(d["pending"]),freeReserve:integer(d["free_reserve"]))
        guard limits.bytes > limits.reserve, limits.reserve >= 4096, limits.records > limits.reservedRecords,
              limits.reservedRecords > 0, limits.evidenceFiles > 0, limits.pending > 0, limits.pending <= 1000 else { throw TrapError.invalid("Unsafe storage budget") }
        return limits
    }
}

// One root-owned writer maintains counters; clients cannot change these limits.
final class StorageBudget {
    let root: URL, limits: StorageLimits
    private(set) var used = 0, evidenceCount = 0
    init(root: URL, limits: StorageLimits) throws {
        self.root=root; self.limits=limits
        guard let scan = FileManager.default.enumerator(at:root,includingPropertiesForKeys:[.isRegularFileKey,.fileSizeKey,.isSymbolicLinkKey]) else { throw TrapError.invalid("Cannot inspect storage budget") }
        for case let path as URL in scan {
            let info = try path.resourceValues(forKeys:[.isRegularFileKey,.fileSizeKey,.isSymbolicLinkKey])
            guard info.isSymbolicLink != true else { throw TrapError.invalid("Symlink in protected storage") }
            if info.isRegularFile == true {
                used += info.fileSize ?? 0
                if path.deletingLastPathComponent().resolvingSymlinksInPath().pathComponents == root.appendingPathComponent("evidence").resolvingSymlinksInPath().pathComponents {
                    evidenceCount += 1
                }
            }
        }
    }
    func check(_ additional: Int, records: Int, addingRecord: Bool = false, emergency: Bool = false) throws {
        let ceiling = limits.bytes - (emergency ? 0 : limits.reserve)
        guard additional >= 0, used <= ceiling, additional <= ceiling-used,
              !addingRecord || records < limits.records-(emergency ? 0 : limits.reservedRecords) else {
            throw TrapError.invalid("Protected storage limit reached; preserve/export evidence and arrange administrator maintenance. Recording permission can still be disabled using its reserved budget.")
        }
        var info = statfs()
        guard statfs(root.path,&info)==0 else { throw POSIXError(.EIO) }
        let available = UInt64(info.f_bavail)*UInt64(info.f_bsize)
        let floor = emergency ? 0 : limits.freeReserve
        guard available >= UInt64(additional)+UInt64(floor) else { throw TrapError.invalid("Insufficient free disk space for protected storage") }
    }
    func added(_ n: Int) { used += n }
    func removed(_ n: Int) { used = max(0,used-n) }
    func addedEvidence() { evidenceCount += 1 }
}
