import Darwin
import Foundation

/// Securely overwrites regular files with zeros + `fsync` before unlinking.
enum DeadboltSecureFileWiper {

    private static let zeroChunk = [UInt8](repeating: 0, count: 65_536)

    static func secureRemove(at url: URL) {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: url.path, isDirectory: &isDir) else { return }

        if isDir.boolValue {
            if let enumerator = fm.enumerator(
                at: url,
                includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
                options: [.skipsPackageDescendants]
            ) {
                for case let childUrl as URL in enumerator {
                    let values = try? childUrl.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
                    if values?.isRegularFile == true && values?.isSymbolicLink != true {
                        overwriteWithZeros(fileUrl: childUrl)
                    }
                }
            }
        } else {
            let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            if values?.isRegularFile == true && values?.isSymbolicLink != true {
                overwriteWithZeros(fileUrl: url)
            }
        }

        try? fm.removeItem(at: url)
    }

    private static func overwriteWithZeros(fileUrl: URL) {
        let fd = open(fileUrl.path, O_RDWR | O_NOFOLLOW)
        guard fd >= 0 else { return }
        defer { close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0, st.st_size > 0 else { return }

        var remaining = Int64(st.st_size)
        _ = lseek(fd, 0, SEEK_SET)
        zeroChunk.withUnsafeBufferPointer { buf in
            guard let base = buf.baseAddress else { return }
            while remaining > 0 {
                let toWrite = Int(min(remaining, Int64(buf.count)))
                let written = write(fd, base, toWrite)
                if written <= 0 { break }
                remaining -= Int64(written)
            }
        }
        _ = fsync(fd)
        _ = ftruncate(fd, 0)
        _ = fsync(fd)
    }
}
