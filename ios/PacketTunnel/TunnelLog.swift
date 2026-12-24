import Foundation

enum TunnelLog {
    private static let lock = NSLock()
    private static let url = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("packet-tunnel.log")

    static func reset() {
        lock.lock()
        defer { lock.unlock() }
        try? FileManager.default.removeItem(at: url)
        appendLocked("PacketTunnel log started")
    }

    static func write(_ message: String) {
        lock.lock()
        defer { lock.unlock() }
        appendLocked(message)
    }

    private static func appendLocked(_ message: String) {
        let line = "\(ISO8601DateFormatter().string(from: Date())) \(message)\n"
        guard let data = line.data(using: .utf8) else { return }
        if let handle = try? FileHandle(forWritingTo: url) {
            defer { try? handle.close() }
            if (try? handle.seekToEnd()) != nil {
                try? handle.write(contentsOf: data)
            }
        } else {
            try? data.write(to: url, options: .atomic)
        }
        trimIfNeeded()
    }

    private static func trimIfNeeded() {
        guard let data = try? Data(contentsOf: url), data.count > 256 * 1024 else { return }
        try? data.suffix(128 * 1024).write(to: url, options: .atomic)
    }
}
