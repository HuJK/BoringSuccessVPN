import Darwin
import Foundation
import NetworkExtension
import OSLog

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: "org.hujk.goodboringvpn", category: "PacketTunnel")
    private let writeQueue = DispatchQueue(label: "org.hujk.goodboringvpn.packet-writes")
    private let statsQueue = DispatchQueue(label: "org.hujk.goodboringvpn.stats")
    private let stateLock = NSLock()
    private var tunnel: GbvTunnelHandle?
    private var active = false
    private var statsTimer: DispatchSourceTimer?
    private var lastLoggedStats: StatsSnapshot?

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        TunnelLog.reset()
        TunnelLog.write("startTunnel options=\(String(describing: options))")
        guard tunnel == nil else {
            completionHandler(makeError(code: 1002, message: "The tunnel is already running."))
            return
        }

        TunnelLog.write("Applying network settings")
        setTunnelNetworkSettings(makeGoodBoringNetworkSettings()) { [weak self] error in
            guard let self else { return }
            if let error {
                self.logger.error("Network settings failed: \(error.localizedDescription, privacy: .public)")
                TunnelLog.write("Network settings failed: \(error.localizedDescription)")
                completionHandler(error)
                return
            }

            let rawMode = (options?["mode"] as? NSNumber)?.uint32Value ?? GbvProtectionModeBalanced.rawValue
            let observeOnly = (options?["observeOnly"] as? NSNumber)?.boolValue ?? false
            guard rawMode <= GbvProtectionModeCompatibility.rawValue else {
                completionHandler(self.makeError(code: 1004, message: "Unknown protection mode."))
                return
            }
            TunnelLog.write("Starting Rust engine mode=\(rawMode), observeOnly=\(observeOnly)")
            let context = Unmanaged.passUnretained(self).toOpaque()
            guard let tunnel = gbv_tunnel_start(
                rawMode,
                observeOnly,
                goodBoringPacketCallback,
                context
            ) else {
                let message = "Rust engine startup failed: \(self.lastEngineError())"
                TunnelLog.write(message)
                completionHandler(self.makeError(
                    code: 1003,
                    message: message
                ))
                return
            }
            self.stateLock.lock()
            self.tunnel = tunnel
            self.active = true
            self.stateLock.unlock()
            self.schedulePacketRead()
            self.startStatsTimer()
            self.logger.info("GoodBoringCore started with mode \(rawMode), observeOnly=\(observeOnly)")
            TunnelLog.write("Rust engine started; packet reads scheduled")
            completionHandler(nil)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        stopStatsTimer()
        stateLock.lock()
        TunnelLog.write("stopTunnel reason=\(reason.rawValue), engineError=\(lastEngineError())")
        if let runningTunnel = tunnel, let stats = Self.readStats(from: runningTunnel) {
            TunnelLog.write("final stats \(stats.summary)")
        }
        active = false
        let runningTunnel = tunnel
        tunnel = nil
        stateLock.unlock()
        if let runningTunnel {
            gbv_tunnel_stop(runningTunnel)
        }
        logger.info("GoodBoringCore stopped")
        completionHandler()
    }

    private func schedulePacketRead() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self, self.isActive() else { return }
            for packet in packets {
                let result: Int32 = self.withActiveTunnel { tunnel in
                    packet.withUnsafeBytes { bytes in
                        guard let address = bytes.baseAddress else { return -1 }
                        return gbv_tunnel_input(tunnel, address.assumingMemoryBound(to: UInt8.self), bytes.count)
                    }
                } ?? -1
                if result != 0 {
                    self.logger.debug("Packet input rejected with status \(result)")
                    TunnelLog.write("Packet input rejected: \(result), \(self.lastEngineError())")
                }
            }
            self.schedulePacketRead()
        }
    }

    fileprivate func writeFromEngine(_ packet: Data) {
        guard isActive(), let version = packet.first.map({ $0 >> 4 }) else { return }
        let family: NSNumber
        switch version {
        case 4:
            family = NSNumber(value: AF_INET)
        case 6:
            family = NSNumber(value: AF_INET6)
        default:
            return
        }
        writeQueue.sync {
            self.packetFlow.writePackets([packet], withProtocols: [family])
        }
    }

    private func isActive() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return active
    }

    private func withActiveTunnel<T>(_ body: (GbvTunnelHandle) -> T) -> T? {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard active, let tunnel else { return nil }
        return body(tunnel)
    }

    private func startStatsTimer() {
        stopStatsTimer()
        let timer = DispatchSource.makeTimerSource(queue: statsQueue)
        timer.schedule(deadline: .now() + .seconds(2), repeating: .seconds(2))
        timer.setEventHandler { [weak self] in
            self?.logStatsIfChanged()
        }
        statsTimer = timer
        timer.resume()
    }

    private func stopStatsTimer() {
        statsTimer?.cancel()
        statsTimer = nil
    }

    private func logStatsIfChanged() {
        guard let stats = currentStats(), stats != lastLoggedStats else { return }
        lastLoggedStats = stats
        TunnelLog.write("stats \(stats.summary)")
    }

    private func currentStats() -> StatsSnapshot? {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard active, let tunnel else { return nil }
        return Self.readStats(from: tunnel)
    }

    private static func readStats(from tunnel: GbvTunnelHandle) -> StatsSnapshot? {
        var raw = GbvTunnelStats()
        guard gbv_tunnel_stats(tunnel, &raw) == 0 else { return nil }
        return StatsSnapshot(raw)
    }

    private func lastEngineError() -> String {
        var buffer = [CChar](repeating: 0, count: 1024)
        let length = gbv_tunnel_last_error(&buffer, buffer.count)
        guard length > 1 else { return "unknown error" }
        return String(cString: buffer)
    }

    private func makeError(code: Int, message: String) -> NSError {
        NSError(
            domain: "org.hujk.goodboringvpn",
            code: code,
            userInfo: [NSLocalizedDescriptionKey: message]
        )
    }
}

private struct StatsSnapshot: Equatable {
    let tcpIntercepts: UInt64
    let tcpLocalRejections: UInt64
    let tcpUpstreamFailures: UInt64
    let tcpPassthroughs: UInt64
    let tcpDrops: UInt64
    let udpPassthroughDatagrams: UInt64
    let udpQuicBlocked: UInt64
    let udpDtlsBlocked: UInt64

    init(_ raw: GbvTunnelStats) {
        tcpIntercepts = raw.tcp_intercepts
        tcpLocalRejections = raw.tcp_local_rejections
        tcpUpstreamFailures = raw.tcp_upstream_failures
        tcpPassthroughs = raw.tcp_passthroughs
        tcpDrops = raw.tcp_drops
        udpPassthroughDatagrams = raw.udp_passthrough_datagrams
        udpQuicBlocked = raw.udp_quic_blocked
        udpDtlsBlocked = raw.udp_dtls_blocked
    }

    var summary: String {
        "tcp_intercepts=\(tcpIntercepts) tcp_local_rejections=\(tcpLocalRejections) "
            + "tcp_upstream_failures=\(tcpUpstreamFailures) tcp_passthroughs=\(tcpPassthroughs) "
            + "tcp_drops=\(tcpDrops) udp_passthrough_datagrams=\(udpPassthroughDatagrams) "
            + "udp_quic_blocked=\(udpQuicBlocked) udp_dtls_blocked=\(udpDtlsBlocked)"
    }
}

private let goodBoringPacketCallback: GbvPacketCallback = { context, bytes, length in
    guard let context, let bytes, length > 0 else { return }
    let provider = Unmanaged<PacketTunnelProvider>
        .fromOpaque(context)
        .takeUnretainedValue()
    provider.writeFromEngine(Data(bytes: bytes, count: length))
}
