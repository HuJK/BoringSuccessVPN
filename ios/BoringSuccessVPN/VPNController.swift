import NetworkExtension

/// NetworkExtension preference objects are confined to this module's MainActor
/// controller after the callback completes.
private struct ManagerCollection: @unchecked Sendable {
    let values: [NETunnelProviderManager]
}

@MainActor
final class VPNController: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .invalid
    @Published private(set) var busy = false
    @Published var mode: ProtectionModeSetting = .balanced
    @Published var observeOnly = false
    @Published var errorMessage: String?

    private var manager: NETunnelProviderManager?
    private var statusTask: Task<Void, Never>?

    init() {
        monitorStatus()
    }

    deinit {
        statusTask?.cancel()
    }

    var statusText: String {
        switch status {
        case .invalid: "Not configured"
        case .disconnected: "Disconnected"
        case .connecting: "Connecting"
        case .connected: "Connected — validation pending"
        case .reasserting: "Reconnecting"
        case .disconnecting: "Disconnecting"
        @unknown default: "Unknown"
        }
    }

    func refresh() async {
        log("refresh: loading preferences")
        busy = true
        defer { busy = false }
        do {
            let managers = try await Self.loadManagers().values
            manager = managers.first {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                    == VPNProfile.providerBundleIdentifier
            }
            if let configuration = manager?.protocolConfiguration as? NETunnelProviderProtocol {
                if let rawMode = configuration.providerConfiguration?["mode"] as? NSNumber,
                   let savedMode = ProtectionModeSetting(rawValue: rawMode.uint32Value) {
                    mode = savedMode
                }
                observeOnly = (configuration.providerConfiguration?["observeOnly"] as? NSNumber)?.boolValue ?? false
            }
            status = manager?.connection.status ?? .invalid
            errorMessage = nil
            log("refresh: status=\(statusText)")
        } catch {
            errorMessage = error.localizedDescription
            log("refresh error: \(error.localizedDescription)")
        }
    }

    func activate() async {
        log("activate: begin")
        busy = true
        defer { busy = false }
        do {
            let selected: NETunnelProviderManager
            if let existing = self.manager {
                selected = existing
            } else {
                let managers = try await Self.loadManagers().values
                selected = managers.first {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                        == VPNProfile.providerBundleIdentifier
                } ?? NETunnelProviderManager()
            }
            log("activate: configuring profile")
            VPNProfile.configure(selected, mode: mode, observeOnly: observeOnly)
            log("activate: saving profile")
            try await Self.save(selected)
            log("activate: profile saved; reloading profile")
            try await Self.reload(selected)
            log("activate: profile reloaded; calling startVPNTunnel")
            self.manager = selected
            let options: [String: NSObject] = [
                "mode": NSNumber(value: mode.rawValue),
                "observeOnly": NSNumber(value: observeOnly),
            ]
            try selected.connection.startVPNTunnel(options: options)
            status = selected.connection.status
            errorMessage = nil
            log("activate: startVPNTunnel returned; status=\(statusText)")
        } catch {
            errorMessage = error.localizedDescription
            log("activate error: \(error.localizedDescription)")
        }
    }

    func deactivate() {
        manager?.connection.stopVPNTunnel()
        status = manager?.connection.status ?? .invalid
    }

    private func monitorStatus() {
        statusTask = Task { [weak self] in
            guard let self else { return }
            var previous: NEVPNStatus?
            while !Task.isCancelled {
                let current = self.manager?.connection.status ?? .invalid
                self.status = current
                if current != previous {
                    self.log("status changed: \(self.statusText)")
                    previous = current
                }
                do {
                    try await Task.sleep(for: .seconds(1))
                } catch {
                    return
                }
            }
        }
    }

    private func log(_ message: String) {
        print("[VPNController] \(message)")
    }

    private static func loadManagers() async throws -> ManagerCollection {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<ManagerCollection, Error>) in
            NETunnelProviderManager.loadAllFromPreferences { managers, error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: ManagerCollection(values: managers ?? []))
                }
            }
        }
    }

    private static func save(_ manager: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            manager.saveToPreferences { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: ())
                }
            }
        }
    }

    /// A newly saved manager is stale until it is loaded again; calling
    /// startVPNTunnel on the stale object fails with NEVPNErrorConfigurationInvalid.
    private static func reload(_ manager: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            manager.loadFromPreferences { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: ())
                }
            }
        }
    }
}
