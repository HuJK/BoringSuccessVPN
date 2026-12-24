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
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func activate() async {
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
            VPNProfile.configure(selected, mode: mode, observeOnly: observeOnly)
            try await Self.save(selected)
            self.manager = selected
            try selected.connection.startVPNTunnel(options: nil)
            status = selected.connection.status
            errorMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func deactivate() {
        manager?.connection.stopVPNTunnel()
        status = manager?.connection.status ?? .invalid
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
}
