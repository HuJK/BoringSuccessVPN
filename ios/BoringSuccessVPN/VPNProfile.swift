import NetworkExtension

enum ProtectionModeSetting: UInt32, CaseIterable, Identifiable {
    case strict = 0
    case balanced = 1
    case compatibility = 2

    var id: UInt32 { rawValue }
    var title: String {
        switch self {
        case .strict: "Strict"
        case .balanced: "Balanced"
        case .compatibility: "Compatibility"
        }
    }
}

enum VPNProfile {
    static let providerBundleIdentifier = "org.hujk.goodboringvpn.PacketTunnel"

    /// Applies the full-tunnel policy before a manager is saved to preferences.
    static func configure(
        _ manager: NETunnelProviderManager,
        mode: ProtectionModeSetting,
        observeOnly: Bool
    ) {
        let configuration = NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = providerBundleIdentifier
        configuration.serverAddress = "BoringSuccessVPN on-device validator"
        configuration.providerConfiguration = [
            "mode": NSNumber(value: mode.rawValue),
            "observeOnly": NSNumber(value: observeOnly),
        ]
        configuration.includeAllNetworks = true
        configuration.excludeLocalNetworks = true
        configuration.enforceRoutes = true
        if #available(iOS 16.4, *) {
            configuration.excludeCellularServices = true
            configuration.excludeAPNs = true
        }
        if #available(iOS 17.4, *) {
            configuration.excludeDeviceCommunication = true
        }
        manager.protocolConfiguration = configuration
        manager.isEnabled = true
        manager.localizedDescription = "BoringSuccessVPN"
    }
}
