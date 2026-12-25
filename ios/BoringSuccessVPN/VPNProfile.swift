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

    /// Applies the routing policy before a manager is saved to preferences.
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
        // iOS 27.3.1 dropped all routed TCP under NECP when includeAllNetworks
        // or enforceRoutes was enabled; no TCP reached utun and Safari reported
        // that the device was offline. Route all non-local traffic through the
        // default route installed by makeGoodBoringNetworkSettings() instead.
        configuration.includeAllNetworks = false
        configuration.excludeLocalNetworks = true
        // These exclusions only apply when includeAllNetworks is enabled. Keep
        // them set in case a later OS fixes the NECP behavior.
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
