import NetworkExtension

/// IP/DNS configuration applied before the validating data plane starts. NEVPNProtocol.includeAllNetworks and its exclusion controls are
/// configured separately in the app profile. System-mandated exceptions and
/// boot/restart windows still remain outside a packet tunnel's guarantees.
func makeGoodBoringNetworkSettings() -> NEPacketTunnelNetworkSettings {
    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")

    let ipv4 = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.0"])
    ipv4.includedRoutes = [NEIPv4Route.default()]
    ipv4.excludedRoutes = []
    settings.ipv4Settings = ipv4

    let ipv6 = NEIPv6Settings(addresses: ["fd67:6f6f:6462:6f72::1"], networkPrefixLengths: [64])
    ipv6.includedRoutes = [NEIPv6Route.default()]
    ipv6.excludedRoutes = []
    settings.ipv6Settings = ipv6

    let dns = NEDNSSettings(servers: ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111"])
    dns.matchDomains = [""]
    settings.dnsSettings = dns
    return settings
}
