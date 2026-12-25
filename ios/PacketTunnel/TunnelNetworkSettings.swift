import NetworkExtension

/// IP/DNS configuration applied before the validating data plane starts.
///
/// Full-tunnel coverage comes from the explicit IPv4/IPv6 default routes below.
/// The app deliberately leaves `NEVPNProtocol.includeAllNetworks` and
/// `enforceRoutes` disabled: on patched iOS 27.3.1 those settings caused NECP
/// packet drops, so no TCP reached utun. Local and multicast ranges are excluded
/// explicitly to keep LAN and Xcode debugging traffic outside the tunnel.
/// System-mandated exceptions and boot/restart windows still remain outside a
/// packet tunnel's guarantees.
func makeGoodBoringNetworkSettings() -> NEPacketTunnelNetworkSettings {
    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")

    let ipv4 = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.0"])
    ipv4.includedRoutes = [NEIPv4Route.default()]
    ipv4.excludedRoutes = [
        NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"),
        NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
        NEIPv4Route(destinationAddress: "100.64.0.0", subnetMask: "255.192.0.0"),
        NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0"),
        NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
        NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
        NEIPv4Route(destinationAddress: "224.0.0.0", subnetMask: "240.0.0.0"),
        NEIPv4Route(destinationAddress: "255.255.255.255", subnetMask: "255.255.255.255"),
    ]
    settings.ipv4Settings = ipv4

    let ipv6 = NEIPv6Settings(addresses: ["fd67:6f6f:6462:6f72::1"], networkPrefixLengths: [64])
    ipv6.includedRoutes = [NEIPv6Route.default()]
    ipv6.excludedRoutes = [
        NEIPv6Route(destinationAddress: "::1", networkPrefixLength: 128),
        NEIPv6Route(destinationAddress: "fc00::", networkPrefixLength: 7),
        NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: 10),
        NEIPv6Route(destinationAddress: "ff00::", networkPrefixLength: 8),
    ]
    settings.ipv6Settings = ipv6

    let dns = NEDNSSettings(servers: ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111"])
    dns.matchDomains = [""]
    settings.dnsSettings = dns
    return settings
}
