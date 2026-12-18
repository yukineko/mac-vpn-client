import Foundation
import NetworkExtension

/// One IPv4 CIDR block as address + dotted-quad mask (e.g. "10.0.0.0", "255.0.0.0").
struct IPv4CIDR: Equatable {
    let address: String
    let mask: String
}

enum TunnelSettingsError: Error, Equatable {
    case invalidRange
    case noAssignedAddress
    case invalidServer
}

enum TunnelSettingsWarning: Equatable {
    case dnsTruncated
    case routesTruncated
}

private func parseIPv4(_ s: String) -> UInt32? {
    let parts = s.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 4 else { return nil }
    var v: UInt32 = 0
    for p in parts {
        guard let b = UInt8(p) else { return nil }
        v = (v << 8) | UInt32(b)
    }
    return v
}

private func formatIPv4(_ v: UInt32) -> String {
    "\(v >> 24).\((v >> 16) & 0xff).\((v >> 8) & 0xff).\(v & 0xff)"
}

private func maskString(prefix: Int) -> String {
    let m: UInt32 = prefix == 0 ? 0 : UInt32.max << UInt32(32 - prefix)
    return formatIPv4(m)
}

private func cidrs(start: UInt32, end: UInt32) -> [IPv4CIDR] {
    var out: [IPv4CIDR] = []
    var cur = UInt64(start)
    let last = UInt64(end)
    while cur <= last {
        // Largest block aligned at `cur` that still fits in the remaining range.
        var size: UInt64 = cur == 0 ? (1 << 32) : (cur & (~cur &+ 1))
        while size > last - cur + 1 { size >>= 1 }
        let prefix = 32 - size.trailingZeroBitCount
        out.append(IPv4CIDR(address: formatIPv4(UInt32(cur)), mask: maskString(prefix: prefix)))
        cur += size
    }
    return out
}

/// Minimal CIDR cover of the inclusive IPv4 range start...end.
func cidrs(start: String, end: String) throws -> [IPv4CIDR] {
    guard let s = parseIPv4(start), let e = parseIPv4(end), s <= e else {
        throw TunnelSettingsError.invalidRange
    }
    return cidrs(start: s, end: e)
}

private func bytesToIPv4(_ b: [UInt8]) -> String {
    b.map { String($0) }.joined(separator: ".")
}

/// Converts the negotiated tunnel info into NE settings. `server` is "a.b.c.d:port".
func makeNetworkSettings(info: RykeTunnelInfo, server: String)
    throws -> (settings: NEPacketTunnelNetworkSettings, warnings: [TunnelSettingsWarning]) {
    guard info.has_ipv4 != 0 else { throw TunnelSettingsError.noAssignedAddress }
    guard let colon = server.lastIndex(of: ":") else { throw TunnelSettingsError.invalidServer }
    let host = String(server[server.startIndex..<colon])
    guard parseIPv4(host) != nil else { throw TunnelSettingsError.invalidServer }

    var info = info
    let address = withUnsafeBytes(of: &info.ipv4) { bytesToIPv4(Array($0.prefix(4))) }
    let dnsCount = min(Int(info.dns_count), Int(RYKE_MAX_DNS))
    let dns: [String] = withUnsafeBytes(of: &info.dns) { raw in
        let b = Array(raw)
        return (0..<dnsCount).map { bytesToIPv4(Array(b[($0 * 4)..<($0 * 4 + 4)])) }
    }
    let routeCount = min(Int(info.route_count), Int(RYKE_MAX_ROUTES))
    let ranges: [(String, String)] = withUnsafeBytes(of: &info.routes) { raw in
        let b = Array(raw)
        return (0..<routeCount).map {
            (bytesToIPv4(Array(b[($0 * 8)..<($0 * 8 + 4)])),
             bytesToIPv4(Array(b[($0 * 8 + 4)..<($0 * 8 + 8)])))
        }
    }

    var routes: [NEIPv4Route] = []
    for (s, e) in ranges {
        if s == "0.0.0.0" && e == "255.255.255.255" {
            routes.append(NEIPv4Route.default())
            continue
        }
        for c in try cidrs(start: s, end: e) {
            routes.append(NEIPv4Route(destinationAddress: c.address, subnetMask: c.mask))
        }
    }

    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: host)
    let v4 = NEIPv4Settings(addresses: [address], subnetMasks: ["255.255.255.255"])
    v4.includedRoutes = routes
    settings.ipv4Settings = v4
    settings.dnsSettings = NEDNSSettings(servers: dns)

    var warnings: [TunnelSettingsWarning] = []
    if info.dns_truncated != 0 { warnings.append(.dnsTruncated) }
    if info.routes_truncated != 0 { warnings.append(.routesTruncated) }
    return (settings, warnings)
}
