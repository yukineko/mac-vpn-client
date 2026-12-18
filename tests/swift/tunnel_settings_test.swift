import Foundation
import NetworkExtension

// R1 test executable: failures print to stderr and exit(1). Nothing is skipped.

var failures = 0

func check(_ cond: Bool, _ msg: String, line: Int = #line) {
    if !cond {
        FileHandle.standardError.write(Data("FAIL (line \(line)): \(msg)\n".utf8))
        failures += 1
    }
}

func ip(_ s: String) -> [UInt8] { s.split(separator: ".").map { UInt8($0)! } }

struct TestRoute { let start: String; let end: String }

/// Builds a RykeTunnelInfo by writing bytes at the C struct's field offsets.
func makeInfo(hasIPv4: Bool = true, ipv4: String = "10.8.0.5", dns: [String] = [],
              routes: [TestRoute] = [], dnsTruncated: Bool = false,
              routesTruncated: Bool = false) -> RykeTunnelInfo {
    var info = RykeTunnelInfo()
    withUnsafeMutableBytes(of: &info) { raw in
        func put(_ off: Int?, _ bytes: [UInt8]) {
            let o = off!
            for (i, b) in bytes.enumerated() { raw[o + i] = b }
        }
        put(MemoryLayout<RykeTunnelInfo>.offset(of: \.has_ipv4), [hasIPv4 ? 1 : 0])
        put(MemoryLayout<RykeTunnelInfo>.offset(of: \.ipv4), ip(ipv4))
        put(MemoryLayout<RykeTunnelInfo>.offset(of: \.dns_truncated), [dnsTruncated ? 1 : 0])
        put(MemoryLayout<RykeTunnelInfo>.offset(of: \.routes_truncated), [routesTruncated ? 1 : 0])
        var n = UInt32(dns.count)
        let dcOff = MemoryLayout<RykeTunnelInfo>.offset(of: \.dns_count)!
        withUnsafeBytes(of: &n) { src in for i in 0..<4 { raw[dcOff + i] = src[i] } }
        let dnsOff = MemoryLayout<RykeTunnelInfo>.offset(of: \.dns)!
        for (i, d) in dns.enumerated() { put(dnsOff + i * 4, ip(d)) }
        var rc = UInt32(routes.count)
        let rcOff = MemoryLayout<RykeTunnelInfo>.offset(of: \.route_count)!
        withUnsafeBytes(of: &rc) { src in for i in 0..<4 { raw[rcOff + i] = src[i] } }
        let rOff = MemoryLayout<RykeTunnelInfo>.offset(of: \.routes)!
        let stride = MemoryLayout<RykeRoute>.stride
        let sOff = MemoryLayout<RykeRoute>.offset(of: \.start)!
        let eOff = MemoryLayout<RykeRoute>.offset(of: \.end)!
        for (i, r) in routes.enumerated() {
            put(rOff + i * stride + sOff, ip(r.start))
            put(rOff + i * stride + eOff, ip(r.end))
        }
    }
    return info
}

func cidrPairs(_ c: [IPv4CIDR]) -> [String] { c.map { "\($0.address)/\($0.mask)" } }

func routePairs(_ r: [NEIPv4Route]) -> [String] {
    r.map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" }
}

// MARK: cidrs

func testCidrs() {
    do {
        let r = try cidrs(start: "10.0.0.0", end: "10.255.255.255")
        check(r == [IPv4CIDR(address: "10.0.0.0", mask: "255.0.0.0")],
              "10/8 range: \(cidrPairs(r))")
    } catch { check(false, "10/8 range threw \(error)") }

    do {
        let r = try cidrs(start: "192.168.100.0", end: "192.168.100.255")
        check(r == [IPv4CIDR(address: "192.168.100.0", mask: "255.255.255.0")],
              "/24 range: \(cidrPairs(r))")
    } catch { check(false, "/24 range threw \(error)") }

    do {
        let r = try cidrs(start: "10.0.0.1", end: "10.0.0.6")
        let want = [
            IPv4CIDR(address: "10.0.0.1", mask: "255.255.255.255"),
            IPv4CIDR(address: "10.0.0.2", mask: "255.255.255.254"),
            IPv4CIDR(address: "10.0.0.4", mask: "255.255.255.254"),
            IPv4CIDR(address: "10.0.0.6", mask: "255.255.255.255"),
        ]
        check(r.count == 4, "10.0.0.1-6 must be exactly 4 blocks, got \(cidrPairs(r))")
        check(r == want, "10.0.0.1-6 blocks: \(cidrPairs(r))")
    } catch { check(false, "10.0.0.1-6 threw \(error)") }

    do {
        let r = try cidrs(start: "0.0.0.0", end: "255.255.255.255")
        check(r == [IPv4CIDR(address: "0.0.0.0", mask: "0.0.0.0")], "full range: \(cidrPairs(r))")
    } catch { check(false, "full range threw \(error)") }

    // start > end must be an error, not a result.
    do {
        let r = try cidrs(start: "10.0.0.6", end: "10.0.0.1")
        check(false, "start > end returned \(cidrPairs(r)) instead of throwing")
    } catch let e as TunnelSettingsError {
        check(e == .invalidRange, "start > end threw \(e), want invalidRange")
    } catch { check(false, "start > end threw unexpected \(error)") }
}

// MARK: makeNetworkSettings

func testMakeSettings() {
    let info = makeInfo(dns: ["1.1.1.1", "8.8.8.8"], routes: [
        TestRoute(start: "10.0.0.1", end: "10.0.0.6"),
        TestRoute(start: "192.168.100.0", end: "192.168.100.255"),
    ])
    do {
        let (s, warnings) = try makeNetworkSettings(info: info, server: "127.0.0.1:4500")
        check(s.tunnelRemoteAddress == "127.0.0.1",
              "tunnelRemoteAddress = \(s.tunnelRemoteAddress)")
        guard let v4 = s.ipv4Settings else { check(false, "ipv4Settings is nil"); return }
        check(v4.addresses == ["10.8.0.5"], "addresses = \(v4.addresses)")
        check(v4.subnetMasks == ["255.255.255.255"], "subnetMasks = \(v4.subnetMasks)")
        let want = [
            "10.0.0.1/255.255.255.255", "10.0.0.2/255.255.255.254",
            "10.0.0.4/255.255.255.254", "10.0.0.6/255.255.255.255",
            "192.168.100.0/255.255.255.0",
        ]
        check(routePairs(v4.includedRoutes ?? []) == want,
              "includedRoutes = \(routePairs(v4.includedRoutes ?? []))")
        check(s.dnsSettings?.servers == ["1.1.1.1", "8.8.8.8"],
              "dns servers = \(String(describing: s.dnsSettings?.servers))")
        check(warnings.isEmpty, "no truncation but warnings = \(warnings)")
    } catch { check(false, "makeNetworkSettings threw \(error)") }

    // All-routes range -> NEIPv4Route.default() (compare by value, not ==).
    do {
        let full = makeInfo(dns: ["1.1.1.1"], routes: [
            TestRoute(start: "0.0.0.0", end: "255.255.255.255")])
        let (s, _) = try makeNetworkSettings(info: full, server: "127.0.0.1:4500")
        let routes = s.ipv4Settings?.includedRoutes ?? []
        let def = NEIPv4Route.default()
        check(routes.count == 1, "full range gave \(routes.count) routes")
        if let r = routes.first {
            check(r.destinationAddress == def.destinationAddress
                  && r.destinationSubnetMask == def.destinationSubnetMask,
                  "full range route = \(r.destinationAddress)/\(r.destinationSubnetMask), "
                  + "want default \(def.destinationAddress)/\(def.destinationSubnetMask)")
        }
    } catch { check(false, "full-range settings threw \(error)") }

    // has_ipv4 == 0 -> error.
    do {
        let none = makeInfo(hasIPv4: false, dns: ["1.1.1.1"], routes: [])
        _ = try makeNetworkSettings(info: none, server: "127.0.0.1:4500")
        check(false, "has_ipv4 == 0 did not throw")
    } catch let e as TunnelSettingsError {
        check(e == .noAssignedAddress, "has_ipv4 == 0 threw \(e)")
    } catch { check(false, "has_ipv4 == 0 threw unexpected \(error)") }

    // Truncation: result AND warnings, conversion continues.
    do {
        let t = makeInfo(dns: ["1.1.1.1", "8.8.8.8"],
                         routes: [TestRoute(start: "10.0.0.0", end: "10.255.255.255")],
                         dnsTruncated: true, routesTruncated: false)
        let (s, w) = try makeNetworkSettings(info: t, server: "127.0.0.1:4500")
        check(!w.isEmpty, "dns_truncated gave no warning")
        check(s.ipv4Settings?.addresses == ["10.8.0.5"], "dns_truncated: result missing")
        check(s.dnsSettings?.servers == ["1.1.1.1", "8.8.8.8"], "dns_truncated: dns missing")
    } catch { check(false, "dns_truncated threw \(error)") }

    do {
        let t = makeInfo(dns: ["1.1.1.1"],
                         routes: [TestRoute(start: "10.0.0.0", end: "10.255.255.255")],
                         dnsTruncated: false, routesTruncated: true)
        let (s, w) = try makeNetworkSettings(info: t, server: "127.0.0.1:4500")
        check(!w.isEmpty, "routes_truncated gave no warning")
        check(routePairs(s.ipv4Settings?.includedRoutes ?? []) == ["10.0.0.0/255.0.0.0"],
              "routes_truncated: routes = \(routePairs(s.ipv4Settings?.includedRoutes ?? []))")
    } catch { check(false, "routes_truncated threw \(error)") }

    do {
        let t = makeInfo(dns: ["1.1.1.1"], routes: [],
                         dnsTruncated: true, routesTruncated: true)
        let (_, w) = try makeNetworkSettings(info: t, server: "127.0.0.1:4500")
        check(!w.isEmpty, "both truncated gave no warning")
    } catch { check(false, "both truncated threw \(error)") }
}

// MARK: RotationPolicy

final class FakeSource: CertificateSource {
    var calls = 0
    let leaf: Data
    let notAfter: UInt64
    init(leaf: Data, notAfter: UInt64) { self.leaf = leaf; self.notAfter = notAfter }
    func fetchCertificate() throws -> (leafDER: Data, notAfter: UInt64) {
        calls += 1
        return (leaf, notAfter)
    }
}

func testRotation() {
    let leaf = Data([0xde, 0xad, 0xbe, 0xef])

    // needsRotation == 1 -> reconnect with the freshly fetched certificate.
    do {
        let src = FakeSource(leaf: leaf, notAfter: 9_999)
        var seen: (UInt64, UInt64)? = nil
        let policy = RotationPolicy(source: src, needsRotation: { na, now in
            seen = (na, now)
            return 1
        })
        let a = try policy.evaluate(currentNotAfter: 1_000, now: 900)
        check(a == .reconnect(leafDER: leaf, notAfter: 9_999), "rotation=1 gave \(a)")
        check(src.calls == 1, "rotation=1 fetched \(src.calls) times, want 1")
        check(seen?.0 == 1_000 && seen?.1 == 900,
              "needsRotation args = \(String(describing: seen)), want (1000, 900)")
    } catch { check(false, "rotation=1 threw \(error)") }

    // needsRotation == 0 -> none, and the source is never called.
    do {
        let src = FakeSource(leaf: leaf, notAfter: 9_999)
        let policy = RotationPolicy(source: src, needsRotation: { _, _ in 0 })
        let a = try policy.evaluate(currentNotAfter: 1_000, now: 900)
        check(a == .none, "rotation=0 gave \(a)")
        check(src.calls == 0, "rotation=0 called the source \(src.calls) times")
    } catch { check(false, "rotation=0 threw \(error)") }
}

@main
struct TunnelSettingsTest {
    static func main() {
        testCidrs()
        testMakeSettings()
        testRotation()
        if failures > 0 {
            FileHandle.standardError.write(Data("\(failures) check(s) failed\n".utf8))
            exit(1)
        }
        print("ok")
        exit(0)
    }
}
