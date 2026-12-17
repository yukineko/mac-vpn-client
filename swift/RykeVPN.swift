// Swift wrapper over the ryke C ABI (include/ryke_vpn.h) for IKEv2 + EAP-TLS.
//
// Use either the module map (add `include/` to the import paths and
// `import CRykeVPN`, which this file does when available) or a bridging header
// that includes ryke_vpn.h. Link libryke_eval.a with Security, CoreFoundation
// and iconv.
//
// Threading: a session must be used from one thread at a time (e.g. one serial
// queue). `receive` blocks up to its timeout and, while waiting, answers server
// DPD and sends NAT keepalives — keep calling it.

import Foundation
import Security
#if canImport(CRykeVPN)
import CRykeVPN
#endif

public enum RykeVPNError: Error, CustomStringConvertible {
    case invalidArgument(String)
    case ike(String)
    case signer(String)
    case timeout(String)
    case closed(String)
    case bufferTooSmall(Int)
    case panic
    case other(Int32, String)

    static func from(_ rc: Int32) -> RykeVPNError {
        let msg = RykeVPN.lastError()
        switch rc {
        case RYKE_ERR_ARG: return .invalidArgument(msg)
        case RYKE_ERR_IKE: return .ike(msg)
        case RYKE_ERR_SIGNER: return .signer(msg)
        case RYKE_ERR_TIMEOUT: return .timeout(msg)
        case RYKE_ERR_CLOSED: return .closed(msg)
        case RYKE_ERR_PANIC: return .panic
        default: return .other(rc, msg)
        }
    }

    public var description: String {
        switch self {
        case .invalidArgument(let m): return "invalid argument: \(m)"
        case .ike(let m): return "IKE: \(m)"
        case .signer(let m): return "signer: \(m)"
        case .timeout(let m): return "timeout: \(m)"
        case .closed(let m): return "closed: \(m)"
        case .bufferTooSmall(let n): return "buffer too small (need \(n))"
        case .panic: return "internal panic"
        case .other(let rc, let m): return "error \(rc): \(m)"
        }
    }
}

/// The tunnel parameters the server assigned.
public struct RykeTunnel {
    /// Virtual IPv4 (4 bytes), if assigned.
    public let ipv4: [UInt8]?
    public let dns: [[UInt8]]
    /// Traffic selectors (remote ranges) as (start, end) IPv4 pairs.
    public let routes: [(start: [UInt8], end: [UInt8])]

    init(_ i: RykeTunnelInfo) {
        func bytes4(_ t: (UInt8, UInt8, UInt8, UInt8)) -> [UInt8] { [t.0, t.1, t.2, t.3] }
        ipv4 = i.has_ipv4 != 0 ? bytes4(i.ipv4) : nil
        var info = i
        let dnsAll = withUnsafeBytes(of: &info.dns) { raw in
            (0..<Int(RYKE_MAX_DNS)).map { Array(raw[($0 * 4)..<($0 * 4 + 4)]) }
        }
        dns = Array(dnsAll.prefix(Int(i.dns_count)))
        let routesAll = withUnsafeBytes(of: &info.routes) { raw in
            (0..<Int(RYKE_MAX_ROUTES)).map { n -> (start: [UInt8], end: [UInt8]) in
                let o = n * 8
                return (Array(raw[o..<(o + 4)]), Array(raw[(o + 4)..<(o + 8)]))
            }
        }
        routes = Array(routesAll.prefix(Int(i.route_count)))
    }
}

/// How the client proves possession of its certificate's key.
public enum RykeClientKey {
    /// PKCS#8 DER private key (RSA or EC) held in memory.
    case pkcs8(Data)
    /// A P-256 private key reference (e.g. Secure Enclave); signs with
    /// `.ecdsaSignatureDigestX962SHA256`.
    case secKey(SecKey)
    /// Custom signer: SHA-256 digest (32 bytes) in, X9.62 DER ECDSA P-256 signature out.
    case signer((Data) -> Data?)
}

public enum RykeVPN {
    /// This thread's last error text from the library.
    public static func lastError() -> String {
        let n = ryke_vpn_last_error(nil, 0)
        if n == 0 { return "" }
        var buf = [CChar](repeating: 0, count: n + 1)
        _ = ryke_vpn_last_error(&buf, buf.count)
        return String(cString: buf)
    }
}

/// Boxed signer passed through the C callback's context pointer.
private final class SignerBox {
    let sign: (Data) -> Data?
    init(_ sign: @escaping (Data) -> Data?) { self.sign = sign }
}

private let signTrampoline: ryke_sign_fn = { ctx, digest, sigOut, sigCap, sigLen in
    guard let ctx, let digest, let sigOut, let sigLen else { return 1 }
    let box = Unmanaged<SignerBox>.fromOpaque(ctx).takeUnretainedValue()
    guard let sig = box.sign(Data(bytes: digest, count: 32)), sig.count > 0, sig.count <= sigCap else { return 1 }
    sig.copyBytes(to: sigOut, count: sig.count)
    sigLen.pointee = sig.count
    return 0
}

public final class RykeEapTlsSession {
    private var raw: OpaquePointer?
    public let tunnel: RykeTunnel

    private init(raw: OpaquePointer, tunnel: RykeTunnel) {
        self.raw = raw
        self.tunnel = tunnel
    }

    /// Connect with IKEv2 + EAP-TLS.
    /// - Parameters:
    ///   - server: "host:port" (IKE, port 500).
    ///   - serverName: DNS name in the server certificate SAN.
    ///   - eapIdentity: EAP identity (UPN), matched against the client certificate.
    ///   - caDER: trusted CA certificate(s), DER (may be concatenated).
    ///   - clientChainDER: client certificate chain, DER, leaf first.
    ///   - rekeyChildAfterSeconds / rekeyIkeAfterSeconds: when the client rekeys the
    ///     CHILD SA / IKE SA by itself (0: the library default, 50 min / 7 h 30 min).
    ///   - mobike: offer MOBIKE (RFC 4555) so that `updateAddress()` can keep the
    ///     session after a network change, if the server accepts it.
    public static func connect(
        server: String,
        serverName: String,
        eapIdentity: String,
        caDER: Data,
        clientChainDER: Data,
        key: RykeClientKey,
        tls13: Bool = false,
        timeoutMs: UInt32 = 3000,
        attempts: UInt32 = 4,
        rekeyChildAfterSeconds: UInt32 = 0,
        rekeyIkeAfterSeconds: UInt32 = 0,
        mobike: Bool = false,
        now: Date = Date()
    ) throws -> RykeEapTlsSession {
        var signer: SignerBox?
        var keyData = Data()
        switch key {
        case .pkcs8(let d): keyData = d
        case .signer(let f): signer = SignerBox(f)
        case .secKey(let k):
            signer = SignerBox { digest in
                var err: Unmanaged<CFError>?
                return SecKeyCreateSignature(k, .ecdsaSignatureDigestX962SHA256, digest as CFData, &err) as Data?
            }
        }
        let ctx = signer.map { Unmanaged.passUnretained($0).toOpaque() }
        var info = RykeTunnelInfo()
        var out: OpaquePointer?
        var flags: UInt32 = 0
        if tls13 { flags |= RYKE_EAP_TLS13 }
        if mobike { flags |= RYKE_EAP_MOBIKE }

        let rc: Int32 = server.withCString { cServer in
            serverName.withCString { cName in
                eapIdentity.withCString { cId in
                    caDER.withUnsafeBytes { ca in
                        clientChainDER.withUnsafeBytes { chain in
                            keyData.withUnsafeBytes { kd in
                                var p = RykeEapTlsParams()
                                p.server = cServer
                                p.server_name = cName
                                p.eap_identity = cId
                                p.ca_der = ca.bindMemory(to: UInt8.self).baseAddress
                                p.ca_len = ca.count
                                p.client_chain_der = chain.bindMemory(to: UInt8.self).baseAddress
                                p.client_chain_len = chain.count
                                if kd.count > 0 {
                                    p.client_key_der = kd.bindMemory(to: UInt8.self).baseAddress
                                    p.client_key_len = kd.count
                                } else {
                                    p.sign = signTrampoline
                                    p.sign_ctx = ctx
                                }
                                p.now_unix = UInt64(now.timeIntervalSince1970)
                                p.timeout_ms = timeoutMs
                                p.attempts = attempts
                                p.rekey_child_after_s = rekeyChildAfterSeconds
                                p.rekey_ike_after_s = rekeyIkeAfterSeconds
                                p.flags = flags
                                return ryke_vpn_connect_eap_tls(&p, &out, &info)
                            }
                        }
                    }
                }
            }
        }
        withExtendedLifetime(signer) {}
        guard rc == RYKE_OK, let raw = out else { throw RykeVPNError.from(rc) }
        return RykeEapTlsSession(raw: raw, tunnel: RykeTunnel(info))
    }

    /// Send one inner IPv4 packet through the tunnel.
    public func send(_ packet: Data) throws {
        guard let raw else { throw RykeVPNError.closed("session disconnected") }
        let rc = packet.withUnsafeBytes { b in
            ryke_vpn_send(raw, b.bindMemory(to: UInt8.self).baseAddress, b.count)
        }
        if rc != RYKE_OK { throw RykeVPNError.from(rc) }
    }

    /// Receive one inner IP packet; `nil` when nothing arrived within `timeoutMs`.
    public func receive(timeoutMs: UInt32, maxSize: Int = 65535) throws -> Data? {
        guard let raw else { throw RykeVPNError.closed("session disconnected") }
        var buf = [UInt8](repeating: 0, count: maxSize)
        var len = 0
        let rc = ryke_vpn_recv(raw, &buf, buf.count, &len, timeoutMs)
        switch rc {
        case RYKE_OK: return Data(buf[0..<len])
        case RYKE_ERR_TIMEOUT: return nil
        case RYKE_ERR_BUFFER: throw RykeVPNError.bufferTooSmall(len)
        default: throw RykeVPNError.from(rc)
        }
    }

    /// After the local address changed (e.g. an NWPathMonitor update): move the
    /// session to a new socket and tell the server with UPDATE_SA_ADDRESSES
    /// (MOBIKE). Needs `mobike: true` at connect and a server that accepted it.
    /// If this throws, treat the session as lost and connect again.
    public func updateAddress() throws {
        guard let raw else { throw RykeVPNError.closed("session disconnected") }
        let rc = ryke_vpn_update_address(raw)
        guard rc == RYKE_OK else { throw RykeVPNError.from(rc) }
    }

    /// Delete the IKE SA on the server (best effort) and release the session.
    public func disconnect() {
        if let raw {
            _ = ryke_vpn_disconnect(raw)
            self.raw = nil
        }
    }

    deinit {
        if let raw { ryke_vpn_free(raw) }
    }
}
