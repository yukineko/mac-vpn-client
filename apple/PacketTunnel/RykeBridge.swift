import Foundation
import Security

enum RykeError: Error, Equatable {
    case status(Int32)
}

/// Signing callback handed to the C library. `ctx` is an unretained SecKey.
private let rykeSignCallback: @convention(c) (
    UnsafeMutableRawPointer?, UnsafePointer<UInt8>?, UnsafeMutablePointer<UInt8>?,
    Int, UnsafeMutablePointer<Int>?
) -> Int32 = { ctx, digest, sigOut, sigCap, sigLen in
    guard let ctx = ctx, let digest = digest, let sigOut = sigOut, let sigLen = sigLen else {
        return -1
    }
    let key = Unmanaged<SecKey>.fromOpaque(ctx).takeUnretainedValue()
    let data = Data(bytes: digest, count: 32)
    var error: Unmanaged<CFError>?
    guard let sig = SecKeyCreateSignature(
        key, .ecdsaSignatureDigestX962SHA256, data as CFData, &error) as Data? else {
        error?.release()
        return -1
    }
    guard sig.count <= sigCap else { return -1 }
    sig.copyBytes(to: sigOut, count: sig.count)
    sigLen.pointee = sig.count
    return 0
}

/// Swift wrapper over a C RykeSession. The C type is opaque and handled as OpaquePointer, so
/// this class can carry the same name as the C typedef. Every C call is serialised by one lock
/// (the C session must not be used from two threads at once).
final class RykeSession {
    private let lock = NSLock()
    private var handle: OpaquePointer?

    private init(handle: OpaquePointer) { self.handle = handle }

    deinit { close() }

    static func connect(server: String, clientID: String, serverID: String?,
                        leafDER: Data, caDER: Data, key: SecKey,
                        nowUnix: UInt64, timeoutMs: UInt32) throws -> (RykeSession, RykeTunnelInfo) {
        var info = RykeTunnelInfo()
        var out: OpaquePointer?
        let keyRef = Unmanaged.passUnretained(key)

        let status: Int32 = server.withCString { serverC in
            clientID.withCString { clientC in
                leafDER.withUnsafeBytes { leafRaw in
                    caDER.withUnsafeBytes { caRaw in
                        func run(_ serverIDC: UnsafePointer<CChar>?) -> Int32 {
                            var params = RykeConnectParams()
                            params.server = serverC
                            params.client_id_dns = clientC
                            params.client_chain_der = leafRaw.bindMemory(to: UInt8.self).baseAddress
                            params.client_chain_len = leafRaw.count
                            params.ca_der = caRaw.bindMemory(to: UInt8.self).baseAddress
                            params.ca_len = caRaw.count
                            params.server_id_dns = serverIDC
                            params.sign = rykeSignCallback
                            params.sign_ctx = keyRef.toOpaque()
                            params.now_unix = nowUnix
                            params.timeout_ms = timeoutMs
                            return withExtendedLifetime(key) {
                                ryke_vpn_connect(&params, &out, &info)
                            }
                        }
                        if let serverID = serverID {
                            return serverID.withCString { run($0) }
                        }
                        return run(nil)
                    }
                }
            }
        }
        guard status == 0, let h = out else {
            throw RykeError.status(status == 0 ? -1 : status)
        }
        return (RykeSession(handle: h), info)
    }

    func send(_ packet: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        guard let h = handle else { throw RykeError.status(-1) }
        let rc: Int32 = packet.withUnsafeBytes { raw in
            ryke_vpn_send(h, raw.bindMemory(to: UInt8.self).baseAddress, raw.count)
        }
        if rc != 0 { throw RykeError.status(rc) }
    }

    /// Returns nil when no packet arrived within `timeoutMs` (RYKE_ERR_TIMEOUT).
    func recv(timeoutMs: UInt32 = 20) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        guard let h = handle else { throw RykeError.status(-1) }
        var buf = [UInt8](repeating: 0, count: 65536)
        var len = 0
        var rc = ryke_vpn_recv(h, &buf, buf.count, &len, timeoutMs)
        if rc == -4 /* RYKE_ERR_BUFFER */ {
            buf = [UInt8](repeating: 0, count: len)
            rc = ryke_vpn_recv(h, &buf, buf.count, &len, timeoutMs)
        }
        if rc == -5 /* RYKE_ERR_TIMEOUT */ { return nil }
        if rc != 0 { throw RykeError.status(rc) }
        return Data(buf[0..<len])
    }

    /// Frees the C session. Idempotent.
    func close() {
        lock.lock()
        defer { lock.unlock() }
        if let h = handle {
            ryke_vpn_free(h)
            handle = nil
        }
    }
}
