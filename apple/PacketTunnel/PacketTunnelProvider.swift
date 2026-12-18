import Foundation
import NetworkExtension
import Security

/// Reference packet-tunnel provider (not exercised on a device; see the ne-scaffold spec A2).
///
/// providerConfiguration keys: "server" ("a.b.c.d:port"), "clientID", "serverID" (optional),
/// "leafDER" (Data), "caDER" (Data), "notAfter" (unix seconds), "keyTag" (Keychain application tag).
/// The container app can push a renewed leaf certificate with handleAppMessage:
/// 8 bytes big-endian not_after followed by the leaf DER.
public final class PacketTunnelProvider: NEPacketTunnelProvider {
    private enum ConfigError: Error { case missing(String), keyNotFound(OSStatus) }

    private struct Config {
        let server: String
        let clientID: String
        let serverID: String?
        let caDER: Data
        let keyTag: Data
    }

    /// Certificate pushed by the container app (the only certificate-issuing channel here).
    private final class PushedCertificate: CertificateSource {
        private let lock = NSLock()
        private var pending: (leafDER: Data, notAfter: UInt64)?
        func set(_ leaf: Data, _ notAfter: UInt64) { lock.lock(); pending = (leaf, notAfter); lock.unlock() }
        func fetchCertificate() throws -> (leafDER: Data, notAfter: UInt64) {
            lock.lock(); defer { lock.unlock() }
            guard let p = pending else { throw NEVPNError(.configurationInvalid) }
            return p
        }
    }

    private let stateLock = NSLock()
    private var session: RykeSession?
    private var running = false
    private var config: Config?
    private var key: SecKey?
    private var notAfter: UInt64 = 0
    private let certificates = PushedCertificate()
    private let recvQueue = DispatchQueue(label: "ryke.recv")

    public override func startTunnel(options: [String: NSObject]?,
                              completionHandler: @escaping (Error?) -> Void) {
        do {
            let proto = protocolConfiguration as? NETunnelProviderProtocol
            guard let dict = proto?.providerConfiguration else { throw ConfigError.missing("providerConfiguration") }
            func string(_ k: String) throws -> String {
                guard let v = dict[k] as? String else { throw ConfigError.missing(k) }
                return v
            }
            func data(_ k: String) throws -> Data {
                guard let v = dict[k] as? Data else { throw ConfigError.missing(k) }
                return v
            }
            let cfg = Config(server: try string("server"), clientID: try string("clientID"),
                             serverID: dict["serverID"] as? String, caDER: try data("caDER"),
                             keyTag: Data(try string("keyTag").utf8))
            let leaf = try data("leafDER")
            let na = (dict["notAfter"] as? NSNumber)?.uint64Value ?? 0
            let secKey = try Self.loadKey(tag: cfg.keyTag)
            let (s, info) = try RykeSession.connect(
                server: cfg.server, clientID: cfg.clientID, serverID: cfg.serverID,
                leafDER: leaf, caDER: cfg.caDER, key: secKey,
                nowUnix: UInt64(Date().timeIntervalSince1970), timeoutMs: 5000)
            let (settings, warnings) = try makeNetworkSettings(info: info, server: cfg.server)
            if !warnings.isEmpty { NSLog("ryke: tunnel settings warnings: \(warnings)") }

            stateLock.lock()
            config = cfg; key = secKey; notAfter = na; session = s; running = true
            stateLock.unlock()

            setTunnelNetworkSettings(settings) { [weak self] error in
                if let error = error {
                    self?.shutdown()
                    completionHandler(error)
                    return
                }
                self?.readLoop()
                self?.recvQueue.async { self?.receiveLoop() }
                completionHandler(nil)
            }
        } catch {
            shutdown()
            completionHandler(error)
        }
    }

    public override func stopTunnel(with reason: NEProviderStopReason,
                             completionHandler: @escaping () -> Void) {
        shutdown()
        completionHandler()
    }

    public override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        if messageData.count > 8 {
            let na = messageData.prefix(8).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
            certificates.set(Data(messageData.dropFirst(8)), na)
        }
        completionHandler?(nil)
    }

    // MARK: packet pump

    private func currentSession() -> RykeSession? {
        stateLock.lock(); defer { stateLock.unlock() }
        return running ? session : nil
    }

    /// Reads from the TUN and sends into the tunnel; re-arms itself after each batch.
    private func readLoop() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self = self, let s = self.currentSession() else { return }
            for p in packets {
                do { try s.send(p) } catch { NSLog("ryke: send failed: \(error)") }
            }
            self.readLoop()
        }
    }

    /// Runs on a dedicated queue: tunnel -> TUN, plus periodic certificate rotation.
    private func receiveLoop() {
        let policy = RotationPolicy(source: certificates)
        var lastCheck = Date.distantPast
        while true {
            guard let s = currentSession() else { return }
            do {
                if let pkt = try s.recv() {
                    packetFlow.writePackets([pkt], withProtocols: [NSNumber(value: AF_INET)])
                }
            } catch {
                NSLog("ryke: recv failed: \(error)")
                cancelTunnelWithError(error)
                shutdown()
                return
            }
            if Date().timeIntervalSince(lastCheck) >= 10 {
                lastCheck = Date()
                rotateIfNeeded(policy)
            }
        }
    }

    private func rotateIfNeeded(_ policy: RotationPolicy) {
        stateLock.lock()
        let cfg = config, k = key, na = notAfter, old = session
        stateLock.unlock()
        guard let c = cfg, let secKey = k, let oldSession = old else { return }
        let now = UInt64(Date().timeIntervalSince1970)
        do {
            guard case let .reconnect(leaf, newNotAfter) = try policy.evaluate(currentNotAfter: na, now: now) else { return }
            let (fresh, _) = try RykeSession.connect(
                server: c.server, clientID: c.clientID, serverID: c.serverID,
                leafDER: leaf, caDER: c.caDER, key: secKey, nowUnix: now, timeoutMs: 5000)
            stateLock.lock()
            session = fresh; notAfter = newNotAfter
            stateLock.unlock()
            oldSession.close()
        } catch {
            // No certificate available yet or reconnect failed: keep the old session.
            NSLog("ryke: rotation skipped: \(error)")
        }
    }

    private func shutdown() {
        stateLock.lock()
        running = false
        let s = session
        session = nil
        stateLock.unlock()
        s?.close()
    }

    // MARK: Keychain

    private static func loadKey(tag: Data) throws -> SecKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let ref = item else { throw ConfigError.keyNotFound(status) }
        return ref as! SecKey
    }
}
