import Foundation
import Security
import CryptoKit

// R2: RykeBridge.swift against a forked loopback Server.
// args: <server> <client_id> <server_id> <leaf.der> <ca.der> <key.x963> <now_unix>
// stdout: tunnel=..., sent_count=..., sent_digest=...; exit 1 on any failure.

let packetCount = 50
let overallTimeout: TimeInterval = 10

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("bridge_test: \(message)\n".utf8))
    exit(1)
}

func hex(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

func ipString(_ b: ArraySlice<UInt8>) -> String {
    b.map { String($0) }.joined(separator: ".")
}

/// Recognisable IPv4-looking packet: 0x45, big-endian sequence at bytes 4-5,
/// length varies per packet, rest is a pattern keyed by the sequence.
func makePacket(_ seq: Int) -> Data {
    let len = 40 + (seq * 13) % 200
    var p = [UInt8](repeating: 0, count: len)
    for i in 0..<len { p[i] = UInt8(truncatingIfNeeded: i &* 7 &+ seq &* 31 &+ 3) }
    p[0] = 0x45
    p[4] = UInt8(seq >> 8)
    p[5] = UInt8(seq & 0xff)
    return Data(p)
}

func describe(_ info: RykeTunnelInfo) -> String {
    var info = info
    let ip: String = withUnsafeBytes(of: &info.ipv4) { ipString(Array($0)[0..<4]) }
    let dnsCount = Int(info.dns_count)
    let dns: [String] = withUnsafeBytes(of: &info.dns) { raw -> [String] in
        let b = Array(raw)
        return (0..<min(dnsCount, b.count / 4)).map { ipString(b[($0 * 4)..<($0 * 4 + 4)]) }
    }
    let routeCount = Int(info.route_count)
    let routes: [String] = withUnsafeBytes(of: &info.routes) { raw -> [String] in
        let b = Array(raw)
        return (0..<min(routeCount, b.count / 8)).map {
            ipString(b[($0 * 8)..<($0 * 8 + 4)]) + "-" + ipString(b[($0 * 8 + 4)..<($0 * 8 + 8)])
        }
    }
    return "ip=\(ip);dns=\(dns.joined(separator: ","));routes=\(routes.joined(separator: ","))"
}

final class SendState: @unchecked Sendable {
    private let lock = NSLock()
    private var error: String?
    func record(_ e: String) { lock.lock(); if error == nil { error = e }; lock.unlock() }
    func get() -> String? { lock.lock(); defer { lock.unlock() }; return error }
}

@main
struct BridgeTest {
    static func main() {
        let args = CommandLine.arguments
        if args.count != 8 { fail("usage: bridge_test <server> <client_id> <server_id> <leaf> <ca> <key> <now_unix>") }
        let server = args[1], clientID = args[2], serverID = args[3]
        guard let leafDER = FileManager.default.contents(atPath: args[4]) else { fail("cannot read leaf \(args[4])") }
        guard let caDER = FileManager.default.contents(atPath: args[5]) else { fail("cannot read ca \(args[5])") }
        guard let keyData = FileManager.default.contents(atPath: args[6]) else { fail("cannot read key \(args[6])") }
        guard let nowUnix = UInt64(args[7]) else { fail("bad now_unix \(args[7])") }
        if keyData.count != 97 || keyData[0] != 0x04 { fail("key must be X9.63 04||X||Y||D (97 bytes), got \(keyData.count)") }

        // Software EC private key from X9.63 data.
        let attrs: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits: 256,
        ]
        var cfErr: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(keyData as CFData, attrs as CFDictionary, &cfErr) else {
            fail("SecKeyCreateWithData failed: \(String(describing: cfErr?.takeRetainedValue()))")
        }

        let session: RykeSession
        let info: RykeTunnelInfo
        do {
            (session, info) = try RykeSession.connect(
                server: server, clientID: clientID, serverID: serverID,
                leafDER: leafDER, caDER: caDER, key: key,
                nowUnix: nowUnix, timeoutMs: 5000)
        } catch {
            fail("connect failed: \(error)")
        }
        print("tunnel=\(describe(info))")
        fflush(stdout)

        // Packets and the send-order digest (SHA-256 of the concatenated SHA-256s).
        let packets = (0..<packetCount).map { makePacket($0) }
        var concat = Data()
        for p in packets { concat.append(contentsOf: SHA256.hash(data: p)) }
        let sentDigest = hex(Array(SHA256.hash(data: concat)))

        // Sender thread.
        let state = SendState()
        let done = DispatchSemaphore(value: 0)
        let sender = Thread {
            for p in packets {
                do { try session.send(p) } catch { state.record("send failed: \(error)"); break }
            }
            done.signal()
        }
        sender.start()

        // Receive loop on the main thread; nil (timeout) continues; 10 s overall cap.
        var received = [Int: Data]()
        let deadline = Date().addingTimeInterval(overallTimeout)
        while received.count < packetCount && Date() < deadline {
            if let e = state.get() { fail(e) }
            let pkt: Data?
            do { pkt = try session.recv(timeoutMs: 20) } catch { fail("recv failed: \(error)") }
            guard let pkt = pkt else { continue }
            if pkt.count < 6 { fail("short echoed packet (\(pkt.count) bytes)") }
            let seq = Int(pkt[pkt.startIndex + 4]) << 8 | Int(pkt[pkt.startIndex + 5])
            if seq >= packetCount { fail("echoed packet with unknown sequence \(seq)") }
            if received[seq] != nil { fail("duplicate echoed packet \(seq)") }
            if pkt != packets[seq] { fail("echoed packet \(seq) differs from the sent bytes") }
            received[seq] = pkt
        }
        if done.wait(timeout: .now() + 5) == .timedOut { fail("sender thread did not finish") }
        if let e = state.get() { fail(e) }
        if received.count != packetCount {
            let missing = (0..<packetCount).filter { received[$0] == nil }
            fail("received \(received.count)/\(packetCount) packets; missing \(missing)")
        }

        print("sent_count=\(packetCount)")
        print("sent_digest=\(sentDigest)")
        fflush(stdout)

        // close is idempotent.
        session.close()
        session.close()
        exit(0)
    }
}
