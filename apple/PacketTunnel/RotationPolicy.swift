import Foundation

/// Source of a freshly issued client certificate (leaf DER plus its not_after, unix seconds).
protocol CertificateSource {
    func fetchCertificate() throws -> (leafDER: Data, notAfter: UInt64)
}

enum RotationAction: Equatable {
    case none
    case reconnect(leafDER: Data, notAfter: UInt64)
}

/// Decides whether to swap certificates. Independent of NetworkExtension.
struct RotationPolicy {
    let source: CertificateSource
    let needsRotation: (UInt64, UInt64) -> Int32

    init(source: CertificateSource,
         needsRotation: @escaping (UInt64, UInt64) -> Int32 = { ryke_vpn_needs_rotation($0, $1) }) {
        self.source = source
        self.needsRotation = needsRotation
    }

    func evaluate(currentNotAfter: UInt64, now: UInt64) throws -> RotationAction {
        guard needsRotation(currentNotAfter, now) == 1 else { return .none }
        let fresh = try source.fetchCertificate()
        return .reconnect(leafDER: fresh.leafDER, notAfter: fresh.notAfter)
    }
}
