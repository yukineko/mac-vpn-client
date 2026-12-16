import Foundation
import Security

// R4 smoke: Secure Enclave ephemeral key -> ryke_vpn_build_csr via @convention(c) callback.

func fail(_ msg: String) -> Never {
    FileHandle.standardError.write((msg + "\n").data(using: .utf8)!)
    exit(1)
}

func hex(_ bytes: [UInt8]) -> String {
    return bytes.map { String(format: "%02x", $0) }.joined()
}

// Ephemeral (non-permanent) Secure Enclave key.
var acError: Unmanaged<CFError>?
guard let access = SecAccessControlCreateWithFlags(
    kCFAllocatorDefault,
    kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    .privateKeyUsage,
    &acError
) else {
    fail("SecAccessControlCreateWithFlags failed: \(String(describing: acError?.takeRetainedValue()))")
}

let attrs: [String: Any] = [
    kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
    kSecAttrKeySizeInBits as String: 256,
    kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
    kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: false,
        kSecAttrAccessControl as String: access,
    ] as [String: Any],
]

var keyError: Unmanaged<CFError>?
guard let privKey = SecKeyCreateRandomKey(attrs as CFDictionary, &keyError) else {
    fail("SecKeyCreateRandomKey (Secure Enclave) failed: \(String(describing: keyError?.takeRetainedValue()))")
}

guard let keyAttrs = SecKeyCopyAttributes(privKey) as? [String: Any],
      let tokenID = keyAttrs[kSecAttrTokenID as String] as? String else {
    fail("cannot read kSecAttrTokenID from key attributes")
}

guard let pub = SecKeyCopyPublicKey(privKey) else {
    fail("SecKeyCopyPublicKey failed")
}
var pubError: Unmanaged<CFError>?
guard let pubData = SecKeyCopyExternalRepresentation(pub, &pubError) as Data? else {
    fail("SecKeyCopyExternalRepresentation failed: \(String(describing: pubError?.takeRetainedValue()))")
}
let pubBytes = [UInt8](pubData)
if pubBytes.count != 65 || pubBytes[0] != 0x04 {
    fail("unexpected public key encoding: \(pubBytes.count) bytes")
}

// Non-capturing C callback; the key travels through ctx.
let signCallback: @convention(c) (
    UnsafeMutableRawPointer?, UnsafePointer<UInt8>?,
    UnsafeMutablePointer<UInt8>?, Int, UnsafeMutablePointer<Int>?
) -> Int32 = { ctx, digest, sigOut, sigCap, sigLen in
    guard let ctx = ctx, let digest = digest, let sigOut = sigOut, let sigLen = sigLen else { return -1 }
    let key = Unmanaged<SecKey>.fromOpaque(ctx).takeUnretainedValue()
    let digestData = Data(bytes: digest, count: 32)
    var err: Unmanaged<CFError>?
    guard let sig = SecKeyCreateSignature(key, .ecdsaSignatureDigestX962SHA256,
                                          digestData as CFData, &err) as Data? else {
        return -1
    }
    if sig.count > sigCap { return -1 }
    sig.copyBytes(to: sigOut, count: sig.count)
    sigLen.pointee = sig.count
    return 0
}

let ctx = Unmanaged.passUnretained(privKey).toOpaque()
let cn = "device-01.example.test"
let cap = 4096
var out = [UInt8](repeating: 0, count: cap)
var outLen: Int = 0

let rc: Int32 = pubBytes.withUnsafeBufferPointer { pubPtr in
    out.withUnsafeMutableBufferPointer { outPtr in
        ryke_vpn_build_csr(signCallback, ctx, pubPtr.baseAddress, pubPtr.count,
                           cn, cn, outPtr.baseAddress, cap, &outLen)
    }
}
if rc != 0 { fail("ryke_vpn_build_csr returned \(rc)") }
if outLen == 0 || outLen > cap { fail("bad CSR length \(outLen)") }

print("pubkey=\(hex(pubBytes))")
print("tokenid=\(tokenID)")
print("csr=\(hex(Array(out[0..<outLen])))")
exit(0)
