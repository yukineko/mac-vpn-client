//! R4: PKCS#10 CSR built with a software ExternalSigner; parsed and verified
//! independently of the implementation.

use der::asn1::ObjectIdentifier;
use der::{Decode, Encode};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, SigningKey as P256SigningKey, VerifyingKey};
use ryke::{ExternalSigner, IkeError};
use ryke_eval::csr::build_csr;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::request::{CertReq, ExtensionReq};


struct SoftSigner {
    key: P256SigningKey,
}

impl ExternalSigner for SoftSigner {
    fn sign_digest_p256(&self, digest: &[u8; 32]) -> Result<Vec<u8>, IkeError> {
        let sig: Signature = self
            .key
            .sign_prehash(digest)
            .map_err(|_| IkeError::Crypto("test signer failed"))?;
        Ok(sig.to_der().as_bytes().to_vec())
    }
}

const CN: &str = "device-01.example.test";
const SAN: &str = "device-01.example.test";

/// Parses `der` as a CertReq and checks algorithm, CN, SAN, SPKI and signature.
/// Signature verification is done here, not via any ryke_eval helper.
fn check_csr(der_bytes: &[u8], vk: &VerifyingKey) {
    let csr = CertReq::from_der(der_bytes).expect("CSR DER parses as CertReq");

    // ecdsa-with-SHA256
    assert_eq!(csr.algorithm.oid.to_string(), "1.2.840.10045.4.3.2");

    // subject CN
    let cn_oid: ObjectIdentifier = "2.5.4.3".parse().unwrap();
    let mut cns = Vec::new();
    for rdn in csr.info.subject.0.iter() {
        for atv in rdn.0.iter() {
            if atv.oid == cn_oid {
                cns.push(String::from_utf8(atv.value.value().to_vec()).expect("CN is utf8"));
            }
        }
    }
    assert_eq!(cns, vec![CN.to_string()]);

    // extensionRequest -> SubjectAltName dNSName
    let ext_req_oid: ObjectIdentifier = "1.2.840.113549.1.9.14".parse().unwrap();
    let mut dns = Vec::new();
    let mut found_ext_req = false;
    for attr in csr.info.attributes.iter() {
        if attr.oid != ext_req_oid {
            continue;
        }
        found_ext_req = true;
        for val in attr.values.iter() {
            let req: ExtensionReq = val.decode_as().expect("ExtensionReq decodes");
            for ext in req.0.iter() {
                if ext.extn_id.to_string() == "2.5.29.17" {
                    let san = SubjectAltName::from_der(ext.extn_value.as_bytes())
                        .expect("SAN decodes");
                    for gn in san.0.iter() {
                        if let GeneralName::DnsName(n) = gn {
                            dns.push(n.to_string());
                        }
                    }
                }
            }
        }
    }
    assert!(found_ext_req, "extensionRequest attribute present");
    assert_eq!(dns, vec![SAN.to_string()]);

    // SPKI matches input key
    let spki_vk = VerifyingKey::from_sec1_bytes(
        csr.info.public_key.subject_public_key.raw_bytes(),
    )
    .expect("SPKI holds a P-256 point");
    assert_eq!(&spki_vk, vk);

    // Signature over CertificationRequestInfo DER
    let info_der = csr.info.to_der().expect("info encodes");
    let sig = Signature::from_der(csr.signature.raw_bytes()).expect("signature is X9.62 DER");
    spki_vk.verify(&info_der, &sig).expect("CSR signature verifies");

    // Negative control: tampered info must not verify.
    let mut bad = info_der.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert!(spki_vk.verify(&bad, &sig).is_err());
}

#[test]
fn csr_from_software_signer_parses_and_verifies() {
    let key = P256SigningKey::from_slice(&[7u8; 32]).expect("valid scalar");
    let vk = *key.verifying_key();
    let signer = SoftSigner { key };
    let der = build_csr(&signer, &vk, CN, SAN).expect("build_csr succeeds");
    check_csr(&der, &vk);
}
