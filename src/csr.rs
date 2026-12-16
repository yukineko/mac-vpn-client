//! PKCS#10 certificate signing request signed through an [`ExternalSigner`]
//! (e.g. a Secure Enclave key whose private half never leaves the hardware).

use std::str::FromStr;

use der::asn1::{BitString, Ia5String, OctetString, SetOfVec};
use der::{Decode, Encode};
use p256::ecdsa::VerifyingKey;
use p256::pkcs8::EncodePublicKey;
use ryke::ExternalSigner;
use sha2::{Digest, Sha256};
use spki::{AlgorithmIdentifierOwned, ObjectIdentifier, SubjectPublicKeyInfoOwned};
use x509_cert::attr::Attribute;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::request::{CertReq, CertReqInfo, ExtensionReq, Version};

const ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");

fn e<T: std::fmt::Display>(what: &'static str) -> impl FnOnce(T) -> String {
    move |err| format!("{what}: {err}")
}

/// Build a DER PKCS#10 CSR (ecdsa-with-SHA256) with subject `CN=common_name` and
/// an extensionRequest carrying a SAN dNSName `dns_san`. The SHA-256 digest of
/// the DER `CertificationRequestInfo` is signed by `signer`, which must return a
/// DER-encoded ECDSA signature.
pub fn build_csr(
    signer: &dyn ExternalSigner,
    public_key: &VerifyingKey,
    common_name: &str,
    dns_san: &str,
) -> Result<Vec<u8>, String> {
    let subject = Name::from_str(&format!("CN={common_name}")).map_err(e("subject"))?;
    let spki_der = public_key.to_public_key_der().map_err(e("spki"))?;
    let public_key = SubjectPublicKeyInfoOwned::from_der(spki_der.as_bytes()).map_err(e("spki decode"))?;

    let san = SubjectAltName(vec![GeneralName::DnsName(Ia5String::new(dns_san).map_err(e("san"))?)]);
    let ext = Extension {
        extn_id: SUBJECT_ALT_NAME,
        critical: false,
        extn_value: OctetString::new(san.to_der().map_err(e("san encode"))?).map_err(e("san octets"))?,
    };
    let attr = Attribute::try_from(ExtensionReq(vec![ext])).map_err(e("extensionRequest"))?;
    let mut attributes = SetOfVec::new();
    attributes.insert(attr).map_err(e("attributes"))?;

    let info = CertReqInfo { version: Version::V1, subject, public_key, attributes };
    let info_der = info.to_der().map_err(e("info encode"))?;
    let digest: [u8; 32] = Sha256::digest(&info_der).into();
    let sig = signer.sign_digest_p256(&digest).map_err(|err| format!("sign: {err:?}"))?;

    let req = CertReq {
        info,
        algorithm: AlgorithmIdentifierOwned { oid: ECDSA_WITH_SHA256, parameters: None },
        signature: BitString::from_bytes(&sig).map_err(e("signature"))?,
    };
    req.to_der().map_err(e("csr encode"))
}
