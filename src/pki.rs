//! Throwaway ECDSA P-256 PKI for tests (RustCrypto only).

use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use der::asn1::{GeneralizedTime, UtcTime};
use der::{DateTime, Encode};
use p256::ecdsa::{DerSignature, SigningKey};
use sha2::{Digest, Sha256};
use spki::SubjectPublicKeyInfoOwned;
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};

pub const T0: u64 = 1_800_000_000;
pub const HOUR: u64 = 3600;

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn next_key(label: &str) -> (SigningKey, u64) {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut ctr = 0u32;
    loop {
        let mut h = Sha256::new();
        h.update(b"ryke-eval-pki");
        h.update(label.as_bytes());
        h.update(n.to_be_bytes());
        h.update(std::process::id().to_be_bytes());
        h.update(ctr.to_be_bytes());
        if let Ok(k) = SigningKey::from_slice(&h.finalize()) {
            return (k, n);
        }
        ctr += 1;
    }
}

fn time(unix: u64) -> Time {
    let d = Duration::from_secs(unix);
    // RFC 5280: UTCTime through 2049, GeneralizedTime afterwards.
    match UtcTime::from_unix_duration(d) {
        Ok(t) => Time::UtcTime(t),
        Err(_) => Time::GeneralTime(GeneralizedTime::from_date_time(
            DateTime::from_unix_duration(d).expect("valid time"),
        )),
    }
}

fn validity(nb: u64, na: u64) -> Validity {
    Validity { not_before: time(nb), not_after: time(na) }
}

fn spki_of(key: &SigningKey) -> SubjectPublicKeyInfoOwned {
    let der = p256::pkcs8::EncodePublicKey::to_public_key_der(key.verifying_key()).expect("spki");
    <SubjectPublicKeyInfoOwned as der::Decode>::from_der(der.as_bytes()).expect("spki decode")
}

pub struct Ca {
    pub cert_der: Vec<u8>,
    key: SigningKey,
    name: Name,
}

impl Ca {
    pub fn generate(common_name: &str, not_before: u64, not_after: u64) -> Ca {
        let (key, n) = next_key(common_name);
        let name = Name::from_str(&format!("CN={common_name}")).expect("name");
        let b = CertificateBuilder::new(
            Profile::Root,
            SerialNumber::from(n as u32),
            validity(not_before, not_after),
            name.clone(),
            spki_of(&key),
            &key,
        )
        .expect("builder");
        let cert = b.build::<DerSignature>().expect("build CA");
        Ca { cert_der: cert.to_der().expect("der"), key, name }
    }

    pub fn issue(&self, dns_name: &str, not_before: u64, not_after: u64) -> Leaf {
        let (key, n) = next_key(dns_name);
        let cert_der = self.issue_spki(dns_name, not_before, not_after, spki_of(&key), n);
        Leaf { cert_der, dns_name: dns_name.to_string(), key }
    }

    /// Issue a leaf certificate (DER) for a caller-supplied public key.
    pub fn issue_for_public_key(
        &self,
        dns_name: &str,
        not_before: u64,
        not_after: u64,
        public_key: &p256::ecdsa::VerifyingKey,
    ) -> Vec<u8> {
        let der = p256::pkcs8::EncodePublicKey::to_public_key_der(public_key).expect("spki");
        let spki = <SubjectPublicKeyInfoOwned as der::Decode>::from_der(der.as_bytes())
            .expect("spki decode");
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        self.issue_spki(dns_name, not_before, not_after, spki, n)
    }

    fn issue_spki(
        &self,
        dns_name: &str,
        not_before: u64,
        not_after: u64,
        spki: SubjectPublicKeyInfoOwned,
        n: u64,
    ) -> Vec<u8> {
        let subject = Name::from_str(&format!("CN={dns_name}")).expect("name");
        let profile = Profile::Leaf {
            issuer: self.name.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: false,
        };
        let mut b = CertificateBuilder::new(
            profile,
            SerialNumber::from(1000 + n as u32),
            validity(not_before, not_after),
            subject,
            spki,
            &self.key,
        )
        .expect("builder");
        let san = SubjectAltName(vec![GeneralName::DnsName(
            der::asn1::Ia5String::new(dns_name).expect("ia5"),
        )]);
        b.add_extension(&san).expect("san");
        let cert = b.build::<DerSignature>().expect("build leaf");
        cert.to_der().expect("der")
    }
}

pub struct Leaf {
    pub cert_der: Vec<u8>,
    pub dns_name: String,
    key: SigningKey,
}

impl Leaf {
    pub fn signing_key(&self) -> ryke::SigningKey {
        ryke::SigningKey::EcdsaP256(self.key.clone())
    }

    pub fn chain(&self) -> Vec<Vec<u8>> {
        vec![self.cert_der.clone()]
    }
}
