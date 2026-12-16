//! Secure Enclave backed [`ryke::ExternalSigner`] (macOS only).
//!
//! The P-256 key is created non-persistent in the Secure Enclave. There is no
//! fallback to a software key: if the Enclave is unavailable, `generate` fails.

use ryke::{ExternalSigner, IkeError};
use security_framework::key::{Algorithm, GenerateKeyOptions, KeyType, SecKey, Token};

pub struct SecureEnclaveSigner {
    private: SecKey,
    public: SecKey,
}

impl SecureEnclaveSigner {
    /// Create an ephemeral P-256 key in the Secure Enclave. On failure the
    /// error is the CFError description.
    pub fn generate() -> Result<SecureEnclaveSigner, String> {
        let mut opts = GenerateKeyOptions::default();
        opts.set_key_type(KeyType::ec())
            .set_size_in_bits(256)
            .set_token(Token::SecureEnclave);
        let private = SecKey::new(&opts).map_err(|e| e.description().to_string())?;
        let public = private
            .public_key()
            .ok_or_else(|| "SecKeyCopyPublicKey returned null".to_string())?;
        Ok(SecureEnclaveSigner { private, public })
    }

    /// SEC1 uncompressed public key (65 bytes, leading 0x04).
    pub fn public_key_sec1(&self) -> Vec<u8> {
        self.public
            .external_representation()
            .map(|d| d.bytes().to_vec())
            .unwrap_or_default()
    }

    /// SecKeyCopyExternalRepresentation of the private key; `None` for a
    /// non-exportable Secure Enclave key.
    pub fn private_key_external_representation(&self) -> Option<Vec<u8>> {
        self.private.external_representation().map(|d| d.bytes().to_vec())
    }
}

impl ExternalSigner for SecureEnclaveSigner {
    fn sign_digest_p256(&self, digest: &[u8; 32]) -> Result<Vec<u8>, IkeError> {
        self.private
            .create_signature(Algorithm::ECDSASignatureDigestX962SHA256, digest)
            .map_err(|_| IkeError::Crypto("Secure Enclave signing failed"))
    }
}
