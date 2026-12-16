# Fork notes

- Upstream: ryke 0.3.0 (crates.io, https://github.com/excitoon/ryke), MIT, by Vladimir Chebotarev. See `LICENSE.md`.
- This directory is a vendored copy, substituted for the crates.io release through
  `[patch.crates-io]` in the workspace root `Cargo.toml`. The version stays `0.3.0`.

## Why

`SigningKey` is a closed enum (`RsaSha256`, `EcdsaP256`) that holds the private key
in process memory, so a key that must stay outside the process (for example a
Secure Enclave key) cannot be plugged in.

## Changes

- Added `pub trait ExternalSigner: Send + Sync` with a single required method
  `sign_digest_p256(&self, digest: &[u8; 32]) -> Result<Vec<u8>, IkeError>`
  (SHA-256 digest in, X9.62 DER ECDSA signature out). No method exposes a private key.
- Added `SigningKey::External(Arc<dyn ExternalSigner>)`; its algorithm id is
  `ECDSA_P256_SHA256`.
- `sign_auth_data` passes `SHA-256(octets)` to the signer and wraps the returned DER
  as-is. `sign_ecdsa_p256_raw` converts the DER to 64-byte `r || s`; malformed DER
  returns an `IkeError` (no panic). Signer errors propagate unchanged.
- `ExternalSigner` is re-exported at the crate root (`ryke::ExternalSigner`).
- Upstream `.cargo_vcs_info.json` and `Cargo.toml.orig` were removed.

## Note

Auth method 9 (`sign_ecdsa_p256_raw`) is not used by the handshake with an external
signer in this setup; it is exercised only by direct (unit-level) checks.
