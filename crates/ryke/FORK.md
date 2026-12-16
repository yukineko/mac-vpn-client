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

## Client core changes (anti-replay, tunnel config)

- `EspSa::open` (still `&self`) now enforces an RFC 4303 64-wide anti-replay window
  held in a `Mutex`. Duplicates and out-of-window sequence numbers (and seq 0) are
  rejected before decryption; the sequence number is recorded only after the ICV
  verifies (re-checked under the lock), so forged packets never move the window.
- Added `TunnelConfig` (assigned IPv4, DNS list, TSr ranges) and `ServerTunnelConfig`
  (`assign_ipv4`, `dns`, `remote_ts`; empty `remote_ts` = all routes), both
  re-exported at the crate root.
- `Client::connect_with_config` / `authenticate_with_config` parse the CP DNS
  attributes and TSr from the received IKE_AUTH response. `Client::connect` is unchanged.
- `Server::set_tunnel_config` wires the virtual IP, all DNS servers (previously only
  the first) and TSr into the IKE_AUTH response via
  `ike_auth::responder_process_auth_with_config`. `responder_process_auth` and
  `initiator_verify_auth` keep their signatures. DNS is only sent when an address is
  assigned (it rides in the same CP reply).

## FFI support (ryke-ffi)

- Added `Client::into_transport(self) -> UdpTransport` and
  `Server::into_transport(self) -> UdpTransport` so ESP can share the IKE socket.
- Added `Server::peer_addr(spi_i, spi_r) -> Option<SocketAddr>`: source address of the
  `IKE_AUTH` request, recorded when the CHILD SA is established.
  `ServerEvent::Established` is unchanged.
