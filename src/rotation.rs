//! Certificate/CHILD SA rotation helpers.

use std::net::SocketAddr;
use std::time::Duration;

use ryke::{AuthConfig, ChildSa, Client, DriverError, Identification, OsEntropy};

/// Rotate this many seconds before the certificate's `notAfter`.
pub const ROTATION_MARGIN_SECS: u64 = 1800;

/// `now >= not_after - ROTATION_MARGIN_SECS` (saturating: no underflow).
pub fn needs_rotation(not_after: u64, now: u64) -> bool {
    now >= not_after.saturating_sub(ROTATION_MARGIN_SECS)
}

/// Connect a fresh client (new socket, new IKE SA) with `cfg` and return the new
/// CHILD SA and the server's identity. The old SA is not touched.
pub fn rotate(
    server: SocketAddr,
    cfg: &AuthConfig,
    child_spi: u32,
    read_timeout: Duration,
) -> Result<(ChildSa, Identification), DriverError> {
    let mut client = Client::bind("127.0.0.1:0", OsEntropy::new()?)?;
    client.set_read_timeout(Some(read_timeout))?;
    let (_sa, peer, child, _assigned) = client.connect(server, cfg, child_spi)?;
    Ok((child, peer))
}
