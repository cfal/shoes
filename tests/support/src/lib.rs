//! Test helper modules

pub mod certs;
pub mod curl;
pub mod isolated;
pub mod measure;
pub mod port_helper;
pub mod process;
pub mod socks5;
pub mod test_fixture;
pub mod test_servers;
pub mod tls;
pub mod vless;
pub mod wireguard;
pub mod xray;

pub use port_helper::{free_address, free_port};

/// Time limit for waits that only need to be stopped when a test hangs.
///
/// Slow CI runners need far longer than a developer machine, so the limit is generous. It stays
/// below the 30 and 60 second timeouts of the proxy, because a longer limit would let a test pass
/// when the awaited event only happened after such a timeout. A test that checks how quickly
/// something happens, or whose path has a shorter timeout, needs its own limit.
pub const HANG_LIMIT: std::time::Duration = std::time::Duration::from_secs(25);
