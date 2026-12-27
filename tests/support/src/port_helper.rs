//! Port allocation and readiness helper for tests
//!
//! Tests that start a server on a port of their own get it from here, instead of binding port 0 and
//! releasing it: the system can give a released port to somebody else before the server starts.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::ops::Range;
use std::sync::{Mutex, PoisonError};
use tokio::net::TcpStream;
use tokio::time::{Duration, Instant, sleep, timeout};

/// Lies below the ports that Linux, macOS and Windows assign themselves, so that neither a bind to
/// port 0 nor an outgoing connection takes one of these.
const PORTS: Range<u16> = 10_000..32_768;
const BLOCK_SIZE: usize = 64;

/// Returns a port for a server that starts later. Nothing uses it yet, neither TCP nor UDP, and it
/// is never returned again, not even to a test process that runs at the same time.
pub fn free_port() -> u16 {
    static CLAIMED: Mutex<(Vec<TcpListener>, VecDeque<u16>)> =
        Mutex::new((Vec::new(), VecDeque::new()));
    let mut claimed = CLAIMED.lock().unwrap_or_else(PoisonError::into_inner);
    let (claims, ports) = &mut *claimed;
    loop {
        if let Some(port) = ports.pop_front() {
            return port;
        }
        let (claim, block) = claim_block();
        claims.push(claim);
        // A process that another test starts right now inherits the sockets of a check for a
        // moment. They are gone again before the first port of a completely checked block is used.
        ports.extend(block.filter(|port| is_free(*port)));
    }
}

/// Returns 127.0.0.1 with a port from [`free_port`].
pub fn free_address() -> SocketAddr {
    (Ipv4Addr::LOCALHOST, free_port()).into()
}

/// Claims a block of ports for this process. Listening on the first one keeps other processes away
/// from the block, and ends with the process.
fn claim_block() -> (TcpListener, Range<u16>) {
    let mut starts: Vec<_> = PORTS.step_by(BLOCK_SIZE).collect();
    // Another process may have just released a block, with connections still closing.
    let middle = rand::random_range(0..starts.len());
    starts.rotate_left(middle);
    starts
        .into_iter()
        .find_map(|start| {
            let claim = TcpListener::bind((Ipv4Addr::LOCALHOST, start)).ok()?;
            Some((claim, start + 1..(start + BLOCK_SIZE as u16).min(PORTS.end)))
        })
        .expect("all test ports are taken")
}

fn is_free(port: u16) -> bool {
    // macOS and Windows allow a server on all addresses beside one on a loopback address.
    let ipv4 = [Ipv4Addr::UNSPECIFIED, Ipv4Addr::LOCALHOST].map(IpAddr::from);
    let ipv6 = [Ipv6Addr::UNSPECIFIED, Ipv6Addr::LOCALHOST].map(IpAddr::from);
    let has_ipv6 = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_ok();
    // Windows reserves ports for each protocol and address family, and denies access to them.
    ipv4.into_iter()
        .chain(ipv6.into_iter().filter(|_| has_ipv6))
        .all(|ip| TcpListener::bind((ip, port)).is_ok() && UdpSocket::bind((ip, port)).is_ok())
}

/// Helper for allocating ports and waiting for them to be ready.
/// Tracks all listener ports so we can wait for them to be ready before tests run.
#[derive(Default)]
pub struct PortHelper {
    listener_addrs: Vec<SocketAddr>,
}

impl PortHelper {
    /// Create a new PortHelper
    pub fn new() -> Self {
        Self::default()
    }

    /// Get an available address (IP, port) for a listening server, on a random loopback IP.
    /// This address will be tracked and waited for in wait_for_all_ports().
    pub fn get_listener_port(&mut self) -> (String, u16) {
        self.track(random_loopback_ip().into())
    }

    /// Get an available address on a random loopback IP that will NOT be tracked, because the
    /// tracked ones must accept TCP connections. Use this for UDP servers, including QUIC.
    pub fn get_port(&mut self) -> (String, u16) {
        (random_loopback_ip().to_string(), free_port())
    }

    /// Get an available port on 127.0.0.1 for a listening server.
    ///
    /// IMPORTANT: This is required for tests using libcronet (sing-box naive outbound).
    /// libcronet rejects connections to non-127.0.0.1 loopback addresses (e.g., 127.x.y.z)
    /// with "connection refused" or "invalid argument" errors. This appears to be a
    /// security restriction in Chromium's network stack.
    ///
    /// Returns ("127.0.0.1", port).
    pub fn get_localhost_listener_port(&mut self) -> (String, u16) {
        self.track(Ipv4Addr::LOCALHOST.into())
    }

    pub fn get_ipv6_listener_port(&mut self) -> (String, u16) {
        self.track(Ipv6Addr::LOCALHOST.into())
    }

    fn track(&mut self, ip: IpAddr) -> (String, u16) {
        let port = free_port();
        self.listener_addrs.push((ip, port).into());
        (ip.to_string(), port)
    }

    /// Wait for all tracked listener addresses to be ready for connections.
    /// Waits for all addresses in parallel with a 30 second timeout per address.
    /// If any address doesn't become ready, returns an error.
    pub async fn wait_for_all_ports(&mut self) -> std::io::Result<()> {
        use futures::future::join_all;

        let futures: Vec<_> = std::mem::take(&mut self.listener_addrs)
            .into_iter()
            .map(|addr| wait_for_addr(addr, Duration::from_secs(30)))
            .collect();

        let results = join_all(futures).await;

        // Check if any failed
        for result in results {
            result?;
        }

        Ok(())
    }
}

/// Returns an address other than 127.0.0.1, so that tests notice when a server ignores it.
fn random_loopback_ip() -> Ipv4Addr {
    let [a, b, c] = rand::random();
    Ipv4Addr::new(127, a, b, c.clamp(2, 254))
}

/// Wait for an address (IP, port) to be ready for connections by attempting TCP connections.
/// Retries every 100ms for up to the specified timeout duration.
/// Returns Ok(()) if address becomes available, Err if timeout is reached.
async fn wait_for_addr(addr: SocketAddr, wait_timeout: Duration) -> std::io::Result<()> {
    let deadline = Instant::now() + wait_timeout;

    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("Address {addr} did not become ready within {wait_timeout:?}"),
            ));
        }

        let remaining = deadline - now;
        if timeout(remaining, TcpStream::connect(addr))
            .await
            .is_ok_and(|result| result.is_ok())
        {
            return Ok(());
        }

        // Wait a bit before retrying
        sleep(Duration::from_millis(100)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_are_distinct_and_outside_the_assigned_range() {
        let mut ports = PortHelper::new();
        let ports: std::collections::HashSet<_> = (0..4 * BLOCK_SIZE)
            .map(|_| ports.get_localhost_listener_port().1)
            .collect();
        assert_eq!(ports.len(), 4 * BLOCK_SIZE);
        assert!(ports.iter().all(|port| PORTS.contains(port)));
    }

    #[test]
    fn processes_never_share_a_block() {
        // Claims stay with a process, so these stand for as many processes.
        let claims: Vec<_> = (0..32).map(|_| claim_block()).collect();
        let starts: std::collections::HashSet<_> =
            claims.iter().map(|claim| claim.1.start).collect();
        assert_eq!(starts.len(), claims.len());
    }

    #[test]
    fn a_port_in_use_by_any_server_is_not_free() {
        let port = free_port();
        assert!(is_free(port));
        for ip in ["127.0.0.1", "0.0.0.0"] {
            let tcp = TcpListener::bind((ip, port)).unwrap();
            assert!(!is_free(port), "TCP on {ip}");
            drop(tcp);
            let udp = UdpSocket::bind((ip, port)).unwrap();
            assert!(!is_free(port), "UDP on {ip}");
            drop(udp);
        }
        if let Ok(tcp) = TcpListener::bind(("::1", port)) {
            assert!(!is_free(port), "TCP on ::1");
            drop(tcp);
            let _udp = UdpSocket::bind(("::1", port)).unwrap();
            assert!(!is_free(port), "UDP on ::1");
        }
    }

    #[tokio::test]
    async fn readiness_only_waits_for_pending_listeners() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut ports = PortHelper::new();
        ports.listener_addrs.push(addr);

        ports.wait_for_all_ports().await.unwrap();
        drop(listener);

        ports.wait_for_all_ports().await.unwrap();
    }

    #[tokio::test]
    async fn readiness_uses_the_shared_deadline() {
        // Reserve the port without listening so it cannot be reused while probing.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = socket.local_addr().unwrap();

        let wait_timeout = Duration::from_millis(25);
        let started = Instant::now();
        let error = wait_for_addr(addr, wait_timeout).await.unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
