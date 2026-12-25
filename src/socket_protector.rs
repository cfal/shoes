//! Platform-specific socket protection for outbound connections.
//!
//! This module provides traits and types for platform-specific functionality
//! required by the TUN server, particularly for mobile platforms (Android/iOS).
//!
//! # Android Socket Protection
//!
//! On Android, when a VPN is active, all outbound connections are routed through
//! the VPN tunnel. This creates a problem: connections to the upstream proxy server
//! would also be routed through the VPN, creating an infinite loop.
//!
//! To prevent this, Android's `VpnService` provides a `protect(fd)` method that
//! excludes a socket from VPN routing. The [`SocketProtector`] trait allows the
//! Android app to provide this functionality to the Rust code.
//!
//! The JNI bridge accepts an app-owned callback object exposing
//! `protect(fd: Int): Boolean` and adapts it to [`SocketProtector`].

use std::io;
#[cfg(unix)]
use std::os::unix::io::RawFd;
use std::sync::Arc;

/// Socket protection callback for Android VPN.
///
/// On Android, this trait is implemented by the app to call `VpnService.protect(fd)`
/// on outbound sockets, preventing them from being routed through the VPN tunnel.
///
/// On other platforms, this can be a no-op implementation.
pub trait SocketProtector: Send + Sync {
    /// Protect a socket from VPN routing.
    ///
    /// # Arguments
    /// * `fd` - The raw file descriptor of the socket to protect.
    ///
    /// # Returns
    /// * `Ok(())` if protection succeeded.
    /// * `Err(...)` if protection failed (connection should be aborted).
    #[cfg(unix)]
    fn protect(&self, fd: RawFd) -> io::Result<()>;

    /// Protect a socket from VPN routing (non-Unix stub).
    #[cfg(not(unix))]
    fn protect(&self, fd: i32) -> io::Result<()>;
}

/// A no-op socket protector for platforms that don't need protection.
///
/// Used on Linux desktop and other non-VPN platforms.
#[derive(Debug, Clone, Default)]
pub struct NoOpSocketProtector;

impl SocketProtector for NoOpSocketProtector {
    #[cfg(unix)]
    fn protect(&self, _fd: RawFd) -> io::Result<()> {
        Ok(())
    }

    #[cfg(not(unix))]
    fn protect(&self, _fd: i32) -> io::Result<()> {
        Ok(())
    }
}

/// A socket protector that calls a closure.
///
/// This is useful for creating protectors from FFI callbacks.
pub struct FnSocketProtector<F> {
    protect_fn: F,
}

impl<F> FnSocketProtector<F>
where
    F: Fn(i32) -> io::Result<()> + Send + Sync,
{
    /// Create a new function-based socket protector.
    pub fn new(f: F) -> Self {
        Self { protect_fn: f }
    }
}

impl<F> SocketProtector for FnSocketProtector<F>
where
    F: Fn(i32) -> io::Result<()> + Send + Sync,
{
    #[cfg(unix)]
    fn protect(&self, fd: RawFd) -> io::Result<()> {
        (self.protect_fn)(fd)
    }

    #[cfg(not(unix))]
    fn protect(&self, fd: i32) -> io::Result<()> {
        (self.protect_fn)(fd)
    }
}

// On Android, sockets need protection from VPN routing. This global protector
// provides a callback for the connection infrastructure.
//
// TODO: For a cleaner design, pass SocketProtector through the connection
// chain (similar to shadowsocks-rust's ConnectOpts). This global approach
// is simpler but less elegant.

use std::sync::RwLock;

static GLOBAL_SOCKET_PROTECTOR: RwLock<Option<Arc<dyn SocketProtector>>> = RwLock::new(None);
static PROTECTION_REQUIRED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Set the global socket protector for Android VPN protection.
///
/// This should be called before starting the TUN service on Android.
/// Can be called multiple times (e.g., on VPN reconnect) - replaces the previous protector.
/// On other platforms, this can be left unset (no-op behavior).
pub fn set_global_socket_protector(protector: Arc<dyn SocketProtector>) {
    *GLOBAL_SOCKET_PROTECTOR.write().unwrap() = Some(protector);
    PROTECTION_REQUIRED.store(true, std::sync::atomic::Ordering::Release);
}

pub fn clear_global_socket_protector() {
    *GLOBAL_SOCKET_PROTECTOR.write().unwrap() = None;
}

pub fn clear_global_socket_protector_if_current(protector: &Arc<dyn SocketProtector>) {
    let mut current = GLOBAL_SOCKET_PROTECTOR.write().unwrap();
    if current
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, protector))
    {
        *current = None;
    }
}

/// Get the global socket protector.
///
/// Returns the set protector, or a no-op protector if none was set.
pub fn get_global_socket_protector() -> Arc<dyn SocketProtector> {
    GLOBAL_SOCKET_PROTECTOR
        .read()
        .unwrap()
        .clone()
        .unwrap_or_else(|| Arc::new(NoOpSocketProtector))
}

/// Protect a socket using the global protector.
///
/// This is a convenience function for use in socket creation code.
///
/// # Arguments
/// * `fd` - The raw file descriptor to protect.
///
/// # Returns
/// * `Ok(())` if protection succeeded or no protector is set.
/// * `Err(...)` if protection failed.
#[cfg(unix)]
pub fn protect_socket(fd: RawFd) -> io::Result<()> {
    let protector = GLOBAL_SOCKET_PROTECTOR.read().unwrap().clone();
    match protector {
        Some(protector) => protector.protect(fd),
        None if PROTECTION_REQUIRED.load(std::sync::atomic::Ordering::Acquire) => {
            Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "VPN socket protector is no longer available",
            ))
        }
        None => Ok(()),
    }
}

/// Protect a socket using the global protector (non-Unix stub).
#[cfg(not(unix))]
pub fn protect_socket(fd: i32) -> io::Result<()> {
    get_global_socket_protector().protect(fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_noop_protector() {
        let protector = NoOpSocketProtector;
        assert!(protector.protect(42).is_ok());
    }

    #[test]
    fn test_fn_protector() {
        let protector = FnSocketProtector::new(|fd| {
            assert_eq!(fd, 42);
            Ok(())
        });
        assert!(protector.protect(42).is_ok());
    }

    #[test]
    fn test_fn_protector_error() {
        let protector = FnSocketProtector::new(|_fd| Err(io::Error::other("protection failed")));
        assert!(protector.protect(42).is_err());
    }
}
