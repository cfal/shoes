use serde::{Deserialize, Serialize};

/// Omitted admission caps are unlimited; transport buffer sizes remain finite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct GlobalLimits {
    pub max_connections: Option<usize>,
    pub max_connections_per_ip: Option<usize>,
    pub max_streams: Option<usize>,
    pub max_streams_per_connection: Option<usize>,
    pub max_udp_destinations: Option<usize>,
    pub quic_memory_bytes: Option<usize>,
    pub quic_receive_window: usize,
    pub quic_send_window: usize,
    pub quic_stream_window: usize,
    /// Admission estimate for Hickory's private H3 transport, not a hard buffer limit.
    pub quic_dns_memory_bytes: usize,
    pub quic_socket_buffer: usize,
    pub wireguard_socket_buffer: usize,
    pub reload_grace_secs: u64,
}

impl Default for GlobalLimits {
    fn default() -> Self {
        Self {
            max_connections: None,
            max_connections_per_ip: None,
            max_streams: None,
            max_streams_per_connection: None,
            max_udp_destinations: None,
            quic_memory_bytes: None,
            quic_receive_window: 2 << 20,
            quic_send_window: 2 << 20,
            quic_stream_window: 256 << 10,
            quic_dns_memory_bytes: 16 << 20,
            quic_socket_buffer: 8 << 20,
            wireguard_socket_buffer: 4 << 20,
            reload_grace_secs: 300,
        }
    }
}

impl GlobalLimits {
    pub fn validate(&self) -> std::io::Result<()> {
        for (name, value, max) in [
            ("max_connections", self.max_connections, usize::MAX),
            (
                "max_connections_per_ip",
                self.max_connections_per_ip,
                usize::MAX,
            ),
            ("max_streams", self.max_streams, usize::MAX),
            (
                "max_streams_per_connection",
                self.max_streams_per_connection,
                65535,
            ),
            (
                "max_udp_destinations",
                self.max_udp_destinations,
                usize::MAX,
            ),
            ("quic_memory_bytes", self.quic_memory_bytes, usize::MAX),
        ] {
            if value.is_some_and(|value| value == 0 || value > max) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("global_settings.{name} must be in 1..={max}; omit it for unlimited"),
                ));
            }
        }
        for (name, value, min, max) in [
            (
                "quic_receive_window",
                self.quic_receive_window,
                65536,
                64 << 20,
            ),
            ("quic_send_window", self.quic_send_window, 65536, 64 << 20),
            (
                "quic_stream_window",
                self.quic_stream_window,
                16384,
                64 << 20,
            ),
            (
                "quic_dns_memory_bytes",
                self.quic_dns_memory_bytes,
                1 << 20,
                1 << 30,
            ),
            (
                "quic_socket_buffer",
                self.quic_socket_buffer,
                65536,
                16 << 20,
            ),
            (
                "wireguard_socket_buffer",
                self.wireguard_socket_buffer,
                65536,
                16 << 20,
            ),
        ] {
            if !(min..=max).contains(&value) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("global_settings.{name} must be in {min}..={max}"),
                ));
            }
        }
        if self.reload_grace_secs > 86400 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "global_settings.reload_grace_secs must be at most 86400",
            ));
        }
        Ok(())
    }
}
