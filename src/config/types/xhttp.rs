use std::{
    collections::{BTreeMap, HashSet},
    io,
};

pub use crate::config::resolved::{ResolvedXhttpClientConfig, ResolvedXhttpServerConfig};
use serde::{Deserialize, Serialize};

use super::{ClientProxyConfig, GlobalLimits, ServerProxyConfig};
use crate::option_util::OneOrSome;

pub(crate) const MAX_PADDING_BYTES: u32 = 65536;

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum XhttpMode {
    #[default]
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum XhttpVersion {
    #[default]
    Auto,
    H1,
    H2,
    H3,
}

/// Where a client puts its session ID or packet sequence number.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum XhttpPlacement {
    #[default]
    Path,
    Query,
    Header,
    Cookie,
}

/// Where a client puts its padding when `x_padding_obfs_mode` is set.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum XhttpPaddingPlacement {
    /// A URL in `x_padding_header` whose query holds the padding.
    #[default]
    QueryInHeader,
    Header,
    Query,
    Cookie,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum XhttpPaddingMethod {
    /// A run of `X`.
    #[default]
    RepeatX,
    /// Random base62 whose HPACK Huffman length is the padding length.
    Tokenish,
}

/// Where a packet-up client puts each packet.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum XhttpDataPlacement {
    /// The body, as `body` does.
    #[default]
    Auto,
    Body,
    Header,
    Cookie,
}

/// The longest session ID a Shoes server accepts.
const MAX_SESSION_ID_LENGTH: u32 = 256;

#[derive(PartialEq, Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum XhttpRange {
    Number(i64),
    Range(String),
}

impl Default for XhttpRange {
    fn default() -> Self {
        Self::Number(0)
    }
}

impl XhttpRange {
    pub fn bounds(&self, default: (u32, u32), allow_disable: bool) -> io::Result<(u32, u32)> {
        let (min, max) = match self {
            Self::Number(n) => (*n, *n),
            Self::Range(value) => {
                if let Ok(n) = value.parse::<i64>() {
                    (n, n)
                } else {
                    let (min, max) = value
                        .split_once('-')
                        .ok_or_else(|| invalid("expected integer or min-max range"))?;
                    (
                        min.parse().map_err(|_| invalid("invalid range minimum"))?,
                        max.parse().map_err(|_| invalid("invalid range maximum"))?,
                    )
                }
            }
        };
        if min == 0 && max == 0 {
            return Ok(default);
        }
        if allow_disable && min == -1 && max == -1 {
            return Ok((0, 0));
        }
        if min < 0 || max < min || max > u32::MAX as i64 {
            return Err(invalid("invalid XHTTP range"));
        }
        Ok((min as u32, max as u32))
    }
}

pub(crate) fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn validate_path_and_host(path: &str, host: Option<&str>) -> io::Result<()> {
    crate::xhttp::wire::Path::new(path)?;
    if let Some(host) = host.filter(|host| !host.is_empty()) {
        host.parse::<http::uri::Authority>()
            .map_err(io::Error::other)?;
    }
    Ok(())
}

fn conflicts_with_framing(name: &http::HeaderName) -> bool {
    matches!(
        name.as_str(),
        "host"
            | "keep-alive"
            | "proxy-connection"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "upgrade"
            | "te"
            | "trailer"
            | "referer"
    )
}

fn validate_header_names<'a>(
    field: &str,
    names: impl IntoIterator<Item = &'a String>,
) -> io::Result<HashSet<http::HeaderName>> {
    let mut seen = HashSet::new();
    for name in names {
        let name = http::HeaderName::try_from(name).map_err(io::Error::other)?;
        if name == http::header::HOST {
            return Err(invalid(&format!(
                "XHTTP {field} cannot include Host; use host instead"
            )));
        }
        if conflicts_with_framing(&name) {
            return Err(invalid(&format!(
                "XHTTP {field} cannot include transport framing headers"
            )));
        }
        if !seen.insert(name) {
            return Err(invalid(&format!(
                "XHTTP {field} cannot repeat a header name"
            )));
        }
    }
    Ok(seen)
}

fn validate_header_values<'a>(
    field: &str,
    values: impl IntoIterator<Item = &'a String>,
) -> io::Result<()> {
    for value in values {
        http::HeaderValue::from_bytes(value.as_bytes()).map_err(io::Error::other)?;
        // HTTP/1 receivers strip edge whitespace and HTTP/2 and HTTP/3 forbid it,
        // so such a value never arrives as configured.
        if value.starts_with([' ', '\t']) || value.ends_with([' ', '\t']) {
            return Err(invalid(&format!(
                "XHTTP {field} values cannot start or end with whitespace"
            )));
        }
    }
    Ok(())
}

#[derive(PartialEq, Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct XhttpLimits {
    pub max_sessions: Option<usize>,
    pub max_pending_sessions: Option<usize>,
    pub max_buffered_bytes: Option<usize>,
    pub max_session_buffered_bytes: Option<usize>,
    pub max_requests_per_connection: usize,
    pub max_requests_per_session: Option<usize>,
    pub max_requests: Option<usize>,
    pub h2_stream_window_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2_connection_window_bytes: Option<usize>,
    pub setup_timeout_secs: u64,
    pub packet_timeout_secs: u64,
    pub response_header_timeout_secs: u64,
}

impl Default for XhttpLimits {
    fn default() -> Self {
        Self {
            max_sessions: None,
            max_pending_sessions: None,
            max_buffered_bytes: None,
            max_session_buffered_bytes: None,
            max_requests_per_connection: 250,
            max_requests_per_session: None,
            max_requests: None,
            h2_stream_window_bytes: 4 * 1024 * 1024,
            h2_connection_window_bytes: None,
            setup_timeout_secs: 60,
            packet_timeout_secs: 300,
            response_header_timeout_secs: 60,
        }
    }
}

impl XhttpLimits {
    pub(crate) fn session_byte_limit(&self) -> Option<usize> {
        // Packet admission needs bounded predecessor headroom when bytes are capped globally.
        self.max_session_buffered_bytes.or_else(|| {
            self.max_buffered_bytes
                .map(|limit| limit.min(4 * 1024 * 1024))
        })
    }

    pub(crate) fn session_request_limit(&self) -> Option<usize> {
        self.max_requests_per_session
            .or(self.max_requests.map(|_| 128))
    }

    pub(crate) fn h2_windows(&self) -> (u32, u32) {
        self.h2_windows_with_default(8 * 1024 * 1024)
    }

    pub(crate) fn h2_client_windows(&self) -> (u32, u32) {
        let (stream, connection) = self.h2_windows_with_default(64 * 1024 * 1024);
        (stream.min(connection), connection)
    }

    fn h2_windows_with_default(&self, connection_default: usize) -> (u32, u32) {
        let stream_window = self
            .h2_stream_window_bytes
            .min(self.session_byte_limit().unwrap_or(usize::MAX))
            .min(self.max_buffered_bytes.unwrap_or(usize::MAX)) as u32;
        // HTTP/2 starts every connection with at least 65535 bytes of credit.
        let connection_window = self
            .h2_connection_window_bytes
            .unwrap_or(connection_default)
            .min(self.max_buffered_bytes.unwrap_or(usize::MAX))
            .max(65535) as u32;
        (stream_window, connection_window)
    }

    pub(crate) fn request_limit(&self) -> usize {
        self.request_limit_with(crate::resources::limits())
    }

    pub(crate) fn request_limit_with(&self, global_limits: GlobalLimits) -> usize {
        global_limits
            .max_streams_per_connection
            .map_or(self.max_requests_per_connection, |limit| {
                self.max_requests_per_connection.min(limit)
            })
    }

    pub fn validate(&self) -> io::Result<()> {
        if self.max_requests_per_session.is_some_and(|limit| limit < 2) {
            return Err(invalid("XHTTP session request limit must be at least 2"));
        }
        for (name, limit) in [
            ("max_sessions", self.max_sessions),
            ("max_pending_sessions", self.max_pending_sessions),
            ("max_buffered_bytes", self.max_buffered_bytes),
            (
                "max_session_buffered_bytes",
                self.max_session_buffered_bytes,
            ),
            ("max_requests", self.max_requests),
        ] {
            if limit == Some(0) {
                return Err(invalid(&format!(
                    "XHTTP limits.{name} must be positive; omit it for unlimited"
                )));
            }
        }
        if [
            self.max_requests_per_connection,
            self.h2_stream_window_bytes,
        ]
        .contains(&0)
            || [
                self.setup_timeout_secs,
                self.packet_timeout_secs,
                self.response_header_timeout_secs,
            ]
            .contains(&0)
            || self.max_requests_per_connection > u32::MAX as usize
            || self.max_requests_per_connection > tokio::sync::Semaphore::MAX_PERMITS
            || self.h2_stream_window_bytes > i32::MAX as usize
            || self
                .h2_connection_window_bytes
                .is_some_and(|window| !(65535..=i32::MAX as usize).contains(&window))
        {
            return Err(invalid(
                "XHTTP limits must be positive and request count must fit u32",
            ));
        }
        Ok(())
    }
}

#[derive(PartialEq, Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct XhttpPool {
    pub max_connections: usize,
    pub max_h1_connections: usize,
    pub idle_timeout_secs: u64,
    pub h2_receive_admission: bool,
    pub rotate_after_requests: XhttpRange,
    pub rotate_after_secs: XhttpRange,
    pub rotate_after_sessions: XhttpRange,
}

impl Default for XhttpPool {
    fn default() -> Self {
        Self {
            max_connections: 3,
            max_h1_connections: 64,
            idle_timeout_secs: 60,
            h2_receive_admission: false,
            rotate_after_requests: XhttpRange::Number(0),
            rotate_after_secs: XhttpRange::Number(0),
            rotate_after_sessions: XhttpRange::Number(0),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct XhttpRotationBounds {
    pub requests: (u32, u32),
    pub seconds: (u32, u32),
    pub sessions: (u32, u32),
}

impl XhttpPool {
    pub(crate) fn rotation_bounds(&self) -> io::Result<XhttpRotationBounds> {
        let requests = self.rotate_after_requests.bounds((600, 900), true)?;
        let seconds = self.rotate_after_secs.bounds((1800, 3000), true)?;
        let sessions = self.rotate_after_sessions.bounds((0, 0), true)?;
        for bounds in [requests, seconds, sessions] {
            if bounds.0 == 0 && bounds.1 != 0 {
                return Err(invalid("XHTTP rotation range minimum must be at least 1"));
            }
        }
        Ok(XhttpRotationBounds {
            requests,
            seconds,
            sessions,
        })
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct XhttpClientRecord<P> {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub mode: XhttpMode,
    #[serde(default)]
    pub http_version: XhttpVersion,
    #[serde(default)]
    pub x_padding_bytes: XhttpRange,
    #[serde(default)]
    pub sc_max_each_post_bytes: XhttpRange,
    #[serde(default)]
    pub sc_min_posts_interval_ms: XhttpRange,
    #[serde(default)]
    pub no_grpc_header: bool,
    /// Uses the `x_padding_*` settings below instead of `x_padding` in a Referer URL.
    #[serde(default)]
    pub x_padding_obfs_mode: bool,
    /// The padding's query or cookie name; empty is `x_padding`.
    #[serde(default)]
    pub x_padding_key: String,
    /// The padding's header; empty is `X-Padding`.
    #[serde(default)]
    pub x_padding_header: String,
    #[serde(default)]
    pub x_padding_placement: XhttpPaddingPlacement,
    #[serde(default)]
    pub x_padding_method: XhttpPaddingMethod,
    /// The method of upload requests; empty is POST. GET and HEAD need packet-up.
    #[serde(default)]
    pub uplink_http_method: String,
    #[serde(default)]
    pub session_id_placement: XhttpPlacement,
    /// Empty is `x_session` in a query or cookie and `X-Session` in a header.
    #[serde(default)]
    pub session_id_key: String,
    /// Session ID characters, or one of Xray's named tables; empty sends UUIDs.
    #[serde(default)]
    pub session_id_table: String,
    #[serde(default)]
    pub session_id_length: XhttpRange,
    #[serde(default)]
    pub seq_placement: XhttpPlacement,
    /// Empty is `x_seq` in a query or cookie and `X-Seq` in a header.
    #[serde(default)]
    pub seq_key: String,
    #[serde(default)]
    pub uplink_data_placement: XhttpDataPlacement,
    /// Packets go in `<key>-<n>` headers or `<key>_<n>` cookies; empty is
    /// `X-Data` for headers and `x_data` for cookies.
    #[serde(default)]
    pub uplink_data_key: String,
    /// Base64 characters per data header or cookie; 3000-4000 and 2048-3072 by default.
    #[serde(default)]
    pub uplink_chunk_size: XhttpRange,
    #[serde(default = "default_download_idle_timeout_secs")]
    pub download_idle_timeout_secs: u64,
    #[serde(default = "default_packet_pipeline_depth")]
    pub packet_pipeline_depth: usize,
    #[serde(default)]
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub limits: XhttpLimits,
    #[serde(default)]
    pub pool: XhttpPool,
    pub protocol: Box<P>,
}

impl<P> std::fmt::Debug for XhttpClientRecord<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XhttpClientRecord")
            .field("mode", &self.mode)
            .field("http_version", &self.http_version)
            .field("headers", &"<redacted>")
            .finish_non_exhaustive()
    }
}

pub type XhttpClientConfig = XhttpClientRecord<ClientProxyConfig>;

fn key_or<'a>(key: &'a str, default: &'a str) -> &'a str {
    if key.is_empty() { default } else { key }
}

/// RFC 6265's cookie-name: an RFC 7230 token.
fn is_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn validate_slot_header(name: &str, padding: bool) -> io::Result<http::HeaderName> {
    let header = http::HeaderName::try_from(name).map_err(io::Error::other)?;
    if header == http::header::COOKIE
        || (conflicts_with_framing(&header) && !(padding && header == http::header::REFERER))
    {
        return Err(invalid(&format!(
            "XHTTP cannot place request data in the {name} header"
        )));
    }
    Ok(header)
}

fn default_download_idle_timeout_secs() -> u64 {
    15 * 60
}

fn default_packet_pipeline_depth() -> usize {
    30
}

impl<P> XhttpClientRecord<P> {
    /// The method of upload requests.
    pub fn uplink_method(&self) -> io::Result<http::Method> {
        if self.uplink_http_method.is_empty() {
            return Ok(http::Method::POST);
        }
        http::Method::from_bytes(self.uplink_http_method.to_ascii_uppercase().as_bytes())
            .map_err(|_| invalid("XHTTP uplink_http_method is not an HTTP method"))
    }

    pub fn session_id_key(&self) -> &str {
        let default = if self.session_id_placement == XhttpPlacement::Header {
            "X-Session"
        } else {
            "x_session"
        };
        key_or(&self.session_id_key, default)
    }

    pub fn seq_key(&self) -> &str {
        let default = if self.seq_placement == XhttpPlacement::Header {
            "X-Seq"
        } else {
            "x_seq"
        };
        key_or(&self.seq_key, default)
    }

    pub fn padding_key(&self) -> &str {
        key_or(&self.x_padding_key, "x_padding")
    }

    pub fn padding_header(&self) -> &str {
        key_or(&self.x_padding_header, "X-Padding")
    }

    pub fn uplink_data_key(&self) -> &str {
        let default = if self.uplink_data_placement == XhttpDataPlacement::Cookie {
            "x_data"
        } else {
            "X-Data"
        };
        key_or(&self.uplink_data_key, default)
    }

    /// Whether packets travel in headers or cookies instead of the body.
    pub fn inline_uplink_data(&self) -> bool {
        matches!(
            self.uplink_data_placement,
            XhttpDataPlacement::Header | XhttpDataPlacement::Cookie
        )
    }

    pub fn packet_bounds(&self) -> io::Result<(u32, u32)> {
        // Leaves room for base64, padding and other fields under Xray's default header limit.
        let size = if self.inline_uplink_data() {
            2048
        } else {
            1_000_000
        };
        self.sc_max_each_post_bytes.bounds((size, size), false)
    }

    /// Base64 characters per data header or cookie, at least 64 as in Xray.
    pub fn uplink_chunk_bounds(&self) -> io::Result<(u32, u32)> {
        let default = if self.uplink_data_placement == XhttpDataPlacement::Cookie {
            (2048, 3072)
        } else {
            (3000, 4000)
        };
        let (min, max) = self.uplink_chunk_size.bounds(default, false)?;
        Ok((min.max(64), max.max(64)))
    }

    /// Whether the session ID or the sequence number extends the path.
    pub fn ids_in_path(&self) -> bool {
        self.session_id_placement == XhttpPlacement::Path
            || self.seq_placement == XhttpPlacement::Path
    }

    /// The session ID alphabet, with Xray's table names resolved.
    pub fn session_id_table(&self) -> Option<&str> {
        Some(match self.session_id_table.as_str() {
            "" => return None,
            "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "Alphabet" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "alphabet" => "abcdefghijklmnopqrstuvwxyz",
            "BASE36" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
            "Base62" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "HEX" => "0123456789ABCDEF",
            "hex" => "0123456789abcdef",
            "number" => "0123456789",
            literal => literal,
        })
    }

    fn validate_request_layout(&self, headers: HashSet<http::HeaderName>) -> io::Result<()> {
        let method = self.uplink_method()?;
        if method == http::Method::CONNECT {
            return Err(invalid("XHTTP uplink_http_method cannot be CONNECT"));
        }
        if matches!(method, http::Method::GET | http::Method::HEAD)
            && self.mode != XhttpMode::PacketUp
        {
            return Err(invalid(&format!(
                "XHTTP uplink_http_method {method} requires mode packet-up"
            )));
        }
        if self.inline_uplink_data() && self.mode != XhttpMode::PacketUp {
            return Err(invalid(
                "XHTTP uplink_data_placement header or cookie requires mode packet-up",
            ));
        }
        self.uplink_chunk_bounds()?;
        self.validate_session_id()?;
        self.validate_request_names(method, headers)?;
        self.validate_path_query()
    }

    fn validate_session_id(&self) -> io::Result<()> {
        let (min, max) = self.session_id_length.bounds((0, 0), false)?;
        let Some(table) = self.session_id_table() else {
            return Ok(());
        };
        if !table
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(invalid(
                "XHTTP session_id_table may hold only letters, digits, '-' and '_'",
            ));
        }
        if min == 0 || max > MAX_SESSION_ID_LENGTH {
            return Err(invalid("XHTTP session_id_length must be between 1 and 256"));
        }
        let mut alphabet = HashSet::new();
        if !table.bytes().all(|b| alphabet.insert(b)) {
            return Err(invalid("XHTTP session_id_table cannot repeat characters"));
        }
        // Each length is equally likely. Longer IDs cannot compensate for short collisions.
        if (alphabet.len() as u32).saturating_pow(min) < 1 << 31 {
            return Err(invalid(
                "XHTTP session_id_table and session_id_length allow too few session IDs",
            ));
        }
        Ok(())
    }

    fn validate_request_names(
        &self,
        method: http::Method,
        mut headers: HashSet<http::HeaderName>,
    ) -> io::Result<()> {
        let packets = matches!(self.mode, XhttpMode::PacketUp | XhttpMode::Auto);
        let sends_data_headers = self.uplink_data_placement == XhttpDataPlacement::Header;
        let sends_data_cookies = self.uplink_data_placement == XhttpDataPlacement::Cookie;
        let auto_data = packets && self.uplink_data_placement == XhttpDataPlacement::Auto;
        let key = self.uplink_data_key();
        if sends_data_headers {
            validate_slot_header(&format!("{key}-0"), false)?;
        }
        if sends_data_cookies && !is_cookie_name(key) {
            return Err(invalid("XHTTP uplink_data_key is not a cookie name"));
        }

        // Xray's auto decoder reads both sources, but stops at the first missing chunk.
        let numbered = |name: &str, prefix: &str| {
            let Some(index) = name.strip_prefix(prefix) else {
                return false;
            };
            if auto_data {
                index == "0"
            } else {
                !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit())
            }
        };
        let header_prefix = format!("{key}-").to_ascii_lowercase();
        let cookie_prefix = format!("{key}_");
        let is_data_header =
            |name: &str| (sends_data_headers || auto_data) && numbered(name, &header_prefix);
        let is_data_cookie =
            |name: &str| (sends_data_cookies || auto_data) && numbered(name, &cookie_prefix);
        let clash = || {
            invalid(
                "XHTTP session, sequence, padding and data names must differ from each other and from headers",
            )
        };
        if headers.iter().any(|name| is_data_header(name.as_str())) {
            return Err(clash());
        }
        let mut cookies = HashSet::new();
        let mut queries = HashSet::new();
        let grpc = !self.no_grpc_header && self.mode != XhttpMode::PacketUp;
        let padding_field = self
            .x_padding_obfs_mode
            .then(|| match self.x_padding_placement {
                XhttpPaddingPlacement::QueryInHeader | XhttpPaddingPlacement::Header => {
                    (XhttpPlacement::Header, self.padding_header(), true)
                }
                XhttpPaddingPlacement::Query => (XhttpPlacement::Query, self.padding_key(), true),
                XhttpPaddingPlacement::Cookie => (XhttpPlacement::Cookie, self.padding_key(), true),
            });
        let fields = [
            (self.session_id_placement, self.session_id_key(), false),
            (self.seq_placement, self.seq_key(), false),
        ];
        for (placement, name, is_padding) in fields.into_iter().chain(padding_field) {
            let unique = match placement {
                XhttpPlacement::Path => continue,
                XhttpPlacement::Header => {
                    let header = validate_slot_header(name, is_padding)?;
                    if grpc && header == http::header::CONTENT_TYPE {
                        return Err(invalid(
                            "XHTTP Content-Type placement conflicts with the gRPC header",
                        ));
                    }
                    !is_data_header(header.as_str()) && headers.insert(header)
                }
                XhttpPlacement::Cookie => {
                    if !is_cookie_name(name) {
                        return Err(invalid(&format!("XHTTP {name} is not a cookie name")));
                    }
                    !is_data_cookie(name) && cookies.insert(name)
                }
                XhttpPlacement::Query => queries.insert(name),
            };
            if !unique {
                return Err(clash());
            }
        }
        let sends_cookies = !cookies.is_empty() || sends_data_cookies;
        if sends_cookies && headers.contains(&http::header::COOKIE) {
            return Err(invalid(
                "XHTTP headers cannot include Cookie when the client sets cookies",
            ));
        }
        if method == http::Method::OPTIONS
            && headers.contains(&http::header::ACCESS_CONTROL_REQUEST_METHOD)
        {
            return Err(invalid(
                "XHTTP OPTIONS with Access-Control-Request-Method is a CORS preflight",
            ));
        }
        if let Some((_, value)) = self
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("cookie"))
        {
            for pair in value.split(';') {
                let Some((key, _)) = pair.trim().split_once('=') else {
                    continue;
                };
                let key = key.trim_end();
                if is_data_cookie(key) {
                    return Err(clash());
                }
                cookies.insert(key);
            }
        }
        // Xray checks cookies, then the padding header, before reading query padding.
        if !self.x_padding_obfs_mode || self.x_padding_placement == XhttpPaddingPlacement::Cookie {
            return Ok(());
        }
        let key = self.padding_key();
        if cookies.contains(key) || (sends_data_cookies && is_data_cookie(key)) {
            return Err(invalid("XHTTP cookie shadows the padding key"));
        }
        if self.x_padding_placement != XhttpPaddingPlacement::Query {
            return Ok(());
        }

        if sends_cookies {
            headers.insert(http::header::COOKIE);
        }
        if grpc {
            headers.insert(http::header::CONTENT_TYPE);
        }
        if packets && !self.inline_uplink_data() {
            headers.insert(http::header::CONTENT_LENGTH);
        }
        if matches!(self.http_version, XhttpVersion::H1 | XhttpVersion::Auto) {
            headers.insert(http::header::CONNECTION);
        }
        let name = self.padding_header().to_ascii_lowercase();
        if headers.iter().any(|header| header.as_str() == name)
            || (sends_data_headers && is_data_header(&name))
        {
            return Err(invalid("XHTTP header shadows query padding"));
        }
        Ok(())
    }

    fn validate_path_query(&self) -> io::Result<()> {
        let Some((_, query)) = self.path.split_once('?') else {
            return Ok(());
        };
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            if value.is_empty() {
                continue;
            }
            // Xray classifies GET with a sequence as an upload, even on the download leg.
            if self.seq_placement == XhttpPlacement::Query && key == self.seq_key() {
                return Err(invalid(
                    "XHTTP path query cannot supply the sequence number",
                ));
            }
            if self.session_id_placement == XhttpPlacement::Query
                && key == self.session_id_key()
                && matches!(self.mode, XhttpMode::StreamOne | XhttpMode::Auto)
            {
                return Err(invalid(
                    "XHTTP path query cannot supply a stream-one session ID",
                ));
            }
        }
        Ok(())
    }

    fn validate_settings(&self, inner_direct: bool) -> io::Result<()> {
        validate_path_and_host(&self.path, self.host.as_deref())?;
        self.limits.validate()?;
        self.pool.rotation_bounds()?;
        if self.download_idle_timeout_secs == 0 {
            return Err(invalid("XHTTP download idle timeout must be positive"));
        }
        if self.packet_pipeline_depth == 0 {
            return Err(invalid("XHTTP packet pipeline depth must be positive"));
        }
        if self.x_padding_bytes.bounds((100, 1000), false)?.1 > MAX_PADDING_BYTES {
            return Err(invalid("XHTTP padding must not exceed 65536 bytes"));
        }
        let (min, _) = self.packet_bounds()?;
        self.sc_min_posts_interval_ms.bounds((30, 30), false)?;
        if min == 0
            || self.pool.max_connections == 0
            || self.pool.max_h1_connections == 0
            || self.pool.max_h1_connections > tokio::sync::Semaphore::MAX_PERMITS
            || self.pool.idle_timeout_secs == 0
        {
            return Err(invalid(
                "XHTTP packet size and pool limits must be positive",
            ));
        }
        if inner_direct {
            return Err(invalid("direct cannot be an XHTTP inner protocol"));
        }
        let headers = validate_header_names("headers", self.headers.keys())?;
        validate_header_values("headers", self.headers.values())?;
        self.validate_request_layout(headers)
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct XhttpServerRecord<P> {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub matching_headers: BTreeMap<String, OneOrSome<String>>,
    #[serde(default)]
    pub mode: XhttpMode,
    #[serde(default)]
    pub http_version: XhttpVersion,
    #[serde(default)]
    pub x_padding_bytes: XhttpRange,
    #[serde(default)]
    pub sc_max_each_post_bytes: XhttpRange,
    #[serde(default)]
    pub sc_max_buffered_posts: usize,
    #[serde(default)]
    pub sc_stream_up_server_secs: XhttpRange,
    #[serde(default)]
    pub server_max_header_bytes: usize,
    #[serde(default)]
    pub no_sse_header: bool,
    #[serde(default)]
    pub limits: XhttpLimits,
    pub protocol: Box<P>,
}

impl<P> std::fmt::Debug for XhttpServerRecord<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XhttpServerRecord")
            .field("mode", &self.mode)
            .field("http_version", &self.http_version)
            .field("matching_headers", &"<redacted>")
            .finish_non_exhaustive()
    }
}

pub type XhttpServerConfig = XhttpServerRecord<ServerProxyConfig>;

impl<P> XhttpServerRecord<P> {
    fn validate_settings(&self, nested_xhttp: bool) -> io::Result<()> {
        validate_path_and_host(&self.path, self.host.as_deref())?;
        validate_header_names("matching_headers", self.matching_headers.keys())?;
        validate_header_values(
            "matching_headers",
            self.matching_headers.values().flat_map(OneOrSome::iter),
        )?;
        if nested_xhttp {
            return Err(invalid("nested XHTTP is not supported"));
        }
        self.limits.validate()?;
        if self.mode != XhttpMode::StreamOne
            && self.limits.max_requests.is_some_and(|limit| limit < 2)
        {
            return Err(invalid(
                "XHTTP split server modes require at least two aggregate requests",
            ));
        }
        if self.x_padding_bytes.bounds((100, 1000), false)?.1 > MAX_PADDING_BYTES {
            return Err(invalid("XHTTP padding must not exceed 65536 bytes"));
        }
        let (min, max) = self
            .sc_max_each_post_bytes
            .bounds((1_000_000, 1_000_000), false)?;
        if min == 0 {
            return Err(invalid("XHTTP packet size must be positive"));
        }
        if matches!(self.mode, XhttpMode::Auto | XhttpMode::PacketUp) {
            if self
                .limits
                .session_byte_limit()
                .is_some_and(|limit| max as usize > limit)
            {
                return Err(invalid(
                    "XHTTP maximum packet size exceeds the session byte budget",
                ));
            }
            if self
                .limits
                .max_buffered_bytes
                .is_some_and(|limit| max as usize > limit)
            {
                return Err(invalid(
                    "XHTTP maximum packet size exceeds the global byte budget",
                ));
            }
        }
        self.sc_stream_up_server_secs.bounds((20, 80), true)?;
        Ok(())
    }

    pub(crate) fn tls_alpn(
        &self,
        protocols: &crate::option_util::NoneOrSome<String>,
    ) -> io::Result<Vec<String>> {
        let allowed: &[&str] = match self.http_version {
            XhttpVersion::Auto => &["h2", "http/1.1"],
            XhttpVersion::H1 => &["http/1.1"],
            XhttpVersion::H2 => &["h2"],
            XhttpVersion::H3 => return Err(invalid("H3 requires QUIC transport")),
        };
        if protocols.is_unspecified() {
            return Ok(allowed
                .iter()
                .map(|protocol| (*protocol).to_owned())
                .collect());
        }
        let protocols = protocols.clone().into_vec();
        if protocols
            .iter()
            .any(|protocol| !allowed.contains(&protocol.as_str()))
            || (protocols.is_empty() && self.http_version == XhttpVersion::H2)
        {
            return Err(invalid("XHTTP TLS ALPN conflicts with HTTP version"));
        }
        Ok(protocols)
    }
    pub fn header_limit(&self) -> usize {
        if self.server_max_header_bytes == 0 {
            8192
        } else {
            self.server_max_header_bytes
        }
    }
    pub fn buffered_posts(&self) -> usize {
        if self.sc_max_buffered_posts == 0 {
            30
        } else {
            self.sc_max_buffered_posts
        }
    }
}

impl XhttpClientConfig {
    pub fn validate(&self) -> io::Result<()> {
        self.validate_settings(self.protocol.is_direct())
    }
}
impl ResolvedXhttpClientConfig {
    pub fn validate(&self) -> io::Result<()> {
        self.validate_settings(self.protocol.is_direct())
    }
}
impl XhttpServerConfig {
    pub fn validate(&self) -> io::Result<()> {
        self.validate_settings(contains_server(&self.protocol))
    }
}
impl ResolvedXhttpServerConfig {
    pub fn validate(&self) -> io::Result<()> {
        self.validate_settings(contains_resolved_server(&self.protocol))
    }
}

pub(crate) fn contains_resolved_server(
    protocol: &crate::config::ResolvedServerProxyConfig,
) -> bool {
    matches!(protocol, crate::config::ResolvedServerProxyConfig::Xhttp(_))
        || protocol
            .layers()
            .into_iter()
            .any(|layer| contains_resolved_server(layer.split().1))
}

pub(crate) fn contains_server(protocol: &ServerProxyConfig) -> bool {
    matches!(protocol, crate::config::ServerProxyConfig::Xhttp(_))
        || protocol
            .layers()
            .into_iter()
            .any(|layer| contains_server(layer.split().1))
}

pub(crate) fn validate_server_transport(
    protocol: &ServerProxyConfig,
    transport: &super::Transport,
) -> io::Result<()> {
    use crate::config::layers::Layer;
    if let ServerProxyConfig::Xhttp(config) = protocol {
        let quic = *transport == super::Transport::Quic;
        if (quic && !matches!(config.http_version, XhttpVersion::Auto | XhttpVersion::H3))
            || (!quic && config.http_version == XhttpVersion::H3)
        {
            return Err(invalid(
                "XHTTP HTTP version does not match listener transport",
            ));
        }

        return Ok(());
    }
    if matches!(protocol, ServerProxyConfig::Tls { .. })
        && *transport == super::Transport::Quic
        && contains_server(protocol)
    {
        return Err(invalid("QUIC XHTTP must be a top-level protocol"));
    }
    if matches!(protocol, ServerProxyConfig::Websocket { .. }) && contains_server(protocol) {
        return Err(invalid("WebSocket cannot wrap XHTTP"));
    }
    for layer in protocol.layers() {
        let inner = match layer {
            Layer::Tls(_, t) => {
                if let ServerProxyConfig::Xhttp(config) = &t.protocol {
                    config.tls_alpn(&t.alpn_protocols)?;
                }
                &t.protocol
            }
            Layer::Shadow(_, t) => {
                if contains_server(&t.protocol) {
                    return Err(invalid("ShadowTLS cannot wrap XHTTP"));
                }
                &t.protocol
            }
            Layer::Reality(_, t) => {
                if let ServerProxyConfig::Xhttp(config) = &t.protocol
                    && !matches!(config.http_version, XhttpVersion::Auto | XhttpVersion::H2)
                {
                    return Err(invalid("REALITY XHTTP requires H2"));
                }
                &t.protocol
            }
            Layer::Websocket(_, t) => &t.protocol,
            Layer::Wrapper(_, p) => p,
        };
        validate_server_transport(inner, transport)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_request_filters_defaults_and_round_trip() {
        let mut config: XhttpServerConfig = serde_json::from_value(serde_json::json!({
            "protocol": {"type": "socks"}
        }))
        .unwrap();
        assert!(config.matching_headers.is_empty());
        config
            .matching_headers
            .insert("X-Token".into(), "Secret".into());
        config.matching_headers.insert("X-Empty".into(), "".into());
        config.validate().unwrap();
        let encoded = serde_json::to_value(&config).unwrap();
        let decoded: XhttpServerConfig = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.matching_headers, config.matching_headers);
        decoded.validate().unwrap();
    }

    #[test]
    fn server_rejects_invalid_matching_headers() {
        for headers in [
            serde_json::json!({"bad name": "value"}),
            serde_json::json!({"": "value"}),
            serde_json::json!({":authority": "front.test"}),
            serde_json::json!({"x-token": "secret\r\nx-injected: value"}),
            serde_json::json!({"X-Token": "secret", "x-token": "secret"}),
            serde_json::json!({"Host": "front.test"}),
            serde_json::json!({"connection": "keep-alive"}),
            serde_json::json!({"Keep-Alive": "timeout=60"}),
            serde_json::json!({"proxy-connection": "keep-alive"}),
            serde_json::json!({"content-length": "16"}),
            serde_json::json!({"transfer-encoding": "chunked"}),
            serde_json::json!({"upgrade": "websocket"}),
            serde_json::json!({"te": "trailers"}),
            serde_json::json!({"trailer": "x-token"}),
            serde_json::json!({"referer": "https://front.test/"}),
            serde_json::json!({"x-token": " secret"}),
            serde_json::json!({"x-token": "secret "}),
            serde_json::json!({"x-token": "\tsecret"}),
            serde_json::json!({"x-token": "secret\t"}),
            serde_json::json!({"x-token": ["secret", "secret "]}),
            serde_json::json!({"x-token": ["secret", "a\r\nb"]}),
        ] {
            let config: XhttpServerConfig = serde_json::from_value(serde_json::json!({
                "matching_headers": headers, "protocol": {"type": "socks"}
            }))
            .unwrap();
            assert!(config.validate().is_err(), "{headers}");
        }
    }

    #[test]
    fn server_matching_headers_accept_value_lists() {
        let headers = serde_json::json!({"X-Single": "one", "X-Token": ["old", "new"]});
        let config: XhttpServerConfig = serde_json::from_value(serde_json::json!({
            "matching_headers": headers, "protocol": {"type": "socks"}
        }))
        .unwrap();
        config.validate().unwrap();
        assert_eq!(
            serde_json::to_value(&config).unwrap()["matching_headers"],
            headers
        );
        assert!(
            serde_json::from_value::<XhttpServerConfig>(serde_json::json!({
                "matching_headers": {"X-Token": []}, "protocol": {"type": "socks"}
            }))
            .is_err()
        );
    }

    #[test]
    fn client_rejects_invalid_headers() {
        for (headers, valid) in [
            (serde_json::json!({"X-Token": "a", "X-Other": "a"}), true),
            (serde_json::json!({"X-Token": "a", "x-token": "b"}), false),
            (serde_json::json!({"X-Token": "a", "X-TOKEN": "a"}), false),
            (serde_json::json!({"bad name": "value"}), false),
            (serde_json::json!({"x-token": "a\r\nx-injected: b"}), false),
            (serde_json::json!({"Host": "front.test"}), false),
            (serde_json::json!({"Connection": "keep-alive"}), false),
            (serde_json::json!({"x-token": "a b\tc"}), true),
            (serde_json::json!({"x-token": " a"}), false),
            (serde_json::json!({"x-token": "a "}), false),
            (serde_json::json!({"x-token": "\ta"}), false),
            (serde_json::json!({"x-token": "a\t"}), false),
        ] {
            let config: XhttpClientConfig = serde_json::from_value(serde_json::json!({
                "headers": headers, "protocol": {"type": "socks"}
            }))
            .unwrap();
            assert_eq!(config.validate().is_ok(), valid, "{headers}");
        }
    }

    #[test]
    fn xhttp_rejects_invalid_wire_settings_before_startup() {
        for (path, host) in [
            ("/?bad=\n", "front.test"),
            ("/", "https://front.test"),
            ("/", "::1"),
        ] {
            let value =
                serde_json::json!({"path": path, "host": host, "protocol": {"type": "socks"}});
            assert!(
                serde_json::from_value::<XhttpClientConfig>(value.clone())
                    .unwrap()
                    .validate()
                    .is_err()
            );
            assert!(
                serde_json::from_value::<XhttpServerConfig>(value)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
        let xhttp = serde_json::json!({"type": "xhttp", "http_version": "h1", "protocol": {"type": "socks"}});
        for protocol in [
            serde_json::json!({"type": "tls", "default_tls_target": {"cert": "unused", "key": "unused", "alpn_protocols": ["h2"], "protocol": xhttp}}),
            serde_json::json!({"type": "tls", "shadowtls_targets": {"front.test": {"password": "unused", "handshake": {"address": "example.com:443"}, "protocol": xhttp}}}),
            serde_json::json!({"type": "tls", "reality_targets": {"front.test": {"private_key": "unused", "dest": "example.com:443", "protocol": xhttp}}}),
        ] {
            let config = serde_json::from_value(protocol).unwrap();
            assert!(validate_server_transport(&config, &super::super::Transport::Tcp).is_err());
        }
    }
    #[test]
    fn xhttp_range_defaults_and_sentinels() {
        let limits: XhttpLimits = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(limits.packet_timeout_secs, 300);
        assert_eq!(limits.setup_timeout_secs, 60);
        assert_eq!(limits.response_header_timeout_secs, 60);
        assert_eq!(limits.max_requests_per_session, None);
        for limit in [0, 1, 2] {
            let limits = XhttpLimits {
                max_requests_per_session: Some(limit),
                ..limits.clone()
            };
            assert_eq!(limits.validate().is_ok(), limit >= 2);
        }
        assert_eq!(
            XhttpRange::Number(0).bounds((100, 1000), false).unwrap(),
            (100, 1000)
        );
        assert_eq!(
            XhttpRange::Number(-1).bounds((20, 80), true).unwrap(),
            (0, 0)
        );
        for value in ["2-1", "-2", "1-4294967296", "hello"] {
            assert!(
                XhttpRange::Range(value.into())
                    .bounds((1, 1), false)
                    .is_err()
            );
        }
    }
    #[test]
    fn xhttp_admission_caps_are_opt_in() {
        let fields = [
            "max_sessions",
            "max_pending_sessions",
            "max_requests",
            "max_requests_per_session",
            "max_buffered_bytes",
            "max_session_buffered_bytes",
        ];
        let mut unlimited = serde_json::json!({});
        for field in fields {
            unlimited[field] = serde_json::Value::Null;
            for value in [0, 1, 2, 8192] {
                let mut input = serde_json::json!({});
                input[field] = value.into();
                let limits: XhttpLimits = serde_json::from_value(input).unwrap();
                assert_eq!(
                    limits.validate().is_ok(),
                    value
                        >= if field == "max_requests_per_session" {
                            2
                        } else {
                            1
                        },
                    "{field}={value}"
                );
                assert_eq!(serde_json::to_value(limits).unwrap()[field], value);
            }
        }
        for input in [serde_json::json!({}), unlimited] {
            let limits: XhttpLimits = serde_json::from_value(input.clone()).unwrap();
            limits.validate().unwrap();
            assert_eq!(limits.max_requests_per_connection, 250);
            assert_eq!(limits.request_limit_with(GlobalLimits::default()), 250);
            let serialized = serde_json::to_value(limits).unwrap();
            for field in fields {
                assert!(serialized[field].is_null(), "{field}");
            }
            let config = serde_json::json!({
                "limits": input,
                "sc_max_each_post_bytes": 8 * 1024 * 1024,
                "protocol": {"type": "socks"}
            });
            serde_json::from_value::<XhttpClientConfig>(config.clone())
                .unwrap()
                .validate()
                .unwrap();
            serde_json::from_value::<XhttpServerConfig>(config)
                .unwrap()
                .validate()
                .unwrap();
        }
        assert_eq!(
            XhttpLimits::default().request_limit_with(GlobalLimits {
                max_streams_per_connection: Some(10),
                ..GlobalLimits::default()
            }),
            10
        );
    }

    #[test]
    fn client_validates_session_request_limits() {
        for limit in [0, 1, 2, 5, 128, 129] {
            let config: XhttpClientConfig = serde_json::from_value(serde_json::json!({
                "limits": {"max_requests_per_session": limit},
                "protocol": {"type": "socks"}
            }))
            .unwrap();
            assert_eq!(config.validate().is_ok(), limit >= 2);
        }
    }

    #[test]
    fn server_aggregate_requests_must_fit_the_mode() {
        for mode in ["auto", "packet-up", "stream-up", "stream-one"] {
            for limit in [0, 1, 2, 4096] {
                let config: XhttpServerConfig = serde_json::from_value(serde_json::json!({
                    "mode": mode,
                    "limits": {"max_requests": limit},
                    "protocol": {"type": "socks"}
                }))
                .unwrap();
                assert_eq!(
                    config.validate().is_ok(),
                    limit >= 2 || (mode == "stream-one" && limit == 1),
                    "mode={mode}, max_requests={limit}"
                );
            }
        }
    }

    #[test]
    fn client_download_idle_timeout_defaults_and_validation() {
        let mut config: XhttpClientConfig = serde_json::from_value(serde_json::json!({
            "protocol": {"type": "socks"}
        }))
        .unwrap();
        assert_eq!(config.download_idle_timeout_secs, 900);
        assert_eq!(config.packet_pipeline_depth, 30);
        config.packet_pipeline_depth = 0;
        assert!(config.validate().is_err());
        config.packet_pipeline_depth = 30;
        for seconds in [0, 1, 900, 1800] {
            config.download_idle_timeout_secs = seconds;
            let decoded: XhttpClientConfig =
                serde_json::from_value(serde_json::to_value(&config).unwrap()).unwrap();
            assert_eq!(decoded.download_idle_timeout_secs, seconds);
            assert_eq!(decoded.validate().is_ok(), seconds > 0);
        }
    }

    #[test]
    fn aggregate_caps_derive_session_safeguards() {
        let mut limits = XhttpLimits::default();
        assert_eq!(limits.session_byte_limit(), None);
        assert_eq!(limits.session_request_limit(), None);
        for (global, expected) in [(48, 48), (8 * 1024 * 1024, 4 * 1024 * 1024)] {
            limits.max_buffered_bytes = Some(global);
            assert_eq!(limits.session_byte_limit(), Some(expected));
        }
        for global in [1, 2, 16, 4096] {
            limits.max_requests = Some(global);
            assert_eq!(limits.session_request_limit(), Some(128));
        }
        limits.max_session_buffered_bytes = Some(16 * 1024 * 1024);
        limits.max_requests_per_session = Some(256);
        assert_eq!(limits.session_byte_limit(), Some(16 * 1024 * 1024));
        assert_eq!(limits.session_request_limit(), Some(256));
        for session_limit in [None, Some(8 * 1024 * 1024)] {
            let config: XhttpServerConfig = serde_json::from_value(serde_json::json!({
                "sc_max_each_post_bytes": 8 * 1024 * 1024,
                "limits": {"max_buffered_bytes": 16 * 1024 * 1024,
                    "max_session_buffered_bytes": session_limit},
                "protocol": {"type": "socks"}
            }))
            .unwrap();
            assert_eq!(config.validate().is_ok(), session_limit.is_some());
        }
    }

    #[test]
    fn h2_windows_follow_byte_limits_and_protocol_bounds() {
        let mut limits = XhttpLimits::default();
        assert_eq!(limits.h2_windows(), (4 * 1024 * 1024, 8 * 1024 * 1024));
        assert_eq!(
            limits.h2_client_windows(),
            (4 * 1024 * 1024, 64 * 1024 * 1024)
        );
        limits.max_session_buffered_bytes = Some(16384);
        limits.max_buffered_bytes = Some(32768);
        assert_eq!(limits.h2_windows(), (16384, 65535));
        assert_eq!(limits.h2_client_windows(), (16384, 65535));
        limits.h2_stream_window_bytes = 8192;
        assert_eq!(limits.h2_windows().0, 8192);
        limits.h2_stream_window_bytes = 4 * 1024 * 1024;
        limits.max_session_buffered_bytes = None;
        assert_eq!(limits.h2_windows(), (32768, 65535));
        limits.max_session_buffered_bytes = Some(16384);
        limits.max_buffered_bytes = None;
        assert_eq!(limits.h2_windows(), (16384, 8 * 1024 * 1024));
        limits.h2_connection_window_bytes = Some(i32::MAX as usize + 1);
        assert!(limits.validate().is_err());
    }

    #[test]
    fn client_pool_rotation_defaults_validation_and_round_trip() {
        let defaults = XhttpPool::default().rotation_bounds().unwrap();
        assert_eq!(defaults.requests, (600, 900));
        assert_eq!(defaults.seconds, (1800, 3000));
        assert_eq!(defaults.sessions, (0, 0));
        for field in [
            "rotate_after_requests",
            "rotate_after_secs",
            "rotate_after_sessions",
        ] {
            for (value, valid, expected) in [
                (serde_json::json!(0), true, None),
                (serde_json::json!(-1), true, Some((0, 0))),
                (serde_json::json!(1), true, Some((1, 1))),
                (serde_json::json!("2-4"), true, Some((2, 4))),
                (serde_json::json!(-2), false, None),
                (serde_json::json!("0-2"), false, None),
                (serde_json::json!("2-1"), false, None),
            ] {
                let pool: XhttpPool =
                    serde_json::from_value(serde_json::json!({field: value.clone()})).unwrap();
                assert_eq!(pool.rotation_bounds().is_ok(), valid, "{field}={value}");
                if valid {
                    let restored: XhttpPool =
                        serde_json::from_value(serde_json::to_value(&pool).unwrap()).unwrap();
                    assert_eq!(restored, pool);
                    if let Some(expected) = expected {
                        let bounds = pool.rotation_bounds().unwrap();
                        let selected = match field {
                            "rotate_after_requests" => bounds.requests,
                            "rotate_after_secs" => bounds.seconds,
                            _ => bounds.sessions,
                        };
                        assert_eq!(selected, expected);
                    }
                }
                let config: XhttpClientConfig = serde_json::from_value(serde_json::json!({
                    "pool": {field: value}, "protocol": {"type": "socks"}
                }))
                .unwrap();
                assert_eq!(config.validate().is_ok(), valid, "{field}");
            }
        }
    }

    #[test]
    fn h2_client_windows_preserve_explicit_limits_and_round_trip_defaults() {
        assert!(!XhttpPool::default().h2_receive_admission);
        let pool: XhttpPool = serde_json::from_value(serde_json::json!({
            "h2_receive_admission": true
        }))
        .unwrap();
        assert!(pool.h2_receive_admission);
        for window in [None, Some(65535), Some(8 * 1024 * 1024)] {
            let limits = XhttpLimits {
                h2_connection_window_bytes: window,
                ..Default::default()
            };
            limits.validate().unwrap();
            let serialized = serde_json::to_value(&limits).unwrap();
            let restored: XhttpLimits = serde_json::from_value(serialized).unwrap();
            assert_eq!(restored.h2_connection_window_bytes, window);
            assert_eq!(restored.h2_client_windows(), limits.h2_client_windows());
            if let Some(window) = window {
                assert_eq!(limits.h2_client_windows().1, window as u32);
                assert!(limits.h2_client_windows().0 <= window as u32);
            }
        }
    }

    #[test]
    fn xhttp_alias_and_strict_fields() {
        for mode in ["auto", "packet-up", "stream-up", "stream-one"] {
            let value =
                serde_json::json!({"type":"splithttp", "mode":mode, "protocol":{"type":"socks"}});
            let config: ClientProxyConfig = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(serde_json::to_value(config).unwrap()["type"], "xhttp");
            for field in ["download_settings", "xmux", "session_id"] {
                let mut bad = value.clone();
                bad[field] = serde_json::json!({});
                assert!(serde_json::from_value::<ClientProxyConfig>(bad).is_err());
            }
        }
    }
}
#[test]
fn server_packet_size_must_fit_both_byte_budgets() {
    for mode in ["auto", "packet-up", "stream-up", "stream-one"] {
        for (packet, fits) in [
            (serde_json::json!(32), true),
            (serde_json::json!(33), false),
            (serde_json::json!("16-32"), true),
            (serde_json::json!("16-33"), false),
            (serde_json::json!(0), false),
        ] {
            for (session, global) in [
                (Some(32), Some(64)),
                (Some(64), Some(32)),
                (Some(32), Some(32)),
                (Some(32), None),
                (None, Some(32)),
                (None, None),
            ] {
                let config: XhttpServerConfig = serde_json::from_value(serde_json::json!({
                    "mode": mode, "sc_max_each_post_bytes": packet,
                    "limits": {
                        "max_session_buffered_bytes": session,
                        "max_buffered_bytes": global
                    },
                    "protocol": {"type": "socks"}
                }))
                .unwrap();
                assert_eq!(
                    config.validate().is_ok(),
                    fits || mode.starts_with("stream-") || (session.is_none() && global.is_none()),
                    "mode={mode}, packet={packet}, session={session:?}, global={global:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod layout_tests {
    use super::*;
    use crate::config::test_support::xhttp_layout as client;

    fn refused(fields: serde_json::Value) -> String {
        client(fields.clone())
            .map(|_| panic!("accepted {fields}"))
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn defaults_are_xrays() {
        let config = client(serde_json::json!({})).unwrap();
        assert_eq!(config.uplink_method().unwrap(), http::Method::POST);
        assert_eq!(config.session_id_key(), "x_session");
        assert_eq!(config.seq_key(), "x_seq");
        assert_eq!(config.padding_key(), "x_padding");
        assert_eq!(config.padding_header(), "X-Padding");
        assert_eq!(config.uplink_data_key(), "X-Data");
        assert!(config.ids_in_path());
        assert!(!config.inline_uplink_data());
        assert_eq!(config.packet_bounds().unwrap(), (1_000_000, 1_000_000));
        assert_eq!(config.session_id_table(), None);
        let config = client(serde_json::json!({
            "session_id_placement": "header", "seq_placement": "header",
            "uplink_data_placement": "cookie", "mode": "packet-up",
        }))
        .unwrap();
        assert_eq!(config.session_id_key(), "X-Session");
        assert_eq!(config.seq_key(), "X-Seq");
        assert_eq!(config.uplink_data_key(), "x_data");
        assert_eq!(config.uplink_chunk_bounds().unwrap(), (2048, 3072));
        assert_eq!(config.packet_bounds().unwrap(), (2048, 2048));
        assert!(!config.ids_in_path());
        let config = client(serde_json::json!({
            "uplink_data_placement": "header", "uplink_chunk_size": "10-100",
            "mode": "packet-up", "uplink_http_method": "get",
        }))
        .unwrap();
        assert_eq!(config.uplink_chunk_bounds().unwrap(), (64, 100));
        assert_eq!(config.packet_bounds().unwrap(), (2048, 2048));
        let mut config = config;
        config.sc_max_each_post_bytes = XhttpRange::Range("4096-8192".into());
        assert_eq!(config.packet_bounds().unwrap(), (4096, 8192));
        assert_eq!(config.uplink_method().unwrap(), http::Method::GET);
    }

    #[test]
    fn xray_share_link_layout_is_accepted() {
        let config = client(serde_json::json!({
            "path": "/cdn-bridge", "mode": "packet-up", "x_padding_bytes": "100-500",
            "x_padding_obfs_mode": true, "x_padding_key": "_dc", "x_padding_header": "Referer",
            "x_padding_placement": "queryInHeader", "x_padding_method": "tokenish",
            "uplink_http_method": "GET", "session_id_placement": "query", "session_id_key": "sid",
            "seq_placement": "query", "seq_key": "page", "sc_max_each_post_bytes": 65536,
        }))
        .unwrap();
        assert_eq!(
            config.x_padding_placement,
            XhttpPaddingPlacement::QueryInHeader
        );
        assert_eq!(config.x_padding_method, XhttpPaddingMethod::Tokenish);
        assert_eq!(config.padding_key(), "_dc");
        assert!(!config.ids_in_path());
        for placement in ["header", "query", "cookie"] {
            client(
                serde_json::json!({"x_padding_obfs_mode": true, "x_padding_placement": placement}),
            )
            .unwrap();
        }
        assert!(client(serde_json::json!({"x_padding_placement": "query_in_header"})).is_err());
    }

    #[test]
    fn named_and_literal_session_id_tables() {
        for length in [
            serde_json::json!("bad"),
            serde_json::json!("20-10"),
            serde_json::json!(-5),
        ] {
            refused(serde_json::json!({"session_id_length":length}));
        }
        let config = client(serde_json::json!({
            "session_id_table": "hex", "session_id_length": "8-16",
        }))
        .unwrap();
        assert_eq!(config.session_id_table(), Some("0123456789abcdef"));
        let config = client(serde_json::json!({
            "session_id_table": "ab-_", "session_id_length": 16,
        }))
        .unwrap();
        assert_eq!(config.session_id_table(), Some("ab-_"));
        for (fields, message) in [
            (
                serde_json::json!({"session_id_table": "hex"}),
                "between 1 and 256",
            ),
            (
                serde_json::json!({"session_id_table": "hex", "session_id_length": 257}),
                "between 1 and 256",
            ),
            (
                serde_json::json!({"session_id_table": "number", "session_id_length": "1-10"}),
                "too few",
            ),
            (
                serde_json::json!({"session_id_table": "aa", "session_id_length": 32}),
                "cannot repeat",
            ),
            (
                serde_json::json!({"session_id_table": "a/b", "session_id_length": 64}),
                "only letters",
            ),
            (
                serde_json::json!({"session_id_table": "a.b", "session_id_length": 64}),
                "only letters",
            ),
        ] {
            assert!(refused(fields.clone()).contains(message), "{fields}");
        }
        client(serde_json::json!({"session_id_table": "ab", "session_id_length": "31-32"}))
            .unwrap();
    }

    #[test]
    fn methods_and_data_placements_follow_the_mode() {
        for mode in ["auto", "stream-up", "stream-one"] {
            for method in ["GET", "head"] {
                assert!(
                    refused(serde_json::json!({"mode": mode, "uplink_http_method": method}))
                        .contains("requires mode packet-up")
                );
            }
            for placement in ["header", "cookie"] {
                assert!(
                    refused(serde_json::json!({"mode": mode, "uplink_data_placement": placement}))
                        .contains("requires mode packet-up")
                );
            }
            client(serde_json::json!({"mode": mode, "uplink_http_method": "PUT"})).unwrap();
            client(serde_json::json!({"mode": mode, "uplink_data_placement": "body"})).unwrap();
        }
        client(serde_json::json!({"mode":"packet-up","uplink_http_method":"HEAD"})).unwrap();
        client(serde_json::json!({"mode":"stream-up","uplink_http_method":"OPTIONS"})).unwrap();
        assert!(
            refused(serde_json::json!({"uplink_http_method":"OPTIONS",
            "headers":{"Access-Control-Request-Method":"PUT"}}))
            .contains("CORS preflight")
        );
        assert!(refused(serde_json::json!({"uplink_http_method": "CONNECT"})).contains("CONNECT"));
        assert!(
            refused(serde_json::json!({"uplink_http_method": "PO ST"}))
                .contains("not an HTTP method")
        );
    }

    #[test]
    fn names_cannot_change_how_xray_classifies_or_decodes_requests() {
        for fields in [
            serde_json::json!({"path":"/t?%70age=1","seq_placement":"query","seq_key":"page"}),
            serde_json::json!({"mode":"stream-one","path":"/t?x_session=id","session_id_placement":"query"}),
            serde_json::json!({"mode":"stream-up","session_id_placement":"header","session_id_key":"content-TYPE"}),
            serde_json::json!({"mode":"stream-one","x_padding_obfs_mode":true,"x_padding_header":"Content-Type"}),
            serde_json::json!({"seq_placement":"header","seq_key":"x-data-0"}),
            serde_json::json!({"session_id_placement":"cookie","session_id_key":"X-Data_0"}),
            serde_json::json!({"headers":{"Cookie":"a=b; X-Data_0=c"}}),
            serde_json::json!({"session_id_placement":"cookie","session_id_key":"sid",
                "x_padding_obfs_mode":true,"x_padding_placement":"query","x_padding_key":"sid"}),
            serde_json::json!({"x_padding_obfs_mode":true,"headers":{"Cookie":"x_padding=short"}}),
            serde_json::json!({"x_padding_obfs_mode":true,"x_padding_placement":"query","headers":{"x-padding":"short"}}),
            serde_json::json!({"mode":"packet-up","uplink_data_placement":"cookie","x_padding_obfs_mode":true,
                "x_padding_key":"x_data_0"}),
        ] {
            refused(fields);
        }
        for fields in [
            serde_json::json!({"path":"/t?page=","seq_placement":"query","seq_key":"page"}),
            serde_json::json!({"mode":"stream-up","session_id_placement":"header","session_id_key":"Content-Type","no_grpc_header":true}),
            serde_json::json!({"seq_placement":"header","seq_key":"X-Data-0","uplink_data_placement":"body"}),
            serde_json::json!({"headers":{"Cookie":"a=b; x-data_0=c","X-Data-1":"extra"}}),
        ] {
            client(fields).unwrap();
        }
    }

    #[test]
    fn query_padding_checks_only_headers_and_cookies_that_can_be_sent() {
        let query = |fields: serde_json::Value| {
            let mut value =
                serde_json::json!({"x_padding_obfs_mode":true,"x_padding_placement":"query"});
            value
                .as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            value
        };
        for fields in [
            serde_json::json!({"x_padding_header":"Cookie", "session_id_placement":"cookie"}),
            serde_json::json!({"x_padding_header":"Cookie", "mode":"packet-up", "uplink_data_placement":"cookie"}),
            serde_json::json!({"x_padding_header":"content-length", "mode":"packet-up"}),
            serde_json::json!({"x_padding_header":"Connection", "http_version":"h1"}),
            serde_json::json!({"x_padding_header":"X-Data-0", "mode":"packet-up", "uplink_data_placement":"header"}),
        ] {
            assert!(refused(query(fields)).contains("shadows query padding"));
        }
        for fields in [
            serde_json::json!({"x_padding_key":"X-Data_0","x_padding_header":"X-Data-0"}),
            serde_json::json!({"x_padding_header":"Cookie"}),
            serde_json::json!({"x_padding_header":"Content-Length","mode":"stream-one"}),
            serde_json::json!({"x_padding_header":"Connection","http_version":"h2"}),
        ] {
            client(query(fields)).unwrap();
        }
    }

    #[test]
    fn names_must_be_valid_and_distinct() {
        for fields in [
            serde_json::json!({"session_id_placement": "header", "session_id_key": "Content-Length"}),
            serde_json::json!({"session_id_placement": "header", "session_id_key": "Referer"}),
            serde_json::json!({"session_id_placement": "header", "session_id_key": "Cookie"}),
            serde_json::json!({"seq_placement": "header", "seq_key": "Host"}),
            serde_json::json!({"seq_placement": "header", "seq_key": "bad header"}),
            serde_json::json!({"session_id_placement": "cookie", "session_id_key": "a;b"}),
            serde_json::json!({"x_padding_obfs_mode": true, "x_padding_placement": "cookie", "x_padding_key": "a b"}),
            serde_json::json!({"x_padding_obfs_mode": true, "x_padding_header": "Transfer-Encoding"}),
            serde_json::json!({"mode": "packet-up", "uplink_data_placement": "cookie", "uplink_data_key": "a=b"}),
            serde_json::json!({"mode": "packet-up", "uplink_data_placement": "header", "uplink_data_key": "X Data"}),
        ] {
            refused(fields);
        }
        for fields in [
            serde_json::json!({"session_id_placement": "header", "seq_placement": "header",
                "session_id_key": "X-Id", "seq_key": "x-id"}),
            serde_json::json!({"session_id_placement": "header", "session_id_key": "X-Token",
                "headers": {"x-token": "1"}}),
            serde_json::json!({"session_id_placement": "cookie", "x_padding_obfs_mode": true,
                "x_padding_placement": "cookie", "x_padding_key": "x_session"}),
            serde_json::json!({"session_id_placement": "query", "seq_placement": "query",
                "session_id_key": "id", "seq_key": "id"}),
            serde_json::json!({"mode": "packet-up", "uplink_data_placement": "header",
                "seq_placement": "header", "seq_key": "X-Data-0"}),
            serde_json::json!({"mode": "packet-up", "uplink_data_placement": "header",
                "headers": {"X-Data-1": "1"}}),
        ] {
            assert!(refused(fields.clone()).contains("must differ"), "{fields}");
        }
        assert!(
            refused(
                serde_json::json!({"session_id_placement": "cookie", "headers": {"Cookie": "a=1"}})
            )
            .contains("cannot include Cookie")
        );
        // Placed in the path, a key is unused; padding keys count only in obfs mode.
        client(serde_json::json!({"session_id_key": "Host", "x_padding_header": "Host"})).unwrap();
        client(serde_json::json!({"x_padding_obfs_mode": true, "x_padding_header": "Referer"}))
            .unwrap();
        client(
            serde_json::json!({"mode": "packet-up", "uplink_data_placement": "header",
            "headers": {"X-Data": "1", "X-Data-a": "1"}}),
        )
        .unwrap();
    }
}
