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
pub enum XhttpPaddingPlacement {
    /// A URL in `x_padding_header` whose query holds the padding.
    #[default]
    #[serde(rename = "queryInHeader")]
    QueryInHeader,
    #[serde(rename = "header")]
    Header,
    #[serde(rename = "query")]
    Query,
    #[serde(rename = "cookie")]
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

/// Xray's named session ID alphabets.
const SESSION_ID_TABLES: [(&str, &str); 9] = [
    ("ALPHABET", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    (
        "Alphabet",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    ),
    ("BASE36", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    (
        "Base62",
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    ),
    ("HEX", "0123456789ABCDEF"),
    ("alphabet", "abcdefghijklmnopqrstuvwxyz"),
    ("base36", "0123456789abcdefghijklmnopqrstuvwxyz"),
    ("hex", "0123456789abcdef"),
    ("number", "0123456789"),
];

/// The longest session ID a Shoes server accepts.
const MAX_SESSION_ID_LENGTH: u32 = 256;

#[derive(Debug, Clone, Deserialize, Serialize)]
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
) -> io::Result<()> {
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
    Ok(())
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

#[derive(Debug, Clone, Deserialize, Serialize)]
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

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct XhttpPool {
    pub max_connections: usize,
    pub max_h1_connections: usize,
    pub idle_timeout_secs: u64,
    pub h2_receive_admission: bool,
}

impl Default for XhttpPool {
    fn default() -> Self {
        Self {
            max_connections: 3,
            max_h1_connections: 64,
            idle_timeout_secs: 60,
            h2_receive_admission: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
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
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub limits: XhttpLimits,
    #[serde(default)]
    pub pool: XhttpPool,
    pub protocol: Box<P>,
}

pub type XhttpClientConfig = XhttpClientRecord<ClientProxyConfig>;

/// A request name the client sets besides the configured `headers`.
enum Slot<'a> {
    Header(&'a str),
    Cookie(&'a str),
    Query(&'a str),
}

impl<'a> Slot<'a> {
    fn new(placement: XhttpPlacement, key: &'a str) -> Option<Self> {
        match placement {
            XhttpPlacement::Path => None,
            XhttpPlacement::Query => Some(Self::Query(key)),
            XhttpPlacement::Header => Some(Self::Header(key)),
            XhttpPlacement::Cookie => Some(Self::Cookie(key)),
        }
    }
}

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
    if header == http::header::HOST
        || header == http::header::COOKIE
        || (conflicts_with_framing(&header) && !(padding && header == http::header::REFERER))
    {
        return Err(invalid(&format!(
            "XHTTP cannot place request data in the {name} header"
        )));
    }
    Ok(header)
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
        key_or(
            &self.session_id_key,
            if self.session_id_placement == XhttpPlacement::Header {
                "X-Session"
            } else {
                "x_session"
            },
        )
    }

    pub fn seq_key(&self) -> &str {
        key_or(
            &self.seq_key,
            if self.seq_placement == XhttpPlacement::Header {
                "X-Seq"
            } else {
                "x_seq"
            },
        )
    }

    pub fn padding_key(&self) -> &str {
        key_or(&self.x_padding_key, "x_padding")
    }

    pub fn padding_header(&self) -> &str {
        key_or(&self.x_padding_header, "X-Padding")
    }

    pub fn uplink_data_key(&self) -> &str {
        key_or(
            &self.uplink_data_key,
            if self.uplink_data_placement == XhttpDataPlacement::Cookie {
                "x_data"
            } else {
                "X-Data"
            },
        )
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
        if self.session_id_table.is_empty() {
            return None;
        }
        Some(
            SESSION_ID_TABLES
                .iter()
                .find(|(name, _)| *name == self.session_id_table)
                .map_or(self.session_id_table.as_str(), |(_, table)| table),
        )
    }

    fn validate_request_layout(&self) -> io::Result<()> {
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
        self.uplink_chunk_size.bounds((0, 0), false)?;
        let (min, max) = self.session_id_length.bounds((0, 0), false)?;
        if let Some(table) = self.session_id_table() {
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
        }

        let mut slots: Vec<(Slot<'_>, bool)> = [
            Slot::new(self.session_id_placement, self.session_id_key()),
            Slot::new(self.seq_placement, self.seq_key()),
        ]
        .into_iter()
        .flatten()
        .map(|slot| (slot, false))
        .collect();
        if self.x_padding_obfs_mode {
            slots.push((
                match self.x_padding_placement {
                    XhttpPaddingPlacement::QueryInHeader | XhttpPaddingPlacement::Header => {
                        Slot::Header(self.padding_header())
                    }
                    XhttpPaddingPlacement::Query => Slot::Query(self.padding_key()),
                    XhttpPaddingPlacement::Cookie => Slot::Cookie(self.padding_key()),
                },
                true,
            ));
        }
        let data_key = self.uplink_data_key();
        let packets = matches!(self.mode, XhttpMode::PacketUp | XhttpMode::Auto);
        let (mut data_header, mut data_cookie) = (None, None);
        match self.uplink_data_placement {
            XhttpDataPlacement::Header => {
                validate_slot_header(&format!("{data_key}-0"), false)?;
                data_header = Some(format!("{data_key}-").to_ascii_lowercase());
            }
            XhttpDataPlacement::Cookie => {
                if !is_cookie_name(&format!("{data_key}_0")) {
                    return Err(invalid("XHTTP uplink_data_key is not a cookie name"));
                }
                data_cookie = Some(format!("{data_key}_"));
            }
            // Xray's auto decoder prepends both numbered sources to the body.
            XhttpDataPlacement::Auto if packets => {
                data_header = Some(format!("{data_key}-").to_ascii_lowercase());
                data_cookie = Some(format!("{data_key}_"));
            }
            XhttpDataPlacement::Auto | XhttpDataPlacement::Body => {}
        }
        // A data name is the key, its separator, then a chunk number.
        let numbered = |name: &str, prefix: &Option<String>| {
            prefix.as_ref().is_some_and(|prefix| {
                name.strip_prefix(prefix.as_str()).is_some_and(|n| {
                    if self.uplink_data_placement == XhttpDataPlacement::Auto {
                        // Without chunk zero Xray never reads subsequent chunks.
                        n == "0"
                    } else {
                        !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
                    }
                })
            })
        };
        let is_data_header = |name: &str| numbered(&name.to_ascii_lowercase(), &data_header);
        let clash = || {
            invalid(
                "XHTTP session, sequence, padding and data names must differ from each other and from headers",
            )
        };
        if self.headers.keys().any(|name| is_data_header(name)) {
            return Err(clash());
        }
        let mut headers: HashSet<http::HeaderName> = self
            .headers
            .keys()
            .filter_map(|name| http::HeaderName::try_from(name).ok())
            .collect();
        let mut cookies = HashSet::new();
        let mut queries = HashSet::new();
        let grpc = !self.no_grpc_header && self.mode != XhttpMode::PacketUp;
        for (slot, padding) in slots {
            let unique = match slot {
                Slot::Header(name) => {
                    let header = validate_slot_header(name, padding)?;
                    if grpc && header == http::header::CONTENT_TYPE {
                        return Err(invalid(
                            "XHTTP Content-Type placement conflicts with the gRPC header",
                        ));
                    }
                    !is_data_header(name) && headers.insert(header)
                }
                Slot::Cookie(name) => {
                    if !is_cookie_name(name) {
                        return Err(invalid(&format!("XHTTP {name} is not a cookie name")));
                    }
                    !numbered(name, &data_cookie) && cookies.insert(name)
                }
                Slot::Query(name) => !name.is_empty() && queries.insert(name),
            };
            if !unique {
                return Err(clash());
            }
        }
        let sends_cookies =
            !cookies.is_empty() || self.uplink_data_placement == XhttpDataPlacement::Cookie;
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
        for (name, value) in &self.headers {
            if !name.eq_ignore_ascii_case("cookie") {
                continue;
            }
            for pair in value.split(';') {
                let Some((key, _)) = pair.trim().split_once('=') else {
                    continue;
                };
                let key = key.trim_end();
                if numbered(key, &data_cookie) {
                    return Err(clash());
                }
                cookies.insert(key);
            }
        }
        // Xray checks cookies, then the padding header, before reading query padding.
        if self.x_padding_obfs_mode {
            if self.x_padding_placement != XhttpPaddingPlacement::Cookie
                && (cookies.contains(self.padding_key())
                    || (self.uplink_data_placement == XhttpDataPlacement::Cookie
                        && numbered(self.padding_key(), &data_cookie)))
            {
                return Err(invalid("XHTTP cookie shadows the padding key"));
            }
            if self.x_padding_placement == XhttpPaddingPlacement::Query {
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
                let name = self.padding_header();
                if headers.iter().any(|header| header == name)
                    || (self.uplink_data_placement == XhttpDataPlacement::Header
                        && is_data_header(name))
                {
                    return Err(invalid("XHTTP header shadows query padding"));
                }
            }
        }
        if let Some((_, query)) = self.path.split_once('?') {
            for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
                // Xray classifies GET with a sequence as an upload, even on the download leg.
                if !value.is_empty()
                    && self.seq_placement == XhttpPlacement::Query
                    && key == self.seq_key()
                {
                    return Err(invalid(
                        "XHTTP path query cannot supply the sequence number",
                    ));
                }
                if !value.is_empty()
                    && self.session_id_placement == XhttpPlacement::Query
                    && key == self.session_id_key()
                    && matches!(self.mode, XhttpMode::StreamOne | XhttpMode::Auto)
                {
                    return Err(invalid(
                        "XHTTP path query cannot supply a stream-one session ID",
                    ));
                }
            }
        }
        Ok(())
    }
}

fn default_download_idle_timeout_secs() -> u64 {
    15 * 60
}

fn default_packet_pipeline_depth() -> usize {
    30
}

impl<P> XhttpClientRecord<P> {
    fn validate_settings(&self, inner_direct: bool) -> io::Result<()> {
        validate_path_and_host(&self.path, self.host.as_deref())?;
        self.limits.validate()?;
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
        validate_header_names("headers", self.headers.keys())?;
        validate_header_values("headers", self.headers.values())?;
        self.validate_request_layout()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct XhttpServerRecord<P> {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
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
    match protocol {
        crate::config::ResolvedServerProxyConfig::SudokuMask(config) => {
            contains_resolved_server(&config.protocol)
        }
        crate::config::ResolvedServerProxyConfig::Xhttp(_) => true,
        crate::config::ResolvedServerProxyConfig::Tls {
            tls_targets,
            default_tls_target,
            shadowtls_targets,
            reality_targets,
            ..
        } => {
            tls_targets
                .values()
                .any(|t| contains_resolved_server(&t.protocol))
                || default_tls_target
                    .as_ref()
                    .is_some_and(|t| contains_resolved_server(&t.protocol))
                || shadowtls_targets
                    .values()
                    .any(|t| contains_resolved_server(&t.protocol))
                || reality_targets
                    .values()
                    .any(|t| contains_resolved_server(&t.protocol))
        }
        crate::config::ResolvedServerProxyConfig::Websocket { targets } => targets
            .iter()
            .any(|t| contains_resolved_server(&t.protocol)),
        _ => false,
    }
}

pub(crate) fn contains_server(protocol: &ServerProxyConfig) -> bool {
    match protocol {
        ServerProxyConfig::SudokuMask(config) => contains_server(&config.protocol),
        ServerProxyConfig::Xhttp(_) => true,
        ServerProxyConfig::Tls {
            tls_targets,
            default_tls_target,
            shadowtls_targets,
            reality_targets,
            ..
        } => {
            tls_targets.values().any(|t| contains_server(&t.protocol))
                || default_tls_target
                    .as_ref()
                    .is_some_and(|t| contains_server(&t.protocol))
                || shadowtls_targets
                    .values()
                    .any(|t| contains_server(&t.protocol))
                || reality_targets
                    .values()
                    .any(|t| contains_server(&t.protocol))
        }
        ServerProxyConfig::Websocket { targets } => {
            targets.iter().any(|t| contains_server(&t.protocol))
        }
        _ => false,
    }
}

pub(crate) fn validate_server_transport(
    protocol: &ServerProxyConfig,
    transport: &super::Transport,
) -> io::Result<()> {
    crate::sudoku_mask::validate_server(protocol, transport)?;
    match protocol {
        ServerProxyConfig::SudokuMask(config) => {
            validate_server_transport(&config.protocol, transport)?
        }
        ServerProxyConfig::Xhttp(config) => {
            let quic = *transport == super::Transport::Quic;
            if (quic && !matches!(config.http_version, XhttpVersion::Auto | XhttpVersion::H3))
                || (!quic && config.http_version == XhttpVersion::H3)
            {
                return Err(invalid(
                    "XHTTP HTTP version does not match listener transport",
                ));
            }
        }
        ServerProxyConfig::Tls {
            tls_targets,
            default_tls_target,
            shadowtls_targets,
            reality_targets,
            ..
        } => {
            if *transport == super::Transport::Quic && contains_server(protocol) {
                return Err(invalid("QUIC XHTTP must be a top-level protocol"));
            }
            for target in tls_targets.values().chain(default_tls_target.as_deref()) {
                if let ServerProxyConfig::Xhttp(config) = &target.protocol {
                    config.tls_alpn(&target.alpn_protocols)?;
                }
                validate_server_transport(&target.protocol, transport)?;
            }
            for target in shadowtls_targets.values() {
                if contains_server(&target.protocol) {
                    return Err(invalid("ShadowTLS cannot wrap XHTTP"));
                }
                validate_server_transport(&target.protocol, transport)?;
            }
            for target in reality_targets.values() {
                if let ServerProxyConfig::Xhttp(config) = &target.protocol
                    && !matches!(config.http_version, XhttpVersion::Auto | XhttpVersion::H2)
                {
                    return Err(invalid("REALITY XHTTP requires H2"));
                }
                validate_server_transport(&target.protocol, transport)?;
            }
        }
        ServerProxyConfig::Websocket { targets } => {
            if contains_server(protocol) {
                return Err(invalid("WebSocket cannot wrap XHTTP"));
            }
            for target in targets.iter() {
                validate_server_transport(&target.protocol, transport)?;
            }
        }
        _ => {}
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
            serde_json::json!({"type": "tls", "default_target": {"cert": "unused", "key": "unused", "alpn_protocols": ["h2"], "protocol": xhttp}}),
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

    fn client(fields: serde_json::Value) -> io::Result<ResolvedXhttpClientConfig> {
        let mut value = serde_json::json!({"protocol": {"type": "socks"}});
        value
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let config: ResolvedXhttpClientConfig =
            crate::config::test_support::from_json(value).map_err(io::Error::other)?;
        config.validate().map(|()| config)
    }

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
