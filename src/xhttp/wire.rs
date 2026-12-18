use std::io;

use base64::Engine;
use http::{HeaderMap, Method, Request, StatusCode};
use subtle::ConstantTimeEq;

use super::padding;
use crate::config::xhttp::{
    ResolvedXhttpClientConfig, ResolvedXhttpServerConfig, XhttpDataPlacement, XhttpMode,
    XhttpPaddingPlacement, XhttpPlacement,
};

const PATH_ESCAPE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'/')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b',')
    .remove(b':')
    .remove(b';')
    .remove(b'=')
    .remove(b'@');

#[derive(Clone, Debug)]
pub struct Path {
    pub base: String,
    query: String,
}

impl Path {
    /// A server's path. The base ends with `/`, which a session ID follows.
    pub fn new(value: &str) -> io::Result<Self> {
        Self::parse(value, true)
    }

    /// A client's path. As in Xray, the base ends with `/` only when the
    /// session ID or the sequence number follows it.
    pub fn client(config: &ResolvedXhttpClientConfig) -> io::Result<Self> {
        Self::parse(&config.path, config.ids_in_path())
    }

    fn parse(value: &str, trailing_slash: bool) -> io::Result<Self> {
        let (path, query) = value.split_once('?').unwrap_or((value, ""));
        let mut base = path.to_owned();
        if !base.starts_with('/') {
            base.insert(0, '/');
        }
        if trailing_slash && !base.ends_with('/') {
            base.push('/');
        }
        let path = Self {
            base,
            query: query.into(),
        };
        let _: http::uri::PathAndQuery =
            path.request("", None).parse().map_err(io::Error::other)?;
        Ok(path)
    }

    pub fn request(&self, session: &str, sequence: Option<u64>) -> String {
        let mut path = self.segments(session, sequence);
        if !self.query.is_empty() {
            path.push('?');
            path.push_str(&self.query);
        }
        path
    }

    /// The base, then a nonempty session ID and the sequence number, each as one segment.
    fn segments(&self, session: &str, sequence: Option<u64>) -> String {
        let mut path = percent_encoding::utf8_percent_encode(&self.base, PATH_ESCAPE).to_string();
        let sequence = sequence.map(|sequence| sequence.to_string());
        for segment in [Some(session), sequence.as_deref()]
            .into_iter()
            .flatten()
            .filter(|segment| !segment.is_empty())
        {
            if !path.ends_with('/') {
                path.push('/');
            }
            path.push_str(segment);
        }
        path
    }

    /// The configured query with `items` set, re-encoded with sorted keys as
    /// Go's `url.Values` encodes it; unchanged when there are none.
    fn query(&self, items: &[(&str, String)]) -> String {
        if items.is_empty() {
            return self.query.clone();
        }
        let mut pairs: Vec<(String, String)> = url::form_urlencoded::parse(self.query.as_bytes())
            .into_owned()
            .filter(|(key, _)| items.iter().all(|(item, _)| item != key))
            .collect();
        pairs.extend(
            items
                .iter()
                .map(|(key, value)| ((*key).to_owned(), value.clone())),
        );
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        encode_query(pairs)
    }
}

fn encode_query<K: AsRef<str>, V: AsRef<str>>(pairs: impl IntoIterator<Item = (K, V)>) -> String {
    // Go's url.QueryEscape and form encoding disagree on these two characters.
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
        .replace('*', "%2A")
        .replace("%7E", "~")
}

pub fn sample(range: (u32, u32)) -> u32 {
    rand::random_range(range.0..=range.1)
}

// Xray's RandBetween excludes the upper endpoint of nonconstant ranges.
fn sample_layout((min, max): (u32, u32)) -> u32 {
    if min == max {
        min
    } else {
        rand::random_range(min..max)
    }
}

/// A new session ID: from `session_id_table` when one is set, a UUID otherwise.
pub fn session_id(config: &ResolvedXhttpClientConfig) -> io::Result<String> {
    let Some(table) = config.session_id_table() else {
        return Ok(crate::uuid_util::generate_uuid());
    };
    let table = table.as_bytes();
    let length = sample_layout(config.session_id_length.bounds((0, 0), false)?) as usize;
    Ok((0..length)
        .map(|_| table[rand::random_range(0..table.len())] as char)
        .collect())
}

pub fn request(
    config: &ResolvedXhttpClientConfig,
    path: &Path,
    authority: &str,
    secure: bool,
    session: &str,
    sequence: Option<u64>,
    upload: bool,
) -> io::Result<Request<()>> {
    let scheme = if secure { "https" } else { "http" };
    let mut headers = Vec::new();
    let mut cookies = Vec::new();
    let mut query = Vec::new();
    let bounds = config.x_padding_bytes.bounds((100, 1000), false)?;
    let base = percent_encoding::utf8_percent_encode(&path.base, PATH_ESCAPE);
    if config.x_padding_obfs_mode {
        let padding = padding::generate(
            config.x_padding_method,
            sample_layout(bounds).max(1) as usize,
        );
        match config.x_padding_placement {
            XhttpPaddingPlacement::QueryInHeader => headers.push((
                config.padding_header(),
                format!(
                    "{scheme}://{authority}{base}?{}",
                    encode_query([(config.padding_key(), padding)])
                ),
            )),
            XhttpPaddingPlacement::Header => headers.push((config.padding_header(), padding)),
            XhttpPaddingPlacement::Query => query.push((config.padding_key(), padding)),
            XhttpPaddingPlacement::Cookie => cookies.push((config.padding_key(), padding)),
        }
    } else {
        headers.push((
            "referer",
            format!(
                "{scheme}://{authority}{base}?x_padding={}",
                "X".repeat(sample(bounds).max(1) as usize)
            ),
        ));
    }
    for (placement, key, value) in [
        (
            config.session_id_placement,
            config.session_id_key(),
            Some(session)
                .filter(|session| !session.is_empty())
                .map(str::to_owned),
        ),
        (
            config.seq_placement,
            config.seq_key(),
            sequence.map(|sequence| sequence.to_string()),
        ),
    ] {
        let Some(value) = value else { continue };
        match placement {
            XhttpPlacement::Path => {}
            XhttpPlacement::Query => query.push((key, value)),
            XhttpPlacement::Header => headers.push((key, value)),
            XhttpPlacement::Cookie => cookies.push((key, value)),
        }
    }
    let path_session = match config.session_id_placement {
        XhttpPlacement::Path => session,
        _ => "",
    };
    let path_sequence = sequence.filter(|_| config.seq_placement == XhttpPlacement::Path);
    let mut uri = format!(
        "{scheme}://{authority}{}",
        path.segments(path_session, path_sequence)
    );
    let query = path.query(&query);
    if !query.is_empty() {
        uri.push('?');
        uri.push_str(&query);
    }
    let mut request = Request::builder()
        .method(if upload {
            config.uplink_method()?
        } else {
            Method::GET
        })
        .uri(uri);
    for (name, value) in &config.headers {
        request = request.header(name, value.as_bytes());
    }
    for (name, value) in headers {
        request = request.header(name, value);
    }
    if !cookies.is_empty() {
        request = request.header(http::header::COOKIE, cookie_header(&cookies));
    }
    let mut request = request.body(()).map_err(io::Error::other)?;
    if upload && sequence.is_none() && !config.no_grpc_header {
        request.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/grpc"),
        );
    }
    Ok(request)
}

fn cookie_header(cookies: &[(&str, String)]) -> String {
    cookies
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Puts a packet in `<key>-<n>` headers or `<key>_<n>` cookies, as Xray's
/// `uplink_data_placement` does, in unpadded URL-safe base64 chunks of
/// `uplink_chunk_size` characters. Data cookies come before the others.
pub fn inline_payload(
    config: &ResolvedXhttpClientConfig,
    headers: &mut HeaderMap,
    payload: &[u8],
) -> io::Result<()> {
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
    let bounds = config.uplink_chunk_bounds()?;
    let key = config.uplink_data_key();
    let mut rest = encoded.as_str();
    let mut chunks = Vec::new();
    while !rest.is_empty() {
        let (chunk, tail) = rest.split_at((sample_layout(bounds) as usize).min(rest.len()));
        chunks.push(chunk);
        rest = tail;
    }
    if config.uplink_data_placement == XhttpDataPlacement::Cookie {
        let mut cookies: Vec<_> = chunks
            .iter()
            .enumerate()
            .map(|(i, chunk)| format!("{key}_{i}={chunk}"))
            .collect();
        if let Some(existing) = headers.get(http::header::COOKIE) {
            cookies.push(existing.to_str().map_err(io::Error::other)?.to_owned());
        }
        headers
            .try_insert(
                http::header::COOKIE,
                cookies.join("; ").parse().map_err(io::Error::other)?,
            )
            .map_err(io::Error::other)?;
    } else {
        for (i, chunk) in chunks.into_iter().enumerate() {
            headers
                .try_insert(
                    http::HeaderName::try_from(format!("{key}-{i}")).map_err(io::Error::other)?,
                    chunk.parse().map_err(io::Error::other)?,
                )
                .map_err(io::Error::other)?;
        }
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub enum Kind {
    Options,
    One,
    Download(String),
    Upload(String),
    Packet(String, u64),
}

pub fn has_matching_headers(config: &ResolvedXhttpServerConfig, headers: &HeaderMap) -> bool {
    config.matching_headers.iter().all(|(name, accepted)| {
        let mut values = headers.get_all(name.as_str()).iter();
        let Some(value) = values.next() else {
            return false;
        };
        if values.next().is_some() {
            return false;
        }
        accepted
            .iter()
            .any(|candidate| bool::from(value.as_bytes().ct_eq(candidate.as_bytes())))
    })
}

fn query_padding(query: &str) -> Option<String> {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == "x_padding")
        .map(|(_, value)| value.into_owned())
}

pub fn classify(
    config: &ResolvedXhttpServerConfig,
    path: &Path,
    request: &Request<()>,
) -> Result<Kind, StatusCode> {
    if let Some(host) = config.host.as_ref().filter(|host| !host.is_empty()) {
        let actual = request
            .uri()
            .authority()
            .map(|a| a.as_str())
            .or_else(|| request.headers().get("host").and_then(|v| v.to_str().ok()))
            .unwrap_or("");
        let actual: http::uri::Authority = actual.parse().map_err(|_| StatusCode::NOT_FOUND)?;
        let host: http::uri::Authority = host.parse().map_err(|_| StatusCode::NOT_FOUND)?;
        if !actual.host().eq_ignore_ascii_case(host.host()) {
            return Err(StatusCode::NOT_FOUND);
        }
    }
    let decoded_path = percent_encoding::percent_decode_str(request.uri().path())
        .decode_utf8()
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let suffix = decoded_path
        .strip_prefix(&path.base)
        .ok_or(StatusCode::NOT_FOUND)?;
    if request
        .headers()
        .iter()
        .map(|(k, v)| k.as_str().len() + v.len() + 4)
        .sum::<usize>()
        > config.header_limit()
    {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    if request.method() == Method::OPTIONS {
        return Ok(Kind::Options);
    }
    let padding = match request.headers().get("referer").filter(|v| !v.is_empty()) {
        Some(referer) => referer
            .to_str()
            .ok()
            .and_then(|v| url::Url::parse("http://localhost/").ok()?.join(v).ok())
            .and_then(|u| query_padding(u.query().unwrap_or(""))),
        None => query_padding(request.uri().query().unwrap_or("")),
    }
    .ok_or(StatusCode::BAD_REQUEST)?;
    let (min, max) = config
        .x_padding_bytes
        .bounds((100, 1000), false)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if padding.is_empty() || padding.len() < min as usize || padding.len() > max as usize {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut segments = suffix.split('/');
    let session = segments.next().unwrap_or("");
    let sequence = segments.next().unwrap_or("");
    if session.len() > 256
        || session
            .bytes()
            .any(|c| !c.is_ascii_alphanumeric() && c != b'-' && c != b'_')
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mode = config.mode;
    let auto = mode == XhttpMode::Auto;
    if session.is_empty() {
        if request.method() != Method::POST
            || !(auto || matches!(mode, XhttpMode::StreamOne | XhttpMode::StreamUp))
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        return Ok(Kind::One);
    }
    if !sequence.is_empty() {
        if !(auto || mode == XhttpMode::PacketUp) {
            return Err(StatusCode::BAD_REQUEST);
        }
        if !matches!(*request.method(), Method::POST | Method::GET) {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        if !sequence.bytes().all(|c| c.is_ascii_digit()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        return Ok(Kind::Packet(
            session.into(),
            sequence.parse().map_err(|_| StatusCode::BAD_REQUEST)?,
        ));
    }
    if request.method() == Method::GET && mode != XhttpMode::StreamOne {
        return Ok(Kind::Download(session.into()));
    }
    if request.method() == Method::POST && (auto || mode == XhttpMode::StreamUp) {
        return Ok(Kind::Upload(session.into()));
    }
    Err(StatusCode::BAD_REQUEST)
}

pub fn header_payload(headers: &HeaderMap) -> io::Result<Vec<u8>> {
    let mut header_data = String::new();
    for i in 0..headers.len() {
        let Some(value) = headers.get(format!("x-data-{i}")) else {
            break;
        };
        let value = value.to_str().map_err(io::Error::other)?;
        if value.is_empty() {
            break;
        }
        header_data.push_str(value);
    }
    let cookies: Vec<_> = headers
        .get_all("cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|v| v.trim().split_once('='))
        .collect();
    let mut cookie_data = String::new();
    for i in 0..cookies.len() {
        let name = format!("X-Data_{i}");
        let Some((_, value)) = cookies.iter().find(|(key, _)| *key == name) else {
            break;
        };
        cookie_data.push_str(value.trim_matches('"'));
    }
    let mut decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header_data)
        .map_err(io::Error::other)?;
    decoded.extend(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(cookie_data)
            .map_err(io::Error::other)?,
    );
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_uses_decoded_paths() {
        let config: ResolvedXhttpServerConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "path": "/t", "host": "front.test", "protocol": {"type": "socks"}
            }))
            .unwrap();
        let path = Path::new(&config.path).unwrap();
        for (uri, matched) in [
            ("/wrong", false),
            ("/t", false),
            ("/tother/", false),
            ("/t/%FF", false),
            ("/t/", true),
            ("/t/session", true),
            ("/%74/session", true),
            ("/t/?next=/wrong", true),
        ] {
            let request = Request::builder()
                .method("OPTIONS")
                .uri(format!("http://front.test{uri}"))
                .body(())
                .unwrap();
            assert_eq!(classify(&config, &path, &request).is_ok(), matched);
        }
        for (uri, status) in [
            ("http://front.test/t/session", StatusCode::BAD_REQUEST),
            ("http://wrong.test/t/session", StatusCode::NOT_FOUND),
        ] {
            let request = Request::get(uri).body(()).unwrap();
            assert_eq!(classify(&config, &path, &request), Err(status));
        }
    }

    #[test]
    fn configured_header_preserves_utf8_octets() {
        let value = "caf\u{e9}";
        let client: ResolvedXhttpClientConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "headers": {"X-Token": value}, "protocol": {"type": "socks"}
            }))
            .unwrap();
        let server: ResolvedXhttpServerConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "matching_headers": {"X-Token": value}, "protocol": {"type": "socks"}
            }))
            .unwrap();
        client.validate().unwrap();
        server.validate().unwrap();
        let request = request(
            &client,
            &Path::new("/").unwrap(),
            "front.test",
            true,
            "id",
            None,
            false,
        )
        .unwrap();
        assert_eq!(request.headers()["x-token"].as_bytes(), value.as_bytes());
        assert!(has_matching_headers(&server, request.headers()));
    }

    #[test]
    fn matching_headers_require_one_exact_value_per_name() {
        let mut config: ResolvedXhttpServerConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "protocol": {"type": "socks"}
            }))
            .unwrap();
        assert!(has_matching_headers(&config, &HeaderMap::new()));
        config
            .matching_headers
            .insert("X-Token".into(), "Secret".into());
        config.matching_headers.insert("X-Empty".into(), "".into());
        config.validate().unwrap();

        let mut headers = HeaderMap::new();
        headers.insert("x-token", "Secret".parse().unwrap());
        assert!(!has_matching_headers(&config, &headers));
        headers.insert("x-empty", "".parse().unwrap());
        headers.insert("x-extra", "allowed".parse().unwrap());
        assert!(has_matching_headers(&config, &headers));
        for values in [
            vec![],
            vec![""],
            vec!["secret"],
            vec!["Secret "],
            vec!["Secret, Secret"],
            vec!["Secret", "Secret"],
            vec!["Secret", "wrong"],
            vec!["wrong", "Secret"],
        ] {
            headers.remove("x-token");
            for value in values {
                headers.append("x-token", value.parse().unwrap());
            }
            assert!(!has_matching_headers(&config, &headers));
        }
    }

    #[test]
    fn matching_headers_accept_one_of_the_configured_values() {
        let config: ResolvedXhttpServerConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "matching_headers": {"X-Token": ["old", "new"]}, "protocol": {"type": "socks"}
            }))
            .unwrap();
        config.validate().unwrap();
        for (values, matched) in [
            (vec!["old"], true),
            (vec!["new"], true),
            (vec![], false),
            (vec!["other"], false),
            (vec!["old, new"], false),
            (vec!["old", "new"], false),
            (vec!["new", "new"], false),
        ] {
            let mut headers = HeaderMap::new();
            for value in &values {
                headers.append("x-token", value.parse().unwrap());
            }
            assert_eq!(
                has_matching_headers(&config, &headers),
                matched,
                "{values:?}"
            );
        }
    }

    #[test]
    fn padding_acceptance_range_does_not_override_request_header_limit() {
        let mut server: ResolvedXhttpServerConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "host": "front.test", "path": "/upload", "x_padding_bytes": "100-20000",
                "protocol": {"type": "socks"}
            }))
            .unwrap();
        server.validate().unwrap();
        let path = Path::new(&server.path).unwrap();
        for padding in [100, 20000] {
            let client: ResolvedXhttpClientConfig =
                crate::config::test_support::from_json(serde_json::json!({
                    "x_padding_bytes": padding, "protocol": {"type": "socks"}
                }))
                .unwrap();
            let request = request(&client, &path, "front.test", true, "id", None, false).unwrap();
            server.server_max_header_bytes = 0;
            assert_eq!(
                classify(&server, &path, &request),
                if padding == 100 {
                    Ok(Kind::Download("id".into()))
                } else {
                    Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
                }
            );
            server.server_max_header_bytes = 32768;
            assert_eq!(
                classify(&server, &path, &request),
                Ok(Kind::Download("id".into()))
            );
        }
    }

    #[test]
    fn default_wire_classification_and_rejections() {
        let config: ResolvedXhttpServerConfig = crate::config::test_support::from_json(serde_json::json!({"path":"/a%2Fb?q=x", "host":"front.test", "protocol":{"type":"socks"}})).unwrap();
        let path = Path::new(&config.path).unwrap();
        let make = |method: &str, suffix: &str, padding: usize| {
            Request::builder()
                .method(method)
                .uri(format!("http://FRONT.test:8443/a%252Fb/{suffix}"))
                .header(
                    "referer",
                    format!("https://front.test/?x_padding={}", "X".repeat(padding)),
                )
                .body(())
                .unwrap()
        };
        for (method, suffix, expected) in [
            ("GET", "id", Kind::Download("id".into())),
            ("POST", "id", Kind::Upload("id".into())),
            ("POST", "", Kind::One),
            ("POST", "id/0/ignored", Kind::Packet("id".into(), 0)),
            ("GET", "id/1", Kind::Packet("id".into(), 1)),
        ] {
            assert_eq!(
                classify(&config, &path, &make(method, suffix, 100)),
                Ok(expected)
            );
        }
        for size in [0, 99, 1001] {
            assert_eq!(
                classify(&config, &path, &make("GET", "id", size)),
                Err(StatusCode::BAD_REQUEST)
            );
        }
        for seq in ["-1", "18446744073709551616", "abc"] {
            assert_eq!(
                classify(&config, &path, &make("POST", &format!("id/{seq}"), 100)),
                Err(StatusCode::BAD_REQUEST)
            );
        }
        let mut request = make("GET", "id", 100);
        *request.uri_mut() = "/a%252Fb/id?x_padding=short".parse().unwrap();
        request
            .headers_mut()
            .insert("host", "front.test:443".parse().unwrap());
        assert!(classify(&config, &path, &request).is_ok());
        request.headers_mut().remove("referer");
        assert_eq!(
            classify(&config, &path, &request),
            Err(StatusCode::BAD_REQUEST)
        );
        *request.method_mut() = Method::OPTIONS;
        assert_eq!(classify(&config, &path, &request), Ok(Kind::Options));
        request
            .headers_mut()
            .insert("host", "wrong.test".parse().unwrap());
        assert_eq!(
            classify(&config, &path, &request),
            Err(StatusCode::NOT_FOUND)
        );
    }
    #[test]
    fn path_query_and_escaping_preserved() {
        assert_eq!(
            Path::new("a%2Fb?q=a%2Bb")
                .unwrap()
                .request("session", Some(12)),
            "/a%252Fb/session/12?q=a%2Bb"
        );
    }
    #[test]
    fn referer_padding_replaces_query_and_accepts_relative_references() {
        let client: ResolvedXhttpClientConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "path": "/t?q=a%2Bb&x_padding=short",
                "x_padding_bytes": 100,
                "protocol": {"type": "socks"}
            }))
            .unwrap();
        let server: ResolvedXhttpServerConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "path": client.path,
                "protocol": {"type": "socks"}
            }))
            .unwrap();
        let path = Path::new(&client.path).unwrap();
        let mut request = request(&client, &path, "front.test", true, "id", None, false).unwrap();
        assert_eq!(request.uri().query(), Some("q=a%2Bb&x_padding=short"));
        assert_eq!(
            request.headers()["referer"],
            format!("https://front.test/t/?x_padding={}", "X".repeat(100))
        );
        for referer in [
            format!("/t/?x_padding={}", "X".repeat(100)),
            format!("?x_padding={}", "X".repeat(100)),
        ] {
            request
                .headers_mut()
                .insert("referer", referer.parse().unwrap());
            assert_eq!(
                classify(&server, &path, &request),
                Ok(Kind::Download("id".into()))
            );
        }
    }

    #[test]
    fn streaming_content_type_overrides_custom_header_unless_disabled() {
        let mut config: ResolvedXhttpClientConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "headers":{"Content-Type":"application/octet-stream"},
                "protocol":{"type":"socks"}
            }))
            .unwrap();
        let path = Path::new("").unwrap();
        for disabled in [false, true] {
            config.no_grpc_header = disabled;
            let request =
                request(&config, &path, "localhost", true, "session", None, true).unwrap();
            assert_eq!(request.headers().get_all("content-type").iter().count(), 1);
            assert_eq!(
                request.headers()["content-type"],
                if disabled {
                    "application/octet-stream"
                } else {
                    "application/grpc"
                }
            );
        }
    }
    #[test]
    fn default_payload_concatenates_header_and_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert("x-data-0", "YWJj".parse().unwrap());
        headers.insert("cookie", "X-Data_0=ZGVm".parse().unwrap());
        assert_eq!(header_payload(&headers).unwrap(), b"abcdef");
        headers.insert("x-data-0", "**".parse().unwrap());
        assert!(header_payload(&headers).is_err());
    }

    fn layout(fields: serde_json::Value) -> (ResolvedXhttpClientConfig, Path) {
        let mut value = serde_json::json!({"protocol": {"type": "socks"}});
        value
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let config: ResolvedXhttpClientConfig =
            crate::config::test_support::from_json(value).unwrap();
        config.validate().unwrap();
        let path = Path::client(&config).unwrap();
        (config, path)
    }

    fn uri(request: &Request<()>) -> String {
        request.uri().path_and_query().unwrap().to_string()
    }

    #[test]
    fn xray_share_link_layout() {
        let (config, path) = layout(serde_json::json!({
            "path": "/cdn-bridge", "mode": "packet-up", "x_padding_bytes": "100-500",
            "x_padding_obfs_mode": true, "x_padding_key": "_dc", "x_padding_header": "Referer",
            "x_padding_method": "tokenish", "uplink_http_method": "GET",
            "session_id_placement": "query", "session_id_key": "sid",
            "seq_placement": "query", "seq_key": "page",
        }));
        let packet = request(&config, &path, "front.test", true, "abc", Some(7), true).unwrap();
        assert_eq!(packet.method(), Method::GET);
        assert_eq!(uri(&packet), "/cdn-bridge?page=7&sid=abc");
        let download = request(&config, &path, "front.test", true, "abc", None, false).unwrap();
        assert_eq!(download.method(), Method::GET);
        assert_eq!(uri(&download), "/cdn-bridge?sid=abc");
        for request in [packet, download] {
            let referer = request.headers()["referer"].to_str().unwrap();
            let padding = referer
                .strip_prefix("https://front.test/cdn-bridge?_dc=")
                .unwrap();
            assert!(
                padding.bytes().all(|b| b.is_ascii_alphanumeric()),
                "{referer}"
            );
            // Tokenish padding is measured in Huffman-coded bytes, within two of the range.
            let len = super::padding::huffman_len(padding);
            assert!((98..=502).contains(&len), "{len}: {referer}");
            assert_eq!(request.headers().len(), 1);
        }
    }

    #[test]
    fn ids_take_their_placements() {
        for (fields, packet, headers, cookie) in [
            (serde_json::json!({}), "/t/abc/3?q=1", vec![], None),
            (
                serde_json::json!({"seq_placement": "query"}),
                "/t/abc?q=1&x_seq=3",
                vec![],
                None,
            ),
            (
                serde_json::json!({"session_id_placement": "query", "session_id_key": "a"}),
                "/t/3?a=abc&q=1",
                vec![],
                None,
            ),
            (
                serde_json::json!({"session_id_placement": "header", "seq_placement": "cookie"}),
                "/t?q=1",
                vec![("x-session", "abc")],
                Some("x_seq=3"),
            ),
            (
                serde_json::json!({"session_id_placement": "cookie", "seq_placement": "header",
                    "seq_key": "X-N"}),
                "/t?q=1",
                vec![("x-n", "3")],
                Some("x_session=abc"),
            ),
        ] {
            let mut fields = fields;
            fields["path"] = "/t?q=1".into();
            let (config, path) = layout(fields.clone());
            let request =
                request(&config, &path, "front.test", true, "abc", Some(3), true).unwrap();
            assert_eq!(uri(&request), packet, "{fields}");
            assert_eq!(request.method(), Method::POST);
            for (name, value) in headers {
                assert_eq!(request.headers()[name], value, "{fields}");
            }
            assert_eq!(
                request.headers().get("cookie").map(|v| v.to_str().unwrap()),
                cookie,
                "{fields}"
            );
            let referer = request.headers()["referer"].to_str().unwrap().to_owned();
            assert!(
                referer.starts_with(&format!("https://front.test{}?x_padding=X", path.base)),
                "{referer}"
            );
        }
        // Stream-one sends no session ID anywhere.
        let (config, path) =
            layout(serde_json::json!({"path": "/t", "session_id_placement": "header"}));
        let one = request(&config, &path, "front.test", true, "", None, true).unwrap();
        assert_eq!(uri(&one), "/t/");
        assert!(one.headers().get("x-session").is_none());
        let (config, path) = layout(serde_json::json!({"path": "/t",
            "session_id_placement": "header", "seq_placement": "header"}));
        let one = request(&config, &path, "front.test", true, "", None, true).unwrap();
        assert_eq!(uri(&one), "/t");
        assert!(one.headers().get("x-session").is_none());
    }

    #[test]
    fn obfuscated_padding_takes_its_placement() {
        let padding = |fields: serde_json::Value| {
            let mut fields = fields;
            fields["x_padding_obfs_mode"] = true.into();
            fields["x_padding_bytes"] = 50.into();
            fields["session_id_placement"] = "cookie".into();
            let (config, path) = layout(fields);
            request(&config, &path, "front.test", false, "abc", None, false).unwrap()
        };
        let request = padding(serde_json::json!({}));
        assert_eq!(
            request.headers()["x-padding"],
            format!("http://front.test/?x_padding={}", "X".repeat(50))
        );
        assert!(request.headers().get("referer").is_none());
        let request = padding(serde_json::json!({"x_padding_placement": "header",
            "x_padding_header": "X-Trace"}));
        assert_eq!(request.headers()["x-trace"], "X".repeat(50));
        let request = padding(serde_json::json!({"x_padding_placement": "query",
            "x_padding_key": "pad"}));
        assert_eq!(uri(&request), format!("/?pad={}", "X".repeat(50)));
        let request = padding(serde_json::json!({"x_padding_placement": "cookie",
            "x_padding_key": "pad", "x_padding_method": "tokenish"}));
        let cookie = request.headers()["cookie"].to_str().unwrap();
        let (pad, session) = cookie.split_once("; ").unwrap();
        assert_eq!(session, "x_session=abc");
        let pad = pad.strip_prefix("pad=").unwrap();
        assert!(pad.bytes().all(|b| b.is_ascii_alphanumeric()), "{pad}");
        assert!(
            (48..=52).contains(&super::padding::huffman_len(pad)),
            "{pad}"
        );
    }

    #[test]
    fn inline_packets_decode_as_the_server_reads_them() {
        let payload: Vec<u8> = (0..1000u32).map(|i| (i * 7 % 256) as u8).collect();
        for (placement, key) in [("header", "X-Data"), ("cookie", "X-Data")] {
            let (config, path) = layout(serde_json::json!({
                "mode": "packet-up", "uplink_data_placement": placement,
                "uplink_data_key": key, "uplink_chunk_size": 64,
                "session_id_placement": "cookie",
            }));
            let mut request =
                request(&config, &path, "front.test", true, "abc", Some(0), true).unwrap();
            inline_payload(&config, request.headers_mut(), &payload).unwrap();
            assert_eq!(
                header_payload(request.headers()).unwrap(),
                payload,
                "{placement}"
            );
            let cookie = request.headers()["cookie"].to_str().unwrap();
            if placement == "cookie" {
                assert!(cookie.starts_with("X-Data_0="), "{cookie}");
                assert!(cookie.ends_with("; x_session=abc"), "{cookie}");
            } else {
                assert_eq!(cookie, "x_session=abc");
                assert_eq!(request.headers()["x-data-0"].len(), 64);
            }
        }
        let (config, path) = layout(serde_json::json!({
            "mode": "packet-up", "uplink_data_placement": "cookie",
        }));
        let mut request =
            request(&config, &path, "front.test", true, "abc", Some(0), true).unwrap();
        inline_payload(&config, request.headers_mut(), b"abc").unwrap();
        assert_eq!(request.headers()["cookie"], "x_data_0=YWJj");
    }

    #[test]
    fn query_keys_round_trip_and_ranges_follow_xray() {
        let (config, path) = layout(serde_json::json!({
            "path":"/t?t=~*&a=1&a=2", "mode":"packet-up",
            "session_id_table":"hex", "session_id_length":"8-9",
            "session_id_placement":"query", "session_id_key":"a",
            "seq_placement":"query", "seq_key":"p+q",
            "x_padding_obfs_mode":true, "x_padding_key":"test+key&more", "x_padding_bytes":"100-101",
            "uplink_http_method":"PUT","uplink_data_placement":"header","uplink_chunk_size":"64-65",
        }));
        let id = session_id(&config).unwrap();
        assert_eq!(id.len(), 8);
        let mut packet = request(&config, &path, "front.test", true, &id, Some(7), true).unwrap();
        assert_eq!(packet.method(), Method::PUT);
        assert_eq!(uri(&packet), format!("/t?a={id}&p%2Bq=7&t=~%2A"));
        assert_eq!(
            packet.headers()["x-padding"],
            format!("https://front.test/t?test%2Bkey%26more={}", "X".repeat(100))
        );
        inline_payload(&config, packet.headers_mut(), &[42; 480]).unwrap();
        for i in 0..10 {
            assert_eq!(packet.headers()[format!("x-data-{i}")].len(), 64);
        }
        assert!(!packet.headers().contains_key("content-length"));
        let download = request(&config, &path, "front.test", true, &id, None, false).unwrap();
        assert_eq!(download.method(), Method::GET);
        assert_eq!(uri(&download), format!("/t?a={id}&t=~%2A"));
    }

    #[test]
    fn too_many_inline_headers_returns_an_error() {
        let (config, _) = layout(serde_json::json!({
            "mode":"packet-up", "uplink_data_placement":"header", "uplink_chunk_size":64,
            "sc_max_each_post_bytes":2_000_000,
        }));
        assert!(inline_payload(&config, &mut HeaderMap::new(), &vec![0; 2_000_000]).is_err());
    }

    #[test]
    fn session_ids_come_from_the_table() {
        let (config, _) = layout(serde_json::json!({}));
        assert_eq!(session_id(&config).unwrap().len(), 36);
        let (config, _) = layout(serde_json::json!({
            "session_id_table": "hex", "session_id_length": "8-12",
        }));
        for _ in 0..50 {
            let id = session_id(&config).unwrap();
            assert!((8..12).contains(&id.len()), "{id}");
            assert!(id.bytes().all(|b| b"0123456789abcdef".contains(&b)), "{id}");
        }
    }
}
