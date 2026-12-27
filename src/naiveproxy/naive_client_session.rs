use std::io;

use http::{Method, Request, Version};
use log::debug;
use rand::RngExt;

use crate::address::NetLocation;
use crate::async_stream::AsyncStream;
use crate::http2::stream::H2MultiStream;

use super::naive_padding_stream::{
    NaivePaddingStream, PaddingDirection, PaddingType, generate_padding_header,
};

pub(super) fn request(
    target: &NetLocation,
    auth_header: &str,
    padding_enabled: bool,
) -> io::Result<Request<()>> {
    let authority = target.authority();
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(&authority)
        .version(Version::HTTP_2)
        .header("proxy-authorization", auth_header);
    if padding_enabled {
        let padding_len = rand::rng().random_range(16..=32);
        request = request.header("padding", generate_padding_header(padding_len));
        request = request.header("padding-type-request", "1, 0");
    }
    request
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

pub(super) fn wrap_stream(
    response: http::response::Parts,
    stream: H2MultiStream,
    target: &NetLocation,
    padding_enabled: bool,
) -> io::Result<Box<dyn AsyncStream>> {
    debug!(
        "NaiveClientSession: CONNECT response: status={}, headers={:?}",
        response.status, response.headers
    );
    if response.status != http::StatusCode::OK {
        return Err(io::Error::other(format!(
            "CONNECT failed with status: {}",
            response.status
        )));
    }

    let padding_type = if padding_enabled {
        if let Some(reply) = response.headers.get("padding-type-reply") {
            let reply_str = reply.to_str().unwrap_or("1");
            reply_str
                .trim()
                .parse::<u8>()
                .ok()
                .and_then(PaddingType::from_u8)
                .unwrap_or(PaddingType::Variant1)
        } else if response.headers.contains_key("padding") {
            PaddingType::Variant1
        } else {
            PaddingType::None
        }
    } else {
        PaddingType::None
    };
    let stream: Box<dyn AsyncStream> = if padding_type != PaddingType::None {
        Box::new(NaivePaddingStream::new(
            stream,
            PaddingDirection::Client,
            padding_type,
        ))
    } else {
        Box::new(stream)
    };
    debug!("NaiveClientSession: opened stream to {}", target);
    Ok(stream)
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    use crate::http2::client::H2ClientSession;
    use crate::http2::transport::tests::{cases, peer};
    use shoes_test_support::HANG_LIMIT;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn established_stream_preserves_transport_causes() {
        tokio::time::timeout(HANG_LIMIT, async {
            for (make_error, local) in cases() {
                let (client, fault, mut sends, driver) = peer(make_error);
                let session = H2ClientSession::new(Box::new(client), None, 100)
                    .await
                    .unwrap();
                let target = NetLocation::from_str("example.com:80", None).unwrap();
                let (response, stream) = session
                    .reserve()
                    .open(request(&target, "Basic test", false).unwrap())
                    .await
                    .unwrap();
                let mut stream = wrap_stream(response, stream, &target, false).unwrap();
                let _send = sends.recv().await.unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), b'x');
                fault.inject();
                let error = stream.read_u8().await.unwrap_err();
                assert_eq!(
                    crate::clash_api::probes::local_failure(&error),
                    local,
                    "{error:?}"
                );
                drop(stream);
                drop(session);
                driver.abort();
                let _ = driver.await;
            }
        })
        .await
        .unwrap();
    }
}
