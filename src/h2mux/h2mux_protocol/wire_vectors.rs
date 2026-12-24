use super::*;
async fn check(mut input: &[u8], expected: Option<&NetLocation>) {
    let mut stream = input;
    assert_eq!(decode_socks_address(&mut input).ok().as_ref(), expected);
    assert_eq!(
        decode_socks_address_async(&mut stream).await.ok().as_ref(),
        expected
    );
    if expected.is_some() {
        assert_eq!(input, b"*");
        assert_eq!(stream, b"*");
    }
}
#[tokio::test]
async fn socks_addresses() {
    for (target, mut wire) in crate::wire_vectors::addresses([1, 3, 4]) {
        let mut out = BytesMut::new();
        encode_socks_address(&mut out, &target).unwrap();
        assert_eq!(&out[..], wire);
        for end in 0..wire.len() {
            check(&wire[..end], None).await;
        }
        wire.push(42);
        check(&wire, Some(&target)).await;
    }
    check(&[9, 0, 0, 53], None).await;
    // sing preserves raw domain bytes, while both h2mux readers replace invalid UTF-8.
    check(
        &[3, 1, 255, 0, 53, 42],
        Some(&NetLocation::new(Address::Hostname("�".into()), 53)),
    )
    .await;
}
