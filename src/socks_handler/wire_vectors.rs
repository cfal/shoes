use super::*;
async fn check(wire: &[u8], expected: Option<&NetLocation>) {
    let mut input = wire;
    assert_eq!(
        read_location_direct(&mut input).await.ok().as_ref(),
        expected
    );
    if expected.is_some() {
        assert_eq!(input, b"*");
    }
    let mut reader = StreamReader::new();
    assert_eq!(
        read_location(&mut &wire[..], &mut reader)
            .await
            .ok()
            .as_ref(),
        expected
    );
    if expected.is_some() {
        assert_eq!(reader.unparsed_data(), b"*");
    }
}
#[tokio::test]
async fn socks_addresses() {
    for (target, mut wire) in crate::wire_vectors::addresses([1, 3, 4]) {
        assert_eq!(write_location_to_vec(&target).unwrap(), wire);
        for end in 0..wire.len() {
            check(&wire[..end], None).await;
        }
        wire.push(42);
        check(&wire, Some(&target)).await;
    }
    check(&[9, 0, 0, 53], None).await;
    check(&[3, 1, 255, 0, 53], None).await;
}
