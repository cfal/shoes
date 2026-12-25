use super::*;

// mihomo 94b13aed TUIC v5 Authenticate carries a UUID and 32 exporter bytes.
// Stream parsing is independent of the connection-specific exporter check.
#[tokio::test]
async fn uni_commands() {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let (server, client) = crate::quic_endpoint::test_endpoints();
        let (sender, receiver) = tokio::join!(
            client
                .connect(server.local_addr().unwrap(), "localhost")
                .unwrap(),
            async { server.accept().await.unwrap().await.unwrap() }
        );
        let sender = sender.unwrap();
        let mut auth = vec![5, 0];
        auth.extend(0u8..48);
        for wire in [auth.as_slice(), &[5, 3, 1, 2]] {
            for end in 0..=wire.len() {
                let input = &wire[..end];
                assert_eq!(
                    command_len(input).unwrap(),
                    (end >= 2).then_some(wire.len())
                );
                let result = read(&sender, &receiver, input).await;
                if end < wire.len() {
                    assert!(result.is_err(), "accepted prefix of {end} bytes");
                    continue;
                }
                match result.unwrap().unwrap() {
                    UniCommand::Authenticate(data) => {
                        assert_eq!(wire[1], 0);
                        assert_eq!(&data[..], &wire[2..]);
                    }
                    UniCommand::Data(bytes) => {
                        assert_eq!(wire[1], 3);
                        assert_eq!(&bytes[..], wire);
                    }
                }
            }
            for (offset, bad) in [(0, 4), (1, 9)] {
                let mut invalid = wire.to_vec();
                invalid[offset] = bad;
                assert!(command_len(&invalid).is_err());
                assert!(read(&sender, &receiver, &invalid).await.is_err());
            }
            // Shoes reads the command's declared bytes and ignores any suffix on this stream.
            let extra = [wire, b"*"].concat();
            match read(&sender, &receiver, &extra).await.unwrap().unwrap() {
                UniCommand::Authenticate(data) => assert_eq!(&data[..], &wire[2..]),
                UniCommand::Data(bytes) => assert_eq!(&bytes[..], wire),
            }
        }
    })
    .await
    .unwrap();
}

async fn read(
    sender: &quinn::Connection,
    receiver: &quinn::Connection,
    input: &[u8],
) -> io::Result<Option<UniCommand>> {
    let mut stream = sender.open_uni().await.unwrap();
    stream.write_all(input).await.unwrap();
    stream.finish().unwrap();
    read_uni_stream(receiver.accept_uni().await.unwrap()).await
}
