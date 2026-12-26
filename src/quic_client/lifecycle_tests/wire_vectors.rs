use super::*;
use crate::{
    address::{NetLocation, ResolvedLocation},
    tuic::client as tuic,
    wire_vectors::DATAGRAMS,
};
use shoes_test_support::HANG_LIMIT;

// mihomo 94b13aed transport/tuic/v5/protocol.go writes the UUID and exporter consecutively.
#[tokio::test]
async fn tuic_commands() {
    tokio::time::timeout(HANG_LIMIT, async {
        let (server, dialer) = endpoints();
        let pool = Pool::default();
        let protocol = protocol();
        let (generation, peer) = tokio::join!(pool.get(dialer, &protocol, true), async {
            server.accept().await.unwrap().await.unwrap()
        });
        let generation = generation.unwrap();
        let uuid = [
            1, 35, 69, 103, 137, 171, 77, 239, 129, 35, 69, 103, 137, 171, 205, 239,
        ];
        let mut token = [0; 32];
        peer.export_keying_material(&mut token, &uuid, b"password")
            .unwrap();
        let auth = peer
            .accept_uni()
            .await
            .unwrap()
            .read_to_end(50)
            .await
            .unwrap();
        assert_eq!(auth, [&[5, 0][..], &uuid, &token].concat());
        for (name, packet, _) in DATAGRAMS {
            let target = ResolvedLocation::new(NetLocation::from_str(name, None).unwrap());
            let result = tuic::connect(generation.clone(), &target).await.unwrap();
            drop(result);
            let (_, mut recv) = peer.accept_bi().await.unwrap();
            let expected = [&[5, 1][..], &packet[10..packet.len() - 3]].concat();
            assert_eq!(recv.read_to_end(512).await.unwrap(), expected);
        }
        tuic::request_dissociate(generation.dissociate.clone().unwrap(), 258)
            .await
            .unwrap();
        assert_eq!(
            peer.accept_uni()
                .await
                .unwrap()
                .read_to_end(4)
                .await
                .unwrap(),
            [5, 3, 1, 2]
        );
        assert_eq!(&peer.read_datagram().await.unwrap()[..], &[5, 4]);
    })
    .await
    .unwrap();
}
