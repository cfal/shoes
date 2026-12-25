use super::*;
use crate::stream_reader::StreamReader;
use crate::vless::vless_util::parse_addons_from_reader;

// sing-vmess 9b95ab8c9478 WriteRequest with FlowVision.
#[tokio::test]
async fn vision_flow() {
    let expected=b"\0\0\x11\x22\x33\x44\x55\x46\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x12\x0a\x10xtls-rprx-vision\x01\x01\xbb\x02\x0bexample.com";
    let target = NetLocation::from_str("example.com:443", None).unwrap();
    assert_eq!(
        encode_request_header(
            &expected[1..17],
            vision_flow_addon_data(),
            COMMAND_TCP,
            Some(&target)
        )
        .unwrap(),
        expected
    );
    for end in 18..36 {
        assert!(
            parse_addons_from_reader(&mut StreamReader::new(), &mut &expected[18..end], 18)
                .await
                .is_err()
        );
    }
    assert_eq!(
        parse_addons_from_reader(&mut StreamReader::new(), &mut &expected[18..], 18)
            .await
            .unwrap(),
        "xtls-rprx-vision"
    );
}

// sing-vmess 9b95ab8c9478 WriteRequest with command MUX, which leaves out its destination.
#[test]
fn mux_requests_end_after_the_command() {
    for (addon, expected) in [
        (
            &[][..],
            b"\0\0\x11\x22\x33\x44\x55\x46\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\0\x03".as_slice(),
        ),
        (
            vision_flow_addon_data(),
            b"\0\0\x11\x22\x33\x44\x55\x46\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x12\x0a\x10xtls-rprx-vision\x03"
                .as_slice(),
        ),
    ] {
        assert_eq!(
            encode_request_header(&expected[1..17], addon, COMMAND_MUX, None).unwrap(),
            expected
        );
    }
}

#[test]
fn user_ids_that_are_not_16_bytes_are_rejected() {
    for user_id in [&[0; 15][..], &[0; 17][..]] {
        assert_eq!(
            encode_request_header(user_id, &[], COMMAND_TCP, None)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
}
