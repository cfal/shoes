use super::*;
use crate::{
    stream_reader::StreamReader,
    vless::vless_util::{parse_addons_from_reader, vision_flow_addon_data},
};

// sing-vmess 9b95ab8c9478 WriteRequest with FlowVision.
#[tokio::test]
async fn vision_flow() {
    let expected=b"\0\0\x11\x22\x33\x44\x55\x46\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x12\x0a\x10xtls-rprx-vision\x01\x01\xbb\x02\x0bexample.com";
    let target = NetLocation::from_str("example.com:443", None).unwrap();
    let mut out = Vec::new();
    write_vless_header(
        &mut out,
        &expected[1..17],
        vision_flow_addon_data(),
        &target,
    )
    .await
    .unwrap();
    assert_eq!(out, expected);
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
