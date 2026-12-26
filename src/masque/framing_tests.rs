use bytes::Bytes;

use super::h3::{decode, encode};

const ZERO_VARINTS: [&[u8]; 4] = [
    &[0x00],
    &[0x40, 0x00],
    &[0x80, 0x00, 0x00, 0x00],
    &[0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
];

const NONZERO_VARINTS: [&[u8]; 9] = [
    &[0x01],
    &[0x3f],
    &[0x40, 0x01],
    &[0x40, 0x40],
    &[0x7f, 0xff],
    &[0x80, 0x00, 0x00, 0x01],
    &[0xbf, 0xff, 0xff, 0xff],
    &[0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
    &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
];

#[test]
fn encode_and_decode_round_trip() {
    let ipv4 = [
        0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 192, 0, 2, 1, 192,
        0, 2, 2, 0x04, 0xd2, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00,
    ];
    let mut ipv6 = [0u8; 44];
    ipv6[0] = 0x60;
    ipv6[5] = 4;
    ipv6[6] = 17;
    ipv6[7] = 64;
    ipv6[40..].copy_from_slice(b"ping");
    let mtu_packet: Vec<u8> = (0..1280).map(|i| (i & 0xff) as u8).collect();

    for packet in [
        &[0x45][..],
        &[0x00][..],
        &[0x00, 0x00, 0x01][..],
        &ipv4[..],
        &ipv6[..],
        &mtu_packet[..],
    ] {
        let encoded: Bytes = encode(packet);
        assert_eq!(encoded.len(), packet.len() + 2);
        assert_eq!(&encoded[..2], &[0x00, 0x00]);
        assert_eq!(&encoded[2..], packet);
        assert_eq!(decode(&encoded), Some(packet));
    }
}

#[test]
fn empty_payload_encodes_header_and_fails_decode() {
    let encoded: Bytes = encode(&[]);
    assert_eq!(&encoded[..], &[0x00, 0x00]);
    assert_eq!(decode(&encoded), None);
}

#[test]
fn decode_accepts_all_zero_varint_widths() {
    let payload: &[u8] = &[0x45, 0x00, 0x00, 0x14, 0xde, 0xad, 0xbe, 0xef];
    for stream in ZERO_VARINTS {
        for context in ZERO_VARINTS {
            let mut frame = Vec::with_capacity(stream.len() + context.len() + payload.len());
            frame.extend_from_slice(stream);
            frame.extend_from_slice(context);
            assert_eq!(
                decode(&frame),
                None,
                "missing payload must fail for widths ({}, {})",
                stream.len(),
                context.len()
            );

            frame.extend_from_slice(payload);
            let decoded = decode(&frame).expect("valid zero varints with payload must decode");
            assert_eq!(decoded, payload);
            let offset = stream.len() + context.len();
            assert_eq!(decoded.as_ptr(), frame[offset..].as_ptr());
        }
    }
}

#[test]
fn decode_rejects_nonzero_stream_or_context() {
    let payload: &[u8] = &[0x45, 0x00, 0x00, 0x14];

    for bad_stream in NONZERO_VARINTS {
        for context in ZERO_VARINTS {
            let mut frame = Vec::with_capacity(bad_stream.len() + context.len() + payload.len());
            frame.extend_from_slice(bad_stream);
            frame.extend_from_slice(context);
            frame.extend_from_slice(payload);
            assert_eq!(
                decode(&frame),
                None,
                "non-zero stream {bad_stream:02x?} must be rejected"
            );
        }
    }

    for stream in ZERO_VARINTS {
        for bad_context in NONZERO_VARINTS {
            let mut frame = Vec::with_capacity(stream.len() + bad_context.len() + payload.len());
            frame.extend_from_slice(stream);
            frame.extend_from_slice(bad_context);
            frame.extend_from_slice(payload);
            assert_eq!(
                decode(&frame),
                None,
                "non-zero context {bad_context:02x?} must be rejected"
            );
        }
    }

    assert_eq!(decode(&[0x01, 0x01, 0x45, 0x00, 0x00, 0x14]), None);
}

#[test]
fn decode_rejects_empty_and_truncated_varints() {
    assert_eq!(decode(&[]), None);

    // Truncated stream varints or a complete stream varint with no context varint.
    for full in ZERO_VARINTS.into_iter().chain(NONZERO_VARINTS) {
        for cut in 1..=full.len() {
            assert_eq!(
                decode(&full[..cut]),
                None,
                "truncated stream/missing context {:02x?} must fail",
                &full[..cut]
            );
        }
    }

    // Valid stream zero followed by a truncated multi-byte context varint.
    for stream in ZERO_VARINTS {
        for context in ZERO_VARINTS[1..].iter().chain(&NONZERO_VARINTS[2..]) {
            for cut in 1..context.len() {
                let mut frame = Vec::with_capacity(stream.len() + cut);
                frame.extend_from_slice(stream);
                frame.extend_from_slice(&context[..cut]);
                assert_eq!(
                    decode(&frame),
                    None,
                    "truncated context {:02x?} after stream {stream:02x?} must fail",
                    &context[..cut]
                );
            }
        }
    }
}
