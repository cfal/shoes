//! Client padding values, generated as Xray generates them.

use crate::config::xhttp::XhttpPaddingMethod;

const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// The HPACK Huffman code length in bits of each `BASE62` character (RFC 7541, Appendix B).
#[rustfmt::skip]
const HUFFMAN_BITS: [u8; 62] = [
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, // 0-9
    6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, // A-Z
    5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, // a-z
];

/// How far a tokenish value's Huffman length may miss its target; Xray's server allows the same.
const TOLERANCE: usize = 2;

/// Padding of `length` bytes on the wire: characters for `repeat-x`, HPACK
/// Huffman-coded bytes for `tokenish`.
pub fn generate(method: XhttpPaddingMethod, length: usize) -> String {
    match method {
        XhttpPaddingMethod::RepeatX => "X".repeat(length),
        XhttpPaddingMethod::Tokenish => tokenish(length),
    }
}

fn bits(c: u8) -> usize {
    let index = BASE62.iter().position(|&b| b == c).unwrap();
    HUFFMAN_BITS[index] as usize
}

/// The HPACK Huffman length in bytes of base62 text.
#[cfg(test)]
pub(super) fn huffman_len(value: &str) -> usize {
    value.bytes().map(bits).sum::<usize>().div_ceil(8)
}

/// Random base62 text whose Huffman length is within `TOLERANCE` of `target`.
/// Like Xray, it starts from 0.8 bytes per character, then adds `X` and `Z`
/// (8 bits, one byte, each) or drops characters. Xray gives up after 150
/// steps, which large padding can need more of; each step moves the length
/// by at most one byte towards the target, so this ends without a limit.
fn tokenish(target: usize) -> String {
    let count = (target * 5).div_ceil(4).max(1);
    let mut value: Vec<u8> = (0..count)
        .map(|_| BASE62[rand::random_range(0..BASE62.len())])
        .collect();
    let mut total: usize = value.iter().map(|&c| bits(c)).sum();
    let mut adjust = b'X';
    loop {
        let len = total.div_ceil(8);
        if len.abs_diff(target) <= TOLERANCE {
            break;
        }
        if len < target {
            value.push(adjust);
            total += bits(adjust);
            adjust = if adjust == b'X' { b'Z' } else { b'X' };
        } else {
            if value.len() <= 1 {
                break;
            }
            total -= bits(value.pop().unwrap());
        }
    }
    String::from_utf8(value).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huffman_lengths_follow_rfc_7541() {
        assert_eq!(huffman_len("0"), 1);
        assert_eq!(huffman_len("000"), 2);
        assert_eq!(huffman_len(&"X".repeat(10)), 10);
        assert_eq!(huffman_len("XZ"), 2);
        assert_eq!(huffman_len("Aa"), 2);
        assert_eq!(huffman_len("BjqY"), 4);
    }

    #[test]
    fn repeat_x_is_one_character_per_byte() {
        assert_eq!(generate(XhttpPaddingMethod::RepeatX, 3), "XXX");
        assert_eq!(generate(XhttpPaddingMethod::RepeatX, 0), "");
    }

    #[test]
    fn tokenish_meets_its_huffman_target() {
        for target in [1, 2, 3, 7, 100, 500, 1000, 4096, 65536] {
            for _ in 0..20 {
                let value = generate(XhttpPaddingMethod::Tokenish, target);
                assert!(value.bytes().all(|c| BASE62.contains(&c)), "{value}");
                assert!(
                    huffman_len(&value).abs_diff(target) <= TOLERANCE,
                    "target {target}, got {}",
                    huffman_len(&value)
                );
            }
        }
    }

    #[test]
    fn tokenish_values_differ() {
        assert_ne!(
            generate(XhttpPaddingMethod::Tokenish, 100),
            generate(XhttpPaddingMethod::Tokenish, 100)
        );
    }
}
