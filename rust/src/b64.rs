//! Strict, canonical, unpadded base64url.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub(crate) fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for k in 0..chars {
            out.push(ALPHABET[((n >> (18 - 6 * k)) & 63) as usize] as char);
        }
    }
    out
}

fn val(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Decode canonical unpadded base64url; anything else is an error.
pub(crate) fn decode(text: &str) -> Result<Vec<u8>, ()> {
    let s = text.as_bytes();
    if s.len() % 4 == 1 {
        return Err(());
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for chunk in s.chunks(4) {
        let mut n: u32 = 0;
        for (k, &c) in chunk.iter().enumerate() {
            n |= val(c).ok_or(())? << (18 - 6 * k);
        }
        let bytes = chunk.len() - 1;
        let all = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        // unused trailing bits must be zero
        let used_bits = 8 * bytes;
        let total_bits = 6 * chunk.len();
        if total_bits > used_bits
            && (n >> (24 - total_bits)) & ((1 << (total_bits - used_bits)) - 1) != 0
        {
            return Err(());
        }
        out.extend_from_slice(&all[..bytes]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_and_strictness() {
        for n in 0..40u8 {
            let data: Vec<u8> = (0..n).collect();
            assert_eq!(decode(&encode(&data)).unwrap(), data);
        }
        assert!(decode("AB==").is_err());
        assert!(decode("AB+/").is_err());
        assert!(decode("AQ").is_ok());
        assert!(decode("AR").is_err()); // non-zero trailing bits
        assert!(decode("A").is_err());
    }
}
