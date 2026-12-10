//! Ed25519 signature verification and SHA-256 Proof-of-Work solver for the official ZeroDPI Hub.

use ring::digest::{SHA256, digest};
use ring::signature::{ED25519, UnparsedPublicKey};

/// Official Ed25519 public key (32 bytes / 64 hex) of the ZeroDPI Hub server.
/// Only responses signed by the matching private key are accepted by `zerodpi hub top`.
pub const OFFICIAL_HUB_PUBKEY_HEX: &str =
    "96a0d6647159b93972506de926facc25de66139aa072445047e262921c987ed6";

/// Verifies a hex-encoded Ed25519 signature over `payload` against `pubkey_hex`.
pub fn verify_hub_signature(payload: &[u8], sig_hex: &str, pubkey_hex: &str) -> Result<(), String> {
    let pub_bytes = from_hex(pubkey_hex)?;
    let sig_bytes = from_hex(sig_hex)?;
    if pub_bytes.len() != 32 {
        return Err("Ed25519 public key must be 32 bytes".to_string());
    }
    if sig_bytes.len() != 64 {
        return Err("Ed25519 signature must be 64 bytes".to_string());
    }
    UnparsedPublicKey::new(&ED25519, &pub_bytes)
        .verify(payload, &sig_bytes)
        .map_err(|_| "Hub response Ed25519 signature verification failed".to_string())
}

/// Checks whether `sha256("{challenge}:{nonce}")` has at least `difficulty_bits` leading zero bits.
pub fn check_pow_hash(challenge: &str, nonce: u64, difficulty_bits: u8) -> bool {
    let input = format!("{challenge}:{nonce}");
    let d = digest(&SHA256, input.as_bytes());
    leading_zero_bits(d.as_ref()) >= difficulty_bits as u32
}

/// Solves a SHA-256 Proof-of-Work challenge issued by `GET /api/challenge`.
pub fn solve_pow_nonce(challenge: &str, difficulty_bits: u8) -> u64 {
    if difficulty_bits == 0 {
        return 0;
    }
    let mut nonce = 0u64;
    loop {
        if check_pow_hash(challenge, nonce, difficulty_bits) {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
}

fn leading_zero_bits(bytes: &[u8]) -> u32 {
    let mut total = 0u32;
    for &b in bytes {
        if b == 0 {
            total += 8;
        } else {
            total += b.leading_zeros();
            break;
        }
    }
    total
}

fn from_hex(hex: &str) -> Result<Vec<u8>, String> {
    let s = hex.trim();
    if s.len() % 2 != 0 {
        return Err("odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks_exact(2) {
        let p = std::str::from_utf8(pair).map_err(|_| "invalid hex utf8".to_string())?;
        let val = u8::from_str_radix(p, 16).map_err(|_| "invalid hex byte".to_string())?;
        out.push(val);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[test]
    fn test_ed25519_verify_and_tamper_rejection() {
        assert_eq!(OFFICIAL_HUB_PUBKEY_HEX.len(), 64);

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_hex = to_hex(kp.public_key().as_ref());

        let msg = br#"[{"rank":1,"name":"Test"}]"#;
        let sig_hex = to_hex(kp.sign(msg).as_ref());

        verify_hub_signature(msg, &sig_hex, &pub_hex).expect("valid signature");
        assert!(verify_hub_signature(b"tampered", &sig_hex, &pub_hex).is_err());
        assert!(verify_hub_signature(msg, &sig_hex, OFFICIAL_HUB_PUBKEY_HEX).is_err());
    }

    #[test]
    fn test_pow_solver_meets_difficulty() {
        let nonce = solve_pow_nonce("deadbeef1234", 12);
        assert!(check_pow_hash("deadbeef1234", nonce, 12));
    }
}
