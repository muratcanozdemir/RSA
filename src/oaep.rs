//! RSAES-OAEP (RFC 8017 §7.1), written out for teaching.
//!
//! This is the padded encryption scheme that textbook RSA lacks. OAEP makes
//! encryption randomized (a fresh seed per message) and adds the redundancy
//! needed to detect malformed ciphertexts, which is what defeats the malleability
//! and determinism of raw RSA.
//!
//! What is honest here vs. what is still demo-grade:
//!   - The OAEP construction (MGF1, the pad/DB layout) is implemented directly.
//!   - SHA-256 comes from the `sha2` crate; hand-rolling a hash teaches nothing
//!     about OAEP and is a bug farm.
//!   - The underlying `modpow` is still not constant-time (see lib.rs). A real
//!     library also needs Manger-attack-resistant decoding: the checks below
//!     branch on error position, which leaks via timing. We keep the checks
//!     legible rather than constant-time on purpose, and say so.

use crate::{PrivateKey, PublicKey, RsaError};
use num_bigint::BigUint;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

/// Output size of SHA-256 in bytes. OAEP's `lHash` and seed are both this size.
const HLEN: usize = 32;

/// Reasons an OAEP decode can fail. In a hardened implementation these would be
/// collapsed into a single indistinguishable error to avoid a decryption oracle;
/// they are kept separate here so the failure is teachable.
#[derive(Debug, PartialEq, Eq)]
pub enum OaepError {
    /// Message too long for this modulus: needs mlen <= k - 2*hLen - 2 bytes.
    MessageTooLong,
    /// Decoding found a malformed pad (wrong leading byte, bad lHash, or no 0x01).
    DecodeError,
    /// Underlying RSA primitive rejected the integer (>= n).
    Rsa(RsaError),
}

impl std::fmt::Display for OaepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MessageTooLong => write!(f, "message too long for modulus with OAEP"),
            Self::DecodeError => write!(f, "OAEP decode error (malformed padding)"),
            Self::Rsa(e) => write!(f, "rsa: {e}"),
        }
    }
}

impl std::error::Error for OaepError {}

/// SHA-256 of `data`.
fn sha256(data: &[u8]) -> [u8; HLEN] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// MGF1 mask generation function (RFC 8017 §B.2.1) with SHA-256.
///
/// Produces `len` bytes by hashing `seed || counter` for counter = 0, 1, 2, ...
/// and concatenating, truncated to `len`.
fn mgf1(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter: u32 = 0;
    while out.len() < len {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(counter.to_be_bytes()); // 4-byte big-endian counter, C in the RFC
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(len);
    out
}

/// XOR `b` into `a` in place. `b` must be at least as long as `a`.
fn xor_into(a: &mut [u8], b: &[u8]) {
    for (x, y) in a.iter_mut().zip(b.iter()) {
        *x ^= *y;
    }
}

/// The modulus size in bytes, k = ceil(bits / 8).
fn k_bytes(n: &BigUint) -> usize {
    (n.bits() as usize).div_ceil(8)
}

/// OAEP-encode `msg` into a k-byte block, then RSA-encrypt it.
///
/// `label` is the optional OAEP label L (empty is the common default). Constraint:
/// `msg.len() <= k - 2*hLen - 2`.
pub fn encrypt(pk: &PublicKey, msg: &[u8], label: &[u8]) -> Result<Vec<u8>, OaepError> {
    let k = k_bytes(&pk.n);
    if msg.len() > k.wrapping_sub(2 * HLEN + 2) || k < 2 * HLEN + 2 {
        return Err(OaepError::MessageTooLong);
    }

    // DB = lHash || PS(0x00..) || 0x01 || msg   (length k - hLen - 1)
    let lhash = sha256(label);
    let ps_len = k - msg.len() - 2 * HLEN - 2;
    let mut db = Vec::with_capacity(k - HLEN - 1);
    db.extend_from_slice(&lhash);
    db.extend(std::iter::repeat_n(0u8, ps_len));
    db.push(0x01);
    db.extend_from_slice(msg);

    // random seed
    let mut seed = [0u8; HLEN];
    OsRng.fill_bytes(&mut seed);

    // maskedDB = DB ^ MGF1(seed, k - hLen - 1)
    let db_mask = mgf1(&seed, k - HLEN - 1);
    xor_into(&mut db, &db_mask);
    let masked_db = db;

    // maskedSeed = seed ^ MGF1(maskedDB, hLen)
    let seed_mask = mgf1(&masked_db, HLEN);
    let mut masked_seed = seed.to_vec();
    xor_into(&mut masked_seed, &seed_mask);

    // EM = 0x00 || maskedSeed || maskedDB
    let mut em = Vec::with_capacity(k);
    em.push(0x00);
    em.extend_from_slice(&masked_seed);
    em.extend_from_slice(&masked_db);

    // RSA: c = EM^e mod n, serialized back to k bytes
    let m = BigUint::from_bytes_be(&em);
    let c = crate::encrypt(pk, &m).map_err(OaepError::Rsa)?;
    Ok(left_pad(&c.to_bytes_be(), k))
}

/// RSA-decrypt a k-byte ciphertext and OAEP-decode it back to the message.
///
/// NOTE: the decode below branches on where the padding is malformed. That is
/// deliberately readable and deliberately NOT constant-time; a hardened decoder
/// must compute a single failure flag without early return to resist the Manger
/// timing attack. This is a teaching implementation.
pub fn decrypt(sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Vec<u8>, OaepError> {
    let k = k_bytes(&sk.n);
    if ct.len() != k || k < 2 * HLEN + 2 {
        return Err(OaepError::DecodeError);
    }

    let c = BigUint::from_bytes_be(ct);
    let m = crate::decrypt(sk, &c).map_err(OaepError::Rsa)?;
    let em = left_pad(&m.to_bytes_be(), k);

    // split EM = Y || maskedSeed || maskedDB
    let y = em[0];
    let (masked_seed, masked_db) = em[1..].split_at(HLEN);

    // recover seed = maskedSeed ^ MGF1(maskedDB, hLen)
    let seed_mask = mgf1(masked_db, HLEN);
    let mut seed = masked_seed.to_vec();
    xor_into(&mut seed, &seed_mask);

    // recover DB = maskedDB ^ MGF1(seed, k - hLen - 1)
    let db_mask = mgf1(&seed, k - HLEN - 1);
    let mut db = masked_db.to_vec();
    xor_into(&mut db, &db_mask);

    // DB = lHash' || PS || 0x01 || msg
    let lhash = sha256(label);
    let lhash_matches = db[..HLEN] == lhash[..];

    // find the 0x01 separator after the zero padding
    let mut sep = None;
    for (i, &b) in db.iter().enumerate().skip(HLEN) {
        if b == 0x01 {
            sep = Some(i);
            break;
        }
        if b != 0x00 {
            // non-zero byte before the 0x01 => malformed
            return Err(OaepError::DecodeError);
        }
    }

    match sep {
        Some(i) if y == 0x00 && lhash_matches => Ok(db[i + 1..].to_vec()),
        _ => Err(OaepError::DecodeError),
    }
}

/// Left-pad `bytes` with zeros to exactly `len` bytes (big-endian integers lose
/// leading zeros when serialized; OAEP blocks are fixed-width).
fn left_pad(bytes: &[u8], len: usize) -> Vec<u8> {
    if bytes.len() >= len {
        return bytes.to_vec();
    }
    let mut out = vec![0u8; len - bytes.len()];
    out.extend_from_slice(bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generate_keypair;

    #[test]
    fn oaep_roundtrip_empty_label() {
        let kp = generate_keypair(2048).unwrap();
        let msg = b"OAEP makes this randomized and non-malleable";
        let ct = encrypt(&kp.public, msg, b"").unwrap();
        let pt = decrypt(&kp.private, &ct, b"").unwrap();
        assert_eq!(&pt, msg);
    }

    #[test]
    fn oaep_roundtrip_with_label() {
        let kp = generate_keypair(2048).unwrap();
        let msg = b"labelled";
        let ct = encrypt(&kp.public, msg, b"context-A").unwrap();
        let pt = decrypt(&kp.private, &ct, b"context-A").unwrap();
        assert_eq!(&pt, msg);
    }

    #[test]
    fn oaep_is_randomized() {
        // same plaintext twice -> different ciphertexts (unlike textbook RSA)
        let kp = generate_keypair(2048).unwrap();
        let msg = b"same input";
        let c1 = encrypt(&kp.public, msg, b"").unwrap();
        let c2 = encrypt(&kp.public, msg, b"").unwrap();
        assert_ne!(c1, c2);
    }

    #[test]
    fn oaep_wrong_label_fails() {
        let kp = generate_keypair(2048).unwrap();
        let ct = encrypt(&kp.public, b"x", b"label-1").unwrap();
        assert_eq!(
            decrypt(&kp.private, &ct, b"label-2"),
            Err(OaepError::DecodeError)
        );
    }

    #[test]
    fn oaep_tampered_ciphertext_fails() {
        let kp = generate_keypair(2048).unwrap();
        let mut ct = encrypt(&kp.public, b"tamper me", b"").unwrap();
        ct[HLEN + 5] ^= 0x01; // flip a bit in maskedDB region
        assert!(decrypt(&kp.private, &ct, b"").is_err());
    }

    #[test]
    fn oaep_message_too_long() {
        let kp = generate_keypair(2048).unwrap(); // k=256, max msg = 256-66 = 190
        let msg = vec![0x41u8; 191];
        assert_eq!(
            encrypt(&kp.public, &msg, b""),
            Err(OaepError::MessageTooLong)
        );
    }

    #[test]
    fn mgf1_known_length() {
        // MGF1 must produce exactly the requested length regardless of block size
        assert_eq!(mgf1(b"seed", 100).len(), 100);
        assert_eq!(mgf1(b"seed", 32).len(), 32);
        assert_eq!(mgf1(b"seed", 1).len(), 1);
    }
}
