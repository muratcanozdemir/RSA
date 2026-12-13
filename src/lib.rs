//! Educational RSA.
//!
//! ⚠️  THIS IS A TEACHING IMPLEMENTATION. DO NOT USE IT TO PROTECT ANYTHING.
//!
//! Two encryption modes are provided so the difference is the lesson:
//!   - *textbook* RSA in this module ([`encrypt`]/[`decrypt`]): no padding,
//!     deterministic, malleable. Included to show why it is unsafe.
//!   - RSAES-OAEP in [`oaep`]: randomized, non-malleable padded encryption.
//!
//! Even the OAEP path is demo-grade: `modpow` is not constant-time and the OAEP
//! decoder branches on error position (see notes in `oaep.rs`). For real work
//! use a reviewed library (`rsa` crate with OAEP/PSS, `ring`, or `rustls`).
//!
//! Ported in spirit from a MATLAB high-school toy. The original used a 22-bit
//! modulus that factors instantly; this version generates real-sized keys and
//! is correct, but is still not safe to deploy.

// Lint policy for a teaching crate:
// - single-char names (`n`, `e`, `d`, `p`, `q`) are the standard RSA notation
//   from every textbook and RFC 8017; spelling them out hurts readability.
// - `# Errors` doc sections and `must_use` are API-hygiene lints that add noise
//   to a demo whose error types are self-describing.
// - the u64 -> usize casts on `BigUint::bits()` are sound on the 64-bit targets
//   this code assumes; a fallible conversion would add unreachable branches.
#![allow(
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::missing_errors_doc,
    clippy::must_use_candidate,
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::too_long_first_doc_paragraph
)]

pub mod oaep;

use num_bigint::{BigUint, RandBigInt, Sign, ToBigInt};
use num_integer::Integer;
use num_traits::{One, Zero};
use rand::rngs::OsRng;

/// A public key: modulus `n` and public exponent `e`.
#[derive(Clone, Debug)]
pub struct PublicKey {
    pub n: BigUint,
    pub e: BigUint,
}

/// A private key: modulus `n` and private exponent `d`.
///
/// The primes `p` and `q` are intentionally not retained. In a production
/// implementation you would keep them (and dp, dq, qinv) for CRT speedups;
/// here we keep the type minimal and the math obvious.
#[derive(Clone, Debug)]
pub struct PrivateKey {
    pub n: BigUint,
    pub d: BigUint,
}

/// A generated key pair plus the parameters, for inspection in demos.
#[derive(Clone, Debug)]
pub struct KeyPair {
    pub public: PublicKey,
    pub private: PrivateKey,
    pub bits: u64,
}

/// Errors that can arise from misuse (message not reduced mod n, etc.).
#[derive(Debug, PartialEq, Eq)]
pub enum RsaError {
    /// The message/ciphertext integer was >= n, so it cannot round-trip.
    MessageTooLarge,
    /// Requested key size too small to be meaningful for the demo.
    KeyTooSmall,
    /// The modulus is too small to hold even one byte per block.
    ModulusTooSmall,
    /// The stated plaintext length does not fit the number of blocks.
    LengthMismatch,
    /// A decrypted block is wider than its slot: wrong key or corrupt input.
    CorruptBlock,
}

impl std::fmt::Display for RsaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MessageTooLarge => {
                write!(f, "message integer must be < n (0 <= m < n)")
            }
            Self::KeyTooSmall => write!(f, "key size too small (need >= 16 bits)"),
            Self::ModulusTooSmall => write!(f, "modulus too small to encode a byte"),
            Self::LengthMismatch => write!(f, "length does not match the number of blocks"),
            Self::CorruptBlock => {
                write!(f, "decrypted block too wide (wrong key or corrupt input)")
            }
        }
    }
}

impl std::error::Error for RsaError {}

// --- primality -------------------------------------------------------------

/// Small primes to cheaply reject most composites before Miller-Rabin.
const SMALL_PRIMES: &[u64] = &[
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
];

/// Miller-Rabin probabilistic primality test with `rounds` random witnesses.
///
/// For an educational tool 40 rounds gives an error probability below 2^-80,
/// which is far tighter than the rest of this code's safety margin.
fn is_probable_prime(n: &BigUint, rounds: u32) -> bool {
    let two = BigUint::from(2u32);
    if n < &two {
        return false;
    }
    for &p in SMALL_PRIMES {
        let bp = BigUint::from(p);
        if n == &bp {
            return true;
        }
        if (n % &bp).is_zero() {
            return false;
        }
    }

    // write n-1 = d * 2^r with d odd
    let one = BigUint::one();
    let n_minus_1 = n - &one;
    let mut d = n_minus_1.clone();
    let mut r = 0u32;
    while (&d & &one).is_zero() {
        d >>= 1;
        r += 1;
    }

    let mut rng = OsRng;
    'witness: for _ in 0..rounds {
        // random base a in [2, n-2]
        let a = rng.gen_biguint_range(&two, &(n - &two));
        let mut x = a.modpow(&d, n);
        if x == one || x == n_minus_1 {
            continue;
        }
        for _ in 0..r.saturating_sub(1) {
            x = x.modpow(&two, n);
            if x == n_minus_1 {
                continue 'witness;
            }
        }
        return false;
    }
    true
}

/// Generate a random probable prime of exactly `bits` bits (top bit set).
fn gen_prime(bits: u64) -> BigUint {
    let mut rng = OsRng;
    let one = BigUint::one();
    loop {
        let mut candidate = rng.gen_biguint(bits);
        // force top bit (full size) and bottom bit (odd)
        candidate.set_bit(bits - 1, true);
        candidate |= &one;
        if is_probable_prime(&candidate, 40) {
            return candidate;
        }
    }
}

// --- key generation --------------------------------------------------------

/// Modular inverse of `a` mod `m` via the extended Euclidean algorithm.
/// Returns `None` when `gcd(a, m) != 1`.
fn mod_inverse(a: &BigUint, m: &BigUint) -> Option<BigUint> {
    let a_i = a.to_bigint().unwrap();
    let m_i = m.to_bigint().unwrap();
    let egcd = a_i.extended_gcd(&m_i);
    if !egcd.gcd.is_one() {
        return None;
    }
    // bring x into [0, m)
    let mut x = egcd.x % &m_i;
    if x.sign() == Sign::Minus {
        x += &m_i;
    }
    Some(x.to_biguint().unwrap())
}

/// Generate an RSA key pair with a modulus of roughly `bits` bits.
///
/// `bits` is split across two primes (each ~bits/2). 2048 is a sane demo
/// default; anything below 16 is rejected as pointless.
pub fn generate_keypair(bits: u64) -> Result<KeyPair, RsaError> {
    if bits < 16 {
        return Err(RsaError::KeyTooSmall);
    }
    let half = bits / 2;
    // Standard public exponent. gcd(e, phi) == 1 must hold; if not, regenerate.
    let e = BigUint::from(65537u32);
    let one = BigUint::one();

    loop {
        let p = gen_prime(half);
        let q = gen_prime(bits - half);
        if p == q {
            continue;
        }
        let n = &p * &q;
        let phi = (&p - &one) * (&q - &one);
        if !phi.gcd(&e).is_one() {
            continue;
        }
        let Some(d) = mod_inverse(&e, &phi) else {
            continue;
        };
        return Ok(KeyPair {
            public: PublicKey { n: n.clone(), e },
            private: PrivateKey { n, d },
            bits,
        });
    }
}

// --- core operations -------------------------------------------------------

/// Encrypt a single integer message `m` (0 <= m < n): c = m^e mod n.
pub fn encrypt(pk: &PublicKey, m: &BigUint) -> Result<BigUint, RsaError> {
    if m >= &pk.n {
        return Err(RsaError::MessageTooLarge);
    }
    Ok(m.modpow(&pk.e, &pk.n))
}

/// Decrypt a single ciphertext integer `c`: m = c^d mod n.
pub fn decrypt(sk: &PrivateKey, c: &BigUint) -> Result<BigUint, RsaError> {
    if c >= &sk.n {
        return Err(RsaError::MessageTooLarge);
    }
    Ok(c.modpow(&sk.d, &sk.n))
}

/// Sign an integer `m` with the private key: s = m^d mod n.
///
/// This is raw textbook signing (no hash, no PSS). Real signatures sign a hash
/// of the message; signing arbitrary data directly is malleable and unsafe.
pub fn sign(sk: &PrivateKey, m: &BigUint) -> Result<BigUint, RsaError> {
    if m >= &sk.n {
        return Err(RsaError::MessageTooLarge);
    }
    Ok(m.modpow(&sk.d, &sk.n))
}

/// Verify a signature `s` against message `m`: check m == s^e mod n.
#[must_use]
pub fn verify(pk: &PublicKey, m: &BigUint, s: &BigUint) -> bool {
    if s >= &pk.n {
        return false;
    }
    &s.modpow(&pk.e, &pk.n) == m
}

// --- byte-block helpers ----------------------------------------------------

/// Block size in bytes: the largest k with 256^k < n, i.e. floor((bits-1)/8).
fn block_bytes(n: &BigUint) -> Result<usize, RsaError> {
    match n.bits().saturating_sub(1) / 8 {
        0 => Err(RsaError::ModulusTooSmall),
        k => Ok(k as usize),
    }
}

/// Encrypt a byte slice by chunking into blocks smaller than n, encrypting
/// each as an integer. This is ECB-style and leaks structure; it exists only
/// to mirror the original's file-encoding behaviour for demonstration.
pub fn encrypt_bytes(pk: &PublicKey, data: &[u8]) -> Result<Vec<BigUint>, RsaError> {
    // m < 256^block < n by construction
    Ok(data
        .chunks(block_bytes(&pk.n)?)
        .map(|chunk| BigUint::from_bytes_be(chunk).modpow(&pk.e, &pk.n))
        .collect())
}

/// Decrypt blocks produced by [`encrypt_bytes`]. `original_len` restores the
/// exact byte length (leading zeros in a block are otherwise ambiguous).
pub fn decrypt_bytes(
    sk: &PrivateKey,
    blocks: &[BigUint],
    original_len: usize,
) -> Result<Vec<u8>, RsaError> {
    let block = block_bytes(&sk.n)?;
    // checked before any allocation: original_len is untrusted input
    if original_len.div_ceil(block) != blocks.len() {
        return Err(RsaError::LengthMismatch);
    }
    let mut out = Vec::new();
    for c in blocks {
        let bytes = decrypt(sk, c)?.to_bytes_be();
        // every block except possibly the last is `block` bytes wide;
        // left-pad with zeros that to_bytes_be dropped
        let want = block.min(original_len - out.len());
        // zero serializes as one byte, which is fine for any slot
        let bytes = if bytes == [0] { &[][..] } else { &bytes[..] };
        if bytes.len() > want {
            return Err(RsaError::CorruptBlock);
        }
        out.resize(out.len() + want - bytes.len(), 0);
        out.extend_from_slice(bytes);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_primes_detected() {
        assert!(is_probable_prime(&BigUint::from(97u32), 40));
        assert!(!is_probable_prime(&BigUint::from(91u32), 40)); // 7*13
    }

    #[test]
    fn roundtrip_encrypt_decrypt() {
        let kp = generate_keypair(512).unwrap();
        let m = BigUint::from(42u32);
        let c = encrypt(&kp.public, &m).unwrap();
        let back = decrypt(&kp.private, &c).unwrap();
        assert_eq!(m, back);
    }

    #[test]
    fn sign_and_verify() {
        let kp = generate_keypair(512).unwrap();
        let m = BigUint::from(123_456u32);
        let s = sign(&kp.private, &m).unwrap();
        assert!(verify(&kp.public, &m, &s));
        let tampered = &m + BigUint::one();
        assert!(!verify(&kp.public, &tampered, &s));
    }

    #[test]
    fn byte_roundtrip() {
        let kp = generate_keypair(1024).unwrap();
        let msg = b"the primes p and q are gone but the modulus remains";
        let ct = encrypt_bytes(&kp.public, msg).unwrap();
        let pt = decrypt_bytes(&kp.private, &ct, msg.len()).unwrap();
        assert_eq!(&pt, msg);
    }

    #[test]
    fn byte_roundtrip_keeps_zeros() {
        let kp = generate_keypair(256).unwrap();
        for msg in [&[0u8; 70][..], &[0, 0, 1], &[]] {
            let ct = encrypt_bytes(&kp.public, msg).unwrap();
            assert_eq!(decrypt_bytes(&kp.private, &ct, msg.len()).unwrap(), msg);
        }
    }

    #[test]
    fn byte_helpers_reject_bad_input() {
        let kp = generate_keypair(256).unwrap();
        let ct = encrypt_bytes(&kp.public, b"hi").unwrap();
        for len in [0, 1000, usize::MAX] {
            assert_eq!(
                decrypt_bytes(&kp.private, &ct, len),
                Err(RsaError::LengthMismatch)
            );
        }
        // "hi" is two bytes wide, so it cannot fit a one-byte slot
        assert_eq!(
            decrypt_bytes(&kp.private, &ct, 1),
            Err(RsaError::CorruptBlock)
        );
        let zero = PrivateKey {
            n: BigUint::zero(),
            d: BigUint::one(),
        };
        assert_eq!(decrypt_bytes(&zero, &ct, 1), Err(RsaError::ModulusTooSmall));
    }

    #[test]
    fn rejects_oversized_message() {
        let kp = generate_keypair(64).unwrap();
        let too_big = kp.public.n.clone();
        assert_eq!(
            encrypt(&kp.public, &too_big),
            Err(RsaError::MessageTooLarge)
        );
    }
}
