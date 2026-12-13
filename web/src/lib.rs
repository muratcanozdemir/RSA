//! Browser bindings for the demo page. Big integers cross as decimal strings.

use num_bigint::BigUint;
use rsa_demo::{oaep, PrivateKey, PublicKey};
use wasm_bindgen::prelude::*;

fn int(s: &str) -> Result<BigUint, JsError> {
    s.parse().map_err(|_| JsError::new("not a decimal integer"))
}

fn public(n: &str, e: &str) -> Result<PublicKey, JsError> {
    Ok(PublicKey {
        n: int(n)?,
        e: int(e)?,
    })
}

fn private(n: &str, d: &str) -> Result<PrivateKey, JsError> {
    Ok(PrivateKey {
        n: int(n)?,
        d: int(d)?,
    })
}

/// Returns `[n, e, d]`.
#[wasm_bindgen]
pub fn keygen(bits: u32) -> Result<Vec<String>, JsError> {
    let kp = rsa_demo::generate_keypair(bits.into())?;
    Ok(vec![
        kp.public.n.to_string(),
        kp.public.e.to_string(),
        kp.private.d.to_string(),
    ])
}

/// Returns the blocks separated by spaces.
#[wasm_bindgen]
pub fn textbook_encrypt(n: &str, e: &str, msg: &str) -> Result<String, JsError> {
    let blocks = rsa_demo::encrypt_bytes(&public(n, e)?, msg.as_bytes())?;
    let blocks: Vec<String> = blocks.iter().map(ToString::to_string).collect();
    Ok(blocks.join(" "))
}

#[wasm_bindgen]
pub fn textbook_decrypt(n: &str, d: &str, len: usize, blocks: &str) -> Result<String, JsError> {
    let blocks = blocks
        .split_whitespace()
        .map(int)
        .collect::<Result<Vec<_>, _>>()?;
    let bytes = rsa_demo::decrypt_bytes(&private(n, d)?, &blocks, len)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[wasm_bindgen]
pub fn oaep_encrypt(n: &str, e: &str, msg: &str) -> Result<Vec<u8>, JsError> {
    Ok(oaep::encrypt(&public(n, e)?, msg.as_bytes(), b"")?)
}

#[wasm_bindgen]
pub fn oaep_decrypt(n: &str, d: &str, ct: &[u8]) -> Result<String, JsError> {
    let bytes = oaep::decrypt(&private(n, d)?, ct, b"")?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[wasm_bindgen]
pub fn sign(n: &str, d: &str, m: &str) -> Result<String, JsError> {
    Ok(rsa_demo::sign(&private(n, d)?, &int(m)?)?.to_string())
}

#[wasm_bindgen]
pub fn verify(n: &str, e: &str, m: &str, s: &str) -> Result<bool, JsError> {
    Ok(rsa_demo::verify(&public(n, e)?, &int(m)?, &int(s)?))
}
