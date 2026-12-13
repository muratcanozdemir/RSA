//! Command-line front end for the educational RSA library.
//!
//! ⚠️  Textbook RSA plus a teaching-grade OAEP. Do not use for anything that
//! matters. See lib.rs and oaep.rs.

// Same rationale as the library crate: single-char RSA notation is intentional,
// and the u64 -> usize casts on `BigUint::bits()` are sound on 64-bit targets.
#![allow(clippy::cast_possible_truncation, clippy::similar_names)]

use num_bigint::BigUint;
use num_traits::Num;
use rsa_demo::{decrypt, encrypt, generate_keypair, oaep, sign, verify, PrivateKey, PublicKey};
use std::env;
use std::fmt::Write as _;
use std::process::ExitCode;

const WARNING: &str = "\
warning: this is a teaching implementation of RSA.
         textbook mode has no padding; even OAEP mode is not constant-time.
         do not use it to protect real data.";

const DEFAULT_BITS: u64 = 2048;

fn usage() {
    eprintln!(
        "rsa_demo — educational RSA (NOT SECURE)

usage:
  rsa_demo keygen [bits]                 generate a keypair (default {DEFAULT_BITS})

  textbook RSA (deterministic, malleable — for demonstration only):
  rsa_demo encrypt <n> <e> <message>     encrypt an ASCII message
  rsa_demo decrypt <n> <d> <len> <blocks..>  decrypt space-separated blocks
  rsa_demo sign    <n> <d> <int>         sign an integer (raw, no hash)
  rsa_demo verify  <n> <e> <int> <sig>   verify a raw signature

  RSAES-OAEP (randomized, non-malleable):
  rsa_demo oaep-encrypt <n> <e> <message> [label]   -> hex ciphertext
  rsa_demo oaep-decrypt <n> <d> <hex>     [label]

  demonstrations:
  rsa_demo demo                          textbook end-to-end walkthrough
  rsa_demo oaep-demo                     OAEP end-to-end (shows randomization)

all big integers are given/printed in decimal; OAEP ciphertext is hex.
{WARNING}"
    );
}

// --- argument helpers ------------------------------------------------------

/// Parse a decimal big integer, or return a descriptive error naming the field.
fn parse_int(s: &str, field: &str) -> Result<BigUint, String> {
    BigUint::from_str_radix(s, 10).map_err(|_| format!("{field} must be a decimal integer"))
}

/// Lowercase hex encoding (OAEP ciphertext is binary, not a decimal integer).
fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Decode hex (either case) back to bytes.
fn unhex(s: &str) -> Result<Vec<u8>, String> {
    // checked first so the byte-index slicing below cannot split a character
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid hex".into());
    }
    if s.len() % 2 != 0 {
        return Err("hex string must have even length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "invalid hex".to_string()))
        .collect()
}

/// The optional OAEP label argument (defaults to empty).
fn label_arg(args: &[String], idx: usize) -> &[u8] {
    args.get(idx).map_or(b"".as_slice(), |s| s.as_bytes())
}

// --- subcommands -----------------------------------------------------------

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let bits = match args.first() {
        Some(s) => s
            .parse()
            .map_err(|_| "bits must be a positive integer".to_string())?,
        None => DEFAULT_BITS,
    };
    let kp = generate_keypair(bits).map_err(|e| e.to_string())?;
    eprintln!("{WARNING}\n");
    println!("bits = {}", kp.bits);
    println!("n = {}", kp.public.n);
    println!("e = {}", kp.public.e);
    println!("d = {}", kp.private.d);
    Ok(())
}

fn cmd_encrypt(args: &[String]) -> Result<(), String> {
    let [n, e, msg @ ..] = args else {
        return Err("encrypt needs <n> <e> <message>".into());
    };
    if msg.is_empty() {
        return Err("encrypt needs <n> <e> <message>".into());
    }
    let pk = PublicKey {
        n: parse_int(n, "n")?,
        e: parse_int(e, "e")?,
    };
    let msg = msg.join(" ");
    let blocks = rsa_demo::encrypt_bytes(&pk, msg.as_bytes()).map_err(|e| e.to_string())?;
    // print length then blocks so decrypt can restore exact bytes
    println!("len = {}", msg.len());
    let joined: Vec<String> = blocks.iter().map(ToString::to_string).collect();
    println!("{}", joined.join(" "));
    Ok(())
}

fn cmd_decrypt(args: &[String]) -> Result<(), String> {
    let [n, d, len, block_strs @ ..] = args else {
        return Err("decrypt needs <n> <d> <len> <blocks..>".into());
    };
    let sk = PrivateKey {
        n: parse_int(n, "n")?,
        d: parse_int(d, "d")?,
    };
    let len: usize = len
        .parse()
        .map_err(|_| "len must be a non-negative integer".to_string())?;
    let blocks: Vec<BigUint> = block_strs
        .iter()
        .map(|s| parse_int(s, "block"))
        .collect::<Result<_, _>>()?;
    let bytes = rsa_demo::decrypt_bytes(&sk, &blocks, len).map_err(|e| e.to_string())?;
    // the point is the math, so show text even if the bytes aren't valid UTF-8
    println!("{}", String::from_utf8_lossy(&bytes));
    Ok(())
}

fn cmd_sign(args: &[String]) -> Result<(), String> {
    let [n, d, m] = args else {
        return Err("sign needs <n> <d> <int>".into());
    };
    let sk = PrivateKey {
        n: parse_int(n, "n")?,
        d: parse_int(d, "d")?,
    };
    let m = parse_int(m, "int")?;
    let s = sign(&sk, &m).map_err(|e| e.to_string())?;
    println!("{s}");
    Ok(())
}

/// Returns `Ok(true)` for a valid signature, `Ok(false)` for a well-formed but
/// invalid one, so the caller can map validity to the process exit code.
fn cmd_verify(args: &[String]) -> Result<bool, String> {
    let [n, e, m, s] = args else {
        return Err("verify needs <n> <e> <int> <sig>".into());
    };
    let pk = PublicKey {
        n: parse_int(n, "n")?,
        e: parse_int(e, "e")?,
    };
    let valid = verify(&pk, &parse_int(m, "int")?, &parse_int(s, "sig")?);
    println!("{}", if valid { "valid" } else { "INVALID" });
    Ok(valid)
}

fn cmd_oaep_encrypt(args: &[String]) -> Result<(), String> {
    let [n, e, msg, ..] = args else {
        return Err("oaep-encrypt needs <n> <e> <message> [label]".into());
    };
    let pk = PublicKey {
        n: parse_int(n, "n")?,
        e: parse_int(e, "e")?,
    };
    let ct = oaep::encrypt(&pk, msg.as_bytes(), label_arg(args, 3)).map_err(|e| e.to_string())?;
    println!("{}", hex(&ct));
    Ok(())
}

fn cmd_oaep_decrypt(args: &[String]) -> Result<(), String> {
    let [n, d, ct_hex, ..] = args else {
        return Err("oaep-decrypt needs <n> <d> <hex> [label]".into());
    };
    let sk = PrivateKey {
        n: parse_int(n, "n")?,
        d: parse_int(d, "d")?,
    };
    let ct = unhex(ct_hex)?;
    let pt = oaep::decrypt(&sk, &ct, label_arg(args, 3)).map_err(|e| e.to_string())?;
    println!("{}", String::from_utf8_lossy(&pt));
    Ok(())
}

fn cmd_demo() -> Result<(), String> {
    eprintln!("{WARNING}\n");
    let kp = generate_keypair(1024).map_err(|e| e.to_string())?;
    println!("generated 1024-bit key");
    println!("n = {}", kp.public.n);
    println!("e = {}\n", kp.public.e);

    let m = BigUint::from(2_868_847u32); // nod to the original demo's n
    println!("message m       = {m}");
    let c = encrypt(&kp.public, &m).map_err(|e| e.to_string())?;
    println!("ciphertext c    = {c}");
    let back = decrypt(&kp.private, &c).map_err(|e| e.to_string())?;
    println!("decrypted m'    = {back}");
    assert_eq!(m, back);

    let s = sign(&kp.private, &m).map_err(|e| e.to_string())?;
    println!("signature s     = {s}");
    println!("verify(m, s)    = {}", verify(&kp.public, &m, &s));
    println!("verify(m+1, s)  = {}", verify(&kp.public, &(&m + 1u32), &s));

    let text = b"the modulus remains";
    let ct = rsa_demo::encrypt_bytes(&kp.public, text).map_err(|e| e.to_string())?;
    let pt = rsa_demo::decrypt_bytes(&kp.private, &ct, text.len()).map_err(|e| e.to_string())?;
    println!("\nbyte roundtrip  = {:?}", String::from_utf8_lossy(&pt));
    Ok(())
}

fn cmd_oaep_demo() -> Result<(), String> {
    eprintln!("{WARNING}\n");
    let kp = generate_keypair(2048).map_err(|e| e.to_string())?;
    println!("generated 2048-bit key (k = 256 bytes)\n");

    let msg = b"OAEP: randomized, non-malleable padded RSA";
    println!("message         = {:?}", String::from_utf8_lossy(msg));

    // encrypt the same message twice to show randomization
    let c1 = oaep::encrypt(&kp.public, msg, b"").map_err(|e| e.to_string())?;
    let c2 = oaep::encrypt(&kp.public, msg, b"").map_err(|e| e.to_string())?;
    println!("ciphertext #1   = {}...", hex(&c1[..16]));
    println!("ciphertext #2   = {}...", hex(&c2[..16]));
    println!("same plaintext, different ciphertext: {}", c1 != c2);

    let pt = oaep::decrypt(&kp.private, &c1, b"").map_err(|e| e.to_string())?;
    println!("decrypted       = {:?}", String::from_utf8_lossy(&pt));
    assert_eq!(&pt, msg);

    // show that a single flipped bit is rejected (unlike textbook RSA)
    let mut tampered = c1;
    tampered[40] ^= 0x01;
    match oaep::decrypt(&kp.private, &tampered, b"") {
        Ok(_) => println!("tampered accepted (BUG)"),
        Err(e) => println!("tampered rejected: {e}"),
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        usage();
        return ExitCode::FAILURE;
    };

    // `verify` maps signature validity to the exit code; every other command
    // maps Ok -> success and Err -> a printed message plus failure.
    let result = match cmd.as_str() {
        "keygen" => cmd_keygen(rest),
        "encrypt" => cmd_encrypt(rest),
        "decrypt" => cmd_decrypt(rest),
        "sign" => cmd_sign(rest),
        "verify" => {
            return match cmd_verify(rest) {
                Ok(true) => ExitCode::SUCCESS,
                Ok(false) => ExitCode::FAILURE,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            };
        }
        "oaep-encrypt" => cmd_oaep_encrypt(rest),
        "oaep-decrypt" => cmd_oaep_decrypt(rest),
        "demo" => cmd_demo(),
        "oaep-demo" => cmd_oaep_demo(),
        _ => {
            usage();
            return ExitCode::FAILURE;
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
