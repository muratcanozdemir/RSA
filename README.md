# rsa_demo

RSA written out in Rust to show why padding matters: textbook RSA and RSAES-OAEP
side by side. Ported in spirit from a MATLAB toy written in high school.

**[Try it in your browser](https://muratcanozdemir.github.io/RSA/)**

> **Not for real use.** This is teaching code. To protect real data, use a
> reviewed library such as the `rsa` crate, `ring` or `rustls`.

## What it shows

| | Textbook RSA | RSAES-OAEP |
|---|---|---|
| Same message encrypted twice | identical ciphertexts | different ciphertexts |
| Altered ciphertext | changes predictably: multiply by 2^e and the number doubles | rejected |
| Multiplying two signatures | forges a third | not applicable: OAEP is encryption only |

In the [browser demo](https://muratcanozdemir.github.io/RSA/) you can watch the
repeated ciphertext, flip a bit in an OAEP ciphertext and forge a signature. The
crate is compiled to WebAssembly, and keys and messages stay on your machine.

## Install

Download a binary for Linux (x86_64, arm64), macOS (arm64) or Windows (x86_64)
from the [releases page](https://github.com/muratcanozdemir/RSA/releases). The
Linux builds need glibc 2.34 or newer.

Each file has a signed build provenance attestation. Check it before unpacking:

```sh
gh attestation verify rsa_demo-<version>-<target>.tar.gz --repo muratcanozdemir/RSA
tar -xzf rsa_demo-<version>-<target>.tar.gz
```

Or build from source with Rust 1.82 or newer:

```sh
cargo build --release      # binary at target/release/rsa_demo
```

## Command line

Two walkthroughs need no arguments:

```sh
rsa_demo demo              # textbook RSA, end to end
rsa_demo oaep-demo         # OAEP, with randomization and tamper rejection
```

To work with your own key:

```sh
rsa_demo keygen [bits]                          # default 2048; prints n, e, d

# RSAES-OAEP
rsa_demo oaep-encrypt <n> <e> <message> [label] # prints hex ciphertext
rsa_demo oaep-decrypt <n> <d> <hex> [label]     # label must match

# textbook RSA, for demonstration only
rsa_demo encrypt <n> <e> <message>              # prints length, then blocks
rsa_demo decrypt <n> <d> <len> <blocks..>
rsa_demo sign    <n> <d> <int>                  # raw signature, no hash
rsa_demo verify  <n> <e> <int> <sig>            # exit status 1 if invalid
```

Integers are decimal and OAEP ciphertext is hex. With a 2048-bit key, OAEP takes
messages of up to 190 bytes.

## Library

```toml
[dependencies]
rsa_demo = { git = "https://github.com/muratcanozdemir/RSA", tag = "v0.1.0" }
```

```rust
use rsa_demo::{generate_keypair, oaep};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = generate_keypair(2048)?;
    let ciphertext = oaep::encrypt(&keys.public, b"secret", b"")?;
    let plaintext = oaep::decrypt(&keys.private, &ciphertext, b"")?;
    assert_eq!(plaintext, b"secret");
    Ok(())
}
```

## Why even the OAEP path is unsafe

- `modpow` is not constant-time, so it leaks timing whatever the padding.
- The OAEP decoder returns early depending on where the padding is malformed,
  which opens the door to Manger's timing attack. It is written to be read.
- There is no RSA blinding and no protection against fault injection.
- OAEP is tested by round trips only, not yet against published test vectors or
  another implementation.

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
web/build.sh               # builds the demo into web/dist; serve it over HTTP
```

`web/build.sh` needs the `wasm32-unknown-unknown` target and `wasm-bindgen-cli`
at the version of `wasm-bindgen` in `web/Cargo.lock`.

| Path | Contents |
|---|---|
| `src/lib.rs` | primality testing, key generation, textbook operations |
| `src/oaep.rs` | RSAES-OAEP and MGF1 (RFC 8017), with SHA-256 from `sha2` |
| `src/main.rs` | command line |
| `web/` | WebAssembly bindings and the demo page |
| `matlab-impl/` | the original MATLAB toy, kept for history and unmaintained |

The original used a 22-bit modulus that factors instantly. This version generates
real-sized keys with a Miller-Rabin prime search and uses the public exponent
65537.

## License

[GNU AGPL v3](LICENSE).
