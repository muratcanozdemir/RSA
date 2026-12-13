# rsa_demo

An educational RSA implementation in Rust. Ported in spirit from a MATLAB toy
originally written in high school.

## ⚠️ Not for real use

This crate provides **two** RSA encryption modes so the difference is the lesson:

- **Textbook RSA** (`encrypt`/`decrypt`): raw `m^e mod n`. Deterministic,
  malleable, no padding. Included to demonstrate *why* it is unsafe — identical
  plaintexts give identical ciphertexts and signatures forge via the
  multiplicative property.
- **RSAES-OAEP** (`oaep::encrypt`/`oaep::decrypt`): randomized, non-malleable
  padded encryption per RFC 8017. A fresh random seed per message; tampering and
  wrong labels are rejected.

Even the OAEP path is **demo-grade, not production-grade**:

- `modpow` is not constant-time — it leaks timing regardless of padding.
- The OAEP decoder branches on *where* padding is malformed, which leaks via
  timing (the Manger attack). A hardened decoder computes a single failure flag
  without early return. This one is written to be readable, and says so in
  `oaep.rs`.
- No RSA blinding, no fault-injection resistance.

For anything real, use a reviewed library (the `rsa` crate with OAEP/PSS,
`ring`, or `rustls`). This code exists to make the math legible.

## What changed from the original

The MATLAB version used a 22-bit modulus (primes drawn from the 50 largest
below 2000), so `n` factored instantly and `e` was derived deterministically
from `n`. It also hardcoded Windows paths (`c:\temp\...`, `HOMEDRIVE`) and
depended on prebuilt MEX binaries not present in the repo. This rewrite:

- generates real-sized keys (default 2048-bit) with a probabilistic prime search;
- uses the standard public exponent 65537;
- is platform-independent, no external binaries;
- keeps sign/verify but drops the original's signature-expiry and key-file
  registry machinery (that was app plumbing, not RSA).

## Demo and downloads

- [Try it in your browser](https://muratcanozdemir.github.io/RSA/). The crate is
  compiled to WebAssembly and nothing leaves the page.
- Prebuilt binaries are on the
  [releases page](https://github.com/muratcanozdemir/RSA/releases). Each has a
  signed build provenance attestation:

  ```
  gh attestation verify rsa_demo-<version>-<target>.tar.gz --repo muratcanozdemir/RSA
  ```

To build the demo page locally, run `web/build.sh`, then serve `web/dist` over HTTP.

## Build

```
cargo build --release
cargo test
```

`matlab-impl/` holds the original MATLAB toy. It is kept for history and is not
maintained.

## Usage

```
rsa_demo keygen [bits]                    # default 2048

# textbook RSA (demonstration only)
rsa_demo encrypt <n> <e> <message>        # prints len + ciphertext blocks
rsa_demo decrypt <n> <d> <len> <blocks..>
rsa_demo sign    <n> <d> <int>            # raw signature, no hash
rsa_demo verify  <n> <e> <int> <sig>

# RSAES-OAEP (randomized, non-malleable)
rsa_demo oaep-encrypt <n> <e> <message> [label]   # -> hex ciphertext
rsa_demo oaep-decrypt <n> <d> <hex>     [label]

# walkthroughs
rsa_demo demo                             # textbook end-to-end
rsa_demo oaep-demo                        # OAEP end-to-end, shows randomization
```

Big integers are decimal; OAEP ciphertext is hex. The optional `label` is
OAEP's L parameter (must match between encrypt and decrypt; empty is the
common default).

### OAEP example

```
$ rsa_demo keygen 2048         # capture n, e, d
$ rsa_demo oaep-encrypt <n> <e> "secret" ctx1
a3f1...                        # 512 hex chars = 256-byte block
$ rsa_demo oaep-decrypt <n> <d> a3f1... ctx1
secret
$ rsa_demo oaep-decrypt <n> <d> a3f1... wrong-label
error: OAEP decode error (malformed padding)   # rejected
```

## Dependencies

- `num-bigint` — arbitrary-precision integers. Hand-rolling bigint modexp/gcd
  for a crypto demo means writing exactly the code most prone to subtle bugs,
  which defeats "correct". The RSA logic (keygen, primality, modpow) is written
  out; only the arbitrary-precision plumbing is delegated.
- `num-integer`, `num-traits` — gcd and extended-gcd traits over BigInt.
- `sha2` (0.10) — SHA-256 for OAEP's MGF1 and lHash. MGF1 and the OAEP block
  layout are written out; the hash primitive is not, because hand-rolling
  SHA-256 is ~200 lines of bit-twiddling that teaches nothing about OAEP and is
  a bug farm. Pinned to 0.10 (the widely-targeted stable line) rather than 0.11,
  which changed the trait API.
- `rand` (0.8) — pinned to match `num-bigint`'s own rand dependency, avoiding a
  duplicate rand version in the tree.

## License

Same as the original repository (see LICENSE).
