<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img alt="crypto-module-kcmvp: Cryptographic module targeting KCMVP" src=".github/assets/banner-light.svg" width="100%">
</picture>

A Rust cryptographic module written with the Korean KCMVP (Korea Cryptographic Module Validation Program) scheme as its target. Every service goes through one `CryptoEngine`, which runs an integrity test and known-answer self-tests at power-on and locks into an error state if any of them fails. It provides AES and the Korean block ciphers ARIA, LEA, SEED and HIGHT, GCM, KBKDF, ECDSA P-256, ECDH, FFDH and a hybrid ECDH + ML-KEM-768 key establishment, from Rust or through an optional C ABI.

> [!WARNING]
> Status: not submitted to KCMVP and not validated. It has not had an independent third-party audit.
>
> The crate is not published on crates.io (`publish = false`) and has no releases. Only the latest commit on `main` is supported.
>
> Never enable the `kcavp` feature in a build you ship. It is a test-tool build for the KCAVP runners: it makes the internal modules public and bypasses the self-test gate, so it is not the module. Cargo unifies features across the whole build, so if any crate in your dependency graph turns it on, it is on for every user of this crate. Check with `cargo tree -e features -i crypto-module`.
>
> Most source comments are in Korean.

## Algorithms

Services, all called through `CryptoEngine`:

| Service | Algorithm | Standard | Key or parameter sizes | Modes and notes |
|---|---|---|---|---|
| Block cipher | AES | FIPS 197, SP 800-38A | 128, 192, 256 | ECB, CBC (PKCS#7 or no padding), CTR, OFB, CFB, CFB-1 |
| Block cipher | ARIA | RFC 5794, KS X 1213-1 | 128, 192, 256 | Same modes as AES |
| Block cipher | LEA | TTAK.KO-12.0223 | 128, 192, 256 | Same modes as AES |
| Block cipher | SEED | RFC 4269 | 128 | Same modes as AES |
| Block cipher | HIGHT (64-bit block) | ISO/IEC 18033-3, TTAS.KO-12.0040 | 128 | Same modes as AES, plus CTR with a module-generated counter. No GCM |
| AEAD | AES-GCM | SP 800-38D | 256 | 96-bit nonce from the module DRBG, no associated data |
| AEAD | ARIA-GCM | SP 800-38D | 128, 192, 256 | As AES-GCM |
| AEAD | SEED-GCM | SP 800-38D | 128 | As AES-GCM |
| Key derivation | KBKDF, HMAC-SHA-256 counter mode | SP 800-108 Rev.1 | Output 1 to 8192 bytes | |
| Key derivation | Two-step KDF from a key-agreement secret | SP 800-56C Rev.2 | Output 1 to 8192 bytes | HMAC-SHA-256 extract, KBKDF expand. Label and context must be non-empty |
| Signature | ECDSA P-256 | FIPS 186-4, RFC 6979 | 256 | Deterministic nonces. Signing takes caller-supplied private key bytes |
| Key agreement | ECDH P-256, ECDH P-224 | SP 800-56A Rev.3 | 256, 224 | Full public-key validation on peer keys |
| Key agreement | FFDH | SP 800-56A Rev.3 | (p, q) = (2048, 224), (2048, 256), (3072, 256) | Caller-supplied domain parameters, checked for primality and subgroup membership |
| Hybrid key establishment | ECDH P-256 + ML-KEM-768, then KBKDF | FIPS 203 | 32-byte session key | ML-KEM-768 is used only here and is not exposed on its own |
| Key wrapping | AES-256-GCM | SP 800-38D | 256-bit KEK | Wraps ECDH, FFDH and hybrid private keys, bound to their public key |

Internal components. They are not exposed as `CryptoEngine` methods or C functions; there is no hashing, MAC or random-bytes service.

| Component | Used for |
|---|---|
| CTR_DRBG (SP 800-90A, AES-256) | Key generation, GCM nonces, HIGHT-CTR counters |
| SHA-224, SHA-256, SHA-384, SHA-512 (FIPS 180-4) | HMAC, ECDSA, self-tests |
| HMAC-SHA-256 | KBKDF, ECDSA (RFC 6979), integrity test |
| HMAC-SHA-512 | Self-tests only |
| SHA-3 / SHAKE | Inside ML-KEM only |

ML-DSA-65 is not a KCMVP validation target, so it lives in a separate, isolated crate in this workspace. The module does not depend on it.

## Install

The crate is not on crates.io. Add it as a git dependency pinned to a commit:

```toml
[dependencies]
crypto-module = { git = "https://github.com/jimbo111/crypto-module-kcmvp", rev = "<commit>" }
```

The package is `crypto-module` and the library is `crypto_module`.

Minimum Rust version: `Cargo.toml` sets no `rust-version`; the crate uses edition 2021. The dependency versions in the repository's `Cargo.lock` need Rust 1.87 or later (`crypto-bigint` 0.7.11). As a git dependency, your own lockfile decides the versions, and only `crypto-bigint` is pinned exactly; newer `ml-kem` 0.3.x releases need a newer compiler (0.3.8 needs 1.89).

## Usage

```rust
use crypto_module::CryptoEngine;

fn main() -> Result<(), &'static str> {
    // Runs the integrity test and the self-tests. On failure the engine
    // locks into ErrorCritical and every service is refused.
    let engine = CryptoEngine::new();
    engine.power_on()?;

    // Placeholder key. Load a real 32-byte key from your key store.
    let key_bytes = [0x42u8; 32];
    let key = engine.aes256_import_key(&key_bytes)?;

    // AES-256-GCM. The module draws the 96-bit nonce from its CTR_DRBG and
    // returns nonce (12) || ciphertext || tag (16).
    let package = engine.encrypt_aes_gcm(&key, b"attack at dawn")?;
    let plaintext = engine.decrypt_aes_gcm(&key, &package)?;
    assert_eq!(plaintext, b"attack at dawn");

    // A modified package fails authentication and returns no plaintext.
    let mut tampered = package.clone();
    tampered[12] ^= 1;
    assert_eq!(
        engine.decrypt_aes_gcm(&key, &tampered),
        Err("AES_GCM_DECRYPT_FAIL")
    );
    Ok(())
}
```

Errors are `&'static str` values: some are codes such as `AES_GCM_DECRYPT_FAIL`, others are Korean messages. `power_on()` can be called only once per engine, from the `PowerOff` state. After a failure the engine stays in `ErrorCritical` for the life of the process.

The raw mode functions (`aes_cbc_encrypt_pkcs7`, `lea_ctr_crypt`, and so on) take a caller-supplied IV or counter and are unauthenticated; use the GCM services unless you need interoperability with an existing format.

### C ABI

Build with `--features capi` to get the `cm_*` functions declared in `include/crypto_module.h`. The default build has no C ABI code and exports no symbols.

A capi build loaded as a shared library needs an integrity sidecar (`<path>.hmac`) next to the loaded file. Without it, `cm_power_on()` fails with `INTEGRITY_SIDECAR_REQUIRED`; if the library was loaded through a relative path, it fails with `INTEGRITY_MODULE_PATH_RELATIVE`. In both cases the engine locks into the error state for that process.

```bash
cargo build --release --locked --features capi
# The integrity_stamp tool that writes the sidecar builds only with the kcavp feature.
# Use a separate target directory so the tool does not mix with the module artifacts.
# kcavp is needed for this tool only.
cargo build --release --locked --features kcavp --bin integrity_stamp --target-dir target/tools
target/tools/release/integrity_stamp "$PWD/target/release/libcrypto_module.so"   # macOS: .dylib
```

The module looks for the sidecar next to the path the loader actually opened. If you install through a symbolic link, put it next to the link; if you rename the file, name the sidecar `<new name>.hmac`. Rebuilding or modifying the library file requires a new sidecar.

## Security

| Property | Status |
|---|---|
| Constant time | No block cipher indexes a table with secret data. AES uses AES-NI or ARMv8 AES when the CPU has them and otherwise a table-free Boyar–Peralta S-box circuit; ARIA and SEED compute their S-boxes as Boolean circuits; LEA and HIGHT are ARX. GHASH is branch-free, and GCM tag and PKCS#7 padding checks are constant time. P-256 scalar multiplication uses a constant-time table select. P-224, FFDH arithmetic and ML-KEM rely on the upstream `p224`, `crypto-bigint` and `ml-kem` crates. These properties were checked only from the shape of x86_64 release machine code (`scripts/check_*.sh`) and from aarch64 cross-compiled output; execution time was not measured. |
| Zeroization | `SecretKey`, ECDH and FFDH private keys, shared secrets and `HybridSessionKey` hold their secrets on the heap and wipe them on drop. The DRBG state is destroyed when the engine enters `ErrorCritical`. ECDSA signing, ECDH and FFDH key generation, and key wrapping overwrite their dead stack frames after returning. Not wiped: buffers the caller owns (key bytes passed to the import functions, raw keys passed to the ARIA, LEA, SEED and HIGHT services, returned plaintext), and C key handles that are never freed. Memory is not locked (`mlock` is not used), so swap and core dumps can hold secrets. |
| Randomness | Internal CTR_DRBG (SP 800-90A, AES-256), seeded at `power_on()` from the OS through `getrandom`, mixed with RDRAND on x86_64 when available, with SP 800-90B repetition-count and adaptive-proportion health tests. Reseeds automatically, and reseeds in a child process when it sees a new process ID. That check misses PID reuse, PID namespaces, VM snapshots and fork from a multithreaded process; create and power on the engine after `fork`, or `exec`. IVs and counters for the raw mode functions are caller-supplied and must never repeat under one key. |
| Authentication | AES-GCM, ARIA-GCM, SEED-GCM and key wrapping are authenticated; decryption checks the tag before decrypting and returns no plaintext on failure. GCM services take no associated data. ECB, CBC, CTR, OFB, CFB, CFB-1 and HIGHT-CTR are unauthenticated. `ecdsa_p256_verify` returns `Ok(false)` for an invalid signature, so check the value. |
| Unsafe code | No `#![forbid(unsafe_code)]`. The default build uses `unsafe` for the AES-NI and ARMv8 AES intrinsics after runtime CPU detection (`src/core/aes.rs`), for RDRAND (`src/rng/entropy.rs`) and for `dladdr` to locate the module image (`src/core/integrity.rs`). The `capi` feature adds the C ABI in `src/capi.rs`. `scripts/check_capi.sh` checks that `unsafe` stays in these files. |
| no_std | No. The crate uses `std` (locks, process ID, file access for the integrity test) and `getrandom`. |
| Audit | Not independently audited. |

Known limitations, in full in [SECURITY.md](SECURITY.md):

- The integrity test detects corruption, not deliberate tampering: its HMAC key is a public constant in the source.
- The binary image check is skipped when the module cannot find its own file, on non-Unix builds, and for a statically linked host with no sidecar, which includes the usual Rust dependency use. The source-based integrity test still runs.
- GCM does not count encryptions per key. With random nonces, keep each key, including a key-wrapping KEK, to at most 2^32 encryptions.
- A wrapped key blob is only as confidential as the KEK the caller provides.
- `DhPrivateKey` does not remember its group. `dh_agree` checks only that the key is in [1, q-1], so pass the same `DhParams` the key was made with.
- Power and EM analysis and fault injection are out of scope (security level 1). So is other code in the same process.
- The C ABI cannot detect false length arguments.
- Hybrid key generation uses about 80 KiB of stack.
- Tested on Linux x86_64 with rustc 1.97.0. For aarch64, only the cross-compiled output was inspected.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Testing

```bash
cargo build --release --locked
cargo test --workspace                              # module and the isolated PQC crate
cargo test --features capi --test capi              # C ABI
cargo test --features kcavp --test kcavp_tooling    # KCAVP runner tooling
```

On 2026-12-12 (macOS arm64, rustc 1.97.1), `cargo test --workspace` passed 922 tests with 5 ignored. The `capi` and `kcavp_tooling` tests passed 25 and 26 tests.

Vectors in the repository:

- Known-answer vectors from FIPS 197, FIPS 180, FIPS 203, RFC 4231, RFC 4269, RFC 5794, RFC 6979, NIST CAVP, TTAK.KO-12.0223 and TTAK.KO-12.0001, embedded as constants in the self-tests and unit tests.
- A subset of the NIST ACVP `ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203` vectors (the first three tests of each group) in the isolated PQC crate's `tests/vectors/`. They run with that crate's `nist-acvp-vectors` feature: keyGen, encapsulation, encapsulation-key check and decapsulation (against the upstream `ml-kem` primitive) run; the decapsulation-key check does not.

Other checks:

- `cargo test --lib --features external-xcheck` compares outputs byte for byte with the OpenSSL CLI and Python `cryptography`. Tests skip if those tools are missing.
- `scripts/check_*.sh` disassemble the release artifacts to check constant-time structure and secret wiping (x86_64 Linux). `scripts/check_aarch64.sh` repeats several of these checks on a cross-compiled aarch64 build.

## Related crates

| Crate | What it is | Builds on |
|---|---|---|
| [sha2-kcmvp](https://github.com/jimbo111/sha2-kcmvp) | SHA-224, SHA-256, SHA-384 and SHA-512 | Standalone |
| [hight-kcmvp](https://github.com/jimbo111/hight-kcmvp) | HIGHT-128 lightweight block cipher | Standalone |
| [aes-kcmvp](https://github.com/jimbo111/aes-kcmvp) | AES with the SP 800-38A modes and GCM | Standalone |
| [kor-block-ciphers](https://github.com/jimbo111/kor-block-ciphers) | AES, ARIA, LEA, SEED and HIGHT block ciphers | Standalone |
| [ctr-drbg-kcmvp](https://github.com/jimbo111/ctr-drbg-kcmvp) | SP 800-90A CTR_DRBG over five block ciphers | kor-block-ciphers |
| **crypto-module-kcmvp** (this repository) | Cryptographic module targeting KCMVP | Standalone (uses RustCrypto ml-kem, p224, crypto-bigint) |
| [pqc-he-rust](https://github.com/jimbo111/pqc-he-rust) | SLH-DSA signatures and BFV homomorphic encryption | Standalone |

## License

MIT. See [LICENSE](LICENSE). Dependencies and referenced third-party work are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
