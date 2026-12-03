# Third-Party Notices

This repository has no licence file. All rights are reserved by the owner; nothing here grants rights to the project's own code.

No third-party source code is vendored. Rust dependencies are fetched by Cargo at build time under their own licences.

## Direct dependencies

Root crate `crypto-module`:

| crate | version | licence |
|---|---|---|
| `zeroize` | 1.8.2 | Apache-2.0 OR MIT |
| `getrandom` | 0.2.17 | MIT OR Apache-2.0 |
| `ml-kem` | 0.3.0 | Apache-2.0 OR MIT |
| `p224` | 0.13.2 | Apache-2.0 OR MIT |
| `crypto-bigint` | 0.7.11 | Apache-2.0 OR MIT |
| `aria` (dev only) | 0.2.0 | MIT OR Apache-2.0 |

Isolated crate `crypto-module-pqc-pending`:

| crate | version | licence |
|---|---|---|
| `ml-kem` | 0.3.0 | Apache-2.0 OR MIT |
| `ml-dsa` | 0.1.1 | Apache-2.0 OR MIT |
| `zeroize` | 1.8.2 | Apache-2.0 OR MIT |
| `serde`, `serde_json` (optional, tests) | 1.0.228, 1.0.149 | MIT OR Apache-2.0 |
| `oqs` (optional, tests) | 0.10.1 | MIT OR Apache-2.0 (per crates.io); links liboqs |

Transitive dependencies are dual MIT / Apache-2.0 except `generic-array` (MIT), `subtle` (BSD-3-Clause) and `unicode-ident` ((MIT OR Apache-2.0) AND Unicode-3.0). Run `cargo tree` for the exact set of a given build.

## Referenced work

- **go-krypto** (`RyuaNerin/go-krypto`, Apache License 2.0). The TTAK.KO-12.0001 domain-parameter generation in `src/core/dh_params.rs` (`ppgf`) is implemented to match `internal/kcdsa/ppgf.go` byte for byte, and its tests use the TTAK worked examples as listed in `kcdsa/testcases_ttak_test.go`. This code is compiled only in test and `kcavp` builds.
- **HIGHT implementations** (DenseLance/HIGHT-Python, MIT; OpenSoCPlus; Hacker-Code-J). Used only to cross-check byte ordering; some HIGHT test expectations were computed with DenseLance/HIGHT-Python.
- **Boyar–Peralta S-box circuit.** The table-free AES S-box (also used inside the ARIA and SEED circuits) implements the published 113-gate circuit by J. Boyar and R. Peralta.
- **NIST ACVP vectors.** `crypto-module-pqc-pending/tests/vectors/*.json` is a subset of `ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203` from `usnistgov/ACVP-Server`, a work of the U.S. National Institute of Standards and Technology, used under the terms of that repository.
- **Published test vectors** from FIPS 197, FIPS 180, FIPS 203, RFC 4231, RFC 4269, RFC 5794, RFC 6979, NIST CAVP, TTAK.KO-12.0223 and TTAK.KO-12.0001 are embedded as constants in the self-tests and unit tests.

OpenSSL, Python `cryptography`, `sympy` and liboqs are used only as external programs or optional test features for cross-checking.
