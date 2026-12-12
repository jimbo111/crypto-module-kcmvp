//! # crypto-module-pqc-pending
//!
//! ⚠️ **KCMVP boundary 외부 — 비검증대상 알고리즘 격리 crate.**
//!
//! NCSC kcmvp.or.kr 검증대상 목록 (블록암호 / 해시 / RNG / 전자서명 / 공개키암호 /
//! 메시지인증 / 키설정 / 키유도) 에 PQC 가 등재되기 전까지 본 crate 는 root
//! `crypto-module` 의 cryptographic boundary **밖** 에 있으며, root 가 본 crate 를
//! **의존하지 않는다** (Cargo.toml `[dependencies]` 에 부재).
//!
//! 본 crate 는 RustCrypto `ml-kem` v0.3 + `ml-dsa` v0.1 (lock: 0.1.1) 의 thin wrapper —
//! 호출자가 외부에서 seed bytes 를 직접 주입하므로 root 의 `KcmvpDrbg` 같은
//! 모듈-내부 타입에 의존하지 않는다.
//!
//! ## 통합 절차 (NCSC 검증대상 등재 시)
//!
//! 1. root `crypto-module/Cargo.toml` 에 본 crate path dependency 추가
//! 2. root 가 KcmvpDrbg 에서 seed 추출 → 본 crate 의 `*_from_seed` 호출
//! 3. root `Engine` 에 `ml_dsa65_*` + `hybrid_kex_*` API 추가 (NCSC 하이브리드 원칙)
//!
//! ## 표준
//! - FIPS 203 (Module-Lattice-Based KEM) — **ML-KEM-512 / 768 / 1024** (3 parameter sets)
//! - FIPS 204 (Module-Lattice-Based Digital Signature) — ML-DSA-65

pub mod ml_dsa;
pub mod ml_kem;

// Cross-check oracle 들 (liboqs / NIST ACVP / OpenSSL CLI / Python cryptography) 은 `tests/` 디렉터리의
// integration test 로 분리 — 각 oracle 별도 binary, feature flag 로 활성화.
//   - `tests/cross_check_liboqs.rs`       (feature: liboqs-interop)
//   - `tests/cross_check_nist_acvp.rs`    (feature: nist-acvp-vectors)
//   - `tests/cross_check_openssl_cli.rs`  (feature: openssl-cli-interop)
//   - `tests/cross_check_python_openssl.rs` (feature: python-oracle-interop)
// 모든 oracle 활성화: `--features all-cross-checks`. 자세한 사용법은 README 참조.
