//! [CTR_DRBG] SP 800-90A §10.2 — generic over block cipher.
//!
//! See `trait_def::DrbgBlockCipher` for the backend contract.

pub mod trait_def;
pub mod core;
pub mod df;
pub mod aes_backend;
pub mod lea_backend;
pub mod aria_backend;

// SEED (6c, 2026-04-27) 와 HIGHT (6d, 2026-05-02) 모두 정식 활성. 5 백엔드 가족 완성.
pub mod seed_backend;
pub mod hight_backend;

#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "kcavp"))] // 기본 빌드는 crate 경로로 직접 참조한다
pub use trait_def::{BlockCipherKind, DrbgBlockCipher};
pub use core::Drbg;

/// 운영 진입점 — AES-256 백엔드 CTR_DRBG. KCMVP 검증 대상.
pub type KcmvpDrbg = Drbg<crate::core::aes::AesKey256>;
