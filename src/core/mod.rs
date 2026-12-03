//! [Cryptographic Boundary] 핵심 암호 알고리즘 구역

pub mod aes;
pub mod lea;
pub mod aria;
pub mod seed;
pub mod hight;
pub mod hash;
pub mod mac;
pub mod kbkdf;
pub mod ecdsa;
pub mod ecdh;
pub mod ecdh_p224;
// 우선순위 7d — FFDH (P2048/P3072) for KCMVP 키 설정 카테고리.
pub mod dh;
pub mod dh_params;
// 우선순위 9 — 하이브리드 키 설정 (ECDH ∥ ML-KEM-768 → KBKDF).
// ml_kem 은 pub(crate) 만 — NCSC 원칙 (ML-KEM 단독 사용 금지) 강제.
pub(crate) mod ml_kem;
pub mod hybrid_kex;
pub mod self_test;
// 우선순위 10 — 모듈 무결성 시험 (KCMVP §10.6).
// build.rs 가 OUT_DIR 에 생성한 HMAC + canonical bytes 를 런타임 재계산.
pub mod integrity;
