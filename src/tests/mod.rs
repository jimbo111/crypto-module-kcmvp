//! [KATS] 자가시험용 기지답안 테스트 벡터

pub mod cavp_vectors;

// 외부 검증 모듈 (OpenSSL / Python cryptography) 와의 byte-exact cross-check.
#[cfg(feature = "external-xcheck")]
mod external_xcheck;

// 무작위 차분(differential) 교차검증 — 무작위 케이스를 외부 oracle 로 재계산·비교.
#[cfg(feature = "external-xcheck")]
mod external_xcheck_diff;

// ML-KEM-768 / 하이브리드 KEX — 독립 구현(OpenSSL ≥ 3.5, Python cryptography 번들) 교차검증.
#[cfg(feature = "external-xcheck")]
mod external_xcheck_pqc;
