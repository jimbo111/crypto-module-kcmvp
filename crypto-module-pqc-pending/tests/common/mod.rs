//! 공통 cross-check 유틸리티 — 3 oracle (liboqs / NIST ACVP / OpenSSL CLI) 공유.
//!
//! Rust integration test 관행: `tests/common/mod.rs` 는 test binary 가 아닌 공유 모듈.
//! 각 test 파일이 `mod common;` 로 import.

#![allow(dead_code)] // 일부 함수는 특정 oracle 만 사용 — feature gating 으로 unused 발생 가능.

// ---------------------------------------------------------------------------
// Hex 파싱 — NIST JSON 의 hex string ↔ Vec<u8>.
// ---------------------------------------------------------------------------

/// Hex string → Vec<u8>. 대소문자 모두 수용. 잘못된 입력은 panic (test only).
pub fn hex_decode(s: &str) -> Vec<u8> {
    let s = s.trim();
    assert!(s.len() % 2 == 0, "hex string must be even length: len={}", s.len());
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i]);
        let lo = hex_nibble(bytes[i + 1]);
        out.push((hi << 4) | lo);
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex nibble: {b:#x}"),
    }
}

/// 32-byte byte slice → fixed array (test 내 unwrap 에 안전).
pub fn to_array_32(s: &[u8]) -> [u8; 32] {
    assert_eq!(s.len(), 32, "expected 32 bytes, got {}", s.len());
    let mut out = [0u8; 32];
    out.copy_from_slice(s);
    out
}

/// 64-byte byte slice → fixed array.
pub fn to_array_64(s: &[u8]) -> [u8; 64] {
    assert_eq!(s.len(), 64, "expected 64 bytes, got {}", s.len());
    let mut out = [0u8; 64];
    out.copy_from_slice(s);
    out
}

// ---------------------------------------------------------------------------
// Param set descriptor — 3 oracle 공통 사용.
// ---------------------------------------------------------------------------

/// FIPS 203 ML-KEM parameter set + 사이즈 메타 (oracle 가 알고리즘별 분기 시 사용).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlKemParam {
    Mlkem512,
    Mlkem768,
    Mlkem1024,
}

impl MlKemParam {
    pub fn name(&self) -> &'static str {
        match self {
            MlKemParam::Mlkem512 => "ML-KEM-512",
            MlKemParam::Mlkem768 => "ML-KEM-768",
            MlKemParam::Mlkem1024 => "ML-KEM-1024",
        }
    }

    /// FIPS 203 §6 Table 4: encapsulation key bytes.
    pub fn ek_bytes(&self) -> usize {
        match self {
            MlKemParam::Mlkem512 => 800,
            MlKemParam::Mlkem768 => 1184,
            MlKemParam::Mlkem1024 => 1568,
        }
    }

    /// FIPS 203 §6 Table 4: ciphertext bytes.
    pub fn ct_bytes(&self) -> usize {
        match self {
            MlKemParam::Mlkem512 => 768,
            MlKemParam::Mlkem768 => 1088,
            MlKemParam::Mlkem1024 => 1568,
        }
    }

    /// FIPS 203 §6: decapsulation key bytes (expanded form, OpenSSL/liboqs 사용).
    pub fn dk_bytes(&self) -> usize {
        match self {
            MlKemParam::Mlkem512 => 1632,
            MlKemParam::Mlkem768 => 2400,
            MlKemParam::Mlkem1024 => 3168,
        }
    }

    /// NIST JSON / OpenSSL `parameterSet` 문자열 ↔ enum.
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "ML-KEM-512" => Some(Self::Mlkem512),
            "ML-KEM-768" => Some(Self::Mlkem768),
            "ML-KEM-1024" => Some(Self::Mlkem1024),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Wrapper dispatch — 우리 sub-module 호출을 enum 으로 통일.
//
// 각 oracle 가 param 별 분기 없이 단일 호출로 우리 wrapper 사용 가능.
// ---------------------------------------------------------------------------

use crypto_module_pqc_pending::ml_kem::{mlkem512, mlkem768, mlkem1024, MlKemSharedSecret};

/// 결정적 keygen — `seed = d ∥ z` 64 byte. 반환: (ek_bytes, dk_handle).
/// dk_handle 은 후속 decap 에 사용 (각 sub-module 의 DecKey 타입).
pub enum DkHandle {
    Mlkem512(mlkem512::DecKey),
    Mlkem768(mlkem768::DecKey),
    Mlkem1024(mlkem1024::DecKey),
}

pub fn our_keygen(param: MlKemParam, seed: &[u8; 64]) -> (Vec<u8>, DkHandle) {
    match param {
        MlKemParam::Mlkem512 => {
            let (dk, ek) = mlkem512::keygen_from_seed(seed).expect("our keygen 512");
            (mlkem512::ek_to_bytes(&ek), DkHandle::Mlkem512(dk))
        }
        MlKemParam::Mlkem768 => {
            let (dk, ek) = mlkem768::keygen_from_seed(seed).expect("our keygen 768");
            (mlkem768::ek_to_bytes(&ek), DkHandle::Mlkem768(dk))
        }
        MlKemParam::Mlkem1024 => {
            let (dk, ek) = mlkem1024::keygen_from_seed(seed).expect("our keygen 1024");
            (mlkem1024::ek_to_bytes(&ek), DkHandle::Mlkem1024(dk))
        }
    }
}

/// 결정적 encap — ek bytes + 32-byte message → (ct_bytes, ss).
pub fn our_encap(param: MlKemParam, ek_bytes: &[u8], m: &[u8; 32]) -> (Vec<u8>, MlKemSharedSecret) {
    match param {
        MlKemParam::Mlkem512 => {
            let ek = mlkem512::ek_from_bytes(ek_bytes).expect("our ek_from_bytes 512");
            let (ct, ss) = mlkem512::encap_from_message(&ek, m).expect("our encap 512");
            (mlkem512::ct_to_bytes(&ct), ss)
        }
        MlKemParam::Mlkem768 => {
            let ek = mlkem768::ek_from_bytes(ek_bytes).expect("our ek_from_bytes 768");
            let (ct, ss) = mlkem768::encap_from_message(&ek, m).expect("our encap 768");
            (mlkem768::ct_to_bytes(&ct), ss)
        }
        MlKemParam::Mlkem1024 => {
            let ek = mlkem1024::ek_from_bytes(ek_bytes).expect("our ek_from_bytes 1024");
            let (ct, ss) = mlkem1024::encap_from_message(&ek, m).expect("our encap 1024");
            (mlkem1024::ct_to_bytes(&ct), ss)
        }
    }
}

/// Decap — handle + ct bytes → ss.
pub fn our_decap(handle: &DkHandle, ct_bytes: &[u8]) -> MlKemSharedSecret {
    match handle {
        DkHandle::Mlkem512(dk) => {
            let ct = mlkem512::ct_from_bytes(ct_bytes).expect("our ct_from_bytes 512");
            mlkem512::decap(dk, &ct).expect("our decap 512")
        }
        DkHandle::Mlkem768(dk) => {
            let ct = mlkem768::ct_from_bytes(ct_bytes).expect("our ct_from_bytes 768");
            mlkem768::decap(dk, &ct).expect("our decap 768")
        }
        DkHandle::Mlkem1024(dk) => {
            let ct = mlkem1024::ct_from_bytes(ct_bytes).expect("our ct_from_bytes 1024");
            mlkem1024::decap(dk, &ct).expect("our decap 1024")
        }
    }
}

// ---------------------------------------------------------------------------
// 모든 3 param set 을 iterate 하는 헬퍼 — test 가 param 별 분기 없이 동일 흐름.
// ---------------------------------------------------------------------------

pub const ALL_PARAMS: &[MlKemParam] = &[
    MlKemParam::Mlkem512,
    MlKemParam::Mlkem768,
    MlKemParam::Mlkem1024,
];
