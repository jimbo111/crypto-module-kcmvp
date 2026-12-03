//! 국산 알고리즘 SEED-128 (RFC 4269 / KS X 1213 / TTAS.KO-12.0004)
//!
//! - 블록: 128비트, 키: 128비트, 라운드: 16 (Feistel)
//! - **워드 순서: Big-endian** (LEA 의 LE 와 다름 — 가장 위험한 divergence)
//! - F = `R0' = E + D, R1' = E` where `C = G(A^B), D = G(C+A), E = G(D+C)`
//!   (A = R0^Ki0, B = R1^Ki1)
//! - G = S0/S1 sboxes + 4-byte 선형 결합 (마스크 m0..m3)
//! - **표 조회 없음**: S-box 는 불 회로로 계산한다 (블록 경로·키 스케줄 모두). 상태·키로
//!   색인하는 메모리 접근과 비밀 의존 분기가 없다. RFC 의 표는 시험 전용 오라클로만 남아 있다.
//!
//! ## 모드
//! ECB / CBC (PKCS#7 + nopad) / CTR / OFB / CFB{1,8,64,128} / GCM.
//! 블록 16바이트로 AES generic mode helper 그대로 재사용.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

// RFC 4269 §2.3 — Key schedule constants (1-indexed in RFC, 0-indexed here)
const KC: [u32; 16] = [
    0x9E3779B9, 0x3C6EF373, 0x78DDE6E6, 0xF1BBCDCC,
    0xE3779B99, 0xC6EF3733, 0x8DDE6E67, 0x1BBCDCCF,
    0x3779B99E, 0x6EF3733C, 0xDDE6E678, 0xBBCDCCF1,
    0x779B99E3, 0xEF3733C6, 0xDE6E678D, 0xBCDCCF1B,
];

// RFC 4269 §2.2 — G function masks
const M0: u8 = 0xFC;
const M1: u8 = 0xF3;
const M2: u8 = 0xCF;
const M3: u8 = 0x3F;

// RFC 4269 §A.1 — S-Box S0 (256 bytes). 시험 전용: 운영 코드는 불 회로(`sbox_lanes32/64`)를 쓴다.
#[cfg(test)]
const S0: [u8; 256] = [
    0xA9, 0x85, 0xD6, 0xD3, 0x54, 0x1D, 0xAC, 0x25, 0x5D, 0x43, 0x18, 0x1E, 0x51, 0xFC, 0xCA, 0x63,
    0x28, 0x44, 0x20, 0x9D, 0xE0, 0xE2, 0xC8, 0x17, 0xA5, 0x8F, 0x03, 0x7B, 0xBB, 0x13, 0xD2, 0xEE,
    0x70, 0x8C, 0x3F, 0xA8, 0x32, 0xDD, 0xF6, 0x74, 0xEC, 0x95, 0x0B, 0x57, 0x5C, 0x5B, 0xBD, 0x01,
    0x24, 0x1C, 0x73, 0x98, 0x10, 0xCC, 0xF2, 0xD9, 0x2C, 0xE7, 0x72, 0x83, 0x9B, 0xD1, 0x86, 0xC9,
    0x60, 0x50, 0xA3, 0xEB, 0x0D, 0xB6, 0x9E, 0x4F, 0xB7, 0x5A, 0xC6, 0x78, 0xA6, 0x12, 0xAF, 0xD5,
    0x61, 0xC3, 0xB4, 0x41, 0x52, 0x7D, 0x8D, 0x08, 0x1F, 0x99, 0x00, 0x19, 0x04, 0x53, 0xF7, 0xE1,
    0xFD, 0x76, 0x2F, 0x27, 0xB0, 0x8B, 0x0E, 0xAB, 0xA2, 0x6E, 0x93, 0x4D, 0x69, 0x7C, 0x09, 0x0A,
    0xBF, 0xEF, 0xF3, 0xC5, 0x87, 0x14, 0xFE, 0x64, 0xDE, 0x2E, 0x4B, 0x1A, 0x06, 0x21, 0x6B, 0x66,
    0x02, 0xF5, 0x92, 0x8A, 0x0C, 0xB3, 0x7E, 0xD0, 0x7A, 0x47, 0x96, 0xE5, 0x26, 0x80, 0xAD, 0xDF,
    0xA1, 0x30, 0x37, 0xAE, 0x36, 0x15, 0x22, 0x38, 0xF4, 0xA7, 0x45, 0x4C, 0x81, 0xE9, 0x84, 0x97,
    0x35, 0xCB, 0xCE, 0x3C, 0x71, 0x11, 0xC7, 0x89, 0x75, 0xFB, 0xDA, 0xF8, 0x94, 0x59, 0x82, 0xC4,
    0xFF, 0x49, 0x39, 0x67, 0xC0, 0xCF, 0xD7, 0xB8, 0x0F, 0x8E, 0x42, 0x23, 0x91, 0x6C, 0xDB, 0xA4,
    0x34, 0xF1, 0x48, 0xC2, 0x6F, 0x3D, 0x2D, 0x40, 0xBE, 0x3E, 0xBC, 0xC1, 0xAA, 0xBA, 0x4E, 0x55,
    0x3B, 0xDC, 0x68, 0x7F, 0x9C, 0xD8, 0x4A, 0x56, 0x77, 0xA0, 0xED, 0x46, 0xB5, 0x2B, 0x65, 0xFA,
    0xE3, 0xB9, 0xB1, 0x9F, 0x5E, 0xF9, 0xE6, 0xB2, 0x31, 0xEA, 0x6D, 0x5F, 0xE4, 0xF0, 0xCD, 0x88,
    0x16, 0x3A, 0x58, 0xD4, 0x62, 0x29, 0x07, 0x33, 0xE8, 0x1B, 0x05, 0x79, 0x90, 0x6A, 0x2A, 0x9A,
];

// RFC 4269 §A.1 — S-Box S1 (256 bytes). 시험 전용.
#[cfg(test)]
const S1: [u8; 256] = [
    0x38, 0xE8, 0x2D, 0xA6, 0xCF, 0xDE, 0xB3, 0xB8, 0xAF, 0x60, 0x55, 0xC7, 0x44, 0x6F, 0x6B, 0x5B,
    0xC3, 0x62, 0x33, 0xB5, 0x29, 0xA0, 0xE2, 0xA7, 0xD3, 0x91, 0x11, 0x06, 0x1C, 0xBC, 0x36, 0x4B,
    0xEF, 0x88, 0x6C, 0xA8, 0x17, 0xC4, 0x16, 0xF4, 0xC2, 0x45, 0xE1, 0xD6, 0x3F, 0x3D, 0x8E, 0x98,
    0x28, 0x4E, 0xF6, 0x3E, 0xA5, 0xF9, 0x0D, 0xDF, 0xD8, 0x2B, 0x66, 0x7A, 0x27, 0x2F, 0xF1, 0x72,
    0x42, 0xD4, 0x41, 0xC0, 0x73, 0x67, 0xAC, 0x8B, 0xF7, 0xAD, 0x80, 0x1F, 0xCA, 0x2C, 0xAA, 0x34,
    0xD2, 0x0B, 0xEE, 0xE9, 0x5D, 0x94, 0x18, 0xF8, 0x57, 0xAE, 0x08, 0xC5, 0x13, 0xCD, 0x86, 0xB9,
    0xFF, 0x7D, 0xC1, 0x31, 0xF5, 0x8A, 0x6A, 0xB1, 0xD1, 0x20, 0xD7, 0x02, 0x22, 0x04, 0x68, 0x71,
    0x07, 0xDB, 0x9D, 0x99, 0x61, 0xBE, 0xE6, 0x59, 0xDD, 0x51, 0x90, 0xDC, 0x9A, 0xA3, 0xAB, 0xD0,
    0x81, 0x0F, 0x47, 0x1A, 0xE3, 0xEC, 0x8D, 0xBF, 0x96, 0x7B, 0x5C, 0xA2, 0xA1, 0x63, 0x23, 0x4D,
    0xC8, 0x9E, 0x9C, 0x3A, 0x0C, 0x2E, 0xBA, 0x6E, 0x9F, 0x5A, 0xF2, 0x92, 0xF3, 0x49, 0x78, 0xCC,
    0x15, 0xFB, 0x70, 0x75, 0x7F, 0x35, 0x10, 0x03, 0x64, 0x6D, 0xC6, 0x74, 0xD5, 0xB4, 0xEA, 0x09,
    0x76, 0x19, 0xFE, 0x40, 0x12, 0xE0, 0xBD, 0x05, 0xFA, 0x01, 0xF0, 0x2A, 0x5E, 0xA9, 0x56, 0x43,
    0x85, 0x14, 0x89, 0x9B, 0xB0, 0xE5, 0x48, 0x79, 0x97, 0xFC, 0x1E, 0x82, 0x21, 0x8C, 0x1B, 0x5F,
    0x77, 0x54, 0xB2, 0x1D, 0x25, 0x4F, 0x00, 0x46, 0xED, 0x58, 0x52, 0xEB, 0x7E, 0xDA, 0xC9, 0xFD,
    0x30, 0x95, 0x65, 0x3C, 0xB6, 0xE4, 0xBB, 0x7C, 0x0E, 0x50, 0x39, 0x26, 0x32, 0x84, 0x69, 0x93,
    0x37, 0xE7, 0x24, 0xA4, 0xCB, 0x53, 0x0A, 0x87, 0xD9, 0x4C, 0x83, 0x8F, 0xCE, 0x3B, 0x4A, 0xB7,
];

#[inline(always)]
fn load_u32_be(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

#[inline(always)]
fn store_u32_be(out: &mut [u8], x: u32) {
    out[..4].copy_from_slice(&x.to_be_bytes());
}

// ============================================================================
// S-box — 표 없는 불 회로
// ============================================================================
//
// RFC 4269 §2.2: S0(x) = A0·x^247 ⊕ 0xA9, S1(x) = A1·x^251 ⊕ 0x38, 체는
// GF(2)[x]/(x^8+x^6+x^5+x+1) (= 0x163, AES 의 0x11B 가 **아니다**).
// x^247 = (x⁻¹)^8, x^251 = (x⁻¹)^4 이고 제곱은 GF(2)-선형이므로 두 S-box 모두
//   (선형) ∘ 역원 ∘ (선형) ⊕ 상수
// 꼴이다. 역원은 AES 체의 Boyar–Peralta 회로(`core::aes::bp113_sbox!` 의 비선형 중간층,
// AND 32 + XOR 30)를 쓰고, 두 체 사이의 동형 T (0x163 의 근 0x49 를 x 에 대응)는 위·아래
// 선형층에 접어 넣었다:
//   - 위쪽: 회로가 요구하는 22 개 선형식을 SEED 입력 비트로 다시 쓴 것 (XOR 27).
//   - 아래쪽: 곱 18 개(z)에서 S0 의 8 비트와 S1 의 8 비트를 내는 16×18 행렬 (XOR 59).
// 두 행렬은 손으로 옮긴 식이 아니라 RFC 표에서 GF(2) 선형계를 풀어 얻었고 (근 8 개 중
// XOR 수가 가장 적은 것 선택), 256 입력 × 모든 레인 전수 시험이 표와 대조한다
// (`seed_sbox_circuit_matches_tables_exhaustive_every_lane`).
//
// 각 "선"은 워드 하나이고 바이트마다 최하위 비트만 의미가 있다 (u32 = 4 바이트,
// u64 = 8 바이트 병렬). 짝수 레인(바이트 0, 2, …)은 S0, 홀수 레인은 S1 — G 함수의 배치
// 그대로다. 비밀로 색인하는 메모리 접근도 비밀 의존 분기도 없다.
//
// 선 값은 전부 호출자 소유 작업 버퍼 `s[$b..$b + SBOX_SCRATCH]` 에 둔다
// (0..22 위쪽 선형식, 22..40 곱 z, 40..63 아래쪽 공유 항, 63..75 위쪽 공유 항).
// `black_box` 는 값을 메모리에서 다시 읽게 해, 레지스터가 모자랄 때 컴파일러가 선 값을
// 이 함수의 (소거되지 않는) 스택에 spill 하는 것을 막는다. `scripts/check_seed_ct.sh` 가
// 기계어를 고정한다.

/// S-box 회로 작업 버퍼 길이 (선 75 개).
const SBOX_SCRATCH: usize = 75;

macro_rules! seed_sbox_lanes {
    ($(#[$attr:meta])* fn $name:ident($t:ty, len = $n:expr, base = $b:expr, even = $even:expr)) => {
        $(#[$attr])*
        fn $name(w: $t, s: &mut [$t; $n]) -> ($t, &mut [$t; $n]) {
            const EVEN: $t = $even;
            const ODD: $t = EVEN << 8;
            // 입력 비트 평면: x0 = 바이트의 최상위 비트 … x7 = 최하위 비트.
            let v0 = w >> 7;
            let v1 = w >> 6;
            let v2 = w >> 5;
            let v3 = w >> 4;
            let v4 = w >> 3;
            let v5 = w >> 2;
            let v6 = w >> 1;
            let v7 = w;
            // 위쪽 선형층 (체 동형 T 를 접어 넣은 22 개 선형식) — s[0..22].
            // 공유 항은 작업 버퍼(s[63..])에 두고 배리어 뒤에 다시 읽는다.
            s[$b + 63] = v2 ^ v3;
            s[$b + 64] = v0 ^ v1;
            s[$b + 65] = v4 ^ v7;
            s[$b + 66] = v5 ^ v6;
            s[$b + 67] = v5 ^ s[$b + 63];
            s[$b + 68] = s[$b + 64] ^ s[$b + 66];
            s[$b + 69] = v3 ^ s[$b + 65];
            s[$b + 70] = s[$b + 64] ^ s[$b + 65];
            s[$b + 71] = v6 ^ s[$b + 63];
            s[$b + 72] = v1 ^ v4;
            s[$b + 73] = v1 ^ v2;
            s[$b + 74] = v7 ^ s[$b + 64];
            let s = core::hint::black_box(s);
            s[$b] = s[$b + 70] ^ s[$b + 71];
            s[$b + 1] = s[$b + 69];
            s[$b + 2] = s[$b + 67] ^ s[$b + 70];
            s[$b + 3] = v3 ^ s[$b + 74];
            s[$b + 4] = s[$b + 74];
            s[$b + 5] = v0 ^ v7 ^ s[$b + 67];
            s[$b + 6] = v5 ^ s[$b + 69];
            s[$b + 7] = s[$b + 65] ^ s[$b + 68];
            s[$b + 8] = v5 ^ s[$b + 73];
            s[$b + 9] = v4 ^ s[$b + 67];
            s[$b + 10] = v5;
            s[$b + 11] = s[$b + 67];
            s[$b + 12] = v3;
            s[$b + 13] = s[$b + 72];
            s[$b + 14] = v3 ^ s[$b + 72];
            s[$b + 15] = v2 ^ s[$b + 68];
            s[$b + 16] = v3 ^ s[$b + 68];
            s[$b + 17] = s[$b + 63];
            s[$b + 18] = s[$b + 71];
            s[$b + 19] = s[$b + 73];
            s[$b + 20] = v4;
            s[$b + 21] = v0 ^ v3 ^ v4 ^ s[$b + 66];
            let s = core::hint::black_box(s);
            // 비선형층 (GF(2^8) 역원, Boyar–Peralta) — `core::aes::bp113_sbox!` 와 같은 식.
            let t2 = s[$b + 12] & s[$b + 15];
            let t3 = s[$b + 3] & s[$b + 6];
            let t4 = t3 ^ t2;
            let t5 = s[$b + 4] & s[$b];
            let t6 = t5 ^ t2;
            let t7 = s[$b + 13] & s[$b + 16];
            let t8 = s[$b + 5] & s[$b + 1];
            let t9 = t8 ^ t7;
            let t10 = s[$b + 2] & s[$b + 7];
            let t11 = t10 ^ t7;
            let t12 = s[$b + 9] & s[$b + 11];
            let t13 = s[$b + 14] & s[$b + 17];
            let t14 = t13 ^ t12;
            let t15 = s[$b + 8] & s[$b + 10];
            let t16 = t15 ^ t12;
            let t17 = t4 ^ t14;
            let t18 = t6 ^ t16;
            let t19 = t9 ^ t14;
            let t20 = t11 ^ t16;
            let t21 = t17 ^ s[$b + 20];
            let t22 = t18 ^ s[$b + 19];
            let t23 = t19 ^ s[$b + 21];
            let t24 = t20 ^ s[$b + 18];

            let t25 = t21 ^ t22;
            let t26 = t21 & t23;
            let t27 = t24 ^ t26;
            let t28 = t25 & t27;
            let t29 = t28 ^ t22;
            let t30 = t23 ^ t24;
            let t31 = t22 ^ t26;
            let t32 = t31 & t30;
            let t33 = t32 ^ t24;
            let t34 = t23 ^ t33;
            let t35 = t27 ^ t33;
            let t36 = t24 & t35;
            let t37 = t36 ^ t34;
            let t38 = t27 ^ t36;
            let t39 = t29 & t38;
            let t40 = t25 ^ t39;

            let t41 = t40 ^ t37;
            let t42 = t29 ^ t33;
            let t43 = t29 ^ t40;
            let t44 = t33 ^ t37;
            let t45 = t42 ^ t41;

            let s = core::hint::black_box(s);
            s[$b + 22] = t44 & s[$b + 15];
            s[$b + 23] = t37 & s[$b + 6];
            s[$b + 24] = t33 & s[$b];
            s[$b + 25] = t43 & s[$b + 16];
            s[$b + 26] = t40 & s[$b + 1];
            s[$b + 27] = t29 & s[$b + 7];
            s[$b + 28] = t42 & s[$b + 11];
            s[$b + 29] = t45 & s[$b + 17];
            s[$b + 30] = t41 & s[$b + 10];
            s[$b + 31] = t44 & s[$b + 12];
            s[$b + 32] = t37 & s[$b + 3];
            s[$b + 33] = t33 & s[$b + 4];
            s[$b + 34] = t43 & s[$b + 13];
            s[$b + 35] = t40 & s[$b + 5];
            s[$b + 36] = t29 & s[$b + 2];
            s[$b + 37] = t42 & s[$b + 9];
            s[$b + 38] = t45 & s[$b + 14];
            s[$b + 39] = t41 & s[$b + 8];
            let s = core::hint::black_box(s);

            // 아래쪽 선형층의 공유 항 — s[40..]. 변수 j < 18 은 z_j = s[22 + j].
            s[$b + 40] = s[$b + 26] ^ s[$b + 31];
            s[$b + 41] = s[$b + 23] ^ s[$b + 32];
            s[$b + 42] = s[$b + 30] ^ s[$b + 40];
            s[$b + 43] = s[$b + 37] ^ s[$b + 38];
            s[$b + 44] = s[$b + 29] ^ s[$b + 34];
            s[$b + 45] = s[$b + 24] ^ s[$b + 25];
            s[$b + 46] = s[$b + 28] ^ s[$b + 41];
            s[$b + 47] = s[$b + 42] ^ s[$b + 45];
            s[$b + 48] = s[$b + 33] ^ s[$b + 36];
            s[$b + 49] = s[$b + 43] ^ s[$b + 48];
            s[$b + 50] = s[$b + 27] ^ s[$b + 35];
            s[$b + 51] = s[$b + 38] ^ s[$b + 39];
            let s = core::hint::black_box(s);
            s[$b + 52] = s[$b + 22] ^ s[$b + 44];
            s[$b + 53] = s[$b + 43] ^ s[$b + 46];
            s[$b + 54] = s[$b + 33] ^ s[$b + 51];
            s[$b + 55] = s[$b + 23] ^ s[$b + 50];
            s[$b + 56] = s[$b + 24] ^ s[$b + 54];
            s[$b + 57] = s[$b + 22] ^ s[$b + 42];
            s[$b + 58] = s[$b + 47] ^ s[$b + 52];
            s[$b + 59] = s[$b + 47] ^ s[$b + 53];
            s[$b + 60] = s[$b + 30] ^ s[$b + 41];
            s[$b + 61] = s[$b + 31] ^ s[$b + 46];
            s[$b + 62] = s[$b + 44] ^ s[$b + 50];
            let s = core::hint::black_box(s);

            // 출력 비트 b: 짝수 레인은 S0 의 식, 홀수 레인은 S1 의 식.
            let mut out: $t = 0;
            out |= ((s[$b + 27] ^ s[$b + 53] ^ s[$b + 57]) & EVEN) | ((s[$b + 34] ^ s[$b + 40] ^ s[$b + 55] ^ s[$b + 56]) & ODD);
            out |= (((s[$b + 28] ^ s[$b + 49] ^ s[$b + 55] ^ s[$b + 57]) & EVEN) | ((s[$b + 48] ^ s[$b + 58]) & ODD)) << 1;
            let s = core::hint::black_box(s);
            out |= (((s[$b + 24] ^ s[$b + 44] ^ s[$b + 49] ^ s[$b + 60]) & EVEN) | (s[$b + 59] & ODD)) << 2;
            out |= (((s[$b + 34] ^ s[$b + 35] ^ s[$b + 46] ^ s[$b + 47]) & EVEN) | ((s[$b + 32] ^ s[$b + 42] ^ s[$b + 62]) & ODD)) << 3;
            let s = core::hint::black_box(s);
            out |= ((s[$b + 59] & EVEN) | ((s[$b + 45] ^ s[$b + 61] ^ s[$b + 62]) & ODD)) << 4;
            out |= (((s[$b + 36] ^ s[$b + 51] ^ s[$b + 52] ^ s[$b + 61]) & EVEN) | ((s[$b + 35] ^ s[$b + 54] ^ s[$b + 58]) & ODD)) << 5;
            let s = core::hint::black_box(s);
            out |= (((s[$b + 29] ^ s[$b + 56] ^ s[$b + 60]) & EVEN) | ((s[$b + 31] ^ s[$b + 35] ^ s[$b + 49]) & ODD)) << 6;
            out |= (((s[$b + 25] ^ s[$b + 26] ^ s[$b + 28] ^ s[$b + 36] ^ s[$b + 37] ^ s[$b + 39] ^ s[$b + 44]) & EVEN) | ((s[$b + 32] ^ s[$b + 34] ^ s[$b + 49]) & ODD)) << 7;
            // 상수항: 짝수 레인 S0[0] = 0xA9, 홀수 레인 S1[0] = 0x38.
            // 마지막 배리어를 지난 포인터를 돌려준다 — 호출자가 원래 포인터를 회로 내내 살려 두면
            // 레지스터 하나가 더 묶여 spill 이 생긴다.
            (out ^ (EVEN * 0xA9) ^ (ODD * 0x38), s)
        }
    };
}

/// 라운드 함수 작업 버퍼 (u32): `[0..4]` = L0 L1 R0 R1, `[4..6]` = 라운드키 Ki0 Ki1,
/// `[6..9]` = F 의 중간값 A, C, D, `[9..]` = S-box 회로.
const RW_KEY: usize = 4;
const RW_A: usize = 6;
const RW_C: usize = 7;
const RW_D: usize = 8;
const RW_SBOX: usize = 9;
const ROUND_WORK: usize = RW_SBOX + SBOX_SCRATCH;

/// 키 스케줄 작업 버퍼 (u64): `[0]` = Key0‖Key1, `[1]` = Key2‖Key3 (상위 32 비트가 앞 워드),
/// `[2..4]` = 방금 만든 두 라운드의 라운드키 (하위 32 비트 = Ki0, 상위 = Ki1),
/// `[4]` = 그 두 라운드의 상수 KC (공개값; 하위 = 앞 라운드), `[5..]` = 회로.
const KS_OUT: usize = 2;
const KS_KC: usize = 4;
const KS_SBOX: usize = 5;
const KS_WORK: usize = KS_SBOX + SBOX_SCRATCH;

seed_sbox_lanes! {
    /// 워드의 4 바이트에 S0, S1, S0, S1 (바이트 0 부터) 적용 — 라운드 함수용.
    #[inline(always)]
    fn sbox_lanes32(u32, len = ROUND_WORK, base = RW_SBOX, even = 0x0001_0001)
}

seed_sbox_lanes! {
    /// 같은 회로의 8 바이트 병렬판 — 키 스케줄의 G 두 개(Ki0, Ki1)를 한 번에 계산한다.
    #[inline(always)]
    fn sbox_lanes64(u64, len = KS_WORK, base = KS_SBOX, even = 0x0001_0001_0001_0001)
}

// G 함수 패킹 마스크 — RFC 4269 §2.2.
//
//   Z0 = (S0[X0] & m0) ^ (S1[X1] & m1) ^ (S0[X2] & m2) ^ (S1[X3] & m3)
//   Z1 = (S0[X0] & m1) ^ (S1[X1] & m2) ^ (S0[X2] & m3) ^ (S1[X3] & m0)
//   Z2 = (S0[X0] & m2) ^ (S1[X1] & m3) ^ (S0[X2] & m0) ^ (S1[X3] & m1)
//   Z3 = (S0[X0] & m3) ^ (S1[X1] & m0) ^ (S0[X2] & m1) ^ (S1[X3] & m2)
//
// 즉 출력 레인 j (Z_j) 에서 i 번째 S-box 출력 Y_i 는 마스크 m_{(i+j) mod 4} 를 받는다.
// T = Y3||Y2||Y1||Y0 (Y_i 가 레인 i) 로 묶으면 ROL(T, 8k) 의 레인 j 에는 Y_{(j-k) mod 4}
// 가 오므로 필요한 마스크는 m_{(2j-k) mod 4} — 레인마다 정해진 상수다. 따라서
//   G = Σ_k ( ROL(T, 8k) & ROT_MASK[k] ),   ROT_MASK[k] 의 레인 j = m_{(2j-k) mod 4}.
// M0..M3 에서 계산하므로 손으로 옮겨 적은 상수가 없다.
const fn rot_mask(k: usize) -> u32 {
    let m = [M0, M1, M2, M3];
    let mut out = 0u32;
    let mut j = 0;
    while j < 4 {
        out |= (m[(2 * j + 4 - k) % 4] as u32) << (8 * j);
        j += 1;
    }
    out
}
const ROT_MASK: [u32; 4] = [rot_mask(0), rot_mask(1), rot_mask(2), rot_mask(3)];

/// G 함수의 선형 부분 (RFC 4269 §2.2): `t` = 네 S-box 출력 (Y_i 가 바이트 i).
/// G(X) = `g_mix(sbox_lanes32(X))`. 회전 3 회 + AND 4 회 + XOR 3 회, 분기·표 없음.
#[inline(always)]
fn g_mix(t: u32) -> u32 {
    (t & ROT_MASK[0])
        ^ (t.rotate_left(8) & ROT_MASK[1])
        ^ (t.rotate_left(16) & ROT_MASK[2])
        ^ (t.rotate_left(24) & ROT_MASK[3])
}

/// `g_mix` 를 u64 의 두 32-bit 절반에 각각 적용.
#[inline(always)]
fn g_mix2(t: u64) -> u64 {
    (g_mix(t as u32) as u64) | ((g_mix((t >> 32) as u32) as u64) << 32)
}

/// Feistel 한 라운드 (RFC 4269 §2.1): `(L, R) ← (R, L ^ F(R, K))`.
///
///   F: A = R0^Ki0, B = R1^Ki1, C = G(A^B), D = G(C+A), E = G(D+C), F = (E+D, E)
///
/// 상태·라운드키·중간값·회로의 선이 모두 `w` (호출자가 소거) 안에 있다. G 사이를 건너는
/// 값(A, C, D)은 `w` 에 적어 두고 `black_box` 뒤에 다시 읽는다 — 레지스터에 실어 두면
/// 컴파일러가 이 함수의 스택에 spill 한다.
///
/// `#[inline(never)]` + 인자는 포인터 하나: 호출자(`encrypt_rounds` / `decrypt_rounds`)는
/// 상태를 레지스터에 싣지 않으므로, 이 함수의 `push` 로 상태가 소거되지 않는 스택에
/// 흘러들지 않는다. `scripts/check_seed_ct.sh` 가 기계어(조건 분기·표 조회·32-bit 값의
/// 스택 접근 0 개)를 고정한다.
#[inline(never)]
fn round_ct(w: &mut [u32; ROUND_WORK]) {
    let a = w[2] ^ w[RW_KEY];
    let b = w[3] ^ w[RW_KEY + 1];
    w[RW_A] = a;
    let (t, w) = sbox_lanes32(a ^ b, w);
    w[RW_C] = g_mix(t);
    let w = core::hint::black_box(w);
    let (t, w) = sbox_lanes32(w[RW_C].wrapping_add(w[RW_A]), w);
    w[RW_D] = g_mix(t);
    let w = core::hint::black_box(w);
    let (t, w) = sbox_lanes32(w[RW_D].wrapping_add(w[RW_C]), w);
    let e = g_mix(t);
    let f0 = e.wrapping_add(w[RW_D]);
    let (l0, l1) = (w[0], w[1]);
    w[0] = w[2];
    w[1] = w[3];
    w[2] = l0 ^ f0;
    w[3] = l1 ^ e;
}

/// 키 스케줄 두 라운드 (RFC 4269 §2.3, RFC 의 홀수 라운드 + 짝수 라운드):
///   Ki0 = G(Key0 + Key2 - KCi), Ki1 = G(Key1 - Key3 + KCi)
///   홀수 i: Key0‖Key1 을 오른쪽으로 8 비트 회전 / 짝수 i: Key2‖Key3 을 왼쪽으로 8 비트 회전.
/// 한 라운드의 G 두 개는 서로 독립이라 64-bit 회로 한 번으로 계산한다.
///
/// 키 상태·상수·결과가 모두 `w` 안에 있어 인자는 포인터 하나다 (상수는 공개값이지만 인자로
/// 받으면 회로 내내 살아 있어 스택에 spill 된다). 기계어 고정은 `round_ct` 와 같다.
#[inline(never)]
fn ks_pair_ct(w: &mut [u64; KS_WORK]) {
    let x = ks_g_input(w[0], w[1], w[KS_KC] as u32);
    let (t, w) = sbox_lanes64(x, w);
    w[KS_OUT] = g_mix2(t);
    w[0] = w[0].rotate_right(8);
    let w = core::hint::black_box(w);

    let x = ks_g_input(w[0], w[1], (w[KS_KC] >> 32) as u32);
    let (t, w) = sbox_lanes64(x, w);
    w[KS_OUT + 1] = g_mix2(t);
    w[1] = w[1].rotate_left(8);
}

/// 두 G 의 입력을 u64 하나로: 하위 32 비트 = Key0 + Key2 - KC, 상위 = Key1 - Key3 + KC.
#[inline(always)]
fn ks_g_input(k01: u64, k23: u64, kc: u32) -> u64 {
    let (key0, key1) = ((k01 >> 32) as u32, k01 as u32);
    let (key2, key3) = ((k23 >> 32) as u32, k23 as u32);
    let t0 = key0.wrapping_add(key2).wrapping_sub(kc);
    let t1 = key1.wrapping_sub(key3).wrapping_add(kc);
    (t0 as u64) | ((t1 as u64) << 32)
}

/// 블록 한 개 — 16 라운드. 복호는 라운드키 순서만 거꾸로다 (Feistel).
///
/// 이 함수는 상태를 계산하지 않는다: 블록을 작업 버퍼에 싣고, 라운드키 두 워드를 복사하고,
/// `round_ct` 를 부르고, 결과를 꺼낼 뿐이다. 작업 버퍼(상태·라운드키 사본·회로의 선)는
/// 반환 전 소거된다. `round_ct` 가 매 라운드 좌우를 바꾸므로 마지막 라운드의 교환은 출력
/// 순서로 되돌린다 (RFC 4269 §2.1: 16 라운드째는 교환 없음).
#[inline(always)]
fn crypt_rounds(rk: &[u32; 32], block: &[u8; 16], out: &mut [u8; 16], decrypt: bool) {
    let mut w = Zeroizing::new([0u32; ROUND_WORK]);
    w[0] = load_u32_be(&block[0..4]);
    w[1] = load_u32_be(&block[4..8]);
    w[2] = load_u32_be(&block[8..12]);
    w[3] = load_u32_be(&block[12..16]);
    for r in 0..16 {
        // 공개 라운드 번호만으로 정해지는 색인.
        let i = if decrypt { 15 - r } else { r };
        w[RW_KEY] = rk[2 * i];
        w[RW_KEY + 1] = rk[2 * i + 1];
        round_ct(&mut w);
    }
    store_u32_be(&mut out[0..4], w[2]);
    store_u32_be(&mut out[4..8], w[3]);
    store_u32_be(&mut out[8..12], w[0]);
    store_u32_be(&mut out[12..16], w[1]);
}

/// `#[inline(never)]`: 모드 함수 안으로 인라인되면 `scripts/check_seed_ct.sh` 가 고정하는
/// 모양(상태 직접 연산 0 개, 작업 버퍼 소거)을 모드마다 따로 확인해야 한다.
#[inline(never)]
fn encrypt_rounds(rk: &[u32; 32], block: &[u8; 16], out: &mut [u8; 16]) {
    crypt_rounds(rk, block, out, false)
}

#[inline(never)]
fn decrypt_rounds(rk: &[u32; 32], block: &[u8; 16], out: &mut [u8; 16]) {
    crypt_rounds(rk, block, out, true)
}

/// SEED-128 라운드 키 스토어. 32 워드 = 16 라운드 × (Ki0, Ki1).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SeedKey128 {
    rk: [u32; 32],
}

impl SeedKey128 {
    /// RFC 4269 §2.3 키 스케줄 — 32 워드를 `rk` 에 **직접** 기록한다.
    ///
    /// 키 상태(64-bit 두 개)와 G 의 중간값은 작업 버퍼 `w` 에만 있고 반환 전 소거된다.
    /// 이 함수는 키를 버퍼에 싣고 `ks_pair_ct` 를 8 번 부른 뒤 라운드키를 꺼낼 뿐이다.
    ///
    /// 잔류물 방지 구조와 그 한계는 `core::aria` 의 `impl_aria_key!` 설명과 동일하다
    /// (`expand` = out-pointer 로 제자리 기록, `new` = 복사 후 원본 소거).
    fn expand(rk: &mut [u32; 32], key: &[u8; 16]) {
        let mut w = Zeroizing::new([0u64; KS_WORK]);
        w[0] = u64::from_be_bytes([key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7]]);
        w[1] = u64::from_be_bytes([key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15]]);
        for j in 0..8 {
            // RFC 의 라운드 번호는 1 부터라 홀수 라운드가 우리 색인으로는 짝수 (0, 2, …).
            w[KS_KC] = (KC[2 * j] as u64) | ((KC[2 * j + 1] as u64) << 32);
            ks_pair_ct(&mut w);
            // 배리어: 라운드키를 매번 메모리(`rk`)에 실제로 쓰게 한다. 없으면 컴파일러가 `rk` 를
            // 워드별 지역값으로 풀어 레지스터와 별도 스택 슬롯에 들고 다니고 (aarch64 에서 실측),
            // 그 사본은 소거되지 않는다.
            let out = core::hint::black_box(&mut *rk);
            for h in 0..2 {
                let pair = w[KS_OUT + h];
                out[4 * j + 2 * h] = pair as u32;
                out[4 * j + 2 * h + 1] = (pair >> 32) as u32;
            }
        }
    }

    /// 예전 구현은 지역 `rk` 를 구조체로 **옮겨(move)** 반환해, 반환 슬롯으로 복사된
    /// 뒤의 원본 128 바이트가 소거되지 않고 스택에 남았다. 여기서는 `staged` 에
    /// 스케줄을 만들고 반환 슬롯으로 **복사**한다 — `staged` 는 move 되지 않았으므로
    /// 스코프 끝에서 `ZeroizeOnDrop` 이 소거한다. `inline(never)`: 호출자가 자신의
    /// 저장 위치를 반환 슬롯으로 넘기게 해 호출자 쪽 추가 사본을 막는다.
    #[inline(never)]
    pub fn new(key: &[u8; 16]) -> Self {
        let mut staged = SeedKey128 { rk: [0u32; 32] };
        Self::expand(&mut staged.rk, key);
        // move 가 아니라 복사 — `staged` 는 여기서 drop 되며 소거된다.
        SeedKey128 { rk: staged.rk }
    }

    /// 모드 매크로(`impl_block16_modes!`)의 복호 경로용 훅. SEED 는 복호에 별도
    /// 라운드키가 필요 없으므로 자기 자신을 그대로 돌려준다 (ARIA 는 등가 복호
    /// 라운드키 객체를 돌려준다).
    #[inline(always)]
    fn decryptor(&self) -> &Self {
        self
    }

    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut out = [0u8; 16];
        encrypt_rounds(&self.rk, block, &mut out);
        out
    }

    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut out = [0u8; 16];
        decrypt_rounds(&self.rk, block, &mut out);
        out
    }
}

// ============================================================================
// Mode wrappers — 16-byte 블록 공용 매크로 (`core::aria::impl_block16_modes`)
// ============================================================================
//
// ECB / CBC (PKCS#7 + nopad) / CTR / OFB / CFB{1,8,64,128} / GCM 17 메서드.
// ARIA 와 동일한 본문이므로 한 곳에서 생성한다.

crate::core::aria::impl_block16_modes!(SeedKey128);

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4269 §B 4 KAT — Python `cryptography.hazmat.decrepit.SEED` 로 검증된 oracle
    /// (2026-04-27 로컬 검증).
    const RFC_KAT: &[(&str, &str, &str)] = &[
        // KEY                              PT                              CT
        ("00000000000000000000000000000000",
         "00000000000000000000000000000000",
         "90699de47893701e7511196be312af92"),
        ("00000000000000000000000000000000",
         "000102030405060708090a0b0c0d0e0f",
         "5ebac6e0054e166819aff1cc6d346cdb"),
        ("000102030405060708090a0b0c0d0e0f",
         "00000000000000000000000000000000",
         "c11f22f20140505084483597e4370f43"),
        ("4706480851e61be85d74bfb3fd956185",
         "83a2f8a288641fb9a4e9a5cc2f131c7d",
         "ee54d13ebcae706d226bc3142cd40d4a"),
        ("28dbc3bc49ffd87dcfa509b11d422be7",
         "b41e6be2eba84a148e2eed84593c5ec7",
         "9b9b7bfcd1813cb95d0b3618f40f5122"),
    ];

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i+2], 16).unwrap())
            .collect()
    }
    fn to_hex(b: &[u8]) -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for &x in b { s.push_str(&format!("{:02x}", x)); }
        s
    }
    fn arr16(s: &str) -> [u8; 16] {
        let v = hex(s); let mut a = [0u8; 16]; a.copy_from_slice(&v); a
    }

    // ---------- 표 기반 기준 구현 (시험 전용) ----------
    //
    // 2026-12 7차 이전의 운영 코드 그대로다: S0/S1 표를 상태·키 바이트로 색인한다.
    // 표 없는 구현(`sbox_lanes32/64`, `round_ct`, `ks_pair_ct`)의 오라클로만 쓴다.

    /// 표 기반 G (회전 마스크 방식).
    fn g_table(x: u32) -> u32 {
        let x0 = (x & 0xFF) as usize;
        let x1 = ((x >> 8) & 0xFF) as usize;
        let x2 = ((x >> 16) & 0xFF) as usize;
        let x3 = ((x >> 24) & 0xFF) as usize;

        let t = (S0[x0] as u32)
            | ((S1[x1] as u32) << 8)
            | ((S0[x2] as u32) << 16)
            | ((S1[x3] as u32) << 24);

        (t & ROT_MASK[0])
            ^ (t.rotate_left(8) & ROT_MASK[1])
            ^ (t.rotate_left(16) & ROT_MASK[2])
            ^ (t.rotate_left(24) & ROT_MASK[3])
    }

    /// 표 기반 F (RFC 4269 §2.1).
    fn table_f_round(r0: u32, r1: u32, ki0: u32, ki1: u32) -> (u32, u32) {
        let a = r0 ^ ki0;
        let b = r1 ^ ki1;
        let c = g_table(a ^ b);
        let d = g_table(c.wrapping_add(a));
        let e = g_table(d.wrapping_add(c));
        (e.wrapping_add(d), e)
    }

    fn table_encrypt_block(rk: &[u32; 32], block: &[u8; 16]) -> [u8; 16] {
        let mut l0 = load_u32_be(&block[0..4]);
        let mut l1 = load_u32_be(&block[4..8]);
        let mut r0 = load_u32_be(&block[8..12]);
        let mut r1 = load_u32_be(&block[12..16]);

        // RFC 4269 §2: 라운드 1..15 (zero-indexed 0..14): T = R; R = L ^ F(Ki, R); L = T
        for i in 0..15 {
            let (fr0, fr1) = table_f_round(r0, r1, rk[2 * i], rk[2 * i + 1]);
            let new_r0 = l0 ^ fr0;
            let new_r1 = l1 ^ fr1;
            l0 = r0;
            l1 = r1;
            r0 = new_r0;
            r1 = new_r1;
        }
        // 마지막 라운드 (16): L = L ^ F(K16, R), R = R (no swap)
        let (fr0, fr1) = table_f_round(r0, r1, rk[30], rk[31]);
        l0 ^= fr0;
        l1 ^= fr1;

        let mut out = [0u8; 16];
        store_u32_be(&mut out[0..4], l0);
        store_u32_be(&mut out[4..8], l1);
        store_u32_be(&mut out[8..12], r0);
        store_u32_be(&mut out[12..16], r1);
        out
    }

    fn table_decrypt_block(rk: &[u32; 32], block: &[u8; 16]) -> [u8; 16] {
        let mut l0 = load_u32_be(&block[0..4]);
        let mut l1 = load_u32_be(&block[4..8]);
        let mut r0 = load_u32_be(&block[8..12]);
        let mut r1 = load_u32_be(&block[12..16]);

        // 마지막 라운드 역연산: L = L ^ F(K16, R)
        let (fr0, fr1) = table_f_round(r0, r1, rk[30], rk[31]);
        l0 ^= fr0;
        l1 ^= fr1;

        // 라운드 15..1 역연산 (zero-indexed 14..0):
        //   원래: T = R; R = L ^ F(Ki, R); L = T
        //   역: T = L; L = R ^ F(Ki, L); R = T
        for i in (0..15).rev() {
            let t0 = l0;
            let t1 = l1;
            let (fr0, fr1) = table_f_round(l0, l1, rk[2 * i], rk[2 * i + 1]);
            l0 = r0 ^ fr0;
            l1 = r1 ^ fr1;
            r0 = t0;
            r1 = t1;
        }

        let mut out = [0u8; 16];
        store_u32_be(&mut out[0..4], l0);
        store_u32_be(&mut out[4..8], l1);
        store_u32_be(&mut out[8..12], r0);
        store_u32_be(&mut out[12..16], r1);
        out
    }

    /// RFC 4269 §2.2 식 그대로 — 출력 바이트(z0..z3)마다 4 개 항을 따로 마스킹.
    /// 회전 마스크 방식 `g_table` 의 오라클.
    fn g_reference(x: u32) -> u32 {
        let x0 = (x & 0xFF) as usize;
        let x1 = ((x >> 8) & 0xFF) as usize;
        let x2 = ((x >> 16) & 0xFF) as usize;
        let x3 = ((x >> 24) & 0xFF) as usize;

        let s0_x0 = S0[x0];
        let s1_x1 = S1[x1];
        let s0_x2 = S0[x2];
        let s1_x3 = S1[x3];

        let z0 = (s0_x0 & M0) ^ (s1_x1 & M1) ^ (s0_x2 & M2) ^ (s1_x3 & M3);
        let z1 = (s0_x0 & M1) ^ (s1_x1 & M2) ^ (s0_x2 & M3) ^ (s1_x3 & M0);
        let z2 = (s0_x0 & M2) ^ (s1_x1 & M3) ^ (s0_x2 & M0) ^ (s1_x3 & M1);
        let z3 = (s0_x0 & M3) ^ (s1_x1 & M0) ^ (s0_x2 & M1) ^ (s1_x3 & M2);

        ((z3 as u32) << 24) | ((z2 as u32) << 16) | ((z1 as u32) << 8) | (z0 as u32)
    }

    /// 회전 마스크가 RFC 4269 §2.2 의 m0..m3 배치에서 손으로 유도한 값과 일치
    /// (레인 j 의 마스크 = m_{(2j-k) mod 4}; m0=FC m1=F3 m2=CF m3=3F).
    #[test]
    fn seed_g_rotation_masks_match_rfc_layout() {
        assert_eq!(ROT_MASK[0], 0xCFFC_CFFC, "k=0: (z3,z2,z1,z0) = (m2,m0,m2,m0)");
        assert_eq!(ROT_MASK[1], 0xF33F_F33F, "k=1: (z3,z2,z1,z0) = (m1,m3,m1,m3)");
        assert_eq!(ROT_MASK[2], 0xFCCF_FCCF, "k=2: (z3,z2,z1,z0) = (m0,m2,m0,m2)");
        assert_eq!(ROT_MASK[3], 0x3FF3_3FF3, "k=3: (z3,z2,z1,z0) = (m3,m1,m3,m1)");
    }

    /// `g_table` == RFC 식: 4 개 바이트 위치 각각의 256 값 전수 (G 는 네 항의 XOR 이라
    /// 위치별 전수로 각 항이 독립 검증된다) + LCG 워드 100,000 개.
    #[test]
    fn seed_g_matches_reference_exhaustive_bytes() {
        for pos in 0..4 {
            for v in 0..=255u32 {
                let x = v << (8 * pos);
                assert_eq!(g_table(x), g_reference(x), "pos={} v={:#04x}", pos, v);
                // 다른 바이트가 0 이 아닐 때도 (S[0] 항만 고정되는 것을 피함)
                let y = x | (0xA5A5_A5A5 & !(0xFF << (8 * pos)));
                assert_eq!(g_table(y), g_reference(y), "pos={} v={:#04x} (배경 0xA5)", pos, v);
            }
        }
        let mut s = 0x1234_5678u32;
        for _ in 0..100_000 {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            let x = s ^ s.rotate_left(13);
            assert_eq!(g_table(x), g_reference(x), "x={:#010x}", x);
        }
    }

    /// 변경 전 `SeedKey128::new` 의 스케줄 루프를 그대로 옮긴 오라클
    /// (4 × u32 키 워드, u32→u64 재조립 후 8-bit 회전). G 도 변경 전 구현(`g_reference`).
    fn reference_schedule(key: &[u8; 16]) -> [u32; 32] {
        let mut k = [
            load_u32_be(&key[0..4]),
            load_u32_be(&key[4..8]),
            load_u32_be(&key[8..12]),
            load_u32_be(&key[12..16]),
        ];
        let mut rk = [0u32; 32];
        for i in 0..16 {
            // Ki0 = G(Key0 + Key2 - KCi)
            // Ki1 = G(Key1 - Key3 + KCi)
            let ki0 = g_reference(k[0].wrapping_add(k[2]).wrapping_sub(KC[i]));
            let ki1 = g_reference(k[1].wrapping_sub(k[3]).wrapping_add(KC[i]));
            rk[2 * i] = ki0;
            rk[2 * i + 1] = ki1;

            // RFC i 는 1-based 라서 RFC i 가 odd 일 때 우리 i 는 even (0,2,4,...)
            if i % 2 == 0 {
                // Type 1 (RFC odd): (Key0||Key1) >> 8 (right circular)
                let kk = ((k[0] as u64) << 32) | (k[1] as u64);
                let rotated = kk.rotate_right(8);
                k[0] = (rotated >> 32) as u32;
                k[1] = rotated as u32;
            } else {
                // Type 2 (RFC even): (Key2||Key3) << 8 (left circular)
                let kk = ((k[2] as u64) << 32) | (k[3] as u64);
                let rotated = kk.rotate_left(8);
                k[2] = (rotated >> 32) as u32;
                k[3] = rotated as u32;
            }
        }
        rk
    }

    /// 제자리(out-pointer) 스케줄 `expand` 가 오라클과 32 워드 전부에서 일치.
    /// 키: RFC 4269 부록 B 의 5 개 + LCG 키 16 개.
    #[test]
    fn seed_expand_matches_reference_schedule() {
        let mut keys: Vec<[u8; 16]> = RFC_KAT.iter().map(|(k, _, _)| arr16(k)).collect();
        for seed in 0..16u32 {
            let mut s = seed.wrapping_mul(0x9E37_79B1).wrapping_add(1);
            keys.push(core::array::from_fn(|_| {
                s = s.wrapping_mul(1664525).wrapping_add(1013904223);
                (s >> 24) as u8
            }));
        }
        assert_eq!(keys.len(), 21);
        for key in &keys {
            let mut rk = [0u32; 32];
            SeedKey128::expand(&mut rk, key);
            assert_eq!(rk, reference_schedule(key), "KEY={}", to_hex(key));
            assert_eq!(SeedKey128::new(key).rk, rk);
        }
    }

    #[test]
    fn seed_rfc_4269_appendix_b_kat_encrypt() {
        for (key_hex, pt_hex, ct_hex) in RFC_KAT {
            let key = arr16(key_hex);
            let pt  = arr16(pt_hex);
            let expected = arr16(ct_hex);
            let cipher = SeedKey128::new(&key);
            let ct = cipher.encrypt_block(&pt);
            assert_eq!(ct, expected, "encrypt mismatch for KEY={}, PT={}", key_hex, pt_hex);
        }
    }

    #[test]
    fn seed_rfc_4269_appendix_b_kat_decrypt() {
        for (key_hex, pt_hex, ct_hex) in RFC_KAT {
            let key = arr16(key_hex);
            let pt  = arr16(pt_hex);
            let ct  = arr16(ct_hex);
            let cipher = SeedKey128::new(&key);
            let recovered = cipher.decrypt_block(&ct);
            assert_eq!(recovered, pt, "decrypt mismatch for KEY={}, CT={}", key_hex, ct_hex);
        }
    }

    #[test]
    fn seed_round_trip_uniform_blocks() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let cipher = SeedKey128::new(&key);
        for byte in 0..=255u8 {
            let pt = [byte; 16];
            let ct = cipher.encrypt_block(&pt);
            assert_ne!(ct, pt);
            let recovered = cipher.decrypt_block(&ct);
            assert_eq!(recovered, pt);
        }
    }

    #[test]
    fn seed_distinct_round_keys() {
        let key = arr16("00000000000000000000000000000000");
        let cipher = SeedKey128::new(&key);
        // 모든 라운드 키가 동일하면 안 됨 (key schedule sanity)
        let mut distinct = std::collections::HashSet::new();
        for &k in cipher.rk.iter() { distinct.insert(k); }
        assert!(distinct.len() >= 16, "round keys insufficiently diverse: {} unique", distinct.len());
    }

    // --- Mode round-trip smoke tests ---

    #[test]
    fn seed_ecb_round_trip() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let cipher = SeedKey128::new(&key);
        let pt = b"SEED 16-byte!!!_extra padding for 32";
        let ct = cipher.ecb_encrypt(&pt[..32]).unwrap();
        let dec = cipher.ecb_decrypt(&ct).unwrap();
        assert_eq!(dec, &pt[..32]);
    }

    #[test]
    fn seed_cbc_pkcs7_round_trip() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv = arr16("fedcba9876543210fedcba9876543210");
        let cipher = SeedKey128::new(&key);
        let pt = b"hello world from SEED CBC PKCS7";
        let ct = cipher.cbc_encrypt(pt, &iv);
        let dec = cipher.cbc_decrypt(&ct, &iv).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn seed_cbc_nopad_aligned() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv = arr16("00000000000000000000000000000000");
        let cipher = SeedKey128::new(&key);
        let pt = [0xAAu8; 32];
        let ct = cipher.cbc_encrypt_nopad(&pt, &iv).unwrap();
        let dec = cipher.cbc_decrypt_nopad(&ct, &iv).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn seed_cbc_nopad_rejects_unaligned() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv = arr16("00000000000000000000000000000000");
        let cipher = SeedKey128::new(&key);
        assert!(cipher.cbc_encrypt_nopad(&[1, 2, 3], &iv).is_err());
    }

    #[test]
    fn seed_ctr_round_trip_partial_block() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let counter = arr16("00000000000000000000000000000000");
        let cipher = SeedKey128::new(&key);
        for &len in &[0usize, 1, 15, 16, 17, 31, 32, 100] {
            let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let ct = cipher.ctr_crypt(&pt, &counter);
            assert_eq!(ct.len(), len);
            let pt2 = cipher.ctr_crypt(&ct, &counter);
            assert_eq!(pt, pt2);
        }
    }

    #[test]
    fn seed_ofb_round_trip() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv = arr16("0102030405060708090a0b0c0d0e0f10");
        let cipher = SeedKey128::new(&key);
        let pt = b"OFB SEED test message of variable length";
        let ct = cipher.ofb_crypt(pt, &iv);
        let dec = cipher.ofb_crypt(&ct, &iv);
        assert_eq!(dec, pt);
    }

    #[test]
    fn seed_cfb128_round_trip() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv = arr16("0102030405060708090a0b0c0d0e0f10");
        let cipher = SeedKey128::new(&key);
        let pt = b"CFB128 SEED message__exact 32 by";
        let ct = cipher.cfb_encrypt(&pt[..32], &iv, 128).unwrap();
        let dec = cipher.cfb_decrypt(&ct, &iv, 128).unwrap();
        assert_eq!(dec, &pt[..32]);
    }

    #[test]
    fn seed_cfb1_round_trip() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv = arr16("0102030405060708090a0b0c0d0e0f10");
        let cipher = SeedKey128::new(&key);
        let pt_bits = [0b10110100u8, 0b01010101];
        let bit_count = 16;
        let ct = cipher.cfb1_encrypt(&pt_bits, bit_count, &iv).unwrap();
        let dec = cipher.cfb1_decrypt(&ct, bit_count, &iv).unwrap();
        assert_eq!(dec, &pt_bits[..]);
    }

    #[test]
    fn seed_gcm_round_trip_96bit_iv() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv = b"unique-iv-12";  // 12 bytes = 96 bits
        let cipher = SeedKey128::new(&key);
        let pt = b"SEED-GCM 96bit IV test message";
        let aad = b"associated";
        let (ct, tag) = cipher.gcm_encrypt(pt, aad, iv).unwrap();
        let dec = cipher.gcm_decrypt(&ct, aad, iv, &tag).unwrap();
        assert_eq!(dec, pt);
    }

    /// Python `cryptography.hazmat.decrepit.SEED` (OpenSSL legacy provider 백) cross-check.
    /// 2026-04-27 로컬 생성 — 결정적 KEY/IV/PT 로 byte-equal 회귀 보장.
    #[test]
    fn seed_python_cross_check_ecb_cbc_ofb_cfb128() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv  = arr16("fedcba98765432100123456789abcdef");
        let pt_blk: [u8; 32] = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            .try_into().unwrap();
        let pt_var = hex("48656c6c6f20534545442063726f73732d636865636b21"); // "Hello SEED cross-check!"
        let cipher = SeedKey128::new(&key);

        // ECB (32바이트 입력 — 패딩 없이 비교)
        let ct_ecb = cipher.ecb_encrypt(&pt_blk).unwrap();
        assert_eq!(to_hex(&ct_ecb), "ea0aed157325bbab4878fd722c2324fe4a03f06fee49c2b320bad954c196dd24",
            "SEED-ECB Python cross-check");

        // CBC (패딩 없음 — 입력이 32바이트로 블록 정렬됨)
        let ct_cbc = cipher.cbc_encrypt_nopad(&pt_blk, &iv).unwrap();
        assert_eq!(to_hex(&ct_cbc), "05a01470a1eead9aa92febe995b7c28e6e976d3c6369683a952af1605fad3a2f",
            "SEED-CBC Python cross-check");

        // OFB (가변 길이 23바이트 — OFB 는 부분 블록 허용)
        let ct_ofb_var = cipher.ofb_crypt(&pt_var, &iv);
        assert_eq!(to_hex(&ct_ofb_var), "ea0c1deda6524f1014e55cee278aa0f0dfa795253ae548",
            "SEED-OFB partial Python cross-check");

        // OFB (블록 정렬 32바이트)
        let ct_ofb_blk = cipher.ofb_crypt(&pt_blk, &iv);
        assert_eq!(to_hex(&ct_ofb_blk), "a2687382cd771a5259a8768659e8dd8ce2d5ef534d9b7fcd32340ee8eba5760a",
            "SEED-OFB block-aligned Python cross-check");

        // CFB128 (블록 정렬 32바이트 — 본 구현은 segment 정렬 입력만 허용)
        let ct_cfb = cipher.cfb_encrypt(&pt_blk, &iv, 128).unwrap();
        assert_eq!(to_hex(&ct_cfb), "a2687382cd771a5259a8768659e8dd8c166337f6ffab48551dab7808a2f8a146",
            "SEED-CFB128 block-aligned Python cross-check");
    }

    #[test]
    fn seed_gcm_rejects_tag_tampering() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv = b"unique-iv-12";
        let cipher = SeedKey128::new(&key);
        let pt = b"protected";
        let (ct, mut tag) = cipher.gcm_encrypt(pt, b"", iv).unwrap();
        tag[0] ^= 0x01;
        assert!(cipher.gcm_decrypt(&ct, b"", iv, &tag).is_err());
    }

    // ---------- 운용모드 고정 벡터 (byte-exact, 양방향) ----------
    //
    // 출처: **교차 구현 회귀 핀** (공식 표준 벡터 아님 — RFC 4269 는 단일 블록 KAT 만
    // 제공). 2026-12-01 1 회 생성, 테스트 실행 시 외부 도구 불필요.
    //   - ECB / CBC-PKCS#7 / CFB128: OpenSSL 3.0.13 (30 Jan 2024) CLI
    //       openssl enc -seed-{ecb,cbc,cfb} -e -K 0123456789abcdef0123456789abcdef \
    //           [-iv 0f1e2d3c4b5a69788796a5b4c3d2e1f0] [-nopad] -provider legacy -provider default
    //   - CTR / CFB8 / CFB64 / CFB1: OpenSSL 에 SEED 용 해당 모드가 없어, Python
    //     cryptography 50.0.2 `decrepit.SEED` ECB 블록 함수 위에 SP 800-38A 모드를
    //     순수 파이썬으로 재조립 (ECB/CFB128 은 두 경로가 일치함을 확인).
    // 평문 PT[i] = (7·i + 3) mod 256, i = 0..48. 사용한 접두 길이는 각 단언에 표기.
    #[test]
    fn seed_mode_vectors_byte_exact_both_directions() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv  = arr16("0f1e2d3c4b5a69788796a5b4c3d2e1f0");
        let pt: Vec<u8> = (0..48u32).map(|i| (i * 7 + 3) as u8).collect();
        let k = SeedKey128::new(&key);

        let ct = hex("1fcaf13f279687d6b0bb094fc9ff7ff2260585ef9f08e3ceb27d14165accc6d3161b3f63d3b52f31df7dc6ee4dae5d5e");
        assert_eq!(k.ecb_encrypt(&pt).unwrap(), ct, "SEED ECB enc");
        assert_eq!(k.ecb_decrypt(&ct).unwrap(), pt, "SEED ECB dec");

        let ct = hex("406c37fd3233fa74f65553fae3db8b02c33b6141a281410c5536a858f25093329382acab16eb86f222ec5c82d8cc45ce");
        assert_eq!(k.cbc_encrypt(&pt[..37], &iv), ct, "SEED CBC-PKCS7 enc");
        assert_eq!(k.cbc_decrypt(&ct, &iv).unwrap(), &pt[..37], "SEED CBC-PKCS7 dec");
        // CBC-nopad: PKCS#7 벡터의 앞 두 블록은 패딩과 무관 → 동일 체인.
        assert_eq!(k.cbc_encrypt_nopad(&pt[..32], &iv).unwrap(), &ct[..32], "SEED CBC-nopad enc");
        assert_eq!(k.cbc_decrypt_nopad(&ct[..32], &iv).unwrap(), &pt[..32], "SEED CBC-nopad dec");

        let ct = hex("ac487d125c2981a04f070f8e72c0421fd7bb984b69f030ff45bf710ef8207707efbc2b2a5d");
        assert_eq!(k.ctr_crypt(&pt[..37], &iv), ct, "SEED CTR enc");
        assert_eq!(k.ctr_crypt(&ct, &iv), &pt[..37], "SEED CTR dec");

        let ct = hex("ac7d0e92f64e0c8268237f70ca00edb84aeee9");
        assert_eq!(k.cfb_encrypt(&pt[..19], &iv, 8).unwrap(), ct, "SEED CFB8 enc");
        assert_eq!(k.cfb_decrypt(&ct, &iv, 8).unwrap(), &pt[..19], "SEED CFB8 dec");

        let ct = hex("ac487d125c2981a0fd677b01280d96830731564bc9b47b65");
        assert_eq!(k.cfb_encrypt(&pt[..24], &iv, 64).unwrap(), ct, "SEED CFB64 enc");
        assert_eq!(k.cfb_decrypt(&ct, &iv, 64).unwrap(), &pt[..24], "SEED CFB64 dec");

        let ct = hex("ac487d125c2981a04f070f8e72c0421fbd41ee16d2da4f2ead0e432552638a3a5ad36cc184a2960464da96ec35e55a94");
        assert_eq!(k.cfb_encrypt(&pt, &iv, 128).unwrap(), ct, "SEED CFB128 enc");
        assert_eq!(k.cfb_decrypt(&ct, &iv, 128).unwrap(), pt, "SEED CFB128 dec");

        let ct = hex("a9e953");
        assert_eq!(k.cfb1_encrypt(&pt[..3], 24, &iv).unwrap(), ct, "SEED CFB1 enc");
        assert_eq!(k.cfb1_decrypt(&ct, 24, &iv).unwrap(), &pt[..3], "SEED CFB1 dec");
    }

    /// SEED-128-GCM 고정 벡터 — `self_test::gcm_kat` 의 SEED 벡터를 바이트 그대로 복사
    /// (출처: Python `cryptography` decrepit SEED-ECB + 순수 파이썬 SP 800-38D GCM 재조립).
    /// POST 는 암호화 방향만 보므로 여기서 복호 방향과 절단 태그를 함께 고정한다.
    /// 절단 태그는 SP 800-38D §7.1 대로 전체 태그의 상위(MSB) t 비트.
    #[test]
    fn seed_gcm_fixed_vector_both_directions_and_truncated_tag() {
        const KEY16: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ];
        const IV: [u8; 12] = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b];
        const AAD: &[u8] = b"kcmvp-aad";
        const PT: &[u8] = b"kcmvp-gcm-kat-plaintext-32byte!!";
        const SEED_CT: [u8; 32] = [
            0x33, 0x7d, 0xe9, 0x96, 0xc7, 0x71, 0x1c, 0xe2,
            0xb9, 0x96, 0x0a, 0xd3, 0x68, 0x06, 0x8d, 0x6d,
            0xf9, 0x35, 0x9e, 0x1e, 0xd9, 0x0d, 0x6a, 0xf3,
            0x65, 0xd1, 0xbf, 0xcb, 0x08, 0xff, 0x94, 0x9d,
        ];
        const SEED_TAG: [u8; 16] = [
            0xbc, 0xab, 0x6f, 0xd6, 0x55, 0xdc, 0x5d, 0x7f,
            0x71, 0x87, 0xb6, 0x8e, 0x1b, 0x57, 0x8b, 0xde,
        ];
        let k = SeedKey128::new(&KEY16);

        let (ct, tag) = k.gcm_encrypt(PT, AAD, &IV).unwrap();
        assert_eq!(ct, SEED_CT);
        assert_eq!(tag, SEED_TAG);
        assert_eq!(k.gcm_decrypt(&SEED_CT, AAD, &IV, &SEED_TAG).unwrap(), PT);

        // 96-bit 절단 태그: 암호문 동일, 태그 = 전체 태그의 앞 12 바이트.
        let (ct96, tag96) = k.gcm_encrypt_with_tag_len(PT, AAD, &IV, 96).unwrap();
        assert_eq!(ct96, SEED_CT);
        assert_eq!(tag96, &SEED_TAG[..12]);
        assert_eq!(
            k.gcm_decrypt_with_tag_len(&SEED_CT, AAD, &IV, &SEED_TAG[..12]).unwrap(),
            PT
        );
        let mut bad = SEED_TAG[..12].to_vec();
        bad[11] ^= 0x80;
        assert!(k.gcm_decrypt_with_tag_len(&SEED_CT, AAD, &IV, &bad).is_err());
        assert!(k.gcm_decrypt_with_tag_len(&SEED_CT, b"kcmvp-aaD", &IV, &SEED_TAG[..12]).is_err());
    }

    /// 거부 경로 — 블록 비정렬 복호, 잘못된 CFB segment, 손상된 PKCS#7 패딩.
    #[test]
    fn seed_rejects_unaligned_decrypt_bad_segment_and_corrupt_padding() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv  = arr16("0f1e2d3c4b5a69788796a5b4c3d2e1f0");
        let k = SeedKey128::new(&key);
        assert!(k.ecb_encrypt(&[0u8; 17]).is_err());
        assert!(k.ecb_decrypt(&[0u8; 17]).is_err());
        assert!(k.cbc_decrypt_nopad(&[0u8; 17], &iv).is_err());
        assert!(k.cbc_decrypt(&[0u8; 17], &iv).is_err());
        // segment_bits ∉ {8, 64, 128}
        assert!(k.cfb_encrypt(&[0u8; 16], &iv, 32).is_err());
        assert!(k.cfb_decrypt(&[0u8; 16], &iv, 32).is_err());
        // CFB64 는 8 바이트 배수만 허용.
        assert!(k.cfb_encrypt(&[0u8; 12], &iv, 64).is_err());

        // 끝에서 두 번째 암호문 블록의 마지막 바이트를 뒤집으면 평문 마지막 바이트
        // (패딩 0x0b) 가 0x0a 로 바뀐다 → 앞의 패딩 바이트(0x0b)와 불일치 → 거부.
        let mut ct = hex("406c37fd3233fa74f65553fae3db8b02c33b6141a281410c5536a858f25093329382acab16eb86f222ec5c82d8cc45ce");
        assert!(k.cbc_decrypt(&ct, &iv).is_ok());
        ct[31] ^= 0x01;
        assert!(k.cbc_decrypt(&ct, &iv).is_err());
    }
    // ---------- 표 없는 상수시간 구현 (2026-12 7차) ----------

    /// 결정적 의사난수 (xorshift64*) — 시험 입력용.
    fn prng(state: &mut u64) -> u64 {
        *state ^= *state >> 12;
        *state ^= *state << 25;
        *state ^= *state >> 27;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// 회로 유도의 전제를 표에서 직접 확인: S0(x) ⊕ S0(0) 은 x^247 의, S1(x) ⊕ S1(0) 은 x^251 의
    /// GF(2)-선형 함수다 — 체가 GF(2)[x]/(x^8+x^6+x^5+x+1) (0x163) 일 때만. AES 의 0x11B 로는
    /// 선형이 아니다 (그래서 AES 역원 회로를 쓰려면 체 동형이 필요하다).
    #[test]
    fn seed_sbox_tables_are_affine_in_power_map_over_seed_field_only() {
        fn gmul(mut a: u16, mut b: u16, poly: u16) -> u16 {
            let mut r = 0;
            while b != 0 {
                if b & 1 != 0 { r ^= a; }
                a <<= 1;
                if a & 0x100 != 0 { a ^= poly; }
                b >>= 1;
            }
            r
        }
        fn gpow(a: u16, e: u32, poly: u16) -> u16 {
            let mut r = 1;
            for i in (0..8).rev() {
                r = gmul(r, r, poly);
                if (e >> i) & 1 != 0 { r = gmul(r, a, poly); }
            }
            r
        }
        // p = x^e 는 전단사 (gcd(e, 255) = 1). f(p) = S[x] ⊕ S[0] 이 선형인가.
        fn linear_in_power(s: &[u8; 256], e: u32, poly: u16) -> bool {
            let mut f = [0u8; 256];
            for x in 0..256u16 {
                f[gpow(x, e, poly) as usize] = s[x as usize] ^ s[0];
            }
            (0..256usize).all(|a| (0..256usize).all(|b| f[a ^ b] == f[a] ^ f[b]))
        }
        assert_eq!((S0[0], S1[0]), (0xA9, 0x38), "상수항 169, 56");
        assert!(linear_in_power(&S0, 247, 0x163));
        assert!(linear_in_power(&S1, 251, 0x163));
        assert!(!linear_in_power(&S0, 247, 0x11B));
        assert!(!linear_in_power(&S1, 251, 0x11B));
    }

    /// S-box 회로 == RFC 4269 표: 256 입력 × 모든 레인 위치 전수.
    /// 짝수 레인은 S0, 홀수 레인은 S1. 다른 레인의 값(배경)을 바꿔도 결과가 같아야 한다.
    #[test]
    fn seed_sbox_circuit_matches_tables_exhaustive_every_lane() {
        let mut st = 0x5EED_0001u64;
        let mut s32 = [0u32; ROUND_WORK];
        let mut s64 = [0u64; KS_WORK];
        for x in 0..=255u8 {
            // 모든 레인이 같은 값
            let got = sbox_lanes32(u32::from_le_bytes([x; 4]), &mut s32).0.to_le_bytes();
            assert_eq!(got, [S0[x as usize], S1[x as usize], S0[x as usize], S1[x as usize]], "u32 x={:#04x}", x);
            let got = sbox_lanes64(u64::from_le_bytes([x; 8]), &mut s64).0.to_le_bytes();
            for (lane, g) in got.iter().enumerate() {
                let want = if lane % 2 == 0 { S0[x as usize] } else { S1[x as usize] };
                assert_eq!(*g, want, "u64 lane={} x={:#04x}", lane, x);
            }
            // 레인 하나만 x, 나머지는 무작위 배경 (3 가지)
            for lane in 0..8 {
                for _ in 0..3 {
                    let mut b = prng(&mut st).to_le_bytes();
                    b[lane] = x;
                    let got = sbox_lanes64(u64::from_le_bytes(b), &mut s64).0.to_le_bytes();
                    for i in 0..8 {
                        let want = if i % 2 == 0 { S0[b[i] as usize] } else { S1[b[i] as usize] };
                        assert_eq!(got[i], want, "u64 lane={} i={} x={:#04x}", lane, i, x);
                    }
                    if lane < 4 {
                        let b4 = [b[0], b[1], b[2], b[3]];
                        let got = sbox_lanes32(u32::from_le_bytes(b4), &mut s32).0.to_le_bytes();
                        for i in 0..4 {
                            let want = if i % 2 == 0 { S0[b4[i] as usize] } else { S1[b4[i] as usize] };
                            assert_eq!(got[i], want, "u32 lane={} i={} x={:#04x}", lane, i, x);
                        }
                    }
                }
            }
        }
    }

    /// 회로 기반 G (`g_mix ∘ sbox_lanes`) == 표 기반 G: 바이트 위치별 전수 + 무작위 워드.
    /// 64-bit 판은 두 워드를 한 번에 처리한다 (키 스케줄용).
    #[test]
    fn seed_g_ct_matches_table_g() {
        let mut s32 = [0u32; ROUND_WORK];
        let mut s64 = [0u64; KS_WORK];
        let mut g_ct = |x: u32| g_mix(sbox_lanes32(x, &mut s32).0);
        for pos in 0..4 {
            for v in 0..=255u32 {
                let x = v << (8 * pos);
                assert_eq!(g_ct(x), g_table(x), "pos={} v={:#04x}", pos, v);
                let y = x | (0xA5A5_A5A5 & !(0xFF << (8 * pos)));
                assert_eq!(g_ct(y), g_table(y), "pos={} v={:#04x} (배경 0xA5)", pos, v);
            }
        }
        let mut st = 0x5EED_0002u64;
        for _ in 0..100_000 {
            let r = prng(&mut st);
            let (lo, hi) = (r as u32, (r >> 32) as u32);
            assert_eq!(g_ct(lo), g_table(lo), "x={:#010x}", lo);
            let both = g_mix2(sbox_lanes64(r, &mut s64).0);
            assert_eq!(both as u32, g_table(lo), "u64 하위 x={:#018x}", r);
            assert_eq!((both >> 32) as u32, g_table(hi), "u64 상위 x={:#018x}", r);
        }
    }

    /// 표 기반 기준 구현(변경 전 코드)과 블록 암·복호, 키 스케줄 전체 비교.
    /// 무작위 키 2,000 개 × 블록 8 개 + 경계 키/블록.
    #[test]
    fn seed_ct_matches_table_reference_random_keys_and_blocks() {
        let mut st = 0x5EED_0003u64;
        let mut keys: Vec<[u8; 16]> = vec![[0u8; 16], [0xFFu8; 16]];
        for _ in 0..2_000 {
            let mut k = [0u8; 16];
            k[..8].copy_from_slice(&prng(&mut st).to_le_bytes());
            k[8..].copy_from_slice(&prng(&mut st).to_le_bytes());
            keys.push(k);
        }
        for key in &keys {
            let rk = reference_schedule(key);
            let cipher = SeedKey128::new(key);
            assert_eq!(cipher.rk, rk, "키 스케줄 KEY={}", to_hex(key));
            let mut blocks: Vec<[u8; 16]> = vec![[0u8; 16], [0xFFu8; 16]];
            for _ in 0..8 {
                let mut b = [0u8; 16];
                b[..8].copy_from_slice(&prng(&mut st).to_le_bytes());
                b[8..].copy_from_slice(&prng(&mut st).to_le_bytes());
                blocks.push(b);
            }
            for b in &blocks {
                let ct = cipher.encrypt_block(b);
                assert_eq!(ct, table_encrypt_block(&rk, b), "enc KEY={} PT={}", to_hex(key), to_hex(b));
                assert_eq!(cipher.decrypt_block(b), table_decrypt_block(&rk, b), "dec KEY={} CT={}", to_hex(key), to_hex(b));
                assert_eq!(cipher.decrypt_block(&ct), *b);
            }
        }
    }

    /// 라운드 말단 함수 하나 == 표 기반 `L ^= F(R, K); swap`.
    #[test]
    fn seed_round_ct_matches_table_round() {
        let mut st = 0x5EED_0004u64;
        for _ in 0..20_000 {
            let (a, b, c) = (prng(&mut st), prng(&mut st), prng(&mut st));
            let (l0, l1, r0, r1) = (a as u32, (a >> 32) as u32, b as u32, (b >> 32) as u32);
            let (k0, k1) = (c as u32, (c >> 32) as u32);
            let mut w = [0u32; ROUND_WORK];
            w[..6].copy_from_slice(&[l0, l1, r0, r1, k0, k1]);
            round_ct(&mut w);
            let (f0, f1) = table_f_round(r0, r1, k0, k1);
            assert_eq!(w[..4], [r0, r1, l0 ^ f0, l1 ^ f1]);
        }
    }
}
