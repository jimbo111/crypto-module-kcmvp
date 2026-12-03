//! ARIA — RFC 5794 / KS X 1213-1 / TTAS.KO-12.0004/R1.
//!
//! ISPN (Involutional Substitution-Permutation Network) 구조.
//! - 블록: 128 비트 (16바이트)
//! - 키: 128 / 192 / 256 비트
//! - 라운드: 12 / 14 / 16
//! - F_O / F_E 라운드 함수, 마지막 라운드는 SL_2 + RK XOR (확산층 생략)
//! - 키 스케줄: KL || KR → W0..W3 (3 ISPN 라운드, π-derived C1/C2/C3 키) → ek_i (rotation+XOR)
//!
//! 블록 경로와 키 스케줄 모두 **표 조회가 없다**: S-box 4 종은 AES S-box 불 회로 + 고정 아핀
//! 변환이고 (16 바이트 병렬), 확산층·라운드키 유도는 고정 시프트·마스크·XOR 이다. 256 바이트
//! 표와 그 표를 쓰는 옛 구현은 `#[cfg(test)]` 기준으로만 남는다. 기계어는
//! `scripts/check_aria_ct.sh` 가 고정한다.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

// =============================================================================
// 치환층 — RFC 5794 §2.4.1
// =============================================================================
//
// SB1 = AES S-box (FIPS 197 Figure 7).
// SB2 는 RFC 5794 §2.4.1 자체 정의. SB_INV{1,2} 는 각각의 inverse.
//
// **표는 시험 전용이다 (`#[cfg(test)]`).** 운용 코드는 비밀 바이트로 표를 색인하지 않는다 —
// 아래 "표 없는 치환층" 의 불 회로 + 아핀 변환을 쓰고, 표는 그 기준(오라클)으로만 남는다.
//
// 검증 카나리: 모든 x 에 대해 `SB_INV1[SB1[x]] == x` (테스트 `sbox1_inverse_roundtrip`).
// 한 바이트라도 transcription 오류시 즉시 fail.

#[cfg(test)]
const SB1: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

#[cfg(test)]
const SB_INV1: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

#[cfg(test)]
const SB2: [u8; 256] = [
    0xe2, 0x4e, 0x54, 0xfc, 0x94, 0xc2, 0x4a, 0xcc, 0x62, 0x0d, 0x6a, 0x46, 0x3c, 0x4d, 0x8b, 0xd1,
    0x5e, 0xfa, 0x64, 0xcb, 0xb4, 0x97, 0xbe, 0x2b, 0xbc, 0x77, 0x2e, 0x03, 0xd3, 0x19, 0x59, 0xc1,
    0x1d, 0x06, 0x41, 0x6b, 0x55, 0xf0, 0x99, 0x69, 0xea, 0x9c, 0x18, 0xae, 0x63, 0xdf, 0xe7, 0xbb,
    0x00, 0x73, 0x66, 0xfb, 0x96, 0x4c, 0x85, 0xe4, 0x3a, 0x09, 0x45, 0xaa, 0x0f, 0xee, 0x10, 0xeb,
    0x2d, 0x7f, 0xf4, 0x29, 0xac, 0xcf, 0xad, 0x91, 0x8d, 0x78, 0xc8, 0x95, 0xf9, 0x2f, 0xce, 0xcd,
    0x08, 0x7a, 0x88, 0x38, 0x5c, 0x83, 0x2a, 0x28, 0x47, 0xdb, 0xb8, 0xc7, 0x93, 0xa4, 0x12, 0x53,
    0xff, 0x87, 0x0e, 0x31, 0x36, 0x21, 0x58, 0x48, 0x01, 0x8e, 0x37, 0x74, 0x32, 0xca, 0xe9, 0xb1,
    0xb7, 0xab, 0x0c, 0xd7, 0xc4, 0x56, 0x42, 0x26, 0x07, 0x98, 0x60, 0xd9, 0xb6, 0xb9, 0x11, 0x40,
    0xec, 0x20, 0x8c, 0xbd, 0xa0, 0xc9, 0x84, 0x04, 0x49, 0x23, 0xf1, 0x4f, 0x50, 0x1f, 0x13, 0xdc,
    0xd8, 0xc0, 0x9e, 0x57, 0xe3, 0xc3, 0x7b, 0x65, 0x3b, 0x02, 0x8f, 0x3e, 0xe8, 0x25, 0x92, 0xe5,
    0x15, 0xdd, 0xfd, 0x17, 0xa9, 0xbf, 0xd4, 0x9a, 0x7e, 0xc5, 0x39, 0x67, 0xfe, 0x76, 0x9d, 0x43,
    0xa7, 0xe1, 0xd0, 0xf5, 0x68, 0xf2, 0x1b, 0x34, 0x70, 0x05, 0xa3, 0x8a, 0xd5, 0x79, 0x86, 0xa8,
    0x30, 0xc6, 0x51, 0x4b, 0x1e, 0xa6, 0x27, 0xf6, 0x35, 0xd2, 0x6e, 0x24, 0x16, 0x82, 0x5f, 0xda,
    0xe6, 0x75, 0xa2, 0xef, 0x2c, 0xb2, 0x1c, 0x9f, 0x5d, 0x6f, 0x80, 0x0a, 0x72, 0x44, 0x9b, 0x6c,
    0x90, 0x0b, 0x5b, 0x33, 0x7d, 0x5a, 0x52, 0xf3, 0x61, 0xa1, 0xf7, 0xb0, 0xd6, 0x3f, 0x7c, 0x6d,
    0xed, 0x14, 0xe0, 0xa5, 0x3d, 0x22, 0xb3, 0xf8, 0x89, 0xde, 0x71, 0x1a, 0xaf, 0xba, 0xb5, 0x81,
];

#[cfg(test)]
const SB_INV2: [u8; 256] = [
    0x30, 0x68, 0x99, 0x1b, 0x87, 0xb9, 0x21, 0x78, 0x50, 0x39, 0xdb, 0xe1, 0x72, 0x09, 0x62, 0x3c,
    0x3e, 0x7e, 0x5e, 0x8e, 0xf1, 0xa0, 0xcc, 0xa3, 0x2a, 0x1d, 0xfb, 0xb6, 0xd6, 0x20, 0xc4, 0x8d,
    0x81, 0x65, 0xf5, 0x89, 0xcb, 0x9d, 0x77, 0xc6, 0x57, 0x43, 0x56, 0x17, 0xd4, 0x40, 0x1a, 0x4d,
    0xc0, 0x63, 0x6c, 0xe3, 0xb7, 0xc8, 0x64, 0x6a, 0x53, 0xaa, 0x38, 0x98, 0x0c, 0xf4, 0x9b, 0xed,
    0x7f, 0x22, 0x76, 0xaf, 0xdd, 0x3a, 0x0b, 0x58, 0x67, 0x88, 0x06, 0xc3, 0x35, 0x0d, 0x01, 0x8b,
    0x8c, 0xc2, 0xe6, 0x5f, 0x02, 0x24, 0x75, 0x93, 0x66, 0x1e, 0xe5, 0xe2, 0x54, 0xd8, 0x10, 0xce,
    0x7a, 0xe8, 0x08, 0x2c, 0x12, 0x97, 0x32, 0xab, 0xb4, 0x27, 0x0a, 0x23, 0xdf, 0xef, 0xca, 0xd9,
    0xb8, 0xfa, 0xdc, 0x31, 0x6b, 0xd1, 0xad, 0x19, 0x49, 0xbd, 0x51, 0x96, 0xee, 0xe4, 0xa8, 0x41,
    0xda, 0xff, 0xcd, 0x55, 0x86, 0x36, 0xbe, 0x61, 0x52, 0xf8, 0xbb, 0x0e, 0x82, 0x48, 0x69, 0x9a,
    0xe0, 0x47, 0x9e, 0x5c, 0x04, 0x4b, 0x34, 0x15, 0x79, 0x26, 0xa7, 0xde, 0x29, 0xae, 0x92, 0xd7,
    0x84, 0xe9, 0xd2, 0xba, 0x5d, 0xf3, 0xc5, 0xb0, 0xbf, 0xa4, 0x3b, 0x71, 0x44, 0x46, 0x2b, 0xfc,
    0xeb, 0x6f, 0xd5, 0xf6, 0x14, 0xfe, 0x7c, 0x70, 0x5a, 0x7d, 0xfd, 0x2f, 0x18, 0x83, 0x16, 0xa5,
    0x91, 0x1f, 0x05, 0x95, 0x74, 0xa9, 0xc1, 0x5b, 0x4a, 0x85, 0x6d, 0x13, 0x07, 0x4f, 0x4e, 0x45,
    0xb2, 0x0f, 0xc9, 0x1c, 0xa6, 0xbc, 0xec, 0x73, 0x90, 0x7b, 0xcf, 0x59, 0x8f, 0xa1, 0xf9, 0x2d,
    0xf2, 0xb1, 0x00, 0x94, 0x37, 0x9f, 0xd0, 0x2e, 0x9c, 0x6e, 0x28, 0x3f, 0x80, 0xf0, 0x3d, 0xd3,
    0x25, 0x8a, 0xb5, 0xe7, 0x42, 0xb3, 0xc7, 0xea, 0xf7, 0x4c, 0x11, 0x33, 0x03, 0xa2, 0xac, 0x60,
];

// =============================================================================
// 키 스케줄 상수 — RFC 5794 §2.3.1 (π 유래)
// =============================================================================

const C1: [u8; 16] = [
    0x51, 0x7c, 0xc1, 0xb7, 0x27, 0x22, 0x0a, 0x94,
    0xfe, 0x13, 0xab, 0xe8, 0xfa, 0x9a, 0x6e, 0xe0,
];
const C2: [u8; 16] = [
    0x6d, 0xb1, 0x4a, 0xcc, 0x9e, 0x21, 0xc8, 0x20,
    0xff, 0x28, 0xb1, 0xd5, 0xef, 0x5d, 0xe2, 0xb0,
];
const C3: [u8; 16] = [
    0xdb, 0x92, 0x37, 0x1d, 0x21, 0x26, 0xe9, 0x70,
    0x03, 0x24, 0x97, 0x75, 0x04, 0xe8, 0xc9, 0x0e,
];

// =============================================================================
// 치환층 SL1 / SL2 — RFC 5794 §2.4.1
// =============================================================================
//
// SL1: (SB1, SB2, SB_INV1, SB_INV2) 4바이트 단위 반복.
// SL2: (SB_INV1, SB_INV2, SB1, SB2) 4바이트 단위 반복.
//
// RFC 5794 §2.4 명시: "SL_1 and SL_2 are inverses of each other".
// → SL2(SL1(x)) = x ∀ x (테스트 `sl1_sl2_are_mutual_inverses`).
//
// 아래 `sl1` / `sl2` 는 표 구현 — 시험 전용 기준.

#[cfg(test)]
fn sl1(d: &[u8; 16]) -> [u8; 16] {
    let mut o = [0u8; 16];
    for i in 0..16 {
        o[i] = match i % 4 {
            0 => SB1[d[i] as usize],
            1 => SB2[d[i] as usize],
            2 => SB_INV1[d[i] as usize],
            _ => SB_INV2[d[i] as usize],
        };
    }
    o
}

#[cfg(test)]
fn sl2(d: &[u8; 16]) -> [u8; 16] {
    let mut o = [0u8; 16];
    for i in 0..16 {
        o[i] = match i % 4 {
            0 => SB_INV1[d[i] as usize],
            1 => SB_INV2[d[i] as usize],
            2 => SB1[d[i] as usize],
            _ => SB2[d[i] as usize],
        };
    }
    o
}

// =============================================================================
// 확산층 A — RFC 5794 §2.4.3
// =============================================================================
//
// A(x) = M·x mod 2 with M = M^{-1} (binary involution). 16개 GF(2) 선형식.
// 각 행 / 각 열에 정확히 7개 1-비트 (sparse 구조).
//
// 검증 카나리:
//   - 모든 단위벡터 e_i 에 대해 A(A(e_i)) == e_i (16개 케이스)
//   - 무작위 입력 50개에 대해 A(A(v)) == v
//   - All-zero 보존: A(0) == 0

#[inline]
fn diffusion_a(x: &[u8; 16]) -> [u8; 16] {
    let mut y = [0u8; 16];
    y[0]  = x[3] ^ x[4] ^ x[6]  ^ x[8]  ^ x[9]  ^ x[13] ^ x[14];
    y[1]  = x[2] ^ x[5] ^ x[7]  ^ x[8]  ^ x[9]  ^ x[12] ^ x[15];
    y[2]  = x[1] ^ x[4] ^ x[6]  ^ x[10] ^ x[11] ^ x[12] ^ x[15];
    y[3]  = x[0] ^ x[5] ^ x[7]  ^ x[10] ^ x[11] ^ x[13] ^ x[14];
    y[4]  = x[0] ^ x[2] ^ x[5]  ^ x[8]  ^ x[11] ^ x[14] ^ x[15];
    y[5]  = x[1] ^ x[3] ^ x[4]  ^ x[9]  ^ x[10] ^ x[14] ^ x[15];
    y[6]  = x[0] ^ x[2] ^ x[7]  ^ x[9]  ^ x[10] ^ x[12] ^ x[13];
    y[7]  = x[1] ^ x[3] ^ x[6]  ^ x[8]  ^ x[11] ^ x[12] ^ x[13];
    y[8]  = x[0] ^ x[1] ^ x[4]  ^ x[7]  ^ x[10] ^ x[13] ^ x[15];
    y[9]  = x[0] ^ x[1] ^ x[5]  ^ x[6]  ^ x[11] ^ x[12] ^ x[14];
    y[10] = x[2] ^ x[3] ^ x[5]  ^ x[6]  ^ x[8]  ^ x[13] ^ x[15];
    y[11] = x[2] ^ x[3] ^ x[4]  ^ x[7]  ^ x[9]  ^ x[12] ^ x[14];
    y[12] = x[1] ^ x[2] ^ x[6]  ^ x[7]  ^ x[9]  ^ x[11] ^ x[12];
    y[13] = x[0] ^ x[3] ^ x[6]  ^ x[7]  ^ x[8]  ^ x[10] ^ x[13];
    y[14] = x[0] ^ x[3] ^ x[4]  ^ x[5]  ^ x[9]  ^ x[11] ^ x[14];
    y[15] = x[1] ^ x[2] ^ x[4]  ^ x[5]  ^ x[8]  ^ x[10] ^ x[15];
    y
}

// =============================================================================
// 라운드 함수 F_O / F_E — RFC 5794 §2.4.2
// =============================================================================
//
// F_O(D, RK) = A(SL_1(D ⊕ RK))   (odd round)
// F_E(D, RK) = A(SL_2(D ⊕ RK))   (even round)
//
// 아래 `xor16` / `f_o` / `f_e` 는 표 구현 — 시험 전용 기준.

#[cfg(test)]
fn xor16(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    for i in 0..16 {
        r[i] = a[i] ^ b[i];
    }
    r
}

#[cfg(test)]
fn f_o(d: &[u8; 16], rk: &[u8; 16]) -> [u8; 16] {
    diffusion_a(&sl1(&xor16(d, rk)))
}

#[cfg(test)]
fn f_e(d: &[u8; 16], rk: &[u8; 16]) -> [u8; 16] {
    diffusion_a(&sl2(&xor16(d, rk)))
}

// =============================================================================
// 표 없는 치환층 — 불 회로 + 아핀 변환 (운용 코드)
// =============================================================================
//
// 네 S-box 는 모두 "AES S-box 회로 + 바이트별 아핀 변환" 이다: T(x) = Out(SB1(In(x))).
//
//   SB1      : In = I,  Out = I
//   SB2      : In = I,  Out = M2·y ⊕ 0x88      (SB2 = 아핀 ∘ x^247, x^247 = (x⁻¹)^8 이고 제곱은 선형)
//   SB_INV1  : In = L,  Out = L                 (L = FIPS-197 역 아핀: rotl1 ⊕ rotl3 ⊕ rotl6 ⊕ 0x05)
//   SB_INV2  : In = P·x ⊕ 0x2c,  Out = L
//
// 아핀 변환의 열은 공식에서 옮긴 것이 아니라 **표에서 풀어낸 값**이다 — 시험
// `sl_affine_constants_rederived_from_tables` 가 매번 표에서 다시 유도해 대조하고,
// `sl_ct_matches_tables_exhaustively_in_every_lane` 이 256 입력 × 16 위치를 표와 대조한다.
//
// 상태 표현 두 가지 (둘 다 `[u64; 2]`):
//   - 바이트형: st[0] = 바이트 0..7, st[1] = 바이트 8..15 (리틀엔디언, 레인 l = 바이트 l).
//   - 니블형 (회로 입출력): p[0] 의 바이트 l = (바이트 l 의 하위 니블) | (바이트 8+l 의 하위 니블) << 4,
//     p[1] 은 상위 니블. 이렇게 두면 `p >> k` 의 4 비트 간격 위치에 16 바이트의 같은 비트가
//     모여, 회로 한 번이 16 바이트를 처리한다.
//
// 모든 연산이 고정된 시프트·마스크·XOR·AND 다. 상태·키로 색인하는 메모리 접근도, 그 값에
// 의존하는 분기도 없다. 홀/짝 라운드의 S-box 배치 차이는 상수(SL1_* / SL2_*)의 차이일 뿐이다.
//
// 회로는 `core::aes` 의 `bp113_sbox!` 와 같은 Boyar–Peralta 113 게이트 회로다. 그 매크로는
// aes.rs 비공개라 여기서 다시 찍었다 (입출력 포장만 다르다 — 16 레인, 니블형).

/// S-box 회로 작업 버퍼 길이 (선 40 개).
const SBOX_SCRATCH: usize = 40;

/// 바이트마다 하위 니블.
const NIB_LO: u64 = 0x0f0f_0f0f_0f0f_0f0f;
/// 4 비트 간격의 최하위 비트 (회로 선에서 의미 있는 16 개 위치).
const NIB_LSB: u64 = 0x1111_1111_1111_1111;

/// 바이트별 아핀 변환 y = M·x ⊕ c 의 니블형 상수 (16 바이트 각각 다른 M, c).
/// `lo[j]` / `hi[j]` = 입력 비트 j 가 1 일 때 출력의 하위 / 상위 니블 워드에 더해지는 값
/// (행렬 M 의 j 번째 열), `c` = 상수항. 니블 위치는 니블형 상태와 같다.
struct SlAffine {
    lo: [u64; 8],
    hi: [u64; 8],
    c: [u64; 2],
}

/// 바이트 b (0..16) 의 니블이 니블형 워드에서 차지하는 비트 위치.
const fn nib_pos(b: usize) -> u32 {
    if b < 8 { 8 * b as u32 } else { 8 * (b as u32 - 8) + 4 }
}

/// 4 바이트 주기 상수 (`w` 의 바이트 t = 바이트 위치 b ≡ t (mod 4) 의 값) 를 니블형 두 워드로 편다.
/// `skew` = 주기 안에서의 밀기 (SL2 = 2).
const fn spread(w: u32, skew: usize) -> [u64; 2] {
    let mut out = [0u64; 2];
    let mut b = 0;
    while b < 16 {
        let v = (w >> (8 * ((b + skew) % 4))) as u64 & 0xff;
        out[0] |= (v & 0xf) << nib_pos(b);
        out[1] |= (v >> 4) << nib_pos(b);
        b += 1;
    }
    out
}

const fn sl_affine(cols: [u32; 8], c: u32, skew: usize) -> SlAffine {
    let mut lo = [0u64; 8];
    let mut hi = [0u64; 8];
    let mut j = 0;
    while j < 8 {
        let w = spread(cols[j], skew);
        lo[j] = w[0];
        hi[j] = w[1];
        j += 1;
    }
    SlAffine { lo, hi, c: spread(c, skew) }
}

// 바이트 위치 b mod 4 = (0, 1, 2, 3) 의 S-box 가 (SB1, SB2, SB_INV1, SB_INV2) 인 SL1 기준.
// 각 u32 의 바이트 t (최하위 = 0) 가 위치 t 의 열. SL2 는 두 바이트 밀린 배치
// (SB_INV1, SB_INV2, SB1, SB2).
const SL_IN_COLS: [u32; 8] = [
    0xd84a_0101, 0x3894_0202, 0x7a29_0404, 0xc152_0808,
    0x75a4_1010, 0x5249_2020, 0xae92_4040, 0xe825_8080,
];
const SL_IN_C: u32 = 0x2c05_0000;
const SL_OUT_COLS: [u32; 8] = [
    0x4a4a_8501, 0x9494_bf02, 0x2929_8804, 0x5252_2008,
    0xa4a4_3e10, 0x4949_d420, 0x9292_8440, 0x2525_cd80,
];
const SL_OUT_C: u32 = 0x0505_8800;

const SL1_IN: SlAffine = sl_affine(SL_IN_COLS, SL_IN_C, 0);
const SL1_OUT: SlAffine = sl_affine(SL_OUT_COLS, SL_OUT_C, 0);
const SL2_IN: SlAffine = sl_affine(SL_IN_COLS, SL_IN_C, 2);
const SL2_OUT: SlAffine = sl_affine(SL_OUT_COLS, SL_OUT_C, 2);

/// 바이트형 → 니블형.
#[inline(always)]
fn to_nibbles(y: [u64; 2]) -> [u64; 2] {
    [
        (y[0] & NIB_LO) | ((y[1] & NIB_LO) << 4),
        ((y[0] >> 4) & NIB_LO) | (y[1] & !NIB_LO),
    ]
}

/// 니블형 → 바이트형 (같은 식이 자기 자신의 역이다).
#[inline(always)]
fn from_nibbles(p: [u64; 2]) -> [u64; 2] {
    to_nibbles(p)
}

/// 16 바이트 각각에 그 위치의 아핀 변환을 적용한다 (니블형 → 니블형). 입력 비트 j 가 선
/// 니블만 0xf 인 마스크로 열 j 를 고른다 (`(v << 4) - v`: 니블 간 빌림 없음).
#[inline(always)]
fn affine_nibbles(p: [u64; 2], a: &SlAffine) -> [u64; 2] {
    let mut o = a.c;
    let mut j = 0;
    while j < 8 {
        let v = (p[j / 4] >> (j % 4)) & NIB_LSB;
        let m = (v << 4).wrapping_sub(v);
        o[0] ^= m & a.lo[j];
        o[1] ^= m & a.hi[j];
        j += 1;
    }
    o
}

/// 치환층 앞단: 바이트형 → 니블형 → 입력 아핀.
#[inline(always)]
fn sl_in(y: [u64; 2], a: &SlAffine) -> [u64; 2] {
    affine_nibbles(to_nibbles(y), a)
}

/// 치환층 뒷단: 출력 아핀 → 바이트형.
#[inline(always)]
fn sl_out(p: [u64; 2], a: &SlAffine) -> [u64; 2] {
    from_nibbles(affine_nibbles(p, a))
}

/// 확산층 A (RFC 5794 §2.4.3) 의 워드판. 바이트 4 개 = 리틀엔디언 u32 한 개로 보면
/// A = D ∘ B ∘ D ∘ M0 로 분해된다:
///   M0: 워드 안에서 바이트 k ← 나머지 세 바이트의 XOR,
///   D : 워드 사이의 XOR 6 번,
///   B : 워드별 고정 바이트 치환 (그대로 / 이웃 교환 / 16 비트 회전 / 뒤집기).
/// 128 개 기저 벡터에서 `diffusion_a` 와 대조한다 (선형이므로 전체와 동치).
#[inline(always)]
fn diffuse(y: [u64; 2]) -> [u64; 2] {
    #[inline(always)]
    fn m0(w: u32) -> u32 {
        w.rotate_left(8) ^ w.rotate_left(16) ^ w.rotate_left(24)
    }
    let mut t0 = m0(y[0] as u32);
    let mut t1 = m0((y[0] >> 32) as u32);
    let mut t2 = m0(y[1] as u32);
    let mut t3 = m0((y[1] >> 32) as u32);
    t1 ^= t2; t2 ^= t3; t0 ^= t1; t3 ^= t1; t2 ^= t0; t1 ^= t2;
    t1 = ((t1 << 8) & 0xff00_ff00) | ((t1 >> 8) & 0x00ff_00ff);
    t2 = t2.rotate_left(16);
    t3 = t3.swap_bytes();
    t1 ^= t2; t2 ^= t3; t0 ^= t1; t3 ^= t1; t2 ^= t0; t1 ^= t2;
    [(t1 as u64) << 32 | t0 as u64, (t3 as u64) << 32 | t2 as u64]
}

/// 16 바이트 → 바이트형 상태.
#[inline(always)]
fn load_words(b: &[u8; 16]) -> [u64; 2] {
    let (lo, hi) = b.split_at(8);
    [
        u64::from_le_bytes([lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7]]),
        u64::from_le_bytes([hi[0], hi[1], hi[2], hi[3], hi[4], hi[5], hi[6], hi[7]]),
    ]
}

#[inline(always)]
fn state_out(st: &[u64; 2]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&st[0].to_le_bytes());
    out[8..].copy_from_slice(&st[1].to_le_bytes());
    out
}

/// AES S-box (= SB1) 를 16 바이트에 적용한다 — 니블형 입력, 니블형 출력, 제자리.
///
/// Boyar–Peralta 불 회로 (113 게이트: AND 32 + XOR/XNOR 81). 각 "선"은 u64 하나이고 4 비트
/// 간격의 16 개 위치만 의미가 있다. `x0` = 입력 바이트의 최상위 비트, `s0` = 출력의 최상위 비트.
///
/// 동시에 살아있는 선이 레지스터 수보다 많아, 그대로 두면 컴파일러가 상태·키 의존 중간값을
/// 이 함수의 스택 프레임에 spill 하고 지우지 않는다. 그래서 오래 사는 선은 호출자가 소거하는
/// 작업 버퍼 `s` 에 두고, `black_box` 로 메모리에서 다시 읽게 한다.
///
/// `#[inline(never)]` + 포인터 입출력: 결과가 곧바로 호출자의 (소거되는) 상태 버퍼에 기록된다.
/// `scripts/check_aria_ct.sh` 가 기계어(조건 분기·표 조회·선 값의 스택 spill 0 개)를 고정한다.
#[inline(never)]
fn sbox16(p: &mut [u64; 2], s: &mut [u64; SBOX_SCRATCH]) {
    let lo = p[0];
    let hi = p[1];
    let x0 = hi >> 3;
    let x1 = hi >> 2;
    let x2 = hi >> 1;
    let x3 = hi;
    let x4 = lo >> 3;
    let x5 = lo >> 2;
    let x6 = lo >> 1;
    let x7 = lo;

    // 위쪽 선형층 (s[0]=x7, s[1..=21]=y1..y21, s[22..]=z0..z17).
    let y14 = x3 ^ x5;
    s[14] = y14;
    let y13 = x0 ^ x6;
    s[13] = y13;
    let y9 = x0 ^ x3;
    s[9] = y9;
    let y8 = x0 ^ x5;
    s[8] = y8;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    s[1] = y1;
    s[4] = y1 ^ x3;
    let y12 = y13 ^ y14;
    s[12] = y12;
    s[2] = y1 ^ x0;
    let y5 = y1 ^ x6;
    s[5] = y5;
    s[3] = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    s[15] = y15;
    let y20 = t1 ^ x1;
    s[20] = y20;
    s[6] = y15 ^ x7;
    let y10 = y15 ^ t0;
    s[10] = y10;
    let y11 = y20 ^ y9;
    s[11] = y11;
    s[7] = x7 ^ y11;
    s[17] = y10 ^ y11;
    s[19] = y10 ^ y8;
    let y16 = t0 ^ y11;
    s[16] = y16;
    s[21] = y13 ^ y16;
    s[18] = x0 ^ y16;
    s[0] = x7;
    // `black_box` 는 값을 메모리에서 다시 읽게 해 레지스터 부족에 따른 스택 spill 을 막는다.
    let s = core::hint::black_box(s);

    // 비선형층 (GF(2^8) 역원)
    let t2 = s[12] & s[15];
    let t3 = s[3] & s[6];
    let t4 = t3 ^ t2;
    let t5 = s[4] & s[0];
    let t6 = t5 ^ t2;
    let t7 = s[13] & s[16];
    let t8 = s[5] & s[1];
    let t9 = t8 ^ t7;
    let t10 = s[2] & s[7];
    let t11 = t10 ^ t7;
    let t12 = s[9] & s[11];
    let t13 = s[14] & s[17];
    let t14 = t13 ^ t12;
    let t15 = s[8] & s[10];
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ s[20];
    let t22 = t18 ^ s[19];
    let t23 = t19 ^ s[21];
    let t24 = t20 ^ s[18];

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
    s[22] = t44 & s[15];
    s[23] = t37 & s[6];
    s[24] = t33 & s[0];
    s[25] = t43 & s[16];
    s[26] = t40 & s[1];
    s[27] = t29 & s[7];
    s[28] = t42 & s[11];
    s[29] = t45 & s[17];
    s[30] = t41 & s[10];
    s[31] = t44 & s[12];
    s[32] = t37 & s[3];
    s[33] = t33 & s[4];
    s[34] = t43 & s[13];
    s[35] = t40 & s[5];
    s[36] = t29 & s[2];
    s[37] = t42 & s[9];
    s[38] = t45 & s[14];
    s[39] = t41 & s[8];

    let s = core::hint::black_box(s);

    // 아래쪽 선형층 (아핀 변환 포함 — `!` 는 상수 0x63 의 비트)
    let t46 = s[37] ^ s[38];
    let t47 = s[32] ^ s[33];
    let t48 = s[27] ^ s[35];
    let t49 = s[31] ^ s[32];
    let t50 = s[24] ^ s[34];
    let t51 = s[24] ^ s[27];
    let t52 = s[29] ^ s[30];
    let t53 = s[22] ^ s[25];
    let t54 = s[28] ^ s[29];
    let t55 = s[38] ^ s[39];
    let t56 = s[34] ^ t48;
    let t57 = t50 ^ t53;
    let t58 = s[26] ^ t46;
    let t59 = s[25] ^ t54;
    let t60 = t46 ^ t57;
    let t61 = s[36] ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = s[26] ^ t59;
    let t65 = t61 ^ t62;
    let t66 = s[23] ^ t63;
    let s0 = t59 ^ t63;
    let s6 = t56 ^ !t62;
    let s7 = t48 ^ !t60;
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = t64 ^ !s3;
    let s2 = t55 ^ !t67;

    p[0] = (s7 & NIB_LSB) | ((s6 & NIB_LSB) << 1) | ((s5 & NIB_LSB) << 2) | ((s4 & NIB_LSB) << 3);
    p[1] = (s3 & NIB_LSB) | ((s2 & NIB_LSB) << 1) | ((s1 & NIB_LSB) << 2) | ((s0 & NIB_LSB) << 3);
}

// 상태를 만지는 연산은 전부 아래의 인라인 금지 **말단 함수**(포인터 입출력)에 둔다.
// 구동 함수(`crypt_impl`, `round_keys_into`)가 상태를 레지스터에서 직접 계산하면, 컴파일러가
// 그 값을 callee-saved 레지스터에 둔 채 `sbox16` 을 부르고 피호출자의 `push` 가 그것을
// 소거되지 않는 스택에 남긴다 (`core::aes` 의 SW 경로에서 실측된 현상). 구동 함수에는
// 포인터·라운드 카운터만 남는다 — `scripts/check_aria_ct.sh` 가 이 구조를 고정한다.
//
// 키·데이터 참조는 쓰는 자리에서 `black_box` 를 거친다. 없으면 LLVM 이 `&[u8; 16]` 인자를
// 값 두 개로 바꿔 넘기고 (argument promotion), 말단 함수가 그 라운드키 워드를 소거되지 않는
// 스택(red zone)에 spill 한다 — 실측: `link_odd_even` 이 rk 의 상위 워드를 -0x10(%rsp) 에 남겼다.

/// 16 바이트 참조를 쓰는 자리에서 읽는다 (인자 승격·앞당긴 적재 방지).
#[inline(always)]
fn load_here(b: &[u8; 16]) -> [u64; 2] {
    load_words(core::hint::black_box(b))
}

/// 홀수 라운드 진입: st = SL1 입력 아핀(d ⊕ rk) (니블형).
#[inline(never)]
fn enter_odd(st: &mut [u64; 2], d: &[u8; 16], rk: &[u8; 16]) {
    let (a, b) = (load_here(d), load_here(rk));
    *st = sl_in([a[0] ^ b[0], a[1] ^ b[1]], &SL1_IN);
}

/// 짝수 라운드 진입 (키 스케줄의 F_E 용): SL2 입력 아핀.
#[inline(never)]
fn enter_even(st: &mut [u64; 2], d: &[u8; 16], rk: &[u8; 16]) {
    let (a, b) = (load_here(d), load_here(rk));
    *st = sl_in([a[0] ^ b[0], a[1] ^ b[1]], &SL2_IN);
}

/// 홀수 라운드의 뒷부분 + 짝수 라운드의 앞부분:
/// SL1 출력 아핀 → 확산층 A → ⊕ rk → SL2 입력 아핀.
#[inline(never)]
fn link_odd_even(st: &mut [u64; 2], rk: &[u8; 16]) {
    let y = diffuse(sl_out(*st, &SL1_OUT));
    let k = load_here(rk);
    *st = sl_in([y[0] ^ k[0], y[1] ^ k[1]], &SL2_IN);
}

/// 짝수 라운드의 뒷부분 + 홀수 라운드의 앞부분.
#[inline(never)]
fn link_even_odd(st: &mut [u64; 2], rk: &[u8; 16]) {
    let y = diffuse(sl_out(*st, &SL2_OUT));
    let k = load_here(rk);
    *st = sl_in([y[0] ^ k[0], y[1] ^ k[1]], &SL1_IN);
}

/// 마지막 라운드의 뒷부분: SL2 출력 아핀 → ⊕ rk (확산층 없음). 결과는 바이트형.
#[inline(never)]
fn leave_even(st: &mut [u64; 2], rk: &[u8; 16]) {
    let y = sl_out(*st, &SL2_OUT);
    let k = load_here(rk);
    *st = [y[0] ^ k[0], y[1] ^ k[1]];
}

/// 키 스케줄용 F_O 의 뒷부분: out = A(SL1 출력 아핀(st)) ⊕ x. `st` 는 소거한다.
#[inline(never)]
fn exit_odd(st: &mut [u64; 2], x: &[u8; 16], out: &mut [u8; 16]) {
    let y = diffuse(sl_out(*st, &SL1_OUT));
    let k = load_here(x);
    *out = state_out(&[y[0] ^ k[0], y[1] ^ k[1]]);
    *st = [0; 2];
}

/// 키 스케줄용 F_E 의 뒷부분: out = A(SL2 출력 아핀(st)) ⊕ x. `st` 는 소거한다.
#[inline(never)]
fn exit_even(st: &mut [u64; 2], x: &[u8; 16], out: &mut [u8; 16]) {
    let y = diffuse(sl_out(*st, &SL2_OUT));
    let k = load_here(x);
    *out = state_out(&[y[0] ^ k[0], y[1] ^ k[1]]);
    *st = [0; 2];
}

/// ARIA 블록 변환 (암호화 = `ek`, 복호화 = 등가 복호 키 `dk` 로 같은 루틴).
/// `M` = N+1 (라운드키 개수 13/15/17) → N 라운드. N 은 짝수.
///
///   라운드 1..N-1 : 홀수 F_O / 짝수 F_E 교대
///   라운드 N      : SL_2(· ⊕ ek_N) ⊕ ek_{N+1}
///
/// 상태와 회로 작업 버퍼는 `Zeroizing` — 출력으로 복사한 뒤 소거된다. 분기는 라운드 루프
/// (공개값 M)뿐이고, 배열 길이가 타입에 있어 경계 검사·패닉 경로가 없다.
/// `#[inline(never)]`: 가드 스크립트가 이 심볼(키 길이별 3 개)을 검사한다.
#[inline(never)]
fn crypt_impl<const M: usize>(rks: &[[u8; 16]; M], block: &[u8; 16]) -> [u8; 16] {
    // 컴파일 타임 검사 — 최소 13 개, 홀수 개 (라운드 수 짝수).
    const { assert!(M >= 13 && M % 2 == 1) };
    let mut st = Zeroizing::new([0u64; 2]);
    let mut scratch = Zeroizing::new([0u64; SBOX_SCRATCH]);

    enter_odd(&mut st, block, &rks[0]);
    // 라운드 (1,2), (3,4), … 의 경계. 남는 키: rks[M-2] (라운드 N-1 → N), rks[M-1].
    for pair in rks[1..M - 2].chunks_exact(2) {
        sbox16(&mut st, &mut scratch);
        link_odd_even(&mut st, &pair[0]);
        sbox16(&mut st, &mut scratch);
        link_even_odd(&mut st, &pair[1]);
    }
    sbox16(&mut st, &mut scratch);
    link_odd_even(&mut st, &rks[M - 2]);
    sbox16(&mut st, &mut scratch);
    leave_even(&mut st, &rks[M - 1]);

    state_out(&st)
}

// =============================================================================
// 128-bit 회전 — RFC 5794 §2.3.2
// =============================================================================
//
// 16-byte 배열을 big-endian u128 으로 해석하여 회전.
// `u128::rotate_right` / `rotate_left` 사용 → off-by-one 위험 0.

#[cfg(test)]
#[inline]
fn rot_right_128(x: &[u8; 16], n: u32) -> [u8; 16] {
    u128::from_be_bytes(*x).rotate_right(n).to_be_bytes()
}

#[cfg(test)]
#[inline]
fn rot_left_128(x: &[u8; 16], n: u32) -> [u8; 16] {
    u128::from_be_bytes(*x).rotate_left(n).to_be_bytes()
}

// =============================================================================
// W 유도 + 라운드 키 — RFC 5794 §2.3
// =============================================================================
//
// W0 = KL, W1 = F_O(W0, CK1) ⊕ KR, W2 = F_E(W1, CK2) ⊕ W0, W3 = F_O(W2, CK3) ⊕ W1.
//
// CK 선택:
//   ARIA-128: (C1, C2, C3)
//   ARIA-192: (C2, C3, C1)
//   ARIA-256: (C3, C1, C2)
//
// KL/KR 구성:
//   ARIA-128: KL = MK[0..16], KR = [0; 16]
//   ARIA-192: KL = MK[0..16], KR = MK[16..24] || [0; 8]
//   ARIA-256: KL = MK[0..16], KR = MK[16..32]

/// 그룹별 회전량 (ek1..4, ek5..8, ek9..12, ek13..16, ek17).
/// RFC 표기 ROR 19 / ROR 31 / ROL 61 / ROL 31 / ROL 19 를 **오른쪽 회전**으로 통일
/// (ROL n == ROR 128-n).
const EK_ROT_RIGHT: [u32; 5] = [19, 31, 128 - 61, 128 - 31, 128 - 19];

/// 라운드키 한 개: ek = a ⊕ ROR(b, rot). `rot` 는 공개 상수 (`EK_ROT_RIGHT`).
/// 16 바이트를 big-endian u128 로 해석해 회전한다 (`rot_right_128` 과 같은 규약).
#[inline(never)]
fn round_key_xor_rot(ek: &mut [u8; 16], a: &[u8; 16], b: &[u8; 16], rot: u32) {
    let a = u128::from_be_bytes(*core::hint::black_box(a));
    let b = u128::from_be_bytes(*core::hint::black_box(b));
    *ek = (a ^ b.rotate_right(rot)).to_be_bytes();
}

/// RFC 5794 §2.3 — W0..W3 유도 후 라운드 키를 `out` 에 **직접** 기록한다.
///
/// 채우는 키 개수는 `out.len()` (공개값: 13/15/17) 에만 의존한다 — 키 길이별로
/// 필요한 개수만 만들므로 미사용 라운드키(ARIA-128 의 ek14..17 등)는 생기지 않는다.
///
/// 그룹(4 개 단위) 안에서:
///   앞 3 키 : W_j ⊕ ROT(W_{j+1})     (j = 0, 1, 2)
///   4번째 키: ROT(W_0) ⊕ W_3          (앞 3 키와 형태가 다름!)
///
/// 잔류물 소거: W0 는 마스터키 왼쪽 절반 그 자체이고 W0..W3 가 모든 라운드키를
/// 결정하므로, 반환 전에 `w` 를 소거한다. 값으로 반환하는 중간 배열을 두지 않아
/// 스케줄 사본도 남지 않는다.
///
/// F_O / F_E 는 블록 경로와 같은 표 없는 말단 함수로 계산한다 (마스터 키로 색인하는 표 조회
/// 없음). 라운드 상태와 회로 작업 버퍼는 `Zeroizing` 이고, 결과는 `w` 에 직접 기록된다.
///
/// 이 함수는 포인터와 공개 색인만 다룬다 — W 를 읽어 계산하는 일은 전부 말단 함수
/// (`enter_*` / `sbox16` / `exit_*` / `round_key_xor_rot`) 가 한다. 회전·XOR 을 여기서 직접
/// 하면 컴파일러가 루프 불변값인 W0..W3 를 스택 임시 슬롯에 복사해 두고 소거하지 않는다
/// (실측: W 네 개 전부). `#[inline(never)]`: `scripts/check_aria_ct.sh` 가 이 심볼을 검사한다.
#[inline(never)]
fn round_keys_into(
    out: &mut [[u8; 16]],
    kl: &[u8; 16],
    kr: &[u8; 16],
    ck1: &[u8; 16],
    ck2: &[u8; 16],
    ck3: &[u8; 16],
) {
    let mut w = [[0u8; 16]; 4];
    {
        let mut st = Zeroizing::new([0u64; 2]);
        let mut scratch = Zeroizing::new([0u64; SBOX_SCRATCH]);
        let [w0, w1, w2, w3] = &mut w;
        *w0 = *kl;
        // W1 = F_O(W0, CK1) ⊕ KR
        enter_odd(&mut st, w0, ck1);
        sbox16(&mut st, &mut scratch);
        exit_odd(&mut st, kr, w1);
        // W2 = F_E(W1, CK2) ⊕ W0
        enter_even(&mut st, w1, ck2);
        sbox16(&mut st, &mut scratch);
        exit_even(&mut st, w0, w2);
        // W3 = F_O(W2, CK3) ⊕ W1
        enter_odd(&mut st, w2, ck3);
        sbox16(&mut st, &mut scratch);
        exit_odd(&mut st, w1, w3);
    }

    // zip 이 그룹 수를 5 로 제한 → 색인은 공개 위치(pos)뿐이고 범위 초과가 없다.
    for (group, rot) in out.chunks_mut(4).zip(EK_ROT_RIGHT) {
        for (pos, ek) in group.iter_mut().enumerate() {
            let (plain, rotated) = if pos == 3 { (3, 0) } else { (pos, pos + 1) };
            round_key_xor_rot(ek, &w[plain], &w[rotated], rot);
        }
    }
    w.zeroize();
}

// =============================================================================
// 키 타입 + encrypt_block — RFC 5794 §2.4
// =============================================================================
//
// ARIA-N (N=12/14/16):
//   rounds 1..N-1 : 교대 F_O (odd) / F_E (even)
//   round N        : SL_2(P_{N-1} ⊕ ek_N) ⊕ ek_{N+1}
// 라운드 키 개수 = N+1 = 13/15/17.

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AriaKey128 {
    rk: [[u8; 16]; 13],
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AriaKey192 {
    rk: [[u8; 16]; 15],
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AriaKey256 {
    rk: [[u8; 16]; 17],
}

/// 표 구현 (시험 전용 기준) — round key 배열 길이 `M` 으로 라운드 수 결정.
/// `M` = N+1 → N 라운드 (N = 12/14/16). 운용 코드는 `crypt_impl` 을 쓴다.
#[cfg(test)]
fn encrypt_tables<const M: usize>(pt: &[u8; 16], rks: &[[u8; 16]; M]) -> [u8; 16] {
    // 최소 13 round keys (ARIA-128). 컴파일 타임 검사 — `M - 1`, `n - 1` 언더플로 불가.
    const { assert!(M >= 13) };
    let n = M - 1; // 라운드 수

    let mut d = *pt;
    // rounds 1..N-1 alternating F_O (odd round) / F_E (even round)
    // i=0 → round 1 (odd) → F_O. i 짝수 ⇒ round 홀수 ⇒ F_O.
    for i in 0..(n - 1) {
        d = if i % 2 == 0 {
            f_o(&d, &rks[i])
        } else {
            f_e(&d, &rks[i])
        };
    }
    // 마지막 라운드: SL_2(d ⊕ rks[N-1]) ⊕ rks[N]
    d = sl2(&xor16(&d, &rks[n - 1]));
    xor16(&d, &rks[n])
}

/// RFC 5794 §2.4 — equivalent inverse cipher의 decrypt 라운드 키를 `dk` 에 직접 기록.
///
/// 입력: ek[0..N+1] (총 N+1 키, encrypt용)
/// 출력: dk[0..N+1] (decrypt용)
///   dk[0]      = ek[N]              (RFC 표기 ek_{N+1}: 암호화의 마지막 키가 복호의 첫 키)
///   dk[i]      = A(ek[N-i])         i = 1..N-1 (중간 키는 역순 + 확산층 A 적용)
///   dk[N]      = ek[0]              (RFC 표기 ek_1: 암호화의 첫 키가 복호의 마지막 키)
///
/// out-pointer 인 이유는 키 스케줄과 같다 — 채워진 배열을 값으로 반환(move)하면
/// 원본이 소거되지 않고 스택에 남을 수 있다.
fn invert_round_keys_into<const M: usize>(dk: &mut [[u8; 16]; M], rks: &[[u8; 16]; M]) {
    let last = M - 1;
    dk[0] = rks[last];
    for i in 1..last {
        dk[i] = diffusion_a(&rks[last - i]);
    }
    dk[last] = rks[0];
}

/// 등가 복호 라운드키 보관소 — 모드 호출 1 회 동안만 존재하고 drop 시 소거된다.
///
/// 블록마다 dk 를 다시 계산하면 (확산층 11/13/15 회 + 복사 + 소거) 복호가 암호화의
/// 절반 속도가 된다. ECB/CBC 복호는 모드 호출당 1 회만 계산해 이 객체로 블록을 푼다.
/// 키 구조체에 dk 를 상주시키지 않는 이유: DRBG 백엔드는 update 마다 키를 만들고
/// 암호화만 하므로, 쓰지 않는 역변환 비용과 두 번째 CSP 사본만 늘어난다.
#[derive(Zeroize, ZeroizeOnDrop)]
struct AriaDecKeys<const M: usize> {
    dk: [[u8; 16]; M],
}

impl<const M: usize> AriaDecKeys<M> {
    /// `impl_aria_key!` 의 `new` 와 같은 구조: `staged` 에 만들고 반환 슬롯으로
    /// **복사** → `staged` 는 move 되지 않았으므로 drop 시 소거. `inline(never)` 로
    /// 호출자가 자신의 저장 위치를 반환 슬롯으로 넘기게 한다.
    #[inline(never)]
    fn new(ek: &[[u8; 16]; M]) -> Self {
        let mut staged = AriaDecKeys { dk: [[0u8; 16]; M] };
        invert_round_keys_into(&mut staged.dk, ek);
        AriaDecKeys { dk: staged.dk }
    }

    fn decrypt_block(&self, ct: &[u8; 16]) -> [u8; 16] {
        crypt_impl(&self.dk, ct)
    }
}

/// 키 타입별 블록 연산 (`new` / `encrypt_block` / `decrypt_block`).
/// 세 키 길이는 타입 이름·마스터키 길이·라운드키 개수·CK 순서만 다르다.
///
/// ## 키 스케줄 잔류물 (스택에 남는 CSP 사본) 방지
///
/// 예전 `new` 는 스케줄을 지역 배열에 만든 뒤 구조체로 **옮겨(move)** 반환했다.
/// move 의 원본은 drop 되지 않으므로, 반환 슬롯으로 복사된 뒤의 원본 지역 배열이
/// 소거되지 않은 채 스택에 남았다 (release 기계어: 0xd0/0xf0/0x110 바이트 memcpy 후
/// 원본 미소거). 원칙: **채워진 비밀은 move 하지 않는다 — 제자리에서 채우고, 밖으로
/// 내보낼 때는 복사한 뒤 원본을 소거한다.**
///   - `expand` 는 out-pointer 로 받은 `rk` 에 직접 쓰고, 자신이 만든 KL/KR 사본과
///     (`round_keys_into` 안의) W0..W3 를 소거한다.
///   - `new` (`#[inline(never)]`) 는 자기 프레임의 `staged` 키 객체에 스케줄을 만들고
///     반환 슬롯으로 **복사**한다 (`Self { rk: staged.rk }`). `staged` 는 move 되지
///     않았으므로 스코프 끝에서 `ZeroizeOnDrop` 이 소거한다.
///   - `new` 가 인라인되지 않으므로 호출자는 자신의 저장 위치를 반환 슬롯(sret)으로
///     넘긴다 → `Key::new(k).mode(..)` 형태의 호출에서 호출자 쪽 추가 사본이 없다.
///     (인라인되면 반환값이 호출자 임시 슬롯을 거쳐 다시 memcpy 되고 그 원본이 남는다
///     — 실제 Engine 호출부 기계어에서 확인된 현상이라 `inline(never)` 로 고정.)
///
/// 한계 (소스에서 보장 불가 — `scripts/check_key_schedule_residue.sh` 로 기계어 확인):
///   - Rust 의 move 는 복사 없음을 보장하지 않는다. 호출자가 키 객체를 다시 옮기면
///     (`Ok(key)` 로 감싸 값 반환, `Box::new(Key::new(..))` 등) 사본이 생길 수 있다.
///   - debug 빌드는 임시 슬롯을 거쳐 복사하며 그 임시 슬롯은 소거되지 않는다.
///   - 스케줄 계산(`round_keys_into` 와 그 말단 함수)의 스택 spill 은
///     `scripts/check_aria_ct.sh` 가 검사한다. 레지스터 잔류값은 통제하지 않는다.
macro_rules! impl_aria_key {
    ($key_ty:ident, $key_len:expr, $nrk:expr, $ck1:expr, $ck2:expr, $ck3:expr) => {
        impl $key_ty {
            /// KL = MK[0..16], KR = MK[16..] || 0-패딩 → `rk` 에 라운드키 직접 기록.
            fn expand(rk: &mut [[u8; 16]; $nrk], mk: &[u8; $key_len]) {
                let mut kl = [0u8; 16];
                let mut kr = [0u8; 16];
                kl.copy_from_slice(&mk[..16]);
                kr[..$key_len - 16].copy_from_slice(&mk[16..]);
                round_keys_into(rk, &kl, &kr, &$ck1, &$ck2, &$ck3);
                kl.zeroize();
                kr.zeroize();  // 마스터키 사본 (KL/KR) 소거. W0..W3 는 round_keys_into 가 소거.
            }

            #[inline(never)]
            pub fn new(mk: &[u8; $key_len]) -> Self {
                let mut staged = $key_ty { rk: [[0u8; 16]; $nrk] };
                Self::expand(&mut staged.rk, mk);
                // move 가 아니라 복사 — `staged` 는 여기서 drop 되며 소거된다.
                $key_ty { rk: staged.rk }
            }

            pub fn encrypt_block(&self, pt: &[u8; 16]) -> [u8; 16] {
                crypt_impl(&self.rk, pt)
            }

            /// 단일 블록 복호 (KCAVP MCT·테스트용). 호출마다 dk 를 제자리에서 계산·소거한다.
            /// 여러 블록은 모드 API (`ecb_decrypt` 등) 를 쓸 것 — dk 를 1 회만 계산한다.
            pub fn decrypt_block(&self, ct: &[u8; 16]) -> [u8; 16] {
                let mut dk = [[0u8; 16]; $nrk];
                invert_round_keys_into(&mut dk, &self.rk);
                let out = crypt_impl(&dk, ct);
                dk.zeroize();  // 매 호출 재계산된 등가복호 라운드키 소거
                out
            }

            /// 모드 호출 1 회용 복호기 (`impl_block16_modes!` 의 복호 경로가 사용).
            #[inline(always)]
            fn decryptor(&self) -> AriaDecKeys<$nrk> {
                AriaDecKeys::new(&self.rk)
            }
        }
    };
}

// CK 순서 — ARIA-128: (C1, C2, C3) / ARIA-192: (C2, C3, C1) / ARIA-256: (C3, C1, C2)
impl_aria_key!(AriaKey128, 16, 13, C1, C2, C3);
impl_aria_key!(AriaKey192, 24, 15, C2, C3, C1);
impl_aria_key!(AriaKey256, 32, 17, C3, C1, C2);

// =============================================================================
// 운용모드 — AES generic mode 함수 재사용 (블록 크기 16-byte 동일)
// =============================================================================
//
// `core::aes` 의 pub(crate) 모드 함수들이 `F: Fn(&[u8;16]) -> [u8;16]` 클로저로
// 추상화 → 블록 함수를 그대로 주입. ECB/CBC/CTR/OFB/CFB(1,8,64,128)/GCM
// 모두 KCMVP ARIAVS / SEEDVS 검증 대상 8 모드.
//
// 16-byte 블록 암호 공용: 키 타입이 `encrypt_block` / `decrypt_block`
// (`&[u8;16] -> [u8;16]`) 과 비공개 `decryptor()` 를 제공하면 된다. SEED (`core::seed`)
// 도 본 매크로를 쓴다.
//   - `decryptor()` 는 `decrypt_block(&[u8;16]) -> [u8;16]` 을 가진 값을 돌려준다.
//     ECB/CBC 복호는 모드 호출당 1 회 `decryptor()` 를 만들어 블록마다 재사용한다
//     (ARIA: 등가 복호 라운드키 1 회 계산, SEED: `&self` 그대로).
//   - 주의: CFB / CFB1 / GCM 은 복호 방향에서도 **encrypt_block** 을 쓴다.

macro_rules! impl_block16_modes {
    ($key_ty:ty) => {
        impl $key_ty {
            // ECB
            pub fn ecb_encrypt(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
                $crate::core::aes::ecb_process(data, |b| self.encrypt_block(b))
            }
            pub fn ecb_decrypt(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
                let d = self.decryptor();
                $crate::core::aes::ecb_process(data, |b| d.decrypt_block(b))
            }
            // CBC + PKCS#7
            pub fn cbc_encrypt(&self, pt: &[u8], iv: &[u8; 16]) -> Vec<u8> {
                $crate::core::aes::aes_cbc_encrypt_pkcs7(pt, iv, |b| self.encrypt_block(b))
            }
            pub fn cbc_decrypt(&self, ct: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
                let d = self.decryptor();
                $crate::core::aes::aes_cbc_decrypt_pkcs7(ct, iv, |b| d.decrypt_block(b))
            }
            // CBC nopad — KCAVP nopad 벡터용
            pub fn cbc_encrypt_nopad(&self, pt: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
                $crate::core::aes::aes_cbc_encrypt_nopad(pt, iv, |b| self.encrypt_block(b))
            }
            pub fn cbc_decrypt_nopad(&self, ct: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
                let d = self.decryptor();
                $crate::core::aes::aes_cbc_decrypt_nopad(ct, iv, |b| d.decrypt_block(b))
            }
            // CTR — encrypt/decrypt 동일
            pub fn ctr_crypt(&self, data: &[u8], init_counter: &[u8; 16]) -> Vec<u8> {
                $crate::core::aes::aes_ctr_crypt(data, init_counter, |b| self.encrypt_block(b))
            }
            // OFB — encrypt/decrypt 동일
            pub fn ofb_crypt(&self, data: &[u8], iv: &[u8; 16]) -> Vec<u8> {
                $crate::core::aes::aes_ofb_crypt(data, iv, |b| self.encrypt_block(b))
            }
            // CFB-{8,64,128} segment 모드
            pub fn cfb_encrypt(
                &self, data: &[u8], iv: &[u8; 16], segment_bits: usize,
            ) -> Result<Vec<u8>, &'static str> {
                $crate::core::aes::aes_cfb_segment_crypt(data, iv, segment_bits, true, |b| self.encrypt_block(b))
            }
            pub fn cfb_decrypt(
                &self, data: &[u8], iv: &[u8; 16], segment_bits: usize,
            ) -> Result<Vec<u8>, &'static str> {
                $crate::core::aes::aes_cfb_segment_crypt(data, iv, segment_bits, false, |b| self.encrypt_block(b))
            }
            // CFB1 — 비트 단위
            pub fn cfb1_encrypt(
                &self, input_bits: &[u8], bit_count: usize, iv: &[u8; 16],
            ) -> Result<Vec<u8>, &'static str> {
                $crate::core::aes::aes_cfb1_crypt(input_bits, bit_count, iv, true, |b| self.encrypt_block(b))
            }
            pub fn cfb1_decrypt(
                &self, input_bits: &[u8], bit_count: usize, iv: &[u8; 16],
            ) -> Result<Vec<u8>, &'static str> {
                $crate::core::aes::aes_cfb1_crypt(input_bits, bit_count, iv, false, |b| self.encrypt_block(b))
            }
            // GCM (가변 IV / 가변 태그)
            pub fn gcm_encrypt_with_tag_len(
                &self, pt: &[u8], aad: &[u8], iv: &[u8], tag_bits: usize,
            ) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
                $crate::core::aes::aes_gcm_encrypt_var(pt, aad, iv, tag_bits, |b| self.encrypt_block(b))
            }
            pub fn gcm_decrypt_with_tag_len(
                &self, ct: &[u8], aad: &[u8], iv: &[u8], tag: &[u8],
            ) -> Result<Vec<u8>, &'static str> {
                $crate::core::aes::aes_gcm_decrypt_var(ct, aad, iv, tag, |b| self.encrypt_block(b))
            }
            // 128-bit tag 편의 API
            pub fn gcm_encrypt(
                &self, pt: &[u8], aad: &[u8], iv: &[u8],
            ) -> Result<(Vec<u8>, [u8; 16]), &'static str> {
                let (ct, tv) = self.gcm_encrypt_with_tag_len(pt, aad, iv, 128)?;
                let mut tag = [0u8; 16];
                tag.copy_from_slice(&tv);
                Ok((ct, tag))
            }
            pub fn gcm_decrypt(
                &self, ct: &[u8], aad: &[u8], iv: &[u8], tag: &[u8; 16],
            ) -> Result<Vec<u8>, &'static str> {
                self.gcm_decrypt_with_tag_len(ct, aad, iv, tag)
            }
        }
    };
}
pub(crate) use impl_block16_modes;

impl_block16_modes!(AriaKey128);
impl_block16_modes!(AriaKey192);
impl_block16_modes!(AriaKey256);

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // ---------- 키 스케줄 오라클 (변경 전 값-반환 구현 그대로) ----------
    //
    // `round_keys_into` / `expand` 의 기준 구현. W0..W3 와 반환 배열 사본을 소거하지
    // 않으므로 운용 코드에서는 쓰지 않는다 (테스트 전용).

    fn derive_w(
        kl: &[u8; 16],
        kr: &[u8; 16],
        ck1: &[u8; 16],
        ck2: &[u8; 16],
        ck3: &[u8; 16],
    ) -> ([u8; 16], [u8; 16], [u8; 16], [u8; 16]) {
        let w0 = *kl;
        let w1 = xor16(&f_o(&w0, ck1), kr);
        let w2 = xor16(&f_e(&w1, ck2), &w0);
        let w3 = xor16(&f_o(&w2, ck3), &w1);
        (w0, w1, w2, w3)
    }

    /// RFC 5794 §2.3.2 — 17 라운드 키 생성. 키 사이즈별로 13/15/17 prefix 사용.
    ///
    /// 그룹별 회전:
    ///   ek1..ek4   : ROR(•, 19)
    ///   ek5..ek8   : ROR(•, 31)
    ///   ek9..ek12  : ROL(•, 61)
    ///   ek13..ek16 : ROL(•, 31)
    ///   ek17       : ROL(•, 19)
    ///
    /// 각 그룹의 4번째 키는 `ROT(W0/Wa, n) ⊕ W3` 패턴 (앞 3 키와 형태 다름!).
    fn round_keys_full(
        kl: &[u8; 16],
        kr: &[u8; 16],
        ck1: &[u8; 16],
        ck2: &[u8; 16],
        ck3: &[u8; 16],
    ) -> [[u8; 16]; 17] {
        let (w0, w1, w2, w3) = derive_w(kl, kr, ck1, ck2, ck3);
        [
            // 그룹 1 — ROR 19
            xor16(&w0, &rot_right_128(&w1, 19)),  // ek1
            xor16(&w1, &rot_right_128(&w2, 19)),  // ek2
            xor16(&w2, &rot_right_128(&w3, 19)),  // ek3
            xor16(&rot_right_128(&w0, 19), &w3),  // ek4
            // 그룹 2 — ROR 31
            xor16(&w0, &rot_right_128(&w1, 31)),  // ek5
            xor16(&w1, &rot_right_128(&w2, 31)),  // ek6
            xor16(&w2, &rot_right_128(&w3, 31)),  // ek7
            xor16(&rot_right_128(&w0, 31), &w3),  // ek8
            // 그룹 3 — ROL 61
            xor16(&w0, &rot_left_128(&w1, 61)),   // ek9
            xor16(&w1, &rot_left_128(&w2, 61)),   // ek10
            xor16(&w2, &rot_left_128(&w3, 61)),   // ek11
            xor16(&rot_left_128(&w0, 61), &w3),   // ek12
            // 그룹 4 — ROL 31
            xor16(&w0, &rot_left_128(&w1, 31)),   // ek13
            xor16(&w1, &rot_left_128(&w2, 31)),   // ek14
            xor16(&w2, &rot_left_128(&w3, 31)),   // ek15
            xor16(&rot_left_128(&w0, 31), &w3),   // ek16
            // 그룹 5 — ROL 19
            xor16(&w0, &rot_left_128(&w1, 19)),   // ek17
        ]
    }

    fn aria128_round_keys(mk: &[u8; 16]) -> [[u8; 16]; 13] {
        let mut kl = *mk;
        let mut kr = [0u8; 16];
        let mut full = round_keys_full(&kl, &kr, &C1, &C2, &C3);
        let mut out = [[0u8; 16]; 13];
        out[..13].copy_from_slice(&full[..13]);
        kl.zeroize();
        kr.zeroize();
        full.zeroize();  // 17 개 라운드키 사본 소거 (W0..W3 와 `out` 은 소거되지 않음)
        out
    }

    fn aria192_round_keys(mk: &[u8; 24]) -> [[u8; 16]; 15] {
        let mut kl = [0u8; 16];
        kl.copy_from_slice(&mk[0..16]);
        let mut kr = [0u8; 16];
        kr[0..8].copy_from_slice(&mk[16..24]);
        // 나머지 8바이트는 0으로 패딩
        let mut full = round_keys_full(&kl, &kr, &C2, &C3, &C1);
        let mut out = [[0u8; 16]; 15];
        out[..15].copy_from_slice(&full[..15]);
        kl.zeroize();
        kr.zeroize();
        full.zeroize();  // 17 개 라운드키 사본 소거 (W0..W3 와 `out` 은 소거되지 않음)
        out
    }

    fn aria256_round_keys(mk: &[u8; 32]) -> [[u8; 16]; 17] {
        let mut kl = [0u8; 16];
        kl.copy_from_slice(&mk[0..16]);
        let mut kr = [0u8; 16];
        kr.copy_from_slice(&mk[16..32]);
        let out = round_keys_full(&kl, &kr, &C3, &C1, &C2);
        kl.zeroize();
        kr.zeroize();  // KL/KR 사본 소거
        out
    }

    /// SB1 / SB_INV1 상호 역원 — 256 입력 모두 검증.
    /// SB1 = AES S-box 이므로 한 바이트 오류라도 즉시 표면화.
    #[test]
    fn sbox1_inverse_roundtrip() {
        for x in 0u32..=255 {
            let x = x as u8;
            assert_eq!(
                SB_INV1[SB1[x as usize] as usize], x,
                "SB_INV1[SB1[{:#x}]] != {:#x}", x, x
            );
        }
    }

    /// SB2 / SB_INV2 상호 역원 — 256 입력 모두 검증.
    /// RFC 5794 §2.4.1 SB2 자체 정의 → transcription 검증의 핵심.
    #[test]
    fn sbox2_inverse_roundtrip() {
        for x in 0u32..=255 {
            let x = x as u8;
            assert_eq!(
                SB_INV2[SB2[x as usize] as usize], x,
                "SB_INV2[SB2[{:#x}]] != {:#x}", x, x
            );
        }
    }

    /// SB1 = AES S-box 첫 바이트 (0x63) 확인.
    #[test]
    fn sbox1_known_aes_first_byte() {
        assert_eq!(SB1[0], 0x63, "SB1 = AES S-box");
        assert_eq!(SB_INV1[0x63], 0x00, "SB_INV1 = AES inverse S-box");
    }

    // ---------- SL1 / SL2 ----------

    /// SL1 zero 입력 — (SB1[0], SB2[0], SB_INV1[0], SB_INV2[0]) × 4 = 결정론.
    #[test]
    fn sl1_zero_input_known_pattern() {
        let z = [0u8; 16];
        let out = sl1(&z);
        for i in 0..4 {
            assert_eq!(out[i * 4],     SB1[0],     "SL1[{}*4]", i);
            assert_eq!(out[i * 4 + 1], SB2[0],     "SL1[{}*4+1]", i);
            assert_eq!(out[i * 4 + 2], SB_INV1[0], "SL1[{}*4+2]", i);
            assert_eq!(out[i * 4 + 3], SB_INV2[0], "SL1[{}*4+3]", i);
        }
    }

    /// SL2 zero 입력 — (SB_INV1[0], SB_INV2[0], SB1[0], SB2[0]) × 4.
    #[test]
    fn sl2_zero_input_known_pattern() {
        let z = [0u8; 16];
        let out = sl2(&z);
        for i in 0..4 {
            assert_eq!(out[i * 4],     SB_INV1[0]);
            assert_eq!(out[i * 4 + 1], SB_INV2[0]);
            assert_eq!(out[i * 4 + 2], SB1[0]);
            assert_eq!(out[i * 4 + 3], SB2[0]);
        }
    }

    /// RFC 5794 §2.4 invariant: SL1 / SL2 는 상호 역원.
    /// 16바이트 모든 단일 값에 대해 SL2(SL1(x)) == x 증명.
    #[test]
    fn sl1_sl2_are_mutual_inverses() {
        for v in 0u32..=255 {
            let x = [v as u8; 16];
            assert_eq!(sl2(&sl1(&x)), x, "SL2(SL1([{:#x};16])) != id", v);
            assert_eq!(sl1(&sl2(&x)), x, "SL1(SL2([{:#x};16])) != id", v);
        }
    }

    /// 비균일 입력에서도 SL2(SL1(x)) == x.
    #[test]
    fn sl1_sl2_invariant_arbitrary_input() {
        let x = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];
        assert_eq!(sl2(&sl1(&x)), x);
        assert_eq!(sl1(&sl2(&x)), x);
    }

    // ---------- 확산층 A ----------

    /// All-zero in → all-zero out (선형성).
    #[test]
    fn diffusion_a_zero_preserves() {
        assert_eq!(diffusion_a(&[0u8; 16]), [0u8; 16]);
    }

    /// 단위벡터 16개 모두에 대해 A(A(e_i)) == e_i.
    /// 이건 M^2 == I 의 직접 검증 — 매트릭스 transcription 오류 즉시 노출.
    #[test]
    fn diffusion_a_involution_basis_vectors() {
        for bit_pos in 0..128 {
            let mut e = [0u8; 16];
            e[bit_pos / 8] = 1u8 << (7 - bit_pos % 8);
            assert_eq!(diffusion_a(&diffusion_a(&e)), e, "bit_pos={}", bit_pos);
        }
    }

    /// 일반 입력 50개에 대해 A(A(v)) == v.
    #[test]
    fn diffusion_a_involution_arbitrary() {
        // PRNG-free 결정적 입력 생성: i*0x9E3779B1 (golden ratio split) 패턴
        for seed in 0u32..50 {
            let mut v = [0u8; 16];
            let mut s = seed.wrapping_mul(0x9E37_79B1);
            for byte in v.iter_mut() {
                s = s.wrapping_mul(1664525).wrapping_add(1013904223);
                *byte = (s >> 24) as u8;
            }
            assert_eq!(diffusion_a(&diffusion_a(&v)), v, "seed={}", seed);
        }
    }

    /// 각 row 가 정확히 7 bits 종속성. 매트릭스 sparsity 구조 검증.
    /// (행 i 의 1-비트 수 = e_i 위치에 1 인 항의 수)
    #[test]
    fn diffusion_a_each_row_has_seven_terms() {
        // 각 출력 byte y[i] 가 7개의 입력 byte에 의존함을 확인.
        // 16 입력 byte 각각을 한 번씩 1로 set하고 y[i] 가 toggle 되는 횟수를 셈.
        for out_idx in 0..16 {
            let mut count = 0;
            for in_byte_idx in 0..16 {
                let mut x = [0u8; 16];
                x[in_byte_idx] = 0xff;
                if diffusion_a(&x)[out_idx] != 0 {
                    count += 1;
                }
            }
            assert_eq!(count, 7, "y[{}] depends on {} bytes (expected 7)", out_idx, count);
        }
    }

    // ---------- F_O / F_E ----------

    /// xor16 정확성 — 명시적 패턴.
    #[test]
    fn xor16_zero_identity() {
        let a = [0xa5u8; 16];
        let z = [0u8; 16];
        assert_eq!(xor16(&a, &z), a);
        assert_eq!(xor16(&a, &a), z);
    }

    /// F_O = A ∘ SL1 ∘ XOR_RK — composition wiring 검증.
    #[test]
    fn f_o_matches_explicit_composition() {
        let d  = [0x12u8; 16];
        let rk = [0x34u8; 16];
        let expected = diffusion_a(&sl1(&xor16(&d, &rk)));
        assert_eq!(f_o(&d, &rk), expected);
    }

    /// F_E = A ∘ SL2 ∘ XOR_RK — composition wiring 검증.
    #[test]
    fn f_e_matches_explicit_composition() {
        let d  = [0x56u8; 16];
        let rk = [0x78u8; 16];
        let expected = diffusion_a(&sl2(&xor16(&d, &rk)));
        assert_eq!(f_e(&d, &rk), expected);
    }

    /// F_O 와 F_E 는 SL1/SL2 가 다르므로 결과가 달라야 함 (동일 D, RK).
    #[test]
    fn f_o_and_f_e_differ_for_same_inputs() {
        let d  = [0x9au8; 16];
        let rk = [0xbcu8; 16];
        assert_ne!(f_o(&d, &rk), f_e(&d, &rk));
    }

    // ---------- 회전 + 키 스케줄 ----------

    /// rot_right_128 / rot_left_128 — 0 비트 회전은 항등.
    #[test]
    fn rotation_zero_is_identity() {
        let v = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
            0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
        ];
        assert_eq!(rot_right_128(&v, 0), v);
        assert_eq!(rot_left_128(&v, 0), v);
    }

    /// 128 비트 회전은 항등.
    #[test]
    fn rotation_full_period_is_identity() {
        let v = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
            0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
        ];
        assert_eq!(rot_right_128(&v, 128), v);
        assert_eq!(rot_left_128(&v, 128), v);
    }

    /// ROR(x, n) ∘ ROL(x, n) == identity.
    #[test]
    fn rotation_inverse_pairs() {
        let v = [0xa5u8; 16];
        for n in [1u32, 19, 31, 61, 67, 127] {
            assert_eq!(rot_left_128(&rot_right_128(&v, n), n), v, "ROL∘ROR n={}", n);
            assert_eq!(rot_right_128(&rot_left_128(&v, n), n), v, "ROR∘ROL n={}", n);
        }
    }

    /// MSB-set 입력에 대해 1-bit ROR 검증.
    #[test]
    fn rotation_single_bit_known() {
        // 0x80...00 = bit 127 (MSB) set. ROR(.,1) → bit 126 set → 0x40...00.
        let mut x = [0u8; 16];
        x[0] = 0x80;
        let mut expected = [0u8; 16];
        expected[0] = 0x40;
        assert_eq!(rot_right_128(&x, 1), expected);
        // ROL(0x40...00, 1) → 0x80...00
        assert_eq!(rot_left_128(&expected, 1), x);
    }

    /// 라운드 키 결정성 (같은 MK → 같은 ek_i 시퀀스).
    #[test]
    fn aria128_round_keys_deterministic() {
        let mk = [0x42u8; 16];
        assert_eq!(aria128_round_keys(&mk), aria128_round_keys(&mk));
    }

    /// 라운드 키들은 서로 다 달라야 함 (degenerate 스케줄 방지).
    #[test]
    fn aria128_round_keys_all_distinct() {
        let mk = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ];
        let rks = aria128_round_keys(&mk);
        for i in 0..rks.len() {
            for j in (i + 1)..rks.len() {
                assert_ne!(rks[i], rks[j], "ek{} == ek{}", i + 1, j + 1);
            }
        }
    }

    /// 제자리(out-pointer) 키 스케줄 `expand` 가 기존 값-반환 스케줄(오라클,
    /// `aria{128,192,256}_round_keys`) 과 13/15/17 개 라운드키 전부에서 일치.
    /// 키: RFC 5794 §3 키(00 01 02 ...) + LCG 키 8 개.
    #[test]
    fn aria_round_keys_into_matches_reference() {
        fn lcg_key<const N: usize>(seed: u32) -> [u8; N] {
            let mut s = seed.wrapping_mul(0x9E37_79B1).wrapping_add(1);
            core::array::from_fn(|_| {
                s = s.wrapping_mul(1664525).wrapping_add(1013904223);
                (s >> 24) as u8
            })
        }
        for trial in 0..9u32 {
            let k128: [u8; 16] = if trial == 0 { core::array::from_fn(|i| i as u8) } else { lcg_key(trial) };
            let mut rk = [[0u8; 16]; 13];
            AriaKey128::expand(&mut rk, &k128);
            assert_eq!(rk, aria128_round_keys(&k128), "ARIA-128 trial={}", trial);
            assert_eq!(AriaKey128::new(&k128).rk, rk);

            let k192: [u8; 24] = if trial == 0 { core::array::from_fn(|i| i as u8) } else { lcg_key(trial + 100) };
            let mut rk = [[0u8; 16]; 15];
            AriaKey192::expand(&mut rk, &k192);
            assert_eq!(rk, aria192_round_keys(&k192), "ARIA-192 trial={}", trial);
            assert_eq!(AriaKey192::new(&k192).rk, rk);

            let k256: [u8; 32] = if trial == 0 { core::array::from_fn(|i| i as u8) } else { lcg_key(trial + 200) };
            let mut rk = [[0u8; 16]; 17];
            AriaKey256::expand(&mut rk, &k256);
            assert_eq!(rk, aria256_round_keys(&k256), "ARIA-256 trial={}", trial);
            assert_eq!(AriaKey256::new(&k256).rk, rk);
        }
    }

    // ---------- encrypt_block + RFC 5794 §3 KAT ----------
    //
    // RFC 5794 §3 — 공식 KAT (PT 동일, key 사이즈별 CT 다름).

    const RFC_PT: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ];

    /// RFC 5794 §3.1 — ARIA-128 KAT.
    /// MK = 000102030405060708090a0b0c0d0e0f
    /// CT = d718fbd6ab644c739da95f3be6451778
    #[test]
    fn aria128_rfc5794_kat() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ];
        let expected = [
            0xd7, 0x18, 0xfb, 0xd6, 0xab, 0x64, 0x4c, 0x73,
            0x9d, 0xa9, 0x5f, 0x3b, 0xe6, 0x45, 0x17, 0x78,
        ];
        let k = AriaKey128::new(&key);
        let ct = k.encrypt_block(&RFC_PT);
        assert_eq!(ct, expected, "ARIA-128 RFC 5794 §3.1 KAT");
    }

    /// ARIA-192 KCAVP MMT cross-check vs OpenSSL 3.6.1 ARIA-192-ECB.
    /// (KISA 채점 회신 vs OpenSSL ground truth — 회귀 방지용 영구 테스트.)
    #[test]
    fn aria192_kcavp_mmt_record0_byte_exact_with_openssl() {
        let key: [u8; 24] = [0x57,0xF1,0xB0,0x7A,0xF5,0x2A,0x0C,0x98,0x4C,0x57,0x33,0x59,
                              0xA9,0x9C,0x8C,0x18,0x4E,0x47,0xF9,0xBE,0xD0,0xA9,0x5E,0x35];
        let iv:  [u8; 16] = [0xBE,0x25,0x5D,0x20,0x83,0x86,0x64,0xC9,
                              0x8E,0x95,0xEA,0x5A,0xB0,0xEC,0xF5,0x51];
        let openssl_expected: [u8; 16] = [0x53,0x79,0x7B,0xEA,0xC0,0x60,0x8B,0x57,
                                            0x7B,0x6D,0x69,0xBF,0x48,0xA5,0x42,0x33];
        let aria = AriaKey192::new(&key);
        assert_eq!(aria.encrypt_block(&iv), openssl_expected);
    }

    /// RFC 5794 §3.2 — ARIA-192 KAT.
    /// CT = 26449c1805dbe7aa25a468ce263a9e79
    #[test]
    fn aria192_rfc5794_kat() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        ];
        let expected = [
            0x26, 0x44, 0x9c, 0x18, 0x05, 0xdb, 0xe7, 0xaa,
            0x25, 0xa4, 0x68, 0xce, 0x26, 0x3a, 0x9e, 0x79,
        ];
        let k = AriaKey192::new(&key);
        let ct = k.encrypt_block(&RFC_PT);
        assert_eq!(ct, expected, "ARIA-192 RFC 5794 §3.2 KAT");
    }

    /// RFC 5794 §3.3 — ARIA-256 KAT.
    /// CT = f92bd7c79fb72e2f2b8f80c1972d24fc
    #[test]
    fn aria256_rfc5794_kat() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let expected = [
            0xf9, 0x2b, 0xd7, 0xc7, 0x9f, 0xb7, 0x2e, 0x2f,
            0x2b, 0x8f, 0x80, 0xc1, 0x97, 0x2d, 0x24, 0xfc,
        ];
        let k = AriaKey256::new(&key);
        let ct = k.encrypt_block(&RFC_PT);
        assert_eq!(ct, expected, "ARIA-256 RFC 5794 §3.3 KAT");
    }

    /// 같은 키로 같은 PT 는 결정론적.
    #[test]
    fn aria_encrypt_deterministic() {
        let k = AriaKey128::new(&[0x42u8; 16]);
        let pt = [0xa5u8; 16];
        let ct1 = k.encrypt_block(&pt);
        let ct2 = k.encrypt_block(&pt);
        assert_eq!(ct1, ct2);
    }

    // ---------- decrypt_block ----------

    /// ARIA-128 RFC §3.1 KAT 의 decrypt 방향 검증.
    #[test]
    fn aria128_decrypt_rfc5794_kat() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ];
        let ct = [
            0xd7, 0x18, 0xfb, 0xd6, 0xab, 0x64, 0x4c, 0x73,
            0x9d, 0xa9, 0x5f, 0x3b, 0xe6, 0x45, 0x17, 0x78,
        ];
        let k = AriaKey128::new(&key);
        assert_eq!(k.decrypt_block(&ct), RFC_PT, "ARIA-128 decrypt RFC §3.1");
    }

    /// ARIA-192 RFC §3.2 decrypt.
    #[test]
    fn aria192_decrypt_rfc5794_kat() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        ];
        let ct = [
            0x26, 0x44, 0x9c, 0x18, 0x05, 0xdb, 0xe7, 0xaa,
            0x25, 0xa4, 0x68, 0xce, 0x26, 0x3a, 0x9e, 0x79,
        ];
        let k = AriaKey192::new(&key);
        assert_eq!(k.decrypt_block(&ct), RFC_PT);
    }

    /// ARIA-256 RFC §3.3 decrypt.
    #[test]
    fn aria256_decrypt_rfc5794_kat() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let ct = [
            0xf9, 0x2b, 0xd7, 0xc7, 0x9f, 0xb7, 0x2e, 0x2f,
            0x2b, 0x8f, 0x80, 0xc1, 0x97, 0x2d, 0x24, 0xfc,
        ];
        let k = AriaKey256::new(&key);
        assert_eq!(k.decrypt_block(&ct), RFC_PT);
    }

    /// 라운드트립 — encrypt 후 decrypt 로 평문 복원 (모든 키 사이즈, 다양한 PT).
    #[test]
    fn aria_encrypt_decrypt_roundtrip_all_sizes() {
        let pts: &[[u8; 16]] = &[
            [0u8; 16],
            [0xffu8; 16],
            [0xa5u8; 16],
            RFC_PT,
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
             0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10],
        ];

        let k128 = AriaKey128::new(&[0x42u8; 16]);
        let k192 = AriaKey192::new(&[0x55u8; 24]);
        let k256 = AriaKey256::new(&[0x77u8; 32]);

        for pt in pts {
            assert_eq!(k128.decrypt_block(&k128.encrypt_block(pt)), *pt, "ARIA-128 RT");
            assert_eq!(k192.decrypt_block(&k192.encrypt_block(pt)), *pt, "ARIA-192 RT");
            assert_eq!(k256.decrypt_block(&k256.encrypt_block(pt)), *pt, "ARIA-256 RT");
        }
    }

    // ---------- 운용모드 왕복 (ECB/CBC/CTR/OFB/CFB/GCM) ----------

    #[test]
    fn aria128_ecb_roundtrip() {
        let k = AriaKey128::new(&[0x11u8; 16]);
        let pt: Vec<u8> = (0..64u8).collect();
        let ct = k.ecb_encrypt(&pt).unwrap();
        assert_ne!(ct, pt);
        assert_eq!(k.ecb_decrypt(&ct).unwrap(), pt);
    }

    #[test]
    fn aria192_ecb_roundtrip() {
        let k = AriaKey192::new(&[0x22u8; 24]);
        let pt: Vec<u8> = (0..32u8).collect();
        let ct = k.ecb_encrypt(&pt).unwrap();
        assert_eq!(k.ecb_decrypt(&ct).unwrap(), pt);
    }

    #[test]
    fn aria256_ecb_roundtrip() {
        let k = AriaKey256::new(&[0x33u8; 32]);
        let pt: Vec<u8> = (0..48u8).collect();
        let ct = k.ecb_encrypt(&pt).unwrap();
        assert_eq!(k.ecb_decrypt(&ct).unwrap(), pt);
    }

    #[test]
    fn aria128_cbc_pkcs7_various_lengths() {
        let k = AriaKey128::new(&[0x44u8; 16]);
        let iv = [0x55u8; 16];
        for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 100] {
            let pt: Vec<u8> = (0..len as u8).collect();
            let ct = k.cbc_encrypt(&pt, &iv);
            assert_eq!(k.cbc_decrypt(&ct, &iv).unwrap(), pt, "CBC len={}", len);
        }
    }

    #[test]
    fn aria256_cbc_nopad_roundtrip() {
        let k = AriaKey256::new(&[0x66u8; 32]);
        let iv = [0x77u8; 16];
        let pt: Vec<u8> = (0..48u8).collect();
        let ct = k.cbc_encrypt_nopad(&pt, &iv).unwrap();
        assert_eq!(k.cbc_decrypt_nopad(&ct, &iv).unwrap(), pt);
    }

    #[test]
    fn aria_cbc_nopad_rejects_unaligned() {
        let k = AriaKey128::new(&[0u8; 16]);
        let iv = [0u8; 16];
        assert!(k.cbc_encrypt_nopad(&[1, 2, 3], &iv).is_err());
        assert!(k.cbc_decrypt_nopad(&[1, 2, 3], &iv).is_err());
    }

    #[test]
    fn aria192_ctr_roundtrip_partial_block() {
        let k = AriaKey192::new(&[0x88u8; 24]);
        let counter = [0x99u8; 16];
        for len in [1usize, 15, 16, 17, 32, 100] {
            let pt: Vec<u8> = (0..len as u8).collect();
            let ct = k.ctr_crypt(&pt, &counter);
            // CTR 자기-역원
            assert_eq!(k.ctr_crypt(&ct, &counter), pt, "CTR len={}", len);
        }
    }

    #[test]
    fn aria128_ofb_roundtrip() {
        let k = AriaKey128::new(&[0xaau8; 16]);
        let iv = [0xbbu8; 16];
        let pt = b"OFB mode test for ARIA".to_vec();
        let ct = k.ofb_crypt(&pt, &iv);
        assert_eq!(k.ofb_crypt(&ct, &iv), pt);
    }

    #[test]
    fn aria256_cfb_segment_roundtrip_all_segments() {
        let k = AriaKey256::new(&[0xccu8; 32]);
        let iv = [0xddu8; 16];
        for segment_bits in [8usize, 64, 128] {
            let bytes = segment_bits / 8;
            let pt = vec![0xeeu8; bytes * 4]; // 4 segments
            let ct = k.cfb_encrypt(&pt, &iv, segment_bits).unwrap();
            assert_eq!(k.cfb_decrypt(&ct, &iv, segment_bits).unwrap(), pt, "CFB s={}", segment_bits);
        }
    }

    #[test]
    fn aria_cfb_rejects_invalid_segment() {
        let k = AriaKey128::new(&[0u8; 16]);
        let iv = [0u8; 16];
        // segment_bits ∉ {8, 64, 128} → Err
        assert!(k.cfb_encrypt(&[0u8; 16], &iv, 32).is_err());
    }

    #[test]
    fn aria192_cfb1_roundtrip_bit_units() {
        let k = AriaKey192::new(&[0x33u8; 24]);
        let iv = [0x44u8; 16];
        // 13 bits = 2 bytes packed (마지막 부분 byte)
        let pt_bits = vec![0b1011_0100u8, 0b1010_1000u8]; // 13 비트만 의미
        let bit_count = 13;
        let ct = k.cfb1_encrypt(&pt_bits, bit_count, &iv).unwrap();
        let dec = k.cfb1_decrypt(&ct, bit_count, &iv).unwrap();
        // 의미 있는 13 비트만 비교
        for j in 0..bit_count {
            let pt_bit = (pt_bits[j / 8] >> (7 - j % 8)) & 1;
            let dec_bit = (dec[j / 8] >> (7 - j % 8)) & 1;
            assert_eq!(pt_bit, dec_bit, "bit {}", j);
        }
    }

    #[test]
    fn aria128_gcm_96bit_iv_roundtrip() {
        let k = AriaKey128::new(&[0xaau8; 16]);
        let iv = [0xbbu8; 12];
        let aad = b"associated data";
        let pt = b"hello ARIA-GCM!".to_vec();
        let (ct, tag) = k.gcm_encrypt(&pt, aad, &iv).unwrap();
        let dec = k.gcm_decrypt(&ct, aad, &iv, &tag).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn aria256_gcm_non96_iv_truncated_tag() {
        let k = AriaKey256::new(&[0xccu8; 32]);
        let iv = [0xddu8; 8]; // 비-96 IV → GHASH-based J0
        let aad = b"";
        let pt = b"truncated tag test".to_vec();
        for tag_bits in [32usize, 64, 96, 128] {
            let (ct, tag) = k.gcm_encrypt_with_tag_len(&pt, aad, &iv, tag_bits).unwrap();
            assert_eq!(tag.len(), tag_bits / 8);
            let dec = k.gcm_decrypt_with_tag_len(&ct, aad, &iv, &tag).unwrap();
            assert_eq!(dec, pt, "tag_bits={}", tag_bits);
        }
    }

    #[test]
    fn aria192_gcm_rejects_tampered_tag() {
        let k = AriaKey192::new(&[0xeeu8; 24]);
        let iv = [0xffu8; 12];
        let pt = b"auth me".to_vec();
        let (ct, mut tag) = k.gcm_encrypt(&pt, b"", &iv).unwrap();
        tag[0] ^= 1;
        assert!(k.gcm_decrypt(&ct, b"", &iv, &tag).is_err());
    }

    // ---------- 독립 구현 교차검증 (RustCrypto aria 0.2) ----------
    //
    // 본 모듈 구현이 RFC 5794 §3 KAT 1 vector × 3 keysize 외에도 임의 입력에서
    // 정확함을 입증. RustCrypto aria 는 별도 코드베이스 → 양쪽 모두 RFC 5794
    // 정확 구현일 때만 byte-equal.

    use ::aria::{Aria128, Aria192, Aria256};
    use ::aria::cipher::{BlockCipherEncrypt, BlockCipherDecrypt, KeyInit};
    use ::aria::cipher::array::Array;

    /// 결정적 byte 시퀀스 생성기 (LCG).
    fn lcg_bytes(seed: u32, n: usize) -> Vec<u8> {
        let mut s = seed.wrapping_mul(0x9E37_79B1).wrapping_add(1);
        (0..n).map(|_| {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            (s >> 24) as u8
        }).collect()
    }

    #[test]
    fn aria128_xref_rustcrypto_aria_8_vectors() {
        for trial in 0..8u32 {
            let kbytes = lcg_bytes(trial * 7 + 1, 16);
            let pbytes = lcg_bytes(trial * 7 + 100, 16);
            let mut key = [0u8; 16]; key.copy_from_slice(&kbytes);
            let mut pt  = [0u8; 16]; pt.copy_from_slice(&pbytes);

            // 본 모듈
            let our = AriaKey128::new(&key);
            let our_ct = our.encrypt_block(&pt);
            let our_pt_round = our.decrypt_block(&our_ct);

            // RustCrypto aria 0.2
            let key_arr: Array<u8, _> = key.into();
            let ref_cipher = Aria128::new(&key_arr);
            let mut ref_block: Array<u8, _> = pt.into();
            ref_cipher.encrypt_block(&mut ref_block);
            let ref_ct: [u8; 16] = ref_block.into();
            assert_eq!(our_ct, ref_ct, "ARIA-128 enc xref trial={}", trial);

            let mut ref_back: Array<u8, _> = ref_ct.into();
            ref_cipher.decrypt_block(&mut ref_back);
            let ref_pt: [u8; 16] = ref_back.into();
            assert_eq!(our_pt_round, ref_pt);
            assert_eq!(our_pt_round, pt);
        }
    }

    #[test]
    fn aria192_xref_rustcrypto_aria_8_vectors() {
        for trial in 0..8u32 {
            let kbytes = lcg_bytes(trial * 11 + 7, 24);
            let pbytes = lcg_bytes(trial * 11 + 200, 16);
            let mut key = [0u8; 24]; key.copy_from_slice(&kbytes);
            let mut pt  = [0u8; 16]; pt.copy_from_slice(&pbytes);

            let our = AriaKey192::new(&key);
            let our_ct = our.encrypt_block(&pt);

            let key_arr: Array<u8, _> = key.into();
            let ref_cipher = Aria192::new(&key_arr);
            let mut ref_block: Array<u8, _> = pt.into();
            ref_cipher.encrypt_block(&mut ref_block);
            let ref_ct: [u8; 16] = ref_block.into();
            assert_eq!(our_ct, ref_ct, "ARIA-192 xref trial={}", trial);

            let mut ref_back: Array<u8, _> = ref_ct.into();
            ref_cipher.decrypt_block(&mut ref_back);
            let ref_pt: [u8; 16] = ref_back.into();
            assert_eq!(our.decrypt_block(&our_ct), ref_pt);
        }
    }

    #[test]
    fn aria256_xref_rustcrypto_aria_8_vectors() {
        for trial in 0..8u32 {
            let kbytes = lcg_bytes(trial * 13 + 11, 32);
            let pbytes = lcg_bytes(trial * 13 + 300, 16);
            let mut key = [0u8; 32]; key.copy_from_slice(&kbytes);
            let mut pt  = [0u8; 16]; pt.copy_from_slice(&pbytes);

            let our = AriaKey256::new(&key);
            let our_ct = our.encrypt_block(&pt);

            let key_arr: Array<u8, _> = key.into();
            let ref_cipher = Aria256::new(&key_arr);
            let mut ref_block: Array<u8, _> = pt.into();
            ref_cipher.encrypt_block(&mut ref_block);
            let ref_ct: [u8; 16] = ref_block.into();
            assert_eq!(our_ct, ref_ct, "ARIA-256 xref trial={}", trial);

            let mut ref_back: Array<u8, _> = ref_ct.into();
            ref_cipher.decrypt_block(&mut ref_back);
            let ref_pt: [u8; 16] = ref_back.into();
            assert_eq!(our.decrypt_block(&our_ct), ref_pt);
        }
    }

    // ---------- 운용모드 고정 벡터 (byte-exact, 양방향) ----------
    //
    // 위 모드 테스트는 전부 encrypt→decrypt 왕복이라, 래퍼가 양방향 모두 잘못된
    // 프리미티브/인자에 연결돼도 통과한다. 아래는 하드코딩한 기대값과 직접 비교한다.
    //
    // 출처: **교차 구현 회귀 핀** (공식 표준 벡터 아님 — RFC 5794 는 단일 블록 KAT 만
    // 제공하며 그것은 위 `aria*_rfc5794_kat` 가 담당). OpenSSL 3.0.13 (30 Jan 2024)
    // CLI 로 1 회 생성 (2026-12-01), 테스트 실행 시 외부 도구 불필요:
    //   openssl enc -aria-{128,192,256}-{ecb,cbc,ctr,ofb,cfb8,cfb,cfb1} -e \
    //       -K <키 hex> [-iv 0f1e2d3c4b5a69788796a5b4c3d2e1f0] [-nopad]
    //   (CBC PKCS#7 벡터만 -nopad 없이 생성. 키 = RFC 5794 §3 의 00 01 02 ... 키.)
    // 평문 PT[i] = (7·i + 3) mod 256, i = 0..48. 접두 길이는 필드 이름에 표기.

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const MODE_IV: [u8; 16] = [
        0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
        0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
    ];

    fn mode_pt() -> Vec<u8> {
        (0..48u32).map(|i| (i * 7 + 3) as u8).collect()
    }

    /// 키 길이별 기대 암호문 (hex).
    struct ModeVectors {
        ecb_48: &'static str,
        cbc_nopad_48: &'static str,
        cbc_pkcs7_37: &'static str,
        ctr_37: &'static str,
        ofb_37: &'static str,
        cfb8_19: &'static str,
        cfb128_48: &'static str,
        cfb1_24bit: &'static str,
    }

    const ARIA128_MODE_VECTORS: ModeVectors = ModeVectors {
        ecb_48: "61b6a74c38697be53958863edffa714f54ebd288eb4e04dd1f8949120e549cced917126ec02ab3f5ad777e5d51f226b1",
        cbc_nopad_48: "a7e77ad73f7108803d94cb007ed50ab7bb4ec75d1cdd34c6aee89619d9379ff01b3bdb69b8a06daa0f9b6769ea270c5d",
        cbc_pkcs7_37: "a7e77ad73f7108803d94cb007ed50ab7bb4ec75d1cdd34c6aee89619d9379ff02f6706044b092ae79ef9f16fcbd51836",
        ctr_37: "67cd0e6f9b170057a7dd703fbe92d2b72c967976466591c8dc995054f07bc73d8be04656e3",
        ofb_37: "67cd0e6f9b170057a7dd703fbe92d2b713fed0581e1d07b29bbcaea6237319cc0161873a7c",
        cfb8_19: "67636d8e7747edc9320d0677bab691fd59a7fc",
        cfb128_48: "67cd0e6f9b170057a7dd703fbe92d2b7b0a2f739fa6fdbb6fb4c0e93ee6d82ec7e25129f212966deec33863a68e81644",
        cfb1_24bit: "239f55",
    };

    const ARIA192_MODE_VECTORS: ModeVectors = ModeVectors {
        ecb_48: "0f4abe6af7fcb770f51c4c70e7d951b61a4c651898f8c02bda78c9415507d98a2e89efc0071aff7d11f95937d13df326",
        cbc_nopad_48: "200631192f500d8f5c9a52c0e5c88334a8be40dfb5cb0acab63e66eb2318d5d45b263b97ed603193bd103772df71fb72",
        cbc_pkcs7_37: "200631192f500d8f5c9a52c0e5c88334a8be40dfb5cb0acab63e66eb2318d5d4de54247dd8e209041698b5964e0c0da1",
        ctr_37: "28d800ab5042279712e3d7890cd15a4b1dbd4239f6bad71a6820c3e28a926fa2aa9e867a83",
        ofb_37: "28d800ab5042279712e3d7890cd15a4bfe8e97fa341afeb65b58fdbf583f6fdf4a032a2a99",
        cfb8_19: "28d4a58d70e4df5030f243e631834252796183",
        cfb128_48: "28d800ab5042279712e3d7890cd15a4b98d1433fc0e5d9a97842db29dcfe728e0bf18bbd72185cc32bdf46a61ceee164",
        cfb1_24bit: "12bd4d",
    };

    const ARIA256_MODE_VECTORS: ModeVectors = ModeVectors {
        ecb_48: "c9099cda0b4b60477ce96c2d97674f0afa4717630b81993a4246dc380e198bc4769e6c74c80577f533985db15df36175",
        cbc_nopad_48: "3dc20d1b1a425d2f3c96e122e0580aa0a24f1198a5b527f9a2147697b6e289ae85a10bfa8114e04a5bfa5fc641d1047f",
        cbc_pkcs7_37: "3dc20d1b1a425d2f3c96e122e0580aa0a24f1198a5b527f9a2147697b6e289ae43174a43b442049d85eb01be72935ed6",
        ctr_37: "72125c016d1362a6241f614ed5fc32115c145df528e3005dd538a596e7251e9f4d27d1031a",
        ofb_37: "72125c016d1362a6241f614ed5fc32116514d8e8e10db64ba0975c588b614a7b1a092c1950",
        cfb8_19: "72b071624ccd106e4f9d4c3588450cd45782f7",
        cfb128_48: "72125c016d1362a6241f614ed5fc3211044d241f1f2cacd9512c4c71366b88efdca745a123ec17c860039f2aff56c06c",
        cfb1_24bit: "1a9d38",
    };

    /// 한 키 타입에 대해 모든 모드를 양방향으로 고정 벡터와 대조.
    macro_rules! check_mode_vectors {
        ($key:expr, $v:expr, $label:expr) => {{
            let k = $key;
            let v: &ModeVectors = &$v;
            let pt = mode_pt();
            let iv = MODE_IV;

            let ct = unhex(v.ecb_48);
            assert_eq!(k.ecb_encrypt(&pt).unwrap(), ct, "{} ECB enc", $label);
            assert_eq!(k.ecb_decrypt(&ct).unwrap(), pt, "{} ECB dec", $label);

            let ct = unhex(v.cbc_nopad_48);
            assert_eq!(k.cbc_encrypt_nopad(&pt, &iv).unwrap(), ct, "{} CBC-nopad enc", $label);
            assert_eq!(k.cbc_decrypt_nopad(&ct, &iv).unwrap(), pt, "{} CBC-nopad dec", $label);

            let ct = unhex(v.cbc_pkcs7_37);
            assert_eq!(k.cbc_encrypt(&pt[..37], &iv), ct, "{} CBC-PKCS7 enc", $label);
            assert_eq!(k.cbc_decrypt(&ct, &iv).unwrap(), &pt[..37], "{} CBC-PKCS7 dec", $label);

            let ct = unhex(v.ctr_37);
            assert_eq!(k.ctr_crypt(&pt[..37], &iv), ct, "{} CTR enc", $label);
            assert_eq!(k.ctr_crypt(&ct, &iv), &pt[..37], "{} CTR dec", $label);

            let ct = unhex(v.ofb_37);
            assert_eq!(k.ofb_crypt(&pt[..37], &iv), ct, "{} OFB enc", $label);
            assert_eq!(k.ofb_crypt(&ct, &iv), &pt[..37], "{} OFB dec", $label);

            let ct = unhex(v.cfb8_19);
            assert_eq!(k.cfb_encrypt(&pt[..19], &iv, 8).unwrap(), ct, "{} CFB8 enc", $label);
            assert_eq!(k.cfb_decrypt(&ct, &iv, 8).unwrap(), &pt[..19], "{} CFB8 dec", $label);

            let ct = unhex(v.cfb128_48);
            assert_eq!(k.cfb_encrypt(&pt, &iv, 128).unwrap(), ct, "{} CFB128 enc", $label);
            assert_eq!(k.cfb_decrypt(&ct, &iv, 128).unwrap(), pt, "{} CFB128 dec", $label);

            let ct = unhex(v.cfb1_24bit);
            assert_eq!(k.cfb1_encrypt(&pt[..3], 24, &iv).unwrap(), ct, "{} CFB1 enc", $label);
            assert_eq!(k.cfb1_decrypt(&ct, 24, &iv).unwrap(), &pt[..3], "{} CFB1 dec", $label);
        }};
    }

    #[test]
    fn aria128_mode_vectors_byte_exact_both_directions() {
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        check_mode_vectors!(AriaKey128::new(&key), ARIA128_MODE_VECTORS, "ARIA-128");
    }

    #[test]
    fn aria192_mode_vectors_byte_exact_both_directions() {
        let key: [u8; 24] = core::array::from_fn(|i| i as u8);
        check_mode_vectors!(AriaKey192::new(&key), ARIA192_MODE_VECTORS, "ARIA-192");
    }

    #[test]
    fn aria256_mode_vectors_byte_exact_both_directions() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        check_mode_vectors!(AriaKey256::new(&key), ARIA256_MODE_VECTORS, "ARIA-256");
    }

    /// ARIA-128-GCM 고정 벡터 — `self_test::gcm_kat` 의 ARIA 벡터를 바이트 그대로 복사
    /// (출처: OpenSSL `aria-128-ecb` + 순수 파이썬 SP 800-38D GCM 재조립).
    /// POST 는 암호화 방향만 보므로 여기서 복호 방향과 절단 태그를 함께 고정한다.
    /// 절단 태그는 SP 800-38D §7.1 대로 전체 태그의 상위(MSB) t 비트.
    #[test]
    fn aria128_gcm_fixed_vector_both_directions_and_truncated_tag() {
        const KEY16: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ];
        const IV: [u8; 12] = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b];
        const AAD: &[u8] = b"kcmvp-aad";
        const PT: &[u8] = b"kcmvp-gcm-kat-plaintext-32byte!!";
        const ARIA_CT: [u8; 32] = [
            0xb0, 0xb6, 0xff, 0x99, 0x90, 0xa3, 0xca, 0x08,
            0xd2, 0x73, 0xac, 0x50, 0x54, 0x69, 0x4e, 0x28,
            0x17, 0xc9, 0xe2, 0xf7, 0xc0, 0x31, 0x04, 0xf7,
            0x38, 0xb0, 0x76, 0x5b, 0x04, 0x57, 0x2b, 0xe3,
        ];
        const ARIA_TAG: [u8; 16] = [
            0x85, 0x34, 0x70, 0xf0, 0xb1, 0xc4, 0x09, 0x2c,
            0x86, 0xce, 0x94, 0x5b, 0xe0, 0xe7, 0xe8, 0x9a,
        ];
        let k = AriaKey128::new(&KEY16);

        let (ct, tag) = k.gcm_encrypt(PT, AAD, &IV).unwrap();
        assert_eq!(ct, ARIA_CT);
        assert_eq!(tag, ARIA_TAG);
        assert_eq!(k.gcm_decrypt(&ARIA_CT, AAD, &IV, &ARIA_TAG).unwrap(), PT);

        // 96-bit 절단 태그: 암호문 동일, 태그 = 전체 태그의 앞 12 바이트.
        let (ct96, tag96) = k.gcm_encrypt_with_tag_len(PT, AAD, &IV, 96).unwrap();
        assert_eq!(ct96, ARIA_CT);
        assert_eq!(tag96, &ARIA_TAG[..12]);
        assert_eq!(
            k.gcm_decrypt_with_tag_len(&ARIA_CT, AAD, &IV, &ARIA_TAG[..12]).unwrap(),
            PT
        );
        // 절단 태그 변조 / AAD 변조 / 암호문 변조 거부.
        let mut bad = ARIA_TAG[..12].to_vec();
        bad[11] ^= 0x80;
        assert!(k.gcm_decrypt_with_tag_len(&ARIA_CT, AAD, &IV, &bad).is_err());
        assert!(k.gcm_decrypt_with_tag_len(&ARIA_CT, b"kcmvp-aaD", &IV, &ARIA_TAG[..12]).is_err());
        let mut bad_ct = ARIA_CT;
        bad_ct[31] ^= 0x01;
        assert!(k.gcm_decrypt(&bad_ct, AAD, &IV, &ARIA_TAG).is_err());
    }

    /// 거부 경로 — 블록 비정렬 ECB, 잘못된 CFB segment(복호), 손상된 PKCS#7 패딩.
    #[test]
    fn aria_decrypt_rejects_unaligned_ecb_and_corrupt_padding() {
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let k = AriaKey128::new(&key);
        assert!(k.ecb_encrypt(&[0u8; 17]).is_err());
        assert!(k.ecb_decrypt(&[0u8; 17]).is_err());
        assert!(k.cfb_decrypt(&[0u8; 16], &MODE_IV, 32).is_err());

        // 끝에서 두 번째 암호문 블록의 마지막 바이트를 뒤집으면 평문 마지막 바이트
        // (패딩 0x0b) 가 0x0a 로 바뀐다 → 앞의 패딩 바이트(0x0b)와 불일치 → 거부.
        let mut ct = unhex(ARIA128_MODE_VECTORS.cbc_pkcs7_37);
        assert!(k.cbc_decrypt(&ct, &MODE_IV).is_ok());
        ct[31] ^= 0x01;
        assert!(k.cbc_decrypt(&ct, &MODE_IV).is_err());
    }

    // ---------- 복호 모드: 등가 복호 라운드키 1 회 계산 ----------

    /// 블록 단위 `decrypt_block` 으로 직접 조립한 기준 구현과 모드 API 비교
    /// (ECB / CBC-nopad / CBC-PKCS#7, 길이 16/32/160, 세 키 길이).
    /// 모드 쪽이 dk 를 어떻게 준비하든 결과는 블록 단위 복호와 같아야 한다.
    #[test]
    fn aria_decrypt_modes_match_per_block_reference() {
        macro_rules! check {
            ($key:expr, $label:expr) => {{
                let k = $key;
                let iv: [u8; 16] = lcg_bytes(77, 16).try_into().unwrap();
                for len in [16usize, 32, 160] {
                    let ct = lcg_bytes(len as u32 + 5, len);

                    // ECB 기준: 블록마다 decrypt_block
                    let mut ecb_ref = Vec::new();
                    for c in ct.chunks_exact(16) {
                        ecb_ref.extend_from_slice(&k.decrypt_block(c.try_into().unwrap()));
                    }
                    assert_eq!(k.ecb_decrypt(&ct).unwrap(), ecb_ref, "{} ECB len={}", $label, len);

                    // CBC 기준: P_i = D(C_i) ⊕ C_{i-1}, C_0 = IV
                    let mut cbc_ref = Vec::new();
                    let mut prev = iv;
                    for c in ct.chunks_exact(16) {
                        let c: [u8; 16] = c.try_into().unwrap();
                        cbc_ref.extend_from_slice(&xor16(&k.decrypt_block(&c), &prev));
                        prev = c;
                    }
                    assert_eq!(k.cbc_decrypt_nopad(&ct, &iv).unwrap(), cbc_ref, "{} CBC-nopad len={}", $label, len);

                    // CBC-PKCS#7: 유효한 패딩이 필요하므로 암호화한 것을 복호.
                    let pt = lcg_bytes(len as u32 + 9, len - 3);
                    let padded_ct = k.cbc_encrypt(&pt, &iv);
                    let mut raw = Vec::new();
                    let mut prev = iv;
                    for c in padded_ct.chunks_exact(16) {
                        let c: [u8; 16] = c.try_into().unwrap();
                        raw.extend_from_slice(&xor16(&k.decrypt_block(&c), &prev));
                        prev = c;
                    }
                    assert_eq!(&raw[..pt.len()], &pt[..], "{} CBC-PKCS7 기준 len={}", $label, len);
                    assert_eq!(k.cbc_decrypt(&padded_ct, &iv).unwrap(), pt, "{} CBC-PKCS7 len={}", $label, len);
                }
                // RFC 5794 §3 복호 KAT 를 모드 API 로.
                let rfc_ct = k.encrypt_block(&RFC_PT);
                assert_eq!(k.ecb_decrypt(&rfc_ct).unwrap(), RFC_PT, "{} RFC ECB dec", $label);
            }};
        }
        let k128: [u8; 16] = core::array::from_fn(|i| i as u8);
        let k192: [u8; 24] = core::array::from_fn(|i| i as u8);
        let k256: [u8; 32] = core::array::from_fn(|i| i as u8);
        check!(AriaKey128::new(&k128), "ARIA-128");
        check!(AriaKey192::new(&k192), "ARIA-192");
        check!(AriaKey256::new(&k256), "ARIA-256");
        // RFC 5794 §3.1 의 고정 암호문도 모드 API 로 직접 확인.
        let rfc128_ct = [
            0xd7, 0x18, 0xfb, 0xd6, 0xab, 0x64, 0x4c, 0x73,
            0x9d, 0xa9, 0x5f, 0x3b, 0xe6, 0x45, 0x17, 0x78,
        ];
        assert_eq!(AriaKey128::new(&k128).ecb_decrypt(&rfc128_ct).unwrap(), RFC_PT);
    }

    // ---------- 표 없는 치환층 (불 회로 + 아핀 변환) ----------
    //
    // 기준은 `#[cfg(test)]` 로 남긴 표 구현 (`SB1`/`SB2`/`SB_INV1`/`SB_INV2`, `sl1`/`sl2`,
    // `f_o`/`f_e`, `encrypt_tables`).

    fn to_words(d: &[u8; 16]) -> [u64; 2] {
        [u64::from_le_bytes(d[..8].try_into().unwrap()), u64::from_le_bytes(d[8..].try_into().unwrap())]
    }

    /// 운용 코드의 조각만으로 조립한 치환층: 입력 아핀 → 회로 → 출력 아핀.
    fn sl_ct(d: &[u8; 16], odd: bool) -> [u8; 16] {
        let mut s = [0u64; SBOX_SCRATCH];
        let (i, o) = if odd { (&SL1_IN, &SL1_OUT) } else { (&SL2_IN, &SL2_OUT) };
        let mut st = sl_in(to_words(d), i);
        sbox16(&mut st, &mut s);
        state_out(&sl_out(st, o))
    }

    /// 네 바이트 사상(S1, S2, S1⁻¹, S2⁻¹)을 256 입력 × 16 위치 × 두 치환층 전부에서 표와 대조.
    /// 나머지 15 바이트는 위치·값에 따라 바뀌는 배경값 (레인 간 간섭이 있으면 드러난다).
    #[test]
    fn sl_ct_matches_tables_exhaustively_in_every_lane() {
        for pos in 0..16usize {
            for v in 0..=255u8 {
                let mut d: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x3b) ^ v.rotate_left(pos as u32 % 8) ^ 0xa7);
                d[pos] = v;
                assert_eq!(sl_ct(&d, true), sl1(&d), "SL1 pos={} v={:#04x}", pos, v);
                assert_eq!(sl_ct(&d, false), sl2(&d), "SL2 pos={} v={:#04x}", pos, v);
            }
        }
        // 16 바이트가 모두 같은 값 — 표를 직접 색인해 위치별 사상을 확인.
        for v in 0..=255u8 {
            let o1 = sl_ct(&[v; 16], true);
            let o2 = sl_ct(&[v; 16], false);
            let x = v as usize;
            for i in 0..16 {
                let t1 = [SB1[x], SB2[x], SB_INV1[x], SB_INV2[x]][i % 4];
                let t2 = [SB_INV1[x], SB_INV2[x], SB1[x], SB2[x]][i % 4];
                assert_eq!(o1[i], t1, "SL1 byte {} v={:#04x}", i, v);
                assert_eq!(o2[i], t2, "SL2 byte {} v={:#04x}", i, v);
            }
        }
    }

    /// 회로 단독 = SB1 (AES S-box): 256 입력 × 16 위치.
    #[test]
    fn sbox16_is_sb1_in_every_lane() {
        let ident = sl_affine(core::array::from_fn(|j| 0x0101_0101u32 << j), 0, 0);
        let mut s = [0u64; SBOX_SCRATCH];
        for pos in 0..16usize {
            for v in 0..=255u8 {
                let mut d: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x51) ^ v ^ 0x1d);
                d[pos] = v;
                let mut st = sl_in(to_words(&d), &ident);
                sbox16(&mut st, &mut s);
                let got = state_out(&sl_out(st, &ident));
                let want: [u8; 16] = core::array::from_fn(|i| SB1[d[i] as usize]);
                assert_eq!(got, want, "pos={} v={:#04x}", pos, v);
            }
        }
    }

    /// 아핀 사상 `f(x) = M·x ⊕ c` 를 표에서 풀어낸다 (열 j = f(1<<j) ⊕ c). 아핀이 아니면 None.
    fn solve_affine(f: impl Fn(u8) -> u8) -> Option<([u8; 8], u8)> {
        let c = f(0);
        let cols: [u8; 8] = core::array::from_fn(|j| f(1 << j) ^ c);
        for x in 0..=255u8 {
            let mut y = c;
            for j in 0..8 {
                if x >> j & 1 == 1 { y ^= cols[j]; }
            }
            if y != f(x) { return None; }
        }
        Some((cols, c))
    }

    /// 상수 `SL1_IN` / `SL1_OUT` 를 **표에서 다시 유도**해 대조한다 (공식을 믿지 않는다).
    /// 형태: T(x) = Out(SB1(In(x))). SB1 은 전단사이므로 Out, In 은 표로부터 유일하게 정해진다.
    #[test]
    fn sl_affine_constants_rederived_from_tables() {
        let inv1 = |y: u8| SB_INV1[y as usize];
        // S1⁻¹ = L∘S1∘L, L(x) = rotl1 ⊕ rotl3 ⊕ rotl6 ⊕ 0x05 (FIPS-197 역 아핀)
        let l = |x: u8| x.rotate_left(1) ^ x.rotate_left(3) ^ x.rotate_left(6) ^ 0x05;
        let mut l_inv = [0u8; 256];
        for x in 0..=255u8 { l_inv[l(x) as usize] = x; }
        for x in 0..=255u8 { assert_eq!(SB_INV1[x as usize], l(SB1[l(x) as usize])); }

        let ident = solve_affine(|x| x).unwrap();
        let l_aff = solve_affine(l).unwrap();
        // S2 = Out∘S1  →  Out(y) = S2[S1⁻¹[y]]
        let s2_out = solve_affine(|y| SB2[inv1(y) as usize]).expect("S2 는 S1 의 아핀 상");
        // S2⁻¹ = L∘S1∘In  →  In(y) = S1⁻¹[L⁻¹[S2⁻¹[y]]]
        let s2i_in = solve_affine(|y| inv1(l_inv[SB_INV2[y as usize] as usize])).expect("S2⁻¹ 앞단은 아핀");

        // 바이트 위치 b mod 4 = (S1, S2, S1⁻¹, S2⁻¹). 니블형 상수를 여기서 따로 조립해 대조한다:
        // 바이트 b < 8 의 니블은 비트 8b, b ≥ 8 은 비트 8(b-8)+4 (하위 니블 워드 / 상위 니블 워드).
        let ins = [ident, ident, l_aff, s2i_in];
        let outs = [ident, s2_out, l_aff, l_aff];
        let pack = |f: &dyn Fn(usize) -> u8| -> [u64; 2] {
            let mut w = [0u64; 2];
            for b in 0..16usize {
                let v = f(b) as u64;
                let pos = if b < 8 { 8 * b } else { 8 * (b - 8) + 4 };
                w[0] |= (v & 0xf) << pos;
                w[1] |= (v >> 4) << pos;
            }
            w
        };
        for (aff, maps, skew, name) in [
            (&SL1_IN, &ins, 0usize, "SL1_IN"), (&SL1_OUT, &outs, 0, "SL1_OUT"),
            // SL2 = 두 바이트 밀린 SL1 (S1⁻¹, S2⁻¹, S1, S2)
            (&SL2_IN, &ins, 2, "SL2_IN"), (&SL2_OUT, &outs, 2, "SL2_OUT"),
        ] {
            for j in 0..8 {
                let w = pack(&|b| maps[(b + skew) % 4].0[j]);
                assert_eq!([aff.lo[j], aff.hi[j]], w, "{} col {}", name, j);
            }
            assert_eq!(aff.c, pack(&|b| maps[(b + skew) % 4].1), "{} c", name);
        }
    }

    /// 워드 확산층 == 바이트 확산층: 128 개 기저 벡터(선형이므로 증명) + 무작위 200 개.
    #[test]
    fn diffuse_words_matches_byte_diffusion() {
        for bit in 0..128 {
            let mut e = [0u8; 16];
            e[bit / 8] = 1 << (bit % 8);
            assert_eq!(state_out(&diffuse(to_words(&e))), diffusion_a(&e), "bit {}", bit);
        }
        assert_eq!(diffuse([0, 0]), [0, 0]);
        for seed in 0..200u32 {
            let v: [u8; 16] = lcg_bytes(seed + 4000, 16).try_into().unwrap();
            assert_eq!(state_out(&diffuse(to_words(&v))), diffusion_a(&v), "seed {}", seed);
        }
    }

    /// 표 없는 블록 경로·키 스케줄 == 표 구현. 세 키 길이, 무작위 키 64 개 × 블록 16 개,
    /// 암호화·복호화(등가 복호 키) 양방향과 라운드키 전체.
    #[test]
    fn ct_cipher_matches_table_reference_random() {
        macro_rules! check {
            ($ty:ident, $len:expr, $oracle:ident, $label:expr) => {{
                for t in 0..64u32 {
                    let key: [u8; $len] = lcg_bytes(t * 31 + $len, $len).try_into().unwrap();
                    let k = $ty::new(&key);
                    let rk_ref = $oracle(&key);
                    assert_eq!(k.rk, rk_ref, "{} 라운드키 t={}", $label, t);
                    let mut dk_ref = rk_ref;
                    invert_round_keys_into(&mut dk_ref, &rk_ref);
                    let d = k.decryptor();
                    for b in 0..16u32 {
                        let blk: [u8; 16] = lcg_bytes(t * 977 + b + 50_000, 16).try_into().unwrap();
                        let ct = encrypt_tables(&blk, &rk_ref);
                        assert_eq!(k.encrypt_block(&blk), ct, "{} enc t={} b={}", $label, t, b);
                        let pt = encrypt_tables(&blk, &dk_ref);
                        assert_eq!(k.decrypt_block(&blk), pt, "{} dec t={} b={}", $label, t, b);
                        assert_eq!(d.decrypt_block(&blk), pt, "{} decryptor t={} b={}", $label, t, b);
                        assert_eq!(k.decrypt_block(&ct), blk);
                    }
                }
            }};
        }
        check!(AriaKey128, 16, aria128_round_keys, "ARIA-128");
        check!(AriaKey192, 24, aria192_round_keys, "ARIA-192");
        check!(AriaKey256, 32, aria256_round_keys, "ARIA-256");
        // 극단값 키·블록
        for fill in [0x00u8, 0xff] {
            let k = AriaKey256::new(&[fill; 32]);
            let rk = aria256_round_keys(&[fill; 32]);
            assert_eq!(k.rk, rk);
            for b in [[0u8; 16], [0xff; 16]] {
                assert_eq!(k.encrypt_block(&b), encrypt_tables(&b, &rk));
            }
        }
    }

    /// 키 스케줄의 라운드 함수 조각 (F_O / F_E ⊕ x) == 표 구현.
    #[test]
    fn ks_round_leaves_match_table_round_functions() {
        let mut s = [0u64; SBOX_SCRATCH];
        for t in 0..200u32 {
            let d: [u8; 16] = lcg_bytes(t + 9000, 16).try_into().unwrap();
            let rk: [u8; 16] = lcg_bytes(t + 9500, 16).try_into().unwrap();
            let x: [u8; 16] = lcg_bytes(t + 9900, 16).try_into().unwrap();
            let mut st = [0u64; 2];
            let mut out = [0u8; 16];
            enter_odd(&mut st, &d, &rk);
            sbox16(&mut st, &mut s);
            exit_odd(&mut st, &x, &mut out);
            assert_eq!(st, [0, 0]);
            assert_eq!(out, xor16(&f_o(&d, &rk), &x), "F_O t={}", t);
            enter_even(&mut st, &d, &rk);
            sbox16(&mut st, &mut s);
            exit_even(&mut st, &x, &mut out);
            assert_eq!(out, xor16(&f_e(&d, &rk), &x), "F_E t={}", t);
        }
    }

    /// 라운드키 말단 함수 == `a ⊕ ROR(b, rot)` (기준: `xor16` + `rot_right_128`), 다섯 회전량 전부.
    #[test]
    fn round_key_xor_rot_matches_reference() {
        for t in 0..50u32 {
            let a: [u8; 16] = lcg_bytes(t + 12_000, 16).try_into().unwrap();
            let b: [u8; 16] = lcg_bytes(t + 13_000, 16).try_into().unwrap();
            for rot in EK_ROT_RIGHT {
                let mut ek = [0u8; 16];
                round_key_xor_rot(&mut ek, &a, &b, rot);
                assert_eq!(ek, xor16(&a, &rot_right_128(&b, rot)), "t={} rot={}", t, rot);
            }
        }
    }

    /// `decryptor()` (dk 1 회 계산) 의 블록 복호 == 블록 단위 `decrypt_block`.
    /// 키 길이별 LCG 블록 64 개.
    #[test]
    fn aria_decryptor_matches_decrypt_block() {
        macro_rules! check {
            ($key:expr, $label:expr) => {{
                let k = $key;
                let d = k.decryptor();
                for i in 0..64u32 {
                    let ct: [u8; 16] = lcg_bytes(i * 3 + 1000, 16).try_into().unwrap();
                    assert_eq!(d.decrypt_block(&ct), k.decrypt_block(&ct), "{} block {}", $label, i);
                }
            }};
        }
        check!(AriaKey128::new(&lcg_bytes(1, 16).try_into().unwrap()), "ARIA-128");
        check!(AriaKey192::new(&lcg_bytes(2, 24).try_into().unwrap()), "ARIA-192");
        check!(AriaKey256::new(&lcg_bytes(3, 32).try_into().unwrap()), "ARIA-256");
    }
}
