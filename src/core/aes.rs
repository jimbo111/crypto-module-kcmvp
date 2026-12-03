//! AES block cipher primitive — FIPS-197
//!
//! Phase 1: 소프트웨어 구현 (폴백). S-box 는 표가 아니라 불 회로.
//! Phase 2: 하드웨어 가속 경로 — x86_64 AES-NI (`_mm_aesenc_si128` 계열) 및
//!          aarch64 ARMv8 AES 확장 (`vaeseq_u8` 계열). `new()`에서 CPU 기능을 감지해
//!          HW 지원 시 HW 경로를 선택, 아니면 SW 폴백.
//!
//! 상수시간 범위 (캐시 타이밍 관점 — 무엇이 해당되고 무엇이 아닌지):
//! - **키 확장(`key_expand`)**: 모든 백엔드가 공유한다. SubWord 는 S-box 표가 아니라
//!   불 회로(`sub_word_ct`, Boyar–Peralta 113 게이트)로 계산하므로 키 바이트로 색인하는
//!   메모리 접근이 없다. 남는 분기·색인(`i % nk`, `RCON[..]`, 경계 검사)은 공개값인 워드
//!   번호에만 의존한다 (S10 해소).
//! - **HW 경로의 블록 암·복호화**(라운드 함수): 표 조회가 없어 데이터 의존 메모리 접근이 없다.
//! - **SW 경로의 블록 암·복호화** (`encrypt_impl` / `decrypt_impl`, AES 하드웨어가 없는 CPU 의
//!   폴백): 표 조회가 없다. 상태는 u64 2 개이고,
//!   - SubBytes = 키 확장과 같은 회로의 8 바이트 병렬판 (`sub_bytes8_ct`),
//!   - InvSubBytes = A⁻¹ ∘ S ∘ A⁻¹ (`inv_sub_bytes8_ct` — 같은 순방향 회로 + 역 아핀 두 번),
//!   - ShiftRows / MixColumns / AddRoundKey 와 그 역 = 고정 시프트·마스크·XOR
//!   뿐이라, 상태·라운드키로 색인하는 메모리 접근도 그 값에 의존하는 분기도 없다. 남는
//!   분기는 라운드 루프(공개값인 라운드 수) 하나다. 상태와 회로 작업 버퍼는 반환 전에
//!   소거하고, 상태 연산을 인라인 금지 말단 함수에 가둬 호출 사슬의 `push` 로 상태가
//!   스택에 남지 않게 했다. 표 구현보다 느리다 (이 파일 `bench_block_throughput`).
//! - `SBOX` / `INV_SBOX` 표는 시험 전용 참조(`#[cfg(test)]`)로만 남아 있다.
//! - 확인 방법과 한계: x86_64 release 기계어를 `scripts/check_ct_scalar_mul.sh` (8)·(10) 이
//!   고정한다. 다른 아키텍처의 코드 생성과 레지스터 잔류값은 확인하지 않았다. 명령어 자체의
//!   데이터 의존 실행 시간(시프트·논리 연산)은 대상 CPU 가 상수시간으로 실행한다고 가정한다.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

// FIPS-197 §5.1.1 Figure 7 — 표준 S-box. **시험 전용 참조** — 제품 코드는 표를 쓰지 않는다
// (키 확장·SW 블록 경로 모두 불 회로).
#[cfg(test)]
const SBOX: [u8; 256] = [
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

// FIPS-197 Figure 14 — 역 S-box. **시험 전용 참조**.
#[cfg(test)]
const INV_SBOX: [u8; 256] = [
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

// FIPS-197 §5.2 — 키 스케줄용 라운드 상수. AES-128 은 10 개 전부(Rcon[1..=10]),
// AES-192 는 앞 8 개, AES-256 은 앞 7 개(0x40 까지)를 사용.
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

// --- 바이트 단위 GF(2^8) 연산 (키 설정의 `compute_dec_keys` 용) ---

/// x*2 in GF(2^8) with modulus 0x11b. 분기 없는 상수시간 구현.
#[inline(always)]
fn xtime(x: u8) -> u8 {
    let mask = ((x as i8) >> 7) as u8;
    (x << 1) ^ (0x1b & mask)
}

// GF(2^8) 상수 곱셈 — 전부 `xtime` 조합이라 분기·표 조회가 없다.
#[inline(always)] fn mul2(x: u8) -> u8 { xtime(x) }
#[inline(always)] fn mul4(x: u8) -> u8 { xtime(xtime(x)) }
#[inline(always)] fn mul8(x: u8) -> u8 { xtime(xtime(xtime(x))) }
#[inline(always)] fn mul9(x: u8)  -> u8 { mul8(x) ^ x }
#[inline(always)] fn mul11(x: u8) -> u8 { mul8(x) ^ mul2(x) ^ x }
#[inline(always)] fn mul13(x: u8) -> u8 { mul8(x) ^ mul4(x) ^ x }
#[inline(always)] fn mul14(x: u8) -> u8 { mul8(x) ^ mul4(x) ^ mul2(x) }

#[inline(always)]
fn inv_mix_columns(state: &mut [u8; 16]) {
    for col in 0..4 {
        let base = col * 4;
        let s0 = state[base];
        let s1 = state[base + 1];
        let s2 = state[base + 2];
        let s3 = state[base + 3];
        state[base]     = mul14(s0) ^ mul11(s1) ^ mul13(s2) ^ mul9(s3);
        state[base + 1] = mul9(s0)  ^ mul14(s1) ^ mul11(s2) ^ mul13(s3);
        state[base + 2] = mul13(s0) ^ mul9(s1)  ^ mul14(s2) ^ mul11(s3);
        state[base + 3] = mul11(s0) ^ mul13(s1) ^ mul9(s2)  ^ mul14(s3);
    }
}

// --- 공유 키 스케줄 & 사이퍼 코어 ---

/// S-box 회로 작업 버퍼 길이 (선 40 개).
const SUB_WORD_SCRATCH: usize = 40;

/// Boyar–Peralta S-box 회로를 선 타입 `$t` 로 찍어낸다 (u32 = 4 바이트, u64 = 8 바이트 병렬).
///
/// 출처 (참고 문헌): 이 회로는 113 게이트 (AND 32 + XOR/XNOR 81) 인 Boyar–Peralta 계열의
/// 소형(게이트 수 최소화) 회로다. 정확히 어느 판본에서 온 것인지는 여기서 단정하지 않고, 같은
/// 계열의 문헌을 참고 문헌으로 든다:
/// - J. Boyar, R. Peralta, "A New Combinational Logic Minimization Technique with Applications
///   to Cryptology", SEA 2010 (LNCS 6049) — 선형층/비선형층 분해 기법과 소형 회로.
/// - J. Boyar, P. Matthews, R. Peralta, "Logic Minimization Techniques with Applications to
///   Cryptology", Journal of Cryptology 26(2), 2013 — 위 논문의 확장판.
/// - J. Boyar, R. Peralta, "A Small Depth-16 Circuit for the AES S-Box", IFIP SEC 2012 —
///   깊이를 줄인 **다른** 회로 (게이트 수가 더 많다). 이 코드가 구현한 것은 그 회로가 아니다.
/// 두 인스턴스는 같은 토큰열이므로 회로가 한 벌만 존재한다.
macro_rules! bp113_sbox {
    ($(#[$attr:meta])* fn $name:ident($t:ty, lsb = $lsb:expr)) => {
        $(#[$attr])*
        fn $name(w: $t, s: &mut [$t; SUB_WORD_SCRATCH]) -> $t {
            let x0 = w >> 7;
            let x1 = w >> 6;
            let x2 = w >> 5;
            let x3 = w >> 4;
            let x4 = w >> 3;
            let x5 = w >> 2;
            let x6 = w >> 1;
            let x7 = w;

            // 위쪽 선형층. 선 값은 계산 즉시 호출자 소유 작업 버퍼에 둔다
            // (s[0]=x7, s[1..=21]=y1..y21, s[22..]=z0..z17).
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

            const LSB: $t = $lsb;
            ((s0 & LSB) << 7)
                | ((s1 & LSB) << 6)
                | ((s2 & LSB) << 5)
                | ((s3 & LSB) << 4)
                | ((s4 & LSB) << 3)
                | ((s5 & LSB) << 2)
                | ((s6 & LSB) << 1)
                | (s7 & LSB)
        }
    };
}

bp113_sbox! {
    /// 상수시간 SubWord — 워드의 4 바이트 각각에 FIPS-197 S-box 를 적용한다.
    ///
    /// 표 조회 대신 Boyar–Peralta 불 회로(113 게이트: AND 32 + XOR/XNOR 81)를 계산한다.
    /// 비밀로 색인하는 메모리 접근도, 비밀 의존 분기도 없다. 각 "선"은 u32 하나이고 바이트마다
    /// 최하위 비트만 의미가 있다 (4 바이트 병렬). 나머지 비트 위치의 값은 마지막 마스크에서
    /// 버려진다. `x0` = 입력 바이트의 최상위 비트, `s0` = 출력 바이트의 최상위 비트.
    ///
    /// 동시에 살아있는 선이 레지스터 수보다 많아, 그대로 두면 컴파일러가 키 의존 중간값을
    /// 이 함수의 스택 프레임에 spill 하고 지우지 않는다. 그래서 오래 사는 선은 호출자가
    /// 소거하는 `scratch` 에 둔다.
    ///
    /// `#[inline(never)]`: `scripts/check_ct_scalar_mul.sh` 가 이 심볼의 기계어
    /// (조건 분기 0 개, 표 조회 0 개, 선 값의 스택 spill 0 개)를 고정한다.
    #[inline(never)]
    fn sub_word_ct(u32, lsb = 0x0101_0101)
}

bp113_sbox! {
    /// 같은 회로의 8 바이트 병렬판 (SW 블록 경로). 선은 u64, 작업 버퍼는 호출자 소유.
    /// `sub_bytes8_ct` / `inv_sub_bytes8_ct` 안으로 인라인된다.
    #[inline(always)]
    fn sbox_lanes64(u64, lsb = 0x0101_0101_0101_0101)
}

/// FIPS-197 §5.2 KeyExpansion. AES-128(Nk=4,Nr=10), AES-192(6,12), AES-256(8,14) 모두 처리.
/// w.len() == 16*(nr+1) 바이트 필요. key.len() == 4*nk 바이트 필요.
///
/// SubWord 는 `sub_word_ct` (불 회로) — 키 바이트로 색인하는 표 조회가 없다. 분기 조건
/// (`i % nk`) 은 공개값인 워드 번호뿐이다. 워드는 리틀엔디언 u32 (바이트 0 = 최하위).
///
/// `#[inline(always)]`: `nk`/`nr` 가 상수로 접혀야 워드마다의 나눗셈과 경계 검사가 사라진다
/// (별도 심볼로 남으면 키 설정이 눈에 띄게 느려진다).
#[inline(always)]
fn key_expand(key: &[u8], nk: usize, nr: usize, w: &mut [u8]) {
    debug_assert_eq!(key.len(), 4 * nk);
    debug_assert_eq!(w.len(), 16 * (nr + 1));

    w[..4 * nk].copy_from_slice(key);
    let total_words = 4 * (nr + 1);
    // SubWord 중간값(키 의존) — scope 종료 시 소거.
    let mut scratch = Zeroizing::new([0u32; SUB_WORD_SCRATCH]);

    for i in nk..total_words {
        let prev = 4 * (i - 1);
        let mut t = u32::from_le_bytes([w[prev], w[prev + 1], w[prev + 2], w[prev + 3]]);

        if i % nk == 0 {
            // RotWord → SubWord → XOR Rcon (첫 바이트에만)
            t = sub_word_ct(t.rotate_right(8), &mut scratch) ^ RCON[i / nk - 1] as u32;
        } else if nk > 6 && i % nk == 4 {
            // AES-256 전용: SubWord (RotWord/Rcon 없음)
            t = sub_word_ct(t, &mut scratch);
        }

        // w[i] = w[i - nk] XOR t
        let src = 4 * (i - nk);
        let dst = 4 * i;
        let tb = t.to_le_bytes();
        for j in 0..4 {
            w[dst + j] = w[src + j] ^ tb[j];
        }
    }
}

// --- SW 블록 경로: 상태 = 리틀엔디언 u64 2 개 (바이트 i = 열 i/4, 행 i%4) ---
//
// 모든 연산이 고정된 시프트·마스크·XOR·AND 뿐이다. 상태·라운드키로 색인하는 메모리 접근도,
// 그 값에 의존하는 분기도 없다.

const LANE_LSB: u64 = 0x0101_0101_0101_0101;

/// SubBytes 절반 — 상태 8 바이트에 S-box 회로 적용.
///
/// `#[inline(never)]` + 상태를 포인터로 받는다: 결과가 곧바로 호출자의 (소거되는) 상태 버퍼에
/// 기록되므로 호출 사이에 상태가 호출자 레지스터 → 이 함수의 `push` 로 흘러들지 않는다.
/// 두 절반을 한 함수에 넣으면 LLVM 이 SIMD 로 묶으면서 선 값을 스택에 spill 한다 (실측).
/// `scripts/check_ct_scalar_mul.sh` 가 기계어(조건 분기·표 조회·선 값의 스택 spill 0 개)를 고정한다.
#[inline(never)]
fn sub_bytes8_ct(h: &mut u64, s: &mut [u64; SUB_WORD_SCRATCH]) {
    *h = sbox_lanes64(*h, s);
}

/// SubBytes — 16 바이트 전부.
#[inline(always)]
fn sub_bytes_ct(st: &mut [u64; 2], s: &mut [u64; SUB_WORD_SCRATCH]) {
    sub_bytes8_ct(&mut st[0], s);
    sub_bytes8_ct(&mut st[1], s);
}

/// 역 아핀 변환 (FIPS-197 §5.3.2): b_i = b'_{i+2} ^ b'_{i+5} ^ b'_{i+7} ^ d_i, d = 0x05.
/// 바이트별 좌회전 1·3·6 의 XOR — 8 바이트 병렬.
#[inline(always)]
fn inv_affine64(x: u64) -> u64 {
    let r1 = ((x << 1) & (LANE_LSB * 0xfe)) | ((x >> 7) & LANE_LSB);
    let r3 = ((x << 3) & (LANE_LSB * 0xf8)) | ((x >> 5) & (LANE_LSB * 0x07));
    let r6 = ((x << 6) & (LANE_LSB * 0xc0)) | ((x >> 2) & (LANE_LSB * 0x3f));
    r1 ^ r3 ^ r6 ^ (LANE_LSB * 0x05)
}

/// InvSubBytes 절반. S(y) = A(y⁻¹) 이므로 y⁻¹ = A⁻¹(S(y)), 따라서
/// S⁻¹(x) = (A⁻¹(x))⁻¹ = A⁻¹(S(A⁻¹(x))) — 순방향 회로 한 벌과 선형 변환 두 번.
/// 256 입력 × 16 위치 전수 시험으로 `INV_SBOX` 와 대조한다. 기계어 고정은 `sub_bytes8_ct` 와 같다.
#[inline(never)]
fn inv_sub_bytes8_ct(h: &mut u64, s: &mut [u64; SUB_WORD_SCRATCH]) {
    *h = inv_affine64(sbox_lanes64(inv_affine64(*h), s));
}

/// InvSubBytes — 16 바이트 전부.
#[inline(always)]
fn inv_sub_bytes_ct(st: &mut [u64; 2], s: &mut [u64; SUB_WORD_SCRATCH]) {
    inv_sub_bytes8_ct(&mut st[0], s);
    inv_sub_bytes8_ct(&mut st[1], s);
}

const ROW0: u128 = 0x0000_00ff_0000_00ff_0000_00ff_0000_00ff;

/// ShiftRows — 행 r 을 r 열만큼 왼쪽으로 (열 = 32 비트).
#[inline(always)]
fn shift_rows_w(st: &mut [u64; 2]) {
    let x = (st[1] as u128) << 64 | st[0] as u128;
    let y = (x & ROW0)
        | (x & (ROW0 << 8)).rotate_right(32)
        | (x & (ROW0 << 16)).rotate_right(64)
        | (x & (ROW0 << 24)).rotate_right(96);
    st[0] = y as u64;
    st[1] = (y >> 64) as u64;
}

#[inline(always)]
fn inv_shift_rows_w(st: &mut [u64; 2]) {
    let x = (st[1] as u128) << 64 | st[0] as u128;
    let y = (x & ROW0)
        | (x & (ROW0 << 8)).rotate_left(32)
        | (x & (ROW0 << 16)).rotate_left(64)
        | (x & (ROW0 << 24)).rotate_left(96);
    st[0] = y as u64;
    st[1] = (y >> 64) as u64;
}

/// 8 바이트 각각에 x*2 (GF(2^8), 0x11b).
#[inline(always)]
fn xtime_w(x: u64) -> u64 {
    // 최상위 비트가 선 바이트만 0xff 인 마스크 (m<<8 - m: 바이트 간 빌림 없음).
    let m = (x >> 7) & LANE_LSB;
    let mask = (m << 8).wrapping_sub(m);
    ((x & (LANE_LSB * 0x7f)) << 1) ^ (mask & (LANE_LSB * 0x1b))
}

/// 열(32 비트)마다 바이트 i ← 바이트 i+2.
#[inline(always)]
fn col_rot16(x: u64) -> u64 {
    ((x >> 16) & 0x0000_ffff_0000_ffff) | ((x << 16) & 0xffff_0000_ffff_0000)
}

/// MixColumns 한 쪽 절반(열 2 개): s_i ← s_i ^ (s0^s1^s2^s3) ^ xtime(s_i ^ s_{i+1}).
#[inline(always)]
fn mix_columns_half(x: u64) -> u64 {
    // 바이트 i ← 바이트 i+1
    let r1 = ((x >> 8) & 0x00ff_ffff_00ff_ffff) | ((x << 24) & 0xff00_0000_ff00_0000);
    let t = x ^ r1;
    x ^ t ^ col_rot16(t) ^ xtime_w(t)
}

#[inline(always)]
fn mix_columns_w(st: &mut [u64; 2]) {
    st[0] = mix_columns_half(st[0]);
    st[1] = mix_columns_half(st[1]);
}

/// InvMixColumns = MixColumns ∘ P, P: s_i ← s_i ^ 4·(s_i ^ s_{i+2})
/// ({0e,0b,0d,09} = {02,03,01,01} × {05,00,04,00}).
#[inline(always)]
fn inv_mix_columns_w(st: &mut [u64; 2]) {
    for h in st.iter_mut() {
        let x = *h;
        *h = mix_columns_half(x ^ xtime_w(xtime_w(x ^ col_rot16(x))));
    }
}

#[inline(always)]
fn add_round_key_w(st: &mut [u64; 2], rk: &[u8; 16]) {
    let (lo, hi) = rk.split_at(8);
    st[0] ^= u64::from_le_bytes([lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7]]);
    st[1] ^= u64::from_le_bytes([hi[0], hi[1], hi[2], hi[3], hi[4], hi[5], hi[6], hi[7]]);
}

#[inline(always)]
fn state_out(st: &[u64; 2]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&st[0].to_le_bytes());
    out[8..].copy_from_slice(&st[1].to_le_bytes());
    out
}

// 상태를 만지는 연산은 전부 아래의 인라인 금지 **말단 함수**(포인터 입출력)에 둔다.
// 구동 함수(`encrypt_impl`/`decrypt_impl`)가 상태를 레지스터에서 직접 계산하면, 컴파일러가
// 그 값을 callee-saved 레지스터에 둔 채 S-box 함수를 부르고 피호출자의 `push` 가 그것을
// 소거되지 않는 스택에 남긴다 (복호 마지막 라운드에서 실측). 구동 함수에는 포인터·라운드
// 카운터만 남는다 — `scripts/check_ct_scalar_mul.sh` 가 이 구조를 고정한다.

/// 초기 AddRoundKey: st = block ^ rk.
#[inline(never)]
fn whiten(st: &mut [u64; 2], block: &[u8; 16], rk: &[u8; 16]) {
    *st = [0; 2];
    add_round_key_w(st, block);
    add_round_key_w(st, rk);
}

/// 암호화 라운드의 선형부: ShiftRows → MixColumns → AddRoundKey.
#[inline(never)]
fn enc_linear(st: &mut [u64; 2], rk: &[u8; 16]) {
    shift_rows_w(st);
    mix_columns_w(st);
    add_round_key_w(st, rk);
}

/// 암호화 마지막 라운드의 선형부: ShiftRows → AddRoundKey.
#[inline(never)]
fn enc_last_linear(st: &mut [u64; 2], rk: &[u8; 16]) {
    shift_rows_w(st);
    add_round_key_w(st, rk);
}

/// 복호화 라운드의 선형부: InvShiftRows → AddRoundKey → InvMixColumns.
#[inline(never)]
fn dec_linear(st: &mut [u64; 2], rk: &[u8; 16]) {
    inv_shift_rows_w(st);
    add_round_key_w(st, rk);
    inv_mix_columns_w(st);
}

/// 복호화 마지막 라운드의 선형부: InvShiftRows → AddRoundKey.
#[inline(never)]
fn dec_last_linear(st: &mut [u64; 2], rk: &[u8; 16]) {
    inv_shift_rows_w(st);
    add_round_key_w(st, rk);
}

/// Nr 라운드 암호화 (SW 폴백). round_keys.len() == Nr + 1.
///
/// 상태와 회로 작업 버퍼는 `Zeroizing` — 출력으로 복사한 뒤 소거된다. 분기는 라운드 수
/// (공개값)뿐이다. `#[inline(never)]`: 가드 스크립트가 이 심볼을 검사한다.
#[inline(never)]
fn encrypt_impl(round_keys: &[[u8; 16]], block: &[u8; 16]) -> [u8; 16] {
    let nr = round_keys.len() - 1;
    let mut st = Zeroizing::new([0u64; 2]);
    let mut scratch = Zeroizing::new([0u64; SUB_WORD_SCRATCH]);

    whiten(&mut st, block, &round_keys[0]);
    for rk in &round_keys[1..nr] {
        sub_bytes_ct(&mut st, &mut scratch);
        enc_linear(&mut st, rk);
    }
    sub_bytes_ct(&mut st, &mut scratch);
    enc_last_linear(&mut st, &round_keys[nr]);

    state_out(&st)
}

/// Nr 라운드 복호화 (SW 폴백). round_keys.len() == Nr + 1. 소거·분기 성질은 `encrypt_impl` 과 같다.
///
/// InvSubBytes 는 바이트별 치환이라 InvShiftRows 와 순서를 바꿔도 같다 (FIPS-197 §5.3.5).
/// 그래서 라운드를 InvSubBytes → (InvShiftRows → AddRoundKey → InvMixColumns) 로 묶는다.
#[inline(never)]
fn decrypt_impl(round_keys: &[[u8; 16]], block: &[u8; 16]) -> [u8; 16] {
    let nr = round_keys.len() - 1;
    let mut st = Zeroizing::new([0u64; 2]);
    let mut scratch = Zeroizing::new([0u64; SUB_WORD_SCRATCH]);

    whiten(&mut st, block, &round_keys[nr]);
    for rk in round_keys[1..nr].iter().rev() {
        inv_sub_bytes_ct(&mut st, &mut scratch);
        dec_linear(&mut st, rk);
    }
    inv_sub_bytes_ct(&mut st, &mut scratch);
    dec_last_linear(&mut st, &round_keys[0]);

    state_out(&st)
}

// --- Phase 2: 백엔드 디스패치 + 하드웨어 가속 경로 ---

/// HW 지원 여부를 태깅. `AesKey*::new()`에서 한 번 결정.
/// 비밀이 아니므로 `#[zeroize(skip)]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Backend {
    Sw,
    #[cfg(target_arch = "x86_64")]
    AesNi,
    #[cfg(target_arch = "aarch64")]
    ArmAes,
}

/// x86_64·aarch64 모두 **런타임** CPU 기능 감지 (`is_*_feature_detected!`).
/// 컴파일타임 `+aes` 미설정(예: 기본 flag 의 aarch64-linux)에서도 HW AES 를 사용하므로
/// 조용히 (훨씬 느린) SW 폴백으로 떨어지는 문제를 방지한다.
#[allow(unreachable_code)]
fn select_backend() -> Backend {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("aes") {
            return Backend::AesNi;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("aes") {
            return Backend::ArmAes;
        }
    }
    Backend::Sw
}

/// HW 복호화용 EqInvCipher 스케줄 생성 — 중간 라운드 키에만 InvMixColumns 사전 적용.
/// AES-NI의 `_mm_aesdec_si128`·ARM의 `vaesdq_u8`가 요구. SW 경로는 원본 `round_keys` 사용.
/// `N` = Nr + 1 (11/13/15 for AES-128/192/256).
///
/// 결과는 호출자가 준 `dec` (소거되는 작업 버퍼) 에 **직접** 기록한다. 배열을 값으로
/// 반환하면 반환 임시값이 별도 스택 슬롯에 남아 소거되지 않는다.
fn compute_dec_keys<const N: usize>(round_keys: &[[u8; 16]; N], dec: &mut [[u8; 16]; N]) {
    *dec = *round_keys;
    // 첫·마지막 키는 원본 유지 (경계 라운드). 중간 RK[1..Nr]만 InvMC.
    for r in 1..(N - 1) {
        inv_mix_columns(&mut dec[r]);
    }
}

// ----- x86_64 AES-NI -----
// `_mm_aesenc_si128(s, rk) = MC(SR(SB(s))) ⊕ rk`. AK는 뒤에서 XOR되므로 초기 RK[0]은 별도 XOR.
// `_mm_aesenclast_si128`는 MC 생략 (마지막 라운드).

// SAFETY (호출자 의무): CPU 가 AES 확장을 지원할 때만 호출할 것 — `select_backend()` 의 런타임
// 감지를 거친 HW `Backend` variant 로만 도달한다. 내부 load/store 는 `[u8; 16]` 참조에 대한
// 비정렬 16 바이트 접근(`loadu`/`storeu`, `vld1q`/`vst1q`)이라 범위·정렬 문제가 없다.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
unsafe fn encrypt_aesni(round_keys: &[[u8; 16]], block: &[u8; 16]) -> [u8; 16] {
    use core::arch::x86_64::*;
    let nr = round_keys.len() - 1;
    let mut state = _mm_loadu_si128(block.as_ptr() as *const __m128i);
    // 초기 AddRoundKey
    state = _mm_xor_si128(state, _mm_loadu_si128(round_keys[0].as_ptr() as *const __m128i));
    for r in 1..nr {
        let rk = _mm_loadu_si128(round_keys[r].as_ptr() as *const __m128i);
        state = _mm_aesenc_si128(state, rk);
    }
    // 마지막 라운드 (MC 없음)
    let rk_last = _mm_loadu_si128(round_keys[nr].as_ptr() as *const __m128i);
    state = _mm_aesenclast_si128(state, rk_last);

    let mut out = [0u8; 16];
    _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, state);
    out
}

/// AES-NI 복호화. `dec_keys[0]`·`dec_keys[Nr]` 원본, 중간은 InvMC 적용 (EqInvCipher).
// SAFETY (호출자 의무): CPU 가 AES 확장을 지원할 때만 호출할 것 — `select_backend()` 의 런타임
// 감지를 거친 HW `Backend` variant 로만 도달한다. 내부 load/store 는 `[u8; 16]` 참조에 대한
// 비정렬 16 바이트 접근(`loadu`/`storeu`, `vld1q`/`vst1q`)이라 범위·정렬 문제가 없다.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
unsafe fn decrypt_aesni(dec_keys: &[[u8; 16]], block: &[u8; 16]) -> [u8; 16] {
    use core::arch::x86_64::*;
    let nr = dec_keys.len() - 1;
    let mut state = _mm_loadu_si128(block.as_ptr() as *const __m128i);
    // 초기 AK(RK[Nr]) — 원본 키
    state = _mm_xor_si128(state, _mm_loadu_si128(dec_keys[nr].as_ptr() as *const __m128i));
    // 중간 키를 역순으로 소비
    for r in (1..nr).rev() {
        let rk = _mm_loadu_si128(dec_keys[r].as_ptr() as *const __m128i);
        state = _mm_aesdec_si128(state, rk);
    }
    // 마지막 라운드 (InvMC 없음)
    let rk0 = _mm_loadu_si128(dec_keys[0].as_ptr() as *const __m128i);
    state = _mm_aesdeclast_si128(state, rk0);

    let mut out = [0u8; 16];
    _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, state);
    out
}

// ----- aarch64 ARMv8 AES 확장 -----

// SAFETY (호출자 의무): CPU 가 AES 확장을 지원할 때만 호출할 것 — `select_backend()` 의 런타임
// 감지를 거친 HW `Backend` variant 로만 도달한다. 내부 load/store 는 `[u8; 16]` 참조에 대한
// 비정렬 16 바이트 접근(`loadu`/`storeu`, `vld1q`/`vst1q`)이라 범위·정렬 문제가 없다.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
unsafe fn encrypt_arm(round_keys: &[[u8; 16]], block: &[u8; 16]) -> [u8; 16] {
    use core::arch::aarch64::*;
    let nr = round_keys.len() - 1;
    let mut state = vld1q_u8(block.as_ptr());

    // 라운드 0..Nr-2: (aese + aesmc) 페어. aese가 AK+SB+SR을 묶음.
    for r in 0..(nr - 1) {
        let rk = vld1q_u8(round_keys[r].as_ptr());
        state = vaeseq_u8(state, rk);
        state = vaesmcq_u8(state);
    }
    // 라운드 Nr-1: aese (AK(RK[Nr-1]) + 최종 라운드의 SB+SR). MixColumns 없음.
    let rk_prelast = vld1q_u8(round_keys[nr - 1].as_ptr());
    state = vaeseq_u8(state, rk_prelast);
    // 최종 AddRoundKey (RK[Nr])
    let rk_final = vld1q_u8(round_keys[nr].as_ptr());
    state = veorq_u8(state, rk_final);

    let mut out = [0u8; 16];
    vst1q_u8(out.as_mut_ptr(), state);
    out
}

// SAFETY (호출자 의무): CPU 가 AES 확장을 지원할 때만 호출할 것 — `select_backend()` 의 런타임
// 감지를 거친 HW `Backend` variant 로만 도달한다. 내부 load/store 는 `[u8; 16]` 참조에 대한
// 비정렬 16 바이트 접근(`loadu`/`storeu`, `vld1q`/`vst1q`)이라 범위·정렬 문제가 없다.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
unsafe fn decrypt_arm(dec_keys: &[[u8; 16]], block: &[u8; 16]) -> [u8; 16] {
    use core::arch::aarch64::*;
    let nr = dec_keys.len() - 1;
    let mut state = vld1q_u8(block.as_ptr());

    // 첫 aesd: AK(dec_keys[Nr]) + 첫 InvSB+InvSR. (dec_keys[Nr] = RK[Nr] 원본)
    let rk_first = vld1q_u8(dec_keys[nr].as_ptr());
    state = vaesdq_u8(state, rk_first);

    // 중간 Nr-1 라운드: (aesimc + aesd(dec_keys[i])) for i = Nr-1..=1
    // dec_keys[1..Nr]는 compute_dec_keys에서 InvMC 적용된 값.
    for r in (1..nr).rev() {
        state = vaesimcq_u8(state);
        let rk = vld1q_u8(dec_keys[r].as_ptr());
        state = vaesdq_u8(state, rk);
    }
    // 최종 AddRoundKey (dec_keys[0] = RK[0] 원본)
    let rk_final = vld1q_u8(dec_keys[0].as_ptr());
    state = veorq_u8(state, rk_final);

    let mut out = [0u8; 16];
    vst1q_u8(out.as_mut_ptr(), state);
    out
}

// --- Phase 3: ECB 모드 (SP 800-38A §6.1) ---
//
// ⚠️  ECB는 동일 블록 → 동일 암호문 특성 때문에 **구조화된 평문**에는 의미보안(IND-CPA)이
//     없다. KCMVP 승인 목록엔 포함되나, 실무 사용은 단일 블록·랜덤 블록(예: CTR_DRBG 내부
//     AES 한 블록)로 제한. 복수 블록 데이터는 CTR/GCM/CBC를 쓸 것.

/// ECB 모드 공통 처리 — 입력을 16B 블록으로 쪼개 `op`를 블록마다 적용.
/// `op`에는 `encrypt_block` 또는 `decrypt_block` 클로저를 전달.
///
/// 에러: 입력 길이가 16의 배수가 아니면 `Err`. 빈 입력은 0바이트 출력으로 허용.
/// 작업 버퍼 `block`은 마지막 블록의 평문/암호문 잔존분을 제거하기 위해 zeroize.
pub(crate) fn ecb_process<F: Fn(&[u8; 16]) -> [u8; 16]>(data: &[u8], op: F) -> Result<Vec<u8>, &'static str> {
    if data.len() % 16 != 0 {
        return Err("AES-ECB: 입력 길이는 16바이트 배수여야 함");
    }
    let mut out = Vec::with_capacity(data.len());
    let mut block = [0u8; 16];
    for chunk in data.chunks_exact(16) {
        block.copy_from_slice(chunk);
        let mut ob = op(&block); // 복호 경로에선 평문 — 잔존분 소거
        out.extend_from_slice(&ob);
        ob.zeroize(); // F4
    }
    block.zeroize();
    Ok(out)
}

// --- Phase 5: CTR 모드 (SP 800-38A §6.5) ---
//
// 키스트림 = AES_K(T_j), 출력 = 평문 XOR 키스트림. encrypt와 decrypt가 동일 함수.
// 카운터는 128비트 big-endian 정수, 매 블록 +1 (mod 2^128).
//
// 운용 책임 (호출자):
//   - **(키, 카운터) 쌍은 절대 재사용 금지** — 같은 키로 같은 카운터값을 두 번 사용하면
//     키스트림이 동일 → 두 평문 XOR이 노출됨 (무결성·기밀성 동시 붕괴).
//   - 통상 96-bit nonce + 32-bit 카운터 형식으로 nonce가 메시지마다 유일해야 함.
//   - 이 모듈은 init_counter를 raw 16바이트로 받음 — 형식 강제 없음, 위 책임은 호출자.

/// 128비트 big-endian +1 (mod 2^128). 마지막 바이트부터 캐리 전파.
#[inline]
fn ctr_increment(counter: &mut [u8; 16]) {
    for i in (0..16).rev() {
        let (v, overflow) = counter[i].overflowing_add(1);
        counter[i] = v;
        if !overflow {
            return;
        }
    }
    // 0xFF..FF + 1 → 0x00..00 wrap (KCMVP는 이 경계 도달 자체를 운용 오류로 보지만
    // 함수 자체는 정의된 동작을 유지).
}

/// 카운터 모드 키스트림 루프 — CTR(SP 800-38A §6.5)과 GCTR(SP 800-38D §6.5)이 공유.
/// 두 모드는 카운터 증가 함수(`incr`)만 다르다: CTR 은 128-bit `ctr_increment`,
/// GCTR 은 하위 32-bit `inc_32`. 루프와 두 번의 소거를 한 곳에 두어 한쪽만 고쳐지는
/// 일을 막는다. `incr` 는 제네릭 인자라 호출마다 단형화되어 직접 호출/인라인된다
/// (루프 안에 간접 호출 없음 — release 기계어로 확인).
#[inline]
fn ctr_keystream_xor<F, I>(data: &[u8], init_counter: &[u8; 16], encrypt_block: &F, incr: I) -> Vec<u8>
where
    F: Fn(&[u8; 16]) -> [u8; 16],
    I: Fn(&mut [u8; 16]),
{
    // 입력을 한 번에 복사한 뒤 블록 단위로 제자리 XOR — 바이트마다 `push` 하던 방식과
    // 결과가 같다. 마지막 조각이 16 바이트 미만이면 그 길이만큼만 XOR 되고, 쓰지 않은
    // 키스트림 바이트는 아래 zeroize 로 제거된다.
    let mut out = data.to_vec();
    let mut counter = *init_counter; // caller 보호용 복사
    let mut keystream = [0u8; 16];

    for chunk in out.chunks_mut(16) {
        keystream = encrypt_block(&counter);
        for (o, k) in chunk.iter_mut().zip(keystream.iter()) {
            *o ^= *k;
        }
        incr(&mut counter);
    }

    keystream.zeroize();
    // counter는 IV이므로 비밀이 아니지만, 다음 메시지 IV 재사용 추적을 어렵게 하기 위해 일단 클리어.
    counter.zeroize();
    out
}

/// CTR 모드 공통 처리. encrypt/decrypt 동일 — 평문이든 암호문이든 키스트림과 XOR.
/// 임의 길이 입력 허용 (블록 배수 제약 없음). caller의 init_counter는 변경되지 않음.
/// 작업 버퍼 `keystream`은 함수 종료 전 zeroize (`ctr_keystream_xor`).
pub(crate) fn aes_ctr_crypt<F: Fn(&[u8; 16]) -> [u8; 16]>(
    data: &[u8],
    init_counter: &[u8; 16],
    encrypt_block: F,
) -> Vec<u8> {
    ctr_keystream_xor(data, init_counter, &encrypt_block, ctr_increment)
}

// --- Phase 8: CFB-s 모드 (SP 800-38A §6.3, byte-level: s ∈ {8, 64, 128}) ---
//
// I_1 = IV. O_j = AES_K(I_j). C_j = P_j XOR MSB_s(O_j).
// I_{j+1} = LSB_{b-s}(I_j) || (encrypt: C_j  /  decrypt: input segment).
// b=128, s_bytes = s/8. 입력 길이는 s_bytes 의 배수여야 함 (s=128→16, 64→8, 8→1).
// **AES forward 함수만 사용** — decrypt도 encrypt_block을 호출 (CFB 특성).
//
// s=1 (CFB1)은 비트 단위라 별도 API.

pub(crate) fn aes_cfb_segment_crypt<F: Fn(&[u8; 16]) -> [u8; 16]>(
    data: &[u8],
    iv: &[u8; 16],
    segment_bits: usize,
    is_encrypt: bool,
    encrypt_block: F,
) -> Result<Vec<u8>, &'static str> {
    let segment_bytes = match segment_bits {
        8 => 1,
        64 => 8,
        128 => 16,
        _ => return Err("AES-CFB: segment_bits ∈ {8, 64, 128} (1은 cfb1_* API 사용)"),
    };
    if data.len() % segment_bytes != 0 {
        return Err("AES-CFB: data 길이는 segment_bits/8 의 배수여야 함");
    }
    let keep = 16 - segment_bytes;

    let mut out = Vec::with_capacity(data.len());
    let mut state = *iv; // shift register
    let mut seg = [0u8; 16]; // 작업 버퍼 (front segment_bytes만 의미 있음)

    for chunk in data.chunks_exact(segment_bytes) {
        let mut o = encrypt_block(&state);
        for i in 0..segment_bytes {
            seg[i] = chunk[i] ^ o[i];
        }
        // 시프트 + 피드백:
        //   state ← LSB_{b-s}(state) || feedback
        //   encrypt: feedback = ciphertext(seg), decrypt: feedback = input(chunk)
        if keep > 0 {
            state.copy_within(segment_bytes..16, 0);
        }
        let feedback = if is_encrypt { &seg[..segment_bytes] } else { chunk };
        state[keep..].copy_from_slice(feedback);
        out.extend_from_slice(&seg[..segment_bytes]);
        o.zeroize(); // F4: keystream 블록 소거 (CTR/OFB 와 동일 정책)
    }

    state.zeroize();
    seg.zeroize();
    Ok(out)
}

// --- Phase 8b: CFB1 모드 (SP 800-38A §6.3, s=1, 비트 단위) ---
//
// CFB의 비트 단위 변종. I_1 = IV (128비트). 매 비트마다:
//   O_j = AES_K(I_j) (full block)
//   C_j = P_j XOR MSB_1(O_j) (1비트 XOR)
//   I_{j+1} = LSB_127(I_j) || (encrypt: C_j  /  decrypt: 입력 비트)
//
// 비트 패킹 규약: 입출력 모두 packed bytes, MSB-first within byte (NIST/KCAVP 규약).
// j 번째 비트 = byte[j/8] 의 (7 - j%8) 위치.
// bit_count는 실제 비트 수 — 마지막 부분 바이트의 패딩 비트는 무시.

pub(crate) fn aes_cfb1_crypt<F: Fn(&[u8; 16]) -> [u8; 16]>(
    input_bits: &[u8],
    bit_count: usize,
    iv: &[u8; 16],
    is_encrypt: bool,
    encrypt_block: F,
) -> Result<Vec<u8>, &'static str> {
    // div_ceil 로 (bit_count + 7) 정수 오버플로 회피 — 거대한 bit_count 는
    // 길이 가드에서 Err 로 거부 (공개 cfb1 API DoS 방지).
    let needed_bytes = bit_count.div_ceil(8);
    if input_bits.len() < needed_bytes {
        return Err("AES-CFB1: input_bits 길이가 bit_count에 비해 짧음");
    }
    let mut out_bits = vec![0u8; needed_bytes];
    let mut state = *iv;

    for j in 0..bit_count {
        let mut o = encrypt_block(&state);
        let input_bit = (input_bits[j / 8] >> (7 - j % 8)) & 1;
        let o_msb = (o[0] >> 7) & 1;
        let output_bit = input_bit ^ o_msb;
        o.zeroize(); // F4: keystream 블록 소거
        // packed 출력에 비트 기입 (MSB-first)
        out_bits[j / 8] |= output_bit << (7 - j % 8);
        // 시프트 + 피드백:
        //   encrypt: feedback = output (= ciphertext) bit
        //   decrypt: feedback = input  (= ciphertext) bit
        let feedback = if is_encrypt { output_bit } else { input_bit };
        // state 전체 1비트 좌측 시프트, state[15]의 LSB에 feedback 삽입.
        // 바이트 단위로: new[i] = (old[i] << 1) | (old[i+1] >> 7)  for i < 15
        //              new[15] = (old[15] << 1) | feedback
        for i in 0..15 {
            state[i] = (state[i] << 1) | (state[i + 1] >> 7);
        }
        state[15] = (state[15] << 1) | (feedback & 1);
    }

    state.zeroize();
    Ok(out_bits)
}

// --- Phase 7: OFB 모드 (SP 800-38A §6.4) ---
//
// O_0 = IV. O_i = AES_K(O_{i-1}). 키스트림은 출력 블록 자체.
// C_i = P_i XOR O_i (마지막 블록은 부분 길이 가능). encrypt와 decrypt 동일.
//
// 운용 책임 (호출자):
//   - **(키, IV) 쌍 절대 재사용 금지** — 같은 키스트림 노출 → 두 평문 XOR 노출 (CTR과 동일 위협).
//   - DRBG 또는 단조 카운터로 IV 유일성 보장.

pub(crate) fn aes_ofb_crypt<F: Fn(&[u8; 16]) -> [u8; 16]>(
    data: &[u8],
    iv: &[u8; 16],
    encrypt_block: F,
) -> Vec<u8> {
    // 블록 단위 처리: 키스트림과 XOR 한 결과를 16 바이트 작업 버퍼에 만든 뒤 한 번에
    // 덧붙인다 (바이트마다 `push` 하던 구현과 결과 동일 — 테스트
    // `ofb_matches_bytewise_reference`). 마지막 조각이 16 바이트 미만이면 그 길이만큼만
    // 쓰인다(zip). `data.to_vec()` 후 제자리 XOR 방식은 큰 입력에서 메모리를 한 번 더
    // 훑어 오히려 느렸다(실측). 작업 버퍼 `blk` 는 출력(복호 시 평문) 조각을, `o` 는
    // 키스트림을 담으므로 둘 다 반환 전 소거.
    let mut out = Vec::with_capacity(data.len());
    let mut o = *iv; // 작업용 — caller IV 불변
    let mut blk = [0u8; 16];

    for chunk in data.chunks(16) {
        o = encrypt_block(&o);
        for ((b, d), k) in blk.iter_mut().zip(chunk.iter()).zip(o.iter()) {
            *b = *d ^ *k;
        }
        out.extend_from_slice(&blk[..chunk.len()]);
    }

    blk.zeroize();
    o.zeroize();
    out
}

// --- Phase 6: CBC 모드 (SP 800-38A §6.2) ---
//
// 블록 체이닝: C_1 = AES_K(P_1 XOR IV), C_i = AES_K(P_i XOR C_{i-1}).
// IV는 비밀이 아니나 **예측불가능** 해야 함 (DRBG로 매 메시지 새 IV).
//
// 운용 책임 (호출자):
//   - **(키, IV) 쌍 재사용 금지** — 같은 IV로 두 메시지 암호화 시 첫 블록 평문 차이가 노출.
//   - 일반 메시지에는 PKCS#7 패딩 wrapper 사용 (`cbc_encrypt`/`cbc_decrypt`).
//   - KCAVP 벡터(블록 정렬됨)에는 nopad 변형 사용 (`cbc_encrypt_nopad`/`cbc_decrypt_nopad`).
//
// **상수시간 패딩 검증 필수** (padding oracle 방어 — KCMVP 단골 탈락 사유).

pub(crate) fn aes_cbc_encrypt_nopad<F: Fn(&[u8; 16]) -> [u8; 16]>(
    data: &[u8],
    iv: &[u8; 16],
    encrypt_block: F,
) -> Result<Vec<u8>, &'static str> {
    if data.len() % 16 != 0 {
        return Err("AES-CBC (nopad): 입력 길이는 16바이트 배수여야 함");
    }
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv; // 첫 블록은 IV와 XOR
    let mut block = [0u8; 16];
    for chunk in data.chunks_exact(16) {
        for i in 0..16 {
            block[i] = chunk[i] ^ prev[i];
        }
        prev = encrypt_block(&block);
        out.extend_from_slice(&prev);
    }
    block.zeroize();
    prev.zeroize();
    Ok(out)
}

pub(crate) fn aes_cbc_decrypt_nopad<F: Fn(&[u8; 16]) -> [u8; 16]>(
    data: &[u8],
    iv: &[u8; 16],
    decrypt_block: F,
) -> Result<Vec<u8>, &'static str> {
    if data.len() % 16 != 0 {
        return Err("AES-CBC (nopad): 입력 길이는 16바이트 배수여야 함");
    }
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    let mut ct_block = [0u8; 16];
    let mut pt_block = [0u8; 16];
    for chunk in data.chunks_exact(16) {
        ct_block.copy_from_slice(chunk);
        let mut dec = decrypt_block(&ct_block);
        for i in 0..16 {
            pt_block[i] = dec[i] ^ prev[i];
        }
        out.extend_from_slice(&pt_block);
        prev = ct_block; // 다음 블록의 XOR 입력 = 이번 블록의 암호문
        dec.zeroize(); // F4: 블록 복호(pre-XOR, 평문 등가) 잔존분 소거
    }
    ct_block.zeroize();
    pt_block.zeroize();
    prev.zeroize();
    Ok(out)
}

/// PKCS#7 패딩 추가. 길이가 16 배수여도 16바이트(0x10) 블록 1개 추가 (RFC 5652 §6.3).
fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
    let pad_len = 16 - (data.len() % 16); // 16 배수면 16
    let mut out = Vec::with_capacity(data.len() + pad_len);
    out.extend_from_slice(data);
    for _ in 0..pad_len {
        out.push(pad_len as u8);
    }
    out
}

/// 상수시간 PKCS#7 패딩 검증. 반환값은 패딩 제거 후 평문 길이.
///
/// **타이밍 보장**: 입력의 마지막 16바이트 전체를 항상 검사 (조기 종료 없음).
/// 비밀(평문)에 의존하는 분기는 마지막에 단 한 번 (Ok/Err 결정용 — 이 결과 자체가 API
/// 출력이므로 누설 아님). 그 앞의 길이 검사 분기는 공개값(암호문 길이)에만 의존한다.
///
/// 검증 실패 사유 종류는 외부에 노출되지 않음 (모두 동일한 `Err` 반환). 범위 위반과
/// 패딩 바이트 불일치를 **하나의 누적값** 으로 합친 뒤 `black_box` 를 통과시켜야 한다 —
/// `diff` 만 배리어에 넣으면 컴파일러가 범위 검사를 별도의 조기 종료 분기로 떼어내
/// 실패 사유가 분기 경로로 구분된다 (release 기계어에서 확인: 수정 전 `cmp $0xf; ja` +
/// `cmpb $0x0; jne` 두 개, 수정 후 최종 `cmpb $0x0` 분기 하나). 컴파일러를 바꾸면
/// disassembly 를 다시 확인할 것.
fn pkcs7_unpad_constant_time(data: &[u8]) -> Result<usize, &'static str> {
    let n = data.len();
    if n == 0 || n % 16 != 0 {
        return Err("AES-CBC: 패딩 검증 실패");
    }
    let last = data[n - 1];

    // pad_len 범위 검증: 1 ≤ last ≤ 16. 분기 없는 비트 마스크.
    // setcc/csel 기반이라 상수시간.
    let in_lo = (last >= 1) as u8;
    let in_hi = (last <= 16) as u8;
    let range_ok = in_lo & in_hi;

    // 마지막 16바이트 모두 검사. i가 패딩 영역이면 last와 같아야 함.
    // 패딩 영역 조건: i + last >= 16 (즉 i ≥ 16 - last).
    // last가 무효(>16)이면 모든 i가 영역 내로 판정되지만 어차피 range_ok가 0이라 결과는 거부.
    let mut diff: u8 = 0;
    for i in 0..16 {
        let pos = n - 16 + i;
        let in_padding = ((i as u32) + (last as u32) >= 16) as u8;
        let mask = 0u8.wrapping_sub(in_padding);
        diff |= mask & (data[pos] ^ last);
    }

    // 범위 위반(range_ok == 0)을 diff 와 같은 누적값에 합친 뒤 배리어 통과 → 분기 1 회.
    let bad = core::hint::black_box(diff | (range_ok ^ 1));

    if bad == 0 {
        Ok(n - last as usize)
    } else {
        Err("AES-CBC: 패딩 검증 실패")
    }
}

pub(crate) fn aes_cbc_encrypt_pkcs7<F: Fn(&[u8; 16]) -> [u8; 16]>(
    data: &[u8],
    iv: &[u8; 16],
    encrypt_block: F,
) -> Vec<u8> {
    let mut padded = pkcs7_pad(data);
    // pkcs7_pad은 항상 16배수 출력 → nopad는 항상 Ok.
    let out = aes_cbc_encrypt_nopad(&padded, iv, encrypt_block).expect("패딩된 입력은 16배수");
    padded.zeroize();  // 평문 사본(힙) 소거
    out
}

pub(crate) fn aes_cbc_decrypt_pkcs7<F: Fn(&[u8; 16]) -> [u8; 16]>(
    data: &[u8],
    iv: &[u8; 16],
    decrypt_block: F,
) -> Result<Vec<u8>, &'static str> {
    let mut padded = aes_cbc_decrypt_nopad(data, iv, decrypt_block)?;
    let unpadded_len = match pkcs7_unpad_constant_time(&padded) {
        Ok(n) => n,
        Err(e) => {
            padded.zeroize();  // 패딩 실패 경로의 평문 사본 소거
            return Err(e);
        }
    };
    // truncate는 일정 시간이 아니나 unpadded_len은 이 시점에 결과로 노출되는 정보 (응답 크기로 외부에서도 관측 가능).
    padded.truncate(unpadded_len);
    Ok(padded)
}

// --- Phase 4: GCM 모드 (SP 800-38D §6, McGrew & Viega) ---
//
// GCM = GCTR(암호화) + GHASH(인증). H = E_K(0^128) 해시 서브키.
// J0 도출 (SP 800-38D §7.1 step 2):
//   - len(IV) = 96: J0 = IV || 0^31 || 1 (지름길)
//   - 그 외(1..2^64-1 bit): J0 = GHASH(H, IV || 0^(s+64) || [len(IV)]_64)
// 태그 길이 t (SP 800-38D §5.2.1.2): {32, 64, 96, 104, 112, 120, 128} bit.
// KCMVP 권장 = 128 bit, 그러나 GCMVS 검증 매트릭스는 112·120·128을 모두 포함.
//
// **운용 책임 (호출자)**:
//   - **(키, IV) 쌍 절대 재사용 금지**. IV 충돌 → 두 평문 XOR + 인증 키 노출 = 즉시 탈락.
//   - DRBG 또는 단조 카운터로 IV 유일성 보장.
// **인증 실패 시**: 평문은 절대 반환되지 않음. 내부 버퍼는 zeroize.

/// GF(2^128) 곱셈, NIST SP 800-38D §6.3 Algorithm 1 — u128 한 워드 연산.
///
/// GCM 비트 순서(바이트 0 의 MSB 가 비트 0)는 big-endian u128 의 MSB-first 와 같으므로,
/// "GCM 우측 시프트" 는 `>> 1`, 비트 127 은 `& 1`, 환원 다항식 R = 0xE1 || 0^120 은
/// `0xE1 << 120` 이다. 분기 없는 shift-and-add (비트 마스크 조건부 XOR) 로 상수시간.
/// 바이트 배열 16칸을 라운드마다 순회하던 이전 구현과 결과가 같다 (테스트
/// `gf128_mul_matches_bit_serial_reference` 가 참조 구현과 대조).
///
/// `inline(never)`: 단일 심볼로 남겨 `scripts/check_ct_scalar_mul.sh` 가 기계어 수준에서
/// 분기 부재를 검사할 수 있게 한다 (블록당 호출 1회 비용은 128 라운드 대비 무시 가능).
#[inline(never)]
fn gf128_mul_u128(x: u128, y: u128) -> u128 {
    const R: u128 = 0xe1u128 << 120;
    let mut z = 0u128;
    let mut v = y;
    let mut x = x;
    for _ in 0..128 {
        // 상수시간: x 의 현재 최상위 비트 (MSB-first 순회) 로 만든 마스크로 z 에 v 를 조건부 XOR
        let mask = 0u128.wrapping_sub(x >> 127);
        x <<= 1;
        z ^= v & mask;
        // V 를 GCM-우측 시프트 1, 밀려난 비트가 1 이면 R XOR
        let r_mask = 0u128.wrapping_sub(v & 1);
        v = (v >> 1) ^ (R & r_mask);
    }
    z
}

/// `gf128_mul_u128` 의 바이트 배열 인터페이스.
#[cfg(test)]
fn gf128_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    gf128_mul_u128(u128::from_be_bytes(*x), u128::from_be_bytes(*y)).to_be_bytes()
}

/// GHASH 누산기 `y` 에 `data` 를 흡수 (SP 800-38D §6.4 의 Y_i = (Y_{i-1} ^ X_i)·H).
///
/// 마지막 부분 블록은 **스택의 16바이트 블록에서 0-패딩**한다 — 메시지를 힙에 복사하지
/// 않는다 (AES-R4-09). `data` 는 공개값(AAD·암호문·IV)이므로 패딩 블록은 소거하지 않고,
/// 분기는 공개 길이에만 의존한다. 빈 입력은 누산기를 그대로 돌려준다.
fn ghash_absorb(mut y: u128, hv: u128, data: &[u8]) -> u128 {
    let mut chunks = data.chunks_exact(16);
    for chunk in &mut chunks {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        y = gf128_mul_u128(y ^ u128::from_be_bytes(block), hv);
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut block = [0u8; 16];
        block[..rem.len()].copy_from_slice(rem);
        y = gf128_mul_u128(y ^ u128::from_be_bytes(block), hv);
    }
    y
}

/// S = GHASH(H, AAD || pad || CT || pad || [len(AAD)]_64 || [len(CT)]_64) — 증분 계산.
/// 이어 붙인 버퍼를 만들던 이전 방식과 결과가 같다
/// (`incremental_ghash_matches_concatenating_reference`).
fn ghash_aad_ct(h: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let hv = u128::from_be_bytes(*h);
    let y = ghash_absorb(0, hv, aad);
    let y = ghash_absorb(y, hv, ciphertext);
    let aad_bits = (aad.len() as u64).wrapping_mul(8);
    let ct_bits = (ciphertext.len() as u64).wrapping_mul(8);
    let len_block = (u128::from(aad_bits) << 64) | u128::from(ct_bits);
    gf128_mul_u128(y ^ len_block, hv).to_be_bytes()
}

/// 변경 전 GHASH (입력 전체가 16바이트 배수인 한 슬라이스) — 증분 구현의 참조용.
#[cfg(test)]
fn ghash(h: &[u8; 16], data: &[u8]) -> [u8; 16] {
    assert_eq!(data.len() % 16, 0, "ghash 입력은 16바이트 배수여야");
    let hv = u128::from_be_bytes(*h);
    let mut y = 0u128;
    for chunk in data.chunks_exact(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        y = gf128_mul_u128(y ^ u128::from_be_bytes(block), hv);
    }
    y.to_be_bytes()
}

/// GCM 카운터 inc_32: 마지막 32비트(byte 12..16)만 +1 mod 2^32. 상위 96비트 불변.
#[inline]
fn inc_32(block: &mut [u8; 16]) {
    for i in (12..16).rev() {
        let (v, overflow) = block[i].overflowing_add(1);
        block[i] = v;
        if !overflow {
            return;
        }
    }
}

/// GCTR — GCM의 카운터 모드. CTR과 동일한 구조이나 inc_32 사용 (GCM 사양).
fn aes_gcm_ctr<F: Fn(&[u8; 16]) -> [u8; 16]>(
    data: &[u8],
    init_counter: &[u8; 16],
    encrypt_block: &F,
) -> Vec<u8> {
    ctr_keystream_xor(data, init_counter, encrypt_block, inc_32)
}

/// 변경 전 GHASH 입력 빌더: AAD || pad || CT || pad || len_block (총 16의 배수).
/// len_block = [aad_bits_be_64 || ct_bits_be_64]. 증분 구현(`ghash_aad_ct`)의 참조용.
#[cfg(test)]
fn build_ghash_input(aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let aad_padded = (aad.len() + 15) & !15;
    let ct_padded = (ciphertext.len() + 15) & !15;
    let mut buf = Vec::with_capacity(aad_padded + ct_padded + 16);
    buf.extend_from_slice(aad);
    while buf.len() % 16 != 0 {
        buf.push(0);
    }
    buf.extend_from_slice(ciphertext);
    while buf.len() % 16 != 0 {
        buf.push(0);
    }
    let mut len_block = [0u8; 16];
    len_block[..8].copy_from_slice(&((aad.len() as u64).wrapping_mul(8)).to_be_bytes());
    len_block[8..].copy_from_slice(&((ciphertext.len() as u64).wrapping_mul(8)).to_be_bytes());
    buf.extend_from_slice(&len_block);
    buf
}

/// 슬라이스 상수시간 동등성 비교. 길이가 다르면 false. XOR-OR 폴드.
/// GCM 태그 길이는 공개값(32..=128 bit, 8배수)이므로 길이 분기 자체는 부수 채널 아님.
fn ct_eq_tag(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}

/// SP 800-38D §5.2.1.2: 허용 태그 비트 길이 = {32, 64, 96, 104, 112, 120, 128}.
fn validate_tag_bits(tag_bits: usize) -> Result<(), &'static str> {
    match tag_bits {
        32 | 64 | 96 | 104 | 112 | 120 | 128 => Ok(()),
        _ => Err("AES-GCM: 태그 길이는 {32,64,96,104,112,120,128} bit 중 하나여야"),
    }
}

/// J0 도출 (SP 800-38D §7.1 step 2).
///   - len(IV) = 96 bit → 지름길: J0 = IV || 0x00000001
///   - 그 외 → J0 = GHASH(H, IV || 0^(s+64) || [len(IV)]_64)
fn compute_j0(h: &[u8; 16], iv: &[u8]) -> Result<[u8; 16], &'static str> {
    if iv.is_empty() {
        return Err("AES-GCM: IV는 비어있을 수 없음");
    }
    if iv.len() == 12 {
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(iv);
        j0[15] = 1;
        return Ok(j0);
    }
    // iv.len() * 8 오버플로우 방지 (이론적 한계 iv.len() < 2^61 byte).
    let iv_bit_len: u64 = (iv.len() as u64)
        .checked_mul(8)
        .ok_or("AES-GCM: IV 길이 오버플로우")?;
    // IV (0-패딩) 흡수 후 len block (상위 64bit 0, 하위 64bit iv_bit_len) — 힙 복사 없음.
    let hv = u128::from_be_bytes(*h);
    let y = ghash_absorb(0, hv, iv);
    Ok(gf128_mul_u128(y ^ u128::from(iv_bit_len), hv).to_be_bytes())
}

/// SP 800-38D §5.2.1.1 — GCM 단일 메시지 평문 최대 길이 (2^39 − 256 bits).
const MAX_GCM_PLAINTEXT_BITS: u64 = (1u64 << 39) - 256;

/// 평문/암호문 바이트 길이가 SP 800-38D §5.2.1.1 한계 이내인지. 암·복호화 양쪽 가드가
/// 같은 식을 쓰도록 한 곳에 둔다 (경계값은 `gcm_len_ok_boundary` 테스트가 고정).
/// `u64` 인자 — 32-bit 타깃에서도 경계 상수를 표현할 수 있게.
#[inline]
fn gcm_len_ok(len_bytes: u64) -> bool {
    len_bytes.saturating_mul(8) <= MAX_GCM_PLAINTEXT_BITS
}

/// AES-GCM 암호화 (임의 IV 길이, 임의 태그 비트).
/// 반환 = (ciphertext, tag_bits/8 바이트 태그). 태그는 128-bit 계산 후 앞에서 잘라 반환.
pub(crate) fn aes_gcm_encrypt_var<F: Fn(&[u8; 16]) -> [u8; 16]>(
    plaintext: &[u8],
    aad: &[u8],
    iv: &[u8],
    tag_bits: usize,
    encrypt_block: F,
) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    validate_tag_bits(tag_bits)?;
    // SP 800-38D §5.2.1.1 — 평문 ≤ 2^39 − 256 bits. 초과 시 32-bit GCTR 카운터가
    // 래핑해 키스트림(태그 마스크 포함)을 재사용하므로 거부.
    if !gcm_len_ok(plaintext.len() as u64) {
        return Err("AES-GCM: 평문 길이가 SP 800-38D 한계(2^39-256 bits) 초과");
    }

    let zero = [0u8; 16];
    let mut h = encrypt_block(&zero);

    // F4: compute_j0 실패(빈 IV·오버플로) 시 GHASH 서브키 H 를 소거 후 반환.
    let mut j0 = match compute_j0(&h, iv) {
        Ok(j) => j,
        Err(e) => {
            h.zeroize();
            return Err(e);
        }
    };

    // GCTR 시작 카운터 = inc_32(J0)
    let mut counter0 = j0;
    inc_32(&mut counter0);
    let ciphertext = aes_gcm_ctr(plaintext, &counter0, &encrypt_block);
    counter0.zeroize();

    // GHASH(H, AAD || pad || CT || pad || len_block) — 증분 흡수, 메시지 복사 없음
    let mut s = ghash_aad_ct(&h, aad, &ciphertext);

    // Tag_full = S XOR E_K(J0) — 128-bit 생성 후 선행 tag_bits/8 바이트만 외부 노출
    let mut ek_j0 = encrypt_block(&j0);
    let mut tag_full = [0u8; 16];
    for i in 0..16 {
        tag_full[i] = s[i] ^ ek_j0[i];
    }
    let tag_bytes = tag_bits / 8;
    let tag = tag_full[..tag_bytes].to_vec();
    tag_full.zeroize();

    s.zeroize();       // GHASH 출력 (태그 마스크 비밀)
    ek_j0.zeroize();   // E_K(J0) (태그 마스크 비밀)
    h.zeroize();
    j0.zeroize();
    Ok((ciphertext, tag))
}

/// 128-bit 태그 전용 진입점 (기존 API). 변수형을 호출해 고정 배열로 변환.
fn aes_gcm_encrypt_impl<F: Fn(&[u8; 16]) -> [u8; 16]>(
    plaintext: &[u8],
    aad: &[u8],
    iv: &[u8],
    encrypt_block: F,
) -> Result<(Vec<u8>, [u8; 16]), &'static str> {
    let (ct, tag_vec) = aes_gcm_encrypt_var(plaintext, aad, iv, 128, encrypt_block)?;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&tag_vec);
    Ok((ct, tag))
}

/// AES-GCM 복호화 + 인증 (임의 IV 길이, 임의 태그 길이). **반드시** 태그 검증 후에만 평문 노출.
/// 태그 불일치 시 평문 버퍼는 외부에 노출되지 않고 내부에서 zeroize.
pub(crate) fn aes_gcm_decrypt_var<F: Fn(&[u8; 16]) -> [u8; 16]>(
    ciphertext: &[u8],
    aad: &[u8],
    iv: &[u8],
    tag: &[u8],
    encrypt_block: F,
) -> Result<Vec<u8>, &'static str> {
    let tag_bits: usize = tag.len()
        .checked_mul(8)
        .ok_or("AES-GCM: 태그 길이 오버플로우")?;
    validate_tag_bits(tag_bits)?;
    // SP 800-38D §5.2.1.1 — ciphertext(=평문) ≤ 2^39 − 256 bits.
    if !gcm_len_ok(ciphertext.len() as u64) {
        return Err("AES-GCM: ciphertext 길이가 SP 800-38D 한계 초과");
    }

    let zero = [0u8; 16];
    let mut h = encrypt_block(&zero);

    // F4: compute_j0 실패 시 GHASH 서브키 H 소거 후 반환.
    let mut j0 = match compute_j0(&h, iv) {
        Ok(j) => j,
        Err(e) => {
            h.zeroize();
            return Err(e);
        }
    };

    // 태그 먼저 검증 — 인증 실패 시 GCTR 작업 자체를 안 함
    let mut s = ghash_aad_ct(&h, aad, ciphertext);

    let mut ek_j0 = encrypt_block(&j0);
    let mut expected_full = [0u8; 16];
    for i in 0..16 {
        expected_full[i] = s[i] ^ ek_j0[i];
    }
    let tag_bytes = tag.len();
    let valid = ct_eq_tag(&expected_full[..tag_bytes], tag);
    expected_full.zeroize();
    s.zeroize();       // GHASH 출력 (태그 마스크 비밀)
    ek_j0.zeroize();   // E_K(J0) (태그 마스크 비밀)
    h.zeroize();

    if !valid {
        j0.zeroize();
        return Err("AES-GCM: 인증 태그 불일치");
    }

    // 태그 검증됨 → GCTR 복호화
    let mut counter0 = j0;
    inc_32(&mut counter0);
    let plaintext = aes_gcm_ctr(ciphertext, &counter0, &encrypt_block);
    counter0.zeroize();
    j0.zeroize();
    Ok(plaintext)
}

/// 128-bit 태그 전용 진입점 (기존 API).
fn aes_gcm_decrypt_impl<F: Fn(&[u8; 16]) -> [u8; 16]>(
    ciphertext: &[u8],
    aad: &[u8],
    iv: &[u8],
    tag: &[u8; 16],
    encrypt_block: F,
) -> Result<Vec<u8>, &'static str> {
    aes_gcm_decrypt_var(ciphertext, aad, iv, tag, encrypt_block)
}

// --- 공개 AES 변종 ---

/// AES-128 (10 라운드, 11 라운드 키)
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AesKey128 {
    round_keys: [[u8; 16]; 11],
    dec_keys: [[u8; 16]; 11],
    #[zeroize(skip)]
    backend: Backend,
}

impl AesKey128 {
    pub fn new(key: &[u8; 16]) -> Self {
        Self::new_with_backend(key, select_backend())
    }

    /// **테스트 전용** (`#[cfg(test)]`) — HW 지원 플랫폼에서도 SW 경로만 사용하도록 강제.
    /// KAT 회귀 검증(SW vs HW 동치) 및 폴백 경로 동작 확인에 사용. 느린 SW
    /// 경로로의 강제 다운그레이드 수단이 제출 바이너리(및 `kcavp` 빌드의 공개 표면)에
    /// 남지 않도록 product 빌드에서는 컴파일되지 않는다.
    #[cfg(test)]
    pub(crate) fn new_software_only(key: &[u8; 16]) -> Self {
        Self::new_with_backend(key, Backend::Sw)
    }

    /// **불변식 (unsafe 건전성의 근거)**: `backend` 에 HW variant (`AesNi`/`ArmAes`) 를
    /// 넘길 수 있는 것은 런타임 CPU 기능 감지를 수행하는 `select_backend()` 의 반환값뿐이다.
    /// HW variant 를 직접 써서 넘기면 해당 명령이 없는 CPU 에서 AES 명령을 실행하게 되며
    /// 컴파일러가 막아주지 않는다 — 이 함수는 private 으로 유지하고, 호출은
    /// `select_backend()` 또는 `Backend::Sw` 로만 할 것.
    fn new_with_backend(key: &[u8; 16], backend: Backend) -> Self {
        // 스케줄 작업 버퍼는 `Zeroizing` 지역 변수 — 반환 구조체로 복사한 **뒤** scope 종료
        // 시점(패닉 unwind 포함)에 volatile 소거된다. 예전에는 평탄 버퍼 `w` 만 지우고
        // `round_keys`/`dec_keys` 지역 사본(원 키로 시작하는 확장 키 전체)을 죽은 스택
        // 프레임에 그대로 남겼다. 반환 구조체는 꼬리 식에서 반환 슬롯에 바로 조립되므로
        // 소거되지 않는 중간 사본이 없다 (release 기계어로 확인 — 세 키 길이 모두).
        let mut rk = Zeroizing::new([[0u8; 16]; 11]);
        key_expand(key, 4, 10, rk.as_flattened_mut());
        let mut dk = Zeroizing::new([[0u8; 16]; 11]);
        compute_dec_keys(&rk, &mut dk);
        Self { round_keys: *rk, dec_keys: *dk, backend }
    }

    #[cfg(any(test, feature = "kcavp"))] // 기본 빌드의 어떤 서비스도 쓰지 않는다 — 출하 모듈에서 제외.
    /// 현재 키가 하드웨어 가속 경로를 사용하는지 여부.
    pub fn is_hardware_accelerated(&self) -> bool {
        !matches!(self.backend, Backend::Sw)
    }

    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        match self.backend {
            Backend::Sw => encrypt_impl(&self.round_keys, block),
            // SAFETY: 이 variant 는 `select_backend()` 가 런타임에 `is_x86_feature_detected!("aes")`
            // 를 확인한 경우에만 만들어진다. 인자는 `[u8; 16]` 참조·슬라이스뿐 (정렬 무관 load/store).
            #[cfg(target_arch = "x86_64")]
            Backend::AesNi => unsafe { encrypt_aesni(&self.round_keys, block) },
            // SAFETY: 이 variant 는 `select_backend()` 가 런타임에 `is_aarch64_feature_detected!("aes")`
            // 를 확인한 경우에만 만들어진다. 인자는 `[u8; 16]` 참조·슬라이스뿐 (정렬 무관 load/store).
            #[cfg(target_arch = "aarch64")]
            Backend::ArmAes => unsafe { encrypt_arm(&self.round_keys, block) },
        }
    }

    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        match self.backend {
            Backend::Sw => decrypt_impl(&self.round_keys, block),
            // SAFETY: 이 variant 는 `select_backend()` 가 런타임에 `is_x86_feature_detected!("aes")`
            // 를 확인한 경우에만 만들어진다. 인자는 `[u8; 16]` 참조·슬라이스뿐 (정렬 무관 load/store).
            #[cfg(target_arch = "x86_64")]
            Backend::AesNi => unsafe { decrypt_aesni(&self.dec_keys, block) },
            // SAFETY: 이 variant 는 `select_backend()` 가 런타임에 `is_aarch64_feature_detected!("aes")`
            // 를 확인한 경우에만 만들어진다. 인자는 `[u8; 16]` 참조·슬라이스뿐 (정렬 무관 load/store).
            #[cfg(target_arch = "aarch64")]
            Backend::ArmAes => unsafe { decrypt_arm(&self.dec_keys, block) },
        }
    }

    pub fn encrypt_ecb(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
        ecb_process(data, |b| self.encrypt_block(b))
    }

    pub fn decrypt_ecb(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
        ecb_process(data, |b| self.decrypt_block(b))
    }

    /// CTR 모드 — encrypt와 decrypt 동일 (키스트림과 XOR). 임의 길이 입력 허용.
    /// **주의**: 같은 (키, init_counter) 쌍 절대 재사용 금지.
    pub fn ctr_crypt(&self, data: &[u8], init_counter: &[u8; 16]) -> Vec<u8> {
        aes_ctr_crypt(data, init_counter, |b| self.encrypt_block(b))
    }

    /// CBC nopad — 입력 길이는 16바이트 배수. KCAVP/CAVP 벡터용.
    pub fn cbc_encrypt_nopad(&self, data: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
        aes_cbc_encrypt_nopad(data, iv, |b| self.encrypt_block(b))
    }

    pub fn cbc_decrypt_nopad(&self, data: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
        aes_cbc_decrypt_nopad(data, iv, |b| self.decrypt_block(b))
    }

    /// CBC + PKCS#7 자동 패딩. 임의 길이 입력 허용. 일반 메시지 암호화용.
    /// **(키, IV) 재사용 절대 금지** — 호출자 책임.
    pub fn cbc_encrypt(&self, data: &[u8], iv: &[u8; 16]) -> Vec<u8> {
        aes_cbc_encrypt_pkcs7(data, iv, |b| self.encrypt_block(b))
    }

    /// CBC + PKCS#7 패딩 검증. 잘못된 패딩 → `Err` (평문 미노출).
    /// 패딩 검증은 상수시간.
    pub fn cbc_decrypt(&self, data: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
        aes_cbc_decrypt_pkcs7(data, iv, |b| self.decrypt_block(b))
    }

    /// OFB 모드 — encrypt와 decrypt 동일 (키스트림과 XOR).
    /// 임의 길이 입력 허용. **(키, IV) 쌍 절대 재사용 금지**.
    pub fn ofb_crypt(&self, data: &[u8], iv: &[u8; 16]) -> Vec<u8> {
        aes_ofb_crypt(data, iv, |b| self.encrypt_block(b))
    }

    /// CFB-s 모드 — segment_bits ∈ {8, 64, 128}. data 길이 = segment_bits/8 의 배수.
    /// CFB1은 별도 API. **(키, IV) 쌍 절대 재사용 금지**.
    pub fn cfb_encrypt(&self, data: &[u8], iv: &[u8; 16], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        aes_cfb_segment_crypt(data, iv, segment_bits, true, |b| self.encrypt_block(b))
    }

    pub fn cfb_decrypt(&self, data: &[u8], iv: &[u8; 16], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        aes_cfb_segment_crypt(data, iv, segment_bits, false, |b| self.encrypt_block(b))
    }

    /// CFB1 — 비트 단위. input_bits는 packed bytes (MSB-first within byte).
    /// bit_count는 실제 비트 수, 출력도 동일 패킹.
    pub fn cfb1_encrypt(&self, input_bits: &[u8], bit_count: usize, iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
        aes_cfb1_crypt(input_bits, bit_count, iv, true, |b| self.encrypt_block(b))
    }

    pub fn cfb1_decrypt(&self, input_bits: &[u8], bit_count: usize, iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
        aes_cfb1_crypt(input_bits, bit_count, iv, false, |b| self.encrypt_block(b))
    }

    #[cfg(any(test, feature = "kcavp"))] // 기본 빌드의 어떤 서비스도 쓰지 않는다 — 출하 모듈에서 제외.
    /// AES-GCM 암호화 (임의 IV 길이, 128-bit tag). 반환 = (ciphertext, 128-bit tag).
    /// **(키, IV) 재사용 절대 금지** — 호출자 책임.
    pub fn gcm_encrypt(
        &self,
        plaintext: &[u8],
        aad: &[u8],
        iv: &[u8],
    ) -> Result<(Vec<u8>, [u8; 16]), &'static str> {
        aes_gcm_encrypt_impl(plaintext, aad, iv, |b| self.encrypt_block(b))
    }

    #[cfg(any(test, feature = "kcavp"))] // 기본 빌드의 어떤 서비스도 쓰지 않는다 — 출하 모듈에서 제외.
    /// AES-GCM 인증·복호화 (임의 IV 길이, 128-bit tag). 태그 검증 실패 시 평문 노출 없이 `Err`.
    pub fn gcm_decrypt(
        &self,
        ciphertext: &[u8],
        aad: &[u8],
        iv: &[u8],
        tag: &[u8; 16],
    ) -> Result<Vec<u8>, &'static str> {
        aes_gcm_decrypt_impl(ciphertext, aad, iv, tag, |b| self.encrypt_block(b))
    }

    #[cfg(any(test, feature = "kcavp"))] // 기본 빌드의 어떤 서비스도 쓰지 않는다 — 출하 모듈에서 제외.
    /// AES-GCM 암호화 — 임의 IV 길이 + 임의 태그 길이 (bit ∈ {32,64,96,104,112,120,128}).
    /// GCMVS 검증용. 반환 = (ciphertext, tag: Vec<u8> 길이 tag_bits/8).
    pub fn gcm_encrypt_with_tag_len(
        &self,
        plaintext: &[u8],
        aad: &[u8],
        iv: &[u8],
        tag_bits: usize,
    ) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
        aes_gcm_encrypt_var(plaintext, aad, iv, tag_bits, |b| self.encrypt_block(b))
    }

    #[cfg(any(test, feature = "kcavp"))] // 기본 빌드의 어떤 서비스도 쓰지 않는다 — 출하 모듈에서 제외.
    /// AES-GCM 인증·복호화 — 임의 IV 길이 + 임의 태그 길이 (태그 길이는 `tag.len()`에서 추론).
    pub fn gcm_decrypt_with_tag_len(
        &self,
        ciphertext: &[u8],
        aad: &[u8],
        iv: &[u8],
        tag: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        aes_gcm_decrypt_var(ciphertext, aad, iv, tag, |b| self.encrypt_block(b))
    }
}

/// AES-192 (12 라운드, 13 라운드 키)
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AesKey192 {
    round_keys: [[u8; 16]; 13],
    dec_keys: [[u8; 16]; 13],
    #[zeroize(skip)]
    backend: Backend,
}

impl AesKey192 {
    pub fn new(key: &[u8; 24]) -> Self {
        Self::new_with_backend(key, select_backend())
    }

    /// **테스트 전용** (`#[cfg(test)]`) — HW 지원 플랫폼에서도 SW 경로만 사용하도록 강제.
    /// KAT 회귀 검증(SW vs HW 동치) 및 폴백 경로 동작 확인에 사용. 느린 SW
    /// 경로로의 강제 다운그레이드 수단이 제출 바이너리(및 `kcavp` 빌드의 공개 표면)에
    /// 남지 않도록 product 빌드에서는 컴파일되지 않는다.
    #[cfg(test)]
    pub(crate) fn new_software_only(key: &[u8; 24]) -> Self {
        Self::new_with_backend(key, Backend::Sw)
    }

    /// **불변식 (unsafe 건전성의 근거)**: `backend` 에 HW variant (`AesNi`/`ArmAes`) 를
    /// 넘길 수 있는 것은 런타임 CPU 기능 감지를 수행하는 `select_backend()` 의 반환값뿐이다.
    /// HW variant 를 직접 써서 넘기면 해당 명령이 없는 CPU 에서 AES 명령을 실행하게 되며
    /// 컴파일러가 막아주지 않는다 — 이 함수는 private 으로 유지하고, 호출은
    /// `select_backend()` 또는 `Backend::Sw` 로만 할 것.
    fn new_with_backend(key: &[u8; 24], backend: Backend) -> Self {
        // 작업 버퍼는 scope 종료 시 소거 — `AesKey128::new_with_backend` 주석 참고.
        let mut rk = Zeroizing::new([[0u8; 16]; 13]);
        key_expand(key, 6, 12, rk.as_flattened_mut());
        let mut dk = Zeroizing::new([[0u8; 16]; 13]);
        compute_dec_keys(&rk, &mut dk);
        Self { round_keys: *rk, dec_keys: *dk, backend }
    }

    #[cfg(any(test, feature = "kcavp"))] // 기본 빌드의 어떤 서비스도 쓰지 않는다 — 출하 모듈에서 제외.
    /// 현재 키가 하드웨어 가속 경로를 사용하는지 여부.
    pub fn is_hardware_accelerated(&self) -> bool {
        !matches!(self.backend, Backend::Sw)
    }

    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        match self.backend {
            Backend::Sw => encrypt_impl(&self.round_keys, block),
            // SAFETY: 이 variant 는 `select_backend()` 가 런타임에 `is_x86_feature_detected!("aes")`
            // 를 확인한 경우에만 만들어진다. 인자는 `[u8; 16]` 참조·슬라이스뿐 (정렬 무관 load/store).
            #[cfg(target_arch = "x86_64")]
            Backend::AesNi => unsafe { encrypt_aesni(&self.round_keys, block) },
            // SAFETY: 이 variant 는 `select_backend()` 가 런타임에 `is_aarch64_feature_detected!("aes")`
            // 를 확인한 경우에만 만들어진다. 인자는 `[u8; 16]` 참조·슬라이스뿐 (정렬 무관 load/store).
            #[cfg(target_arch = "aarch64")]
            Backend::ArmAes => unsafe { encrypt_arm(&self.round_keys, block) },
        }
    }

    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        match self.backend {
            Backend::Sw => decrypt_impl(&self.round_keys, block),
            // SAFETY: 이 variant 는 `select_backend()` 가 런타임에 `is_x86_feature_detected!("aes")`
            // 를 확인한 경우에만 만들어진다. 인자는 `[u8; 16]` 참조·슬라이스뿐 (정렬 무관 load/store).
            #[cfg(target_arch = "x86_64")]
            Backend::AesNi => unsafe { decrypt_aesni(&self.dec_keys, block) },
            // SAFETY: 이 variant 는 `select_backend()` 가 런타임에 `is_aarch64_feature_detected!("aes")`
            // 를 확인한 경우에만 만들어진다. 인자는 `[u8; 16]` 참조·슬라이스뿐 (정렬 무관 load/store).
            #[cfg(target_arch = "aarch64")]
            Backend::ArmAes => unsafe { decrypt_arm(&self.dec_keys, block) },
        }
    }

    pub fn encrypt_ecb(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
        ecb_process(data, |b| self.encrypt_block(b))
    }

    pub fn decrypt_ecb(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
        ecb_process(data, |b| self.decrypt_block(b))
    }

    /// CTR 모드 — encrypt와 decrypt 동일 (키스트림과 XOR). 임의 길이 입력 허용.
    /// **주의**: 같은 (키, init_counter) 쌍 절대 재사용 금지.
    pub fn ctr_crypt(&self, data: &[u8], init_counter: &[u8; 16]) -> Vec<u8> {
        aes_ctr_crypt(data, init_counter, |b| self.encrypt_block(b))
    }

    /// CBC nopad — 입력 길이는 16바이트 배수. KCAVP/CAVP 벡터용.
    pub fn cbc_encrypt_nopad(&self, data: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
        aes_cbc_encrypt_nopad(data, iv, |b| self.encrypt_block(b))
    }

    pub fn cbc_decrypt_nopad(&self, data: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
        aes_cbc_decrypt_nopad(data, iv, |b| self.decrypt_block(b))
    }

    /// CBC + PKCS#7 자동 패딩. 임의 길이 입력 허용. 일반 메시지 암호화용.
    /// **(키, IV) 재사용 절대 금지** — 호출자 책임.
    pub fn cbc_encrypt(&self, data: &[u8], iv: &[u8; 16]) -> Vec<u8> {
        aes_cbc_encrypt_pkcs7(data, iv, |b| self.encrypt_block(b))
    }

    /// CBC + PKCS#7 패딩 검증. 잘못된 패딩 → `Err` (평문 미노출).
    /// 패딩 검증은 상수시간.
    pub fn cbc_decrypt(&self, data: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
        aes_cbc_decrypt_pkcs7(data, iv, |b| self.decrypt_block(b))
    }

    /// OFB 모드 — encrypt와 decrypt 동일 (키스트림과 XOR).
    /// 임의 길이 입력 허용. **(키, IV) 쌍 절대 재사용 금지**.
    pub fn ofb_crypt(&self, data: &[u8], iv: &[u8; 16]) -> Vec<u8> {
        aes_ofb_crypt(data, iv, |b| self.encrypt_block(b))
    }

    /// CFB-s 모드 — segment_bits ∈ {8, 64, 128}. data 길이 = segment_bits/8 의 배수.
    /// CFB1은 별도 API. **(키, IV) 쌍 절대 재사용 금지**.
    pub fn cfb_encrypt(&self, data: &[u8], iv: &[u8; 16], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        aes_cfb_segment_crypt(data, iv, segment_bits, true, |b| self.encrypt_block(b))
    }

    pub fn cfb_decrypt(&self, data: &[u8], iv: &[u8; 16], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        aes_cfb_segment_crypt(data, iv, segment_bits, false, |b| self.encrypt_block(b))
    }

    /// CFB1 — 비트 단위. input_bits는 packed bytes (MSB-first within byte).
    /// bit_count는 실제 비트 수, 출력도 동일 패킹.
    pub fn cfb1_encrypt(&self, input_bits: &[u8], bit_count: usize, iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
        aes_cfb1_crypt(input_bits, bit_count, iv, true, |b| self.encrypt_block(b))
    }

    pub fn cfb1_decrypt(&self, input_bits: &[u8], bit_count: usize, iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
        aes_cfb1_crypt(input_bits, bit_count, iv, false, |b| self.encrypt_block(b))
    }

    #[cfg(any(test, feature = "kcavp"))] // 기본 빌드의 어떤 서비스도 쓰지 않는다 — 출하 모듈에서 제외.
    /// AES-GCM 암호화 (임의 IV 길이, 128-bit tag). 반환 = (ciphertext, 128-bit tag).
    /// **(키, IV) 재사용 절대 금지** — 호출자 책임.
    pub fn gcm_encrypt(
        &self,
        plaintext: &[u8],
        aad: &[u8],
        iv: &[u8],
    ) -> Result<(Vec<u8>, [u8; 16]), &'static str> {
        aes_gcm_encrypt_impl(plaintext, aad, iv, |b| self.encrypt_block(b))
    }

    #[cfg(any(test, feature = "kcavp"))] // 기본 빌드의 어떤 서비스도 쓰지 않는다 — 출하 모듈에서 제외.
    /// AES-GCM 인증·복호화 (임의 IV 길이, 128-bit tag). 태그 검증 실패 시 평문 노출 없이 `Err`.
    pub fn gcm_decrypt(
        &self,
        ciphertext: &[u8],
        aad: &[u8],
        iv: &[u8],
        tag: &[u8; 16],
    ) -> Result<Vec<u8>, &'static str> {
        aes_gcm_decrypt_impl(ciphertext, aad, iv, tag, |b| self.encrypt_block(b))
    }

    #[cfg(any(test, feature = "kcavp"))] // 기본 빌드의 어떤 서비스도 쓰지 않는다 — 출하 모듈에서 제외.
    /// AES-GCM 암호화 — 임의 IV 길이 + 임의 태그 길이 (bit ∈ {32,64,96,104,112,120,128}).
    /// GCMVS 검증용. 반환 = (ciphertext, tag: Vec<u8> 길이 tag_bits/8).
    pub fn gcm_encrypt_with_tag_len(
        &self,
        plaintext: &[u8],
        aad: &[u8],
        iv: &[u8],
        tag_bits: usize,
    ) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
        aes_gcm_encrypt_var(plaintext, aad, iv, tag_bits, |b| self.encrypt_block(b))
    }

    #[cfg(any(test, feature = "kcavp"))] // 기본 빌드의 어떤 서비스도 쓰지 않는다 — 출하 모듈에서 제외.
    /// AES-GCM 인증·복호화 — 임의 IV 길이 + 임의 태그 길이 (태그 길이는 `tag.len()`에서 추론).
    pub fn gcm_decrypt_with_tag_len(
        &self,
        ciphertext: &[u8],
        aad: &[u8],
        iv: &[u8],
        tag: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        aes_gcm_decrypt_var(ciphertext, aad, iv, tag, |b| self.encrypt_block(b))
    }
}

/// AES-256 (14 라운드, 15 라운드 키)
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AesKey256 {
    round_keys: [[u8; 16]; 15],
    dec_keys: [[u8; 16]; 15],
    #[zeroize(skip)]
    backend: Backend,
}

impl AesKey256 {
    pub fn new(key: &[u8; 32]) -> Self {
        Self::new_with_backend(key, select_backend())
    }

    /// **테스트 전용** (`#[cfg(test)]`) — HW 지원 플랫폼에서도 SW 경로만 사용하도록 강제.
    /// KAT 회귀 검증(SW vs HW 동치) 및 폴백 경로 동작 확인에 사용. 느린 SW
    /// 경로로의 강제 다운그레이드 수단이 제출 바이너리(및 `kcavp` 빌드의 공개 표면)에
    /// 남지 않도록 product 빌드에서는 컴파일되지 않는다.
    #[cfg(test)]
    pub(crate) fn new_software_only(key: &[u8; 32]) -> Self {
        Self::new_with_backend(key, Backend::Sw)
    }

    /// **불변식 (unsafe 건전성의 근거)**: `backend` 에 HW variant (`AesNi`/`ArmAes`) 를
    /// 넘길 수 있는 것은 런타임 CPU 기능 감지를 수행하는 `select_backend()` 의 반환값뿐이다.
    /// HW variant 를 직접 써서 넘기면 해당 명령이 없는 CPU 에서 AES 명령을 실행하게 되며
    /// 컴파일러가 막아주지 않는다 — 이 함수는 private 으로 유지하고, 호출은
    /// `select_backend()` 또는 `Backend::Sw` 로만 할 것.
    fn new_with_backend(key: &[u8; 32], backend: Backend) -> Self {
        // 작업 버퍼는 scope 종료 시 소거 — `AesKey128::new_with_backend` 주석 참고.
        let mut rk = Zeroizing::new([[0u8; 16]; 15]);
        key_expand(key, 8, 14, rk.as_flattened_mut());
        let mut dk = Zeroizing::new([[0u8; 16]; 15]);
        compute_dec_keys(&rk, &mut dk);
        Self { round_keys: *rk, dec_keys: *dk, backend }
    }

    /// 현재 키가 하드웨어 가속 경로를 사용하는지 여부.
    pub fn is_hardware_accelerated(&self) -> bool {
        !matches!(self.backend, Backend::Sw)
    }

    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        match self.backend {
            Backend::Sw => encrypt_impl(&self.round_keys, block),
            // SAFETY: 이 variant 는 `select_backend()` 가 런타임에 `is_x86_feature_detected!("aes")`
            // 를 확인한 경우에만 만들어진다. 인자는 `[u8; 16]` 참조·슬라이스뿐 (정렬 무관 load/store).
            #[cfg(target_arch = "x86_64")]
            Backend::AesNi => unsafe { encrypt_aesni(&self.round_keys, block) },
            // SAFETY: 이 variant 는 `select_backend()` 가 런타임에 `is_aarch64_feature_detected!("aes")`
            // 를 확인한 경우에만 만들어진다. 인자는 `[u8; 16]` 참조·슬라이스뿐 (정렬 무관 load/store).
            #[cfg(target_arch = "aarch64")]
            Backend::ArmAes => unsafe { encrypt_arm(&self.round_keys, block) },
        }
    }

    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        match self.backend {
            Backend::Sw => decrypt_impl(&self.round_keys, block),
            // SAFETY: 이 variant 는 `select_backend()` 가 런타임에 `is_x86_feature_detected!("aes")`
            // 를 확인한 경우에만 만들어진다. 인자는 `[u8; 16]` 참조·슬라이스뿐 (정렬 무관 load/store).
            #[cfg(target_arch = "x86_64")]
            Backend::AesNi => unsafe { decrypt_aesni(&self.dec_keys, block) },
            // SAFETY: 이 variant 는 `select_backend()` 가 런타임에 `is_aarch64_feature_detected!("aes")`
            // 를 확인한 경우에만 만들어진다. 인자는 `[u8; 16]` 참조·슬라이스뿐 (정렬 무관 load/store).
            #[cfg(target_arch = "aarch64")]
            Backend::ArmAes => unsafe { decrypt_arm(&self.dec_keys, block) },
        }
    }

    pub fn encrypt_ecb(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
        ecb_process(data, |b| self.encrypt_block(b))
    }

    pub fn decrypt_ecb(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
        ecb_process(data, |b| self.decrypt_block(b))
    }

    /// CTR 모드 — encrypt와 decrypt 동일 (키스트림과 XOR). 임의 길이 입력 허용.
    /// **주의**: 같은 (키, init_counter) 쌍 절대 재사용 금지.
    pub fn ctr_crypt(&self, data: &[u8], init_counter: &[u8; 16]) -> Vec<u8> {
        aes_ctr_crypt(data, init_counter, |b| self.encrypt_block(b))
    }

    /// CBC nopad — 입력 길이는 16바이트 배수. KCAVP/CAVP 벡터용.
    pub fn cbc_encrypt_nopad(&self, data: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
        aes_cbc_encrypt_nopad(data, iv, |b| self.encrypt_block(b))
    }

    pub fn cbc_decrypt_nopad(&self, data: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
        aes_cbc_decrypt_nopad(data, iv, |b| self.decrypt_block(b))
    }

    /// CBC + PKCS#7 자동 패딩. 임의 길이 입력 허용. 일반 메시지 암호화용.
    /// **(키, IV) 재사용 절대 금지** — 호출자 책임.
    pub fn cbc_encrypt(&self, data: &[u8], iv: &[u8; 16]) -> Vec<u8> {
        aes_cbc_encrypt_pkcs7(data, iv, |b| self.encrypt_block(b))
    }

    /// CBC + PKCS#7 패딩 검증. 잘못된 패딩 → `Err` (평문 미노출).
    /// 패딩 검증은 상수시간.
    pub fn cbc_decrypt(&self, data: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
        aes_cbc_decrypt_pkcs7(data, iv, |b| self.decrypt_block(b))
    }

    /// OFB 모드 — encrypt와 decrypt 동일 (키스트림과 XOR).
    /// 임의 길이 입력 허용. **(키, IV) 쌍 절대 재사용 금지**.
    pub fn ofb_crypt(&self, data: &[u8], iv: &[u8; 16]) -> Vec<u8> {
        aes_ofb_crypt(data, iv, |b| self.encrypt_block(b))
    }

    /// CFB-s 모드 — segment_bits ∈ {8, 64, 128}. data 길이 = segment_bits/8 의 배수.
    /// CFB1은 별도 API. **(키, IV) 쌍 절대 재사용 금지**.
    pub fn cfb_encrypt(&self, data: &[u8], iv: &[u8; 16], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        aes_cfb_segment_crypt(data, iv, segment_bits, true, |b| self.encrypt_block(b))
    }

    pub fn cfb_decrypt(&self, data: &[u8], iv: &[u8; 16], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        aes_cfb_segment_crypt(data, iv, segment_bits, false, |b| self.encrypt_block(b))
    }

    /// CFB1 — 비트 단위. input_bits는 packed bytes (MSB-first within byte).
    /// bit_count는 실제 비트 수, 출력도 동일 패킹.
    pub fn cfb1_encrypt(&self, input_bits: &[u8], bit_count: usize, iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
        aes_cfb1_crypt(input_bits, bit_count, iv, true, |b| self.encrypt_block(b))
    }

    pub fn cfb1_decrypt(&self, input_bits: &[u8], bit_count: usize, iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
        aes_cfb1_crypt(input_bits, bit_count, iv, false, |b| self.encrypt_block(b))
    }

    /// AES-GCM 암호화 (임의 IV 길이, 128-bit tag). 반환 = (ciphertext, 128-bit tag).
    /// **(키, IV) 재사용 절대 금지** — 호출자 책임.
    pub fn gcm_encrypt(
        &self,
        plaintext: &[u8],
        aad: &[u8],
        iv: &[u8],
    ) -> Result<(Vec<u8>, [u8; 16]), &'static str> {
        aes_gcm_encrypt_impl(plaintext, aad, iv, |b| self.encrypt_block(b))
    }

    /// AES-GCM 인증·복호화 (임의 IV 길이, 128-bit tag). 태그 검증 실패 시 평문 노출 없이 `Err`.
    pub fn gcm_decrypt(
        &self,
        ciphertext: &[u8],
        aad: &[u8],
        iv: &[u8],
        tag: &[u8; 16],
    ) -> Result<Vec<u8>, &'static str> {
        aes_gcm_decrypt_impl(ciphertext, aad, iv, tag, |b| self.encrypt_block(b))
    }

    /// AES-GCM 암호화 — 임의 IV 길이 + 임의 태그 길이 (bit ∈ {32,64,96,104,112,120,128}).
    /// GCMVS 검증용. 반환 = (ciphertext, tag: Vec<u8> 길이 tag_bits/8).
    pub fn gcm_encrypt_with_tag_len(
        &self,
        plaintext: &[u8],
        aad: &[u8],
        iv: &[u8],
        tag_bits: usize,
    ) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
        aes_gcm_encrypt_var(plaintext, aad, iv, tag_bits, |b| self.encrypt_block(b))
    }

    /// AES-GCM 인증·복호화 — 임의 IV 길이 + 임의 태그 길이 (태그 길이는 `tag.len()`에서 추론).
    pub fn gcm_decrypt_with_tag_len(
        &self,
        ciphertext: &[u8],
        aad: &[u8],
        iv: &[u8],
        tag: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        aes_gcm_decrypt_var(ciphertext, aad, iv, tag, |b| self.encrypt_block(b))
    }
}

#[cfg(test)]
mod tests {
    // -------------------------------------------------------------------------
    // S10 — 키 스케줄 SubWord 의 상수시간 불 회로가 FIPS-197 S-box 표와 같은지 전수 확인.
    // -------------------------------------------------------------------------

    /// 256 개 입력 전부 × 4 개 바이트 위치. 나머지 3 바이트에는 서로 다른 값을 넣어
    /// 레인 간 간섭(비트 누출)이 없는지도 함께 본다.
    #[test]
    fn sub_word_ct_matches_sbox_exhaustively() {
        let mut scratch = [0u32; SUB_WORD_SCRATCH];
        for x in 0..=255u8 {
            for pos in 0..4 {
                let mut b = [x.wrapping_mul(29).wrapping_add(7), !x, x.rotate_left(3) ^ 0xa5, x.wrapping_add(0x80)];
                b[pos] = x;
                let got = sub_word_ct(u32::from_le_bytes(b), &mut scratch).to_le_bytes();
                let want = [SBOX[b[0] as usize], SBOX[b[1] as usize], SBOX[b[2] as usize], SBOX[b[3] as usize]];
                assert_eq!(got, want, "x={x:#04x} pos={pos}");
            }
            // 네 레인이 모두 같은 값일 때
            assert_eq!(sub_word_ct(u32::from_le_bytes([x; 4]), &mut scratch).to_le_bytes(), [SBOX[x as usize]; 4]);
        }
    }

    /// 변경 전 구현 그대로인 표 기반 키 확장 (참조용).
    fn key_expand_table_ref(key: &[u8], nk: usize, nr: usize, w: &mut [u8]) {
        w[..4 * nk].copy_from_slice(key);
        for i in nk..4 * (nr + 1) {
            let prev = 4 * (i - 1);
            let mut t = [w[prev], w[prev + 1], w[prev + 2], w[prev + 3]];
            if i % nk == 0 {
                t = [t[1], t[2], t[3], t[0]];
                t = [SBOX[t[0] as usize], SBOX[t[1] as usize], SBOX[t[2] as usize], SBOX[t[3] as usize]];
                t[0] ^= RCON[i / nk - 1];
            } else if nk > 6 && i % nk == 4 {
                t = [SBOX[t[0] as usize], SBOX[t[1] as usize], SBOX[t[2] as usize], SBOX[t[3] as usize]];
            }
            for j in 0..4 {
                w[4 * i + j] = w[4 * (i - nk) + j] ^ t[j];
            }
        }
    }

    /// 라운드키가 표 기반 참조와 바이트 단위로 같아야 한다 (세 키 길이, 난수 키 + 경계 키).
    #[test]
    fn key_expand_matches_table_reference() {
        let mut st = 0xD1B5_4A32_D192_ED03u64;
        for &(nk, nr) in &[(4usize, 10usize), (6, 12), (8, 14)] {
            for round in 0..2002 {
                let mut key = [0u8; 32];
                match round {
                    0 => {}
                    1 => key = [0xff; 32],
                    _ => {
                        key[..16].copy_from_slice(&xorshift_block(&mut st));
                        key[16..].copy_from_slice(&xorshift_block(&mut st));
                    }
                }
                let mut got = [0u8; 240];
                let mut want = [0u8; 240];
                let n = 16 * (nr + 1);
                key_expand(&key[..4 * nk], nk, nr, &mut got[..n]);
                key_expand_table_ref(&key[..4 * nk], nk, nr, &mut want[..n]);
                assert_eq!(got[..n], want[..n], "nk={nk} round={round}");
            }
        }
    }

    // -------------------------------------------------------------------------
    // SW 블록 경로 상수시간화 — 표 기반 구현(변경 전 그대로, 참조용)과의 동치.
    // -------------------------------------------------------------------------

    fn words(b: &[u8; 16]) -> [u64; 2] {
        [u64::from_le_bytes(b[..8].try_into().unwrap()), u64::from_le_bytes(b[8..].try_into().unwrap())]
    }

    fn bytes(w: &[u64; 2]) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&w[0].to_le_bytes());
        b[8..].copy_from_slice(&w[1].to_le_bytes());
        b
    }

    /// 대상 바이트 `x` 를 위치 `pos` 에 두고 나머지 15 바이트는 서로 다른 값으로 채운다
    /// (레인 간 간섭 확인용).
    fn lane_probe(x: u8, pos: usize) -> [u8; 16] {
        let mut b = [0u8; 16];
        for (i, v) in b.iter_mut().enumerate() {
            *v = x.wrapping_mul(29).wrapping_add(7).rotate_left(i as u32 & 7) ^ (i as u8).wrapping_mul(0x3b);
        }
        b[pos] = x;
        b
    }

    /// 순방향 S-box 층: 256 입력 × 16 레인 위치 전수.
    #[test]
    fn sub_bytes_ct_matches_sbox_exhaustively() {
        let mut scratch = [0u64; SUB_WORD_SCRATCH];
        for x in 0..=255u8 {
            for pos in 0..16 {
                let b = lane_probe(x, pos);
                let mut st = words(&b);
                sub_bytes_ct(&mut st, &mut scratch);
                assert_eq!(bytes(&st), b.map(|v| SBOX[v as usize]), "x={x:#04x} pos={pos}");
            }
            let mut st = words(&[x; 16]);
            sub_bytes_ct(&mut st, &mut scratch);
            assert_eq!(bytes(&st), [SBOX[x as usize]; 16]);
        }
    }

    /// 역 S-box 층: 256 입력 × 16 레인 위치 전수.
    #[test]
    fn inv_sub_bytes_ct_matches_inv_sbox_exhaustively() {
        let mut scratch = [0u64; SUB_WORD_SCRATCH];
        for x in 0..=255u8 {
            for pos in 0..16 {
                let b = lane_probe(x, pos);
                let mut st = words(&b);
                inv_sub_bytes_ct(&mut st, &mut scratch);
                assert_eq!(bytes(&st), b.map(|v| INV_SBOX[v as usize]), "x={x:#04x} pos={pos}");
            }
            let mut st = words(&[x; 16]);
            inv_sub_bytes_ct(&mut st, &mut scratch);
            assert_eq!(bytes(&st), [INV_SBOX[x as usize]; 16]);
        }
    }

    // --- 변경 전 바이트 단위 라운드 함수 (참조용) ---

    fn sub_bytes_ref(state: &mut [u8; 16]) {
        for b in state.iter_mut() {
            *b = SBOX[*b as usize];
        }
    }

    fn inv_sub_bytes_ref(state: &mut [u8; 16]) {
        for b in state.iter_mut() {
            *b = INV_SBOX[*b as usize];
        }
    }

    fn shift_rows_ref(state: &mut [u8; 16]) {
        let t = state[1];
        state[1] = state[5];
        state[5] = state[9];
        state[9] = state[13];
        state[13] = t;
        state.swap(2, 10);
        state.swap(6, 14);
        let t = state[15];
        state[15] = state[11];
        state[11] = state[7];
        state[7] = state[3];
        state[3] = t;
    }

    fn mix_columns_ref(state: &mut [u8; 16]) {
        for col in 0..4 {
            let base = col * 4;
            let s0 = state[base];
            let s1 = state[base + 1];
            let s2 = state[base + 2];
            let s3 = state[base + 3];
            let t = s0 ^ s1 ^ s2 ^ s3;
            state[base] = s0 ^ t ^ xtime(s0 ^ s1);
            state[base + 1] = s1 ^ t ^ xtime(s1 ^ s2);
            state[base + 2] = s2 ^ t ^ xtime(s2 ^ s3);
            state[base + 3] = s3 ^ t ^ xtime(s3 ^ s0);
        }
    }

    fn inv_shift_rows_ref(state: &mut [u8; 16]) {
        let t = state[13];
        state[13] = state[9];
        state[9] = state[5];
        state[5] = state[1];
        state[1] = t;
        state.swap(2, 10);
        state.swap(6, 14);
        let t = state[3];
        state[3] = state[7];
        state[7] = state[11];
        state[11] = state[15];
        state[15] = t;
    }

    fn add_round_key_ref(state: &mut [u8; 16], rk: &[u8; 16]) {
        for i in 0..16 {
            state[i] ^= rk[i];
        }
    }

    /// 변경 전 `encrypt_impl` 그대로.
    fn encrypt_table_ref(round_keys: &[[u8; 16]], block: &[u8; 16]) -> [u8; 16] {
        let nr = round_keys.len() - 1;
        let mut state = *block;
        add_round_key_ref(&mut state, &round_keys[0]);
        for r in 1..nr {
            sub_bytes_ref(&mut state);
            shift_rows_ref(&mut state);
            mix_columns_ref(&mut state);
            add_round_key_ref(&mut state, &round_keys[r]);
        }
        sub_bytes_ref(&mut state);
        shift_rows_ref(&mut state);
        add_round_key_ref(&mut state, &round_keys[nr]);
        state
    }

    /// 변경 전 `decrypt_impl` 그대로.
    fn decrypt_table_ref(round_keys: &[[u8; 16]], block: &[u8; 16]) -> [u8; 16] {
        let nr = round_keys.len() - 1;
        let mut state = *block;
        add_round_key_ref(&mut state, &round_keys[nr]);
        for r in (1..nr).rev() {
            inv_shift_rows_ref(&mut state);
            inv_sub_bytes_ref(&mut state);
            add_round_key_ref(&mut state, &round_keys[r]);
            inv_mix_columns(&mut state);
        }
        inv_shift_rows_ref(&mut state);
        inv_sub_bytes_ref(&mut state);
        add_round_key_ref(&mut state, &round_keys[0]);
        state
    }

    /// GF(2^8) 곱 (비트 직렬, 0x11b) — MixColumns 행렬 정의(FIPS-197 §5.1.3 / §5.3.3) 참조용.
    fn gmul_ref(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0u8;
        for _ in 0..8 {
            if b & 1 != 0 {
                p ^= a;
            }
            let hi = a & 0x80;
            a <<= 1;
            if hi != 0 {
                a ^= 0x1b;
            }
            b >>= 1;
        }
        p
    }

    /// 순환 행렬 (첫 행 `m`) 을 각 열에 곱한다.
    fn mix_columns_matrix_ref(state: &mut [u8; 16], m: [u8; 4]) {
        for col in state.chunks_exact_mut(4) {
            let s = [col[0], col[1], col[2], col[3]];
            for r in 0..4 {
                col[r] = (0..4).fold(0, |acc, c| acc ^ gmul_ref(m[(c + 4 - r) % 4], s[c]));
            }
        }
    }

    /// 참조 구현 자체가 FIPS-197 부록 C 벡터를 만족하는지 (참조가 틀리면 동치 시험이 무의미).
    #[test]
    fn table_reference_matches_fips197() {
        let k = AesKey128::new_software_only(&C1_KEY);
        assert_eq!(encrypt_table_ref(&k.round_keys, &FIPS_PLAINTEXT), C1_CIPHERTEXT);
        assert_eq!(decrypt_table_ref(&k.round_keys, &C1_CIPHERTEXT), FIPS_PLAINTEXT);
        let k = AesKey192::new_software_only(&C2_KEY);
        assert_eq!(encrypt_table_ref(&k.round_keys, &FIPS_PLAINTEXT), C2_CIPHERTEXT);
        assert_eq!(decrypt_table_ref(&k.round_keys, &C2_CIPHERTEXT), FIPS_PLAINTEXT);
        let k = AesKey256::new_software_only(&C3_KEY);
        assert_eq!(encrypt_table_ref(&k.round_keys, &FIPS_PLAINTEXT), C3_CIPHERTEXT);
        assert_eq!(decrypt_table_ref(&k.round_keys, &C3_CIPHERTEXT), FIPS_PLAINTEXT);
    }

    /// 워드 단위 선형층이 바이트 단위 참조 및 FIPS-197 행렬 정의와 같은지
    /// (난수 상태 4000 개 + 단일 바이트 상태 16×256 전수).
    #[test]
    fn word_linear_layers_match_bytewise_reference() {
        let mut st = 0x9E37_79B9_7F4A_7C15u64;
        let mut cases: Vec<[u8; 16]> = (0..4000).map(|_| xorshift_block(&mut st)).collect();
        for pos in 0..16 {
            for x in 0..=255u8 {
                let mut b = [0u8; 16];
                b[pos] = x;
                cases.push(b);
            }
        }
        for b in &cases {
            let mut want = *b;
            shift_rows_ref(&mut want);
            let mut w = words(b);
            shift_rows_w(&mut w);
            assert_eq!(bytes(&w), want, "ShiftRows");

            let mut want = *b;
            inv_shift_rows_ref(&mut want);
            let mut w = words(b);
            inv_shift_rows_w(&mut w);
            assert_eq!(bytes(&w), want, "InvShiftRows");

            let mut want = *b;
            mix_columns_matrix_ref(&mut want, [2, 3, 1, 1]);
            let mut old = *b;
            mix_columns_ref(&mut old);
            assert_eq!(old, want, "MixColumns (변경 전 구현 vs 행렬 정의)");
            let mut w = words(b);
            mix_columns_w(&mut w);
            assert_eq!(bytes(&w), want, "MixColumns");

            let mut want = *b;
            mix_columns_matrix_ref(&mut want, [14, 11, 13, 9]);
            let mut w = words(b);
            inv_mix_columns_w(&mut w);
            assert_eq!(bytes(&w), want, "InvMixColumns");
            // 키 설정(`compute_dec_keys`)이 쓰는 바이트 단위 InvMixColumns 도 같은 정의로 고정.
            let mut got = *b;
            inv_mix_columns(&mut got);
            assert_eq!(got, want, "InvMixColumns (bytewise)");
        }
    }

    /// SW 블록 암·복호가 표 기반 참조와 바이트 단위로 같아야 한다 (세 키 길이, 난수 + 경계).
    #[test]
    fn sw_block_matches_table_reference() {
        let mut st = 0x0123_4567_89AB_CDEFu64;
        for round in 0..3000 {
            let mut key = [0u8; 32];
            let mut block = xorshift_block(&mut st);
            match round {
                0 => block = [0; 16],
                1 => {
                    key = [0xff; 32];
                    block = [0xff; 16];
                }
                _ => {
                    key[..16].copy_from_slice(&xorshift_block(&mut st));
                    key[16..].copy_from_slice(&xorshift_block(&mut st));
                }
            }
            let k128 = AesKey128::new_software_only(key[..16].try_into().unwrap());
            let k192 = AesKey192::new_software_only(key[..24].try_into().unwrap());
            let k256 = AesKey256::new_software_only(&key);
            let all: [(&[[u8; 16]], [u8; 16], [u8; 16]); 3] = [
                (&k128.round_keys, k128.encrypt_block(&block), k128.decrypt_block(&block)),
                (&k192.round_keys, k192.encrypt_block(&block), k192.decrypt_block(&block)),
                (&k256.round_keys, k256.encrypt_block(&block), k256.decrypt_block(&block)),
            ];
            for (rk, enc, dec) in all {
                assert_eq!(enc, encrypt_table_ref(rk, &block), "enc nr={} round={round}", rk.len() - 1);
                assert_eq!(dec, decrypt_table_ref(rk, &block), "dec nr={} round={round}", rk.len() - 1);
                assert_eq!(encrypt_impl(rk, &dec), block);
                assert_eq!(decrypt_impl(rk, &enc), block);
            }
        }
    }

    /// AES 하드웨어가 있는 호스트에서 SW == HW (난수 키·블록, 세 키 길이, 암·복호).
    /// 하드웨어가 없으면 양쪽 다 SW 라 자명하게 통과한다.
    #[test]
    fn sw_matches_hw_random_blocks() {
        let mut st = 0xFEED_FACE_CAFE_BEEFu64;
        for _ in 0..3000 {
            let mut key = [0u8; 32];
            key[..16].copy_from_slice(&xorshift_block(&mut st));
            key[16..].copy_from_slice(&xorshift_block(&mut st));
            let block = xorshift_block(&mut st);
            let k16: &[u8; 16] = key[..16].try_into().unwrap();
            let k24: &[u8; 24] = key[..24].try_into().unwrap();
            let (hw, sw) = (AesKey128::new(k16), AesKey128::new_software_only(k16));
            assert_eq!(hw.encrypt_block(&block), sw.encrypt_block(&block));
            assert_eq!(hw.decrypt_block(&block), sw.decrypt_block(&block));
            let (hw, sw) = (AesKey192::new(k24), AesKey192::new_software_only(k24));
            assert_eq!(hw.encrypt_block(&block), sw.encrypt_block(&block));
            assert_eq!(hw.decrypt_block(&block), sw.decrypt_block(&block));
            let (hw, sw) = (AesKey256::new(&key), AesKey256::new_software_only(&key));
            assert_eq!(hw.encrypt_block(&block), sw.encrypt_block(&block));
            assert_eq!(hw.decrypt_block(&block), sw.decrypt_block(&block));
        }
    }

    /// 블록 처리량 측정 (SW 폴백 / HW). 수동 실행:
    /// `cargo test --release --lib bench_block_throughput -- --ignored --nocapture`
    #[test]
    #[ignore = "성능 측정용 — 수동 실행"]
    fn bench_block_throughput() {
        fn run(name: &str, n: u32, f: &dyn Fn(&[u8; 16]) -> [u8; 16]) {
            let mut best = f64::MAX;
            for _ in 0..5 {
                let mut b = [0x5au8; 16];
                let t = std::time::Instant::now();
                for _ in 0..n {
                    b = f(&b);
                }
                core::hint::black_box(&b);
                best = best.min(t.elapsed().as_nanos() as f64 / n as f64);
            }
            println!("{name:<16} {best:9.1} ns/block  {:8.2} MB/s", 16.0 * 1000.0 / best);
        }
        let sw128 = AesKey128::new_software_only(&[7u8; 16]);
        let sw192 = AesKey192::new_software_only(&[7u8; 24]);
        let sw256 = AesKey256::new_software_only(&[7u8; 32]);
        let hw128 = AesKey128::new(&[7u8; 16]);
        let hw256 = AesKey256::new(&[7u8; 32]);
        run("sw128 enc", 200_000, &|b| sw128.encrypt_block(b));
        run("sw128 dec", 200_000, &|b| sw128.decrypt_block(b));
        run("sw192 enc", 200_000, &|b| sw192.encrypt_block(b));
        run("sw192 dec", 200_000, &|b| sw192.decrypt_block(b));
        run("sw256 enc", 200_000, &|b| sw256.encrypt_block(b));
        run("sw256 dec", 200_000, &|b| sw256.decrypt_block(b));
        run("hw128 enc", 2_000_000, &|b| hw128.encrypt_block(b));
        run("hw128 dec", 2_000_000, &|b| hw128.decrypt_block(b));
        run("hw256 enc", 2_000_000, &|b| hw256.encrypt_block(b));
        run("hw256 dec", 2_000_000, &|b| hw256.decrypt_block(b));
    }

    // -------------------------------------------------------------------------
    // GHASH 동치성 — gf128_mul 을 u128 연산으로 바꾼 뒤에도 SP 800-38D §6.3 의
    // 비트 직렬 참조 구현(변경 전 구현 그대로)과 결과가 같은지 고정한다.
    // -------------------------------------------------------------------------

    /// SP 800-38D §6.3 Algorithm 1 의 바이트 배열 비트 직렬 구현 (참조용).
    fn gf128_mul_ref(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
        let mut z = [0u8; 16];
        let mut v = *y;
        for i in 0..128 {
            let x_bit = (x[i / 8] >> (7 - (i % 8))) & 1;
            let mask = 0u8.wrapping_sub(x_bit);
            for j in 0..16 {
                z[j] ^= v[j] & mask;
            }
            let v_lsb = v[15] & 1;
            for j in (1..16).rev() {
                v[j] = (v[j] >> 1) | ((v[j - 1] & 1) << 7);
            }
            v[0] >>= 1;
            v[0] ^= 0xe1 & 0u8.wrapping_sub(v_lsb);
        }
        z
    }

    fn xorshift_block(state: &mut u64) -> [u8; 16] {
        let mut out = [0u8; 16];
        for chunk in out.chunks_exact_mut(8) {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            chunk.copy_from_slice(&state.to_le_bytes());
        }
        out
    }

    #[test]
    fn gf128_mul_matches_bit_serial_reference() {
        let mut one = [0u8; 16];
        one[0] = 0x80; // GCM 표기의 곱셈 항등원 (x^0)
        let mut low = [0u8; 16];
        low[15] = 0x01; // x^127 — 환원 경로를 매 단계 타는 값
        let edges = [[0u8; 16], [0xffu8; 16], one, low];
        for a in &edges {
            for b in &edges {
                assert_eq!(gf128_mul(a, b), gf128_mul_ref(a, b));
            }
        }
        let h = [0x66u8; 16];
        assert_eq!(gf128_mul(&one, &h), h, "항등원");
        assert_eq!(gf128_mul(&h, &one), h, "항등원 (교환)");

        let mut st = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..4000 {
            let a = xorshift_block(&mut st);
            let b = xorshift_block(&mut st);
            assert_eq!(gf128_mul(&a, &b), gf128_mul_ref(&a, &b));
        }
    }

    #[test]
    fn ghash_matches_reference_chain() {
        let mut st = 0xD1B5_4A32_D192_ED03u64;
        for blocks in [0usize, 1, 2, 7, 64] {
            let h = xorshift_block(&mut st);
            let mut data = Vec::new();
            for _ in 0..blocks {
                data.extend_from_slice(&xorshift_block(&mut st));
            }
            let mut y = [0u8; 16];
            for chunk in data.chunks_exact(16) {
                for i in 0..16 {
                    y[i] ^= chunk[i];
                }
                y = gf128_mul_ref(&y, &h);
            }
            assert_eq!(ghash(&h, &data), y, "blocks={blocks}");
        }
    }

    // -------------------------------------------------------------------------
    // AES-R4-09: 증분 GHASH 가 이전의 "전체를 이어 붙인 뒤 한 번에" 계산과 같은지 고정.
    // 참조 = `build_ghash_input` + `ghash` (변경 전 구현 그대로, cfg(test) 로 보존).
    // -------------------------------------------------------------------------

    fn xorshift_bytes(state: &mut u64, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len + 16);
        while out.len() < len {
            out.extend_from_slice(&xorshift_block(state));
        }
        out.truncate(len);
        out
    }

    const GHASH_EQUIV_LENS: [usize; 17] =
        [0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 255, 256, 257];

    #[test]
    fn incremental_ghash_matches_concatenating_reference() {
        let mut st = 0x2026_1202_A5A5_5A5Au64;
        let mut check = |aad_len: usize, ct_len: usize, st: &mut u64| {
            let h = xorshift_block(st);
            let aad = xorshift_bytes(st, aad_len);
            let ct = xorshift_bytes(st, ct_len);
            let want = ghash(&h, &build_ghash_input(&aad, &ct));
            assert_eq!(ghash_aad_ct(&h, &aad, &ct), want, "aad={aad_len} ct={ct_len}");
        };
        for &a in &GHASH_EQUIV_LENS {
            for &c in &GHASH_EQUIV_LENS {
                check(a, c, &mut st);
            }
        }
        // 큰 크기 + 블록 경계 양쪽
        for &(a, c) in &[
            (0usize, 65_535usize), (65_537, 0), (4_095, 4_097), (4_096, 4_096),
            (13, 1 << 20), ((1 << 20) + 5, 77), (100_003, 200_001),
        ] {
            check(a, c, &mut st);
        }
        // 무작위 길이
        for _ in 0..300 {
            let r = u128::from_be_bytes(xorshift_block(&mut st));
            check((r % 700) as usize, ((r >> 64) % 700) as usize, &mut st);
        }
    }

    /// 변경 전 `compute_j0` 의 비-96bit 경로 (IV 를 힙에 복사·패딩 후 GHASH) — 참조용.
    fn compute_j0_concat_ref(h: &[u8; 16], iv: &[u8]) -> [u8; 16] {
        let iv_padded = iv.len().div_ceil(16) * 16;
        let mut buf = vec![0u8; iv_padded + 16];
        buf[..iv.len()].copy_from_slice(iv);
        buf[iv_padded + 8..].copy_from_slice(&((iv.len() as u64) * 8).to_be_bytes());
        ghash(h, &buf)
    }

    #[test]
    fn incremental_j0_matches_concatenating_reference() {
        let mut st = 0x0BAD_5EED_1234_5678u64;
        for iv_len in (1usize..=130).chain([255, 256, 257, 1024, 4099]) {
            if iv_len == 12 {
                continue; // 96-bit 지름길 — GHASH 를 쓰지 않음
            }
            let h = xorshift_block(&mut st);
            let iv = xorshift_bytes(&mut st, iv_len);
            assert_eq!(compute_j0(&h, &iv).unwrap(), compute_j0_concat_ref(&h, &iv), "iv_len={iv_len}");
        }
    }

    /// 변경 전 암호화 태그 계산 전체 (GCTR → 이어 붙인 GHASH → E(K,J0) XOR) — 참조용.
    fn gcm_tag_concat_ref(key: &AesKey256, ct: &[u8], aad: &[u8], iv: &[u8]) -> [u8; 16] {
        let h = key.encrypt_block(&[0u8; 16]);
        let j0 = if iv.len() == 12 {
            let mut j = [0u8; 16];
            j[..12].copy_from_slice(iv);
            j[15] = 1;
            j
        } else {
            compute_j0_concat_ref(&h, iv)
        };
        let s = ghash(&h, &build_ghash_input(aad, ct));
        let e = key.encrypt_block(&j0);
        let mut tag = [0u8; 16];
        for i in 0..16 {
            tag[i] = s[i] ^ e[i];
        }
        tag
    }

    #[test]
    fn gcm_tag_matches_concatenating_reference() {
        let mut st = 0x1357_9BDF_0246_8ACEu64;
        let lens = [0usize, 1, 15, 16, 17, 31, 32, 33, 64, 65, 1000, 4096, 65_537];
        for (n, &pt_len) in lens.iter().enumerate() {
            for &aad_len in &lens {
                let mut k = [0u8; 32];
                k.copy_from_slice(&xorshift_bytes(&mut st, 32));
                let key = AesKey256::new(&k);
                let iv_len = [12usize, 1, 8, 16, 17, 60][(n + aad_len) % 6];
                let iv = xorshift_bytes(&mut st, iv_len);
                let pt = xorshift_bytes(&mut st, pt_len);
                let aad = xorshift_bytes(&mut st, aad_len);
                let (ct, tag) = key.gcm_encrypt(&pt, &aad, &iv).unwrap();
                assert_eq!(tag, gcm_tag_concat_ref(&key, &ct, &aad, &iv),
                    "pt={pt_len} aad={aad_len} iv={iv_len}");
                assert_eq!(key.gcm_decrypt(&ct, &aad, &iv, &tag).unwrap(), pt);
                // 절단 태그도 같은 128-bit 값의 접두부
                let (ct2, t96) = key.gcm_encrypt_with_tag_len(&pt, &aad, &iv, 96).unwrap();
                assert_eq!(ct2, ct);
                assert_eq!(t96[..], tag[..12]);
            }
        }
    }

    use super::*;

    // FIPS-197 모든 예제의 공통 plaintext
    const FIPS_PLAINTEXT: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ];

    // --- AES-128: FIPS-197 Appendix C.1 ---
    const C1_KEY: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    ];
    const C1_CIPHERTEXT: [u8; 16] = [
        0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
        0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a,
    ];

    #[test]
    fn aes128_encrypt_fips197_c1() {
        let aes = AesKey128::new(&C1_KEY);
        assert_eq!(aes.encrypt_block(&FIPS_PLAINTEXT), C1_CIPHERTEXT);
    }

    #[test]
    fn aes128_decrypt_fips197_c1() {
        let aes = AesKey128::new(&C1_KEY);
        assert_eq!(aes.decrypt_block(&C1_CIPHERTEXT), FIPS_PLAINTEXT);
    }

    #[test]
    fn aes128_roundtrip() {
        let aes = AesKey128::new(&C1_KEY);
        let ct = aes.encrypt_block(&FIPS_PLAINTEXT);
        assert_eq!(aes.decrypt_block(&ct), FIPS_PLAINTEXT);
    }

    // --- AES-192: FIPS-197 Appendix C.2 ---
    const C2_KEY: [u8; 24] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    ];
    const C2_CIPHERTEXT: [u8; 16] = [
        0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0,
        0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d, 0x71, 0x91,
    ];

    #[test]
    fn aes192_encrypt_fips197_c2() {
        let aes = AesKey192::new(&C2_KEY);
        assert_eq!(aes.encrypt_block(&FIPS_PLAINTEXT), C2_CIPHERTEXT);
    }

    #[test]
    fn aes192_decrypt_fips197_c2() {
        let aes = AesKey192::new(&C2_KEY);
        assert_eq!(aes.decrypt_block(&C2_CIPHERTEXT), FIPS_PLAINTEXT);
    }

    #[test]
    fn aes192_roundtrip() {
        let aes = AesKey192::new(&C2_KEY);
        let ct = aes.encrypt_block(&FIPS_PLAINTEXT);
        assert_eq!(aes.decrypt_block(&ct), FIPS_PLAINTEXT);
    }

    // --- AES-256: FIPS-197 Appendix C.3 ---
    const C3_KEY: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    ];
    const C3_CIPHERTEXT: [u8; 16] = [
        0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
        0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89,
    ];

    #[test]
    fn aes256_encrypt_fips197_c3() {
        let aes = AesKey256::new(&C3_KEY);
        assert_eq!(aes.encrypt_block(&FIPS_PLAINTEXT), C3_CIPHERTEXT);
    }

    #[test]
    fn aes256_decrypt_fips197_c3() {
        let aes = AesKey256::new(&C3_KEY);
        assert_eq!(aes.decrypt_block(&C3_CIPHERTEXT), FIPS_PLAINTEXT);
    }

    #[test]
    fn aes256_roundtrip() {
        let aes = AesKey256::new(&C3_KEY);
        let ct = aes.encrypt_block(&FIPS_PLAINTEXT);
        assert_eq!(aes.decrypt_block(&ct), FIPS_PLAINTEXT);
    }

    // --- Phase 2: HW vs SW 동치 검증 ---

    #[test]
    fn aes128_hw_matches_sw_fips_c1() {
        // 현재 플랫폼에서 HW 경로와 SW 경로의 encrypt/decrypt 출력이 바이트 단위로 일치해야 함.
        // aarch64+aes / x86_64+aes 환경에서는 HW 경로가 실제 실행됨.
        // SW-only 환경에서는 둘 다 SW이므로 자명하게 통과.
        let hw = AesKey128::new(&C1_KEY);
        let sw = AesKey128::new_software_only(&C1_KEY);
        assert_eq!(
            hw.encrypt_block(&FIPS_PLAINTEXT),
            sw.encrypt_block(&FIPS_PLAINTEXT),
            "HW/SW encrypt가 달라짐 → KAT 회귀 가능성"
        );
        assert_eq!(
            hw.decrypt_block(&C1_CIPHERTEXT),
            sw.decrypt_block(&C1_CIPHERTEXT),
            "HW/SW decrypt가 달라짐"
        );
        // HW 경로가 FIPS 벡터를 그대로 만족해야 함
        assert_eq!(hw.encrypt_block(&FIPS_PLAINTEXT), C1_CIPHERTEXT);
    }

    #[test]
    fn aes192_hw_matches_sw_fips_c2() {
        let hw = AesKey192::new(&C2_KEY);
        let sw = AesKey192::new_software_only(&C2_KEY);
        assert_eq!(hw.encrypt_block(&FIPS_PLAINTEXT), sw.encrypt_block(&FIPS_PLAINTEXT));
        assert_eq!(hw.decrypt_block(&C2_CIPHERTEXT), sw.decrypt_block(&C2_CIPHERTEXT));
        assert_eq!(hw.encrypt_block(&FIPS_PLAINTEXT), C2_CIPHERTEXT);
    }

    #[test]
    fn aes256_hw_matches_sw_fips_c3() {
        let hw = AesKey256::new(&C3_KEY);
        let sw = AesKey256::new_software_only(&C3_KEY);
        assert_eq!(hw.encrypt_block(&FIPS_PLAINTEXT), sw.encrypt_block(&FIPS_PLAINTEXT));
        assert_eq!(hw.decrypt_block(&C3_CIPHERTEXT), sw.decrypt_block(&C3_CIPHERTEXT));
        assert_eq!(hw.encrypt_block(&FIPS_PLAINTEXT), C3_CIPHERTEXT);
    }

    #[test]
    fn aes256_hw_roundtrip_random_blocks() {
        // HW 경로로 여러 블록 encrypt→decrypt 왕복이 bit-perfect로 복원되는지.
        // 키 스케줄 버그나 dec_keys 계산 오류가 여기서 드러남.
        let aes = AesKey256::new(&C3_KEY);
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = (i as u8).wrapping_mul(37).wrapping_add(0x55);
        }
        let ct = aes.encrypt_block(&block);
        assert_eq!(aes.decrypt_block(&ct), block);
    }

    #[test]
    fn backend_exposed_via_is_hardware_accelerated() {
        // 런타임 감지된 backend 확인 (x86_64·aarch64 모두 CPUID 런타임 감지).
        let aes = AesKey128::new(&C1_KEY);
        #[cfg(target_arch = "aarch64")]
        {
            // 런타임에 aes 확장이 있으면 반드시 HW 경로 (SW S-box fallback 아님).
            if std::arch::is_aarch64_feature_detected!("aes") {
                assert!(aes.is_hardware_accelerated(), "aarch64 aes 런타임 감지 → HW 활성");
            }
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        assert!(!aes.is_hardware_accelerated(), "지원 플랫폼 아닌 경우 SW");
        // x86_64/aarch64 는 런타임 CPUID 결과에 따라 다름 — 어느 쪽이든 허용
        let _ = aes.is_hardware_accelerated();
    }

    // --- Phase 3: ECB 모드 — NIST SP 800-38A Appendix F.1 ---
    //
    // SP 800-38A F.1의 네 블록 공통 plaintext (모든 ECB/CBC/CFB/OFB/CTR 예제에서 공유).
    const SP38A_PT_4BLOCKS: [u8; 64] = [
        // Block1: 6bc1bee22e409f96e93d7e117393172a
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        // Block2: ae2d8a571e03ac9c9eb76fac45af8e51
        0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
        // Block3: 30c81c46a35ce411e5fbc1191a0a52ef
        0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
        // Block4: f69f2445df4f9b17ad2b417be66c3710
        0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
    ];

    // F.1.1 / F.1.2 ECB-AES128
    const SP38A_F1_AES128_KEY: [u8; 16] = [
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
    ];
    const SP38A_F1_AES128_CT: [u8; 64] = [
        // 3ad77bb40d7a3660a89ecaf32466ef97
        0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60, 0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66, 0xef, 0x97,
        // f5d3d58503b9699de785895a96fdbaaf
        0xf5, 0xd3, 0xd5, 0x85, 0x03, 0xb9, 0x69, 0x9d, 0xe7, 0x85, 0x89, 0x5a, 0x96, 0xfd, 0xba, 0xaf,
        // 43b1cd7f598ece23881b00e3ed030688
        0x43, 0xb1, 0xcd, 0x7f, 0x59, 0x8e, 0xce, 0x23, 0x88, 0x1b, 0x00, 0xe3, 0xed, 0x03, 0x06, 0x88,
        // 7b0c785e27e8ad3f8223207104725dd4
        0x7b, 0x0c, 0x78, 0x5e, 0x27, 0xe8, 0xad, 0x3f, 0x82, 0x23, 0x20, 0x71, 0x04, 0x72, 0x5d, 0xd4,
    ];

    // F.1.3 / F.1.4 ECB-AES192
    const SP38A_F1_AES192_KEY: [u8; 24] = [
        0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52, 0xc8, 0x10, 0xf3, 0x2b,
        0x80, 0x90, 0x79, 0xe5, 0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b,
    ];
    const SP38A_F1_AES192_CT: [u8; 64] = [
        // bd334f1d6e45f25ff712a214571fa5cc
        0xbd, 0x33, 0x4f, 0x1d, 0x6e, 0x45, 0xf2, 0x5f, 0xf7, 0x12, 0xa2, 0x14, 0x57, 0x1f, 0xa5, 0xcc,
        // 974104846d0ad3ad7734ecb3ecee4eef
        0x97, 0x41, 0x04, 0x84, 0x6d, 0x0a, 0xd3, 0xad, 0x77, 0x34, 0xec, 0xb3, 0xec, 0xee, 0x4e, 0xef,
        // ef7afd2270e2e60adce0ba2face6444e
        0xef, 0x7a, 0xfd, 0x22, 0x70, 0xe2, 0xe6, 0x0a, 0xdc, 0xe0, 0xba, 0x2f, 0xac, 0xe6, 0x44, 0x4e,
        // 9a4b41ba738d6c72fb16691603c18e0e
        0x9a, 0x4b, 0x41, 0xba, 0x73, 0x8d, 0x6c, 0x72, 0xfb, 0x16, 0x69, 0x16, 0x03, 0xc1, 0x8e, 0x0e,
    ];

    // F.1.5 / F.1.6 ECB-AES256
    const SP38A_F1_AES256_KEY: [u8; 32] = [
        0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
        0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4,
    ];
    const SP38A_F1_AES256_CT: [u8; 64] = [
        // f3eed1bdb5d2a03c064b5a7e3db181f8
        0xf3, 0xee, 0xd1, 0xbd, 0xb5, 0xd2, 0xa0, 0x3c, 0x06, 0x4b, 0x5a, 0x7e, 0x3d, 0xb1, 0x81, 0xf8,
        // 591ccb10d410ed26dc5ba74a31362870
        0x59, 0x1c, 0xcb, 0x10, 0xd4, 0x10, 0xed, 0x26, 0xdc, 0x5b, 0xa7, 0x4a, 0x31, 0x36, 0x28, 0x70,
        // b6ed21b99ca6f4f9f153e7b1beafed1d
        0xb6, 0xed, 0x21, 0xb9, 0x9c, 0xa6, 0xf4, 0xf9, 0xf1, 0x53, 0xe7, 0xb1, 0xbe, 0xaf, 0xed, 0x1d,
        // 23304b7a39f9f3ff067d8d8f9e24ecc7
        0x23, 0x30, 0x4b, 0x7a, 0x39, 0xf9, 0xf3, 0xff, 0x06, 0x7d, 0x8d, 0x8f, 0x9e, 0x24, 0xec, 0xc7,
    ];

    #[test]
    fn aes128_ecb_encrypt_sp800_38a_f1_1() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let ct = aes.encrypt_ecb(&SP38A_PT_4BLOCKS).expect("encrypt_ecb 성공해야 함");
        assert_eq!(&ct[..], &SP38A_F1_AES128_CT[..]);
    }

    #[test]
    fn aes128_ecb_decrypt_sp800_38a_f1_2() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let pt = aes.decrypt_ecb(&SP38A_F1_AES128_CT).expect("decrypt_ecb 성공해야 함");
        assert_eq!(&pt[..], &SP38A_PT_4BLOCKS[..]);
    }

    #[test]
    fn aes192_ecb_encrypt_sp800_38a_f1_3() {
        let aes = AesKey192::new(&SP38A_F1_AES192_KEY);
        let ct = aes.encrypt_ecb(&SP38A_PT_4BLOCKS).expect("encrypt_ecb 성공해야 함");
        assert_eq!(&ct[..], &SP38A_F1_AES192_CT[..]);
    }

    #[test]
    fn aes192_ecb_decrypt_sp800_38a_f1_4() {
        let aes = AesKey192::new(&SP38A_F1_AES192_KEY);
        let pt = aes.decrypt_ecb(&SP38A_F1_AES192_CT).expect("decrypt_ecb 성공해야 함");
        assert_eq!(&pt[..], &SP38A_PT_4BLOCKS[..]);
    }

    #[test]
    fn aes256_ecb_encrypt_sp800_38a_f1_5() {
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        let ct = aes.encrypt_ecb(&SP38A_PT_4BLOCKS).expect("encrypt_ecb 성공해야 함");
        assert_eq!(&ct[..], &SP38A_F1_AES256_CT[..]);
    }

    #[test]
    fn aes256_ecb_decrypt_sp800_38a_f1_6() {
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        let pt = aes.decrypt_ecb(&SP38A_F1_AES256_CT).expect("decrypt_ecb 성공해야 함");
        assert_eq!(&pt[..], &SP38A_PT_4BLOCKS[..]);
    }

    #[test]
    fn ecb_rejects_non_multiple_of_16() {
        // ECB는 패딩을 수행하지 않음. 길이 미배수는 명시적 에러.
        let aes = AesKey128::new(&C1_KEY);
        let data = [0u8; 17];
        assert!(aes.encrypt_ecb(&data).is_err(), "17바이트는 거부되어야");
        assert!(aes.decrypt_ecb(&data).is_err());
        let data15 = [0u8; 15];
        assert!(aes.encrypt_ecb(&data15).is_err());
    }

    #[test]
    fn ecb_empty_input_returns_empty() {
        // 0바이트는 16의 배수 → 0바이트 출력.
        let aes = AesKey128::new(&C1_KEY);
        assert_eq!(aes.encrypt_ecb(&[]).unwrap(), Vec::<u8>::new());
        assert_eq!(aes.decrypt_ecb(&[]).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn ecb_single_block_matches_encrypt_block() {
        // 1-블록 ECB = encrypt_block 한 번과 동일해야 함 (루프 경계 회귀 방지).
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        let block = &SP38A_PT_4BLOCKS[..16];
        let ecb_out = aes.encrypt_ecb(block).unwrap();
        let mut arr = [0u8; 16];
        arr.copy_from_slice(block);
        let block_out = aes.encrypt_block(&arr);
        assert_eq!(&ecb_out[..], &block_out[..]);
    }

    // --- Phase 5: CTR 모드 — NIST SP 800-38A Appendix F.5 ---
    //
    // F.5는 키와 평문은 F.1·F.2 등과 공유하나 Initial Counter 블록을
    // f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff로 고정. 카운터는 128비트 big-endian
    // 정수로 매 블록 +1 증가 (mod 2^128).

    const SP38A_F5_INIT_CTR: [u8; 16] = [
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
        0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
    ];

    // F.5.1 / F.5.2 CTR-AES128
    const SP38A_F5_AES128_CT: [u8; 64] = [
        // 874d6191b620e3261bef6864990db6ce
        0x87, 0x4d, 0x61, 0x91, 0xb6, 0x20, 0xe3, 0x26, 0x1b, 0xef, 0x68, 0x64, 0x99, 0x0d, 0xb6, 0xce,
        // 9806f66b7970fdff8617187bb9fffdff
        0x98, 0x06, 0xf6, 0x6b, 0x79, 0x70, 0xfd, 0xff, 0x86, 0x17, 0x18, 0x7b, 0xb9, 0xff, 0xfd, 0xff,
        // 5ae4df3edbd5d35e5b4f09020db03eab
        0x5a, 0xe4, 0xdf, 0x3e, 0xdb, 0xd5, 0xd3, 0x5e, 0x5b, 0x4f, 0x09, 0x02, 0x0d, 0xb0, 0x3e, 0xab,
        // 1e031dda2fbe03d1792170a0f3009cee
        0x1e, 0x03, 0x1d, 0xda, 0x2f, 0xbe, 0x03, 0xd1, 0x79, 0x21, 0x70, 0xa0, 0xf3, 0x00, 0x9c, 0xee,
    ];

    // F.5.3 / F.5.4 CTR-AES192
    const SP38A_F5_AES192_CT: [u8; 64] = [
        // 1abc932417521ca24f2b0459fe7e6e0b
        0x1a, 0xbc, 0x93, 0x24, 0x17, 0x52, 0x1c, 0xa2, 0x4f, 0x2b, 0x04, 0x59, 0xfe, 0x7e, 0x6e, 0x0b,
        // 090339ec0aa6faefd5ccc2c6f4ce8e94
        0x09, 0x03, 0x39, 0xec, 0x0a, 0xa6, 0xfa, 0xef, 0xd5, 0xcc, 0xc2, 0xc6, 0xf4, 0xce, 0x8e, 0x94,
        // 1e36b26bd1ebc670d1bd1d665620abf7
        0x1e, 0x36, 0xb2, 0x6b, 0xd1, 0xeb, 0xc6, 0x70, 0xd1, 0xbd, 0x1d, 0x66, 0x56, 0x20, 0xab, 0xf7,
        // 4f78a7f6d29809585a97daec58c6b050
        0x4f, 0x78, 0xa7, 0xf6, 0xd2, 0x98, 0x09, 0x58, 0x5a, 0x97, 0xda, 0xec, 0x58, 0xc6, 0xb0, 0x50,
    ];

    // F.5.5 / F.5.6 CTR-AES256
    const SP38A_F5_AES256_CT: [u8; 64] = [
        // 601ec313775789a5b7a7f504bbf3d228
        0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5, 0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3, 0xd2, 0x28,
        // f443e3ca4d62b59aca84e990cacaf5c5
        0xf4, 0x43, 0xe3, 0xca, 0x4d, 0x62, 0xb5, 0x9a, 0xca, 0x84, 0xe9, 0x90, 0xca, 0xca, 0xf5, 0xc5,
        // 2b0930daa23de94ce87017ba2d84988d
        0x2b, 0x09, 0x30, 0xda, 0xa2, 0x3d, 0xe9, 0x4c, 0xe8, 0x70, 0x17, 0xba, 0x2d, 0x84, 0x98, 0x8d,
        // dfc9c58db67aada613c2dd08457941a6
        0xdf, 0xc9, 0xc5, 0x8d, 0xb6, 0x7a, 0xad, 0xa6, 0x13, 0xc2, 0xdd, 0x08, 0x45, 0x79, 0x41, 0xa6,
    ];

    // SP 800-38A F.5는 F.1 등과 동일한 Plaintext (SP38A_PT_4BLOCKS) 사용.
    // 키도 동일 (SP38A_F1_AES128_KEY 등) — F.1과 공유되는 표준 공개 키 자료.

    #[test]
    fn aes128_ctr_encrypt_sp800_38a_f5_1() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let ct = aes.ctr_crypt(&SP38A_PT_4BLOCKS, &SP38A_F5_INIT_CTR);
        assert_eq!(&ct[..], &SP38A_F5_AES128_CT[..]);
    }

    #[test]
    fn aes128_ctr_decrypt_sp800_38a_f5_2() {
        // F.5.2: 같은 카운터·키로 ciphertext에 다시 적용하면 plaintext 복원 (CTR 대칭성).
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let pt = aes.ctr_crypt(&SP38A_F5_AES128_CT, &SP38A_F5_INIT_CTR);
        assert_eq!(&pt[..], &SP38A_PT_4BLOCKS[..]);
    }

    #[test]
    fn aes192_ctr_encrypt_sp800_38a_f5_3() {
        let aes = AesKey192::new(&SP38A_F1_AES192_KEY);
        let ct = aes.ctr_crypt(&SP38A_PT_4BLOCKS, &SP38A_F5_INIT_CTR);
        assert_eq!(&ct[..], &SP38A_F5_AES192_CT[..]);
    }

    #[test]
    fn aes192_ctr_decrypt_sp800_38a_f5_4() {
        let aes = AesKey192::new(&SP38A_F1_AES192_KEY);
        let pt = aes.ctr_crypt(&SP38A_F5_AES192_CT, &SP38A_F5_INIT_CTR);
        assert_eq!(&pt[..], &SP38A_PT_4BLOCKS[..]);
    }

    #[test]
    fn aes256_ctr_encrypt_sp800_38a_f5_5() {
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        let ct = aes.ctr_crypt(&SP38A_PT_4BLOCKS, &SP38A_F5_INIT_CTR);
        assert_eq!(&ct[..], &SP38A_F5_AES256_CT[..]);
    }

    #[test]
    fn aes256_ctr_decrypt_sp800_38a_f5_6() {
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        let pt = aes.ctr_crypt(&SP38A_F5_AES256_CT, &SP38A_F5_INIT_CTR);
        assert_eq!(&pt[..], &SP38A_PT_4BLOCKS[..]);
    }

    // --- CTR 에지케이스 ---

    #[test]
    fn ctr_empty_input_returns_empty() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        assert_eq!(aes.ctr_crypt(&[], &SP38A_F5_INIT_CTR), Vec::<u8>::new());
    }

    #[test]
    fn ctr_single_byte_matches_keystream_byte() {
        // 1바이트 입력은 첫 키스트림 블록의 첫 바이트와만 XOR.
        // F.5.1에서 첫 PT byte 0x6b → CT byte 0x87. 1바이트 호출도 같아야.
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let ct = aes.ctr_crypt(&SP38A_PT_4BLOCKS[..1], &SP38A_F5_INIT_CTR);
        assert_eq!(ct, vec![SP38A_F5_AES128_CT[0]]);
    }

    #[test]
    fn ctr_partial_block_matches_truncated_full() {
        // 17바이트 (1 블록 + 1 바이트) 입력 → F.5.1의 첫 17바이트와 일치해야.
        // 부분 블록 처리 회귀 방지 — 마지막 블록의 사용 안 한 키스트림 바이트가
        // 새어 나오면 안 됨, 사용한 바이트는 정확히 일치해야 함.
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let ct = aes.ctr_crypt(&SP38A_PT_4BLOCKS[..17], &SP38A_F5_INIT_CTR);
        assert_eq!(&ct[..], &SP38A_F5_AES128_CT[..17]);
    }

    #[test]
    fn ctr_15_bytes_within_first_block() {
        // 첫 블록 미만 (15B)도 F.5.1과 prefix 일치.
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let ct = aes.ctr_crypt(&SP38A_PT_4BLOCKS[..15], &SP38A_F5_INIT_CTR);
        assert_eq!(&ct[..], &SP38A_F5_AES128_CT[..15]);
    }

    #[test]
    fn ctr_encrypt_then_decrypt_roundtrip_arbitrary_lengths() {
        // CTR은 대칭 — 다양한 길이에서 ctr_crypt(ctr_crypt(x)) == x.
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        for &len in &[0usize, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 100] {
            let mut data = vec![0u8; len];
            for (i, b) in data.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(31).wrapping_add(7);
            }
            let ct = aes.ctr_crypt(&data, &SP38A_F5_INIT_CTR);
            assert_eq!(ct.len(), len, "출력 길이 = 입력 길이 (len={})", len);
            let pt = aes.ctr_crypt(&ct, &SP38A_F5_INIT_CTR);
            assert_eq!(pt, data, "왕복 실패 (len={})", len);
        }
    }

    #[test]
    fn ctr_different_counters_produce_different_keystream() {
        // 카운터만 바꾸면 같은 평문이 다른 암호문이 되어야 (키스트림 변경 확인).
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let mut ctr2 = SP38A_F5_INIT_CTR;
        ctr2[15] ^= 0x01; // 마지막 바이트 1 비트 토글
        let ct1 = aes.ctr_crypt(&SP38A_PT_4BLOCKS, &SP38A_F5_INIT_CTR);
        let ct2 = aes.ctr_crypt(&SP38A_PT_4BLOCKS, &ctr2);
        assert_ne!(ct1, ct2, "다른 카운터는 다른 출력을 만들어야");
    }

    #[test]
    fn ctr_counter_wraps_at_2_to_128() {
        // 카운터가 0xFF..FF에서 시작하면 두 번째 블록은 0x00..00 (mod 2^128 wrap).
        // 직접 키스트림 생성으로 확인 — 두 블록 처리 후 첫 블록은 AES_K(0xFF..FF),
        // 두 번째는 AES_K(0x00..00)와 XOR 결과여야.
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let max_ctr = [0xFFu8; 16];
        let zeros = [0u8; 32];
        let ks = aes.ctr_crypt(&zeros, &max_ctr);

        // 예상: ks[0..16] = AES_K(0xFF..FF), ks[16..32] = AES_K(0x00..00)
        let mut expected = [0u8; 32];
        let block_at_max = aes.encrypt_block(&max_ctr);
        let block_at_zero = aes.encrypt_block(&[0u8; 16]);
        expected[..16].copy_from_slice(&block_at_max);
        expected[16..].copy_from_slice(&block_at_zero);
        assert_eq!(&ks[..], &expected[..], "0xFF..FF → 0x00..00 wrap 실패");
    }

    #[test]
    fn ctr_counter_carries_through_bytes() {
        // 0x...00FF에서 시작 → 두 번째 블록은 0x...0100 (캐리 전파).
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        let mut start = [0u8; 16];
        start[14] = 0x00;
        start[15] = 0xff;
        let zeros = [0u8; 32];
        let ks = aes.ctr_crypt(&zeros, &start);

        let mut next = start;
        next[14] = 0x01;
        next[15] = 0x00;
        let block0 = aes.encrypt_block(&start);
        let block1 = aes.encrypt_block(&next);
        let mut expected = [0u8; 32];
        expected[..16].copy_from_slice(&block0);
        expected[16..].copy_from_slice(&block1);
        assert_eq!(&ks[..], &expected[..], "0x..00FF → 0x..0100 캐리 실패");
    }

    #[test]
    fn ctr_caller_counter_not_mutated() {
        // ctr_crypt 호출이 caller가 넘긴 init_counter를 변경하면 안 됨
        // (다음 메시지에 같은 카운터 재사용 → 키스트림 충돌 = 즉시 탈락 위험).
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let ctr_before = SP38A_F5_INIT_CTR;
        let mut ctr_arg = SP38A_F5_INIT_CTR;
        let _ = aes.ctr_crypt(&SP38A_PT_4BLOCKS, &ctr_arg);
        assert_eq!(ctr_arg, ctr_before, "init_counter는 호출 후에도 불변이어야");
        // 사용된 적 없게 보이게 명시적으로 한 번 더 참조
        ctr_arg[0] ^= 0;
    }

    // --- Phase 4: GCM 모드 — NIST SP 800-38D Appendix B (McGrew & Viega) ---

    // Test Case 1: AES-128, empty PT, empty AAD, IV=0^96
    #[test]
    fn aes128_gcm_test_case_1_all_empty() {
        let key = [0u8; 16];
        let iv = [0u8; 12];
        let aes = AesKey128::new(&key);
        let (ct, tag) = aes.gcm_encrypt(&[], &[], &iv).unwrap();
        assert_eq!(ct, Vec::<u8>::new());
        let expected_tag: [u8; 16] = [
            0x58, 0xe2, 0xfc, 0xce, 0xfa, 0x7e, 0x30, 0x61,
            0x36, 0x7f, 0x1d, 0x57, 0xa4, 0xe7, 0x45, 0x5a,
        ];
        assert_eq!(tag, expected_tag);
    }

    // Test Case 2: AES-128, 16B zero PT, empty AAD
    #[test]
    fn aes128_gcm_test_case_2_zero_block_pt() {
        let key = [0u8; 16];
        let iv = [0u8; 12];
        let pt = [0u8; 16];
        let aes = AesKey128::new(&key);
        let (ct, tag) = aes.gcm_encrypt(&pt, &[], &iv).unwrap();
        let expected_ct: [u8; 16] = [
            0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92,
            0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2, 0xfe, 0x78,
        ];
        let expected_tag: [u8; 16] = [
            0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd,
            0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57, 0xbd, 0xdf,
        ];
        assert_eq!(&ct[..], &expected_ct[..]);
        assert_eq!(tag, expected_tag);
    }

    // SP 800-38D Test Case 3·4 공통 키·IV·평문 자료
    const TC3_KEY_AES128: [u8; 16] = [
        0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
        0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
    ];
    const TC3_IV: [u8; 12] = [
        0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad,
        0xde, 0xca, 0xf8, 0x88,
    ];
    // 64-byte plaintext (TC3는 전부 사용, TC4는 앞 60바이트만 사용)
    const TC3_PT_64: [u8; 64] = [
        0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5,
        0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5, 0x26, 0x9a,
        0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda,
        0x2e, 0x4c, 0x30, 0x3d, 0x8a, 0x31, 0x8a, 0x72,
        0x1c, 0x3c, 0x0c, 0x95, 0x95, 0x68, 0x09, 0x53,
        0x2f, 0xcf, 0x0e, 0x24, 0x49, 0xa6, 0xb5, 0x25,
        0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57,
        0xba, 0x63, 0x7b, 0x39, 0x1a, 0xaf, 0xd2, 0x55,
    ];
    const TC4_AAD_20: [u8; 20] = [
        0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
        0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
        0xab, 0xad, 0xda, 0xd2,
    ];

    // Test Case 3: AES-128, 64B PT, empty AAD
    #[test]
    fn aes128_gcm_test_case_3_full_blocks() {
        let aes = AesKey128::new(&TC3_KEY_AES128);
        let (ct, tag) = aes.gcm_encrypt(&TC3_PT_64, &[], &TC3_IV).unwrap();
        let expected_ct: [u8; 64] = [
            0x42, 0x83, 0x1e, 0xc2, 0x21, 0x77, 0x74, 0x24,
            0x4b, 0x72, 0x21, 0xb7, 0x84, 0xd0, 0xd4, 0x9c,
            0xe3, 0xaa, 0x21, 0x2f, 0x2c, 0x02, 0xa4, 0xe0,
            0x35, 0xc1, 0x7e, 0x23, 0x29, 0xac, 0xa1, 0x2e,
            0x21, 0xd5, 0x14, 0xb2, 0x54, 0x66, 0x93, 0x1c,
            0x7d, 0x8f, 0x6a, 0x5a, 0xac, 0x84, 0xaa, 0x05,
            0x1b, 0xa3, 0x0b, 0x39, 0x6a, 0x0a, 0xac, 0x97,
            0x3d, 0x58, 0xe0, 0x91, 0x47, 0x3f, 0x59, 0x85,
        ];
        let expected_tag: [u8; 16] = [
            0x4d, 0x5c, 0x2a, 0xf3, 0x27, 0xcd, 0x64, 0xa6,
            0x2c, 0xf3, 0x5a, 0xbd, 0x2b, 0xa6, 0xfa, 0xb4,
        ];
        assert_eq!(&ct[..], &expected_ct[..]);
        assert_eq!(tag, expected_tag);
    }

    // Test Case 4: AES-128, 60B PT (3.75 blocks), 20B AAD (1.25 blocks) — partial blocks 양쪽
    #[test]
    fn aes128_gcm_test_case_4_partial_pt_partial_aad() {
        let aes = AesKey128::new(&TC3_KEY_AES128);
        let (ct, tag) = aes.gcm_encrypt(&TC3_PT_64[..60], &TC4_AAD_20, &TC3_IV).unwrap();
        let expected_ct: [u8; 60] = [
            0x42, 0x83, 0x1e, 0xc2, 0x21, 0x77, 0x74, 0x24,
            0x4b, 0x72, 0x21, 0xb7, 0x84, 0xd0, 0xd4, 0x9c,
            0xe3, 0xaa, 0x21, 0x2f, 0x2c, 0x02, 0xa4, 0xe0,
            0x35, 0xc1, 0x7e, 0x23, 0x29, 0xac, 0xa1, 0x2e,
            0x21, 0xd5, 0x14, 0xb2, 0x54, 0x66, 0x93, 0x1c,
            0x7d, 0x8f, 0x6a, 0x5a, 0xac, 0x84, 0xaa, 0x05,
            0x1b, 0xa3, 0x0b, 0x39, 0x6a, 0x0a, 0xac, 0x97,
            0x3d, 0x58, 0xe0, 0x91,
        ];
        let expected_tag: [u8; 16] = [
            0x5b, 0xc9, 0x4f, 0xbc, 0x32, 0x21, 0xa5, 0xdb,
            0x94, 0xfa, 0xe9, 0x5a, 0xe7, 0x12, 0x1a, 0x47,
        ];
        assert_eq!(&ct[..], &expected_ct[..]);
        assert_eq!(tag, expected_tag);
    }

    // Test Case 7: AES-192, all zero, empty PT, empty AAD
    #[test]
    fn aes192_gcm_test_case_7_all_empty() {
        let key = [0u8; 24];
        let iv = [0u8; 12];
        let aes = AesKey192::new(&key);
        let (ct, tag) = aes.gcm_encrypt(&[], &[], &iv).unwrap();
        assert_eq!(ct, Vec::<u8>::new());
        let expected_tag: [u8; 16] = [
            0xcd, 0x33, 0xb2, 0x8a, 0xc7, 0x73, 0xf7, 0x4b,
            0xa0, 0x0e, 0xd1, 0xf3, 0x12, 0x57, 0x24, 0x35,
        ];
        assert_eq!(tag, expected_tag);
    }

    // Test Case 13: AES-256, all zero, empty PT, empty AAD
    #[test]
    fn aes256_gcm_test_case_13_all_empty() {
        let key = [0u8; 32];
        let iv = [0u8; 12];
        let aes = AesKey256::new(&key);
        let (ct, tag) = aes.gcm_encrypt(&[], &[], &iv).unwrap();
        assert_eq!(ct, Vec::<u8>::new());
        let expected_tag: [u8; 16] = [
            0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9,
            0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb, 0x73, 0x8b,
        ];
        assert_eq!(tag, expected_tag);
    }

    // Test Case 14: AES-256, 16B zero PT, empty AAD
    #[test]
    fn aes256_gcm_test_case_14_zero_block_pt() {
        let key = [0u8; 32];
        let iv = [0u8; 12];
        let pt = [0u8; 16];
        let aes = AesKey256::new(&key);
        let (ct, tag) = aes.gcm_encrypt(&pt, &[], &iv).unwrap();
        let expected_ct: [u8; 16] = [
            0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e,
            0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18,
        ];
        let expected_tag: [u8; 16] = [
            0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0,
            0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19,
        ];
        assert_eq!(&ct[..], &expected_ct[..]);
        assert_eq!(tag, expected_tag);
    }

    // Test Case 16: AES-256, 60B PT, 20B AAD — partial blocks
    #[test]
    fn aes256_gcm_test_case_16_partial_pt_partial_aad() {
        let key: [u8; 32] = [
            0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
            0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
            0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
            0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
        ];
        let aes = AesKey256::new(&key);
        let (ct, tag) = aes.gcm_encrypt(&TC3_PT_64[..60], &TC4_AAD_20, &TC3_IV).unwrap();
        let expected_ct: [u8; 60] = [
            0x52, 0x2d, 0xc1, 0xf0, 0x99, 0x56, 0x7d, 0x07,
            0xf4, 0x7f, 0x37, 0xa3, 0x2a, 0x84, 0x42, 0x7d,
            0x64, 0x3a, 0x8c, 0xdc, 0xbf, 0xe5, 0xc0, 0xc9,
            0x75, 0x98, 0xa2, 0xbd, 0x25, 0x55, 0xd1, 0xaa,
            0x8c, 0xb0, 0x8e, 0x48, 0x59, 0x0d, 0xbb, 0x3d,
            0xa7, 0xb0, 0x8b, 0x10, 0x56, 0x82, 0x88, 0x38,
            0xc5, 0xf6, 0x1e, 0x63, 0x93, 0xba, 0x7a, 0x0a,
            0xbc, 0xc9, 0xf6, 0x62,
        ];
        let expected_tag: [u8; 16] = [
            0x76, 0xfc, 0x6e, 0xce, 0x0f, 0x4e, 0x17, 0x68,
            0xcd, 0xdf, 0x88, 0x53, 0xbb, 0x2d, 0x55, 0x1b,
        ];
        assert_eq!(&ct[..], &expected_ct[..]);
        assert_eq!(tag, expected_tag);
    }

    // --- GCM decrypt 라운드트립 + 인증 검증 ---

    #[test]
    fn aes128_gcm_decrypt_roundtrip_tc3() {
        let aes = AesKey128::new(&TC3_KEY_AES128);
        let (ct, tag) = aes.gcm_encrypt(&TC3_PT_64, &[], &TC3_IV).unwrap();
        let decrypted = aes.gcm_decrypt(&ct, &[], &TC3_IV, &tag).unwrap();
        assert_eq!(&decrypted[..], &TC3_PT_64[..]);
    }

    #[test]
    fn aes128_gcm_decrypt_roundtrip_tc4_with_aad() {
        let aes = AesKey128::new(&TC3_KEY_AES128);
        let (ct, tag) = aes.gcm_encrypt(&TC3_PT_64[..60], &TC4_AAD_20, &TC3_IV).unwrap();
        let decrypted = aes.gcm_decrypt(&ct, &TC4_AAD_20, &TC3_IV, &tag).unwrap();
        assert_eq!(&decrypted[..], &TC3_PT_64[..60]);
    }

    #[test]
    fn aes256_gcm_decrypt_roundtrip_tc16() {
        let key: [u8; 32] = [
            0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
            0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
            0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
            0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
        ];
        let aes = AesKey256::new(&key);
        let (ct, tag) = aes.gcm_encrypt(&TC3_PT_64[..60], &TC4_AAD_20, &TC3_IV).unwrap();
        let decrypted = aes.gcm_decrypt(&ct, &TC4_AAD_20, &TC3_IV, &tag).unwrap();
        assert_eq!(&decrypted[..], &TC3_PT_64[..60]);
    }

    #[test]
    fn gcm_decrypt_rejects_tampered_tag() {
        // 인증 실패 시 평문 반환 금지 + 명시적 Err.
        let aes = AesKey128::new(&TC3_KEY_AES128);
        let (ct, mut tag) = aes.gcm_encrypt(&TC3_PT_64, &[], &TC3_IV).unwrap();
        tag[0] ^= 0x01; // 1비트 토글
        let result = aes.gcm_decrypt(&ct, &[], &TC3_IV, &tag);
        assert!(result.is_err(), "변조된 태그는 거부되어야");
    }

    #[test]
    fn gcm_decrypt_rejects_tampered_ciphertext() {
        let aes = AesKey128::new(&TC3_KEY_AES128);
        let (mut ct, tag) = aes.gcm_encrypt(&TC3_PT_64, &[], &TC3_IV).unwrap();
        ct[0] ^= 0x01;
        let result = aes.gcm_decrypt(&ct, &[], &TC3_IV, &tag);
        assert!(result.is_err(), "변조된 암호문은 거부되어야");
    }

    #[test]
    fn gcm_decrypt_rejects_tampered_aad() {
        let aes = AesKey128::new(&TC3_KEY_AES128);
        let (ct, tag) = aes.gcm_encrypt(&TC3_PT_64[..60], &TC4_AAD_20, &TC3_IV).unwrap();
        let mut bad_aad = TC4_AAD_20;
        bad_aad[0] ^= 0x01;
        let result = aes.gcm_decrypt(&ct, &bad_aad, &TC3_IV, &tag);
        assert!(result.is_err(), "변조된 AAD는 거부되어야");
    }

    #[test]
    fn gcm_decrypt_rejects_wrong_iv() {
        let aes = AesKey128::new(&TC3_KEY_AES128);
        let (ct, tag) = aes.gcm_encrypt(&TC3_PT_64, &[], &TC3_IV).unwrap();
        let mut bad_iv = TC3_IV;
        bad_iv[0] ^= 0x01;
        let result = aes.gcm_decrypt(&ct, &[], &bad_iv, &tag);
        assert!(result.is_err(), "다른 IV는 거부되어야");
    }

    #[test]
    fn gcm_rejects_empty_iv() {
        // SP 800-38D §5.2.1.1: IV bit length ∈ [1, 2^64 - 1]. 빈 IV는 금지.
        let aes = AesKey128::new(&TC3_KEY_AES128);
        assert!(aes.gcm_encrypt(&[], &[], &[]).is_err());
        let tag = [0u8; 16];
        assert!(aes.gcm_decrypt(&[], &[], &[], &tag).is_err());
    }

    // --- SP 800-38D Appendix B 비-96 IV 벡터 (GHASH 기반 J0 경로) ---

    // TC 3·4 공통 평문 자료 + TC 5용 AAD (20바이트)는 위에서 정의됨 (TC3_PT_64, TC4_AAD_20).

    // Test Case 5: AES-128, 64-bit IV (비-96 → GHASH(IV) 기반 J0)
    #[test]
    fn aes128_gcm_test_case_5_iv_64bit() {
        let iv: [u8; 8] = [0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad];
        let aes = AesKey128::new(&TC3_KEY_AES128);
        let (ct, tag) = aes.gcm_encrypt(&TC3_PT_64[..60], &TC4_AAD_20, &iv).unwrap();
        let expected_ct: [u8; 60] = [
            0x61, 0x35, 0x3b, 0x4c, 0x28, 0x06, 0x93, 0x4a,
            0x77, 0x7f, 0xf5, 0x1f, 0xa2, 0x2a, 0x47, 0x55,
            0x69, 0x9b, 0x2a, 0x71, 0x4f, 0xcd, 0xc6, 0xf8,
            0x37, 0x66, 0xe5, 0xf9, 0x7b, 0x6c, 0x74, 0x23,
            0x73, 0x80, 0x69, 0x00, 0xe4, 0x9f, 0x24, 0xb2,
            0x2b, 0x09, 0x75, 0x44, 0xd4, 0x89, 0x6b, 0x42,
            0x49, 0x89, 0xb5, 0xe1, 0xeb, 0xac, 0x0f, 0x07,
            0xc2, 0x3f, 0x45, 0x98,
        ];
        let expected_tag: [u8; 16] = [
            0x36, 0x12, 0xd2, 0xe7, 0x9e, 0x3b, 0x07, 0x85,
            0x56, 0x1b, 0xe1, 0x4a, 0xac, 0xa2, 0xfc, 0xcb,
        ];
        assert_eq!(&ct[..], &expected_ct[..]);
        assert_eq!(tag, expected_tag);
        // 라운드트립
        let decrypted = aes.gcm_decrypt(&ct, &TC4_AAD_20, &iv, &tag).unwrap();
        assert_eq!(&decrypted[..], &TC3_PT_64[..60]);
    }

    // Test Case 6: AES-128, 480-bit IV (비-96, 여러 블록 길이).
    // 공식 기대값 = SP 800-38D Appendix B / McGrew-Viega 테이블 1 (TC6).
    #[test]
    fn aes128_gcm_test_case_6_iv_480bit() {
        let iv: [u8; 60] = [
            0x93, 0x13, 0x22, 0x5d, 0xf8, 0x84, 0x06, 0xe5,
            0x55, 0x90, 0x9c, 0x5a, 0xff, 0x52, 0x69, 0xaa,
            0x6a, 0x7a, 0x95, 0x38, 0x53, 0x4f, 0x7d, 0xa1,
            0xe4, 0xc3, 0x03, 0xd2, 0xa3, 0x18, 0xa7, 0x28,
            0xc3, 0xc0, 0xc9, 0x51, 0x56, 0x80, 0x95, 0x39,
            0xfc, 0xf0, 0xe2, 0x42, 0x9a, 0x6b, 0x52, 0x54,
            0x16, 0xae, 0xdb, 0xf5, 0xa0, 0xde, 0x6a, 0x57,
            0xa6, 0x37, 0xb3, 0x9b,
        ];
        let aes = AesKey128::new(&TC3_KEY_AES128);
        let (ct, tag) = aes.gcm_encrypt(&TC3_PT_64[..60], &TC4_AAD_20, &iv).unwrap();
        let expected_ct: [u8; 60] = [
            0x8c, 0xe2, 0x49, 0x98, 0x62, 0x56, 0x15, 0xb6,
            0x03, 0xa0, 0x33, 0xac, 0xa1, 0x3f, 0xb8, 0x94,
            0xbe, 0x91, 0x12, 0xa5, 0xc3, 0xa2, 0x11, 0xa8,
            0xba, 0x26, 0x2a, 0x3c, 0xca, 0x7e, 0x2c, 0xa7,
            0x01, 0xe4, 0xa9, 0xa4, 0xfb, 0xa4, 0x3c, 0x90,
            0xcc, 0xdc, 0xb2, 0x81, 0xd4, 0x8c, 0x7c, 0x6f,
            0xd6, 0x28, 0x75, 0xd2, 0xac, 0xa4, 0x17, 0x03,
            0x4c, 0x34, 0xae, 0xe5,
        ];
        let expected_tag: [u8; 16] = [
            0x61, 0x9c, 0xc5, 0xae, 0xff, 0xfe, 0x0b, 0xfa,
            0x46, 0x2a, 0xf4, 0x3c, 0x16, 0x99, 0xd0, 0x50,
        ];
        assert_eq!(&ct[..], &expected_ct[..]);
        assert_eq!(tag, expected_tag);
        let decrypted = aes.gcm_decrypt(&ct, &TC4_AAD_20, &iv, &tag).unwrap();
        assert_eq!(&decrypted[..], &TC3_PT_64[..60]);
    }

    // Test Case 17: AES-256, 64-bit IV
    #[test]
    fn aes256_gcm_test_case_17_iv_64bit() {
        let key: [u8; 32] = [
            0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
            0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
            0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
            0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
        ];
        let iv: [u8; 8] = [0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad];
        let aes = AesKey256::new(&key);
        let (ct, tag) = aes.gcm_encrypt(&TC3_PT_64[..60], &TC4_AAD_20, &iv).unwrap();
        let expected_ct: [u8; 60] = [
            0xc3, 0x76, 0x2d, 0xf1, 0xca, 0x78, 0x7d, 0x32,
            0xae, 0x47, 0xc1, 0x3b, 0xf1, 0x98, 0x44, 0xcb,
            0xaf, 0x1a, 0xe1, 0x4d, 0x0b, 0x97, 0x6a, 0xfa,
            0xc5, 0x2f, 0xf7, 0xd7, 0x9b, 0xba, 0x9d, 0xe0,
            0xfe, 0xb5, 0x82, 0xd3, 0x39, 0x34, 0xa4, 0xf0,
            0x95, 0x4c, 0xc2, 0x36, 0x3b, 0xc7, 0x3f, 0x78,
            0x62, 0xac, 0x43, 0x0e, 0x64, 0xab, 0xe4, 0x99,
            0xf4, 0x7c, 0x9b, 0x1f,
        ];
        let expected_tag: [u8; 16] = [
            0x3a, 0x33, 0x7d, 0xbf, 0x46, 0xa7, 0x92, 0xc4,
            0x5e, 0x45, 0x49, 0x13, 0xfe, 0x2e, 0xa8, 0xf2,
        ];
        assert_eq!(&ct[..], &expected_ct[..]);
        assert_eq!(tag, expected_tag);
        let decrypted = aes.gcm_decrypt(&ct, &TC4_AAD_20, &iv, &tag).unwrap();
        assert_eq!(&decrypted[..], &TC3_PT_64[..60]);
    }

    // --- 태그 길이 파라미터 (SP 800-38D §5.2.1.2: t ∈ {32,64,96,104,112,120,128}) ---

    #[test]
    fn gcm_encrypt_tag_truncation_matches_prefix_of_128() {
        // TC 3의 기대 128-bit 태그 4d5c2af327cd64a62cf35abd2ba6fab4.
        // 112/120-bit 태그는 해당 태그의 앞 N 바이트와 일치해야 함.
        let aes = AesKey128::new(&TC3_KEY_AES128);
        for tag_bits in [96usize, 104, 112, 120, 128] {
            let (_ct, tag) = aes
                .gcm_encrypt_with_tag_len(&TC3_PT_64, &[], &TC3_IV, tag_bits)
                .unwrap();
            assert_eq!(tag.len() * 8, tag_bits);
            let full_expected: [u8; 16] = [
                0x4d, 0x5c, 0x2a, 0xf3, 0x27, 0xcd, 0x64, 0xa6,
                0x2c, 0xf3, 0x5a, 0xbd, 0x2b, 0xa6, 0xfa, 0xb4,
            ];
            assert_eq!(&tag[..], &full_expected[..tag_bits / 8]);
        }
    }

    #[test]
    fn gcm_tag_truncation_roundtrip_all_standard_lengths() {
        let aes = AesKey128::new(&TC3_KEY_AES128);
        for tag_bits in [32usize, 64, 96, 104, 112, 120, 128] {
            let (ct, tag) = aes
                .gcm_encrypt_with_tag_len(&TC3_PT_64[..60], &TC4_AAD_20, &TC3_IV, tag_bits)
                .unwrap();
            let pt = aes
                .gcm_decrypt_with_tag_len(&ct, &TC4_AAD_20, &TC3_IV, &tag)
                .unwrap();
            assert_eq!(&pt[..], &TC3_PT_64[..60]);
        }
    }

    #[test]
    fn gcm_decrypt_short_tag_mismatch_rejected() {
        let aes = AesKey128::new(&TC3_KEY_AES128);
        let (ct, mut tag) = aes
            .gcm_encrypt_with_tag_len(&TC3_PT_64, &[], &TC3_IV, 96)
            .unwrap();
        tag[0] ^= 0x01;
        assert!(aes
            .gcm_decrypt_with_tag_len(&ct, &[], &TC3_IV, &tag)
            .is_err());
    }

    #[test]
    fn gcm_rejects_invalid_tag_lengths() {
        let aes = AesKey128::new(&TC3_KEY_AES128);
        // SP 800-38D 5.2.1.2 허용 집합 바깥
        for bad in [0usize, 8, 16, 24, 48, 72, 80, 88, 136, 256] {
            assert!(
                aes.gcm_encrypt_with_tag_len(&[], &[], &TC3_IV, bad).is_err(),
                "태그 {} bit는 거부되어야",
                bad
            );
        }
        // 디크립트도 동일 검증 (길이로 추론)
        let bad_tag_17 = [0u8; 17];
        assert!(aes
            .gcm_decrypt_with_tag_len(&[], &[], &TC3_IV, &bad_tag_17)
            .is_err());
    }

    #[test]
    fn gcm_empty_pt_with_aad_only() {
        // PT 비어있고 AAD만 있는 경우 — MAC-only 시나리오
        let aes = AesKey128::new(&TC3_KEY_AES128);
        let aad = b"associated data with no encryption";
        let (ct, tag) = aes.gcm_encrypt(&[], aad, &TC3_IV).unwrap();
        assert_eq!(ct, Vec::<u8>::new());
        // 라운드트립 검증
        let pt = aes.gcm_decrypt(&ct, aad, &TC3_IV, &tag).unwrap();
        assert_eq!(pt, Vec::<u8>::new());
    }

    #[test]
    fn gcm_long_input_roundtrip() {
        // 긴 입력 (수백 바이트) 처리 안정성
        let aes = AesKey256::new(&[0x42u8; 32]);
        let iv = [0x55u8; 12];
        let mut pt = vec![0u8; 1000];
        for (i, b) in pt.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13);
        }
        let aad = vec![0xAAu8; 333];
        let (ct, tag) = aes.gcm_encrypt(&pt, &aad, &iv).unwrap();
        assert_eq!(ct.len(), pt.len());
        let decrypted = aes.gcm_decrypt(&ct, &aad, &iv, &tag).unwrap();
        assert_eq!(decrypted, pt);
    }

    // --- Phase 6: CBC 모드 — NIST SP 800-38A Appendix F.2 ---
    //
    // F.2의 IV는 모든 키 길이에서 공유 (000102...0f). 키는 F.1과 동일.
    const SP38A_F2_IV: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    ];

    // F.2.1 / F.2.2 CBC-AES128
    const SP38A_F2_AES128_CT: [u8; 64] = [
        // 7649abac8119b246cee98e9b12e9197d
        0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46, 0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d,
        // 5086cb9b507219ee95db113a917678b2
        0x50, 0x86, 0xcb, 0x9b, 0x50, 0x72, 0x19, 0xee, 0x95, 0xdb, 0x11, 0x3a, 0x91, 0x76, 0x78, 0xb2,
        // 73bed6b8e3c1743b7116e69e22229516
        0x73, 0xbe, 0xd6, 0xb8, 0xe3, 0xc1, 0x74, 0x3b, 0x71, 0x16, 0xe6, 0x9e, 0x22, 0x22, 0x95, 0x16,
        // 3ff1caa1681fac09120eca307586e1a7
        0x3f, 0xf1, 0xca, 0xa1, 0x68, 0x1f, 0xac, 0x09, 0x12, 0x0e, 0xca, 0x30, 0x75, 0x86, 0xe1, 0xa7,
    ];

    // F.2.3 / F.2.4 CBC-AES192
    const SP38A_F2_AES192_CT: [u8; 64] = [
        // 4f021db243bc633d7178183a9fa071e8
        0x4f, 0x02, 0x1d, 0xb2, 0x43, 0xbc, 0x63, 0x3d, 0x71, 0x78, 0x18, 0x3a, 0x9f, 0xa0, 0x71, 0xe8,
        // b4d9ada9ad7dedf4e5e738763f69145a
        0xb4, 0xd9, 0xad, 0xa9, 0xad, 0x7d, 0xed, 0xf4, 0xe5, 0xe7, 0x38, 0x76, 0x3f, 0x69, 0x14, 0x5a,
        // 571b242012fb7ae07fa9baac3df102e0
        0x57, 0x1b, 0x24, 0x20, 0x12, 0xfb, 0x7a, 0xe0, 0x7f, 0xa9, 0xba, 0xac, 0x3d, 0xf1, 0x02, 0xe0,
        // 08b0e27988598881d920a9e64f5615cd
        0x08, 0xb0, 0xe2, 0x79, 0x88, 0x59, 0x88, 0x81, 0xd9, 0x20, 0xa9, 0xe6, 0x4f, 0x56, 0x15, 0xcd,
    ];

    // F.2.5 / F.2.6 CBC-AES256
    const SP38A_F2_AES256_CT: [u8; 64] = [
        // f58c4c04d6e5f1ba779eabfb5f7bfbd6
        0xf5, 0x8c, 0x4c, 0x04, 0xd6, 0xe5, 0xf1, 0xba, 0x77, 0x9e, 0xab, 0xfb, 0x5f, 0x7b, 0xfb, 0xd6,
        // 9cfc4e967edb808d679f777bc6702c7d
        0x9c, 0xfc, 0x4e, 0x96, 0x7e, 0xdb, 0x80, 0x8d, 0x67, 0x9f, 0x77, 0x7b, 0xc6, 0x70, 0x2c, 0x7d,
        // 39f23369a9d9bacfa530e26304231461
        0x39, 0xf2, 0x33, 0x69, 0xa9, 0xd9, 0xba, 0xcf, 0xa5, 0x30, 0xe2, 0x63, 0x04, 0x23, 0x14, 0x61,
        // b2eb05e2c39be9fcda6c19078c6a9d1b
        0xb2, 0xeb, 0x05, 0xe2, 0xc3, 0x9b, 0xe9, 0xfc, 0xda, 0x6c, 0x19, 0x07, 0x8c, 0x6a, 0x9d, 0x1b,
    ];

    // --- F.2.1 ~ F.2.6 KAT (nopad: 정확히 4-block 입력) ---

    #[test]
    fn cbc_aes128_encrypt_sp38a_f2_1() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let ct = aes
            .cbc_encrypt_nopad(&SP38A_PT_4BLOCKS, &SP38A_F2_IV)
            .expect("cbc_encrypt_nopad 성공해야 함");
        assert_eq!(&ct[..], &SP38A_F2_AES128_CT[..]);
    }

    #[test]
    fn cbc_aes128_decrypt_sp38a_f2_2() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let pt = aes
            .cbc_decrypt_nopad(&SP38A_F2_AES128_CT, &SP38A_F2_IV)
            .expect("cbc_decrypt_nopad 성공해야 함");
        assert_eq!(&pt[..], &SP38A_PT_4BLOCKS[..]);
    }

    #[test]
    fn cbc_aes192_encrypt_sp38a_f2_3() {
        let aes = AesKey192::new(&SP38A_F1_AES192_KEY);
        let ct = aes
            .cbc_encrypt_nopad(&SP38A_PT_4BLOCKS, &SP38A_F2_IV)
            .expect("cbc_encrypt_nopad 성공해야 함");
        assert_eq!(&ct[..], &SP38A_F2_AES192_CT[..]);
    }

    #[test]
    fn cbc_aes192_decrypt_sp38a_f2_4() {
        let aes = AesKey192::new(&SP38A_F1_AES192_KEY);
        let pt = aes
            .cbc_decrypt_nopad(&SP38A_F2_AES192_CT, &SP38A_F2_IV)
            .expect("cbc_decrypt_nopad 성공해야 함");
        assert_eq!(&pt[..], &SP38A_PT_4BLOCKS[..]);
    }

    #[test]
    fn cbc_aes256_encrypt_sp38a_f2_5() {
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        let ct = aes
            .cbc_encrypt_nopad(&SP38A_PT_4BLOCKS, &SP38A_F2_IV)
            .expect("cbc_encrypt_nopad 성공해야 함");
        assert_eq!(&ct[..], &SP38A_F2_AES256_CT[..]);
    }

    #[test]
    fn cbc_aes256_decrypt_sp38a_f2_6() {
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        let pt = aes
            .cbc_decrypt_nopad(&SP38A_F2_AES256_CT, &SP38A_F2_IV)
            .expect("cbc_decrypt_nopad 성공해야 함");
        assert_eq!(&pt[..], &SP38A_PT_4BLOCKS[..]);
    }

    // --- 에지케이스 ---

    #[test]
    fn cbc_nopad_rejects_non_block_input() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        // encrypt: 17바이트 입력 (블록 배수 아님)
        let bad_input = vec![0u8; 17];
        assert!(aes.cbc_encrypt_nopad(&bad_input, &SP38A_F2_IV).is_err());
        // decrypt: 동일
        assert!(aes.cbc_decrypt_nopad(&bad_input, &SP38A_F2_IV).is_err());
    }

    #[test]
    fn cbc_nopad_empty_input_is_empty() {
        // 빈 입력은 0바이트 출력을 정상 반환 (블록 배수 0)
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let ct = aes.cbc_encrypt_nopad(&[], &SP38A_F2_IV).unwrap();
        assert_eq!(ct, Vec::<u8>::new());
        let pt = aes.cbc_decrypt_nopad(&[], &SP38A_F2_IV).unwrap();
        assert_eq!(pt, Vec::<u8>::new());
    }

    #[test]
    fn cbc_caller_iv_unchanged() {
        // cbc_*_nopad는 caller가 넘긴 iv를 변경하지 말아야 함.
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let iv = SP38A_F2_IV;
        let _ = aes.cbc_encrypt_nopad(&SP38A_PT_4BLOCKS, &iv).unwrap();
        assert_eq!(iv, SP38A_F2_IV, "encrypt 후 iv 변경됨");
        let _ = aes.cbc_decrypt_nopad(&SP38A_F2_AES128_CT, &iv).unwrap();
        assert_eq!(iv, SP38A_F2_IV, "decrypt 후 iv 변경됨");
    }

    #[test]
    fn cbc_iv_changes_first_block_only_propagates() {
        // 동일 키·평문에서 IV만 1비트 다르면 첫 블록만 다르고 다음 블록은 체이닝으로 모두 다름.
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let iv1 = SP38A_F2_IV;
        let mut iv2 = SP38A_F2_IV;
        iv2[0] ^= 0x01;
        let ct1 = aes.cbc_encrypt_nopad(&SP38A_PT_4BLOCKS, &iv1).unwrap();
        let ct2 = aes.cbc_encrypt_nopad(&SP38A_PT_4BLOCKS, &iv2).unwrap();
        assert_ne!(&ct1[..16], &ct2[..16], "첫 블록이 같으면 IV 영향 없음");
        // 체이닝으로 둘째 블록도 달라야 함
        assert_ne!(&ct1[16..32], &ct2[16..32], "체이닝으로 둘째 블록도 달라야");
    }

    // --- PKCS#7 패딩 ---

    #[test]
    fn cbc_pkcs7_roundtrip_various_lengths() {
        // 0~32 바이트 모든 길이에서 cbc_encrypt → cbc_decrypt 라운드트립.
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        let iv = SP38A_F2_IV;
        for len in 0..=32 {
            let mut pt = vec![0u8; len];
            for (i, b) in pt.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(7).wrapping_add(0x42);
            }
            let ct = aes.cbc_encrypt(&pt, &iv);
            // 패딩 후 길이는 항상 16 배수
            assert_eq!(ct.len() % 16, 0, "len={}: 출력이 16배수 아님", len);
            // 빈 입력도 16바이트 (전부 0x10) 패딩 1블록
            assert!(ct.len() >= 16, "len={}: 최소 1 블록", len);
            let dec = aes.cbc_decrypt(&ct, &iv).expect("정상 패딩이어야 OK");
            assert_eq!(dec, pt, "len={}: 라운드트립 실패", len);
        }
    }

    #[test]
    fn cbc_pkcs7_full_block_input_adds_full_padding_block() {
        // 정확히 16바이트 입력 → 32바이트 출력 (마지막 블록은 0x10×16 패딩만)
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let pt = [0xAAu8; 16];
        let ct = aes.cbc_encrypt(&pt, &SP38A_F2_IV);
        assert_eq!(ct.len(), 32);
        let dec = aes.cbc_decrypt(&ct, &SP38A_F2_IV).unwrap();
        assert_eq!(dec, &pt[..]);
    }

    #[test]
    fn cbc_pkcs7_decrypt_rejects_invalid_pad_value_zero() {
        // 마지막 바이트 0x00은 무효한 PKCS#7 패딩 길이.
        // 평문 [0x00; 16]를 raw로 암호화 (nopad)하면 복호화 시 마지막 바이트=0x00 → 패딩 거부.
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let raw_pt = [0u8; 16]; // last byte = 0x00, invalid pad_len
        let ct = aes.cbc_encrypt_nopad(&raw_pt, &SP38A_F2_IV).unwrap();
        let result = aes.cbc_decrypt(&ct, &SP38A_F2_IV);
        assert!(result.is_err(), "0x00 pad_len은 거부되어야");
    }

    #[test]
    fn cbc_pkcs7_decrypt_rejects_invalid_pad_value_too_large() {
        // 마지막 바이트 0x11 (17)은 16 초과 → 거부.
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let mut raw_pt = [0u8; 16];
        raw_pt[15] = 0x11;
        let ct = aes.cbc_encrypt_nopad(&raw_pt, &SP38A_F2_IV).unwrap();
        let result = aes.cbc_decrypt(&ct, &SP38A_F2_IV);
        assert!(result.is_err(), "0x11 pad_len은 거부되어야");
    }

    #[test]
    fn cbc_pkcs7_decrypt_rejects_inconsistent_padding_bytes() {
        // 마지막 바이트 0x05인데 그 앞 4 바이트가 0x05가 아닌 경우 — 패딩 위반.
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let mut raw_pt = [0u8; 16];
        raw_pt[15] = 0x05;
        // raw_pt[11..15]는 0x00으로 남김 (0x05여야 정상)
        let ct = aes.cbc_encrypt_nopad(&raw_pt, &SP38A_F2_IV).unwrap();
        let result = aes.cbc_decrypt(&ct, &SP38A_F2_IV);
        assert!(result.is_err(), "패딩 바이트 불일치는 거부되어야");
    }

    #[test]
    fn cbc_pkcs7_decrypt_rejects_non_block_input() {
        // 암호문 길이가 16 배수 아니면 즉시 거부.
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let bad_ct = vec![0u8; 17];
        assert!(aes.cbc_decrypt(&bad_ct, &SP38A_F2_IV).is_err());
    }

    #[test]
    fn cbc_pkcs7_decrypt_rejects_empty_input() {
        // 빈 암호문은 PKCS#7로 복호화 불가 (마지막 블록 패딩 검증 대상 없음).
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        assert!(aes.cbc_decrypt(&[], &SP38A_F2_IV).is_err());
    }

    #[test]
    fn cbc_hw_matches_sw_4block() {
        // HW vs SW 동치 — CBC 자체 회귀 + 백엔드 디스패치 회귀.
        let hw = AesKey128::new(&SP38A_F1_AES128_KEY);
        let sw = AesKey128::new_software_only(&SP38A_F1_AES128_KEY);
        let ct_hw = hw.cbc_encrypt_nopad(&SP38A_PT_4BLOCKS, &SP38A_F2_IV).unwrap();
        let ct_sw = sw.cbc_encrypt_nopad(&SP38A_PT_4BLOCKS, &SP38A_F2_IV).unwrap();
        assert_eq!(ct_hw, ct_sw, "HW/SW CBC encrypt 불일치");
        let pt_hw = hw.cbc_decrypt_nopad(&SP38A_F2_AES128_CT, &SP38A_F2_IV).unwrap();
        let pt_sw = sw.cbc_decrypt_nopad(&SP38A_F2_AES128_CT, &SP38A_F2_IV).unwrap();
        assert_eq!(pt_hw, pt_sw, "HW/SW CBC decrypt 불일치");
        assert_eq!(&ct_hw[..], &SP38A_F2_AES128_CT[..]);
    }

    // --- Phase 7: OFB 모드 — NIST SP 800-38A Appendix F.4 ---
    //
    // O_0 = IV, O_i = AES_K(O_{i-1}). 키스트림 = 출력 블록 자체. C = P XOR O.
    // encrypt와 decrypt가 동일 (CTR과 같이) — 한 메서드 `ofb_crypt`로 처리.
    // F.4의 IV는 F.2와 동일 (000102...0f).

    // F.4.1 OFB-AES128
    const SP38A_F4_AES128_CT: [u8; 64] = [
        // 3b3fd92eb72dad20333449f8e83cfb4a
        0x3b, 0x3f, 0xd9, 0x2e, 0xb7, 0x2d, 0xad, 0x20, 0x33, 0x34, 0x49, 0xf8, 0xe8, 0x3c, 0xfb, 0x4a,
        // 7789508d16918f03f53c52dac54ed825
        0x77, 0x89, 0x50, 0x8d, 0x16, 0x91, 0x8f, 0x03, 0xf5, 0x3c, 0x52, 0xda, 0xc5, 0x4e, 0xd8, 0x25,
        // 9740051e9c5fecf64344f7a82260edcc
        0x97, 0x40, 0x05, 0x1e, 0x9c, 0x5f, 0xec, 0xf6, 0x43, 0x44, 0xf7, 0xa8, 0x22, 0x60, 0xed, 0xcc,
        // 304c6528f659c77866a510d9c1d6ae5e
        0x30, 0x4c, 0x65, 0x28, 0xf6, 0x59, 0xc7, 0x78, 0x66, 0xa5, 0x10, 0xd9, 0xc1, 0xd6, 0xae, 0x5e,
    ];

    // F.4.3 OFB-AES192
    const SP38A_F4_AES192_CT: [u8; 64] = [
        // cdc80d6fddf18cab34c25909c99a4174
        0xcd, 0xc8, 0x0d, 0x6f, 0xdd, 0xf1, 0x8c, 0xab, 0x34, 0xc2, 0x59, 0x09, 0xc9, 0x9a, 0x41, 0x74,
        // fcc28b8d4c63837c09e81700c1100401
        0xfc, 0xc2, 0x8b, 0x8d, 0x4c, 0x63, 0x83, 0x7c, 0x09, 0xe8, 0x17, 0x00, 0xc1, 0x10, 0x04, 0x01,
        // 8d9a9aeac0f6596f559c6d4daf59a5f2
        0x8d, 0x9a, 0x9a, 0xea, 0xc0, 0xf6, 0x59, 0x6f, 0x55, 0x9c, 0x6d, 0x4d, 0xaf, 0x59, 0xa5, 0xf2,
        // 6d9f200857ca6c3e9cac524bd9acc92a
        0x6d, 0x9f, 0x20, 0x08, 0x57, 0xca, 0x6c, 0x3e, 0x9c, 0xac, 0x52, 0x4b, 0xd9, 0xac, 0xc9, 0x2a,
    ];

    // F.4.5 OFB-AES256
    const SP38A_F4_AES256_CT: [u8; 64] = [
        // dc7e84bfda79164b7ecd8486985d3860
        0xdc, 0x7e, 0x84, 0xbf, 0xda, 0x79, 0x16, 0x4b, 0x7e, 0xcd, 0x84, 0x86, 0x98, 0x5d, 0x38, 0x60,
        // 4febdc6740d20b3ac88f6ad82a4fb08d
        0x4f, 0xeb, 0xdc, 0x67, 0x40, 0xd2, 0x0b, 0x3a, 0xc8, 0x8f, 0x6a, 0xd8, 0x2a, 0x4f, 0xb0, 0x8d,
        // 71ab47a086e86eedf39d1c5bba97c408
        0x71, 0xab, 0x47, 0xa0, 0x86, 0xe8, 0x6e, 0xed, 0xf3, 0x9d, 0x1c, 0x5b, 0xba, 0x97, 0xc4, 0x08,
        // 0126141d67f37be8538f5a8be740e484
        0x01, 0x26, 0x14, 0x1d, 0x67, 0xf3, 0x7b, 0xe8, 0x53, 0x8f, 0x5a, 0x8b, 0xe7, 0x40, 0xe4, 0x84,
    ];

    #[test]
    fn ofb_aes128_encrypt_sp38a_f4_1() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let ct = aes.ofb_crypt(&SP38A_PT_4BLOCKS, &SP38A_F2_IV);
        assert_eq!(&ct[..], &SP38A_F4_AES128_CT[..]);
    }

    #[test]
    fn ofb_aes128_decrypt_sp38a_f4_2() {
        // OFB는 encrypt = decrypt — CT를 같은 함수로 처리하면 PT 복원.
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let pt = aes.ofb_crypt(&SP38A_F4_AES128_CT, &SP38A_F2_IV);
        assert_eq!(&pt[..], &SP38A_PT_4BLOCKS[..]);
    }

    #[test]
    fn ofb_aes192_encrypt_sp38a_f4_3() {
        let aes = AesKey192::new(&SP38A_F1_AES192_KEY);
        let ct = aes.ofb_crypt(&SP38A_PT_4BLOCKS, &SP38A_F2_IV);
        assert_eq!(&ct[..], &SP38A_F4_AES192_CT[..]);
    }

    #[test]
    fn ofb_aes192_decrypt_sp38a_f4_4() {
        let aes = AesKey192::new(&SP38A_F1_AES192_KEY);
        let pt = aes.ofb_crypt(&SP38A_F4_AES192_CT, &SP38A_F2_IV);
        assert_eq!(&pt[..], &SP38A_PT_4BLOCKS[..]);
    }

    #[test]
    fn ofb_aes256_encrypt_sp38a_f4_5() {
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        let ct = aes.ofb_crypt(&SP38A_PT_4BLOCKS, &SP38A_F2_IV);
        assert_eq!(&ct[..], &SP38A_F4_AES256_CT[..]);
    }

    #[test]
    fn ofb_aes256_decrypt_sp38a_f4_6() {
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        let pt = aes.ofb_crypt(&SP38A_F4_AES256_CT, &SP38A_F2_IV);
        assert_eq!(&pt[..], &SP38A_PT_4BLOCKS[..]);
    }

    // --- 에지케이스 ---

    #[test]
    fn ofb_empty_input_is_empty() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let ct = aes.ofb_crypt(&[], &SP38A_F2_IV);
        assert_eq!(ct, Vec::<u8>::new());
    }

    #[test]
    fn ofb_partial_block_roundtrip() {
        // 다양한 길이 (블록 배수 아닌 것 포함) — encrypt → decrypt = 원본.
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        for &len in &[1usize, 7, 15, 16, 17, 31, 32, 33, 100] {
            let mut data = vec![0u8; len];
            for (i, b) in data.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(11).wrapping_add(0x31);
            }
            let ct = aes.ofb_crypt(&data, &SP38A_F2_IV);
            assert_eq!(ct.len(), len, "len={}: 출력 길이 불일치", len);
            let pt = aes.ofb_crypt(&ct, &SP38A_F2_IV);
            assert_eq!(pt, data, "len={}: 라운드트립 실패", len);
        }
    }

    #[test]
    fn ofb_caller_iv_unchanged() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let iv = SP38A_F2_IV;
        let _ = aes.ofb_crypt(&SP38A_PT_4BLOCKS, &iv);
        assert_eq!(iv, SP38A_F2_IV, "ofb_crypt 후 caller iv 변경됨");
    }

    #[test]
    fn ofb_iv_change_propagates_all_blocks() {
        // OFB는 CBC와 달리 키스트림이 키와 IV에만 의존 — IV 1비트 변화가 모든 블록 키스트림 변경.
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let iv1 = SP38A_F2_IV;
        let mut iv2 = SP38A_F2_IV;
        iv2[15] ^= 0x01;
        let ct1 = aes.ofb_crypt(&SP38A_PT_4BLOCKS, &iv1);
        let ct2 = aes.ofb_crypt(&SP38A_PT_4BLOCKS, &iv2);
        assert_ne!(&ct1[..16], &ct2[..16]);
        assert_ne!(&ct1[16..32], &ct2[16..32]);
        assert_ne!(&ct1[32..48], &ct2[32..48]);
        assert_ne!(&ct1[48..64], &ct2[48..64]);
    }

    #[test]
    fn ofb_hw_matches_sw() {
        let hw = AesKey256::new(&SP38A_F1_AES256_KEY);
        let sw = AesKey256::new_software_only(&SP38A_F1_AES256_KEY);
        let ct_hw = hw.ofb_crypt(&SP38A_PT_4BLOCKS, &SP38A_F2_IV);
        let ct_sw = sw.ofb_crypt(&SP38A_PT_4BLOCKS, &SP38A_F2_IV);
        assert_eq!(ct_hw, ct_sw);
        assert_eq!(&ct_hw[..], &SP38A_F4_AES256_CT[..]);
    }

    // --- Phase 8: CFB-s 모드 — NIST SP 800-38A Appendix F.3 ---
    //
    // CFB-s: I_1 = IV, O_j = AES_K(I_j), C_j = P_j XOR MSB_s(O_j),
    //        I_{j+1} = LSB_{b-s}(I_j) || C_j (시프트 레지스터)
    // s ∈ {1, 8, 64, 128} 지원. s=1은 별도 비트 단위 API.
    // 모든 변종에서 AES forward 함수만 사용 (decrypt도 encrypt_block 호출).
    //
    // F.3 IV는 F.2와 동일.

    // F.3.13 CFB128-AES128 (segment_bits=128)
    const SP38A_F3_CFB128_AES128_CT: [u8; 64] = [
        // 3b3fd92eb72dad20333449f8e83cfb4a  (= OFB block1 = AES_K(IV) XOR P1)
        0x3b, 0x3f, 0xd9, 0x2e, 0xb7, 0x2d, 0xad, 0x20, 0x33, 0x34, 0x49, 0xf8, 0xe8, 0x3c, 0xfb, 0x4a,
        // c8a64537a0b3a93fcde3cdad9f1ce58b
        0xc8, 0xa6, 0x45, 0x37, 0xa0, 0xb3, 0xa9, 0x3f, 0xcd, 0xe3, 0xcd, 0xad, 0x9f, 0x1c, 0xe5, 0x8b,
        // 26751f67a3cbb140b1808cf187a4f4df
        0x26, 0x75, 0x1f, 0x67, 0xa3, 0xcb, 0xb1, 0x40, 0xb1, 0x80, 0x8c, 0xf1, 0x87, 0xa4, 0xf4, 0xdf,
        // c04b05357c5d1c0eeac4c66f9ff7f2e6
        0xc0, 0x4b, 0x05, 0x35, 0x7c, 0x5d, 0x1c, 0x0e, 0xea, 0xc4, 0xc6, 0x6f, 0x9f, 0xf7, 0xf2, 0xe6,
    ];

    // F.3.15 CFB128-AES192
    const SP38A_F3_CFB128_AES192_CT: [u8; 64] = [
        // cdc80d6fddf18cab34c25909c99a4174
        0xcd, 0xc8, 0x0d, 0x6f, 0xdd, 0xf1, 0x8c, 0xab, 0x34, 0xc2, 0x59, 0x09, 0xc9, 0x9a, 0x41, 0x74,
        // 67ce7f7f81173621961a2b70171d3d7a
        0x67, 0xce, 0x7f, 0x7f, 0x81, 0x17, 0x36, 0x21, 0x96, 0x1a, 0x2b, 0x70, 0x17, 0x1d, 0x3d, 0x7a,
        // 2e1e8a1dd59b88b1c8e60fed1efac4c9
        0x2e, 0x1e, 0x8a, 0x1d, 0xd5, 0x9b, 0x88, 0xb1, 0xc8, 0xe6, 0x0f, 0xed, 0x1e, 0xfa, 0xc4, 0xc9,
        // c05f9f9ca9834fa042ae8fba584b09ff
        0xc0, 0x5f, 0x9f, 0x9c, 0xa9, 0x83, 0x4f, 0xa0, 0x42, 0xae, 0x8f, 0xba, 0x58, 0x4b, 0x09, 0xff,
    ];

    // F.3.17 CFB128-AES256
    const SP38A_F3_CFB128_AES256_CT: [u8; 64] = [
        // dc7e84bfda79164b7ecd8486985d3860
        0xdc, 0x7e, 0x84, 0xbf, 0xda, 0x79, 0x16, 0x4b, 0x7e, 0xcd, 0x84, 0x86, 0x98, 0x5d, 0x38, 0x60,
        // 39ffed143b28b1c832113c6331e5407b
        0x39, 0xff, 0xed, 0x14, 0x3b, 0x28, 0xb1, 0xc8, 0x32, 0x11, 0x3c, 0x63, 0x31, 0xe5, 0x40, 0x7b,
        // df10132415e54b92a13ed0a8267ae2f9
        0xdf, 0x10, 0x13, 0x24, 0x15, 0xe5, 0x4b, 0x92, 0xa1, 0x3e, 0xd0, 0xa8, 0x26, 0x7a, 0xe2, 0xf9,
        // 75a385741ab9cef82031623d55b1e471
        0x75, 0xa3, 0x85, 0x74, 0x1a, 0xb9, 0xce, 0xf8, 0x20, 0x31, 0x62, 0x3d, 0x55, 0xb1, 0xe4, 0x71,
    ];

    // F.3.7~12 CFB8: 18-byte PT (F.1 PT의 첫 18 바이트)
    const SP38A_F3_CFB8_PT: [u8; 18] = [
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d,
        0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a, 0xae, 0x2d,
    ];

    // F.3.7 CFB8-AES128.Encrypt
    // 정정 이력 (2026-04-22): 초기 하드코딩 값 `...fe01050315461001f1`은 메모리 전사 오류.
    // `aes` 크레이트(dev-dep, 검증 후 제거)와 우리 SW의 출력이 일치 → expected 벡터를 정정.
    // Phase 5의 AES-256 CTR 블록 4 transcription 오류와 동일 패턴 (첫 9 바이트 일치, 이후 분기).
    const SP38A_F3_CFB8_AES128_CT: [u8; 18] = [
        0x3b, 0x79, 0x42, 0x4c, 0x9c, 0x0d, 0xd4, 0x36, 0xba, 0xce,
        0x9e, 0x0e, 0xd4, 0x58, 0x6a, 0x4f, 0x32, 0xb9,
    ];

    // F.3.9 CFB8-AES192.Encrypt: cda2521ef0a905ca44cd057cbf0d47a0678a
    const SP38A_F3_CFB8_AES192_CT: [u8; 18] = [
        0xcd, 0xa2, 0x52, 0x1e, 0xf0, 0xa9, 0x05, 0xca, 0x44, 0xcd,
        0x05, 0x7c, 0xbf, 0x0d, 0x47, 0xa0, 0x67, 0x8a,
    ];

    // F.3.11 CFB8-AES256.Encrypt: dc1f1a8520a64db55fcc8ac554844e889700
    const SP38A_F3_CFB8_AES256_CT: [u8; 18] = [
        0xdc, 0x1f, 0x1a, 0x85, 0x20, 0xa6, 0x4d, 0xb5, 0x5f, 0xcc,
        0x8a, 0xc5, 0x54, 0x84, 0x4e, 0x88, 0x97, 0x00,
    ];

    // --- CFB128 KAT (s=128, 4 블록) ---

    #[test]
    fn cfb128_aes128_encrypt_sp38a_f3_13() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let ct = aes.cfb_encrypt(&SP38A_PT_4BLOCKS, &SP38A_F2_IV, 128).unwrap();
        assert_eq!(&ct[..], &SP38A_F3_CFB128_AES128_CT[..]);
    }

    #[test]
    fn cfb128_aes128_decrypt_sp38a_f3_14() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let pt = aes.cfb_decrypt(&SP38A_F3_CFB128_AES128_CT, &SP38A_F2_IV, 128).unwrap();
        assert_eq!(&pt[..], &SP38A_PT_4BLOCKS[..]);
    }

    #[test]
    fn cfb128_aes192_encrypt_sp38a_f3_15() {
        let aes = AesKey192::new(&SP38A_F1_AES192_KEY);
        let ct = aes.cfb_encrypt(&SP38A_PT_4BLOCKS, &SP38A_F2_IV, 128).unwrap();
        assert_eq!(&ct[..], &SP38A_F3_CFB128_AES192_CT[..]);
    }

    #[test]
    fn cfb128_aes192_decrypt_sp38a_f3_16() {
        let aes = AesKey192::new(&SP38A_F1_AES192_KEY);
        let pt = aes.cfb_decrypt(&SP38A_F3_CFB128_AES192_CT, &SP38A_F2_IV, 128).unwrap();
        assert_eq!(&pt[..], &SP38A_PT_4BLOCKS[..]);
    }

    #[test]
    fn cfb128_aes256_encrypt_sp38a_f3_17() {
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        let ct = aes.cfb_encrypt(&SP38A_PT_4BLOCKS, &SP38A_F2_IV, 128).unwrap();
        assert_eq!(&ct[..], &SP38A_F3_CFB128_AES256_CT[..]);
    }

    #[test]
    fn cfb128_aes256_decrypt_sp38a_f3_18() {
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        let pt = aes.cfb_decrypt(&SP38A_F3_CFB128_AES256_CT, &SP38A_F2_IV, 128).unwrap();
        assert_eq!(&pt[..], &SP38A_PT_4BLOCKS[..]);
    }

    // --- CFB8 KAT (s=8, 18 바이트) ---

    #[test]
    fn cfb8_aes128_encrypt_sp38a_f3_7() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let ct = aes.cfb_encrypt(&SP38A_F3_CFB8_PT, &SP38A_F2_IV, 8).unwrap();
        assert_eq!(&ct[..], &SP38A_F3_CFB8_AES128_CT[..]);
    }

    #[test]
    fn cfb8_aes128_decrypt_sp38a_f3_8() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let pt = aes.cfb_decrypt(&SP38A_F3_CFB8_AES128_CT, &SP38A_F2_IV, 8).unwrap();
        assert_eq!(&pt[..], &SP38A_F3_CFB8_PT[..]);
    }

    #[test]
    fn cfb8_aes192_encrypt_sp38a_f3_9() {
        let aes = AesKey192::new(&SP38A_F1_AES192_KEY);
        let ct = aes.cfb_encrypt(&SP38A_F3_CFB8_PT, &SP38A_F2_IV, 8).unwrap();
        assert_eq!(&ct[..], &SP38A_F3_CFB8_AES192_CT[..]);
    }

    #[test]
    fn cfb8_aes192_decrypt_sp38a_f3_10() {
        let aes = AesKey192::new(&SP38A_F1_AES192_KEY);
        let pt = aes.cfb_decrypt(&SP38A_F3_CFB8_AES192_CT, &SP38A_F2_IV, 8).unwrap();
        assert_eq!(&pt[..], &SP38A_F3_CFB8_PT[..]);
    }

    #[test]
    fn cfb8_aes256_encrypt_sp38a_f3_11() {
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        let ct = aes.cfb_encrypt(&SP38A_F3_CFB8_PT, &SP38A_F2_IV, 8).unwrap();
        assert_eq!(&ct[..], &SP38A_F3_CFB8_AES256_CT[..]);
    }

    #[test]
    fn cfb8_aes256_decrypt_sp38a_f3_12() {
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        let pt = aes.cfb_decrypt(&SP38A_F3_CFB8_AES256_CT, &SP38A_F2_IV, 8).unwrap();
        assert_eq!(&pt[..], &SP38A_F3_CFB8_PT[..]);
    }

    // --- CFB64 — NIST SP 800-38A에 공식 KAT 없음 (KCAVP/CAVP는 별도 벡터 보유) ---

    #[test]
    fn cfb64_aes128_roundtrip() {
        // CFB64는 SP 800-38A에 공식 예제 없음. 자기-일관성 (encrypt → decrypt) 검증 +
        // 다양한 길이 (8B 배수)에서 라운드트립.
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        for &len_bytes in &[8usize, 16, 24, 32, 64, 80] {
            let mut data = vec![0u8; len_bytes];
            for (i, b) in data.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(17).wrapping_add(0x5a);
            }
            let ct = aes.cfb_encrypt(&data, &SP38A_F2_IV, 64).unwrap();
            assert_eq!(ct.len(), len_bytes, "len={}: 출력 길이 불일치", len_bytes);
            let pt = aes.cfb_decrypt(&ct, &SP38A_F2_IV, 64).unwrap();
            assert_eq!(pt, data, "len={}: 라운드트립 실패", len_bytes);
        }
    }

    #[test]
    fn cfb64_aes256_roundtrip() {
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        let data = SP38A_PT_4BLOCKS; // 64 바이트, 8의 배수
        let ct = aes.cfb_encrypt(&data, &SP38A_F2_IV, 64).unwrap();
        let pt = aes.cfb_decrypt(&ct, &SP38A_F2_IV, 64).unwrap();
        assert_eq!(pt, &data[..]);
    }

    // --- 에지케이스 ---

    #[test]
    fn cfb_rejects_invalid_segment_bits() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        // 1은 별도 API (cfb1_*); 16/32 등은 미지원
        for &s in &[0usize, 2, 4, 16, 32, 7, 9, 256] {
            assert!(aes.cfb_encrypt(&SP38A_PT_4BLOCKS, &SP38A_F2_IV, s).is_err(), "s={}", s);
            assert!(aes.cfb_decrypt(&SP38A_PT_4BLOCKS, &SP38A_F2_IV, s).is_err(), "s={}", s);
        }
    }

    #[test]
    fn cfb128_rejects_non_block_input() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let bad = vec![0u8; 17];
        assert!(aes.cfb_encrypt(&bad, &SP38A_F2_IV, 128).is_err());
        assert!(aes.cfb_decrypt(&bad, &SP38A_F2_IV, 128).is_err());
    }

    #[test]
    fn cfb64_rejects_non_8byte_input() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let bad = vec![0u8; 9]; // 8의 배수 아님
        assert!(aes.cfb_encrypt(&bad, &SP38A_F2_IV, 64).is_err());
        assert!(aes.cfb_decrypt(&bad, &SP38A_F2_IV, 64).is_err());
    }

    #[test]
    fn cfb_caller_iv_unchanged() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let iv = SP38A_F2_IV;
        let _ = aes.cfb_encrypt(&SP38A_PT_4BLOCKS, &iv, 128).unwrap();
        assert_eq!(iv, SP38A_F2_IV);
        let _ = aes.cfb_decrypt(&SP38A_F3_CFB128_AES128_CT, &iv, 128).unwrap();
        assert_eq!(iv, SP38A_F2_IV);
    }

    #[test]
    fn cfb_empty_input_is_empty() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        for &s in &[8usize, 64, 128] {
            assert_eq!(aes.cfb_encrypt(&[], &SP38A_F2_IV, s).unwrap(), Vec::<u8>::new());
            assert_eq!(aes.cfb_decrypt(&[], &SP38A_F2_IV, s).unwrap(), Vec::<u8>::new());
        }
    }

    #[test]
    fn cfb128_hw_matches_sw() {
        let hw = AesKey256::new(&SP38A_F1_AES256_KEY);
        let sw = AesKey256::new_software_only(&SP38A_F1_AES256_KEY);
        let ct_hw = hw.cfb_encrypt(&SP38A_PT_4BLOCKS, &SP38A_F2_IV, 128).unwrap();
        let ct_sw = sw.cfb_encrypt(&SP38A_PT_4BLOCKS, &SP38A_F2_IV, 128).unwrap();
        assert_eq!(ct_hw, ct_sw);
        assert_eq!(&ct_hw[..], &SP38A_F3_CFB128_AES256_CT[..]);
    }

    // --- Phase 8b: CFB1 (s=1, 비트 단위) — NIST SP 800-38A F.3.1~F.3.6 ---
    //
    // 비트 패킹 규약: 입출력 모두 packed bytes, MSB-first within byte (NIST/KCAVP 규약).
    // bit_count는 실제 비트 수, input_bits.len() = (bit_count + 7) / 8.
    // 마지막 부분 바이트의 패딩 비트는 무시.

    /// 단일 비트 KAT — AES-128_K(IV) = 50fe67cc... → MSB(0x50) = 0 → C_1 = P_1 XOR 0 = P_1.
    #[test]
    fn cfb1_aes128_single_bit_zero() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let ct = aes.cfb1_encrypt(&[0x00], 1, &SP38A_F2_IV).unwrap();
        assert_eq!(ct.len(), 1);
        assert_eq!((ct[0] >> 7) & 1, 0, "PT=0, K_MSB=0 → CT=0");
    }

    #[test]
    fn cfb1_aes128_single_bit_one() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let ct = aes.cfb1_encrypt(&[0x80], 1, &SP38A_F2_IV).unwrap();
        assert_eq!((ct[0] >> 7) & 1, 1, "PT=1, K_MSB=0 → CT=1");
    }

    #[test]
    fn cfb1_aes192_single_bit_zero_flips() {
        // AES-192_K(IV) = cdc80d6f... → MSB(0xcd) = 1 → C_1 = P_1 XOR 1.
        let aes = AesKey192::new(&SP38A_F1_AES192_KEY);
        let ct = aes.cfb1_encrypt(&[0x00], 1, &SP38A_F2_IV).unwrap();
        assert_eq!((ct[0] >> 7) & 1, 1, "PT=0, K_MSB=1 → CT=1 (반전)");
    }

    #[test]
    fn cfb1_aes256_single_bit_one_flips() {
        // AES-256_K(IV) = dc7e84bf... → MSB(0xdc) = 1 → C_1 = P_1 XOR 1.
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        let ct = aes.cfb1_encrypt(&[0x80], 1, &SP38A_F2_IV).unwrap();
        assert_eq!((ct[0] >> 7) & 1, 0, "PT=1, K_MSB=1 → CT=0");
    }

    /// 라운드트립 — encrypt → decrypt = 원본. 다양한 비트 길이.
    #[test]
    fn cfb1_roundtrip_various_bit_counts() {
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        for &bit_count in &[1usize, 2, 7, 8, 9, 15, 16, 17, 32, 64, 128, 129, 255] {
            let nbytes = (bit_count + 7) / 8;
            let mut data = vec![0u8; nbytes];
            for (i, b) in data.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(73).wrapping_add(0x47);
            }
            // 마지막 부분 바이트의 패딩 비트는 0으로 (테스트 결정성)
            let trailing = bit_count % 8;
            if trailing != 0 {
                let mask = 0xffu8 << (8 - trailing);
                let last = nbytes - 1;
                data[last] &= mask;
            }
            let ct = aes.cfb1_encrypt(&data, bit_count, &SP38A_F2_IV).unwrap();
            assert_eq!(ct.len(), nbytes, "bit_count={}: ct 길이 불일치", bit_count);
            let pt = aes.cfb1_decrypt(&ct, bit_count, &SP38A_F2_IV).unwrap();
            assert_eq!(pt, data, "bit_count={}: 라운드트립 실패", bit_count);
        }
    }

    #[test]
    fn cfb1_aes128_8bit_roundtrip() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let pt = [0xa5u8]; // 10100101
        let ct = aes.cfb1_encrypt(&pt, 8, &SP38A_F2_IV).unwrap();
        assert_eq!(ct.len(), 1);
        let dec = aes.cfb1_decrypt(&ct, 8, &SP38A_F2_IV).unwrap();
        assert_eq!(dec, &pt[..]);
    }

    #[test]
    fn cfb1_rejects_short_input_buffer() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let short = [0u8; 2]; // 16 비트만, 17 비트 요청 → 거부
        assert!(aes.cfb1_encrypt(&short, 17, &SP38A_F2_IV).is_err());
        assert!(aes.cfb1_decrypt(&short, 17, &SP38A_F2_IV).is_err());
    }

    #[test]
    fn cfb1_zero_bits_is_empty() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let ct = aes.cfb1_encrypt(&[], 0, &SP38A_F2_IV).unwrap();
        assert_eq!(ct, Vec::<u8>::new());
    }

    #[test]
    fn cfb1_huge_bit_count_returns_err_not_panic() {
        // bit_count 이 usize::MAX 근처면 (bit_count + 7) 가 오버플로 (debug panic /
        // release wrap → 빈 버퍼 인덱싱 panic) — 공개 Engine cfb1 API 로 도달 가능한 DoS.
        // 길이 가드보다 먼저 needed_bytes 를 계산하므로 발생. div_ceil 로 수정 → Err.
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let r = aes.cfb1_encrypt(&[0u8; 1], usize::MAX, &SP38A_F2_IV);
        assert!(r.is_err(), "거대한 bit_count 는 패닉 없이 Err 이어야");
    }

    #[test]
    fn cfb1_caller_iv_unchanged() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let iv = SP38A_F2_IV;
        let _ = aes.cfb1_encrypt(&[0xa5], 8, &iv).unwrap();
        assert_eq!(iv, SP38A_F2_IV);
    }

    #[test]
    fn cfb1_hw_matches_sw() {
        let hw = AesKey256::new(&SP38A_F1_AES256_KEY);
        let sw = AesKey256::new_software_only(&SP38A_F1_AES256_KEY);
        let pt = [0x6b, 0xc1, 0xbe, 0xe2]; // 32 비트
        let ct_hw = hw.cfb1_encrypt(&pt, 32, &SP38A_F2_IV).unwrap();
        let ct_sw = sw.cfb1_encrypt(&pt, 32, &SP38A_F2_IV).unwrap();
        assert_eq!(ct_hw, ct_sw);
    }

    // -------------------------------------------------------------------------
    // 키 스케줄 고정 — FIPS-197 Appendix A (A.1/A.2/A.3) 의 마지막 라운드 키와
    // EqInvCipher 스케줄(dec_keys) 구조. 생성자 내부의 스택 소거 방식을 바꿔도
    // 구조체에 담기는 바이트가 달라지지 않음을 보장한다.
    // -------------------------------------------------------------------------

    #[test]
    fn key_schedule_matches_fips197_appendix_a() {
        // A.1 — AES-128, w[40..43]
        let a1_key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
            0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
        ];
        let a1_last: [u8; 16] = [
            0xd0, 0x14, 0xf9, 0xa8, 0xc9, 0xee, 0x25, 0x89,
            0xe1, 0x3f, 0x0c, 0xc8, 0xb6, 0x63, 0x0c, 0xa6,
        ];
        // A.2 — AES-192, w[48..51]
        let a2_key: [u8; 24] = [
            0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52,
            0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90, 0x79, 0xe5,
            0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b,
        ];
        let a2_last: [u8; 16] = [
            0xe9, 0x8b, 0xa0, 0x6f, 0x44, 0x8c, 0x77, 0x3c,
            0x8e, 0xcc, 0x72, 0x04, 0x01, 0x00, 0x22, 0x02,
        ];
        // A.3 — AES-256, w[56..59]
        let a3_key: [u8; 32] = [
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
            0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
            0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
            0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4,
        ];
        let a3_last: [u8; 16] = [
            0xfe, 0x48, 0x90, 0xd1, 0xe6, 0x18, 0x8d, 0x0b,
            0x04, 0x6d, 0xf3, 0x44, 0x70, 0x6c, 0x63, 0x1e,
        ];

        // 라운드 키 0 = 원 키, 마지막 라운드 키 = 부록 A 값, dec_keys 는 경계 라운드만
        // 원본이고 중간 라운드는 InvMixColumns 적용값.
        macro_rules! check {
            ($k:expr, $nr:expr, $key:expr, $last:expr) => {{
                let k = $k;
                assert_eq!(&k.round_keys[0][..], &$key[..16], "RK[0] 은 원 키의 앞 16 바이트");
                assert_eq!(k.round_keys[$nr], $last, "마지막 라운드 키 (FIPS-197 부록 A)");
                assert_eq!(k.dec_keys[0], k.round_keys[0]);
                assert_eq!(k.dec_keys[$nr], k.round_keys[$nr]);
                for r in 1..$nr {
                    let mut imc = k.round_keys[r];
                    inv_mix_columns(&mut imc);
                    assert_eq!(k.dec_keys[r], imc, "dec_keys[{}] = InvMC(RK[{}])", r, r);
                }
            }};
        }
        check!(AesKey128::new_software_only(&a1_key), 10, a1_key, a1_last);
        check!(AesKey192::new_software_only(&a2_key), 12, a2_key, a2_last);
        check!(AesKey256::new_software_only(&a3_key), 14, a3_key, a3_last);
        // 기본 생성자(런타임 backend 선택)도 같은 스케줄을 담는다.
        check!(AesKey128::new(&a1_key), 10, a1_key, a1_last);
        check!(AesKey192::new(&a2_key), 12, a2_key, a2_last);
        check!(AesKey256::new(&a3_key), 14, a3_key, a3_last);
    }

    // -------------------------------------------------------------------------
    // PKCS#7 패딩 검증 — 전수 대조. 마지막 바이트 256 가지 × 채움 값 × 마지막 블록의
    // 각 위치 비트 반전(및 무반전)에 대해 평이한 참조 구현과 결과가 같아야 한다.
    // -------------------------------------------------------------------------

    fn pkcs7_unpad_ref(data: &[u8]) -> Option<usize> {
        let n = data.len();
        if n == 0 || n % 16 != 0 {
            return None;
        }
        let l = data[n - 1] as usize;
        if l < 1 || l > 16 {
            return None;
        }
        if data[n - l..].iter().all(|&b| b as usize == l) {
            Some(n - l)
        } else {
            None
        }
    }

    #[test]
    fn pkcs7_unpad_exhaustive_matches_reference() {
        let fills: [Option<u8>; 6] = [None, Some(0x00), Some(0x01), Some(0x10), Some(0x11), Some(0xff)];
        let mut cases = 0u32;
        let mut accepted = 0u32;
        for last in 0u16..=255 {
            let last = last as u8;
            for fill in fills.iter() {
                // None = 마지막 블록 전체를 last 로 채움 (유효 패딩 후보), Some(f) = f 로 채움.
                let mut base = [0x5au8; 32];
                for b in base[16..].iter_mut() {
                    *b = fill.unwrap_or(last);
                }
                base[31] = last;
                for flip in 0..=16usize {
                    let mut buf = base;
                    if flip < 16 {
                        buf[16 + flip] ^= 1 << (flip % 8);
                    }
                    let got = pkcs7_unpad_constant_time(&buf).ok();
                    let want = pkcs7_unpad_ref(&buf);
                    assert_eq!(got, want, "last={:#04x} fill={:?} flip={}", last, fill, flip);
                    cases += 1;
                    if want.is_some() {
                        accepted += 1;
                    }
                }
            }
        }
        assert_eq!(cases, 256 * 6 * 17);
        assert!(accepted > 0, "유효 패딩 사례가 하나도 없으면 검사가 무의미");
        // 길이 오류(공개 정보)도 동일한 Err.
        assert!(pkcs7_unpad_constant_time(&[]).is_err());
        assert!(pkcs7_unpad_constant_time(&[1u8; 15]).is_err());
        assert_eq!(pkcs7_unpad_constant_time(&[16u8; 16]), Ok(0));
    }

    // -------------------------------------------------------------------------
    // GCM 카운터(inc_32) · 길이 가드 · GCTR 배선 — SP 800-38D §6.2 / §5.2.1.1.
    // GCTR 은 CTR 과 증가 함수만 다르므로, 하위 32 비트가 래핑하는 지점에서만
    // 둘을 구분할 수 있다.
    // -------------------------------------------------------------------------

    #[test]
    fn inc_32_wraps_low_word_only() {
        let mut b = [0xAAu8; 16];
        b[12..].copy_from_slice(&[0xff; 4]);
        inc_32(&mut b);
        assert_eq!(&b[..12], &[0xAAu8; 12], "상위 96 비트는 불변 (byte 11 로 캐리 금지)");
        assert_eq!(&b[12..], &[0u8; 4], "하위 32 비트만 mod 2^32 래핑");
    }

    #[test]
    fn inc_32_carries_within_low_word() {
        let mut b = [0x11u8; 16];
        b[12..].copy_from_slice(&[0x00, 0x00, 0x00, 0xff]);
        inc_32(&mut b);
        assert_eq!(&b[..12], &[0x11u8; 12]);
        assert_eq!(&b[12..], &[0x00, 0x00, 0x01, 0x00]);
    }

    #[test]
    fn gcm_len_ok_boundary() {
        // 2^39 − 256 bit = 2^36 − 32 byte 까지 허용.
        let max_bytes: u64 = (1u64 << 36) - 32;
        assert!(gcm_len_ok(0));
        assert!(gcm_len_ok(max_bytes));
        assert!(!gcm_len_ok(max_bytes + 1));
        assert!(!gcm_len_ok(1u64 << 36));
        // ×8 이 u64 를 넘는 길이도 (saturating) 거부.
        assert!(!gcm_len_ok(u64::MAX));
        assert!(!gcm_len_ok(u64::MAX / 8 + 1));
    }

    #[test]
    fn gctr_uses_inc32_at_wrap() {
        let aes = AesKey128::new(&SP38A_F1_AES128_KEY);
        let enc = |b: &[u8; 16]| aes.encrypt_block(b);
        // 카운터 = nonce(96 bit, 전부 0xA5) || 0xffffffff
        let mut ctr = [0xA5u8; 16];
        ctr[12..].copy_from_slice(&[0xff; 4]);
        let out = aes_gcm_ctr(&[0u8; 32], &ctr, &enc);

        // 블록 1 = E_K(카운터), 블록 2 = E_K(nonce || 00000000) — byte 11 로 캐리 없음.
        let mut wrapped = ctr;
        wrapped[12..].copy_from_slice(&[0u8; 4]);
        assert_eq!(&out[..16], &aes.encrypt_block(&ctr));
        assert_eq!(&out[16..], &aes.encrypt_block(&wrapped));

        // 128-bit 증가(ctr_increment)를 썼다면 나왔을 값과는 달라야 한다.
        let mut carried = ctr;
        ctr_increment(&mut carried);
        assert_ne!(carried, wrapped);
        assert_ne!(&out[16..], &aes.encrypt_block(&carried));
        // 호출자 카운터 불변.
        assert_eq!(&ctr[12..], &[0xff; 4]);
    }

    #[test]
    fn select_backend_is_only_hw_source() {
        // 기본 생성자의 HW 여부는 런타임 감지(`select_backend`) 결과와 정확히 일치해야 한다 —
        // HW variant 가 감지 없이 만들어지는 경로가 없음을 고정.
        let hw_detected = select_backend() != Backend::Sw;
        assert_eq!(AesKey128::new(&[0x11u8; 16]).is_hardware_accelerated(), hw_detected);
        assert_eq!(AesKey192::new(&[0x22u8; 24]).is_hardware_accelerated(), hw_detected);
        assert_eq!(AesKey256::new(&[0x33u8; 32]).is_hardware_accelerated(), hw_detected);
        // SW 강제 생성자는 감지 결과와 무관하게 SW.
        assert!(!AesKey128::new_software_only(&[0x11u8; 16]).is_hardware_accelerated());
        assert!(!AesKey192::new_software_only(&[0x22u8; 24]).is_hardware_accelerated());
        assert!(!AesKey256::new_software_only(&[0x33u8; 32]).is_hardware_accelerated());
    }

    #[test]
    fn ctr_and_gctr_differ_only_at_32bit_wrap() {
        // CTR 과 GCTR 은 같은 키스트림 루프를 공유하고 증가 함수만 다르다. 하위 32 비트가
        // ffffffff 인 카운터에서 블록 1 은 같고 블록 2 는 달라야 한다 (128-bit 캐리 vs
        // 32-bit 래핑). 래핑이 없는 카운터에서는 전부 같다.
        let aes = AesKey256::new(&SP38A_F1_AES256_KEY);
        let enc = |b: &[u8; 16]| aes.encrypt_block(b);
        let data = [0x3cu8; 40]; // 2 블록 + 부분 블록

        let mut ctr = [0x77u8; 16];
        ctr[12..].copy_from_slice(&[0xff; 4]);
        let c = aes_ctr_crypt(&data, &ctr, enc);
        let g = aes_gcm_ctr(&data, &ctr, &enc);
        assert_eq!(c.len(), 40);
        assert_eq!(g.len(), 40);
        assert_eq!(&c[..16], &g[..16], "블록 1 은 동일");
        assert_ne!(&c[16..32], &g[16..32], "블록 2 는 증가 함수 차이로 달라야");

        let mut no_wrap = [0x77u8; 16];
        no_wrap[12..].copy_from_slice(&[0x00, 0x00, 0x00, 0x05]);
        assert_eq!(aes_ctr_crypt(&data, &no_wrap, enc), aes_gcm_ctr(&data, &no_wrap, &enc));
    }

    // -------------------------------------------------------------------------
    // OFB — 바이트 단위 `push` 구현(변경 전 구현 그대로)과의 동치성 고정.
    // -------------------------------------------------------------------------

    fn ofb_bytewise_ref<F: Fn(&[u8; 16]) -> [u8; 16]>(data: &[u8], iv: &[u8; 16], encrypt_block: F) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        let mut o = *iv;
        let full_blocks = data.len() / 16;
        let partial = data.len() % 16;
        for b in 0..full_blocks {
            o = encrypt_block(&o);
            let off = b * 16;
            for i in 0..16 {
                out.push(data[off + i] ^ o[i]);
            }
        }
        if partial > 0 {
            o = encrypt_block(&o);
            let off = full_blocks * 16;
            for i in 0..partial {
                out.push(data[off + i] ^ o[i]);
            }
        }
        out
    }

    #[test]
    fn ofb_matches_bytewise_reference() {
        let k128 = AesKey128::new(&SP38A_F1_AES128_KEY);
        let k256 = AesKey256::new(&SP38A_F1_AES256_KEY);
        let iv: [u8; 16] = [
            0xf0, 0x0d, 0x5a, 0xa5, 0x01, 0x23, 0x45, 0x67,
            0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98,
        ];
        let mut st = 0x9e37_79b9_7f4a_7c15u64;
        let mut data = Vec::new();
        while data.len() < 1000 {
            data.extend_from_slice(&xorshift_block(&mut st));
        }
        for &len in &[0usize, 1, 15, 16, 17, 31, 32, 33, 1000] {
            let d = &data[..len];
            assert_eq!(
                aes_ofb_crypt(d, &iv, |b| k128.encrypt_block(b)),
                ofb_bytewise_ref(d, &iv, |b| k128.encrypt_block(b)),
                "AES-128 OFB len={}", len
            );
            assert_eq!(
                aes_ofb_crypt(d, &iv, |b| k256.encrypt_block(b)),
                ofb_bytewise_ref(d, &iv, |b| k256.encrypt_block(b)),
                "AES-256 OFB len={}", len
            );
        }
    }
}
