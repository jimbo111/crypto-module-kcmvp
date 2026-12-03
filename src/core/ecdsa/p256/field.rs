//! P-256 Fp 산술 — p = 2^256 - 2^224 + 2^192 + 2^96 - 1 위 필드 연산.

use super::{P, limbs_from_be, limbs_to_be};

pub(crate) type Fe = [u64; 4];

#[inline]
pub(crate) fn adc(a: u64, b: u64, c: u64) -> (u64, u64) {
    let r = (a as u128) + (b as u128) + (c as u128);
    (r as u64, (r >> 64) as u64)
}

#[inline]
pub(crate) fn sbb(a: u64, b: u64, c: u64) -> (u64, u64) {
    // c는 0 또는 1 borrow
    let r = (a as i128) - (b as i128) - (c as i128);
    (r as u64, ((r >> 127) as u64) & 1)
}

/// (a + b) mod p — 상수시간.
pub(crate) fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut r = [0u64; 4];
    let mut c = 0u64;
    for i in 0..4 {
        let (s, cc) = adc(a[i], b[i], c);
        r[i] = s;
        c = cc;
    }
    sub_p_if_ge(&r, c)
}

/// (a - b) mod p — 상수시간.
pub(crate) fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut r = [0u64; 4];
    let mut br = 0u64;
    for i in 0..4 {
        let (s, bb) = sbb(a[i], b[i], br);
        r[i] = s;
        br = bb;
    }
    // borrow 발생 시 p 더해 보정 — 상수시간 mask 사용.
    // S-4: black_box 로 옵티마이저가 mask 를 조건분기로 되돌리는 것을 차단
    // (배리어 없으면 `not/or/shr $0x3f/je` 형태의 데이터 의존 분기로 컴파일됨).
    let mask = core::hint::black_box(br.wrapping_neg()); // br=1 → 0xFF..FF, br=0 → 0
    let mut c = 0u64;
    for i in 0..4 {
        let (s, cc) = adc(r[i], P[i] & mask, c);
        r[i] = s;
        c = cc;
    }
    r
}

/// 256-bit × 256-bit → 512-bit schoolbook 곱 (8 × u64 little-endian).
pub(crate) fn mul_wide(a: &[u64; 4], b: &[u64; 4]) -> [u64; 8] {
    let mut r = [0u64; 8];
    for i in 0..4 {
        let mut carry: u128 = 0;
        for j in 0..4 {
            let prod = (a[i] as u128) * (b[j] as u128)
                     + (r[i + j] as u128) + carry;
            r[i + j] = prod as u64;
            carry = prod >> 64;
        }
        r[i + 4] = carry as u64;
    }
    r
}

#[inline]
fn pack(words: [u32; 8]) -> Fe {
    [
        (words[0] as u64) | ((words[1] as u64) << 32),
        (words[2] as u64) | ((words[3] as u64) << 32),
        (words[4] as u64) | ((words[5] as u64) << 32),
        (words[6] as u64) | ((words[7] as u64) << 32),
    ]
}

#[inline]
fn reduce_once(x: Fe) -> Fe { sub_p_if_ge(&x, 0) }

/// Hankerson Alg. 2.29 — P-256 Solinas reduction (9 terms).
/// 입력: 512-bit 곱 c = c[0..8] (u64 little-endian, c[0] = LSB).
/// 출력: c mod p ∈ [0, p).
fn solinas_reduce_p256(c: &[u64; 8]) -> Fe {
    // 16 × u32 little-endian으로 분해
    let mut w = [0u32; 16];
    for i in 0..8 {
        w[2 * i]     =  c[i] as u32;
        w[2 * i + 1] = (c[i] >> 32) as u32;
    }
    // 표기: (high, ..., low) → LE u32 배열 [low, ..., high] → Fe
    // s1 = (c7,c6,c5,c4,c3,c2,c1,c0)
    let s1 = pack([w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]]);
    // s2 = (c15,c14,c13,c12,c11,0,0,0)
    let s2 = pack([0, 0, 0, w[11], w[12], w[13], w[14], w[15]]);
    // s3 = (0,c15,c14,c13,c12,0,0,0)
    let s3 = pack([0, 0, 0, w[12], w[13], w[14], w[15], 0]);
    // s4 = (c15,c14,0,0,0,c10,c9,c8)
    let s4 = pack([w[8], w[9], w[10], 0, 0, 0, w[14], w[15]]);
    // s5 = (c8,c13,c15,c14,c13,c11,c10,c9)
    let s5 = pack([w[9], w[10], w[11], w[13], w[14], w[15], w[13], w[8]]);
    // s6 = (c10,c8,0,0,0,c13,c12,c11)
    let s6 = pack([w[11], w[12], w[13], 0, 0, 0, w[8], w[10]]);
    // s7 = (c11,c9,0,0,c15,c14,c13,c12)
    let s7 = pack([w[12], w[13], w[14], w[15], 0, 0, w[9], w[11]]);
    // s8 = (c12,0,c10,c9,c8,c15,c14,c13)
    let s8 = pack([w[13], w[14], w[15], w[8], w[9], w[10], 0, w[12]]);
    // s9 = (c13,0,c11,c10,c9,0,c15,c14)
    let s9 = pack([w[14], w[15], 0, w[9], w[10], w[11], 0, w[13]]);

    // 각 si ∈ [0, 2^256) → reduce_once 로 [0, p) 정렬
    let s1 = reduce_once(s1);
    let s2 = reduce_once(s2);
    let s3 = reduce_once(s3);
    let s4 = reduce_once(s4);
    let s5 = reduce_once(s5);
    let s6 = reduce_once(s6);
    let s7 = reduce_once(s7);
    let s8 = reduce_once(s8);
    let s9 = reduce_once(s9);

    // r = s1 + 2*s2 + 2*s3 + s4 + s5 - s6 - s7 - s8 - s9 (mod p)
    let mut r = fe_add(&s1, &s2);
    r = fe_add(&r, &s2); // +s2 again → total 2*s2
    r = fe_add(&r, &s3);
    r = fe_add(&r, &s3); // +s3 again → total 2*s3
    r = fe_add(&r, &s4);
    r = fe_add(&r, &s5);
    r = fe_sub(&r, &s6);
    r = fe_sub(&r, &s7);
    r = fe_sub(&r, &s8);
    r = fe_sub(&r, &s9);
    r
}

/// a * b mod p (P-256 Fp 곱셈).
pub(crate) fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let wide = mul_wide(a, b);
    solinas_reduce_p256(&wide)
}

/// a^2 mod p (P-256 Fp 제곱).
pub(crate) fn fe_sqr(a: &Fe) -> Fe { fe_mul(a, a) }

/// p - 2 = ffffffff00000001 0000000000000000 00000000ffffffff fffffffffffffffd
const P_MINUS_2: [u64; 4] = [
    0xffff_ffff_ffff_fffd,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];

/// 거듭제곱 (square-and-multiply, 좌→우 비트 스캔). **지수가 공개 상수일 때만 사용** —
/// 지수 비트마다 분기하므로 비밀 지수를 넣으면 그대로 누출된다 (밑은 비밀이어도 된다).
/// 유일한 호출자는 `fe_inv` (지수 p-2). 모듈 밖에서 비밀 지수로 부르지 못하도록
/// `P_MINUS_2` 와 함께 비공개(private) 유지.
fn fe_pow(base: &Fe, exp: &[u64; 4]) -> Fe {
    let mut r: Fe = [1, 0, 0, 0];
    for limb_idx in (0..4).rev() {
        for bit in (0..64).rev() {
            r = fe_sqr(&r);
            if (exp[limb_idx] >> bit) & 1 == 1 {
                r = fe_mul(&r, base);
            }
        }
    }
    r
}

/// a ≠ 0 일 때 a^(-1) mod p (Fermat). a == 0 입력은 정의되지 않음 — 호출자 책임.
pub(crate) fn fe_inv(a: &Fe) -> Fe {
    fe_pow(a, &P_MINUS_2)
}

/// Fe → 32바이트 big-endian (sc_to_bytes_be 와 동일 인코딩, Fe = [u64;4] LE limbs).
pub(crate) fn fe_to_bytes_be(s: &Fe) -> [u8; 32] {
    limbs_to_be(s)
}

/// 32바이트 big-endian → Fe. 값 ≥ p 이면 None.
pub(crate) fn fe_from_bytes_be_strict(b: &[u8; 32]) -> Option<Fe> {
    let s = limbs_from_be(b);
    // s - p 에서 borrow 없으면 s >= p → 거부
    let mut br = 0u64;
    for i in 0..4 {
        let (_, bb) = sbb(s[i], P[i], br);
        br = bb;
    }
    if br == 0 { return None; } // s >= p
    Some(s)
}

/// 입력 r ∈ [0, 2p) 와 add 시 발생한 carry(0/1)를 받아, r ≥ p 또는 carry=1 이면
/// r - p 반환, 아니면 r 반환. 상수시간 (mask 기반 select).
fn sub_p_if_ge(r: &Fe, carry: u64) -> Fe {
    // t = r - p
    let mut t = [0u64; 4];
    let mut br = 0u64;
    for i in 0..4 {
        let (s, bb) = sbb(r[i], P[i], br);
        t[i] = s;
        br = bb;
    }
    // r >= p ⟺ (r - p) 에서 borrow 미발생 (br == 0)
    // 또는 add 단계에서 carry=1 (이미 2^256 이상)
    // take_t = carry | (NOT br)
    let take_t = (carry | (br ^ 1)) & 1;
    // S-4: 조건부 감산 선택 마스크에 컴파일러 배리어 — 이 분기는 비밀 의존
    // 점 좌표에서 파생되므로 분기화되면 측면채널이 된다.
    let mask = core::hint::black_box(take_t.wrapping_neg());
    let mut out = [0u64; 4];
    for i in 0..4 {
        out[i] = (r[i] & !mask) | (t[i] & mask);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fe_add_basic() {
        let a = [1, 0, 0, 0];
        let b = [2, 0, 0, 0];
        assert_eq!(fe_add(&a, &b), [3, 0, 0, 0]);
    }

    #[test]
    fn fe_add_wraps_at_p() {
        // (p-1) + 1 ≡ 0
        let mut a = P;
        a[0] -= 1;
        let b = [1, 0, 0, 0];
        assert_eq!(fe_add(&a, &b), [0, 0, 0, 0]);
    }

    #[test]
    fn fe_add_high_carry() {
        // (p-1) + (p-1) = 2p - 2 ≡ p - 2 (한 번의 reduce 충분)
        let mut a = P;
        a[0] -= 1;
        let mut expected = P;
        expected[0] -= 2;
        assert_eq!(fe_add(&a, &a), expected);
    }

    #[test]
    fn fe_sub_basic() {
        let a = [5, 0, 0, 0];
        let b = [3, 0, 0, 0];
        assert_eq!(fe_sub(&a, &b), [2, 0, 0, 0]);
    }

    #[test]
    fn fe_sub_underflow() {
        // 0 - 1 ≡ p - 1
        let mut expected = P;
        expected[0] -= 1;
        assert_eq!(fe_sub(&[0u64; 4], &[1, 0, 0, 0]), expected);
    }

    #[test]
    fn fe_mul_one_identity() {
        let a = [0xdead_beef_cafe_babeu64, 0x1234_5678, 0xabcdu64, 0x1u64];
        let one = [1u64, 0, 0, 0];
        assert_eq!(fe_mul(&a, &one), a);
    }

    #[test]
    fn fe_mul_zero() {
        let a = [0xdead_beef_cafe_babeu64, 0x1234_5678, 0xabcdu64, 0x1u64];
        assert_eq!(fe_mul(&a, &[0; 4]), [0; 4]);
    }

    #[test]
    fn fe_mul_two_squared_is_four() {
        let two = [2u64, 0, 0, 0];
        assert_eq!(fe_mul(&two, &two), [4u64, 0, 0, 0]);
        let four = [4u64, 0, 0, 0];
        assert_eq!(fe_mul(&four, &two), [8u64, 0, 0, 0]);
    }

    #[test]
    fn fe_mul_p_minus_1_squared_is_one() {
        // (p - 1)^2 ≡ 1 mod p — Solinas reduction 정확성 카나리
        let mut pm1 = P;
        pm1[0] -= 1;
        assert_eq!(fe_mul(&pm1, &pm1), [1, 0, 0, 0]);
    }

    #[test]
    fn fe_sqr_matches_mul() {
        let a = [0x1111_2222_3333_4444u64, 0x5555_6666_7777_8888,
                 0x9999_aaaa_bbbb_ccccu64, 0x0011_2233_4455_6677];
        assert_eq!(fe_sqr(&a), fe_mul(&a, &a));
    }

    #[test]
    fn fe_mul_python_cross_check() {
        // Python: p = 2**256 - 2**224 + 2**192 + 2**96 - 1; c = (a*b) % p
        let vectors: &[(Fe, Fe, Fe)] = &[
            // v1
            (
                [0x0123_4567_89ab_cdefu64, 0xfedc_ba98_7654_3210u64,
                 0x1111_2222_3333_4444u64, 0x5555_6666_7777_8888u64],
                [0xaaaa_bbbb_cccc_ddddu64, 0xeeee_ffff_0000_1111u64,
                 0x2222_3333_4444_5555u64, 0x6666_7777_8888_9999u64],
                [0x4b9f_b55c_4a07_fcd1u64, 0x6c3d_7889_5aa4_7dd5u64,
                 0x68ac_f82f_e7e0_f7ceu64, 0xa6df_cca4_a7dc_4396u64],
            ),
            // v2
            (
                [0xffff_ffff_0000_0001u64, 0x0000_0000_0000_0000u64,
                 0x0000_0000_ffff_ffffu64, 0xffff_ffff_ffff_ffffu64],
                [0x1234_5678_90ab_cdefu64, 0xfedc_ba09_8765_4321u64,
                 0xdead_beef_cafe_babeu64, 0x0102_0304_0506_0708u64],
                [0x6d92_e762_049f_7e81u64, 0xfadd_c89a_dc6a_3406u64,
                 0x9d27_7f36_7a75_86b0u64, 0x3644_d2a5_9868_f5efu64],
            ),
            // v3
            (
                [0xaaaa_aaaa_aaaa_aaaau64, 0xbbbb_bbbb_bbbb_bbbbu64,
                 0xcccc_cccc_cccc_ccccu64, 0x0ddd_dddd_dddd_ddd0u64],
                [0x1111_1111_1111_1111u64, 0x2222_2222_2222_2222u64,
                 0x3333_3333_3333_3333u64, 0x0444_4444_4444_4440u64],
                [0x14d1_59ae_dc3b_29e5u64, 0x47e0_24d2_5241_fdbbu64,
                 0xedf4_9f47_f123_45d0u64, 0x83e4_b148_a4df_0124u64],
            ),
            // v4
            (
                [0x0000_0000_0000_0001u64, 0xffff_ffff_0000_0000u64,
                 0xffff_ffff_ffff_ffffu64, 0x0000_0000_ffff_fffeu64],
                [0xffff_fffe_ffff_ffffu64, 0x0000_0000_0000_0000u64,
                 0x0000_0000_ffff_fffeu64, 0xffff_ffff_ffff_ffffu64],
                [0x0000_0002_0000_0003u64, 0xffff_fffb_0000_0000u64,
                 0xffff_fffe_ffff_fffbu64, 0x0000_0003_ffff_fffdu64],
            ),
        ];
        for (a, b, expected) in vectors {
            assert_eq!(&fe_mul(a, b), expected);
        }
    }

    #[test]
    fn fe_inv_of_one_is_one() {
        assert_eq!(fe_inv(&[1, 0, 0, 0]), [1, 0, 0, 0]);
    }

    #[test]
    fn fe_inv_roundtrip_small() {
        let a = [7u64, 0, 0, 0];
        let ai = fe_inv(&a);
        assert_eq!(fe_mul(&a, &ai), [1, 0, 0, 0]);
    }

    #[test]
    fn fe_inv_roundtrip_large() {
        let a = [0x1234_5678_9abc_def0u64, 0xfedc_ba98_7654_3210, 7, 0x1111];
        let ai = fe_inv(&a);
        assert_eq!(fe_mul(&a, &ai), [1, 0, 0, 0]);
    }

    #[test]
    fn fe_inv_roundtrip_p_minus_2() {
        // p - 2 (대표적 큰 값) 의 역원 라운드트립
        let mut pm2 = P; pm2[0] -= 2;
        let inv = fe_inv(&pm2);
        assert_eq!(fe_mul(&pm2, &inv), [1, 0, 0, 0]);
    }

    #[test]
    fn fe_add_then_sub_roundtrip() {
        let a = [
            0xdead_beef_cafe_babe_u64,
            0x1234_5678_9abc_def0,
            0xfedc_ba98_7654_3210,
            0x1111_2222_3333_4444,
        ];
        let b = [
            0x5555_6666_7777_8888_u64,
            0x9999_aaaa_bbbb_cccc,
            0xaabb_ccdd_eeff_0011,
            0x0011_0022_0033_0044,
        ];
        let s = fe_add(&a, &b);
        let r = fe_sub(&s, &b);
        assert_eq!(r, a);
    }
}
