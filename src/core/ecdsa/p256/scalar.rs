//! P-256 스칼라 필드 Fn — n 위 산술. Barrett reduction (k=256).
//!
//! n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
//! μ = ⌊2^512 / n⌋

use zeroize::Zeroize;

use super::{N, limbs_from_be, limbs_to_be};
use super::field::{adc, sbb, mul_wide};

pub(crate) type Sc = [u64; 4];

/// μ = ⌊2^512 / n⌋ — 5 × u64 little-endian.
/// 상위 limb은 1 (μ ∈ [2^256, 2^257)).
/// Python: n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551; mu = (1 << 512) // n
const MU: [u64; 5] = [
    0x012f_fd85_eedf_9bfe,
    0x4319_0552_df1a_6c21,
    0xffff_fffe_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0001,
];

/// n - 2 (Fermat 역원 지수).
const N_MINUS_2: Sc = [
    0xf3b9_cac2_fc63_254f,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];

pub(crate) fn sc_is_zero(s: &Sc) -> bool {
    (s[0] | s[1] | s[2] | s[3]) == 0
}

/// (a + b) mod n — 상수시간.
pub(crate) fn sc_add(a: &Sc, b: &Sc) -> Sc {
    let mut r = [0u64; 4];
    let mut c = 0u64;
    for i in 0..4 {
        let (s, cc) = adc(a[i], b[i], c);
        r[i] = s;
        c = cc;
    }
    sub_n_if_ge(&r, c)
}

/// (a - b) mod n — 상수시간.
/// 테스트 전용 보조 함수 — 운영 코드에는 호출자가 없다 (ECDSA 서명/검증, ECDH 모두
/// 스칼라 뺄셈을 쓰지 않는다). 운영에서 쓰게 되면 `#[cfg(test)]` 를 떼고
/// scripts/check_ct_scalar_mul.sh 에 검사 줄을 추가할 것.
#[cfg(test)]
pub(crate) fn sc_sub(a: &Sc, b: &Sc) -> Sc {
    let mut r = [0u64; 4];
    let mut br = 0u64;
    for i in 0..4 {
        let (s, bb) = sbb(a[i], b[i], br);
        r[i] = s;
        br = bb;
    }
    // borrow 발생 시 n 더해 보정 — 상수시간 mask.
    // black_box: 배리어 없이는 LLVM 이 마스크 선택을 조건 분기로 되돌린다 (sub_n_if_ge 참조).
    let mask = core::hint::black_box(br.wrapping_neg());
    let mut c = 0u64;
    for i in 0..4 {
        let (s, cc) = adc(r[i], N[i] & mask, c);
        r[i] = s;
        c = cc;
    }
    r
}

/// r ∈ [0, 2n) 와 carry(0/1)를 받아, r ≥ n 이면 r - n 반환. 상수시간.
fn sub_n_if_ge(r: &Sc, carry: u64) -> Sc {
    let mut t = [0u64; 4];
    let mut br = 0u64;
    for i in 0..4 {
        let (s, bb) = sbb(r[i], N[i], br);
        t[i] = s;
        br = bb;
    }
    // r >= n ⟺ borrow 미발생(br=0) 또는 carry=1
    let take_t = (carry | (br ^ 1)) & 1;
    // black_box: 배리어 없이는 LLVM 이 마스크 선택을 `not/shr/or/je` 조건 분기로
    // 되돌린다 (2026-11 리뷰 HIGH — field.rs::sub_p_if_ge 의 S-4b 수정과 동일 결함).
    // ECDSA 서명의 sc_mul(d,r) / sc_add(z,dr) / sc_inv(k) 가 모두 이 경로를 탄다.
    // 회귀 검사: scripts/check_ct_scalar_mul.sh (sc_add 분기 0, sc_mul 루프 제어 1).
    let mask = core::hint::black_box(take_t.wrapping_neg());
    let mut out = [0u64; 4];
    for i in 0..4 {
        out[i] = (r[i] & !mask) | (t[i] & mask);
    }
    out
}

/// Barrett reduction: 입력 x ∈ [0, n^2), 반환 x mod n.
///
/// k = 256, 2^(2k) = 2^512.
/// q = ⌊x · μ / 2^512⌋ 는 ⌊x/n⌋ 또는 ⌊x/n⌋ - 1 (x < 2^512 이므로 x·μ/2^512 > x/n - 1),
/// 따라서 r = x - q·n ∈ [0, 2n) 이고 n 감산 1회로 [0, n) 이 된다.
/// (아래 두 번째 `sub_n_if_ge` 는 항상 no-op 인 방어적 호출 — 교차검증된 코드 경로를 바꾸지
/// 않기 위해 그대로 둔다.)
fn barrett_reduce(x: &[u64; 8]) -> Sc {
    // μ (5 limb) × x (8 limb) = 13-limb 곱 — 상위 4 limb (q = prod[8..12]) 만 필요.
    let mut xx: [u64; 9] = [x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7], 0];
    let mut prod = [0u64; 14]; // 5 + 9 = 14 limb (최대)
    for i in 0..5 {
        let mut carry: u128 = 0;
        for j in 0..9 {
            let p = (MU[i] as u128) * (xx[j] as u128)
                  + (prod[i + j] as u128) + carry;
            prod[i + j] = p as u64;
            carry = p >> 64;
        }
        prod[i + 9] = carry as u64;
    }
    // q3 = ⌊μ·x / 2^512⌋ = prod[8..12] (4 limb)
    let mut q3 = [prod[8], prod[9], prod[10], prod[11]];

    // q3·n — 8-limb 전체 곱 후 하위 5 limb 사용
    let mut qn_full = [0u64; 8];
    for i in 0..4 {
        let mut carry: u64 = 0;
        for j in 0..4 {
            let p = (q3[i] as u128) * (N[j] as u128)
                  + (qn_full[i + j] as u128) + (carry as u128);
            qn_full[i + j] = p as u64;
            carry = (p >> 64) as u64;
        }
        qn_full[i + 4] = carry;
    }
    // r = x - q3·n. x ∈ [0, n^2), q3 ≤ ⌊x/n⌋ → r ∈ [0, 2n).
    // 8-limb 빼기: x[0..8] - qn_full[0..8], 결과 하위 4 limb 사용.
    let mut r = [0u64; 4];
    let mut br = 0u64;
    let mut r_high = 0u64; // 5번째 limb (r ≤ 2n < 2^257 이므로 최대 1 limb 여유)
    for i in 0..8 {
        let (s, bb) = sbb(x[i], qn_full[i], br);
        if i < 4 { r[i] = s; }
        else if i == 4 { r_high = s; }
        br = bb;
    }
    // br 는 항상 0 (q3 ≤ ⌊x/n⌋ 보장)
    // r_high == 0 → r < 2^256 → 최대 1회 감산
    // r_high == 1 → r ∈ [2^256, 2^256+n) → 1회 감산 필요 (carry=1 로 sub_n_if_ge)
    let carry = r_high & 1;
    let mut r1 = sub_n_if_ge(&r, carry);
    let out = sub_n_if_ge(&r1, 0);
    // 중간값 소거 — 피연산자가 비밀이면 (d·r, k⁻¹·(z+d·r), k^e) 입력 사본·몫·감산 전 나머지가
    // 모두 비밀 등가다. 공개 피연산자(검증 경로)에도 항상 수행한다 (분기 없음).
    xx.zeroize();
    prod.zeroize();
    q3.zeroize();
    qn_full.zeroize();
    r.zeroize();
    r1.zeroize();
    out
}

/// (a × b) mod n.
pub(crate) fn sc_mul(a: &Sc, b: &Sc) -> Sc {
    let mut wide = mul_wide(a, b);
    let out = barrett_reduce(&wide);
    // 512-bit 곱 d·r 은 r 이 공개라 d 를 그대로 드러낸다 — 항상 소거.
    wide.zeroize();
    out
}

/// base^exp mod n (square-and-multiply, 좌→우). **지수가 공개 상수일 때만 사용** —
/// 지수 비트마다 분기하므로 비밀 지수를 넣으면 그대로 누출된다. 유일한 호출자는
/// `sc_inv` (지수 n-2). 모듈 밖에서 비밀 지수로 부르지 못하도록 비공개(private) 유지.
/// `#[inline(never)]` — `sc_inv` 가 이 프레임을 반환 뒤에 스택 소거로 덮는다.
#[inline(never)]
fn sc_pow(base: &Sc, exp: &Sc) -> Sc {
    // 이름 붙은 두 슬롯(r, t)을 번갈아 쓴다 — `r = sc_mul(&r, &r)` 은 이름 없는 임시 슬롯에
    // 중간 거듭제곱 base^e (e 공개 → base 와 등가인 비밀)를 남긴다.
    let mut r: Sc = [1, 0, 0, 0];
    let mut t: Sc = [0; 4];
    for limb in (0..4).rev() {
        for bit in (0..64).rev() {
            t = sc_mul(&r, &r);
            r = t;
            if (exp[limb] >> bit) & 1 == 1 {
                t = sc_mul(&r, base);
                r = t;
            }
        }
    }
    let out = r;
    r.zeroize();
    t.zeroize();
    out
}

/// a^(-1) mod n (Fermat: a^(n-2)). a == 0 는 정의 불가 — 호출자 책임.
///
/// k⁻¹ 과 중간 거듭제곱 k^e 는 k 와 등가인 비밀이다. `sc_pow` 가 이름 붙은 지역은 직접
/// 소거하지만 반환값 사본·spill 슬롯·`sc_mul` 의 red zone 은 이름이 없다 — 그 프레임 전체를
/// 스택 소거로 덮는다.
pub(crate) fn sc_inv(a: &Sc) -> Sc {
    let out = sc_pow(a, &N_MINUS_2);
    super::scrub_dead_stack();
    out
}

/// 스칼라 → 32바이트 big-endian.
pub(crate) fn sc_to_bytes_be(s: &Sc) -> [u8; 32] {
    limbs_to_be(s)
}

/// 32바이트 big-endian → Fn 원소 (mod n 감산으로 범위 보정).
pub(crate) fn sc_from_bytes_be_reduce(b: &[u8; 32]) -> Sc {
    let s = limbs_from_be(b);
    // s ∈ [0, 2^256) — n 보다 크면 한 번 감산
    sub_n_if_ge(&s, 0)
}

/// 32바이트 big-endian → Fn 원소. 값 ≥ n 이면 None.
pub(crate) fn sc_from_bytes_be_strict(b: &[u8; 32]) -> Option<Sc> {
    let s = limbs_from_be(b);
    // s - n 을 시도해 borrow 없으면 s >= n (차는 쓰지 않고 borrow 만 본다)
    let mut br = 0u64;
    for i in 0..4 {
        let (_, bb) = sbb(s[i], N[i], br);
        br = bb;
    }
    if br == 0 {
        return None; // s >= n
    }
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::N;

    #[test]
    fn sc_add_basic() {
        assert_eq!(sc_add(&[1, 0, 0, 0], &[2, 0, 0, 0]), [3, 0, 0, 0]);
    }

    #[test]
    fn sc_add_wraps_at_n() {
        let mut nm1 = N;
        nm1[0] -= 1;
        assert_eq!(sc_add(&nm1, &[1, 0, 0, 0]), [0, 0, 0, 0]);
    }

    #[test]
    fn sc_sub_underflow() {
        let mut expected = N;
        expected[0] -= 1;
        assert_eq!(sc_sub(&[0; 4], &[1, 0, 0, 0]), expected);
    }

    #[test]
    fn sc_mul_one_identity() {
        let a = [0xdead_beef_cafe_babeu64, 0x1234_5678, 0xabcdu64, 0x1u64];
        assert_eq!(sc_mul(&a, &[1, 0, 0, 0]), a);
    }

    #[test]
    fn sc_mul_n_minus_1_squared_is_one() {
        let mut nm1 = N;
        nm1[0] -= 1;
        // (n-1)^2 = n^2 - 2n + 1 ≡ 1 mod n — Barrett 정확성 카나리
        assert_eq!(sc_mul(&nm1, &nm1), [1, 0, 0, 0]);
    }

    /// Barrett 의 `r_high == 1` 경로 (x - q3·n ∈ [2^256, 2n)) — carry=1 로 sub_n_if_ge.
    /// 기존 sc_mul 벡터는 모두 r_high == 0 이다 (무작위 입력의 약 10% 만 이 경로).
    /// Python: q = (a*b*mu) >> 512; (a*b - q*n) >> 256 == 1.
    #[test]
    fn sc_mul_barrett_r_high_set() {
        let a: Sc = [0x9260_95dd_d272_915e, 0x814c_3e89_52da_8a0d,
                     0x2f02_19cb_8261_1778, 0xfe87_f48b_be2b_ff87];
        let b: Sc = [0xf1bd_43b5_4e79_2900, 0x607d_ed61_3480_5366,
                     0x549c_274a_c05d_fb0e, 0xfcc2_6385_f439_c611];
        let expected: Sc = [0xa98d_1665_2417_4881, 0x1c1d_6188_5888_0f2b,
                            0x2522_0d60_c9e6_e1f8, 0x281c_28c5_d4f4_2b01];
        assert_eq!(sc_mul(&a, &b), expected);
        assert_eq!(sc_mul(&b, &a), expected);
    }

    #[test]
    fn sc_inv_roundtrip() {
        let a = [7u64, 0, 0, 0];
        assert_eq!(sc_mul(&a, &sc_inv(&a)), [1, 0, 0, 0]);
    }

    #[test]
    fn sc_inv_roundtrip_large() {
        let a = [0x1234_5678_9abc_def0u64, 0xfedc_ba98_7654_3210, 7, 0x1111];
        assert_eq!(sc_mul(&a, &sc_inv(&a)), [1, 0, 0, 0]);
    }

    #[test]
    fn sc_from_bytes_be_strict_rejects_n() {
        let bytes_of_n: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
            0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
        ];
        assert!(sc_from_bytes_be_strict(&bytes_of_n).is_none());
        let mut nm1 = bytes_of_n;
        nm1[31] -= 1; // n - 1
        assert!(sc_from_bytes_be_strict(&nm1).is_some());
    }

    /// BE 바이트 ↔ limb 코덱 고정: sc_/fe_ 양쪽이 같은 값을 같은 limb 으로 풀고 같은
    /// 바이트로 되돌린다. 값은 n-1 (n, p 모두보다 작아 strict 디코더가 받아들인다).
    #[test]
    fn limb_codec_roundtrip_and_known_value() {
        use super::super::field::{fe_from_bytes_be_strict, fe_to_bytes_be};
        let n_be: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
            0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
        ];
        let mut nm1_be = n_be;
        nm1_be[31] -= 1;
        let mut nm1 = N;
        nm1[0] -= 1;

        assert_eq!(sc_from_bytes_be_strict(&nm1_be), Some(nm1));
        assert_eq!(sc_from_bytes_be_reduce(&nm1_be), nm1);
        assert_eq!(fe_from_bytes_be_strict(&nm1_be), Some(nm1));
        assert_eq!(sc_to_bytes_be(&nm1), nm1_be);
        assert_eq!(fe_to_bytes_be(&nm1), nm1_be);

        // n 자체: strict 는 거부, reduce 는 0.
        assert!(sc_from_bytes_be_strict(&n_be).is_none());
        assert_eq!(sc_from_bytes_be_reduce(&n_be), [0u64; 4]);

        // 범위 검사가 없는 원시 코덱은 n 도 그대로 왕복한다.
        assert_eq!(limbs_from_be(&n_be), N);
        assert_eq!(limbs_to_be(&N), n_be);
    }

    #[test]
    fn sc_be_roundtrip() {
        let s = [
            0xdead_beef_cafe_babeu64,
            0x1234_5678_9abc_def0,
            0xfedcu64,
            0x42u64,
        ];
        let be = sc_to_bytes_be(&s);
        let back = sc_from_bytes_be_reduce(&be);
        assert_eq!(back, s);
    }

    #[test]
    fn sc_mul_python_cross_check() {
        // Python: n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
        //         c = (a * b) % n
        let vectors: &[(Sc, Sc, Sc)] = &[
            // v1: random-ish pair
            (
                [0x0102_0304_0506_0708u64, 0xdead_beef_cafe_babeu64,
                 0xfedc_ba09_8765_4321u64, 0x1234_5678_90ab_cdefu64],
                [0xe124_8bd9_aca9_246fu64, 0xc11c_686a_bd58_2423u64,
                 0xeeee_ffff_0000_1113u64, 0xaaab_bbc6_cccd_ddd3u64],
                [0x730e_9b22_1875_3b56u64, 0xe7f4_3b8a_c3f0_48feu64,
                 0xa15d_8c86_82e7_917fu64, 0xc38c_032c_e1bf_aba8u64],
            ),
            // v2: 2 × (n-1) ≡ n-2 mod n
            (
                [0x0000_0000_0000_0002u64, 0, 0, 0],
                [0xf3b9_cac2_fc63_2550u64, 0xbce6_faad_a717_9e84u64,
                 0xffff_ffff_ffff_ffffu64, 0xffff_ffff_0000_0000u64],
                [0xf3b9_cac2_fc63_254fu64, 0xbce6_faad_a717_9e84u64,
                 0xffff_ffff_ffff_ffffu64, 0xffff_ffff_0000_0000u64],
            ),
            // v3: large operands
            (
                [0x3333_3333_4444_4444u64, 0x1111_1111_2222_2222u64,
                 0x0123_4567_89ab_cdefu64, 0x9876_5432_10fe_dcbau64],
                [0x5555_5555_5555_5555u64, 0xaaaa_aaaa_aaaa_aaaau64,
                 0x0123_4567_89ab_cdefu64, 0xfedc_ba98_7654_3210u64],
                [0x8bf7_937f_7be6_1ae2u64, 0xc565_1ef0_da3b_1820u64,
                 0xcf2f_2cf4_0147_941bu64, 0x76bb_1707_a0f0_e027u64],
            ),
            // v4: (n-3) × (n-5) ≡ 15 mod n
            (
                [0xf3b9_cac2_fc63_254eu64, 0xbce6_faad_a717_9e84u64,
                 0xffff_ffff_ffff_ffffu64, 0xffff_ffff_0000_0000u64],
                [0xf3b9_cac2_fc63_254cu64, 0xbce6_faad_a717_9e84u64,
                 0xffff_ffff_ffff_ffffu64, 0xffff_ffff_0000_0000u64],
                [0x0000_0000_0000_000fu64, 0, 0, 0],
            ),
        ];
        for (i, (a, b, expected)) in vectors.iter().enumerate() {
            assert_eq!(&sc_mul(a, b), expected, "벡터 {i} 실패");
        }
    }
}
