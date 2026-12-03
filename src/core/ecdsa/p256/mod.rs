//! NIST P-256 (secp256r1) — short Weierstrass y^2 = x^3 - 3x + b mod p.

pub mod field;
pub mod scalar;
pub mod point;
pub mod scalar_mul;

/// 죽은 스택 소거 길이 (u64 단위) — 16 KiB. ECDSA 경로 전체 프레임 합의 상한보다 커야
/// 한다 (scripts/check_ct_scalar_mul.sh (8c) 가 기계어에서 확인).
const SCRUB_WORDS: usize = 2048;

/// 호출자 프레임 **아래**의 죽은 스택을 0 으로 덮는다.
///
/// 이미 반환한 피호출자 프레임(fe_mul 의 512-bit 곱, add/double 의 중간 좌표, Barrett
/// 중간값, HMAC 임시 태그 …)과 컴파일러 spill 슬롯은 소스에서 이름으로 소거할 수 없다.
/// 이 함수의 프레임은 그 프레임들과 같은 주소 범위에 놓이므로, 지역 배열을 휘발성으로
/// 0 으로 쓰면 그 범위가 덮인다. 분기·비밀 의존 없음 (고정 길이).
///
/// `#[inline(never)]` 필수 — 인라인되면 배열이 호출자 프레임 안에 놓여 아무것도 덮지
/// 못한다. 호출자 **자신의** 프레임은 덮지 않는다 (지역 변수는 호출자가 직접 소거).
///
/// `extern "C"` 는 ABI 때문이 아니라 **nounwind** 를 얻기 위한 것이다. 다른 codegen unit 의
/// Rust 함수는 unwind 가능으로 취급되어, 호출자가 반환값(개인키를 담은 키 쌍)을 자기
/// 프레임에 받아 두었다가 반환 슬롯으로 복사한다 — 그 사본은 소거되지 않는다 (실측).
#[inline(never)]
pub(crate) extern "C" fn scrub_dead_stack() {
    use zeroize::Zeroize;
    let mut pad = [0u64; SCRUB_WORDS];
    pad[..].zeroize();
}

/// p = 2^256 - 2^224 + 2^192 + 2^96 - 1
pub(crate) const P: [u64; 4] = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];

/// 곡선 차수 n
pub(crate) const N: [u64; 4] = [
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];

/// b 계수
pub(crate) const B: [u64; 4] = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];

/// 생성원 G — x 좌표
pub(crate) const GX: [u64; 4] = [
    0xf4a1_3945_d898_c296,
    0x7703_7d81_2deb_33a0,
    0xf8bc_e6e5_63a4_40f2,
    0x6b17_d1f2_e12c_4247,
];

/// 생성원 G — y 좌표
pub(crate) const GY: [u64; 4] = [
    0xcbb6_4068_37bf_51f5,
    0x2bce_3357_6b31_5ece,
    0x8ee7_eb4a_7c0f_9e16,
    0x4fe3_42e2_fe1a_7f9b,
];

/// 32바이트 big-endian → 4 × u64 little-endian limb (범위 검사 없음).
/// `Fe` / `Sc` 가 공유하는 유일한 디코더 — 범위 검사는 호출 측 (`*_strict` / `*_reduce`).
///
/// `#[inline(always)]`: 이 코덱은 비밀(개인키 d, ECDH 공유 x)을 실어 나른다. 별도
/// 함수로 남으면 값 반환용 스택 사본이 하나 더 생기므로 호출 측에 반드시 펼친다.
#[inline(always)]
pub(super) fn limbs_from_be(b: &[u8; 32]) -> [u64; 4] {
    let mut s = [0u64; 4];
    for i in 0..4 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&b[i * 8..(i + 1) * 8]);
        // b[0..8] 이 최상위 limb (s[3]).
        s[3 - i] = u64::from_be_bytes(buf);
    }
    s
}

/// 4 × u64 little-endian limb → 32바이트 big-endian. `limbs_from_be` 의 역.
#[inline(always)]
pub(super) fn limbs_to_be(s: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        // limb[3] → out[0..8] (최상위)
        out[i * 8..(i + 1) * 8].copy_from_slice(&s[3 - i].to_be_bytes());
    }
    out
}
