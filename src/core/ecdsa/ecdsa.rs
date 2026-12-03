//! ECDSA P-256 서명 / 검증 (FIPS 186-4 §6.4 + RFC 6979 결정적 k).

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::core::ecdsa::p256::field::{Fe, fe_to_bytes_be, fe_from_bytes_be_strict};
use crate::core::ecdsa::p256::scalar::{
    Sc, sc_add, sc_mul, sc_inv, sc_is_zero,
    sc_from_bytes_be_reduce, sc_from_bytes_be_strict, sc_to_bytes_be,
};
use crate::core::ecdsa::p256::point::{JacPoint, AffinePoint};
use crate::core::ecdsa::p256::scalar_mul::scalar_mul;
use crate::core::ecdsa::p256::scrub_dead_stack;
use crate::core::ecdsa::rfc6979::generate_k_p256_sha256;
use crate::core::hash::sha256;

// ── 타입 정의 ──────────────────────────────────────────────────────────────

/// ECDSA P-256 키 쌍. 비밀키 d는 Zeroize+ZeroizeOnDrop 보호.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EcdsaP256KeyPair {
    d: Sc,
    #[zeroize(skip)]
    q_x: Fe,
    #[zeroize(skip)]
    q_y: Fe,
}

/// ECDSA P-256 공개키.
#[derive(Clone, Copy, Debug)]
pub struct EcdsaP256PublicKey {
    pub(crate) q_x: Fe,
    pub(crate) q_y: Fe,
}

/// ECDSA P-256 서명 (r, s).
#[derive(Clone, Copy, Debug)]
pub struct EcdsaP256Signature {
    pub(crate) r: Sc,
    pub(crate) s: Sc,
}

// ── EcdsaP256KeyPair ────────────────────────────────────────────────────────

impl EcdsaP256KeyPair {
    /// 비밀키 d (BE 32 bytes, d ∈ [1, n))로 키 쌍 생성. Q = d·G 계산.
    ///
    /// **F1 — `pub(crate)`**: 승인 암호 서비스(및 CSP 반입)는 반드시 `CryptoEngine`
    /// 을 거쳐야 한다 (KS X ISO/IEC 19790 — 자가시험 통과 전 서비스 금지 /
    /// ErrorCritical 시 전 서비스 금지). 외부 진입점은 `CryptoEngine::ecdsa_p256_sign`.
    pub(crate) fn from_private_be(d_be: &[u8; 32]) -> Result<Self, &'static str> {
        let out = Self::from_private_inner(d_be);
        // 본문 프레임 전체(이름 없는 d 사본·spill 슬롯 포함)와 그 아래 피호출자 프레임을 덮는다.
        scrub_dead_stack();
        out
    }

    /// `from_private_be` 본문. `#[inline(never)]` — 래퍼에 합쳐지면 이 프레임이 래퍼의
    /// 살아 있는 프레임이 되어 스택 소거가 닿지 않는다.
    #[inline(never)]
    fn from_private_inner(d_be: &[u8; 32]) -> Result<Self, &'static str> {
        let mut d = sc_from_bytes_be_strict(d_be).ok_or("d >= n")?;
        if sc_is_zero(&d) {
            return Err("d == 0");
        }
        let g = JacPoint::generator();
        let mut q_jac = scalar_mul(&d, &g);
        let q_aff = q_jac.to_affine();
        // d·G 의 Jacobian Z 는 공개 Q 와 결합하면 d 의 비트를 흘린다 (사영좌표 누출) —
        // ECDH 의 공유점 소거(ecdh.rs S-8)와 같은 이유로 사용 직후 소거.
        q_jac.zeroize_coords();
        let out = Self {
            d,
            q_x: q_aff.x(),
            q_y: q_aff.y(),
        };
        // `Sc` 는 Copy — `Self` 로 복사된 뒤에도 지역 사본이 스택에 남으므로 명시 소거
        // (`Self.d` 는 ZeroizeOnDrop 이 처리). 스택 잔류 소거는 best-effort 다: 컴파일러가
        // 만드는 이동 사본까지 safe Rust 로 통제할 수는 없다.
        d.zeroize();
        Ok(out)
    }

    /// 공개키 반환. **F1 — `pub(crate)`** (외부는 `CryptoEngine` 경유).
    pub(crate) fn public_key(&self) -> EcdsaP256PublicKey {
        EcdsaP256PublicKey { q_x: self.q_x, q_y: self.q_y }
    }

    /// 메시지를 SHA-256 해싱 후 RFC 6979 결정적 k 로 서명.
    ///
    /// r==0 또는 s==0 (확률 ~2^-256, 사실상 도달 불가) 이면 `Err` 반환 — 패닉 금지
    /// (KCMVP 무패닉 규칙). 결정적 RFC 6979 는 동일 입력에 동일 k 를 산출하므로 단순
    /// 재호출은 무한루프가 되어 재시도 대신 fail-safe 거부한다.
    /// **F1 — `pub(crate)`**: 외부 진입점은 `CryptoEngine::ecdsa_p256_sign` (FSM 게이트).
    pub(crate) fn sign_deterministic(&self, msg: &[u8]) -> Result<EcdsaP256Signature, &'static str> {
        let out = self.sign_inner(msg);
        // 본문 프레임 전체(spill 슬롯 포함)와 그 아래 피호출자 프레임 — RFC 6979 HMAC 상태,
        // k·G 부분 배수, Barrett 중간값 — 을 덮는다. 반환값 (r, s) 는 공개 출력.
        scrub_dead_stack();
        out
    }

    /// `sign_deterministic` 본문. `#[inline(never)]` — `from_private_inner` 와 같은 이유.
    #[inline(never)]
    fn sign_inner(&self, msg: &[u8]) -> Result<EcdsaP256Signature, &'static str> {
        let h = sha256(msg);
        let z = sc_from_bytes_be_reduce(&h);
        let mut d_be = sc_to_bytes_be(&self.d);

        let mut k = match generate_k_p256_sha256(&d_be, &h) {
            Ok(k) => k,
            Err(_) => {
                d_be.zeroize();
                return Err("ECDSA_NONCE_GEN_FAIL");
            }
        };

        let g = JacPoint::generator();
        let mut r_jac = scalar_mul(&k, &g);
        let r_aff = r_jac.to_affine();
        // k·G 의 Jacobian Z 는 공개 r 과 결합하면 nonce k 의 비트를 흘린다 (사영좌표
        // 누출) — ECDH 의 공유점 소거(ecdh.rs S-8)와 같은 이유로 사용 직후 소거.
        r_jac.zeroize_coords();

        // r = X1 mod n
        let x1_bytes = fe_to_bytes_be(&r_aff.x());
        let mut r = sc_from_bytes_be_reduce(&x1_bytes);

        // s = k^-1 · (z + d·r) mod n
        let mut dr = sc_mul(&self.d, &r);
        let mut z_plus_dr = sc_add(&z, &dr);
        let mut k_inv = sc_inv(&k);
        let mut s = sc_mul(&k_inv, &z_plus_dr);

        // 비밀키·nonce 파생 중간값 소거 — 정상/오류 경로 모두 (서명 (r,s) 는 공개 출력).
        // (r,s 는 이미 확정된 값으로 아래 소거와 무관.)
        d_be.zeroize();
        k.zeroize();
        dr.zeroize();
        z_plus_dr.zeroize();
        k_inv.zeroize();

        // FIPS 186-4 §6.4 / RFC 6979 §3.2 — r==0 or s==0 → 유효하지 않은 서명.
        if sc_is_zero(&r) || sc_is_zero(&s) {
            return Err("ECDSA_DEGENERATE_RS");
        }

        let mut sig = EcdsaP256Signature { r, s };
        // E-2 sign-then-verify 결함 대응: 결정적 RFC 6979 nonce 는 차분 fault 공격에 취약
        // (같은 k 로 정상/결함 서명 1쌍 → d 복구). 반환 전 자기 서명을 자기 공개키로 검증해
        // 연산 결함(HW glitch)으로 오염된 서명을 절대 내보내지 않는다.
        if !EcdsaP256::verify(&self.public_key(), msg, &sig) {
            // 결함으로 오염된 (r,s) 는 정상 서명과 짝지어지면 d 를 복구시키는 값이다 —
            // 내보내지 않는 것에 더해 지역 사본 셋(r, s, sig) 을 모두 소거한다.
            r.zeroize();
            s.zeroize();
            sig.r.zeroize();
            sig.s.zeroize();
            return Err("ECDSA_SIGN_VERIFY_MISMATCH");
        }
        Ok(sig)
    }
}

// ── EcdsaP256PublicKey ──────────────────────────────────────────────────────

impl EcdsaP256PublicKey {
    /// 공개키 Q = (qx, qy) 를 BE 바이트에서 파싱. 좌표 범위 + 곡선 위 여부 검증.
    pub fn from_affine_be(qx_be: &[u8; 32], qy_be: &[u8; 32]) -> Result<Self, &'static str> {
        let q_x = fe_from_bytes_be_strict(qx_be).ok_or("Qx >= p")?;
        let q_y = fe_from_bytes_be_strict(qy_be).ok_or("Qy >= p")?;
        let pt = AffinePoint::from_affine_be_unchecked(q_x, q_y);
        if !pt.is_on_curve() {
            return Err("점이 곡선 위에 없음");
        }
        Ok(Self { q_x, q_y })
    }

    /// 공개키 좌표를 BE 바이트로 반환.
    pub fn to_affine_be(&self) -> ([u8; 32], [u8; 32]) {
        (fe_to_bytes_be(&self.q_x), fe_to_bytes_be(&self.q_y))
    }
}

// ── EcdsaP256Signature ──────────────────────────────────────────────────────

impl EcdsaP256Signature {
    /// (r, s) BE 바이트로 서명 파싱. r, s ∈ [1, n) 검증.
    pub fn from_be(r_be: &[u8; 32], s_be: &[u8; 32]) -> Result<Self, &'static str> {
        let r = sc_from_bytes_be_strict(r_be).ok_or("r >= n")?;
        if sc_is_zero(&r) { return Err("r == 0"); }
        let s = sc_from_bytes_be_strict(s_be).ok_or("s >= n")?;
        if sc_is_zero(&s) { return Err("s == 0"); }
        Ok(Self { r, s })
    }

    pub fn r_be(&self) -> [u8; 32] { sc_to_bytes_be(&self.r) }
    pub fn s_be(&self) -> [u8; 32] { sc_to_bytes_be(&self.s) }
}

// ── EcdsaP256 (verify) ──────────────────────────────────────────────────────

pub struct EcdsaP256;

impl EcdsaP256 {
    /// FIPS 186-4 §6.4 서명 검증.
    /// **F1 — `pub(crate)`**: 외부 진입점은 `CryptoEngine::ecdsa_p256_verify`.
    pub(crate) fn verify(pk: &EcdsaP256PublicKey, msg: &[u8], sig: &EcdsaP256Signature) -> bool {
        // 1. r, s 범위 — from_be 생성 경로에서 이미 검증되지만, 방어적으로 재확인.
        if sc_is_zero(&sig.r) || sc_is_zero(&sig.s) { return false; }

        // 2. z = H(m) mod n
        let h = sha256(msg);
        let z = sc_from_bytes_be_reduce(&h);

        // 3. w = s^-1 mod n
        let w = sc_inv(&sig.s);

        // 4. u1 = z·w, u2 = r·w
        let u1 = sc_mul(&z, &w);
        let u2 = sc_mul(&sig.r, &w);

        // 5. (X1, Y1) = u1·G + u2·Q
        let g = JacPoint::generator();
        let q = JacPoint::from_affine(&AffinePoint::from_affine_be_unchecked(pk.q_x, pk.q_y));

        let p1 = scalar_mul(&u1, &g);
        let p2 = scalar_mul(&u2, &q);
        let sum = p1.add(&p2);

        if sum.is_identity() { return false; }

        let aff = sum.to_affine();
        // 6. v = X1 mod n; valid iff v == r
        let x1_bytes = fe_to_bytes_be(&aff.x());
        let v = sc_from_bytes_be_reduce(&x1_bytes);
        v == sig.r
    }
}

// ── 테스트 ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6979 A.2.5 P-256 + SHA-256 "sample" 메시지의 결정적 서명.
    const PRIVATE_KEY_BE: [u8; 32] = [
        0xC9,0xAF,0xA9,0xD8,0x45,0xBA,0x75,0x16,
        0x6B,0x5C,0x21,0x57,0x67,0xB1,0xD6,0x93,
        0x4E,0x50,0xC3,0xDB,0x36,0xE8,0x9B,0x12,
        0x7B,0x8A,0x62,0x2B,0x12,0x0F,0x67,0x21,
    ];
    const PUBLIC_X_BE: [u8; 32] = [
        0x60,0xFE,0xD4,0xBA,0x25,0x5A,0x9D,0x31,
        0xC9,0x61,0xEB,0x74,0xC6,0x35,0x6D,0x68,
        0xC0,0x49,0xB8,0x92,0x3B,0x61,0xFA,0x6C,
        0xE6,0x69,0x62,0x2E,0x60,0xF2,0x9F,0xB6,
    ];
    const PUBLIC_Y_BE: [u8; 32] = [
        0x79,0x03,0xFE,0x10,0x08,0xB8,0xBC,0x99,
        0xA4,0x1A,0xE9,0xE9,0x56,0x28,0xBC,0x64,
        0xF2,0xF1,0xB2,0x0C,0x2D,0x7E,0x9F,0x51,
        0x77,0xA3,0xC2,0x94,0xD4,0x46,0x22,0x99,
    ];
    /// "sample" + SHA-256 결정적 서명 — RFC 6979 A.2.5
    const SAMPLE_R_BE: [u8; 32] = [
        0xEF,0xD4,0x8B,0x2A,0xAC,0xB6,0xA8,0xFD,
        0x11,0x40,0xDD,0x9C,0xD4,0x5E,0x81,0xD6,
        0x9D,0x2C,0x87,0x7B,0x56,0xAA,0xF9,0x91,
        0xC3,0x4D,0x0E,0xA8,0x4E,0xAF,0x37,0x16,
    ];
    const SAMPLE_S_BE: [u8; 32] = [
        0xF7,0xCB,0x1C,0x94,0x2D,0x65,0x7C,0x41,
        0xD4,0x36,0xC7,0xA1,0xB6,0xE2,0x9F,0x65,
        0xF3,0xE9,0x00,0xDB,0xB9,0xAF,0xF4,0x06,
        0x4D,0xC4,0xAB,0x2F,0x84,0x3A,0xCD,0xA8,
    ];
    /// "test" + SHA-256 — RFC 6979 A.2.5
    const TEST_R_BE: [u8; 32] = [
        0xF1,0xAB,0xB0,0x23,0x51,0x83,0x51,0xCD,
        0x71,0xD8,0x81,0x56,0x7B,0x1E,0xA6,0x63,
        0xED,0x3E,0xFC,0xF6,0xC5,0x13,0x2B,0x35,
        0x4F,0x28,0xD3,0xB0,0xB7,0xD3,0x83,0x67,
    ];
    const TEST_S_BE: [u8; 32] = [
        0x01,0x9F,0x41,0x13,0x74,0x2A,0x2B,0x14,
        0xBD,0x25,0x92,0x6B,0x49,0xC6,0x49,0x15,
        0x5F,0x26,0x7E,0x60,0xD3,0x81,0x4B,0x4C,
        0x0C,0xC8,0x42,0x50,0xE4,0x6F,0x00,0x83,
    ];

    #[test]
    fn rfc6979_a25_sample_signature() {
        let kp = EcdsaP256KeyPair::from_private_be(&PRIVATE_KEY_BE).unwrap();
        // 공개키도 검증 — d·G 가 RFC 6979 A.2.5 가 명시한 Qx, Qy 와 일치.
        let pk = kp.public_key();
        let (qx, qy) = pk.to_affine_be();
        assert_eq!(qx, PUBLIC_X_BE, "Q.x mismatch");
        assert_eq!(qy, PUBLIC_Y_BE, "Q.y mismatch");

        let sig = kp.sign_deterministic(b"sample").unwrap();
        assert_eq!(sig.r_be(), SAMPLE_R_BE, "r mismatch");
        assert_eq!(sig.s_be(), SAMPLE_S_BE, "s mismatch");
    }

    #[test]
    fn rfc6979_a25_test_signature() {
        let kp = EcdsaP256KeyPair::from_private_be(&PRIVATE_KEY_BE).unwrap();
        let sig = kp.sign_deterministic(b"test").unwrap();
        assert_eq!(sig.r_be(), TEST_R_BE);
        assert_eq!(sig.s_be(), TEST_S_BE);
    }

    #[test]
    fn verify_self_signed_sample() {
        let kp = EcdsaP256KeyPair::from_private_be(&PRIVATE_KEY_BE).unwrap();
        let sig = kp.sign_deterministic(b"sample").unwrap();
        assert!(EcdsaP256::verify(&kp.public_key(), b"sample", &sig));
    }

    #[test]
    fn verify_rejects_tampered_message() {
        let kp = EcdsaP256KeyPair::from_private_be(&PRIVATE_KEY_BE).unwrap();
        let sig = kp.sign_deterministic(b"sample").unwrap();
        assert!(!EcdsaP256::verify(&kp.public_key(), b"Sample", &sig));
        assert!(!EcdsaP256::verify(&kp.public_key(), b"sample.", &sig));
        assert!(!EcdsaP256::verify(&kp.public_key(), b"", &sig));
    }

    #[test]
    fn verify_rejects_tampered_signature() {
        let kp = EcdsaP256KeyPair::from_private_be(&PRIVATE_KEY_BE).unwrap();
        let sig = kp.sign_deterministic(b"sample").unwrap();
        let mut r = sig.r_be();
        r[31] ^= 1;
        let bad = EcdsaP256Signature::from_be(&r, &sig.s_be()).unwrap();
        assert!(!EcdsaP256::verify(&kp.public_key(), b"sample", &bad));
        let mut s = sig.s_be();
        s[0] ^= 1;
        let bad = EcdsaP256Signature::from_be(&sig.r_be(), &s).unwrap();
        assert!(!EcdsaP256::verify(&kp.public_key(), b"sample", &bad));
    }

    #[test]
    fn verify_rejects_zero_r_or_s() {
        let zero = [0u8; 32];
        let one  = { let mut b = [0u8; 32]; b[31] = 1; b };
        assert!(EcdsaP256Signature::from_be(&zero, &one).is_err());
        assert!(EcdsaP256Signature::from_be(&one, &zero).is_err());
    }

    #[test]
    fn verify_rejects_out_of_range_r_or_s() {
        // n in BE — must be rejected
        let n_be = [
            0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,
            0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
            0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,
            0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x51,
        ];
        let one = { let mut b = [0u8; 32]; b[31] = 1; b };
        assert!(EcdsaP256Signature::from_be(&n_be, &one).is_err());
        assert!(EcdsaP256Signature::from_be(&one, &n_be).is_err());
    }

    /// d ∈ [1, n) 범위 밖 (0, n) 은 키 쌍 생성 단계에서 거부되어야 한다.
    #[test]
    fn from_private_be_rejects_zero_and_n() {
        let n_be = [
            0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,
            0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
            0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,
            0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x51,
        ];
        assert_eq!(EcdsaP256KeyPair::from_private_be(&[0u8; 32]).err(), Some("d == 0"));
        assert_eq!(EcdsaP256KeyPair::from_private_be(&n_be).err(), Some("d >= n"));
        // n - 1 은 유효한 최대 비밀키.
        let mut nm1 = n_be;
        nm1[31] -= 1;
        assert!(EcdsaP256KeyPair::from_private_be(&nm1).is_ok());
    }

    #[test]
    fn pubkey_rejects_off_curve() {
        let qx = [1u8; 32];
        let qy = [1u8; 32];
        assert!(EcdsaP256PublicKey::from_affine_be(&qx, &qy).is_err());
    }

    // ── 헬퍼 ────────────────────────────────────────────────────────────────
    fn parse_hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }
    fn parse_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // ── verify 특수 경로 고정 벡터 ──────────────────────────────────────────
    // 수작업 P-256 산술의 드문 분기들을 **결정적으로** 통과시키는 벡터.
    // 순수 Python affine EC 참조 구현으로 생성·교차검증 (2026-12), 상수로 고정.

    /// verify 5단계의 두 항 u1·G, u2·Q 를 그대로 재현 (특수 경로 도달 여부 확인용).
    fn verify_terms(pk: &EcdsaP256PublicKey, msg: &[u8], sig: &EcdsaP256Signature) -> (JacPoint, JacPoint) {
        let z = sc_from_bytes_be_reduce(&sha256(msg));
        let w = sc_inv(&sig.s);
        let u1 = sc_mul(&z, &w);
        let u2 = sc_mul(&sig.r, &w);
        let g = JacPoint::generator();
        let q = JacPoint::from_affine(&AffinePoint::from_affine_be_unchecked(pk.q_x, pk.q_y));
        (scalar_mul(&u1, &g), scalar_mul(&u2, &q))
    }

    /// A: x1 = (u1·G + u2·Q).x ≥ n — `v = X1 mod n` 감산이 실제로 일어나는 경우. 수락.
    #[test]
    fn verify_accepts_when_x1_ge_n() {
        let pk = EcdsaP256PublicKey::from_affine_be(
            &parse_hex32("0a2d836e5d12e12df9d839efd62b52d0838d79371b8339dcf8a1c0fd21ebf480"),
            &parse_hex32("63bb26a0ebc595077bb8ec0d5e077f5a185bc5379494a94f5e5c992bf8e6d1bb"),
        ).unwrap();
        let sig = EcdsaP256Signature::from_be(
            &parse_hex32("0000000000000000000000000000000000000000000000000000000000000003"),
            &parse_hex32("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"),
        ).unwrap();
        let msg = b"x1>=n edge";

        // 전제 확인: x1 ∈ [n, p) 이고 x1 - n == r.
        let (p1, p2) = verify_terms(&pk, msg, &sig);
        let x1_be = fe_to_bytes_be(&p1.add(&p2).to_affine().x());
        assert!(sc_from_bytes_be_strict(&x1_be).is_none(), "벡터가 x1 >= n 경로를 타지 않음");
        assert_eq!(sc_from_bytes_be_reduce(&x1_be), sig.r);

        assert!(EcdsaP256::verify(&pk, msg, &sig));
    }

    /// B: u1·G == u2·Q — 마지막 `p1.add(&p2)` 가 doubling select 를 타는 경우. 수락.
    #[test]
    fn verify_accepts_when_u1g_equals_u2q() {
        let pk = EcdsaP256PublicKey::from_affine_be(
            &parse_hex32("90e89446890976721594eec70c45b5d8a93a4e6de34aeef862843869daa2df27"),
            &parse_hex32("f5f7637ee4d0be334871d41e622ed1a16de762ff24cebe1e746a58e815e3be3b"),
        ).unwrap();
        let sig = EcdsaP256Signature::from_be(
            &parse_hex32("da0aacbbad52e4860423c13afebca3c91dbdd7b5eb97e3a4d1ca8fb9c35b0c6e"),
            &parse_hex32("02eefd48734e656a68454e717016a6ce2f7a9e1f9c5a3bcf086751acb8a910ae"),
        ).unwrap();
        let msg = b"u1G==u2Q edge";

        let (p1, p2) = verify_terms(&pk, msg, &sig);
        assert_eq!(p1.to_affine(), p2.to_affine(), "벡터가 P == Q 경로를 타지 않음");

        assert!(EcdsaP256::verify(&pk, msg, &sig));
    }

    /// C: u1·G == -(u2·Q) — 합이 무한원점. 거부 (`sum.is_identity()`).
    #[test]
    fn verify_rejects_when_sum_is_identity() {
        let pk = EcdsaP256PublicKey::from_affine_be(
            &parse_hex32("90e89446890976721594eec70c45b5d8a93a4e6de34aeef862843869daa2df27"),
            &parse_hex32("0a089c801b2f41cdb78e2be19dd12e5e92189d01db3141e18b95a717ea1c41c4"),
        ).unwrap();
        let sig = EcdsaP256Signature::from_be(
            &parse_hex32("da0aacbbad52e4860423c13afebca3c91dbdd7b5eb97e3a4d1ca8fb9c35b0c6e"),
            &parse_hex32("1111111111111111111111111111111111111111111111111111111111111111"),
        ).unwrap();
        let msg = b"u1G==u2Q edge";

        let (p1, p2) = verify_terms(&pk, msg, &sig);
        assert!(p1.add(&p2).is_identity(), "벡터가 무한원점 합 경로를 타지 않음");

        assert!(!EcdsaP256::verify(&pk, msg, &sig));
    }

    /// Python `cryptography` (OpenSSL backend) 가 생성한 5개 독립 벡터.
    ///
    /// 검증 방향 (Task 11):
    /// 1. `from_private_be(d)` → 공개키 Q 가 Python 계산과 일치
    /// 2. Python 비결정적 (r,s) 를 우리 `verify` 가 수락
    /// 3. 우리 결정적 (r,s) 가 같은 Q 아래 우리 `verify` 를 통과
    #[test]
    fn openssl_python_signed_vectors_verify() {
        // (d_hex, qx_hex, qy_hex, msg_hex, r_hex, s_hex)
        // 벡터 생성: `python3 /tmp/gen_ecdsa_vectors.py` (2026-04-24)
        let raw: &[(&str, &str, &str, &str, &str, &str)] = &[
            (
                "fdd2821487b9496acff65fd12e079d79688b361cb330ac7b187e185c371ca3c6",
                "7fc5993e524d6ef817c6dbed2483ab197a77b1210ad789fb26e5ae41aa83b6e9",
                "258df9c99c9f5cf9b6ab2f5015dc28423d207320eb61431d2c0f340b6f652778",
                "74468c6dc34b7beb13fa7a8ce520a82f",
                "62aa7b113c2dde4cdef2bdf8c44b40aeafce2fed946b74a697b97af6a5c2e49c",
                "b6c8443ce4d7fb124583eec5d9e28041fc05c5b541bdd5289454ef7e23345edd",
            ),
            (
                "17f485c66334363c3d1dcb47ebd6a74db9a15c4077c45672ab684e8b6f9f4c0b",
                "9ce98295823ddaa012d687d3f04beaa9c3db7472fa5f34c1701f09ede9940620",
                "d2b8649c7dd0706170ab13f2d276012b1f71359a0d2caa5618e8da1cf10906c6",
                "007cc44ddcecff4c5b3ede554f75ca470f0a56e6f18965bf",
                "ac420b4cf5199f7f20b8ff139e296ea61d27ed89d6ca0769b51841545addcb3c",
                "a809c0966e47239c3ed3f701349339e269d11179fe87b0cd08ca8a5f53836f27",
            ),
            (
                "0d6aec9d963168a275fade95abfd7b9a99798dd3f947778bb757b12e3c10cd94",
                "827e3e92ef10728ccbd8a85e167658589f8ce5033582cda5e3753d6ec91f03c0",
                "522dcf89f289a6ffa7b5409b60b84b4e3a6b7d360e555009ecf913bcbfa320c1",
                "a391fa336abefa2a21ea6fef07b772feabd90cc4342676253a21371cdab2f9c3",
                "fa6340b8fc178975de959f3a3b3f5f9c10625dbb55bc240b5843db1b2a3088c4",
                "5d4688c4262a0cab1545ac7a2d5fec7702fc12c522d0e9c7cdffeb7e127e5a7c",
            ),
            (
                "b256ecf34b00965a4bb9244ccce83e126dab1c9778952c747442dcbf78641cde",
                "990aaa05a2d1377604555106eb5b9e9108951ece85906c461d1ada47053087ff",
                "6bf4abb1be1e80c4c8b7aa0604dd11ed4a62911cf56d26431732851e9ba4bf86",
                "56f081419a1a8f10d871109046d774be0b327fbd821d704086ba3cdf6c94b808794e53d70e1470a0",
                "706fc084a29e385faf7bb22c554ffc10942fadd1d403dd8048d7b99e02f652a5",
                "6edd592c15b7780d8ed998b7de96ed5a81b1e1188e2ed0ba17b8330f8181c45a",
            ),
            (
                "22df174b22028f80d409267939cae6a0583d64af53284fcb827cf31c720dd6b4",
                "1aeb25904bbe85c8a1124ac4e30299b79562bf875d0dd76c070414b8fcab8c8f",
                "a050f407c050b8d540b8da7b60fbac8b5c7ac839295122a5bab30d7fa1fa7bdd",
                "d06db0936ad14031c8a9835f7b464f6b875683389d26bd8af436fb4933993d86a71c4cd09794807f47803f42aa16867a",
                "58d97c4211eca75d4c6f13c2d9a913dd202ddbb38abb44314426716b0e07aa0f",
                "6faa79577bba61b98d95602eb5c5f7fecec52e96e568dbb23934a8dff5be7d7b",
            ),
        ];

        for (i, &(d_hex, qx_hex, qy_hex, msg_hex, r_hex, s_hex)) in raw.iter().enumerate() {
            let d   = parse_hex32(d_hex);
            let qx  = parse_hex32(qx_hex);
            let qy  = parse_hex32(qy_hex);
            let msg = parse_hex(msg_hex);
            let r   = parse_hex32(r_hex);
            let s   = parse_hex32(s_hex);

            // 1. 우리 from_private_be(d) 가 동일한 Q 를 도출
            let kp = EcdsaP256KeyPair::from_private_be(&d)
                .unwrap_or_else(|e| panic!("벡터 {} from_private_be 실패: {}", i + 1, e));
            let (got_qx, got_qy) = kp.public_key().to_affine_be();
            assert_eq!(got_qx, qx, "벡터 {} Qx 불일치", i + 1);
            assert_eq!(got_qy, qy, "벡터 {} Qy 불일치", i + 1);

            // 2. Python 비결정적 (r,s) 를 우리 verify 가 수락
            let pk  = EcdsaP256PublicKey::from_affine_be(&qx, &qy)
                .unwrap_or_else(|e| panic!("벡터 {} 공개키 거부: {}", i + 1, e));
            let sig = EcdsaP256Signature::from_be(&r, &s)
                .unwrap_or_else(|e| panic!("벡터 {} 서명 거부: {}", i + 1, e));
            assert!(
                EcdsaP256::verify(&pk, &msg, &sig),
                "벡터 {} Python 서명이 우리 verify 를 통과하지 못함",
                i + 1
            );

            // 3. 우리 결정적 (r,s) 가 같은 Q 아래 우리 verify 를 통과
            let our_sig = kp.sign_deterministic(&msg).unwrap();
            assert!(
                EcdsaP256::verify(&pk, &msg, &our_sig),
                "벡터 {} 우리 결정적 서명이 verify 를 통과하지 못함",
                i + 1
            );
        }
    }

    /// Task 12: OpenSSL 이 우리 RFC 6979 A.2.5 표준 서명을 수락함을 회귀 고정.
    ///
    /// Out-of-band 확인 (2026-04-24):
    ///   `python3 /tmp/verify_our_sigs.py` → OUR_SIG_VERIFIED_BY_OPENSSL=YES
    ///
    /// 본 테스트는 우리 결정적 서명이 그 (r, s) 를 재현함을 단언해
    /// OpenSSL 호환성 회귀를 방지한다.
    #[test]
    fn openssl_accepts_our_rfc6979_sample_signature() {
        let kp = EcdsaP256KeyPair::from_private_be(&PRIVATE_KEY_BE).unwrap();
        let sig = kp.sign_deterministic(b"sample").unwrap();
        assert_eq!(sig.r_be(), SAMPLE_R_BE, "r 불일치 — OpenSSL 호환성 회귀");
        assert_eq!(sig.s_be(), SAMPLE_S_BE, "s 불일치 — OpenSSL 호환성 회귀");
        // OpenSSL 수락 여부는 위 주석의 out-of-band 실행 결과로 박제됨.
        // (r,s) 값이 바뀌면 OpenSSL verify 도 실패한다.
    }
}
