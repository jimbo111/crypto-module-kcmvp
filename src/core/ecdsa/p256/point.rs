//! P-256 곡선 점 — Jacobian projective + affine 표현.

use super::field::*;
use super::{B, GX, GY};

/// Jacobian projective: (X, Y, Z) — affine = (X/Z^2, Y/Z^3). Z=0 ↔ 무한원점.
// Debug 는 테스트 빌드에서만 — 이 타입은 ECDH 공유점과 nonce 의존 k·G 를 담으므로,
// 운영 빌드에서 `{:?}` 로 로그·오류 경로에 limb 이 찍히는 일을 컴파일 단계에서 막는다.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug))]
pub(crate) struct JacPoint {
    pub(crate) x: Fe,
    pub(crate) y: Fe,
    pub(crate) z: Fe,
}

// Debug 는 테스트 빌드에서만 (JacPoint 와 같은 이유; assert_eq! 용).
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(crate) struct AffinePoint {
    x: Fe,
    y: Fe,
    infinity: bool,
}

impl JacPoint {
    /// S-8: 좌표 3 개를 0 으로 덮어쓴다. 스칼라 곱 결과(ECDH 공유점 등)는 비밀이므로
    /// 사용 후 명시 소거한다. (`Fe = [u64;4]` 는 `Zeroize` 구현.)
    pub(crate) fn zeroize_coords(&mut self) {
        use zeroize::Zeroize;
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }

    /// 무한원점 (Z=0). Jacobian 관례: X=1, Y=1.
    pub(crate) fn identity() -> Self {
        Self { x: [1, 0, 0, 0], y: [1, 0, 0, 0], z: [0, 0, 0, 0] }
    }

    pub(crate) fn generator() -> Self {
        Self { x: GX, y: GY, z: [1, 0, 0, 0] }
    }

    pub(crate) fn is_identity(&self) -> bool {
        (self.z[0] | self.z[1] | self.z[2] | self.z[3]) == 0
    }

    pub(crate) fn from_affine(p: &AffinePoint) -> Self {
        if p.infinity { return Self::identity(); }
        Self { x: p.x, y: p.y, z: [1, 0, 0, 0] }
    }

    pub(crate) fn to_affine(&self) -> AffinePoint {
        use zeroize::Zeroize;
        if self.is_identity() { return AffinePoint::infinity(); }
        let mut z_inv = fe_inv(&self.z);
        let mut z_inv2 = fe_sqr(&z_inv);
        let mut z_inv3 = fe_mul(&z_inv2, &z_inv);
        let out = AffinePoint {
            x: fe_mul(&self.x, &z_inv2),
            y: fe_mul(&self.y, &z_inv3),
            infinity: false,
        };
        // Z⁻¹ 은 Z 만큼 비밀이다 (공개 affine 좌표와 결합하면 스칼라가 드러난다) — 항상 소거.
        // fe_inv / fe_mul 프레임에 남은 Z^e, 512-bit 곱은 아래 스택 소거가 덮는다.
        z_inv.zeroize();
        z_inv2.zeroize();
        z_inv3.zeroize();
        super::scrub_dead_stack();
        out
    }
}

impl AffinePoint {
    /// S-8: 좌표 소거 (JacPoint::zeroize_coords 와 동일 목적).
    pub(crate) fn zeroize_coords(&mut self) {
        use zeroize::Zeroize;
        self.x.zeroize();
        self.y.zeroize();
    }

    pub(crate) fn infinity() -> Self {
        Self { x: [0; 4], y: [0; 4], infinity: true }
    }

    pub(crate) fn x(&self) -> Fe { self.x }

    pub(crate) fn y(&self) -> Fe { self.y }

    /// 무한원점 여부. ECDH 공개키 검증(ecdh.rs — SP 800-56A Full PK Validation (1))
    /// 이 운영 경로에서 호출한다.
    pub(crate) fn is_infinity(&self) -> bool { self.infinity }

    /// 검증되지 않은 affine 좌표로부터 생성. 외부 입력 시 `is_on_curve` 호출 필수.
    pub(crate) fn from_affine_be_unchecked(x: Fe, y: Fe) -> Self {
        Self { x, y, infinity: false }
    }

    /// y^2 ≡ x^3 - 3x + b (mod p) — a = -3 특화.
    pub(crate) fn is_on_curve(&self) -> bool {
        if self.infinity { return true; }
        let lhs = fe_sqr(&self.y);
        let x2 = fe_sqr(&self.x);
        let x3 = fe_mul(&x2, &self.x);
        // -3x: fe_sub(0, x) 세 번 합산보다 명시적으로
        let three_x = fe_add(&fe_add(&self.x, &self.x), &self.x);
        let rhs = fe_add(&fe_sub(&x3, &three_x), &B);
        lhs == rhs
    }
}

impl JacPoint {
    /// 점 부정 연산. 테스트 전용 보조 함수 — 운영 코드에는 호출자가 없다.
    #[cfg(test)]
    pub(crate) fn negate(&self) -> Self {
        Self { x: self.x, y: fe_sub(&[0; 4], &self.y), z: self.z }
    }

    /// 점 2배 — **branchless (상수시간)**.
    /// 조기 종료 분기 없음: identity(Z=0) 또는 Y=0 입력도 일반 공식이 자연히 z3=2·Y·Z=0
    /// (= identity) 를 산출하므로 별도 분기 불필요. secret 스칼라 비트에 무관한 일정 시간.
    pub(crate) fn double(&self) -> Self {
        let y2  = fe_sqr(&self.y);
        let xy2 = fe_mul(&self.x, &y2);
        let s   = fe_add(&fe_add(&xy2, &xy2), &fe_add(&xy2, &xy2)); // 4XY²

        let z2  = fe_sqr(&self.z);
        let m_a = fe_sub(&self.x, &z2);
        let m_b = fe_add(&self.x, &z2);
        let m_p = fe_mul(&m_a, &m_b);                                // (X-Z²)(X+Z²)
        let m   = fe_add(&fe_add(&m_p, &m_p), &m_p);                // 3·(X²-Z⁴)

        let two_s = fe_add(&s, &s);
        let x3 = fe_sub(&fe_sqr(&m), &two_s);

        let y4       = fe_sqr(&y2);
        let eight_y4 = {
            let t = fe_add(&y4, &y4);
            let t = fe_add(&t, &t);
            fe_add(&t, &t)
        };
        let y3 = fe_sub(&fe_mul(&m, &fe_sub(&s, &x3)), &eight_y4);

        let yz = fe_mul(&self.y, &self.z);
        let z3 = fe_add(&yz, &yz);

        Self { x: x3, y: y3, z: z3 }
    }

    /// 점 덧셈 — **branchless (상수시간)**.
    ///
    /// 모든 특수 케이스(identity 피연산자, P==Q, P==-Q)를 secret 에 무관한 마스크 select
    /// 로 처리한다. 일반 공식 결과와 `self.double()` 을 항상 계산한 뒤 cmov 로 선택하므로
    /// scalar_mul 의 zero-nibble(=identity 가산) 여부가 timing 으로 누설되지 않는다.
    pub(crate) fn add(&self, q: &Self) -> Self {
        let z1z1  = fe_sqr(&self.z);
        let z2z2  = fe_sqr(&q.z);
        let u1    = fe_mul(&self.x, &z2z2);
        let u2    = fe_mul(&q.x,    &z1z1);
        let s1    = fe_mul(&self.y, &fe_mul(&z2z2, &q.z));
        let s2    = fe_mul(&q.y,    &fe_mul(&z1z1, &self.z));

        let h = fe_sub(&u2, &u1);
        let r = fe_sub(&s2, &s1);

        // 일반(서로 다른 비-identity 점) 덧셈 결과 — 항상 계산.
        let h2     = fe_sqr(&h);
        let h3     = fe_mul(&h2, &h);
        let u1h2   = fe_mul(&u1, &h2);
        let two_u1h2 = fe_add(&u1h2, &u1h2);
        let gx = fe_sub(&fe_sub(&fe_sqr(&r), &h3), &two_u1h2);
        let gy = fe_sub(&fe_mul(&r, &fe_sub(&u1h2, &gx)), &fe_mul(&s1, &h3));
        let gz = fe_mul(&fe_mul(&self.z, &q.z), &h);
        let generic = Self { x: gx, y: gy, z: gz };

        // P==Q 케이스용 doubling — 항상 계산 (선택만 조건부).
        let dbl = self.double();

        // 상수시간 마스크 (0xFF..FF / 0).
        let h_zero  = ct_fe_is_zero(&h);
        let r_zero  = ct_fe_is_zero(&r);
        let self_id = ct_fe_is_zero(&self.z);
        let q_id    = ct_fe_is_zero(&q.z);

        // 우선순위 select (마지막 overlay 우선). identity 피연산자 overlay 를 마지막에 적용해
        // garbage 일반 결과를 덮어쓴다.
        let mut res = generic;
        res = ct_select_point(h_zero & r_zero,  &res, &dbl);             // P==Q → 2P
        res = ct_select_point(h_zero & !r_zero, &res, &Self::identity()); // P==-Q → O
        res = ct_select_point(q_id,             &res, self);             // q==O → self
        res = ct_select_point(self_id,          &res, q);               // self==O → q
        res
    }
}

/// `a == 0` 이면 0xFFFF..FF, 아니면 0 (상수시간).
#[inline]
fn ct_fe_is_zero(a: &Fe) -> u64 {
    let x = a[0] | a[1] | a[2] | a[3];
    let nonzero = ((x | x.wrapping_neg()) >> 63) & 1; // x!=0 → 1, x==0 → 0
    (nonzero ^ 1).wrapping_neg()
}

/// `mask` 가 전부-1 이면 `b`, 아니면 `a` (상수시간 cmov).
#[inline]
fn ct_select_fe(mask: u64, a: &Fe, b: &Fe) -> Fe {
    // F5: black_box 로 옵티마이저가 mask 값을 추론해 분기(cmov→branch)로 치환하는 것을
    // 차단 — 모듈의 다른 CT 비교와 동일한 배리어 정책.
    let mask = core::hint::black_box(mask);
    let mut r = [0u64; 4];
    for i in 0..4 {
        r[i] = (a[i] & !mask) | (b[i] & mask);
    }
    r
}

#[inline]
fn ct_select_point(mask: u64, a: &JacPoint, b: &JacPoint) -> JacPoint {
    JacPoint {
        x: ct_select_fe(mask, &a.x, &b.x),
        y: ct_select_fe(mask, &a.y, &b.y),
        z: ct_select_fe(mask, &a.z, &b.z),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_infinity() {
        let inf = JacPoint::identity();
        let aff = inf.to_affine();
        assert!(aff.is_infinity());
    }

    // --- add/double 특수 케이스 특성화 (상수시간 branchless 리팩터 회귀 방어) ---

    #[test]
    fn add_identity_on_left_returns_other() {
        let g = JacPoint::generator();
        let r = JacPoint::identity().add(&g);
        assert_eq!(r.to_affine(), g.to_affine());
    }

    #[test]
    fn add_identity_on_right_returns_self() {
        let g = JacPoint::generator();
        let r = g.add(&JacPoint::identity());
        assert_eq!(r.to_affine(), g.to_affine());
    }

    #[test]
    fn add_point_to_itself_equals_double() {
        let g = JacPoint::generator();
        assert_eq!(g.add(&g).to_affine(), g.double().to_affine());
    }

    #[test]
    fn add_point_to_its_negation_is_identity() {
        let g = JacPoint::generator();
        assert!(g.add(&g.negate()).is_identity());
    }

    #[test]
    fn double_of_identity_is_identity() {
        assert!(JacPoint::identity().double().is_identity());
    }

    #[test]
    fn generator_to_affine_matches_constants() {
        let g = JacPoint::generator();
        let aff = g.to_affine();
        assert!(!aff.is_infinity());
        assert_eq!(aff.x(), GX);
        assert_eq!(aff.y(), GY);
    }

    #[test]
    fn generator_is_on_curve() {
        let g = JacPoint::generator();
        assert!(g.to_affine().is_on_curve());
    }

    #[test]
    fn infinity_is_on_curve() {
        let inf = AffinePoint::infinity();
        assert!(inf.is_on_curve());
    }

    #[test]
    fn off_curve_point_rejected() {
        // (1, 1) — y^2=1, x^3-3x+b = 1-3+b ≠ 1
        let bad = AffinePoint::from_affine_be_unchecked([1, 0, 0, 0], [1, 0, 0, 0]);
        assert!(!bad.is_on_curve());
    }

    #[test]
    fn from_affine_z_is_one() {
        let aff = AffinePoint { x: GX, y: GY, infinity: false };
        let p = JacPoint::from_affine(&aff);
        assert_eq!(p.z, [1, 0, 0, 0]);
        assert_eq!(p.x, GX);
        assert_eq!(p.y, GY);
    }

    #[test]
    fn from_affine_infinity() {
        let p = JacPoint::from_affine(&AffinePoint::infinity());
        assert!(p.is_identity());
    }

    /// NIST P-256 2G — Python/cryptography 라이브러리 교차 검증 완료.
    /// 태스크 스펙의 마지막 8 바이트(0x8a60b48fc4766978)는 오타였음;
    /// 올바른 값: 0xa60b48fc47669978.
    const TWO_G_X_BE: [u8; 32] = [
        0x7c,0xf2,0x7b,0x18,0x8d,0x03,0x4f,0x7e,
        0x8a,0x52,0x38,0x03,0x04,0xb5,0x1a,0xc3,
        0xc0,0x89,0x69,0xe2,0x77,0xf2,0x1b,0x35,
        0xa6,0x0b,0x48,0xfc,0x47,0x66,0x99,0x78,
    ];
    const TWO_G_Y_BE: [u8; 32] = [
        0x07,0x77,0x55,0x10,0xdb,0x8e,0xd0,0x40,
        0x29,0x3d,0x9a,0xc6,0x9f,0x74,0x30,0xdb,
        0xba,0x7d,0xad,0xe6,0x3c,0xe9,0x82,0x29,
        0x9e,0x04,0xb7,0x9d,0x22,0x78,0x73,0xd1,
    ];

    fn fe_from_be(b: &[u8; 32]) -> Fe {
        super::super::limbs_from_be(b)
    }

    #[test]
    fn double_generator_known_2g() {
        let g  = JacPoint::generator();
        let g2 = g.double();
        let aff = g2.to_affine();
        assert!(!aff.is_infinity());
        assert!(aff.is_on_curve());
        assert_eq!(aff.x(), fe_from_be(&TWO_G_X_BE));
        assert_eq!(aff.y(), fe_from_be(&TWO_G_Y_BE));
    }

    #[test]
    fn double_identity_is_identity() {
        assert!(JacPoint::identity().double().is_identity());
    }

    #[test]
    fn add_identity_left() {
        let g = JacPoint::generator();
        let r = JacPoint::identity().add(&g);
        assert_eq!(r.to_affine(), g.to_affine());
    }

    #[test]
    fn add_identity_right() {
        let g = JacPoint::generator();
        let r = g.add(&JacPoint::identity());
        assert_eq!(r.to_affine(), g.to_affine());
    }

    #[test]
    fn add_g_plus_g_equals_double() {
        let g   = JacPoint::generator();
        let sum = g.add(&g);
        let dbl = g.double();
        assert_eq!(sum.to_affine(), dbl.to_affine());
    }

    #[test]
    fn add_g_plus_neg_g_is_identity() {
        let g     = JacPoint::generator();
        let neg_g = g.negate();
        let r     = g.add(&neg_g);
        assert!(r.is_identity());
    }

    #[test]
    fn negate_twice_is_identity_op() {
        let g  = JacPoint::generator();
        let g2 = g.negate().negate();
        assert_eq!(g2.to_affine(), g.to_affine());
    }

    #[test]
    fn three_g_via_double_then_add() {
        let g   = JacPoint::generator();
        let g2  = g.double();
        let g3a = g2.add(&g);
        let aff = g3a.to_affine();
        assert!(!aff.is_infinity());
        assert!(aff.is_on_curve());
        assert_ne!(aff, g.to_affine());
        assert_ne!(aff, g2.to_affine());
    }

    #[test]
    fn four_g_two_paths_match() {
        let g       = JacPoint::generator();
        let g4_dbl  = g.double().double();
        let g2      = g.add(&g);
        let g3      = g2.add(&g);
        let g4_add  = g3.add(&g);
        assert_eq!(g4_dbl.to_affine(), g4_add.to_affine());
        assert!(g4_dbl.to_affine().is_on_curve());
    }

    #[test]
    fn jacobian_scaled_z_same_affine() {
        // (λ²·X, λ³·Y, λ·Z) → 같은 affine
        let g = JacPoint::generator();
        let lam: Fe = [3, 0, 0, 0];
        let lam2 = fe_sqr(&lam);
        let lam3 = fe_mul(&lam2, &lam);
        let scaled = JacPoint {
            x: fe_mul(&g.x, &lam2),
            y: fe_mul(&g.y, &lam3),
            z: fe_mul(&g.z, &lam),
        };
        assert_eq!(scaled.to_affine(), g.to_affine());
    }
}
