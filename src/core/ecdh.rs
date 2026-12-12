//! ECDH P-256 키 합의 — SP 800-56A Rev.3 §5.7.1.2 ECC CDH Primitive.
//!
//! 우선순위 7 (ECDSA) 의 P-256 산술 (field/scalar/point/scalar_mul) 을 전면 재사용.
//! P-256 cofactor = 1 → CDH ≡ Regular DH.
//!
//! ## API
//! 외부 진입점은 `CryptoEngine::ecdh_p256_keygen` / `ecdh_p256_import_private_key` /
//! `ecdh_p256_agree` (FSM·자가시험 게이트 경유) 와 공개키 생성자뿐이다:
//! - `EcdhP256PublicKey::from_be_coords(x, y)` — Full PK Validation (SP 800-56A §5.6.2.3.3), `pub`
//!
//! 아래는 **`pub(crate)` 내부 함수** (F1 — 외부에서 직접 호출 불가):
//! - `EcdhP256PrivateKey::from_be_bytes(d)` — d ∈ [1, n-1] 검증 후 보관
//! - `EcdhP256PrivateKey::public_key()` — Q = d·G 도출
//! - `EcdhP256::key_agreement(sk, peer_pk)` — Z = (d·Q_peer).x → 32 byte big-endian
//!
//! ## 보안 결정
//! - 모든 외부 진입점이 검증 — peer_pk 가 (1) 무한원점 아님 (2) 좌표 ∈ [0,p) (3) 곡선 위 → invalid curve attack 방어.
//! - shared point 가 무한원점 → Err (subgroup attack 방어; cofactor=1 의 P-256 에선 사실상 발생 불가지만 spec 준수).
//! - `ZeroizeOnDrop` 은 **wrapper 구조체**(`EcdhP256PrivateKey`, `EcdhP256SharedSecret`)에만
//!   해당한다. 계산 중의 스칼라·합의점 임시값은 각 함수가 명시적으로 소거한다
//!   (`sc.zeroize()`, `d_sc.zeroize()`, `zeroize_coords()`).
//! - **Z 는 raw 공유비밀** — 직접 키로 사용 금지. 반드시 KBKDF/HKDF 통과 후 사용 (우선순위 9 하이브리드 결합점).
//!
//! ## 죽은 스택 소거
//! 이름 붙은 임시값은 각 함수가 소거하지만, 컴파일러가 만드는 이름 없는 슬롯 (`Result` 에서
//! 꺼낸 키의 원본, `scalar_mul(..).to_affine()` 의 Jacobian 임시값, spill) 은 소스에서 닿지
//! 않는다. 그래서 비밀을 다루는 네 함수는 본문을 인라인 금지 `*_inner` 에 두고, 래퍼가
//! 같은 깊이에서 `p256::scrub_dead_stack` (16 KiB) 을 불러 방금 죽은 프레임을 덮는다
//! (ECDSA `from_private_be` / `sign_deterministic` 와 같은 패턴).
//! release 실측 (rustc 1.97.0, x86_64): 래퍼 아래 최대 깊이는 합의 약 3.8 KiB,
//! DRBG 를 포함한 keygen 약 4.1 KiB (여유 약 12 KiB) — 툴체인·인라인이 바뀌면 다시 잴 것
//! (`scripts/check_ct_scalar_mul.sh` (9) 가 래퍼 모양과 프레임 합 상한을 확인).

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::core::ecdsa::p256::{
    field::{fe_from_bytes_be_strict, fe_to_bytes_be},
    point::{AffinePoint, JacPoint},
    scalar::{sc_from_bytes_be_strict, sc_is_zero},
    scalar_mul::scalar_mul,
    scrub_dead_stack,
};

/// ECDH P-256 비밀키 (스칼라 d, big-endian 32 byte).
/// Drop 시 자동 zeroize.
///
/// 스칼라는 **힙** 에 둔다 (`Box`) — inline 이면 move (keygen/import 의 반환, 응용의 이동)
/// 마다 d 가 memcpy 되고 원본 슬롯은 소거되지 않는다. `Box` 는 포인터만 옮긴다.
/// `Zeroize` 는 힙의 d 를 제자리에서 지우고, Drop 은 해제 **전에** 지운다.
pub struct EcdhP256PrivateKey {
    d_be: Box<[u8; 32]>,
}

impl Zeroize for EcdhP256PrivateKey {
    fn zeroize(&mut self) {
        self.d_be.as_mut_slice().zeroize();
    }
}

impl Drop for EcdhP256PrivateKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for EcdhP256PrivateKey {}

#[cfg(test)]
impl EcdhP256PrivateKey {
    // 시험용 — 스칼라의 힙 주소.
    pub(crate) fn heap_addr(&self) -> usize {
        &*self.d_be as *const [u8; 32] as usize
    }
}

/// ECDH P-256 공개키 (affine 좌표 Q = (x, y), 각 big-endian 32 byte).
/// Full PK Validation 통과한 경우에만 생성.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcdhP256PublicKey {
    x_be: [u8; 32],
    y_be: [u8; 32],
}

/// ECDH 공유비밀 — 합의 점 P = d·Q 의 x-좌표.
/// **Raw 공유비밀**: 직접 대칭키로 사용 금지. KBKDF/HKDF 후 사용.
///
/// Z 는 **힙** 에 둔다 (`Box`) — 비밀키와 같은 이유: inline 이면 응용이 객체를 옮길 때마다
/// Z 가 memcpy 되고 원본 슬롯은 소거되지 않는다. Drop 은 해제 **전에** 지운다.
pub struct EcdhP256SharedSecret {
    z_be: Box<[u8; 32]>,
}

impl Zeroize for EcdhP256SharedSecret {
    fn zeroize(&mut self) {
        self.z_be.as_mut_slice().zeroize();
    }
}

impl Drop for EcdhP256SharedSecret {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for EcdhP256SharedSecret {}

#[cfg(test)]
impl EcdhP256SharedSecret {
    // 시험용 — Z 의 힙 주소.
    pub(crate) fn heap_addr(&self) -> usize {
        &*self.z_be as *const [u8; 32] as usize
    }
}

impl EcdhP256PrivateKey {
    /// `d_be` 가 [1, n-1] 범위 strict 검증 후 보관. 외부 입력 진입점.
    /// (DRBG 생성 키도 동일 검증 — `generate_with_drbg` 내부에서 호출.)
    /// **F1 — `pub(crate)`**: CSP 반입은 `CryptoEngine` 경유 (FSM/자가시험 게이트).
    #[inline(never)] // 래퍼가 호출자에 합쳐지면 반환값이 호출자 프레임의 임시 영역을 거친다.
    pub(crate) fn from_be_bytes(d_be: &[u8; 32]) -> Result<Self, &'static str> {
        let out = Self::from_be_bytes_inner(d_be);
        scrub_dead_stack(); // 본문 프레임(spill 슬롯 포함)을 덮는다.
        out
    }

    /// `from_be_bytes` 본문. `#[inline(never)]` — 래퍼에 합쳐지면 이 프레임이 래퍼의 살아
    /// 있는 프레임이 되어 스택 소거가 닿지 않는다.
    #[inline(never)]
    fn from_be_bytes_inner(d_be: &[u8; 32]) -> Result<Self, &'static str> {
        let mut sc = sc_from_bytes_be_strict(d_be).ok_or("ECDH_PRIV_OUT_OF_RANGE")?;
        // F4/S-8: 범위 검사용 스칼라도 비밀 d 의 사본 — `public_key`/`key_agreement` 와 같이
        // 소거한다. 0 판정은 소거 **전에** 계산 (오류 문자열·순서 불변).
        let is_zero = sc_is_zero(&sc);
        sc.zeroize();
        if is_zero {
            return Err("ECDH_PRIV_ZERO");
        }
        // 힙에 먼저 자리를 잡고 호출자 버퍼에서 바로 복사한다 (스택 로컬에 조립하지 않는다).
        let mut boxed = Box::new([0u8; 32]);
        boxed.copy_from_slice(d_be);
        Ok(Self { d_be: boxed })
    }

    /// Q = d·G — P-256 generator 와 자기 스칼라의 곱.
    /// **F1 — `pub(crate)`** (외부는 `CryptoEngine::ecdh_p256_keygen`).
    #[inline(never)]
    ///
    /// A key object zeroized by its owner (d = 0) is rejected with `ECDH_PRIV_ZERO` —
    /// d = 0 would give the identity, whose affine form (0, 0) is not a valid public key.
    pub(crate) fn public_key(&self) -> Result<EcdhP256PublicKey, &'static str> {
        let out = self.public_key_inner();
        scrub_dead_stack(); // 본문 프레임(spill 슬롯 포함)을 덮는다. 반환값 Q 는 공개값.
        out
    }

    /// `public_key` 본문. `#[inline(never)]` — `from_be_bytes_inner` 와 같은 이유.
    #[inline(never)]
    fn public_key_inner(&self) -> Result<EcdhP256PublicKey, &'static str> {
        let mut d_sc = sc_from_bytes_be_strict(&self.d_be).ok_or("ECDH_PRIV_OUT_OF_RANGE")?;
        if sc_is_zero(&d_sc) {
            d_sc.zeroize();
            return Err("ECDH_PRIV_ZERO");
        }
        let mut q_jac = scalar_mul(&d_sc, &JacPoint::generator());
        d_sc.zeroize(); // F4: 비밀 스칼라 사본 소거
        let q = q_jac.to_affine();
        // d·G 의 Jacobian Z 는 공개 Q 와 결합하면 d 의 비트를 흘린다 (ECDSA
        // `from_private_inner` 와 같은 이유) — 임시값으로 두지 않고 이름을 붙여 소거.
        q_jac.zeroize_coords();
        Ok(EcdhP256PublicKey {
            x_be: fe_to_bytes_be(&q.x()),
            y_be: fe_to_bytes_be(&q.y()),
        })
    }

    /// DRBG 로 ECDH 비밀키 생성 — reject sampling (d ∈ [1, n-1]).
    /// n ≈ 2^256 → 첫 시도 성공 확률 ≈ 1, 16 회 재시도면 사실상 무한 신뢰.
    /// **F1 — `pub(crate)`**: 외부 진입점은 `CryptoEngine::ecdh_p256_keygen`.
    #[inline(never)]
    pub(crate) fn generate_with_drbg(
        drbg: &mut crate::rng::drbg::KcmvpDrbg,
    ) -> Result<Self, &'static str> {
        let out = Self::generate_inner(drbg);
        // 후보 바이트의 spill 슬롯과 DRBG 출력 경로의 프레임을 덮는다 (`parsed` 슬롯에는
        // 힙 포인터만 있다 — d 는 호출자 버퍼에서 힙으로 바로 복사된다).
        scrub_dead_stack();
        out
    }

    /// `generate_with_drbg` 본문. `#[inline(never)]` — `from_be_bytes_inner` 와 같은 이유.
    #[inline(never)]
    fn generate_inner(
        drbg: &mut crate::rng::drbg::KcmvpDrbg,
    ) -> Result<Self, &'static str> {
        for _ in 0..16 {
            let mut d_be = [0u8; 32];
            drbg.generate_with_auto_reseed(&mut d_be, &[])?;
            let parsed = Self::from_be_bytes(&d_be);
            d_be.zeroize();  // 후보 비밀키 바이트 소거 (성공 시 sk 가 힙에 자체 사본 보유)
            if let Ok(sk) = parsed {
                return Ok(sk);
            }
        }
        Err("ECDH_KEYGEN_REJECT_LIMIT")
    }

    /// 비밀키 raw 바이트 — KAT/테스트 용. 운영 코드에서는 사용 금지 (CSP 노출).
    #[cfg(any(test, feature = "kcavp"))]
    pub fn as_be_bytes(&self) -> &[u8; 32] {
        &self.d_be
    }

    /// 키 래핑 (`CryptoEngine::wrap_private_key`) 전용 — 힙의 d 를 **빌려** 준다 (사본 없음).
    /// `pub(crate)`: 경계 밖에서는 부를 수 없고, 받는 쪽은 AES-256-GCM 의 평문으로만 쓴다.
    pub(crate) fn wrap_plaintext(&self) -> &[u8; 32] {
        &self.d_be
    }
}

impl EcdhP256PublicKey {
    /// SP 800-56A Rev.3 §5.6.2.3.3 Full Public-Key Validation:
    ///   (1) Q ≠ ∞                      — `from_affine_be_unchecked` + `is_infinity` 검사
    ///   (2) x, y ∈ [0, p)               — `fe_from_bytes_be_strict` 가 거부
    ///   (3) Q 가 곡선 y²=x³−3x+b 위    — `is_on_curve`
    ///   (4) n·Q = ∞                    — P-256 cofactor=1 → (3) 만으로 자동 만족 (스킵)
    /// 검증 실패 → 즉시 Err. 후속 계산 절대 수행 금지 (invalid curve attack 방어).
    pub fn from_be_coords(x_be: &[u8; 32], y_be: &[u8; 32]) -> Result<Self, &'static str> {
        let x = fe_from_bytes_be_strict(x_be).ok_or("ECDH_PEER_X_OUT_OF_RANGE")?;
        let y = fe_from_bytes_be_strict(y_be).ok_or("ECDH_PEER_Y_OUT_OF_RANGE")?;
        let aff = AffinePoint::from_affine_be_unchecked(x, y);
        // (1) — 방어적 분기 (현재 도달 불가): `from_affine_be_unchecked` 는 항상
        // infinity = false 로 만들므로 `ECDH_PEER_PK_INFINITY` 는 반환되지 않는다. affine
        // 좌표로는 무한원점을 표현할 수 없고, (0,0) 같은 임계 입력은 아래 (3) 곡선 검사가 거른다.
        if aff.is_infinity() {
            return Err("ECDH_PEER_PK_INFINITY");
        }
        // (3)
        if !aff.is_on_curve() {
            return Err("ECDH_PEER_PK_NOT_ON_CURVE");
        }
        Ok(Self { x_be: *x_be, y_be: *y_be })
    }

    pub fn x_be(&self) -> [u8; 32] { self.x_be }
    pub fn y_be(&self) -> [u8; 32] { self.y_be }
}

/// ECDH P-256 namespace.
pub struct EcdhP256;

impl EcdhP256 {
    /// CDH primitive: Z = (d·Q_peer).x — 32 byte big-endian.
    /// Spec: SP 800-56A Rev.3 §5.7.1.2.
    /// 결과 점이 무한원점이면 Err (small subgroup attack 방어; P-256 에선 사실상 발생 불가).
    /// **F1 — `pub(crate)`**: 외부 진입점은 `CryptoEngine::ecdh_p256_agree`.
    #[inline(never)]
    pub(crate) fn key_agreement(
        sk: &EcdhP256PrivateKey,
        peer_pk: &EcdhP256PublicKey,
    ) -> Result<EcdhP256SharedSecret, &'static str> {
        let out = Self::key_agreement_inner(sk, peer_pk);
        // 본문 프레임 — d 사본, 합의점 좌표, x 좌표의 spill 슬롯 — 을 덮는다.
        scrub_dead_stack();
        out
    }

    /// `key_agreement` 본문. `#[inline(never)]` — 래퍼에 합쳐지면 이 프레임이 래퍼의 살아
    /// 있는 프레임이 되어 스택 소거가 닿지 않는다.
    #[inline(never)]
    fn key_agreement_inner(
        sk: &EcdhP256PrivateKey,
        peer_pk: &EcdhP256PublicKey,
    ) -> Result<EcdhP256SharedSecret, &'static str> {
        // Z 의 힙 자리를 **비밀이 생기기 전에** 잡는다 — 할당기 호출을 넘겨 살아 있는 비밀
        // (레지스터의 Z limb → 할당기 프레임의 push) 이 없게. 오류 경로는 Drop 이 해제한다.
        let mut out = EcdhP256SharedSecret { z_be: Box::new([0u8; 32]) };
        let mut d_sc = sc_from_bytes_be_strict(&sk.d_be)
            .expect("d_be 는 from_be_bytes 검증 통과");
        let x = fe_from_bytes_be_strict(&peer_pk.x_be)
            .expect("peer_pk 는 from_be_coords 검증 통과");
        let y = fe_from_bytes_be_strict(&peer_pk.y_be)
            .expect("peer_pk 는 from_be_coords 검증 통과");
        let q_aff = AffinePoint::from_affine_be_unchecked(x, y);
        let mut shared = scalar_mul(&d_sc, &JacPoint::from_affine(&q_aff));
        d_sc.zeroize(); // F4: 비밀 스칼라 사본 소거
        if shared.is_identity() {
            shared.zeroize_coords();
            return Err("ECDH_SHARED_IS_INFINITY");
        }
        let mut shared_aff = shared.to_affine();
        let mut z = shared_aff.x();
        // Z 를 힙 자리에 바로 쓴다 (스택 배열에 조립하지 않는다).
        *out.z_be = fe_to_bytes_be(&z);
        // S-8: 공유비밀은 x-좌표 사본뿐 아니라 **합의점 자체**(Jacobian/affine)에도 남는다.
        // 셋 다 소거해야 `z.zeroize()` 가 실질적 의미를 갖는다 (Z 본체는 힙, ZeroizeOnDrop).
        z.zeroize();
        shared_aff.zeroize_coords();
        shared.zeroize_coords();
        Ok(out)
    }
}

impl EcdhP256SharedSecret {
    /// Z 의 raw 32 byte (big-endian) — **검증 도구 전용** (`kcavp` feature / 단위 시험).
    /// 기본(제출) 빌드에는 공개 접근자가 없다: Z 는 경계 밖으로 나가지 않고
    /// `CryptoEngine::derive_key_from_shared_secret` 로만 소비된다 (SP 800-56A §5.8).
    #[cfg(any(test, feature = "kcavp"))]
    pub fn as_bytes(&self) -> &[u8; 32] { &self.z_be }
    /// 경계 내부 전용 (POST KAT, 하이브리드 KEX, 엔진 KDF).
    #[cfg(not(any(test, feature = "kcavp")))]
    pub(crate) fn as_bytes(&self) -> &[u8; 32] { &self.z_be }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 비밀키는 힙 핸들 — move 가 스칼라 d 를 복사하지 않는다.
    #[test]
    fn private_key_move_keeps_heap_address() {
        assert_eq!(core::mem::size_of::<EcdhP256PrivateKey>(), core::mem::size_of::<usize>());
        let mut d = [0u8; 32];
        d[31] = 7;
        let sk = EcdhP256PrivateKey::from_be_bytes(&d).unwrap();
        let pk = sk.public_key().unwrap();
        let before = sk.heap_addr();
        let moved = Box::new((sk, 0u8)).0;
        assert_eq!(before, moved.heap_addr());
        assert_eq!(moved.as_be_bytes(), &d);
        assert_eq!(moved.public_key().unwrap(), pk);
        let z1 = EcdhP256::key_agreement(&moved, &pk).unwrap();
        let again = EcdhP256PrivateKey::from_be_bytes(&d).unwrap();
        let z2 = EcdhP256::key_agreement(&again, &pk).unwrap();
        assert_eq!(z1.as_bytes(), z2.as_bytes());
    }

    // 공유 비밀도 힙 핸들 — move 가 Z 를 복사하지 않는다.
    #[test]
    fn shared_secret_move_keeps_heap_address() {
        assert_eq!(core::mem::size_of::<EcdhP256SharedSecret>(), core::mem::size_of::<usize>());
        let mut d = [0u8; 32];
        d[31] = 7;
        let sk = EcdhP256PrivateKey::from_be_bytes(&d).unwrap();
        let pk = sk.public_key().unwrap();
        let z = EcdhP256::key_agreement(&sk, &pk).unwrap();
        let expect = *z.as_bytes();
        assert_ne!(expect, [0u8; 32]);
        let before = z.heap_addr();
        let moved = Box::new((z, 0u8)).0;
        assert_eq!(before, moved.heap_addr());
        assert_eq!(moved.as_bytes(), &expect);
        let again = EcdhP256::key_agreement(&sk, &pk).unwrap();
        assert_eq!(again.as_bytes(), &expect);
    }

    // 공개 `Zeroize` 는 힙의 Z 를 제자리에서 0 으로 만든다 (주소 불변).
    #[test]
    fn shared_secret_zeroize_wipes_heap_in_place() {
        let sk = EcdhP256PrivateKey::from_be_bytes(&[0x11u8; 32]).unwrap();
        let mut z = EcdhP256::key_agreement(&sk, &sk.public_key().unwrap()).unwrap();
        let before = z.heap_addr();
        z.zeroize();
        assert_eq!(z.heap_addr(), before);
        assert_eq!(z.as_bytes(), &[0u8; 32]);
    }

    // 공개 `Zeroize` 는 힙의 d 를 제자리에서 0 으로 만든다 (주소 불변).
    #[test]
    fn private_key_zeroize_wipes_heap_in_place() {
        let mut sk = EcdhP256PrivateKey::from_be_bytes(&[0x11u8; 32]).unwrap();
        let before = sk.heap_addr();
        sk.zeroize();
        assert_eq!(sk.heap_addr(), before);
        assert_eq!(sk.as_be_bytes(), &[0u8; 32]);
    }

    // ============================================================
    // NIST CAVP `KAS_ECC_CDH_PrimitiveTest.txt` P-256 KAT
    //   Source: https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/components/ecccdhtestvectors.zip
    // ============================================================

    /// NIST `KAS_ECC_CDH_PrimitiveTest.txt` P-256 — COUNT=1 (검증된 vector, byte-exact PASS).
    /// NIST 공식 ECDH 정확성 oracle.
    #[test]
    fn nist_cavp_p256_count1() {
        let qcavs_x = hex32("809f04289c64348c01515eb03d5ce7ac1a8cb9498f5caa50197e58d43a86a7ae");
        let qcavs_y = hex32("b29d84e811197f25eba8f5194092cb6ff440e26d4421011372461f579271cda3");
        let d_iut   = hex32("38f65d6dce47676044d58ce5139582d568f64bb16098d179dbab07741dd5caf5");
        let z_iut   = hex32("057d636096cb80b67a8c038c890e887d1adfa4195e9b3ce241c8a778c59cda67");

        let sk = EcdhP256PrivateKey::from_be_bytes(&d_iut).unwrap();
        let peer_pk = EcdhP256PublicKey::from_be_coords(&qcavs_x, &qcavs_y).unwrap();
        let z = EcdhP256::key_agreement(&sk, &peer_pk).unwrap();
        assert_eq!(z.as_bytes(), &z_iut, "NIST CAVP P-256 ECDH COUNT=1");
    }

    /// 결정성·비영 sanity (KAT 아님 — 기대값 상수와 비교하지 않는다).
    /// RFC 6979 의 P-256 비밀키 d 로 Q = d·G 를 구한 뒤 그 Q 를 peer_pk 로 사용해
    /// d·Q = (d²)·G 의 x 가 두 번 호출에서 같고 0 이 아님만 확인한다.
    /// 정확성 oracle 은 위의 `nist_cavp_p256_count1`.
    #[test]
    fn agreement_is_deterministic_and_nonzero() {
        // d = RFC 6979 §A.2.5 P-256 비밀키 — ECDSA KAT 와 동일 → 산술 의존성 검증.
        let d = hex32("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let sk = EcdhP256PrivateKey::from_be_bytes(&d).unwrap();
        let g = sk.public_key().unwrap(); // Q = d·G
        // Q 를 peer 로 → d·Q = d²·G — 양쪽 모두 d 를 알면 같은 결과여야.
        let peer_pk = EcdhP256PublicKey::from_be_coords(&g.x_be(), &g.y_be()).unwrap();
        let z1 = EcdhP256::key_agreement(&sk, &peer_pk).unwrap();
        let z2 = EcdhP256::key_agreement(&sk, &peer_pk).unwrap();
        assert_eq!(z1.as_bytes(), z2.as_bytes(), "결정적 회귀");
        // 결과가 0 이 아닌지 — 산술이 죽지 않았음 보장.
        assert!(z1.as_bytes().iter().any(|&b| b != 0), "Z 가 모두 0 이면 산술 회귀");
    }

    /// 양방향 — Alice 와 Bob 이 각자 키 만들고 합의했을 때 Z 동일.
    #[test]
    fn bidirectional_agreement_equal_z() {
        // RFC 5903 §8.1 형식의 결정적 테스트.
        let d_a = hex32("c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433");
        let d_b = hex32("c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53");

        let sk_a = EcdhP256PrivateKey::from_be_bytes(&d_a).unwrap();
        let sk_b = EcdhP256PrivateKey::from_be_bytes(&d_b).unwrap();
        let pk_a = sk_a.public_key().unwrap();
        let pk_b = sk_b.public_key().unwrap();

        let z_ab = EcdhP256::key_agreement(&sk_a, &pk_b).unwrap();
        let z_ba = EcdhP256::key_agreement(&sk_b, &pk_a).unwrap();
        assert_eq!(z_ab.as_bytes(), z_ba.as_bytes(), "ECDH 양방향 합의 Z 불일치");
    }

    /// d 가 0 이면 거부.
    #[test]
    fn private_key_zero_rejected() {
        let zero = [0u8; 32];
        assert!(matches!(
            EcdhP256PrivateKey::from_be_bytes(&zero),
            Err("ECDH_PRIV_ZERO")
        ));
    }

    /// 호출자가 공개 `Zeroize` 로 키를 소거한 뒤 합의에 넘기면 d = 0 → 합의점이 무한원점.
    /// 패닉이 아니라 Err 여야 한다 (P-224 쌍둥이 `zeroized_private_key_yields_err_not_panic` 와 짝).
    #[test]
    fn zeroized_private_key_yields_err_not_panic() {
        let d = hex32("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let mut sk = EcdhP256PrivateKey::from_be_bytes(&d).unwrap();
        let pk = sk.public_key().unwrap();
        sk.zeroize();
        assert_eq!(
            EcdhP256::key_agreement(&sk, &pk).err(),
            Some("ECDH_SHARED_IS_INFINITY")
        );
    }

    /// d ≥ n 이면 거부.
    #[test]
    fn private_key_above_n_rejected() {
        // d = n (정확히 N) — `sc_from_bytes_be_strict` 가 None 반환해야.
        let n_be: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
            0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
        ];
        assert!(matches!(
            EcdhP256PrivateKey::from_be_bytes(&n_be),
            Err("ECDH_PRIV_OUT_OF_RANGE")
        ));
    }

    /// 경계 — d = n-1 은 허용, d = n 은 OUT_OF_RANGE, d = 0 은 ZERO (오류 문자열·순서 고정).
    #[test]
    fn private_key_boundary_n_minus_1_accepted() {
        let n_minus_1 =
            hex32("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550");
        let n = hex32("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        assert!(EcdhP256PrivateKey::from_be_bytes(&n_minus_1).is_ok());
        assert_eq!(
            EcdhP256PrivateKey::from_be_bytes(&n).err(),
            Some("ECDH_PRIV_OUT_OF_RANGE")
        );
        assert_eq!(
            EcdhP256PrivateKey::from_be_bytes(&[0u8; 32]).err(),
            Some("ECDH_PRIV_ZERO")
        );
        assert_eq!(
            EcdhP256PrivateKey::from_be_bytes(&[0xFFu8; 32]).err(),
            Some("ECDH_PRIV_OUT_OF_RANGE")
        );
    }

    /// peer_pk 좌표가 (0, 0) 같은 곡선 밖 점 → 거부.
    #[test]
    fn peer_pk_off_curve_rejected() {
        let zero = [0u8; 32];
        assert!(matches!(
            EcdhP256PublicKey::from_be_coords(&zero, &zero),
            Err("ECDH_PEER_PK_NOT_ON_CURVE") | Err("ECDH_PEER_PK_INFINITY")
        ));
    }

    /// peer_pk 의 x 가 ≥ p 면 거부.
    #[test]
    fn peer_pk_x_out_of_range_rejected() {
        let x_too_big = [0xffu8; 32]; // > p
        let y = [0u8; 32];
        assert!(matches!(
            EcdhP256PublicKey::from_be_coords(&x_too_big, &y),
            Err("ECDH_PEER_X_OUT_OF_RANGE")
        ));
    }

    /// 곡선 위에 있지만 generator 변형 — generator 자체는 OK.
    #[test]
    fn generator_passes_validation() {
        let sk = EcdhP256PrivateKey::from_be_bytes(&hex32(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )).unwrap();
        let g = sk.public_key().unwrap(); // d=1 → Q = G
        // Q = G 가 검증 통과해야.
        let _g2 = EcdhP256PublicKey::from_be_coords(&g.x_be(), &g.y_be()).unwrap();
    }

    /// Engine `ecdsa_p256_sign` 은 키 쌍을 `Result` 째로 들고 빌려 쓴다 (d 가 Engine 프레임에
    /// 남지 않게). 그 변경이 오류 문자열·서명값·오류 뒤 서비스 지속을 바꾸지 않았는지 고정.
    /// (여기 있는 이유: 스택 소거 래퍼를 이 모듈과 Engine 본문이 함께 도입했다.)
    #[test]
    fn engine_ecdsa_sign_keeps_error_codes_and_signature() {
        let e = crate::CryptoEngine::new();
        e.power_on().expect("power_on");
        assert_eq!(e.ecdsa_p256_sign(&[0u8; 32], b"sample").err(), Some("d == 0"));
        let n = hex32("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        assert_eq!(e.ecdsa_p256_sign(&n, b"sample").err(), Some("d >= n"));
        // RFC 6979 §A.2.5 (P-256, SHA-256, "sample") — 오류 뒤에도 같은 엔진으로 서명 가능.
        let d = hex32("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let (sig, pk) = e.ecdsa_p256_sign(&d, b"sample").expect("sign");
        assert_eq!(sig.r_be(), hex32("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"));
        assert_eq!(sig.s_be(), hex32("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"));
        assert_eq!(pk.to_affine_be().0, hex32("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"));
    }

    /// Engine keygen 래퍼(본문 + 스택 소거)를 거친 키 쌍이 서로 맞는지 — 반환된 Q 가 d·G 이고
    /// 양방향 합의가 같은 Z 를 낸다 (반환 슬롯 전달이 깨지면 여기서 드러난다).
    #[test]
    fn engine_keygen_pair_is_consistent_after_scrub() {
        let e = crate::CryptoEngine::new();
        e.power_on().expect("power_on");
        let (sk_a, pk_a) = e.ecdh_p256_keygen().expect("keygen A");
        let (sk_b, pk_b) = e.ecdh_p256_keygen().expect("keygen B");
        assert_eq!(sk_a.public_key().unwrap(), pk_a);
        assert_ne!(sk_a.as_be_bytes(), &[0u8; 32]);
        let z_ab = e.ecdh_p256_agree(&sk_a, &pk_b).expect("agree A");
        let z_ba = e.ecdh_p256_agree(&sk_b, &pk_a).expect("agree B");
        assert_eq!(z_ab.as_bytes(), z_ba.as_bytes());
        // import 경로도 같은 키를 돌려준다.
        let sk_a2 = e.ecdh_p256_import_private_key(sk_a.as_be_bytes()).expect("import");
        assert_eq!(sk_a2.public_key().unwrap(), pk_a);
    }

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[i*2..i*2+2], 16).unwrap();
        }
        out
    }
}
