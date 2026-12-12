//! ECDH P-224 키 합의 — SP 800-56A Rev.3 §5.7.1.2 ECC CDH Primitive.
//!
//! NIST P-224 (FIPS 186-4) 기반 — `EcdhP256` 와 같은 API 표면, RustCrypto `p224`
//! v0.13 crate 위 wrapper. 보안 강도 약 112-bit (P-256 의 128-bit 보다 낮음 —
//! 호환성 / 레거시 시스템 인터페이스 용도).
//!
//! ## API 일관성
//! `EcdhP256` 와 동일 패턴 — `EcdhP224{PrivateKey, PublicKey, SharedSecret}` 타입.
//! 28 byte 좌표 (P-224 field) / 28 byte 공유비밀.
//! 외부 진입점은 `CryptoEngine::ecdh_p224_keygen` / `ecdh_p224_import_private_key` /
//! `ecdh_p224_agree` 와 `EcdhP224PublicKey::from_be_coords` 뿐이다.
//! `EcdhP224PrivateKey::{from_be_bytes, public_key}` 와 `EcdhP224::key_agreement` 는
//! **`pub(crate)` 내부 함수** (F1).
//!
//! ## 보안 결정
//! - 모든 외부 진입점이 검증 — peer_pk 가 (1) 무한원점 아님 (2) 좌표 ∈ [0,p) (3) 곡선 위.
//! - p224 crate 의 `PublicKey::from_encoded_point` 가 SubtleChoice 로 off-curve 거부.
//! - 합의점이 무한원점이면 Err (SP 800-56A Rev.3 §5.7.1.2) — `shared_x_from_point`.
//! - `ZeroizeOnDrop` 은 **wrapper 구조체**(`EcdhP224PrivateKey`, `EcdhP224SharedSecret`)에만
//!   해당한다. 파싱한 스칼라·합의점 임시값은 각 함수가 명시적으로 소거한다. upstream
//!   내부 임시값 (`NonZeroScalar::try_from` 의 `CtOption`, primeorder `Mul` 의 스칼라 바이트
//!   사본·16 항목 표·누산기, `to_affine` 의 Z⁻¹, `x()` 의 필드 원소 사본) 은 이름으로 닿지
//!   않으므로, 비밀을 다루는 네 함수는 본문을 인라인 금지 `*_inner` 에 두고 래퍼가 같은
//!   깊이에서 `p256::scrub_dead_stack` (16 KiB) 을 불러 방금 죽은 프레임을 덮는다.
//!   release 실측 (rustc 1.97.0, x86_64): 래퍼 아래 최대 깊이는 합의 약 3.8 KiB,
//!   DRBG 를 포함한 keygen 약 4.3 KiB (여유 약 12 KiB) — 툴체인·`p224` 버전·인라인이 바뀌면 다시 잴 것
//!   (`scripts/check_ct_scalar_mul.sh` (9) 가 래퍼 모양과 프레임 합 상한을 확인).
//! - **Z 는 raw 공유비밀** — 직접 키로 사용 금지, 반드시 KBKDF/HKDF 통과.
//! - reject sampling keygen — d ∈ [1, n-1] 보장 (16 회 재시도 한도).

use p224::elliptic_curve::group::Group;
use p224::elliptic_curve::point::AffineCoordinates;
use p224::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p224::{EncodedPoint, NonZeroScalar, ProjectivePoint, PublicKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::core::ecdsa::p256::scrub_dead_stack;

/// ECDH P-224 비밀키 (스칼라 d, big-endian 28 byte). Drop 시 자동 zeroize.
///
/// 스칼라는 **힙** 에 둔다 (`Box`) — inline 이면 move (keygen/import 의 반환, 응용의 이동)
/// 마다 d 가 memcpy 되고 원본 슬롯은 소거되지 않는다. `Box` 는 포인터만 옮긴다.
/// `Zeroize` 는 힙의 d 를 제자리에서 지우고, Drop 은 해제 **전에** 지운다.
pub struct EcdhP224PrivateKey {
    d_be: Box<[u8; 28]>,
}

impl Zeroize for EcdhP224PrivateKey {
    fn zeroize(&mut self) {
        self.d_be.as_mut_slice().zeroize();
    }
}

impl Drop for EcdhP224PrivateKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for EcdhP224PrivateKey {}

#[cfg(test)]
impl EcdhP224PrivateKey {
    // 시험용 — 스칼라의 힙 주소.
    pub(crate) fn heap_addr(&self) -> usize {
        &*self.d_be as *const [u8; 28] as usize
    }
}

/// ECDH P-224 공개키 (affine Q = (x, y), 각 big-endian 28 byte).
/// Full PK Validation 통과한 경우만 생성.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcdhP224PublicKey {
    x_be: [u8; 28],
    y_be: [u8; 28],
}

/// ECDH P-224 공유비밀 — d·Q 의 x-좌표 (raw, KDF 통과 의무).
///
/// Z 는 **힙** 에 둔다 (`Box`) — 비밀키와 같은 이유: inline 이면 응용이 객체를 옮길 때마다
/// Z 가 memcpy 되고 원본 슬롯은 소거되지 않는다. Drop 은 해제 **전에** 지운다.
pub struct EcdhP224SharedSecret {
    z_be: Box<[u8; 28]>,
}

impl Zeroize for EcdhP224SharedSecret {
    fn zeroize(&mut self) {
        self.z_be.as_mut_slice().zeroize();
    }
}

impl Drop for EcdhP224SharedSecret {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for EcdhP224SharedSecret {}

#[cfg(test)]
impl EcdhP224SharedSecret {
    // 시험용 — Z 의 힙 주소.
    pub(crate) fn heap_addr(&self) -> usize {
        &*self.z_be as *const [u8; 28] as usize
    }
}

impl EcdhP224PrivateKey {
    /// `d_be` 가 [1, n-1] 범위 strict 검증 후 보관 (p224 NonZeroScalar 위임).
    /// **F1 — `pub(crate)`**: CSP 반입은 `CryptoEngine` 경유.
    #[inline(never)] // 래퍼가 호출자에 합쳐지면 반환값이 호출자 프레임의 임시 영역을 거친다.
    pub(crate) fn from_be_bytes(d_be: &[u8; 28]) -> Result<Self, &'static str> {
        let out = Self::from_be_bytes_inner(d_be);
        scrub_dead_stack(); // 본문과 upstream `try_from` 프레임을 덮는다.
        out
    }

    /// `from_be_bytes` 본문. `#[inline(never)]` — 래퍼에 합쳐지면 이 프레임이 래퍼의 살아
    /// 있는 프레임이 되어 스택 소거가 닿지 않는다.
    #[inline(never)]
    fn from_be_bytes_inner(d_be: &[u8; 28]) -> Result<Self, &'static str> {
        // S-8: 범위 검사용으로 파싱한 스칼라도 비밀 d 의 사본이다 — 검사 후 소거.
        // (`NonZeroScalar` 소거 규약은 `EcdhP224::key_agreement` 주석 참조.)
        let mut parsed = NonZeroScalar::try_from(&d_be[..]);
        parsed
            .as_mut()
            .map(|nz| nz.zeroize())
            .map_err(|_| "ECDH_P224_PRIV_OUT_OF_RANGE")?;
        // 힙에 먼저 자리를 잡고 호출자 버퍼에서 바로 복사한다 (스택 로컬에 조립하지 않는다).
        let mut boxed = Box::new([0u8; 28]);
        boxed.copy_from_slice(d_be);
        Ok(Self { d_be: boxed })
    }

    /// Q = d·G — P-224 generator 와 자기 스칼라의 곱.
    /// **F1 — `pub(crate)`** (외부는 `CryptoEngine::ecdh_p224_keygen`).
    #[inline(never)]
    ///
    /// A key object zeroized by its owner (d = 0) is rejected with
    /// `ECDH_P224_PRIV_OUT_OF_RANGE` — the same code `key_agreement` returns for it.
    pub(crate) fn public_key(&self) -> Result<EcdhP224PublicKey, &'static str> {
        let out = self.public_key_inner();
        // 본문과 upstream `from_secret_scalar` (d·G 의 projective 좌표·Z⁻¹) 프레임을 덮는다.
        scrub_dead_stack();
        out
    }

    /// `public_key` 본문. `#[inline(never)]` — `from_be_bytes_inner` 와 같은 이유.
    #[inline(never)]
    fn public_key_inner(&self) -> Result<EcdhP224PublicKey, &'static str> {
        // S-8: 파싱 결과를 `Result` 째로 들고 제자리에서 쓰고 소거한다 (`key_agreement` 주석 참조).
        let mut parsed = NonZeroScalar::try_from(&self.d_be[..]);
        let nz = match parsed.as_mut() {
            Ok(nz) => nz,
            Err(_) => return Err("ECDH_P224_PRIV_OUT_OF_RANGE"),
        };
        let pk = PublicKey::from_secret_scalar(nz);
        nz.zeroize();
        let pt = pk.as_affine().to_encoded_point(false);
        let x = pt.x().expect("uncompressed point has x");
        let y = pt.y().expect("uncompressed point has y");
        let mut x_be = [0u8; 28];
        let mut y_be = [0u8; 28];
        x_be.copy_from_slice(x);
        y_be.copy_from_slice(y);
        Ok(EcdhP224PublicKey { x_be, y_be })
    }

    /// DRBG 로 ECDH 비밀키 생성 — reject sampling (d ∈ [1, n-1]).
    /// 16 회 재시도면 사실상 무한 신뢰 (n ≈ 2^224 의 거부 확률 ≈ 0).
    /// **F1 — `pub(crate)`**: 외부 진입점은 `CryptoEngine::ecdh_p224_keygen`.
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
            let mut d_be = [0u8; 28];
            drbg.generate_with_auto_reseed(&mut d_be, &[])?;
            let parsed = Self::from_be_bytes(&d_be);
            d_be.zeroize(); // 후보 비밀키 바이트 소거 (성공 시 sk 가 힙에 자체 사본 보유) — P-256 경로와 동일
            if let Ok(sk) = parsed {
                return Ok(sk);
            }
        }
        Err("ECDH_P224_KEYGEN_REJECT_LIMIT")
    }

    /// 비밀키 raw 바이트 — KAT/테스트/KCAVP 용. 운영 코드 사용 금지 (CSP 노출).
    #[cfg(any(test, feature = "kcavp"))]
    pub fn as_be_bytes(&self) -> &[u8; 28] {
        &self.d_be
    }

    /// 키 래핑 (`CryptoEngine::wrap_private_key`) 전용 — 힙의 d 를 **빌려** 준다 (사본 없음).
    /// `pub(crate)`: 경계 밖에서는 부를 수 없고, 받는 쪽은 AES-256-GCM 의 평문으로만 쓴다.
    pub(crate) fn wrap_plaintext(&self) -> &[u8; 28] {
        &self.d_be
    }
}

impl EcdhP224PublicKey {
    /// SP 800-56A Rev.3 §5.6.2.3.3 Full Public-Key Validation:
    ///   (1) Q ≠ ∞                      — encoded point 0x04 prefix + p224 from_encoded_point
    ///   (2) x, y ∈ [0, p)               — p224 `PublicKey::from_encoded_point` 내부의
    ///                                     `FieldElement::from_repr` 가 거부. (`EncodedPoint::from_bytes`
    ///                                     는 tag 와 길이만 본다.) 범위 초과도 곡선 밖과 같은
    ///                                     `ECDH_P224_PEER_PK_NOT_ON_CURVE` 로 보고된다.
    ///   (3) Q 가 곡선 y²=x³−3x+b 위    — p224 PublicKey::from_encoded_point 의 CtOption
    ///   (4) n·Q = ∞                    — P-224 cofactor=1 → (3) 만으로 자동 만족
    /// 검증 실패 → 즉시 Err. 후속 계산 절대 수행 금지 (invalid curve attack 방어).
    pub fn from_be_coords(x_be: &[u8; 28], y_be: &[u8; 28]) -> Result<Self, &'static str> {
        let mut bytes = [0u8; 1 + 28 + 28];
        bytes[0] = 0x04; // uncompressed point format
        bytes[1..29].copy_from_slice(x_be);
        bytes[29..].copy_from_slice(y_be);
        // 방어적 매핑 — 고정 57 byte + 0x04 tag 버퍼에서는 `ECDH_P224_PEER_PK_LEN` 에 도달할 수 없다.
        let enc = EncodedPoint::from_bytes(&bytes)
            .map_err(|_| "ECDH_P224_PEER_PK_LEN")?;
        // p224 0.13: from_encoded_point 는 CtOption — None 시 off-curve / 잘못된 좌표.
        let pk_ct = PublicKey::from_encoded_point(&enc);
        if !bool::from(pk_ct.is_some()) {
            return Err("ECDH_P224_PEER_PK_NOT_ON_CURVE");
        }
        Ok(Self { x_be: *x_be, y_be: *y_be })
    }

    pub fn x_be(&self) -> [u8; 28] { self.x_be }
    pub fn y_be(&self) -> [u8; 28] { self.y_be }
}

/// ECDH P-224 namespace.
pub struct EcdhP224;

impl EcdhP224 {
    /// CDH primitive: Z = (d·Q_peer).x — 28 byte big-endian.
    /// Spec: SP 800-56A Rev.3 §5.7.1.2.
    /// 결과 점이 무한원점이면 Err (small subgroup attack 방어; P-224 cofactor=1 에선 사실상 발생 불가).
    /// **F1 — `pub(crate)`**: 외부 진입점은 `CryptoEngine::ecdh_p224_agree`.
    #[inline(never)]
    pub(crate) fn key_agreement(
        sk: &EcdhP224PrivateKey,
        peer_pk: &EcdhP224PublicKey,
    ) -> Result<EcdhP224SharedSecret, &'static str> {
        let out = Self::key_agreement_inner(sk, peer_pk);
        // 본문, upstream `try_from`·`Mul`, `shared_x_from_point` 프레임을 덮는다.
        scrub_dead_stack();
        out
    }

    /// `key_agreement` 본문. `#[inline(never)]` — 래퍼에 합쳐지면 이 프레임이 래퍼의 살아
    /// 있는 프레임이 되어 스택 소거가 닿지 않는다.
    #[inline(never)]
    fn key_agreement_inner(
        sk: &EcdhP224PrivateKey,
        peer_pk: &EcdhP224PublicKey,
    ) -> Result<EcdhP224SharedSecret, &'static str> {
        // 공개값(peer 점)을 먼저 파싱·검증한다 — 비밀 스칼라가 살아있는 구간에
        // 조기 반환이 끼어들지 않게 하기 위함.
        let mut bytes = [0u8; 1 + 28 + 28];
        bytes[0] = 0x04;
        bytes[1..29].copy_from_slice(&peer_pk.x_be);
        bytes[29..].copy_from_slice(&peer_pk.y_be);
        // 고정 57 byte + 0x04 tag 라 실패할 수 없지만, 패닉 경로를 남기지 않는다.
        let enc = EncodedPoint::from_bytes(&bytes)
            .map_err(|_| "ECDH_P224_PEER_PK_REJECT")?;
        let pk_ct = PublicKey::from_encoded_point(&enc);
        let pk: PublicKey = Option::from(pk_ct).ok_or("ECDH_P224_PEER_PK_REJECT")?;

        // S-8: `NonZeroScalar` 는 `Copy` 이고 `Zeroize` 만 구현한다 (`ZeroizeOnDrop` 아님 —
        // elliptic-curve 0.13 scalar/nonzero.rs). 값으로 넘기면 소거되지 않는 사본이 생기므로
        // 함수당 가변 스칼라를 **하나만** 두고 참조로만 넘긴 뒤 곧바로 소거한다.
        //  - 스칼라는 곱셈 직전에 만든다. 파싱 성공과 `nz.zeroize()` 사이에 `?`/return 을 두지 말 것.
        //  - `NonZeroScalar::zeroize` 는 0 이 아니라 `Scalar::ONE` 을 남긴다 (non-zero 불변식
        //    유지를 위한 upstream 의도). "0 으로 고치기" 금지.
        //  - 이름으로 소거할 수 있는 범위는 이 wrapper 가 소유한 슬롯까지다. upstream 내부
        //    임시값(`try_from` 의 `CtOption`, primeorder `Mul` 의 사본)은 이 본문이 반환한 뒤
        //    래퍼 `key_agreement` 의 스택 소거가 덮는다.
        //  - `Result` 에서 꺼내(move) 쓰면 반환 슬롯에 사본이 하나 더 남는다 (release 기계어에서
        //    상위 limb 잔류 확인). 그래서 `Result` 를 그대로 들고 `as_mut()` 로 제자리 사용·소거한다.
        // 호출자가 공개 `Zeroize` 로 소거한 키(d = 0)는 패닉 대신 Err 로 거부한다.
        //
        // 곱셈은 upstream `elliptic_curve::ecdh::diffie_hellman` 과 **같은 연산**
        // (`ProjectivePoint::from(Q) * d`)을 직접 수행한다 — upstream 은 결과 점의 무한원점
        // 검사 없이 x 좌표를 감싸 돌려주므로 SP 800-56A §5.7.1.2 의 검사를 여기서 한다.
        let mut parsed = NonZeroScalar::try_from(&sk.d_be[..]);
        let mut shared = match parsed.as_mut() {
            Ok(nz) => {
                let p = ProjectivePoint::from(*pk.as_affine()) * &**nz;
                nz.zeroize();
                p
            }
            Err(_) => return Err("ECDH_P224_PRIV_OUT_OF_RANGE"),
        };
        shared_x_from_point(&mut shared)
    }
}

/// 합의점 P = d·Q → Z = P.x. SP 800-56A Rev.3 §5.7.1.2: P 가 무한원점이면 오류.
///
/// 점은 `Copy` 라 값으로 받으면 호출자 쪽에 소거되지 않는 사본이 남는다 → `&mut` 로 받아
/// **성공·오류 양 경로 모두** 여기서 소거한다 (projective 점, affine 점, x 좌표 바이트).
/// 분기는 `to_affine()` 뒤의 `is_identity` 결과 하나뿐이다 (그 외 데이터 의존 제어 흐름 없음).
///
/// 여기서 지우는 것은 이름 붙은 값뿐이다 (release 기계어, rustc 1.97 x86_64 에서 확인).
/// `AffineCoordinates::x()` 가 `to_repr` 에 값으로 넘기는 필드 원소 사본은 이 함수의 죽은
/// 프레임에 남는다 — 래퍼 `EcdhP224::key_agreement` 의 스택 소거가 그 프레임을 덮는다.
/// Z 바이트 자체는 (소거되는) `x` 에서 힙으로 바로 가므로 스택에 다른 사본이 없다.
/// `#[inline(never)]`: 이 잔류를 이 함수의 죽은 프레임 한 곳으로 한정하고, 호출자
/// (`key_agreement_inner`) 프레임에는 Z 사본이 생기지 않게 한다 (반환 슬롯에는 힙 포인터).
/// 툴체인을 올리면 `objdump -d -C` 로 다시 확인할 것.
#[inline(never)]
fn shared_x_from_point(
    point: &mut ProjectivePoint,
) -> Result<EcdhP224SharedSecret, &'static str> {
    // Z 의 힙 자리를 좌표 계산 **전에** 잡는다 — 할당기 호출을 넘겨 살아 있는 레지스터
    // 비밀이 없게. 오류 경로는 Drop 이 (0 인 채로) 해제한다.
    let mut out = EcdhP224SharedSecret { z_be: Box::new([0u8; 28]) };
    let is_identity = bool::from(point.is_identity());
    let mut aff = point.to_affine();
    point.zeroize();
    if is_identity {
        aff.zeroize();
        return Err("ECDH_P224_SHARED_IS_INFINITY");
    }
    let mut x = aff.x();
    // Z 를 힙 자리에 직접 쓴다. 지역 `[u8; 28]` 을 만들고 따로 소거하는 형태는 release
    // 빌드에서 Z 가 바이트 단위로 스택 여러 곳에 흩어졌다.
    out.z_be.copy_from_slice(&x[..]);
    x.zeroize();
    aff.zeroize();
    Ok(out)
}

impl EcdhP224SharedSecret {
    /// Z 의 raw 28 byte (big-endian) — **검증 도구 전용** (`kcavp` feature / 단위 시험).
    /// 기본(제출) 빌드에는 공개 접근자가 없다: Z 는 경계 밖으로 나가지 않고
    /// `CryptoEngine::derive_key_from_shared_secret` 로만 소비된다 (SP 800-56A §5.8).
    #[cfg(any(test, feature = "kcavp"))]
    pub fn as_bytes(&self) -> &[u8; 28] { &self.z_be }
    /// 경계 내부 전용 (POST KAT, 하이브리드 KEX, 엔진 KDF).
    #[cfg(not(any(test, feature = "kcavp")))]
    pub(crate) fn as_bytes(&self) -> &[u8; 28] { &self.z_be }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // 비밀키는 힙 핸들 — move 가 스칼라 d 를 복사하지 않는다.
    #[test]
    fn private_key_move_keeps_heap_address() {
        assert_eq!(core::mem::size_of::<EcdhP224PrivateKey>(), core::mem::size_of::<usize>());
        let mut d = [0u8; 28];
        d[27] = 7;
        let sk = EcdhP224PrivateKey::from_be_bytes(&d).unwrap();
        let pk = sk.public_key().unwrap();
        let before = sk.heap_addr();
        let moved = Box::new((sk, 0u8)).0;
        assert_eq!(before, moved.heap_addr());
        assert_eq!(moved.as_be_bytes(), &d);
        assert_eq!(moved.public_key().unwrap(), pk);
        let z1 = EcdhP224::key_agreement(&moved, &pk).unwrap();
        let again = EcdhP224PrivateKey::from_be_bytes(&d).unwrap();
        let z2 = EcdhP224::key_agreement(&again, &pk).unwrap();
        assert_eq!(z1.as_bytes(), z2.as_bytes());
    }

    // 공유 비밀도 힙 핸들 — move 가 Z 를 복사하지 않는다.
    #[test]
    fn shared_secret_move_keeps_heap_address() {
        assert_eq!(core::mem::size_of::<EcdhP224SharedSecret>(), core::mem::size_of::<usize>());
        let mut d = [0u8; 28];
        d[27] = 7;
        let sk = EcdhP224PrivateKey::from_be_bytes(&d).unwrap();
        let pk = sk.public_key().unwrap();
        let z = EcdhP224::key_agreement(&sk, &pk).unwrap();
        let expect = *z.as_bytes();
        assert_ne!(expect, [0u8; 28]);
        let before = z.heap_addr();
        let moved = Box::new((z, 0u8)).0;
        assert_eq!(before, moved.heap_addr());
        assert_eq!(moved.as_bytes(), &expect);
        let again = EcdhP224::key_agreement(&sk, &pk).unwrap();
        assert_eq!(again.as_bytes(), &expect);
    }

    // 공개 `Zeroize` 는 힙의 Z 를 제자리에서 0 으로 만든다 (주소 불변).
    #[test]
    fn shared_secret_zeroize_wipes_heap_in_place() {
        let sk = EcdhP224PrivateKey::from_be_bytes(&[0x11u8; 28]).unwrap();
        let mut z = EcdhP224::key_agreement(&sk, &sk.public_key().unwrap()).unwrap();
        let before = z.heap_addr();
        z.zeroize();
        assert_eq!(z.heap_addr(), before);
        assert_eq!(z.as_bytes(), &[0u8; 28]);
    }

    // 공개 `Zeroize` 는 힙의 d 를 제자리에서 0 으로 만든다 (주소 불변).
    #[test]
    fn private_key_zeroize_wipes_heap_in_place() {
        let mut sk = EcdhP224PrivateKey::from_be_bytes(&[0x11u8; 28]).unwrap();
        let before = sk.heap_addr();
        sk.zeroize();
        assert_eq!(sk.heap_addr(), before);
        assert_eq!(sk.as_be_bytes(), &[0u8; 28]);
    }

    fn hex28(s: &str) -> [u8; 28] {
        let mut out = [0u8; 28];
        let bytes = s.as_bytes();
        assert_eq!(bytes.len(), 56, "P-224 hex must be 56 chars");
        for i in 0..28 {
            let hi = nib(bytes[2 * i]);
            let lo = nib(bytes[2 * i + 1]);
            out[i] = (hi << 4) | lo;
        }
        out
    }
    fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!(),
        }
    }

    /// NIST CAVP `KAS_ECC_CDH_PrimitiveTest.txt` P-224 — first valid record.
    /// Source: csrc.nist.gov ecccdhtestvectors.zip.
    #[test]
    fn nist_cavp_p224_count1() {
        // COUNT = 1 from official KAS_ECC_CDH P-224 file.
        let qcavs_x = hex28("af33cd0629bc7e996320a3f40368f74de8704fa37b8fab69abaae280");
        let qcavs_y = hex28("882092ccbba7930f419a8a4f9bb16978bbc3838729992559a6f2e2d7");
        let d_iut   = hex28("8346a60fc6f293ca5a0d2af68ba71d1dd389e5e40837942df3e43cbd");
        let z_iut   = hex28("7d96f9a3bd3c05cf5cc37feb8b9d5209d5c2597464dec3e9983743e8");

        let sk = EcdhP224PrivateKey::from_be_bytes(&d_iut).unwrap();
        let peer_pk = EcdhP224PublicKey::from_be_coords(&qcavs_x, &qcavs_y).unwrap();
        let z = EcdhP224::key_agreement(&sk, &peer_pk).unwrap();
        assert_eq!(z.as_bytes(), &z_iut, "NIST CAVP P-224 ECDH COUNT=1");
    }

    /// 양방향 결정성 — Alice/Bob 합의 결과 동일.
    #[test]
    fn bidirectional_agreement() {
        let d_a = hex28("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        let d_b = hex28("55555555555555555555555555555555555555555555555555555555");
        let sk_a = EcdhP224PrivateKey::from_be_bytes(&d_a).unwrap();
        let sk_b = EcdhP224PrivateKey::from_be_bytes(&d_b).unwrap();
        let pk_a = sk_a.public_key().unwrap();
        let pk_b = sk_b.public_key().unwrap();
        let z_ab = EcdhP224::key_agreement(&sk_a, &pk_b).unwrap();
        let z_ba = EcdhP224::key_agreement(&sk_b, &pk_a).unwrap();
        assert_eq!(z_ab.as_bytes(), z_ba.as_bytes(), "양방향 합의 일치");
    }

    /// PK Validation — generator G accept.
    #[test]
    fn pkv_accepts_generator() {
        // P-224 generator G_x, G_y (FIPS 186-4 D.1.2)
        let g_x = hex28("b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21");
        let g_y = hex28("bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34");
        let pk = EcdhP224PublicKey::from_be_coords(&g_x, &g_y);
        assert!(pk.is_ok());
    }

    /// PK Validation — (1, 1) off-curve reject.
    #[test]
    fn pkv_rejects_off_curve() {
        let mut x = [0u8; 28]; x[27] = 1;
        let mut y = [0u8; 28]; y[27] = 1;
        let r = EcdhP224PublicKey::from_be_coords(&x, &y);
        assert!(r.is_err(), "(1,1) is not on P-224");
    }

    /// from_be_bytes — d = 0 거부.
    #[test]
    fn priv_from_zero_rejected() {
        let zero = [0u8; 28];
        assert!(EcdhP224PrivateKey::from_be_bytes(&zero).is_err());
    }

    // P-224 위수 n, n-1, 소수 p (FIPS 186-4 D.1.2.2) — 경계 시험용 상수.
    const N_HEX: &str = "ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d";
    const N_MINUS_1_HEX: &str = "ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3c";
    const P_HEX: &str = "ffffffffffffffffffffffffffffffff000000000000000000000001";
    const G_X_HEX: &str = "b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21";
    const G_Y_HEX: &str = "bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34";

    /// 비밀키 경계 — d = n 거부, d = n-1 허용, d = 2^224-1 거부 (upstream NonZeroScalar 위임 잠금).
    #[test]
    fn priv_boundary_n_rejected_n_minus_1_accepted() {
        assert_eq!(
            EcdhP224PrivateKey::from_be_bytes(&hex28(N_HEX)).err(),
            Some("ECDH_P224_PRIV_OUT_OF_RANGE")
        );
        assert!(EcdhP224PrivateKey::from_be_bytes(&hex28(N_MINUS_1_HEX)).is_ok());
        assert_eq!(
            EcdhP224PrivateKey::from_be_bytes(&[0xFFu8; 28]).err(),
            Some("ECDH_P224_PRIV_OUT_OF_RANGE")
        );
    }

    /// 공개키 좌표 경계 — x = p, y = p 는 범위 초과. upstream 이 곡선 밖과 같은 오류로 보고한다.
    #[test]
    fn pkv_rejects_coordinate_equal_to_p() {
        let p = hex28(P_HEX);
        let g_x = hex28(G_X_HEX);
        let g_y = hex28(G_Y_HEX);
        assert_eq!(
            EcdhP224PublicKey::from_be_coords(&p, &g_y).err(),
            Some("ECDH_P224_PEER_PK_NOT_ON_CURVE")
        );
        assert_eq!(
            EcdhP224PublicKey::from_be_coords(&g_x, &p).err(),
            Some("ECDH_P224_PEER_PK_NOT_ON_CURVE")
        );
        assert_eq!(
            EcdhP224PublicKey::from_be_coords(&[0xFFu8; 28], &g_y).err(),
            Some("ECDH_P224_PEER_PK_NOT_ON_CURVE")
        );
        assert_eq!(
            EcdhP224PublicKey::from_be_coords(&[0u8; 28], &[0u8; 28]).err(),
            Some("ECDH_P224_PEER_PK_NOT_ON_CURVE")
        );
    }

    /// KAT — d = n-1, peer = G → (n-1)·G = −G 이므로 Z = G.x.
    /// 공개키도 (G.x, p − G.y) 여야 한다. 스칼라 취급을 바꾸는 리팩터링의 출력 고정용.
    #[test]
    fn kat_d_n_minus_1_times_g() {
        let sk = EcdhP224PrivateKey::from_be_bytes(&hex28(N_MINUS_1_HEX)).unwrap();
        let g = EcdhP224PublicKey::from_be_coords(&hex28(G_X_HEX), &hex28(G_Y_HEX)).unwrap();
        let z = EcdhP224::key_agreement(&sk, &g).unwrap();
        assert_eq!(z.as_bytes(), &hex28(G_X_HEX), "(n-1)·G 의 x 는 G.x");

        let pk = sk.public_key().unwrap();
        assert_eq!(pk.x_be(), hex28(G_X_HEX));
        // p − G.y
        assert_eq!(
            pk.y_be(),
            hex28("42c89c774a08dc04b3dd201932bc8a5ea5f8b89bbb2a7e667aff81cd")
        );
    }

    /// `EcdhP224PrivateKey` 는 공개 `Zeroize` 를 가지므로 호출자가 키를 소거한 뒤
    /// 합의에 넘길 수 있다. 그때 패닉이 아니라 Err 여야 한다 (모듈은 패닉 금지).
    #[test]
    fn zeroized_private_key_yields_err_not_panic() {
        let d = hex28("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF01234567");
        let mut sk = EcdhP224PrivateKey::from_be_bytes(&d).unwrap();
        let pk = sk.public_key().unwrap();
        sk.zeroize();
        assert_eq!(
            EcdhP224::key_agreement(&sk, &pk).err(),
            Some("ECDH_P224_PRIV_OUT_OF_RANGE")
        );
    }

    /// SP 800-56A Rev.3 §5.7.1.2 — 합의점이 무한원점이면 Z 를 내지 않고 오류.
    /// (정상 입력으로는 도달 불가 — fault 등으로 항등원이 나온 경우를 직접 주입.)
    /// 오류 경로에서도 호출자의 점이 소거됐는지 함께 확인.
    #[test]
    fn shared_point_identity_rejected() {
        let mut p = p224::ProjectivePoint::IDENTITY;
        assert_eq!(
            shared_x_from_point(&mut p).err(),
            Some("ECDH_P224_SHARED_IS_INFINITY")
        );

        // 정상 점(G) 은 G.x 를 내고, 성공 경로에서도 호출자의 점을 소거(기본값 = 항등원)한다.
        let mut g = p224::ProjectivePoint::GENERATOR;
        let z = shared_x_from_point(&mut g).unwrap();
        assert_eq!(z.as_bytes(), &hex28(G_X_HEX));
        assert_eq!(g, p224::ProjectivePoint::default(), "성공 경로에서도 점 소거");
    }

    /// DRBG keygen reject sampling 정상 동작 — 결정적 entropy → 결정적 d.
    #[test]
    fn keygen_with_deterministic_drbg() {
        use crate::core::aes::AesKey256;
        use crate::rng::drbg::Drbg;
        // KcmvpDrbg = Drbg<AesKey256>
        let mut drbg: Drbg<AesKey256> = Drbg::new_zeroed();
        drbg.instantiate_with_entropy(&[0x42u8; 48], &[], &[], true).unwrap();
        let sk = EcdhP224PrivateKey::generate_with_drbg(&mut drbg).unwrap();
        let pk1 = sk.public_key().unwrap();
        let pk2 = sk.public_key().unwrap();
        assert_eq!(pk1, pk2, "결정성");
    }

    /// 결과 점 무한원점 거부 회귀 — d=n 같은 위험은 from_be_bytes 가 차단 (NonZeroScalar 가 mod n=0 거부).
    /// 추가 sanity — 정상 round-trip 후 Z 가 0 아님.
    #[test]
    fn z_nonzero_sanity() {
        let d = hex28("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF01234567");
        let sk = EcdhP224PrivateKey::from_be_bytes(&d).unwrap();
        let pk = sk.public_key().unwrap();
        let z = EcdhP224::key_agreement(&sk, &pk).unwrap();
        assert!(z.as_bytes().iter().any(|&b| b != 0), "Z 가 모두 0 이면 산술 회귀");
    }

    /// Engine keygen 래퍼(본문 + 스택 소거)를 거친 키 쌍이 서로 맞는지 — 반환된 Q 가 d·G 이고
    /// 양방향 합의가 같은 Z 를 낸다 (P-256 쌍둥이 `engine_keygen_pair_is_consistent_after_scrub`).
    #[test]
    fn engine_keygen_pair_is_consistent_after_scrub() {
        let e = crate::CryptoEngine::new();
        e.power_on().expect("power_on");
        let (sk_a, pk_a) = e.ecdh_p224_keygen().expect("keygen A");
        let (sk_b, pk_b) = e.ecdh_p224_keygen().expect("keygen B");
        assert_eq!(sk_a.public_key().unwrap(), pk_a);
        assert_ne!(sk_a.as_be_bytes(), &[0u8; 28]);
        let z_ab = e.ecdh_p224_agree(&sk_a, &pk_b).expect("agree A");
        let z_ba = e.ecdh_p224_agree(&sk_b, &pk_a).expect("agree B");
        assert_eq!(z_ab.as_bytes(), z_ba.as_bytes());
        // import 경로도 같은 키를 돌려주고, 오류 문자열은 그대로다.
        let sk_a2 = e.ecdh_p224_import_private_key(sk_a.as_be_bytes()).expect("import");
        assert_eq!(sk_a2.public_key().unwrap(), pk_a);
        assert_eq!(
            e.ecdh_p224_import_private_key(&[0u8; 28]).err(),
            Some("ECDH_P224_PRIV_OUT_OF_RANGE")
        );
    }
}
