//! [Cryptographic Boundary] 하이브리드 키 설정 — ECDH P-256 ∥ ML-KEM-768 → KBKDF.
//!
//! NCSC kcmvp.or.kr 검증대상 카테고리: **양자내성암호 하이브리드 키 설정**
//! (DH/ECDH ∥ PQC → KBKDF-HMAC-SHA256). 이 카테고리는 ML-KEM 단독 노출을 금지하나,
//! 하이브리드 wrapper 내부 컴포넌트로의 ML-KEM 사용은 인정.
//!
//! ## 동작 모형
//!
//! ```text
//!  Responder (B)                       Initiator (A)
//!  ───────────────                     ───────────────
//!  responder_keygen_with_drbg
//!    → (HybridResponderKeyPair,        ┐
//!       HybridPublicKey)               │  HybridPublicKey 사전 공유
//!                                       │  (인증서/디렉토리/TOFU)
//!                                       ▼
//!                                       initiator_encapsulate(
//!                                         drbg, peer_pub, context
//!                                       )
//!                                       → (HybridTransport,
//!                                          HybridSessionKey)
//!                                       ┐
//!                                       │  HybridTransport 전송
//!                                       │  (ephemeral ECDH pk + ML-KEM ct)
//!                                       ▼
//!  responder_decapsulate(
//!    keypair, transport, context
//!  )
//!  → HybridSessionKey  (양측 동일)
//! ```
//!
//! ## 키 결합 (NCSC 하이브리드 범주 정의 — SP 800-108r1 KBKDF 를 KI = Z_classic ∥ Z_pqc 로 직접 사용)
//!
//! 주의: 공유 비밀을 이어 붙이는 것(Z ∥ T)은 SP 800-56C Rev.2 의 하이브리드 공유 비밀 개념과 같지만,
//! KDF 단계는 56C 의 1단계·2단계 유도 어느 쪽도 아니다 (국가 스킴 정의를 따른다). 56C 준수라고
//! 표기하지 말 것. (56C 형태가 필요한 일반 키 합의는 `derive_key_from_shared_secret` 의 2단계 KDF.)
//!
//! ```text
//!   z_classic = ECDH(d_eph_A, Q_B)              // 32 byte big-endian
//!   z_pqc     = ML-KEM-768.Decap(dk_B, ct)      // 32 byte
//!
//!   KI         = z_classic ∥ z_pqc               // 64 byte (순서 고정)
//!   transcript = Q_B ∥ ek_B ∥ Q_eph_A ∥ ct       // 2400 byte (공개값 binding)
//!   K  = KBKDF_Counter_HMAC_SHA256(
//!          KI      = KI,
//!          Label   = "kcmvp-hybrid-kex-v2",
//!          Context = transcript ∥ caller-supplied (caller ≥ 1 byte),
//!          L       = 256 bit
//!        )
//! ```
//!
//! ## NCSC 보안 논리 (이중 안전망)
//!
//! - ML-KEM (FIPS 203, 2024 표준) 의 격자 가정이 새로운 분석으로 깨져도 → ECDH 이산
//!   대수가 기밀성 보호.
//! - CRQC (양자컴퓨터) 도래로 ECDH 깨져도 → ML-KEM 이 기밀성 보호.
//! - 두 가정이 동시 깨지는 시나리오만 보안 실패.
//!
//! ## 결정 사항
//!
//! - **순서 고정 z_classic ∥ z_pqc**: 승인 스킴의 공유 비밀을 앞에 두는 SP 800-56C Rev.2 의 Z ∥ T 순서와 같다 (양측 합의 단일 spec).
//! - **Transcript binding (v2)**: ML-KEM ct + 양측 공개키(responder ek/ecdh pk + initiator
//!   ephemeral ecdh pk)를 KDF Context 에 묶어 MAL-BIND-K-CT/PK 확보 (X-Wing / SP 800-227 /
//!   IACR ePrint 2025/1416). ML-KEM 단독의 ct/pk non-binding 을 보완.
//! - **Label `"kcmvp-hybrid-kex-v2"`**: 프로토콜 변경 시 증가.
//! - **Context 비어있지 않음 강제**: KCMVP 도메인 분리 심사 대비.
//! - **Initiator ECDH ephemeral**: forward secrecy. Responder ECDH static (장기) — TLS
//!   server 모형. 양측 ephemeral 원하면 별도 핸드쉐이크 필요.
//! - **ML-KEM 항상 Responder static**: encapsulation key 가 long-term peer 키이므로.
//! - **PCT 강제** (KCMVP §7.10): responder_keygen 직후 round-trip 1회.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::core::ecdh::{
    EcdhP256, EcdhP256PrivateKey, EcdhP256PublicKey, EcdhP256SharedSecret,
};
use crate::core::kbkdf::kbkdf_derive_key_256_into;
use crate::core::ml_kem::{
    self, MlKem768Ct, MlKem768DecKey, MlKem768EncKey,
};
use crate::rng::drbg::KcmvpDrbg;

// ---------------------------------------------------------------------------
// 상수 — 프로토콜 spec.
// ---------------------------------------------------------------------------

/// KBKDF Label — 프로토콜 버전. 변경 시 증가 (도메인 분리).
/// v2: ct/pk transcript binding 추가 (MAL-BIND-K-CT/PK, X-Wing/SP 800-227 계열).
pub const HYBRID_KEX_LABEL: &[u8] = b"kcmvp-hybrid-kex-v2";

/// 세션 키 길이 (AES-256 / HMAC-SHA-256 적합).
pub const HYBRID_KEX_SESSION_KEY_LEN: usize = 32;

/// 키 결합 KI 길이 = ECDH Z (32) + ML-KEM ss (32).
const KI_LEN: usize = 64;

// 세션 키는 `kbkdf_derive_key_256_into` 의 32 byte 목적지에 제자리로 유도된다.
const _: () = assert!(HYBRID_KEX_SESSION_KEY_LEN == 32);

/// PCT round-trip 메시지 (ML-KEM responder_keygen 직후).
const PCT_MESSAGE: [u8; 32] = *b"kcmvp-hybrid-kex-pct-v1-msg-32by";

// ---------------------------------------------------------------------------
// 공개 타입 — 외부 응용이 직접 보유 가능. ML-KEM 내부 타입은 노출 X.
// ---------------------------------------------------------------------------

/// Responder 의 장기 키쌍 (ECDH 비밀키 + ML-KEM decapsulation key).
///
/// **CSP** — Drop 시 ml-kem zeroize feature + ECDH ZeroizeOnDrop 가 자동 정리.
/// 두 비밀 (ECDH d, ML-KEM dk) 은 각각 힙에 있고 이 구조체는 포인터 둘과 공개 Q_B 만
/// 담는다 — 키쌍을 move 해도 비밀은 복사되지 않는다. inline 비밀 필드를 추가하지 말 것.
///
/// **저장·복원**: 평문 바이트를 내놓는 경로는 없다. 프로세스 수명을 넘겨 보관하려면
/// `CryptoEngine::wrap_private_key` 로 KEK (AES-256-GCM) 아래 암호화한 블롭을 저장하고,
/// 재기동 후 `CryptoEngine::unwrap_private_key` 에 블롭과 `HybridPublicKey` 를 넣어 복원한다.
///
/// `ecdh_pk` 는 PCT 를 통과한 Q_B = d·G 의 사본 (공개값, CSP 아님).
/// decapsulate 가 transcript 를 재구성할 때마다 비밀 스칼라로 d·G 를 다시 계산하지 않도록
/// 보관한다 — 세션당 비밀 의존 스칼라 곱 1회 제거. 생성 지점은 `responder_keygen_inner`
/// 와 `responder_keypair_from_wrap_plaintext` 둘뿐이고, 둘 다 d·G 를 두 번 도출해
/// 비교한 값을 넣으므로 항상 `ecdh_sk.public_key()` 와 같다.
pub struct HybridResponderKeyPair {
    pub(crate) ecdh_sk: EcdhP256PrivateKey,
    pub(crate) ecdh_pk: EcdhP256PublicKey,
    pub(crate) mlkem_dk: MlKem768DecKey,
}

/// Responder 의 공개 자료 (peer 에 사전 공유). Initiator 가 캡슐화에 사용.
///
/// 직렬화: ECDH x(32) ∥ ECDH y(32) ∥ ML-KEM ek(1184) = 1248 byte. `to_bytes()` 참조.
#[derive(Clone)]
pub struct HybridPublicKey {
    pub(crate) ecdh_pk: EcdhP256PublicKey,
    pub(crate) mlkem_ek: MlKem768EncKey,
}

/// Initiator → Responder 전송 wire format — 세션마다 신규.
///
/// 직렬화: 우리 ephemeral ECDH x(32) ∥ y(32) ∥ ML-KEM ct(1088) = 1152 byte.
#[derive(Clone)]
pub struct HybridTransport {
    pub(crate) ephemeral_ecdh_pk: EcdhP256PublicKey,
    pub(crate) mlkem_ct: MlKem768Ct,
}

/// 양측 공유 세션 키 (32 byte). 호출자가 사용 후 즉시 소각.
/// AES-256-GCM 키, HMAC-SHA-256 키, 또는 KBKDF 의 KI 로 활용.
///
/// 키는 **힙** 에 둔다 (`Box`) — inline 이면 반환·이동마다 32 byte 가 memcpy 되고 원본
/// 슬롯은 소거되지 않는다. `Zeroize` 는 힙의 키를 제자리에서, Drop 은 해제 **전에** 지운다.
pub struct HybridSessionKey {
    bytes: Box<[u8; HYBRID_KEX_SESSION_KEY_LEN]>,
}

impl Zeroize for HybridSessionKey {
    fn zeroize(&mut self) {
        self.bytes.as_mut_slice().zeroize();
    }
}

impl Drop for HybridSessionKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for HybridSessionKey {}

impl HybridSessionKey {
    pub fn as_bytes(&self) -> &[u8; HYBRID_KEX_SESSION_KEY_LEN] {
        &self.bytes
    }

    /// 0 으로 채운 힙 자리. KDF 가 여기에 **직접** 쓴다 — 스택 배열에 유도한 뒤 복사하는
    /// 형태나 배열을 값으로 받는 생성자는 두지 않는다 (넘긴 쪽 스택에 사본이 남는다).
    /// 유도 실패 (`?`) 시에는 Drop 이 지우고 해제한다.
    #[inline(always)]
    fn zeroed() -> Self {
        Self { bytes: Box::new([0u8; HYBRID_KEX_SESSION_KEY_LEN]) }
    }

    // 시험용 — 세션 키의 힙 주소.
    #[cfg(test)]
    pub(crate) fn heap_addr(&self) -> usize {
        &*self.bytes as *const [u8; HYBRID_KEX_SESSION_KEY_LEN] as usize
    }
}

impl PartialEq for HybridSessionKey {
    fn eq(&self, other: &Self) -> bool {
        // 상수시간 비교 — 세션 키 비교는 sidechannel-free.
        let mut acc: u8 = 0;
        for i in 0..HYBRID_KEX_SESSION_KEY_LEN {
            acc |= self.bytes[i] ^ other.bytes[i];
        }
        core::hint::black_box(acc) == 0
    }
}
impl Eq for HybridSessionKey {}

// 비밀 자료 — Debug 출력에서 byte 노출 금지. assert_eq! 호환을 위해 redact 구현만.
impl core::fmt::Debug for HybridSessionKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HybridSessionKey([REDACTED 32B])")
    }
}

// 공개 자료지만 ml-kem 타입이 Debug 미구현 → 수동 정의 (test assert_eq! 호환).
impl core::fmt::Debug for HybridPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_fmt(format_args!("HybridPublicKey(1248B)"))
    }
}
impl core::fmt::Debug for HybridTransport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_fmt(format_args!("HybridTransport(1152B)"))
    }
}

// ---------------------------------------------------------------------------
// 직렬화 helper — wire format.
// ---------------------------------------------------------------------------

/// 정확한 wire format 길이 (외부 응용/네트워크 검증 helper).
pub const HYBRID_PUBLIC_KEY_BYTES: usize = 32 + 32 + 1184; // 1248
pub const HYBRID_TRANSPORT_BYTES: usize = 32 + 32 + 1088;  // 1152

impl HybridPublicKey {
    /// 직렬화: x(32) ∥ y(32) ∥ ek(1184) = 1248 byte.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_PUBLIC_KEY_BYTES);
        out.extend_from_slice(&self.ecdh_pk.x_be());
        out.extend_from_slice(&self.ecdh_pk.y_be());
        out.extend_from_slice(&ml_kem::ek_to_bytes(&self.mlkem_ek));
        out
    }

    /// Wire format 1248 byte → 검증된 `HybridPublicKey`.
    ///
    /// 검증:
    /// - 길이 정확히 1248 byte
    /// - ECDH 좌표 ∈ [0, p) + 곡선 위 (Full PK Validation, SP 800-56A Rev.3 §5.6.2.3.3)
    /// - ML-KEM ek 길이 1184 + ml-kem upstream `EncapsulationKey::new` 의미 검증
    ///
    /// 실패 시 어떤 후속 계산도 수행 X — invalid curve / malformed ek attack 방어.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != HYBRID_PUBLIC_KEY_BYTES {
            return Err("HYBRID_PUBKEY_LEN");
        }
        let mut x = [0u8; 32];
        x.copy_from_slice(&bytes[..32]);
        let mut y = [0u8; 32];
        y.copy_from_slice(&bytes[32..64]);
        let ecdh_pk = EcdhP256PublicKey::from_be_coords(&x, &y)?;
        let mlkem_ek = ml_kem::ek_from_bytes(&bytes[64..])?;
        Ok(Self { ecdh_pk, mlkem_ek })
    }
}

impl HybridTransport {
    /// 직렬화: ephemeral_x(32) ∥ ephemeral_y(32) ∥ ct(1088) = 1152 byte.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_TRANSPORT_BYTES);
        out.extend_from_slice(&self.ephemeral_ecdh_pk.x_be());
        out.extend_from_slice(&self.ephemeral_ecdh_pk.y_be());
        out.extend_from_slice(&ml_kem::ct_to_bytes(&self.mlkem_ct));
        out
    }

    /// Wire format 1152 byte → 검증된 `HybridTransport`.
    ///
    /// 검증:
    /// - 길이 정확히 1152 byte
    /// - ephemeral ECDH 좌표 ∈ [0, p) + 곡선 위 (Full PK Validation)
    /// - ML-KEM ct 길이 1088 + ml-kem upstream `Ciphertext::try_from`
    ///
    /// **주의**: ML-KEM ct 변조는 본 함수에서 거부 안 됨 (FIPS 203 FO implicit
    /// rejection 의 의도된 동작 — decapsulate 단계에서 random ss 반환). 변조 탐지는
    /// 상위 layer 의 authenticated encryption 책임.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != HYBRID_TRANSPORT_BYTES {
            return Err("HYBRID_TRANSPORT_LEN");
        }
        let mut x = [0u8; 32];
        x.copy_from_slice(&bytes[..32]);
        let mut y = [0u8; 32];
        y.copy_from_slice(&bytes[32..64]);
        let ephemeral_ecdh_pk = EcdhP256PublicKey::from_be_coords(&x, &y)?;
        let mlkem_ct = ml_kem::ct_from_bytes(&bytes[64..])?;
        Ok(Self { ephemeral_ecdh_pk, mlkem_ct })
    }
}

// ---------------------------------------------------------------------------
// 핵심 API — 3 함수.
// ---------------------------------------------------------------------------

/// Responder 의 장기 키쌍 + 공개키 생성. PCT 자동 수행 (KCMVP §7.10).
///
/// 호출 1회로 양 알고리즘 키쌍 동시 생성 → 항상 짝 보장 (ECDH 만 또는 ML-KEM 만 사용 방지).
#[inline(never)] // 호출자에 인라인되면 반환값이 호출자 프레임의 임시 영역을 거친다.
pub fn responder_keygen_with_drbg(
    drbg: &mut KcmvpDrbg,
) -> Result<(HybridResponderKeyPair, HybridPublicKey), &'static str> {
    // 본문은 인라인 금지 `*_inner` 에서 실행하고, 반환 직후 그 죽은 프레임을 덮는다
    // (컴파일러가 만든 임시 사본·`Result` 에서 꺼낸 원본·ECDH 내부 프레임 포함).
    let r = responder_keygen_inner(drbg);
    ml_kem::scrub_dead_stack();
    r
}

#[inline(never)]
fn responder_keygen_inner(
    drbg: &mut KcmvpDrbg,
) -> Result<(HybridResponderKeyPair, HybridPublicKey), &'static str> {
    // ECDH 키쌍 — ZeroizeOnDrop, reject sampling.
    let ecdh_sk = EcdhP256PrivateKey::generate_with_drbg(drbg)?;

    // ECDH PCT (KCMVP §7.10) — Engine::ecdh_p256_keygen 와 동일 패턴.
    // d·G 두 번 도출 → 일치 확인 (HW glitch / 결정성 회귀 검출).
    let ecdh_pk1 = ecdh_sk.public_key()?;
    let ecdh_pk2 = ecdh_sk.public_key()?;
    if ecdh_pk1 != ecdh_pk2 {
        return Err("ECDH_PCT_FAIL");
    }
    let ecdh_pk = ecdh_pk1;

    // ML-KEM 키쌍 — DRBG 64 byte seed 추출. (ek 는 dk 내부에서 clone — ml-kem upstream 필수.)
    let (mlkem_dk, mlkem_ek) = ml_kem::ml_kem768_keygen_with_drbg(drbg)?;

    // ML-KEM PCT — round-trip 1회 (encap → decap 결과 일치 검증).
    ml_kem::ml_kem768_pct(&mlkem_dk, &mlkem_ek, &PCT_MESSAGE)?;

    // mlkem_ek 는 PCT 후 외부 clone 불필요 — HybridPublicKey 로 move.
    // (HybridResponderKeyPair 는 mlkem_dk 만 필요; ek 는 dk.encapsulation_key() 로 재도출 가능.)
    // ecdh_pk 는 PCT 통과한 Q_B 를 키쌍에도 보관 (decap 의 transcript 재구성용, 공개값).
    Ok((
        HybridResponderKeyPair { ecdh_sk, ecdh_pk: ecdh_pk.clone(), mlkem_dk },
        HybridPublicKey { ecdh_pk, mlkem_ek },
    ))
}

/// Initiator 가 peer 의 `HybridPublicKey` 로 캡슐화. 세션마다 ephemeral ECDH 새로 생성.
///
/// `context` 는 비어있지 않아야 함 (KCMVP 도메인 분리 강제). 권장 내용:
/// - 세션/연결 ID
/// - peer identity (인증서 fingerprint 등)
/// - 트랜스크립트 해시 (TLS 스타일)
///
/// 반환:
/// - `HybridTransport`: peer 에게 전송 (wire format `to_bytes()` 사용 가능)
/// - `HybridSessionKey`: 양측 공유 32 byte 세션 키
#[inline(never)]
pub fn initiator_encapsulate(
    drbg: &mut KcmvpDrbg,
    peer_pub: &HybridPublicKey,
    context: &[u8],
) -> Result<(HybridTransport, HybridSessionKey), &'static str> {
    // `responder_keygen_with_drbg` 와 같은 구조 — 죽은 프레임 (ECDH·ML-KEM·KBKDF 임시값) 을
    // 통째로 덮는다. 세션 키 자체는 힙에 직접 유도되어 반환값 튜플에는 포인터만 있다.
    let r = initiator_encapsulate_inner(drbg, peer_pub, context);
    ml_kem::scrub_dead_stack();
    r
}

#[inline(never)]
fn initiator_encapsulate_inner(
    drbg: &mut KcmvpDrbg,
    peer_pub: &HybridPublicKey,
    context: &[u8],
) -> Result<(HybridTransport, HybridSessionKey), &'static str> {
    if context.is_empty() {
        return Err("HYBRID_KEX_EMPTY_CONTEXT");
    }

    // ① 클래식 — ephemeral ECDH 키쌍 + 합의.
    let our_eph_sk = EcdhP256PrivateKey::generate_with_drbg(drbg)?;
    let our_eph_pk = our_eph_sk.public_key()?;
    let z_classic = EcdhP256::key_agreement(&our_eph_sk, &peer_pub.ecdh_pk)?;

    // ② 양자내성 — ML-KEM encap (peer 의 ek 로).
    let (mlkem_ct, z_pqc) = ml_kem::ml_kem768_encap_with_drbg(drbg, &peer_pub.mlkem_ek)?;

    // ③ Transcript binding (MAL-BIND-K-CT/PK) — 공개값(양측 pk + responder ek + ct) 구성.
    let transcript = build_transcript(
        &peer_pub.ecdh_pk,
        &ml_kem::ek_to_bytes(&peer_pub.mlkem_ek),
        &our_eph_pk,
        &mlkem_ct[..],
    );

    // ④ 결합 — KI = z_classic ∥ z_pqc, Context = transcript ∥ caller context.
    //    세션 키는 힙 자리에 직접 유도한다 (스택 사본 없음, `?` 경로는 Drop 이 소거).
    let mut session = HybridSessionKey::zeroed();
    derive_session_key_into(&z_classic, z_pqc.as_bytes(), &transcript, context, &mut session.bytes)?;

    // our_eph_sk, z_classic, z_pqc 모두 Drop 으로 zeroize. session 은 포인터만 이동.
    Ok((HybridTransport { ephemeral_ecdh_pk: our_eph_pk, mlkem_ct }, session))
}

/// Responder 가 받은 transport 로 디캡슐화. Initiator 와 동일한 `context` 사용 필수.
///
/// `context` 불일치 시 다른 세션 키 도출 (설계된 안전 fail) — 상위 layer 의 AEAD 가
/// 탐지. 본 함수는 `context` 비교 자체는 수행 X (의미 모름).
#[inline(never)]
pub fn responder_decapsulate(
    keypair: &HybridResponderKeyPair,
    transport: &HybridTransport,
    context: &[u8],
) -> Result<HybridSessionKey, &'static str> {
    let r = responder_decapsulate_inner(keypair, transport, context);
    ml_kem::scrub_dead_stack();
    r
}

#[inline(never)]
fn responder_decapsulate_inner(
    keypair: &HybridResponderKeyPair,
    transport: &HybridTransport,
    context: &[u8],
) -> Result<HybridSessionKey, &'static str> {
    if context.is_empty() {
        return Err("HYBRID_KEX_EMPTY_CONTEXT");
    }

    // ① ECDH 합의 (우리 장기 sk + peer 의 ephemeral pk).
    let z_classic = EcdhP256::key_agreement(&keypair.ecdh_sk, &transport.ephemeral_ecdh_pk)?;

    // ② ML-KEM 디캡슐화 (FO implicit rejection — 변조 ct 시 random ss 반환).
    let z_pqc = ml_kem::ml_kem768_decap(&keypair.mlkem_dk, &transport.mlkem_ct)?;

    // ③ Transcript binding — initiator 와 동일 공개값으로 재구성
    //    (keygen 에서 보관한 자기 ecdh pk + dk 에서 재도출한 ml-kem ek).
    let transcript = build_transcript(
        &keypair.ecdh_pk,
        &ml_kem::dk_to_ek_bytes(&keypair.mlkem_dk),
        &transport.ephemeral_ecdh_pk,
        &transport.mlkem_ct[..],
    );

    // ④ 동일 결합 공식 — 힙 자리에 직접 유도.
    let mut session = HybridSessionKey::zeroed();
    derive_session_key_into(&z_classic, z_pqc.as_bytes(), &transcript, context, &mut session.bytes)?;
    Ok(session)
}

// ---------------------------------------------------------------------------
// 키 래핑 (암호화 저장) — `CryptoEngine::wrap_private_key` / `unwrap_private_key` 전용.
// 평문 = ECDH d(32) ∥ ML-KEM seed d∥z(64). 결합 데이터 = Q_B(64) ∥ ek(1184) (공개값).
// ---------------------------------------------------------------------------

/// 하이브리드 키쌍의 래핑 평문 길이 — ECDH d (32) + ML-KEM seed (64).
pub(crate) const HYBRID_WRAP_PLAINTEXT_LEN: usize = 32 + 64;

impl HybridPublicKey {
    /// 키 래핑의 결합 데이터 — wire format 과 같은 Q_B.x ∥ Q_B.y ∥ ek (1248 byte, 공개값).
    pub(crate) fn wrap_binding(&self) -> Vec<u8> {
        self.to_bytes()
    }
}

impl HybridResponderKeyPair {
    /// 래핑 평문을 호출자의 (소거되는) 버퍼에 쓰고, 이 키쌍의 결합 데이터 (공개값) 를 돌려준다.
    ///
    /// 보관 중인 Q_B 를 그대로 믿지 않는다: d·G 를 다시 도출해 비교한다 (불일치 =
    /// `ECDH_PCT_FAIL`). 잘못된 공개값에 묶인 블롭은 복원할 수 없기 때문.
    ///
    /// 이 프레임에는 비밀이 값으로 올라오지 않는다 (d 는 힙 → 호출자 버퍼로 바로 복사,
    /// seed 는 `dk_seed_into` 가 호출자 버퍼에 쓰고 자기 프레임을 덮는다). 죽은 스택 소거는
    /// 호출 사슬 꼭대기의 `CryptoEngine::wrap_private_key` 가 한 번 더 한다.
    #[inline(never)]
    pub(crate) fn wrap_plaintext_into(
        &self,
        out: &mut [u8; HYBRID_WRAP_PLAINTEXT_LEN],
    ) -> Result<Vec<u8>, &'static str> {
        if self.ecdh_sk.public_key()? != self.ecdh_pk {
            return Err("ECDH_PCT_FAIL");
        }
        let (d, seed) = out.split_at_mut(32);
        d.copy_from_slice(self.ecdh_sk.wrap_plaintext());
        // 길이는 상수로 고정 — 변환 실패는 도달 불가지만 패닉 대신 오류.
        let seed: &mut [u8; 64] = seed.try_into().map_err(|_| "HYBRID_WRAP_LEN")?;
        ml_kem::dk_seed_into(&self.mlkem_dk, seed)?;

        let mut binding = Vec::with_capacity(HYBRID_PUBLIC_KEY_BYTES);
        binding.extend_from_slice(&self.ecdh_pk.x_be());
        binding.extend_from_slice(&self.ecdh_pk.y_be());
        binding.extend_from_slice(&ml_kem::dk_to_ek_bytes(&self.mlkem_dk));
        Ok(binding)
    }
}

/// 래핑 평문 (d ∥ seed) → 키쌍 + 그 결합 데이터. keygen 과 같은 검증을 다시 한다:
/// d ∈ [1, n-1], d·G 두 번 도출 비교 (`ECDH_PCT_FAIL`), ML-KEM 은 seed 에서 keygen 과 같은
/// 경로로 전개한 뒤 round-trip PCT (`MLKEM_PCT_FAIL`). 비밀은 힙 자리에 바로 만들어진다.
///
/// 이 프레임에는 비밀이 값으로 올라오지 않는다: d·seed 는 호출자 (소거) 버퍼의 **참조** 로만
/// 넘기고, 받는 쪽 (`EcdhP256PrivateKey::from_be_bytes`, `ml_kem768_keygen_from_seed`,
/// `ml_kem768_pct` 의 encap/decap) 은 각자 `*_inner` + 스택 소거 래퍼다. 키 객체는 힙 핸들.
/// 죽은 스택 소거는 호출 사슬 꼭대기의 `CryptoEngine::unwrap_private_key` 가 한 번 더 한다.
#[inline(never)]
pub(crate) fn responder_keypair_from_wrap_plaintext(
    plaintext: &[u8],
) -> Result<(HybridResponderKeyPair, Vec<u8>), &'static str> {
    if plaintext.len() != HYBRID_WRAP_PLAINTEXT_LEN {
        return Err("HYBRID_WRAP_LEN");
    }
    let (d, seed) = plaintext.split_at(32);
    let d: &[u8; 32] = d.try_into().map_err(|_| "HYBRID_WRAP_LEN")?;
    let seed: &[u8; 64] = seed.try_into().map_err(|_| "HYBRID_WRAP_LEN")?;

    let ecdh_sk = EcdhP256PrivateKey::from_be_bytes(d)?;
    let ecdh_pk = ecdh_sk.public_key()?;
    if ecdh_pk != ecdh_sk.public_key()? {
        return Err("ECDH_PCT_FAIL");
    }
    let (mlkem_dk, mlkem_ek) = ml_kem::ml_kem768_keygen_from_seed(seed)?;
    ml_kem::ml_kem768_pct(&mlkem_dk, &mlkem_ek, &PCT_MESSAGE)?;

    let mut binding = Vec::with_capacity(HYBRID_PUBLIC_KEY_BYTES);
    binding.extend_from_slice(&ecdh_pk.x_be());
    binding.extend_from_slice(&ecdh_pk.y_be());
    binding.extend_from_slice(&ml_kem::ek_to_bytes(&mlkem_ek));
    Ok((HybridResponderKeyPair { ecdh_sk, ecdh_pk, mlkem_dk }, binding))
}

// ---------------------------------------------------------------------------
// 내부 — 키 결합 (KI ∥ KBKDF).
// ---------------------------------------------------------------------------

/// Transcript = responder_ecdh_pk(64) ∥ responder_mlkem_ek(1184)
///            ∥ initiator_eph_ecdh_pk(64) ∥ mlkem_ct(1088) = 2400 byte (모두 공개값).
///
/// 양측이 동일 공개값으로 재구성해 KDF Context 에 묶음 → MAL-BIND-K-CT/PK 확보
/// (X-Wing / NIST SP 800-227 / IACR ePrint 2025/1416). ML-KEM 단독은 ct/pk binding 을
/// 미달하므로, ciphertext 와 양측 공개키를 KDF 입력에 포함해 같은 수준의 binding 을 얻는다.
fn build_transcript(
    responder_ecdh_pk: &EcdhP256PublicKey,
    responder_mlkem_ek_bytes: &[u8],
    initiator_eph_ecdh_pk: &EcdhP256PublicKey,
    mlkem_ct_bytes: &[u8],
) -> Vec<u8> {
    let mut t = Vec::with_capacity(64 + 1184 + 64 + 1088);
    t.extend_from_slice(&responder_ecdh_pk.x_be());
    t.extend_from_slice(&responder_ecdh_pk.y_be());
    t.extend_from_slice(responder_mlkem_ek_bytes);
    t.extend_from_slice(&initiator_eph_ecdh_pk.x_be());
    t.extend_from_slice(&initiator_eph_ecdh_pk.y_be());
    t.extend_from_slice(mlkem_ct_bytes);
    t
}

/// KI = z_classic ∥ z_pqc → KBKDF Counter (HMAC-SHA-256, 256 bit out).
/// Context = transcript(공개값 binding) ∥ caller context. transcript 는 고정 길이(2400)라
/// caller context 와의 경계 모호성이 없다 (SP 800-108 Context 필드 합성).
///
/// 세션 키는 호출자의 (소거되는) 버퍼 `out` 에 제자리로 쓴다 — 값으로 반환하면 이 프레임에
/// 소거되지 않는 사본이 남는다. 실패 시 `out` 은 0.
fn derive_session_key_into(
    z_classic: &EcdhP256SharedSecret,
    z_pqc: &[u8; 32],
    transcript: &[u8],
    context: &[u8],
    out: &mut [u8; HYBRID_KEX_SESSION_KEY_LEN],
) -> Result<(), &'static str> {
    // KI 는 Zeroizing — 정상·`Err`·unwind 어느 탈출 경로에서도 소거된다.
    let mut ki = Zeroizing::new([0u8; KI_LEN]);
    ki[..32].copy_from_slice(z_classic.as_bytes());
    ki[32..].copy_from_slice(z_pqc);

    // full_context 는 공개값.
    let mut full_context = Vec::with_capacity(transcript.len() + context.len());
    full_context.extend_from_slice(transcript);
    full_context.extend_from_slice(context);

    kbkdf_derive_key_256_into(&ki[..], HYBRID_KEX_LABEL, &full_context, out)
        .map_err(|_| "HYBRID_KEX_KBKDF_FAIL")
}

/// 시험 전용 by-value 형태.
#[cfg(test)]
fn derive_session_key(
    z_classic: &EcdhP256SharedSecret,
    z_pqc: &[u8; 32],
    transcript: &[u8],
    context: &[u8],
) -> Result<HybridSessionKey, &'static str> {
    let mut session = HybridSessionKey::zeroed();
    derive_session_key_into(z_classic, z_pqc, transcript, context, &mut session.bytes)?;
    Ok(session)
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// 결정적 테스트용 DRBG — 동일 tag → 동일 출력 시퀀스.
    /// `instantiate_with_entropy` (DF mode) — KCAVP 결정적 진입점, 운영 reseed() 와 분리.
    fn deterministic_drbg(tag: u8) -> KcmvpDrbg {
        let mut drbg = KcmvpDrbg::new_zeroed();
        drbg.instantiate_with_entropy(&[tag; 48], &[], &[], true).unwrap();
        drbg
    }

    // -------------------------------------------------------------------
    // 1. Round-trip — Initiator/Responder 양측 동일 세션 키 도출.
    // -------------------------------------------------------------------
    #[test]
    fn round_trip_basic() {
        let mut rdrbg = deterministic_drbg(0xB0);
        let (kp, pub_b) = responder_keygen_with_drbg(&mut rdrbg).unwrap();

        let mut idrbg = deterministic_drbg(0xA0);
        let ctx = b"session-1234";
        let (transport, sess_a) = initiator_encapsulate(&mut idrbg, &pub_b, ctx).unwrap();

        let sess_b = responder_decapsulate(&kp, &transport, ctx).unwrap();
        assert_eq!(sess_a, sess_b, "양측 세션 키 일치");
    }

    // 키쌍은 비밀 본문 (ECDH d, ML-KEM dk) 을 힙에 둔다 — 구조체에는 포인터 둘과 공개
    // Q_B 만 있고, move 뒤에도 비밀의 주소가 같으며 키쌍이 그대로 동작한다.
    #[test]
    fn responder_keypair_move_keeps_secret_heap_addresses() {
        assert_eq!(
            core::mem::size_of::<HybridResponderKeyPair>(),
            2 * core::mem::size_of::<usize>() + 64
        );
        let mut rdrbg = deterministic_drbg(0xB0);
        let (kp, pub_b) = responder_keygen_with_drbg(&mut rdrbg).unwrap();
        let before = (kp.ecdh_sk.heap_addr(), kp.mlkem_dk.heap_addr());
        let moved = Box::new((kp, 0u8)).0;
        assert_eq!(before, (moved.ecdh_sk.heap_addr(), moved.mlkem_dk.heap_addr()));

        let mut idrbg = deterministic_drbg(0xA0);
        let (transport, sess_a) = initiator_encapsulate(&mut idrbg, &pub_b, b"ctx").unwrap();
        assert_eq!(responder_decapsulate(&moved, &transport, b"ctx").unwrap(), sess_a);
    }

    // 세션 키도 힙 핸들 — move 가 32 byte 를 복사하지 않고, 옮긴 뒤에도 그대로 쓰인다.
    #[test]
    fn session_key_move_keeps_heap_address() {
        assert_eq!(core::mem::size_of::<HybridSessionKey>(), core::mem::size_of::<usize>());
        let mut rdrbg = deterministic_drbg(0xB0);
        let (kp, pub_b) = responder_keygen_with_drbg(&mut rdrbg).unwrap();
        let mut idrbg = deterministic_drbg(0xA0);
        let (transport, sess_a) = initiator_encapsulate(&mut idrbg, &pub_b, b"ctx").unwrap();
        let expect = *sess_a.as_bytes();
        assert_ne!(expect, [0u8; HYBRID_KEX_SESSION_KEY_LEN]);
        let before = sess_a.heap_addr();
        let moved = Box::new((sess_a, 0u8)).0;
        assert_eq!(before, moved.heap_addr());
        assert_eq!(moved.as_bytes(), &expect);
        let sess_b = responder_decapsulate(&kp, &transport, b"ctx").unwrap();
        assert_ne!(sess_b.heap_addr(), moved.heap_addr());
        assert_eq!(sess_b, moved);
    }

    // 공개 `Zeroize` 는 힙의 세션 키를 제자리에서 0 으로 만든다 (주소 불변).
    #[test]
    fn session_key_zeroize_wipes_heap_in_place() {
        let mut rdrbg = deterministic_drbg(0xB0);
        let (_kp, pub_b) = responder_keygen_with_drbg(&mut rdrbg).unwrap();
        let mut idrbg = deterministic_drbg(0xA0);
        let (_t, mut sess) = initiator_encapsulate(&mut idrbg, &pub_b, b"ctx").unwrap();
        let before = sess.heap_addr();
        sess.zeroize();
        assert_eq!(sess.heap_addr(), before);
        assert_eq!(sess.as_bytes(), &[0u8; HYBRID_KEX_SESSION_KEY_LEN]);
    }

    // -------------------------------------------------------------------
    // 1b. Transcript binding — 동일 공유비밀이라도 transcript(ct/pk) 가 다르면
    //     세션 키가 달라야 함 (MAL-BIND-K-CT/PK; ePrint 2025/1416, SP 800-227).
    // -------------------------------------------------------------------
    #[test]
    fn derive_session_key_binds_transcript() {
        let mut drbg = deterministic_drbg(0x77);
        let sk_a = EcdhP256PrivateKey::generate_with_drbg(&mut drbg).unwrap();
        let sk_b = EcdhP256PrivateKey::generate_with_drbg(&mut drbg).unwrap();
        let z_classic = EcdhP256::key_agreement(&sk_a, &sk_b.public_key().unwrap()).unwrap();
        let z_pqc = [0x33u8; 32];

        let k1 = derive_session_key(&z_classic, &z_pqc, b"transcript-AAAA", b"ctx").unwrap();
        let k2 = derive_session_key(&z_classic, &z_pqc, b"transcript-BBBB", b"ctx").unwrap();
        assert_ne!(k1, k2, "다른 transcript(ct/pk) → 다른 세션 키 (binding)");

        let k3 = derive_session_key(&z_classic, &z_pqc, b"transcript-AAAA", b"ctx").unwrap();
        assert_eq!(k1, k3, "동일 transcript → 동일 세션 키 (결정성)");
    }

    // -------------------------------------------------------------------
    // 1c. KDF 입력 배치 고정 — 세션 키가
    //       KBKDF(KI = z_classic ∥ z_pqc, Label, Context = x_B ∥ y_B ∥ ek_B ∥ x_eph ∥ y_eph ∥ ct ∥ context)
    //     를 직접 계산한 값과 같아야 한다 (Context 길이 = 2400 + context.len()).
    //     transcript 조립 경로를 손보는 리팩터링의 출력 고정용.
    // -------------------------------------------------------------------
    #[test]
    fn session_key_matches_manual_kbkdf_over_transcript_layout() {
        let mut rdrbg = deterministic_drbg(0x51);
        let (kp, pub_b) = responder_keygen_with_drbg(&mut rdrbg).unwrap();
        let mut idrbg = deterministic_drbg(0x52);
        let ctx = b"layout-pin-context";
        let (transport, sess_a) = initiator_encapsulate(&mut idrbg, &pub_b, ctx).unwrap();
        let sess_b = responder_decapsulate(&kp, &transport, ctx).unwrap();
        assert_eq!(sess_a, sess_b);

        // 공개 wire 바이트만으로 Context 를 손으로 조립.
        let pub_bytes = pub_b.to_bytes(); // x_B ∥ y_B ∥ ek_B
        let tr_bytes = transport.to_bytes(); // x_eph ∥ y_eph ∥ ct
        let mut manual_ctx = Vec::new();
        manual_ctx.extend_from_slice(&pub_bytes[..64]);
        manual_ctx.extend_from_slice(&pub_bytes[64..]);
        manual_ctx.extend_from_slice(&tr_bytes[..64]);
        manual_ctx.extend_from_slice(&tr_bytes[64..]);
        assert_eq!(manual_ctx.len(), 2400);
        manual_ctx.extend_from_slice(ctx);
        assert_eq!(manual_ctx.len(), 2400 + ctx.len());

        let z_classic =
            EcdhP256::key_agreement(&kp.ecdh_sk, &transport.ephemeral_ecdh_pk).unwrap();
        let z_pqc = ml_kem::ml_kem768_decap(&kp.mlkem_dk, &transport.mlkem_ct).unwrap();
        let mut ki = [0u8; 64];
        ki[..32].copy_from_slice(z_classic.as_bytes());
        ki[32..].copy_from_slice(z_pqc.as_bytes());
        let mut expected = [0u8; 32];
        crate::core::kbkdf::kbkdf_counter_hmac_sha256(
            &ki, HYBRID_KEX_LABEL, &manual_ctx, &mut expected,
        )
        .unwrap();
        assert_eq!(sess_a.as_bytes(), &expected, "initiator 세션 키 = 수동 KBKDF");
        assert_eq!(sess_b.as_bytes(), &expected, "responder 세션 키 = 수동 KBKDF");
    }

    // -------------------------------------------------------------------
    // 1c'. 제자리 유도 — 호출자 버퍼의 이전 내용과 무관하게 수동 KBKDF 와 같은 키를 쓴다.
    // -------------------------------------------------------------------
    #[test]
    fn derive_session_key_into_writes_manual_kbkdf_into_caller_buffer() {
        use crate::core::kbkdf::kbkdf_counter_hmac_sha256;

        let mut drbg = deterministic_drbg(0x78);
        let sk_a = EcdhP256PrivateKey::generate_with_drbg(&mut drbg).unwrap();
        let sk_b = EcdhP256PrivateKey::generate_with_drbg(&mut drbg).unwrap();
        let z_classic = EcdhP256::key_agreement(&sk_a, &sk_b.public_key().unwrap()).unwrap();
        let z_pqc = [0x44u8; 32];

        let mut ki = [0u8; 64];
        ki[..32].copy_from_slice(z_classic.as_bytes());
        ki[32..].copy_from_slice(&z_pqc);
        let mut expected = [0u8; 32];
        kbkdf_counter_hmac_sha256(&ki, HYBRID_KEX_LABEL, b"transcript-Xctx", &mut expected)
            .unwrap();

        let mut out = [0xEEu8; 32];
        derive_session_key_into(&z_classic, &z_pqc, b"transcript-X", b"ctx", &mut out).unwrap();
        assert_eq!(out, expected);

        // by-value 시험 helper 도 같은 키.
        let k = derive_session_key(&z_classic, &z_pqc, b"transcript-X", b"ctx").unwrap();
        assert_eq!(k.as_bytes(), &expected);
    }

    // -------------------------------------------------------------------
    // 1d. Responder 가 transcript 에 넣는 Q_B 는 공개키로 배포한 Q_B 와 같아야 한다.
    // -------------------------------------------------------------------
    #[test]
    fn responder_transcript_q_b_equals_published_q_b() {
        let mut rdrbg = deterministic_drbg(0x53);
        let (kp, pub_b) = responder_keygen_with_drbg(&mut rdrbg).unwrap();
        let mut idrbg = deterministic_drbg(0x54);
        let (transport, sess_a) = initiator_encapsulate(&mut idrbg, &pub_b, b"q_b").unwrap();
        assert_eq!(sess_a, responder_decapsulate(&kp, &transport, b"q_b").unwrap());

        let ek_bytes = ml_kem::ek_to_bytes(&pub_b.mlkem_ek);
        let ct_bytes = ml_kem::ct_to_bytes(&transport.mlkem_ct);
        let from_sk = build_transcript(
            &kp.ecdh_sk.public_key().unwrap(),
            &ml_kem::dk_to_ek_bytes(&kp.mlkem_dk),
            &transport.ephemeral_ecdh_pk,
            &ct_bytes,
        );
        let from_pub = build_transcript(
            &pub_b.ecdh_pk,
            &ek_bytes,
            &transport.ephemeral_ecdh_pk,
            &ct_bytes,
        );
        assert_eq!(from_sk, from_pub);
        assert_eq!(from_sk.len(), 2400);

        // 키쌍에 보관한 Q_B 는 비밀키에서 재계산한 값·배포한 값과 같다.
        assert_eq!(kp.ecdh_pk, kp.ecdh_sk.public_key().unwrap());
        assert_eq!(kp.ecdh_pk, pub_b.ecdh_pk);
    }

    // -------------------------------------------------------------------
    // 2. 도메인 분리 — context 1 byte 변경 시 session key 다름.
    // -------------------------------------------------------------------
    #[test]
    fn different_context_yields_different_key() {
        let mut rdrbg = deterministic_drbg(0xB1);
        let (kp, pub_b) = responder_keygen_with_drbg(&mut rdrbg).unwrap();

        let mut idrbg = deterministic_drbg(0xA1);
        let (transport, sess_a) =
            initiator_encapsulate(&mut idrbg, &pub_b, b"ctx-A").unwrap();

        // Responder 가 다른 context 로 복호하면 다른 키 도출.
        let sess_b_wrong = responder_decapsulate(&kp, &transport, b"ctx-B").unwrap();
        assert_ne!(sess_a, sess_b_wrong, "context 변경 → session key 변경");
    }

    // -------------------------------------------------------------------
    // 3. Context 비어있음 거부 — KCMVP 도메인 분리 강제.
    // -------------------------------------------------------------------
    #[test]
    fn empty_context_rejected_at_encap_and_decap() {
        let mut rdrbg = deterministic_drbg(0xB2);
        let (kp, pub_b) = responder_keygen_with_drbg(&mut rdrbg).unwrap();

        let mut idrbg = deterministic_drbg(0xA2);
        assert!(
            initiator_encapsulate(&mut idrbg, &pub_b, &[]).is_err(),
            "encap 빈 context 거부"
        );

        // valid encap 후 decap 만 빈 context — 거부.
        let (transport, _sess) =
            initiator_encapsulate(&mut idrbg, &pub_b, b"x").unwrap();
        assert!(
            responder_decapsulate(&kp, &transport, &[]).is_err(),
            "decap 빈 context 거부"
        );
    }

    // -------------------------------------------------------------------
    // 4. ML-KEM ct 변조 — FO implicit rejection 으로 다른 키 도출.
    //    Initiator 와 Responder 의 세션 키 불일치 → 상위 AEAD 에서 탐지.
    // -------------------------------------------------------------------
    #[test]
    fn modified_ct_yields_different_key() {
        let mut rdrbg = deterministic_drbg(0xB3);
        let (kp, pub_b) = responder_keygen_with_drbg(&mut rdrbg).unwrap();

        let mut idrbg = deterministic_drbg(0xA3);
        let ctx = b"session-corruption-test";
        let (mut transport, sess_a) =
            initiator_encapsulate(&mut idrbg, &pub_b, ctx).unwrap();

        // ct 첫 byte 변조 — Responder 디캡 결과는 implicit rejection 으로 다른 ss → 다른 session key.
        transport.mlkem_ct[0] ^= 0x01;

        let sess_b = responder_decapsulate(&kp, &transport, ctx).unwrap();
        assert_ne!(sess_a, sess_b, "변조 ct → 다른 session key (FO implicit rejection)");
    }

    // -------------------------------------------------------------------
    // 5. 결정성 — 동일 DRBG seed → 동일 (transport, session_key).
    // -------------------------------------------------------------------
    #[test]
    fn deterministic_with_same_drbg_seeds() {
        let mut rdrbg1 = deterministic_drbg(0xC0);
        let (_kp1, pub_b1) = responder_keygen_with_drbg(&mut rdrbg1).unwrap();
        let mut rdrbg2 = deterministic_drbg(0xC0);
        let (_kp2, pub_b2) = responder_keygen_with_drbg(&mut rdrbg2).unwrap();
        assert_eq!(
            pub_b1.to_bytes(),
            pub_b2.to_bytes(),
            "동일 responder DRBG seed → 동일 공개키"
        );

        let mut idrbg1 = deterministic_drbg(0xC1);
        let mut idrbg2 = deterministic_drbg(0xC1);
        let (t1, s1) = initiator_encapsulate(&mut idrbg1, &pub_b1, b"ctx").unwrap();
        let (t2, s2) = initiator_encapsulate(&mut idrbg2, &pub_b2, b"ctx").unwrap();
        assert_eq!(t1.to_bytes(), t2.to_bytes(), "동일 initiator seed → 동일 transport");
        assert_eq!(s1, s2, "동일 initiator seed → 동일 session key");
    }

    // -------------------------------------------------------------------
    // 6. Wire format size invariants.
    // -------------------------------------------------------------------
    #[test]
    fn wire_format_sizes() {
        let mut rdrbg = deterministic_drbg(0xD0);
        let (_kp, pub_b) = responder_keygen_with_drbg(&mut rdrbg).unwrap();
        assert_eq!(pub_b.to_bytes().len(), 32 + 32 + 1184, "HybridPublicKey = 1248 B");

        let mut idrbg = deterministic_drbg(0xD1);
        let (transport, _sess) =
            initiator_encapsulate(&mut idrbg, &pub_b, b"x").unwrap();
        assert_eq!(
            transport.to_bytes().len(),
            32 + 32 + 1088,
            "HybridTransport = 1152 B"
        );
    }

    // -------------------------------------------------------------------
    // 7. 두 다른 initiator 가 같은 responder 에 캡슐화 — 다른 세션 키.
    // -------------------------------------------------------------------
    #[test]
    fn different_initiators_get_different_session_keys() {
        let mut rdrbg = deterministic_drbg(0xE0);
        let (kp, pub_b) = responder_keygen_with_drbg(&mut rdrbg).unwrap();

        let mut idrbg_a = deterministic_drbg(0xE1);
        let (t_a, s_a) = initiator_encapsulate(&mut idrbg_a, &pub_b, b"ctx").unwrap();
        let mut idrbg_b = deterministic_drbg(0xE2);
        let (t_b, s_b) = initiator_encapsulate(&mut idrbg_b, &pub_b, b"ctx").unwrap();

        assert_ne!(s_a, s_b, "다른 initiator → 다른 session key");
        // Responder 는 각 transport 로 올바른 세션 키 복원.
        assert_eq!(s_a, responder_decapsulate(&kp, &t_a, b"ctx").unwrap());
        assert_eq!(s_b, responder_decapsulate(&kp, &t_b, b"ctx").unwrap());
    }

    // -------------------------------------------------------------------
    // 8. 다른 responder 키쌍 → 다른 session key (peer 위장 방어 sanity).
    // -------------------------------------------------------------------
    #[test]
    fn different_responder_keys_yield_different_session() {
        let mut rdrbg1 = deterministic_drbg(0xF0);
        let (_kp1, pub_b1) = responder_keygen_with_drbg(&mut rdrbg1).unwrap();
        let mut rdrbg2 = deterministic_drbg(0xF1);
        let (_kp2, pub_b2) = responder_keygen_with_drbg(&mut rdrbg2).unwrap();
        assert_ne!(pub_b1.to_bytes(), pub_b2.to_bytes());

        let mut idrbg1 = deterministic_drbg(0xA9);
        let (_t1, s1) = initiator_encapsulate(&mut idrbg1, &pub_b1, b"ctx").unwrap();
        let mut idrbg2 = deterministic_drbg(0xA9);
        let (_t2, s2) = initiator_encapsulate(&mut idrbg2, &pub_b2, b"ctx").unwrap();
        assert_ne!(s1, s2, "다른 responder pub → 다른 session key");
    }

    // ===================================================================
    // Wire format parser — fix 1 회귀 (HybridPublicKey/Transport from_bytes).
    // ===================================================================

    /// 기본 round-trip — to_bytes 후 from_bytes 가 동일 객체 복원 (functional 등가).
    #[test]
    fn pubkey_to_from_bytes_round_trip() {
        let mut rdrbg = deterministic_drbg(0x10);
        let (kp, pub_b) = responder_keygen_with_drbg(&mut rdrbg).unwrap();
        let bytes = pub_b.to_bytes();
        assert_eq!(bytes.len(), HYBRID_PUBLIC_KEY_BYTES);

        let recovered = HybridPublicKey::from_bytes(&bytes).expect("valid pub 디코딩");

        // 의미적 등가 — recovered 로 encap 후 원본 kp 로 decap 가능.
        let mut idrbg = deterministic_drbg(0x11);
        let (transport, sess_a) =
            initiator_encapsulate(&mut idrbg, &recovered, b"wire-roundtrip").unwrap();
        let sess_b = responder_decapsulate(&kp, &transport, b"wire-roundtrip").unwrap();
        assert_eq!(sess_a, sess_b, "decoded pub 으로 encap 한 결과를 원본 kp 가 복호");
    }

    #[test]
    fn transport_to_from_bytes_round_trip() {
        let mut rdrbg = deterministic_drbg(0x20);
        let (kp, pub_b) = responder_keygen_with_drbg(&mut rdrbg).unwrap();
        let mut idrbg = deterministic_drbg(0x21);
        let (transport, sess_a) =
            initiator_encapsulate(&mut idrbg, &pub_b, b"transport-rt").unwrap();
        let bytes = transport.to_bytes();
        assert_eq!(bytes.len(), HYBRID_TRANSPORT_BYTES);

        let recovered = HybridTransport::from_bytes(&bytes).expect("valid transport 디코딩");
        let sess_b = responder_decapsulate(&kp, &recovered, b"transport-rt").unwrap();
        assert_eq!(sess_a, sess_b, "decoded transport 로도 동일 session key");
    }

    /// 길이 1 byte 모자람 → HYBRID_PUBKEY_LEN.
    #[test]
    fn pubkey_from_bytes_short_rejected() {
        let buf = vec![0u8; HYBRID_PUBLIC_KEY_BYTES - 1];
        assert_eq!(HybridPublicKey::from_bytes(&buf).unwrap_err(), "HYBRID_PUBKEY_LEN");
    }

    /// 길이 1 byte 초과 → HYBRID_PUBKEY_LEN.
    #[test]
    fn pubkey_from_bytes_long_rejected() {
        let buf = vec![0u8; HYBRID_PUBLIC_KEY_BYTES + 1];
        assert_eq!(HybridPublicKey::from_bytes(&buf).unwrap_err(), "HYBRID_PUBKEY_LEN");
    }

    /// 좌표 (0,0) — 무한원점 / off-curve → ECDH from_be_coords 거부.
    #[test]
    fn pubkey_from_bytes_zero_coords_rejected() {
        let mut buf = vec![0u8; HYBRID_PUBLIC_KEY_BYTES];
        // 좌표 (0,0) 은 P-256 curve 위 X — y² = b ≠ 0 이지만 (0,0) y=0 → curve 식 불만족.
        // ek 부분은 0 으로 두면 ml-kem 이 거부할 수도/허용할 수도 있으나 ECDH 검증이 먼저 실패.
        let r = HybridPublicKey::from_bytes(&buf).unwrap_err();
        assert!(
            r.starts_with("ECDH_PEER_PK_"),
            "(0,0) 좌표 → ECDH PK Validation 거부, got = {r}"
        );
        // x = 0, y = 1 인 경우 (buf[63] 은 y 의 **마지막** byte — y 는 buf[32..64]).
        buf[63] = 0x01; // 여전히 off-curve 가능성 큼.
        let _ = HybridPublicKey::from_bytes(&buf); // 결과 보장 X (off-curve 일 가능성), 패닉만 회피.
    }

    /// 좌표 ≥ p (P-256 modulus 초과) → ECDH_PEER_X_OUT_OF_RANGE.
    #[test]
    fn pubkey_from_bytes_x_out_of_range_rejected() {
        let mut buf = vec![0xFFu8; HYBRID_PUBLIC_KEY_BYTES];
        // P-256 p = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
        // 모두 0xFF 는 p 보다 큼 → strict 거부.
        // y 도 마찬가지지만 x 가 먼저 검증.
        let r = HybridPublicKey::from_bytes(&buf).unwrap_err();
        assert_eq!(r, "ECDH_PEER_X_OUT_OF_RANGE");
        // y 만 out-of-range 케이스: x 는 valid 한 generator x, y 는 0xFF.
        let g_x: [u8; 32] = [
            0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
            0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45,
            0xd8, 0x98, 0xc2, 0x96,
        ];
        buf[..32].copy_from_slice(&g_x);
        // y 는 여전히 0xFF — out-of-range.
        let r2 = HybridPublicKey::from_bytes(&buf).unwrap_err();
        assert_eq!(r2, "ECDH_PEER_Y_OUT_OF_RANGE");
    }

    /// FIPS 203 §7.2 encapsulation key modulus check — upstream `EncapsulationKey::new` 에
    /// 위임한 입력 검사를 결과값으로 고정한다 (ml-kem 버전 상승·생성자 교체 시 회귀 검출).
    /// ByteEncode12: 첫 계수 c0 = b0 | (b1 & 0x0F) << 8, q = 3329 = 0xD01.
    #[test]
    fn pubkey_from_bytes_mlkem_ek_modulus_check() {
        let mut rdrbg = deterministic_drbg(0x30);
        let (_kp, pub_b) = responder_keygen_with_drbg(&mut rdrbg).unwrap();
        let good = pub_b.to_bytes();

        // (1) 첫 두 계수 = 0xFFF (≥ q) → 거부.
        let mut bad = good.clone();
        bad[64] = 0xFF;
        bad[65] = 0xFF;
        bad[66] = 0xFF;
        assert_eq!(HybridPublicKey::from_bytes(&bad).unwrap_err(), "MLKEM_EK_INVALID");

        // (2) 첫 계수 = q → 거부, q-1 → 허용 (경계).
        let mut eq_q = good.clone();
        eq_q[64] = 0x01;
        eq_q[65] = (eq_q[65] & 0xF0) | 0x0D;
        assert_eq!(HybridPublicKey::from_bytes(&eq_q).unwrap_err(), "MLKEM_EK_INVALID");
        let mut q_minus_1 = eq_q.clone();
        q_minus_1[64] = 0x00;
        assert!(HybridPublicKey::from_bytes(&q_minus_1).is_ok());

        // (3) 정규 인코딩 — 디코딩 후 재인코딩이 입력과 같다 (transcript binding 의 전제).
        assert_eq!(HybridPublicKey::from_bytes(&good).unwrap().to_bytes(), good);
        assert_eq!(
            HybridPublicKey::from_bytes(&q_minus_1).unwrap().to_bytes(),
            q_minus_1
        );

        // (4) ek 영역 전체 0xAA — 계수가 모두 0xAAA = 2730 < q 라 **유효한** 인코딩이다.
        //     (모듈러스 검사는 "키쌍이 실재하는가" 가 아니라 계수 범위만 본다.)
        let mut aa = good.clone();
        for b in aa[64..].iter_mut() {
            *b = 0xAA;
        }
        assert!(HybridPublicKey::from_bytes(&aa).is_ok());
    }

    #[test]
    fn transport_from_bytes_short_rejected() {
        let buf = vec![0u8; HYBRID_TRANSPORT_BYTES - 1];
        assert_eq!(HybridTransport::from_bytes(&buf).unwrap_err(), "HYBRID_TRANSPORT_LEN");
    }

    #[test]
    fn transport_from_bytes_long_rejected() {
        let buf = vec![0u8; HYBRID_TRANSPORT_BYTES + 1];
        assert_eq!(HybridTransport::from_bytes(&buf).unwrap_err(), "HYBRID_TRANSPORT_LEN");
    }

    #[test]
    fn transport_from_bytes_x_out_of_range_rejected() {
        let buf = vec![0xFFu8; HYBRID_TRANSPORT_BYTES];
        assert_eq!(
            HybridTransport::from_bytes(&buf).unwrap_err(),
            "ECDH_PEER_X_OUT_OF_RANGE"
        );
    }
}
