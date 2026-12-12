//! [Cryptographic Boundary — pub(crate) only] ML-KEM-768 (FIPS 203) wrapper.
//!
//! ## ⚠️ 노출 정책 — NCSC 원칙 준수 (단독 사용 금지)
//!
//! NCSC 가 "양자내성암호 하이브리드 키 설정" 카테고리만 검증대상으로 등재 — ML-KEM
//! 단독 사용은 미등재. 따라서 본 모듈의 모든 함수·타입은 **`pub(crate)` 로만 노출**:
//!
//! - `crate::core::hybrid_kex` 만 호출 가능.
//! - `crate::Engine::ml_kem_*` 같은 외부 API 절대 금지.
//! - `pub use` 도 `lib.rs` 에 추가 금지.
//!
//! 이 격리가 깨지면 KCMVP boundary 위반 → 심사 탈락 (PR #28 의 incident 참고).
//!
//! ## 결정성 API 채택
//!
//! `ml-kem` v0.3 은 두 keygen 경로 제공: ① `MlKem768::generate(rng)` (rand_core 0.10 의존)
//! ② `DecapsulationKey::from_seed(Seed64)` (FIPS 203 §7.1 Algorithm 16). 본 wrapper 는
//! **결정적 경로만** 사용 — KcmvpDrbg 가 64-byte seed (keygen) 또는 32-byte message
//! (encap) 를 추출해 주입. 이로써:
//! - rand_core 버전 호환성 우회 (root 가 RNG 어댑터 작성 불필요).
//! - DRBG 통제권 root 보유 (SP 800-90A 인스턴스 노출 X).
//! - KCMVP §7.10 자가시험 (PCT) 의 결정성 보장.
//!
//! ## 보안
//! - `ml-kem` crate `zeroize` feature 활성 — `DecapsulationKey` Drop 시 비밀 자료 정리.
//! - `MlKem768DecKey` 는 키 본문을 힙 (`Box`) 에 둔다 — move 는 포인터만 옮긴다.
//! - `MlKem768SharedSecret` 도 ZeroizeOnDrop + 상수시간 PartialEq.
//! - FO 변환 implicit rejection 보존 — invalid ct 는 deterministic random ss 반환 (FIPS 203 §7.3).

use ml_kem::{
    kem::{Decapsulate, KeyExport},
    Ciphertext as MlKemCiphertext, MlKem768, B32,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::rng::drbg::KcmvpDrbg;

// ---------------------------------------------------------------------------
// 타입 별칭 — `ml-kem` 내부 generic 을 768 파라미터셋으로 고정.
// ---------------------------------------------------------------------------
type MlKem768DecapsulationKey = ml_kem::DecapsulationKey<MlKem768>;
type MlKem768EncapsulationKey = ml_kem::EncapsulationKey<MlKem768>;

/// ML-KEM-768 EncapsulationKey wrapper (encoded 1184 bytes — FIPS 203 §6.1).
///
/// 공개 자료 — Clone 안전. Responder 가 자기 ek 를 peer 에 사전 공유.
/// 내부 필드는 비공개 — 접근은 본 모듈의 helper 함수로만.
#[derive(Clone)]
pub(crate) struct MlKem768EncKey(MlKem768EncapsulationKey);

/// ML-KEM-768 DecapsulationKey wrapper (encoded 2400 bytes — FIPS 203 §7.1).
///
/// **CSP** — Drop 시 `ml-kem` zeroize feature 가 비밀 자료 자동 정리.
///
/// 내부 필드는 **비공개**. upstream `DecapsulationKey` 는 `Clone`·`Debug` 를 derive 하고
/// (Debug 는 dk_pke/d/z = 비밀 전체를 출력) `KeyExport::to_bytes()` 로 64-byte seed 를
/// 내보낸다. 이 wrapper 는 그 셋(Clone, Debug, seed 반출)을 **의도적으로 전달하지 않는다** —
/// crate 내 다른 코드가 장기 하이브리드 CSP 를 복제·출력·반출할 수 없게 하기 위함.
/// derive 나 반출 helper 를 추가하지 말 것. **유일한 예외**는 키 래핑용 `dk_seed_into`:
/// seed 를 호출자의 소거 버퍼에 쓰기만 하고, 그 버퍼는 AES-256-GCM 평문으로만 쓰인다
/// (`CryptoEngine::wrap_private_key` — 평문 CSP 는 경계를 넘지 않는다).
///
/// 키 본문은 **힙** 에 둔다 (`Box`) — inline 이면 move (반환 튜플, `HybridResponderKeyPair`
/// 조립, 응용의 이동) 마다 d∥z 를 포함한 키 전체가 memcpy 되고 원본은 소거되지 않는다.
/// `Box` 는 포인터만 옮기며, Drop 시 upstream 의 소거 `Drop` 이 해제 **전에** 실행된다.
pub(crate) struct MlKem768DecKey(Box<MlKem768DecapsulationKey>);

#[cfg(test)]
impl MlKem768DecKey {
    // 시험용 — 키 본문의 힙 주소.
    pub(crate) fn heap_addr(&self) -> usize {
        &*self.0 as *const MlKem768DecapsulationKey as usize
    }
}

/// ML-KEM-768 Ciphertext (1088 bytes — FIPS 203 §7.2).
pub(crate) type MlKem768Ct = MlKemCiphertext<MlKem768>;

/// ML-KEM-768 SharedSecret (32 bytes). Drop 시 zeroize, 상수시간 비교.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct MlKem768SharedSecret {
    bytes: [u8; 32],
}

impl MlKem768SharedSecret {
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// 32 byte 슬라이스에서 반환값 자리로 직접 복사한다. 비밀 `[u8; 32]` 를 값으로 받는
    /// 생성자는 두지 않는다 — 배열은 Copy 라 호출 측 스택에 소거되지 않는 사본이 남는다.
    #[inline(always)]
    fn from_slice(src: &[u8]) -> Self {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(src);
        Self { bytes }
    }
}

/// Drop 시 대상 버퍼를 소거하는 guard. Drop 은 반환식 평가 뒤에 실행되므로
/// "반환값에 복사 → 원본 소거" 순서가 보장되고 unwind 경로에서도 소거된다.
struct WipeOnDrop<'a>(&'a mut [u8]);

impl Drop for WipeOnDrop<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl PartialEq for MlKem768SharedSecret {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq_32(&self.bytes, &other.bytes)
    }
}
impl Eq for MlKem768SharedSecret {}

// 비밀 자료 — Debug 출력에서 byte 노출 금지. assert_eq! 호환을 위해 redact 구현만.
impl core::fmt::Debug for MlKem768SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MlKem768SharedSecret([REDACTED 32B])")
    }
}

// ---------------------------------------------------------------------------
// 죽은 스택 프레임 소거.
// ---------------------------------------------------------------------------

/// `scrub_dead_stack` 이 덮는 바이트 수. `*_inner` 호출이 쓰는 스택 깊이보다 커야 한다.
/// (`hybrid_kex` 도 같은 함수로 자기 `*_inner` 프레임과 ECDH·KBKDF 프레임을 덮는다.)
/// release 실측 (rustc 1.97.0, x86_64): ML-KEM keygen 약 36~41 KiB (가장 깊다), encap·decap
/// 약 28 KiB, hybrid `*_inner` 자신과 ECDH 프레임 약 18 KiB. 툴체인·`ml-kem` 버전·인라인이
/// 바뀌면 깊이가 달라진다 — 모자라면 깊은 프레임의 잔류물이 남는다. 이 여유는
/// `scripts/check_kex_residue.sh` 가 release 기계어의 호출 그래프로 최악 깊이를 계산해
/// 자동으로 검사한다 (`scripts/stack_depth.py`, 최소 여유 4096 byte 미만이면 FAIL).
const SCRUB_BYTES: usize = 0xC000;

/// upstream `ml-kem` 은 K, m, r, m′, K̄, d∥z, s 를 자기 프레임에 값으로 두고 소거하지
/// 않는다 — 래퍼에서 그 사본에 닿을 방법이 없다. 그래서 upstream 을 부르는 `*_inner`
/// (인라인 금지) 가 반환한 직후, 같은 깊이에서 이 함수를 불러 방금 죽은 프레임 영역을
/// 0 으로 덮는다. `black_box` 가 버퍼 주소를 불투명하게 만들어 memset 이 제거되지 않는다.
///
/// `extern "C"` 는 이 호출을 nounwind 로 만든다. unwind 가능한 호출이면 래퍼가 결과를
/// 자기 프레임의 로컬에 붙들었다가 반환값 자리로 복사해 (release 기계어로 확인) 덮이지
/// 않는 사본이 하나 더 생긴다. 래퍼의 기계어는 `call *_inner; call scrub_dead_stack` 뿐이고
/// 자기 스택 프레임이 없어야 한다 — 툴체인이 바뀌면 disassembly 로 다시 확인할 것.
#[inline(never)]
pub(crate) extern "C" fn scrub_dead_stack() {
    let mut buf = [0u8; SCRUB_BYTES];
    core::hint::black_box(&mut buf);
}

// ---------------------------------------------------------------------------
// 결정적 API (KAT/POST 용) — seed/message 외부 주입.
// ---------------------------------------------------------------------------

/// 결정적 keygen — `seed = d(32) ∥ z(32)` 64 byte 호출자 주입.
/// FIPS 203 §7.1 Algorithm 16. KAT/POST 에서만 직접 사용.
#[inline(never)] // 호출자에 인라인되면 반환값이 호출자 프레임의 임시 영역을 거친다.
pub(crate) fn ml_kem768_keygen_from_seed(
    seed: &[u8; 64],
) -> Result<(MlKem768DecKey, MlKem768EncKey), &'static str> {
    let r = keygen_from_seed_inner(seed);
    scrub_dead_stack();
    r
}

#[inline(never)]
fn keygen_from_seed_inner(
    seed: &[u8; 64],
) -> Result<(MlKem768DecKey, MlKem768EncKey), &'static str> {
    // 방어적 매핑 — 입력이 고정 `[u8; 64]` 라 `MLKEM_SEED_LEN` 에는 도달할 수 없다.
    let mut seed_arr: ml_kem::Seed =
        ml_kem::Seed::try_from(&seed[..]).map_err(|_| "MLKEM_SEED_LEN")?;
    // upstream 은 키를 값으로 돌려준다 — 힙으로 옮기기 전의 스택 사본은 이 (인라인 금지)
    // 프레임에만 생기고, 래퍼의 `scrub_dead_stack` 이 덮는다. 반환값에는 포인터만 실린다.
    let dk_inner = Box::new(MlKem768DecapsulationKey::from_seed(seed_arr));
    // seed_arr 는 d∥z (복호 키 전체와 동등한 CSP) 의 래퍼 소유 사본 — `Seed` 가 `Copy` 라
    // from_seed 에 값으로 넘겨도 원본이 남는다. 쌍둥이 encap 의 m_arr 처럼 소거한다.
    // (upstream from_seed 내부의 by-value 임시값은 래퍼에서 닿을 수 없다.)
    let seed_bytes: &mut [u8] = seed_arr.as_mut();
    seed_bytes.zeroize();
    let ek_inner = dk_inner.encapsulation_key().clone();
    Ok((MlKem768DecKey(dk_inner), MlKem768EncKey(ek_inner)))
}

/// 결정적 encap — `m` 32-byte uniformly random 호출자 주입.
/// FIPS 203 §7.2 Algorithm 17. KCMVP DRBG 출력 사용 — `ml-kem`
/// `encapsulate_deterministic` 의 "uniform random m 필수" 요건 충족.
#[inline(never)]
pub(crate) fn ml_kem768_encap_from_message(
    ek: &MlKem768EncKey,
    m: &[u8; 32],
) -> Result<(MlKem768Ct, MlKem768SharedSecret), &'static str> {
    let r = encap_from_message_inner(ek, m);
    scrub_dead_stack();
    r
}

#[inline(never)]
fn encap_from_message_inner(
    ek: &MlKem768EncKey,
    m: &[u8; 32],
) -> Result<(MlKem768Ct, MlKem768SharedSecret), &'static str> {
    // 방어적 매핑 — 입력이 고정 `[u8; 32]` 라 `MLKEM_M_LEN` 에는 도달할 수 없다.
    let mut m_arr: B32 = B32::try_from(&m[..]).map_err(|_| "MLKEM_M_LEN")?;
    let (ct, mut ss_inner) = ek.0.encapsulate_deterministic(&m_arr);
    // 메시지 m (ss 와 동등한 비밀) 과 upstream ss 를 guard 로 소거한다. guard 의 Drop 은
    // 반환값이 기록된 뒤에 실행되므로 ss 를 `[u8; 32]` 로컬 (Copy — 값으로 넘기면 원본이
    // 스택에 남는다) 에 받아 둘 필요가 없다.
    let _m_guard = WipeOnDrop(m_arr.as_mut_slice());
    let ss = WipeOnDrop(ss_inner.as_mut_slice());
    Ok((ct, MlKem768SharedSecret::from_slice(ss.0)))
}

/// Decapsulation — FIPS 203 §7.3. FO implicit rejection 보존
/// (invalid ct → deterministic random ss, 명시적 에러 없음).
#[inline(never)]
pub(crate) fn ml_kem768_decap(
    dk: &MlKem768DecKey,
    ct: &MlKem768Ct,
) -> Result<MlKem768SharedSecret, &'static str> {
    let r = decap_inner(dk, ct);
    scrub_dead_stack();
    r
}

#[inline(never)]
fn decap_inner(
    dk: &MlKem768DecKey,
    ct: &MlKem768Ct,
) -> Result<MlKem768SharedSecret, &'static str> {
    let mut ss_inner = dk.0.decapsulate(ct);
    // upstream ss 는 guard 가 반환값 기록 뒤에 소거한다 (중간 `[u8; 32]` 로컬 없음).
    let ss = WipeOnDrop(ss_inner.as_mut_slice());
    Ok(MlKem768SharedSecret::from_slice(ss.0))
}

// ---------------------------------------------------------------------------
// 키 래핑 (암호화 저장) — 복호 키의 seed 형식 반출. 반입은 `ml_kem768_keygen_from_seed`.
// ---------------------------------------------------------------------------

/// 복호 키의 seed `d(32) ∥ z(32)` 를 호출자의 (소거되는) 버퍼에 쓴다 — 키 래핑 전용.
///
/// **왜 seed 형식인가** (확장형 2400 byte 가 아니라):
/// - FIPS 203 §3.3 은 seed (d, z) 를 저장해 두었다가 KeyGen_internal 로 다시 전개하는 것을
///   명시적으로 허용한다. seed 에서 만든 키는 **항상 유효** — §7.3 의 복호 키 검사
///   (길이·해시 검사) 가 필요 없고, 반입 경로가 keygen 과 같은 코드 (`from_seed`) 다.
/// - `ml-kem` 0.3 의 확장형 입출력 (`ExpandedKeyEncoding`) 은 0.3.0 부터 deprecated 이고,
///   `from_expanded` 는 H(ek) 만 확인한다 (dk_pke ↔ ek 짝은 확인하지 않는다).
///   2400 byte 의 비밀이 값으로 스택을 지나간다 (seed 는 64 byte).
/// - seed 를 **새로 보관하는 것이 아니다**: upstream `DecapsulationKey` 가 이미 d, z 를
///   키 본문 (힙) 에 들고 있다 (`to_seed`). 이 wrapper 는 사본을 추가로 두지 않는다.
///
/// 이 crate 의 복호 키는 전부 seed 에서 만들어지므로 (`keygen_from_seed_inner` 가 유일한
/// 생성 지점) `to_seed` 는 항상 `Some` 이다 — `None` 은 방어적 오류.
#[inline(never)]
pub(crate) fn dk_seed_into(dk: &MlKem768DecKey, out: &mut [u8; 64]) -> Result<(), &'static str> {
    let r = dk_seed_into_inner(dk, out);
    // upstream `to_seed` 가 값으로 만든 d∥z 임시값을 덮는다. 본문은 얕다 (release 실측
    // 184 byte) — ML-KEM 연산용 48 KiB 가 아니라 ECDH/FFDH 와 같은 16 KiB 소거를 쓴다.
    crate::core::ecdsa::p256::scrub_dead_stack();
    r
}

#[inline(never)]
fn dk_seed_into_inner(dk: &MlKem768DecKey, out: &mut [u8; 64]) -> Result<(), &'static str> {
    let mut seed = dk.0.to_seed(); // `Option<Seed>` — 이 프레임의 사본
    let r = match seed.as_ref() {
        Some(s) => {
            out.copy_from_slice(s.as_slice());
            Ok(())
        }
        None => Err("MLKEM_SEED_UNAVAILABLE"),
    };
    if let Some(s) = seed.as_mut() {
        s.as_mut_slice().zeroize();
    }
    r
}

// ---------------------------------------------------------------------------
// DRBG-기반 API (운영 경로) — KcmvpDrbg 가 seed/message 추출.
// ---------------------------------------------------------------------------

/// 운영 keygen — KcmvpDrbg 에서 64 byte seed 추출 후 결정적 keygen.
/// hybrid_kex Responder 가 자기 (dk, ek) 생성 시 호출.
pub(crate) fn ml_kem768_keygen_with_drbg(
    drbg: &mut KcmvpDrbg,
) -> Result<(MlKem768DecKey, MlKem768EncKey), &'static str> {
    // seed 는 guard 가 소거한다. 결과는 반환값 자리에 직접 쓰게 한다 (dk 는 힙 핸들이라
    // 이 프레임에는 키 본문이 올라오지 않는다).
    let mut seed = Zeroizing::new([0u8; 64]);
    drbg.generate_with_auto_reseed(&mut seed[..], &[])?;
    ml_kem768_keygen_from_seed(&seed)
}

/// 운영 encap — KcmvpDrbg 에서 32 byte message 추출 후 결정적 encap.
/// hybrid_kex Initiator 가 peer 의 ek 로 캡슐화할 때 호출.
pub(crate) fn ml_kem768_encap_with_drbg(
    drbg: &mut KcmvpDrbg,
    ek: &MlKem768EncKey,
) -> Result<(MlKem768Ct, MlKem768SharedSecret), &'static str> {
    // m 은 ss 와 동등한 비밀 — guard 가 소거한다. 결과 (ss 포함) 는 반환값 자리에 직접.
    let mut m = Zeroizing::new([0u8; 32]);
    drbg.generate_with_auto_reseed(&mut m[..], &[])?;
    ml_kem768_encap_from_message(ek, &m)
}

/// PCT (KCMVP §7.10) — keygen 직후 결정적 round-trip 1회 강제.
/// KAT/Engine keygen 에서 호출. 실패 시 키쌍 폐기 + ErrorCritical.
pub(crate) fn ml_kem768_pct(
    dk: &MlKem768DecKey,
    ek: &MlKem768EncKey,
    pct_message: &[u8; 32],
) -> Result<(), &'static str> {
    let (ct, ss_enc) = ml_kem768_encap_from_message(ek, pct_message)?;
    let ss_dec = ml_kem768_decap(dk, &ct)?;
    if ss_enc != ss_dec {
        return Err("MLKEM_PCT_FAIL");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 직렬화 helper — hybrid_kex transport 인코딩에 사용.
// ---------------------------------------------------------------------------

pub(crate) fn ek_to_bytes(ek: &MlKem768EncKey) -> Vec<u8> {
    ek.0.to_bytes().to_vec()
}

/// DecapsulationKey 에서 대응 EncapsulationKey 의 1184-byte 인코딩을 재도출.
/// hybrid_kex Responder 가 transcript binding 용 자기 ek 바이트를 복원할 때 사용
/// (공개 자료 — 비밀 노출 없음).
pub(crate) fn dk_to_ek_bytes(dk: &MlKem768DecKey) -> Vec<u8> {
    // ek 구조체 전체를 clone 하지 않고 참조에서 바로 직렬화 (출력 바이트 동일).
    dk.0.encapsulation_key().to_bytes().to_vec()
}

pub(crate) fn ct_to_bytes(ct: &MlKem768Ct) -> Vec<u8> {
    ct.to_vec()
}

/// 1184 byte slice → `MlKem768EncKey`. 길이 + 내부 `EncapsulationKey::new` 검증.
/// hybrid_kex `HybridPublicKey::from_bytes` 의 ML-KEM 부분 디코더.
pub(crate) fn ek_from_bytes(bytes: &[u8]) -> Result<MlKem768EncKey, &'static str> {
    if bytes.len() != 1184 {
        return Err("MLKEM_EK_LEN");
    }
    // ml-kem 의 sized Array (U1184) 변환 — 길이 안전성 정적 보장.
    // (길이를 위에서 확인했으므로 이 줄의 `MLKEM_EK_LEN` 매핑은 방어적 — 도달 불가.)
    let arr: ml_kem::array::Array<u8, ml_kem::array::sizes::U1184> =
        ml_kem::array::Array::try_from(bytes).map_err(|_| "MLKEM_EK_LEN")?;
    let inner = ml_kem::EncapsulationKey::<MlKem768>::new(&arr)
        .map_err(|_| "MLKEM_EK_INVALID")?;
    Ok(MlKem768EncKey(inner))
}

/// 1088 byte slice → `MlKem768Ct`. 길이 검증 후 ml-kem 의 `Ciphertext::try_from` 위임.
pub(crate) fn ct_from_bytes(bytes: &[u8]) -> Result<MlKem768Ct, &'static str> {
    if bytes.len() != 1088 {
        return Err("MLKEM_CT_LEN");
    }
    // 방어적 매핑 — 길이를 위에서 확인했으므로 `MLKEM_CT_INVALID` 에는 도달할 수 없다
    // (ct 는 길이 외 구조 검증이 없다 — 변조는 FO implicit rejection 이 처리).
    MlKemCiphertext::<MlKem768>::try_from(bytes).map_err(|_| "MLKEM_CT_INVALID")
}

/// 상수시간 32-byte 비교 — sidechannel-free SharedSecret 비교용.
fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut acc: u8 = 0;
    for i in 0..32 {
        acc |= a[i] ^ b[i];
    }
    core::hint::black_box(acc) == 0
}

// ===========================================================================
// Tests — 결정성 round-trip + size invariants + PCT + DRBG 경로.
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // FIPS 203 호환 KAT seed (pqc-pending crate 에서도 동일 사용 — 결정성 회귀).
    const KAT_SEED: [u8; 64] = [
        0x7c, 0x99, 0x35, 0xa0, 0xb0, 0x76, 0x94, 0xaa, 0x0c, 0x6d, 0x10, 0xe4, 0xdb, 0x6b, 0x1a,
        0xdd, 0x2f, 0xd8, 0x1a, 0x25, 0xcc, 0xb1, 0x48, 0x03, 0x2d, 0xcd, 0x73, 0x99, 0x36, 0x73,
        0x7f, 0x2d, 0x80, 0x71, 0xff, 0x67, 0x4e, 0x10, 0xa6, 0x69, 0xab, 0xfe, 0x42, 0xb1, 0x5e,
        0x77, 0x42, 0xa3, 0x07, 0x73, 0xf6, 0x9d, 0x32, 0x2f, 0x1f, 0x73, 0x39, 0x3d, 0x80, 0x1f,
        0x57, 0xf8, 0x96, 0x4d,
    ];

    const KAT_M: [u8; 32] = [
        0x14, 0x7c, 0x03, 0xf7, 0xa5, 0xbe, 0xbb, 0xa4, 0x06, 0xc8, 0xfa, 0xe1, 0x87, 0x4d, 0x7f,
        0x13, 0xc8, 0x0e, 0xfe, 0x79, 0xa3, 0xa9, 0xa8, 0x74, 0xcc, 0x09, 0xfe, 0x76, 0xf6, 0x99,
        0x76, 0x15,
    ];

    #[test]
    fn deterministic_round_trip() {
        let (dk, ek) = ml_kem768_keygen_from_seed(&KAT_SEED).unwrap();
        let (ct, ss_a) = ml_kem768_encap_from_message(&ek, &KAT_M).unwrap();
        let ss_b = ml_kem768_decap(&dk, &ct).unwrap();
        assert_eq!(ss_a, ss_b, "ML-KEM 결정적 round-trip");
    }

    // 복호 키는 힙 핸들 — move 가 키 본문 (d∥z 포함) 을 복사하지 않는다.
    #[test]
    fn dec_key_move_keeps_heap_address() {
        assert_eq!(core::mem::size_of::<MlKem768DecKey>(), core::mem::size_of::<usize>());
        let (dk, ek) = ml_kem768_keygen_from_seed(&KAT_SEED).unwrap();
        let before = dk.heap_addr();
        let moved = Box::new((dk, 0u8)).0;
        assert_eq!(before, moved.heap_addr());
        let (ct, ss) = ml_kem768_encap_from_message(&ek, &KAT_M).unwrap();
        assert_eq!(ml_kem768_decap(&moved, &ct).unwrap(), ss);
    }

    #[test]
    fn distinct_seeds_yield_distinct_eks() {
        let (_dk1, ek1) = ml_kem768_keygen_from_seed(&KAT_SEED).unwrap();
        let mut s2 = KAT_SEED;
        s2[0] ^= 0xFF;
        let (_dk2, ek2) = ml_kem768_keygen_from_seed(&s2).unwrap();
        assert_ne!(ek_to_bytes(&ek1), ek_to_bytes(&ek2));
    }

    #[test]
    fn fo_implicit_rejection_on_modified_ct() {
        let (dk, ek) = ml_kem768_keygen_from_seed(&KAT_SEED).unwrap();
        let (mut ct, ss_orig) = ml_kem768_encap_from_message(&ek, &KAT_M).unwrap();
        ct[0] ^= 0x01;
        let ss_bad = ml_kem768_decap(&dk, &ct).unwrap();
        assert_ne!(ss_orig, ss_bad, "변조 ct → implicit rejection (다른 ss)");
    }

    // Known answer for the implicit-rejection branch (FIPS 203 Algorithm 18): for a
    // tampered ciphertext c' the output is K-bar = J(z ∥ c') = SHAKE256(z ∥ c', 32),
    // z = seed[32..64]. The expected value was computed outside this crate with
    // Python `hashlib.shake_256(z + c').digest(32)`. An inequality check alone would
    // not notice a wrong z, a wrong input order, or a constant K-bar.
    #[test]
    fn fo_implicit_rejection_known_answer() {
        const EXPECTED_K_BAR: [u8; 32] = [
            0x62, 0x5c, 0x5a, 0xab, 0xa3, 0xab, 0x85, 0xcd, 0xa5, 0x50, 0x6f, 0x51, 0x16, 0xb7,
            0x8f, 0xaf, 0x67, 0xef, 0x30, 0x7f, 0x1f, 0x3e, 0xf0, 0x54, 0x2f, 0xde, 0x85, 0x31,
            0xf0, 0x98, 0x37, 0x62,
        ];
        let (dk, ek) = ml_kem768_keygen_from_seed(&KAT_SEED).unwrap();
        let (mut ct, _) = ml_kem768_encap_from_message(&ek, &KAT_M).unwrap();
        ct[0] ^= 0x01;
        assert_eq!(ml_kem768_decap(&dk, &ct).unwrap().as_bytes(), &EXPECTED_K_BAR);
        // Deterministic: the same tampered ciphertext gives the same K-bar again.
        assert_eq!(ml_kem768_decap(&dk, &ct).unwrap().as_bytes(), &EXPECTED_K_BAR);
    }

    #[test]
    fn pct_passes_consistent_pair() {
        let (dk, ek) = ml_kem768_keygen_from_seed(&KAT_SEED).unwrap();
        ml_kem768_pct(&dk, &ek, &KAT_M).expect("PCT 통과");
    }

    #[test]
    fn pct_fails_for_mismatched_pair() {
        let (dk1, _) = ml_kem768_keygen_from_seed(&KAT_SEED).unwrap();
        let mut s2 = KAT_SEED;
        s2[0] ^= 0xFF;
        let (_, ek2) = ml_kem768_keygen_from_seed(&s2).unwrap();
        assert!(ml_kem768_pct(&dk1, &ek2, &KAT_M).is_err());
    }

    #[test]
    fn ek_size_1184() {
        let (_dk, ek) = ml_kem768_keygen_from_seed(&KAT_SEED).unwrap();
        assert_eq!(ek_to_bytes(&ek).len(), 1184, "FIPS 203 ML-KEM-768 ek = 1184 B");
    }

    #[test]
    fn ct_size_1088() {
        let (_dk, ek) = ml_kem768_keygen_from_seed(&KAT_SEED).unwrap();
        let (ct, _) = ml_kem768_encap_from_message(&ek, &KAT_M).unwrap();
        assert_eq!(ct_to_bytes(&ct).len(), 1088, "FIPS 203 ML-KEM-768 ct = 1088 B");
    }

    #[test]
    fn drbg_keygen_round_trip() {
        // DRBG 경로도 결정성 round-trip 동일 동작.
        let mut drbg = KcmvpDrbg::new_zeroed();
        drbg.instantiate_with_entropy(&[0x42u8; 48], &[], &[], true).unwrap();
        let (dk, ek) = ml_kem768_keygen_with_drbg(&mut drbg).unwrap();
        let (ct, ss_a) = ml_kem768_encap_with_drbg(&mut drbg, &ek).unwrap();
        let ss_b = ml_kem768_decap(&dk, &ct).unwrap();
        assert_eq!(ss_a, ss_b, "DRBG 경로 round-trip");
    }

    #[test]
    fn drbg_keygen_produces_unique_keys() {
        let mut drbg = KcmvpDrbg::new_zeroed();
        drbg.instantiate_with_entropy(&[0x01u8; 48], &[], &[], true).unwrap();
        let (_dk1, ek1) = ml_kem768_keygen_with_drbg(&mut drbg).unwrap();
        let (_dk2, ek2) = ml_kem768_keygen_with_drbg(&mut drbg).unwrap();
        assert_ne!(
            ek_to_bytes(&ek1),
            ek_to_bytes(&ek2),
            "연속 keygen 은 (DRBG 진행) 다른 키"
        );
    }

    #[test]
    fn ek_from_bytes_round_trip() {
        let (_dk, ek) = ml_kem768_keygen_from_seed(&KAT_SEED).unwrap();
        let bytes = ek_to_bytes(&ek);
        let ek2 = ek_from_bytes(&bytes).expect("valid ek bytes 디코딩");
        // 의미적 등가 — encap 결과의 ss 가 원본 dk 로 디캡 가능.
        let (dk, _) = ml_kem768_keygen_from_seed(&KAT_SEED).unwrap();
        let (ct, ss_a) = ml_kem768_encap_from_message(&ek2, &KAT_M).unwrap();
        let ss_b = ml_kem768_decap(&dk, &ct).unwrap();
        assert_eq!(ss_a, ss_b);
    }

    #[test]
    fn ek_from_bytes_short_rejected() {
        let buf = vec![0u8; 1183];
        match ek_from_bytes(&buf) {
            Err(e) => assert_eq!(e, "MLKEM_EK_LEN"),
            Ok(_) => panic!("길이 1183 인 bytes 가 ek 로 디코딩되면 안 됨"),
        }
    }

    #[test]
    fn ek_from_bytes_long_rejected() {
        let buf = vec![0u8; 1185];
        match ek_from_bytes(&buf) {
            Err(e) => assert_eq!(e, "MLKEM_EK_LEN"),
            Ok(_) => panic!("길이 1185 인 bytes 가 ek 로 디코딩되면 안 됨"),
        }
    }

    /// FIPS 203 §7.2 modulus check — 계수 ≥ q 인 ek 는 정확히 `MLKEM_EK_INVALID`.
    /// 검사는 upstream `EncapsulationKey::new` 에 위임돼 있으므로 결과값으로 고정한다.
    /// ByteEncode12: 첫 계수 c0 = b0 | (b1 & 0x0F) << 8, q = 3329 = 0xD01.
    #[test]
    fn ek_from_bytes_rejects_coefficient_ge_q() {
        let (_dk, ek) = ml_kem768_keygen_from_seed(&KAT_SEED).unwrap();
        let good = ek_to_bytes(&ek);

        // 첫 두 계수 = 0xFFF.
        let mut bad = good.clone();
        bad[0] = 0xFF;
        bad[1] = 0xFF;
        bad[2] = 0xFF;
        assert_eq!(ek_from_bytes(&bad).err(), Some("MLKEM_EK_INVALID"));

        // 경계: 첫 계수 = q 거부, q-1 허용.
        let mut eq_q = good.clone();
        eq_q[0] = 0x01;
        eq_q[1] = (eq_q[1] & 0xF0) | 0x0D;
        assert_eq!(ek_from_bytes(&eq_q).err(), Some("MLKEM_EK_INVALID"));
        let mut q_minus_1 = eq_q.clone();
        q_minus_1[0] = 0x00;
        assert!(ek_from_bytes(&q_minus_1).is_ok());

        // 마지막 계수(바이트 1150..1152 의 상위 12 bit) = 0xFFF 도 거부 — 전 계수 검사 확인.
        let mut bad_last = good.clone();
        bad_last[1150] |= 0xF0;
        bad_last[1151] = 0xFF;
        assert_eq!(ek_from_bytes(&bad_last).err(), Some("MLKEM_EK_INVALID"));
    }

    /// 정규 인코딩 — 디코딩 후 재인코딩이 입력과 byte-exact (hybrid transcript binding 의 전제).
    /// 전체 0xAA 는 계수가 모두 2730 < q 라 유효한 인코딩이다.
    #[test]
    fn ek_bytes_canonical_round_trip() {
        let (_dk, ek) = ml_kem768_keygen_from_seed(&KAT_SEED).unwrap();
        let good = ek_to_bytes(&ek);
        let decoded = ek_from_bytes(&good).expect("valid ek");
        assert_eq!(ek_to_bytes(&decoded), good);

        let aa = vec![0xAAu8; 1184];
        let decoded_aa = ek_from_bytes(&aa).expect("0xAA ek 는 계수 2730 < q — 유효");
        assert_eq!(ek_to_bytes(&decoded_aa), aa);
    }

    #[test]
    fn ct_from_bytes_round_trip() {
        let (dk, ek) = ml_kem768_keygen_from_seed(&KAT_SEED).unwrap();
        let (ct, ss_a) = ml_kem768_encap_from_message(&ek, &KAT_M).unwrap();
        let bytes = ct_to_bytes(&ct);
        let ct2 = ct_from_bytes(&bytes).expect("valid ct bytes 디코딩");
        let ss_b = ml_kem768_decap(&dk, &ct2).unwrap();
        assert_eq!(ss_a, ss_b);
    }

    #[test]
    fn ct_from_bytes_short_rejected() {
        let buf = vec![0u8; 1087];
        assert_eq!(ct_from_bytes(&buf).unwrap_err(), "MLKEM_CT_LEN");
    }

    #[test]
    fn ct_from_bytes_long_rejected() {
        let buf = vec![0u8; 1089];
        assert_eq!(ct_from_bytes(&buf).unwrap_err(), "MLKEM_CT_LEN");
    }

    #[test]
    fn ct_eq_constant_time_works() {
        let a = [0xAAu8; 32];
        let mut b = [0xAAu8; 32];
        assert!(constant_time_eq_32(&a, &b));
        b[31] ^= 0x01;
        assert!(!constant_time_eq_32(&a, &b));
    }
}
