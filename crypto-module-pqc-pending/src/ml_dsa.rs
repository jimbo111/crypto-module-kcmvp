//! ML-DSA-65 (FIPS 204, Module-Lattice-based Digital Signature) thin wrapper.
//!
//! ⚠️ **본 모듈은 KCMVP boundary 외부**. NCSC 검증대상 등재 전까지 root crate 와 분리.
//!
//! ## 결정성 sign 채택 이유
//!
//! FIPS 204 §3.4 deterministic variant — `rnd = 0^256` 으로 sign. 동일 (sk, M, ctx) →
//! 동일 σ. KAT/디버그/사이드채널 노이즈 회피 친화. KCMVP 통합 시 randomized 변종도
//! 필요하면 별도 함수로 추가.
//!
//! ## 보안 항목
//! - 비밀 자료 zeroize: `ml-dsa` 내부 `zeroize` feature 활성 → SigningKey 가 Drop 될 때
//!   자동 소거된다. `ml-dsa` 를 `alloc` feature 없이 쓰므로 upstream 은 확장 서명키 +
//!   seed (약 65 KB) 를 inline 으로 들고 있다 — wrapper 가 그것을 힙 (`Box`) 에 두어
//!   move (반환 튜플, 호출자의 이동) 가 포인터만 옮기게 한다. Drop 소거는 힙의 그 한 벌에
//!   미친다.
//! - 남는 것: keygen 중 upstream `from_seed` 가 자기 스택에 조립하는 한 벌과 그 반환
//!   슬롯 한 벌 (둘 다 keygen 하위 프레임, 반환 후 죽은 스택). safe Rust 로 닿을 수 없다.
//! - `ctx.len() > 255` 거부 (FIPS 204 §5.2).
//!
//! ## `MlDsa65SigningKey` 내부 필드 비공개 (S-9)
//!
//! 아래 두 doctest 는 한 쌍 — 첫째는 같은 import/keygen 이 정상 컴파일됨을,
//! 둘째는 `.0` 접근만 추가하면 컴파일이 거부됨 (E0616) 을 고정한다.
//!
//! ```
//! use crypto_module_pqc_pending::ml_dsa::ml_dsa65_keygen_from_seed;
//! let (sk, _vk) = ml_dsa65_keygen_from_seed(&[0u8; 32]).unwrap();
//! let _ = &sk;
//! ```
//!
//! ```compile_fail,E0616
//! use crypto_module_pqc_pending::ml_dsa::ml_dsa65_keygen_from_seed;
//! let (sk, _vk) = ml_dsa65_keygen_from_seed(&[0u8; 32]).unwrap();
//! let _ = &sk.0;
//! ```

use ml_dsa::{
    signature::Keypair, EncodedSignature, EncodedVerifyingKey, MlDsa65,
    Signature as MlDsaSignature, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey, B32,
};
use zeroize::Zeroize;

/// ML-DSA-65 SigningKey wrapper. Drop 시 ml-dsa 내부 zeroize.
/// **S-9**: 내부 필드는 **비공개** — `pub` 이면 호출자가 내부 SigningKey 에 직접
/// 접근해 seed/키 자료를 꺼내며 wrapper 의 통제(ctx 길이 검증, fault 검사)를 우회한다.
/// (VerifyingKey/Signature 는 공개 자료라 그대로 둔다.)
///
/// 키 본문 (확장 서명키 + seed, 약 65 KB) 은 **힙** 에 둔다 — move 는 포인터만 옮기고,
/// Drop 시 upstream 의 소거 `Drop` 이 해제 **전에** 실행된다.
pub struct MlDsa65SigningKey(Box<MlDsaSigningKey<MlDsa65>>);

// upstream keygen 결과를 곧바로 힙에 넣는다. upstream 은 키를 값으로 돌려주므로 스택 사본
// (이 함수의 반환 슬롯 1 벌 + `from_seed` 내부 1 벌) 은 피할 수 없다. 별도 함수로 두어
// 그 사본이 이 함수의 (반환과 함께 죽는) 프레임에만 남고 `ml_dsa65_keygen_from_seed` 와
// 호출자의 프레임에는 키가 올라가지 않게 한다.
#[inline(never)]
fn sk_from_seed(xi: &B32) -> Box<MlDsaSigningKey<MlDsa65>> {
    Box::new(MlDsaSigningKey::<MlDsa65>::from_seed(xi))
}

/// ML-DSA-65 VerifyingKey wrapper (encoded 1952 bytes).
#[derive(Clone)]
pub struct MlDsa65VerifyingKey(pub MlDsaVerifyingKey<MlDsa65>);

/// ML-DSA-65 Signature wrapper (encoded 3309 bytes).
#[derive(Clone)]
pub struct MlDsa65Sig(pub MlDsaSignature<MlDsa65>);

/// ML-DSA-65 결정적 keygen (FIPS 204 §5.1 Algorithm 1).
///
/// `xi` = 32-byte seed — 호출자가 외부 RNG/DRBG 에서 추출.
/// 동일 ξ → 동일 (sk, vk).
///
/// ⚠️ ξ 는 비밀 자료 — 호출자가 사용 후 즉시 zeroize 책임.
pub fn ml_dsa65_keygen_from_seed(
    xi: &[u8; 32],
) -> Result<(MlDsa65SigningKey, MlDsa65VerifyingKey), &'static str> {
    let mut xi_arr: B32 = B32::try_from(&xi[..]).map_err(|_| "MLDSA_SEED_LEN")?;
    let sk_inner = sk_from_seed(&xi_arr);
    // 로컬 seed 사본(B32) 소거 — CSP 가 스택/힙에 잔류하지 않도록 (호출자의 xi 는 별도 책임).
    let xi_bytes: &mut [u8] = xi_arr.as_mut();
    xi_bytes.zeroize();
    let vk_inner = sk_inner.verifying_key();
    Ok((MlDsa65SigningKey(sk_inner), MlDsa65VerifyingKey(vk_inner)))
}

/// 결정적 sign (FIPS 204 Algorithm 2 deterministic variant, rnd = 0).
///
/// `ctx.len() > 255` 시 에러 (FIPS 204 §5.2).
pub fn ml_dsa65_sign(
    sk: &MlDsa65SigningKey,
    message: &[u8],
    ctx: &[u8],
) -> Result<MlDsa65Sig, &'static str> {
    if ctx.len() > 255 {
        return Err("MLDSA_CTX_TOO_LONG");
    }
    let sig = sk
        .0
        .expanded_key()
        .sign_deterministic(message, ctx)
        .map_err(|_| "MLDSA_SIGN_FAIL")?;

    // S-9: sign-then-verify fault 검사 — root crate 의 ECDSA(E-2) 와 동일 정책.
    // 결정적 서명은 차분 fault 공격(같은 입력의 정상/결함 서명 1 쌍)에 취약하므로,
    // 반환 전에 자기 검증키로 검증해 연산 결함으로 오염된 서명을 내보내지 않는다.
    let vk = sk.0.verifying_key();
    if !vk.verify_with_context(message, ctx, &sig) {
        return Err("MLDSA_SIGN_VERIFY_MISMATCH");
    }
    Ok(MlDsa65Sig(sig))
}

/// Verify (FIPS 204 Algorithm 3).
///
/// `ctx.len() > 255` 또는 검증 실패 시 false.
pub fn ml_dsa65_verify(
    vk: &MlDsa65VerifyingKey,
    message: &[u8],
    ctx: &[u8],
    sig: &MlDsa65Sig,
) -> bool {
    if ctx.len() > 255 {
        return false;
    }
    vk.0.verify_with_context(message, ctx, &sig.0)
}

/// PCT helper — 호출자가 keygen 직후 1회 호출. 실패 시 키쌍 폐기.
pub fn ml_dsa65_pct(sk: &MlDsa65SigningKey, vk: &MlDsa65VerifyingKey) -> Result<(), &'static str> {
    let pct_msg: &[u8] = b"PQC-PENDING-MLDSA65-PCT";
    let sig = ml_dsa65_sign(sk, pct_msg, &[])?;
    if !ml_dsa65_verify(vk, pct_msg, &[], &sig) {
        return Err("MLDSA_PCT_FAIL");
    }
    Ok(())
}

/// VerifyingKey 직렬화 (1952 bytes).
pub fn vk_to_bytes(vk: &MlDsa65VerifyingKey) -> Vec<u8> {
    let enc: EncodedVerifyingKey<MlDsa65> = vk.0.encode();
    enc.to_vec()
}

/// VerifyingKey 역직렬화.
pub fn vk_from_bytes(bytes: &[u8]) -> Result<MlDsa65VerifyingKey, &'static str> {
    let enc: EncodedVerifyingKey<MlDsa65> =
        EncodedVerifyingKey::<MlDsa65>::try_from(bytes).map_err(|_| "MLDSA_VK_LEN")?;
    Ok(MlDsa65VerifyingKey(MlDsaVerifyingKey::<MlDsa65>::decode(&enc)))
}

/// Signature 직렬화 (3309 bytes).
pub fn sig_to_bytes(sig: &MlDsa65Sig) -> Vec<u8> {
    let enc: EncodedSignature<MlDsa65> = sig.0.encode();
    enc.to_vec()
}

/// Signature 역직렬화.
pub fn sig_from_bytes(bytes: &[u8]) -> Result<MlDsa65Sig, &'static str> {
    let enc: EncodedSignature<MlDsa65> =
        EncodedSignature::<MlDsa65>::try_from(bytes).map_err(|_| "MLDSA_SIG_LEN")?;
    let sig = MlDsaSignature::<MlDsa65>::decode(&enc).ok_or("MLDSA_SIG_DECODE")?;
    Ok(MlDsa65Sig(sig))
}

// ===================================================================
// Tests
// ===================================================================

#[cfg(test)]
mod tests {
    use super::*;

    const KAT_XI: [u8; 32] = [
        0x9D, 0xDD, 0x84, 0x40, 0x69, 0x4E, 0xA9, 0x60, 0x06, 0x95, 0xC9, 0xC1, 0xD2, 0xC9, 0x33,
        0x53, 0xB1, 0xD8, 0xD0, 0x36, 0xB3, 0x9C, 0x67, 0xF2, 0x9E, 0xCC, 0xF9, 0x6F, 0x99, 0x55,
        0xC2, 0x5E,
    ];

    // SigningKey 는 힙 핸들 — move 가 65 KB 키 본문을 복사하지 않는다.
    #[test]
    fn signing_key_move_keeps_heap_address() {
        assert_eq!(
            core::mem::size_of::<MlDsa65SigningKey>(),
            core::mem::size_of::<usize>()
        );
        let (sk, vk) = ml_dsa65_keygen_from_seed(&KAT_XI).unwrap();
        let before = &*sk.0 as *const _ as usize;
        let moved = Box::new((sk, 0u8)).0;
        assert_eq!(before, &*moved.0 as *const _ as usize);
        let sig = ml_dsa65_sign(&moved, b"moved", &[]).unwrap();
        assert!(ml_dsa65_verify(&vk, b"moved", &[], &sig));
    }

    #[test]
    fn deterministic_keygen_sign_verify() {
        let (sk, vk) = ml_dsa65_keygen_from_seed(&KAT_XI).unwrap();
        let sig = ml_dsa65_sign(&sk, b"FIPS-204-KAT", b"ctx").unwrap();
        assert!(ml_dsa65_verify(&vk, b"FIPS-204-KAT", b"ctx", &sig));
    }

    #[test]
    fn deterministic_sign_is_stable() {
        let (sk, _vk) = ml_dsa65_keygen_from_seed(&KAT_XI).unwrap();
        let s1 = ml_dsa65_sign(&sk, b"msg", &[]).unwrap();
        let s2 = ml_dsa65_sign(&sk, b"msg", &[]).unwrap();
        assert_eq!(sig_to_bytes(&s1), sig_to_bytes(&s2), "deterministic sign 동일");
    }

    #[test]
    fn distinct_seeds_produce_distinct_keys() {
        let (_sk1, vk1) = ml_dsa65_keygen_from_seed(&KAT_XI).unwrap();
        let mut xi2 = KAT_XI;
        xi2[0] ^= 0xFF;
        let (_sk2, vk2) = ml_dsa65_keygen_from_seed(&xi2).unwrap();
        assert_ne!(vk_to_bytes(&vk1), vk_to_bytes(&vk2));
    }

    #[test]
    fn modified_message_fails_verify() {
        let (sk, vk) = ml_dsa65_keygen_from_seed(&KAT_XI).unwrap();
        let sig = ml_dsa65_sign(&sk, b"original", &[]).unwrap();
        assert!(ml_dsa65_verify(&vk, b"original", &[], &sig));
        assert!(!ml_dsa65_verify(&vk, b"modified", &[], &sig));
    }

    #[test]
    fn modified_context_fails_verify() {
        let (sk, vk) = ml_dsa65_keygen_from_seed(&KAT_XI).unwrap();
        let sig = ml_dsa65_sign(&sk, b"msg", b"ctx-A").unwrap();
        assert!(ml_dsa65_verify(&vk, b"msg", b"ctx-A", &sig));
        assert!(!ml_dsa65_verify(&vk, b"msg", b"ctx-B", &sig));
    }

    #[test]
    fn modified_signature_fails_verify() {
        let (sk, vk) = ml_dsa65_keygen_from_seed(&KAT_XI).unwrap();
        let sig = ml_dsa65_sign(&sk, b"msg", &[]).unwrap();
        let mut bytes = sig_to_bytes(&sig);
        bytes[100] ^= 0xFF;
        let bad = sig_from_bytes(&bytes).unwrap();
        assert!(!ml_dsa65_verify(&vk, b"msg", &[], &bad));
    }

    #[test]
    fn ctx_too_long_rejected_at_sign_and_verify() {
        let (sk, vk) = ml_dsa65_keygen_from_seed(&KAT_XI).unwrap();
        let too_long = vec![0u8; 256];
        assert!(ml_dsa65_sign(&sk, b"msg", &too_long).is_err());

        let sig = ml_dsa65_sign(&sk, b"msg", &[]).unwrap();
        assert!(!ml_dsa65_verify(&vk, b"msg", &too_long, &sig));
    }

    #[test]
    fn vk_round_trip_encoding_size_1952() {
        let (_sk, vk) = ml_dsa65_keygen_from_seed(&KAT_XI).unwrap();
        let bytes = vk_to_bytes(&vk);
        assert_eq!(bytes.len(), 1952, "FIPS 204 ML-DSA-65 vk = 1952 B");
        let _vk2 = vk_from_bytes(&bytes).unwrap();
    }

    #[test]
    fn sig_round_trip_encoding_size_3309() {
        let (sk, _vk) = ml_dsa65_keygen_from_seed(&KAT_XI).unwrap();
        let sig = ml_dsa65_sign(&sk, b"x", &[]).unwrap();
        let bytes = sig_to_bytes(&sig);
        assert_eq!(bytes.len(), 3309, "FIPS 204 ML-DSA-65 sig = 3309 B");
        let _sig2 = sig_from_bytes(&bytes).unwrap();
    }

    #[test]
    fn pct_helper_passes() {
        let (sk, vk) = ml_dsa65_keygen_from_seed(&KAT_XI).unwrap();
        ml_dsa65_pct(&sk, &vk).expect("PCT 통과");
    }

    #[test]
    fn pct_helper_fails_for_mismatched_pair() {
        let (sk1, _vk1) = ml_dsa65_keygen_from_seed(&KAT_XI).unwrap();
        let mut xi2 = KAT_XI;
        xi2[0] ^= 0xFF;
        let (_sk2, vk2) = ml_dsa65_keygen_from_seed(&xi2).unwrap();
        assert!(ml_dsa65_pct(&sk1, &vk2).is_err(), "다른 키쌍은 PCT 실패");
    }

    /// upstream 회귀 잠금 (self-captured regression lock) — **NIST 벡터가 아니다**.
    ///
    /// 값은 본 crate (ml-dsa 0.1.1) 가 KAT_XI / b"FIPS-204-KAT" / ctx b"ctx" 로 낸
    /// 출력을 그대로 채록한 것. 의존성 버전·feature 변경이 keygen/sign 출력을
    /// 바꾸면 즉시 검출하는 용도이며, 표준 적합성의 근거는 아니다
    /// (FIPS 204 ACVP keyGen/sigGen 벡터 추가는 후속 과제).
    ///
    /// 잠금 범위: vk 의 rho 앞부분 / t1 시작 / t1 끝, sig 의 c-tilde / z 시작 /
    /// 끝의 hint 영역 + 전체 길이.
    #[test]
    fn upstream_regression_lock_in() {
        const VK_0_16: [u8; 16] = [
            0x42, 0xaf, 0xe1, 0x42, 0xa5, 0x9c, 0xec, 0x1f,
            0xc7, 0x8a, 0x1e, 0xda, 0x38, 0xa9, 0x58, 0x12,
        ];
        const VK_32_48: [u8; 16] = [
            0xdc, 0x4e, 0x1b, 0x66, 0x43, 0xe4, 0x6f, 0x57,
            0x01, 0xf2, 0x6d, 0xda, 0xdf, 0xf6, 0xa8, 0xe9,
        ];
        const VK_1936_1952: [u8; 16] = [
            0xf0, 0x41, 0x98, 0xb7, 0xeb, 0x84, 0x6d, 0x53,
            0x03, 0x53, 0x03, 0x3a, 0xbd, 0x3b, 0x5f, 0xed,
        ];
        const SIG_0_16: [u8; 16] = [
            0xf8, 0x7c, 0xb9, 0x7b, 0x6a, 0x0e, 0x26, 0xbc,
            0x03, 0xb2, 0x36, 0x65, 0x4a, 0xf8, 0x9d, 0xdd,
        ];
        const SIG_48_64: [u8; 16] = [
            0x07, 0x95, 0x54, 0x27, 0x80, 0xf8, 0x79, 0x0d,
            0x73, 0xf3, 0x50, 0x08, 0x24, 0x04, 0x86, 0x73,
        ];
        const SIG_3293_3309: [u8; 16] = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x0a, 0x13, 0x18, 0x1d, 0x24, 0x2c,
        ];

        let (sk, vk) = ml_dsa65_keygen_from_seed(&KAT_XI).unwrap();
        let vk_bytes = vk_to_bytes(&vk);
        assert_eq!(vk_bytes.len(), 1952);
        assert_eq!(&vk_bytes[0..16], &VK_0_16, "vk[0..16] 회귀");
        assert_eq!(&vk_bytes[32..48], &VK_32_48, "vk[32..48] 회귀");
        assert_eq!(&vk_bytes[1936..1952], &VK_1936_1952, "vk[1936..1952] 회귀");

        let sig = ml_dsa65_sign(&sk, b"FIPS-204-KAT", b"ctx").unwrap();
        let sig_bytes = sig_to_bytes(&sig);
        assert_eq!(sig_bytes.len(), 3309);
        assert_eq!(&sig_bytes[0..16], &SIG_0_16, "sig[0..16] (c-tilde) 회귀");
        assert_eq!(&sig_bytes[48..64], &SIG_48_64, "sig[48..64] (z) 회귀");
        assert_eq!(&sig_bytes[3293..3309], &SIG_3293_3309, "sig 끝 16 byte (hint) 회귀");
    }
}
