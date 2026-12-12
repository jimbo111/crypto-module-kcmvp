//! POST (Power-On Self-Test) — KCMVP §7.10 자가시험 통합 진입점.
//!
//! `power_on()` 이 `PowerOnSelfTest` 상태에서 호출. 모든 승인 알고리즘에 대해
//! Known Answer Test (KAT) 수행 — 단 1건이라도 불일치 시 `ErrorCritical` 영구 잠금.
//!
//! 모든 KAT 벡터는 **하드코딩** (KCMVP 규칙 — 외부 파일 의존 금지).
//! 출처: FIPS 197 (AES), FIPS 180-4 (SHA-2), RFC 4231 (HMAC), RFC 5794 (ARIA),
//!       RFC 4269 (SEED), TTAK.KO-12.0223 (LEA), KCAVP NSR-PASS oracle (HIGHT),
//!       RFC 6979 §A.2.5 (ECDSA), NIST CAVP KAS_ECC_CDH (ECDH P-256/P-224),
//!       NIST ACVP + liboqs (ML-KEM-768), NSR KCAVP record + Python `pow` (FFDH),
//!       독립 파이썬 모델 — SP 800-108 (KBKDF), SP 800-90A (CTR_DRBG df/reseed),
//!       SP 800-38D (GCM; AES=`cryptography`, ARIA=OpenSSL, SEED=`cryptography` decrepit).
//!       CTR_DRBG no-DF 와 하이브리드 KEX 세션 키는 캡처-검증 잠금 (각 KAT 주석 참조).

use crate::core::{
    aes::{AesKey128, AesKey192, AesKey256},
    aria::{AriaKey128, AriaKey192, AriaKey256},
    dh::{DhParams, DhPrivateKey, DhPublicKey},
    ecdh::{EcdhP256, EcdhP256PrivateKey, EcdhP256PublicKey},
    ecdh_p224::{EcdhP224, EcdhP224PrivateKey, EcdhP224PublicKey},
    ecdsa::ecdsa::{EcdsaP256, EcdsaP256KeyPair},
    hash::{sha224, sha256, sha384, sha512},
    hight::HightKey128,
    hybrid_kex,
    kbkdf::kbkdf_counter_hmac_sha256,
    lea::{LeaKey128, LeaKey192, LeaKey256},
    mac::{hmac_sha256, hmac_sha512},
    seed::SeedKey128,
};
use crate::rng::drbg::Drbg;

/// 모든 승인 알고리즘 KAT 일괄 실행. 첫 실패에서 즉시 반환 (단락 평가).
///
/// `power_on()` 이 `PowerOnSelfTest` 상태에서 호출. 성공 → `Idle`, 실패 → `ErrorCritical`.
/// 각 KAT 함수는 알고리즘별 한 줄짜리 에러 코드 반환 (운영자 진단용).
pub fn run_post_kats() -> Result<(), &'static str> {
    for (_name, kat) in POST_KATS {
        kat()?;
    }
    Ok(())
}

/// POST KAT 실행 표 — (진단용 이름, KAT 함수). `run_post_kats` 가 위에서부터 순서대로 실행.
///
/// 순서 규칙: **기본 요소가 그것을 쓰는 합성 알고리즘보다 먼저.** 그래야 기본 요소의 결함이
/// 그 알고리즘 자신의 에러 코드로 보고된다 (예: CTR_DRBG 결함이 `KAT_HYBRID_*` 로 오진되지
/// 않도록 drbg/drbg_df/kbkdf/ecdh/ml_kem → hybrid_kex, 블록암호 → gcm, sha2 → hmac → kbkdf).
type PostKat = (&'static str, fn() -> Result<(), &'static str>);
const POST_KATS: [PostKat; 18] = [
    ("aes", aes_kat),
    ("lea", lea_kat),
    ("aria", aria_kat),
    ("seed", seed_kat),
    ("hight", hight_kat),
    ("gcm", gcm_kat),
    ("sha2", sha2_kat),
    ("hmac", hmac_kat),
    ("kbkdf", kbkdf_kat),
    ("drbg", drbg_kat),
    ("drbg_df", drbg_df_kat),
    ("ecdsa", ecdsa_kat),
    ("ecdh", ecdh_kat),
    ("ecdh_p224", ecdh_p224_kat),
    ("dh", dh_kat),
    ("ml_kem", ml_kem_kat),
    ("ml_kem_nist_acvp", ml_kem_nist_acvp_kat),
    ("hybrid_kex", hybrid_kex_kat),
];

// ===========================================================================
// F3 — 자가시험 커버리지 보강 (2026-08-26)
// ===========================================================================

/// `gcm_triple_check` 단계별 에러 코드.
struct GcmKatErrs {
    enc_fail: &'static str,
    mismatch: &'static str,
    dec_fail: &'static str,
    dec_mismatch: &'static str,
    forgery: &'static str,
}

/// GCM KAT 공용 3단계 검사 — 백엔드는 enc/dec 클로저로 주입.
/// 1) `enc()` 결과가 기대 (ct, tag) 와 일치, 2) `dec(tag)` 가 평문을 복원,
/// 3) 1 bit 변조한 태그로는 `dec` 가 거부 (인증 기능 자체가 살아있는지).
fn gcm_triple_check<E, D>(
    enc: E,
    dec: D,
    pt: &[u8],
    expected_ct: &[u8],
    expected_tag: &[u8; 16],
    errs: &GcmKatErrs,
) -> Result<(), &'static str>
where
    E: Fn() -> Result<(Vec<u8>, [u8; 16]), &'static str>,
    D: Fn(&[u8; 16]) -> Result<Vec<u8>, &'static str>,
{
    let (ct, tag) = enc().map_err(|_| errs.enc_fail)?;
    if ct != expected_ct || &tag != expected_tag {
        return Err(errs.mismatch);
    }
    let plain = dec(expected_tag).map_err(|_| errs.dec_fail)?;
    if plain != pt {
        return Err(errs.dec_mismatch);
    }
    let mut bad_tag = *expected_tag;
    bad_tag[0] ^= 0x01;
    if dec(&bad_tag).is_ok() {
        return Err(errs.forgery);
    }
    Ok(())
}

/// AEAD (GCM) 고정벡터 KAT — AES-256 / ARIA-128 / SEED-128.
///
/// 예전 `aes_kat()` 의 GCM 검사(제거됨)는 self-roundtrip(enc→dec) 이라 암호화·복호화가
/// **같은 방식으로 틀리면** 통과하는 tautology 였고, ARIA-GCM / SEED-GCM 은 KAT 자체가 없었다.
/// 여기서는 고정 (key, iv, aad, pt) 에 대한 **기대 ct/tag 를 하드코딩**해 비교한다.
/// 세 백엔드 모두 같은 3단계(`gcm_triple_check`): 암호화 결과 비교 → 인증 복호 후 평문
/// 비교 → 변조 태그 거부. ARIA/SEED 도 자체 `gcm_decrypt` 가 경계 안에 컴파일되므로
/// AES 와 동일하게 복호·위조 거부까지 검사한다.
///
/// 기대값 출처 (독립 oracle — 우리 구현 참조 X):
/// - AES-256-GCM: Python `cryptography` (OpenSSL) **및** 순수 파이썬 GHASH 재구현 —
///   두 독립 oracle 이 서로 일치함을 확인 후 채택.
/// - ARIA-128-GCM: OpenSSL `aria-128-ecb` + 순수 파이썬 SP 800-38D GCM 재조립.
/// - SEED-128-GCM: Python `cryptography` (decrepit) SEED-ECB + 동일 파이썬 GCM 재조립.
fn gcm_kat() -> Result<(), &'static str> {
    const KEY32: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    ];
    const KEY16: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    ];
    const IV: [u8; 12] = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b];
    const AAD: &[u8] = b"kcmvp-aad";
    const PT: &[u8] = b"kcmvp-gcm-kat-plaintext-32byte!!";

    // --- AES-256-GCM ---
    const AES_CT: [u8; 32] = [
        0x2c, 0x61, 0xbb, 0x6d, 0xb5, 0xc8, 0xa5, 0x78,
        0xe0, 0x6c, 0xfc, 0xea, 0xc5, 0xc4, 0x08, 0x01,
        0xe2, 0xbf, 0xe9, 0x40, 0x95, 0x03, 0x2b, 0x51,
        0x0b, 0x55, 0x87, 0xfc, 0x69, 0x0c, 0x21, 0x93,
    ];
    const AES_TAG: [u8; 16] = [
        0x8c, 0x24, 0x23, 0x49, 0x53, 0x3a, 0x02, 0xb1,
        0xcb, 0x9b, 0x30, 0xd4, 0x35, 0x13, 0xa1, 0xed,
    ];
    let k = AesKey256::new(&KEY32);
    gcm_triple_check(
        || k.gcm_encrypt(PT, AAD, &IV),
        |tag| k.gcm_decrypt(&AES_CT, AAD, &IV, tag),
        PT, &AES_CT, &AES_TAG,
        &GcmKatErrs {
            enc_fail: "KAT_GCM_AES_ENC_FAIL",
            mismatch: "KAT_GCM_AES_MISMATCH",
            dec_fail: "KAT_GCM_AES_DEC_FAIL",
            dec_mismatch: "KAT_GCM_AES_DEC_MISMATCH",
            forgery: "KAT_GCM_AES_FORGERY_ACCEPTED",
        },
    )?;

    // --- ARIA-128-GCM ---
    const ARIA_CT: [u8; 32] = [
        0xb0, 0xb6, 0xff, 0x99, 0x90, 0xa3, 0xca, 0x08,
        0xd2, 0x73, 0xac, 0x50, 0x54, 0x69, 0x4e, 0x28,
        0x17, 0xc9, 0xe2, 0xf7, 0xc0, 0x31, 0x04, 0xf7,
        0x38, 0xb0, 0x76, 0x5b, 0x04, 0x57, 0x2b, 0xe3,
    ];
    const ARIA_TAG: [u8; 16] = [
        0x85, 0x34, 0x70, 0xf0, 0xb1, 0xc4, 0x09, 0x2c,
        0x86, 0xce, 0x94, 0x5b, 0xe0, 0xe7, 0xe8, 0x9a,
    ];
    let k = AriaKey128::new(&KEY16);
    gcm_triple_check(
        || k.gcm_encrypt(PT, AAD, &IV),
        |tag| k.gcm_decrypt(&ARIA_CT, AAD, &IV, tag),
        PT, &ARIA_CT, &ARIA_TAG,
        &GcmKatErrs {
            enc_fail: "KAT_GCM_ARIA_ENC_FAIL",
            mismatch: "KAT_GCM_ARIA_MISMATCH",
            dec_fail: "KAT_GCM_ARIA_DEC_FAIL",
            dec_mismatch: "KAT_GCM_ARIA_DEC_MISMATCH",
            forgery: "KAT_GCM_ARIA_FORGERY_ACCEPTED",
        },
    )?;

    // --- SEED-128-GCM ---
    const SEED_CT: [u8; 32] = [
        0x33, 0x7d, 0xe9, 0x96, 0xc7, 0x71, 0x1c, 0xe2,
        0xb9, 0x96, 0x0a, 0xd3, 0x68, 0x06, 0x8d, 0x6d,
        0xf9, 0x35, 0x9e, 0x1e, 0xd9, 0x0d, 0x6a, 0xf3,
        0x65, 0xd1, 0xbf, 0xcb, 0x08, 0xff, 0x94, 0x9d,
    ];
    const SEED_TAG: [u8; 16] = [
        0xbc, 0xab, 0x6f, 0xd6, 0x55, 0xdc, 0x5d, 0x7f,
        0x71, 0x87, 0xb6, 0x8e, 0x1b, 0x57, 0x8b, 0xde,
    ];
    let k = SeedKey128::new(&KEY16);
    gcm_triple_check(
        || k.gcm_encrypt(PT, AAD, &IV),
        |tag| k.gcm_decrypt(&SEED_CT, AAD, &IV, tag),
        PT, &SEED_CT, &SEED_TAG,
        &GcmKatErrs {
            enc_fail: "KAT_GCM_SEED_ENC_FAIL",
            mismatch: "KAT_GCM_SEED_MISMATCH",
            dec_fail: "KAT_GCM_SEED_DEC_FAIL",
            dec_mismatch: "KAT_GCM_SEED_DEC_MISMATCH",
            forgery: "KAT_GCM_SEED_FORGERY_ACCEPTED",
        },
    )?;

    Ok(())
}

// drbg_df_kat / drbg_df_reseed_check 공용 입력 (instantiate entropy 0x00..0x2f, nonce 0x90..0x97).
const DRBG_DF_ENTROPY: [u8; 48] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
];
const DRBG_DF_NONCE: [u8; 8] = [0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97];

// Reseed KAT 의 entropy_input (0x40..0x6f).
const DRBG_DF_RESEED_ENTROPY: [u8; 48] = [
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
    0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
    0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
    0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67,
    0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f,
];

/// CTR_DRBG AES-256 (df) **Reseed** KAT — SP 800-90A §11.3 건전성 시험의 reseed 항목.
///
/// 운영 DRBG 는 `power_on()` 에서 `reseed()` 로 시드된다. 그 경로의 알고리즘
/// (Block_Cipher_df → CTR_DRBG_Update, 기존 Key/V 위에 적용) 은 `reseed_with_entropy`
/// 와 동일하므로, 여기서 고정 입력에 대한 출력을 잠근다:
/// instantiate(df) → reseed(entropy, addl=없음) → generate(버림) → generate(비교).
///
/// 기대값 출처: SP 800-90A §10.2 를 손으로 옮긴 **독립 파이썬 모델** + OpenSSL CLI 의
/// AES-256-ECB. 같은 모델이 기존 `AES256_DF` 상수를 byte-exact 재현함을 먼저 확인했고,
/// 별도의 두 번째 모델(Python `cryptography` AES)도 같은 값을 냈다. 우리 구현 출력을
/// 참조하지 않고 산출한 값이다.
fn drbg_df_reseed_check(reseed_entropy: &[u8]) -> Result<(), &'static str> {
    const AES256_DF_RESEED: [u8; 64] = [
        0xe7, 0x5f, 0x60, 0xdf, 0xfb, 0xaa, 0x33, 0x29,
        0x72, 0xec, 0x57, 0x1b, 0x6b, 0x7c, 0x74, 0x21,
        0xe6, 0x9e, 0xc4, 0x50, 0x4a, 0xfc, 0x0f, 0xeb,
        0x8e, 0x94, 0x7a, 0xf3, 0xf6, 0x07, 0xc2, 0xf7,
        0x00, 0x1a, 0x61, 0xc1, 0x4f, 0x2e, 0x19, 0x92,
        0x8b, 0x5b, 0xda, 0xba, 0x1a, 0xb8, 0xa0, 0x8d,
        0xf3, 0xe3, 0x51, 0x4c, 0x0f, 0x5e, 0xd9, 0x14,
        0x12, 0x2f, 0xa2, 0x43, 0x1c, 0x8f, 0x2a, 0xd7,
    ];
    const FAIL: &str = "KAT_DRBG_DF_AES_RESEED_FAIL";

    let mut drbg: Drbg<AesKey256> = Drbg::new_zeroed();
    drbg.instantiate_with_entropy(&DRBG_DF_ENTROPY, &DRBG_DF_NONCE, &[], true)
        .map_err(|_| FAIL)?;
    drbg.reseed_with_entropy(reseed_entropy, &[]).map_err(|_| FAIL)?;
    let mut throwaway = [0u8; 64];
    drbg.generate(&mut throwaway, &[]).map_err(|_| FAIL)?;
    let mut out = [0u8; 64];
    drbg.generate(&mut out, &[]).map_err(|_| FAIL)?;
    if out != AES256_DF_RESEED {
        return Err("KAT_DRBG_DF_AES_RESEED_MISMATCH");
    }
    Ok(())
}

/// CTR_DRBG **derivation-function (df) 모드** KAT — 운영 경로 커버리지.
///
/// 기존 `drbg_kat()` 은 **no-DF** 모드만 시험했으나, 운영 DRBG (`reseed()`) 는 **df**
/// 경로를 사용한다 — 즉 실사용 변종에 KAT 가 없었다. 여기서 §10.3.2 Block_Cipher_df
/// 를 포함한 경로를 3 백엔드(키/블록 길이 2 종류)로 검증한다.
///
/// 기대값 출처: SP 800-90A §10.2 를 **독립 재구현한 파이썬 CTR_DRBG** (블록암호는
/// AES=Python `cryptography`, ARIA=OpenSSL `aria-128-ecb`, SEED=`cryptography` decrepit).
/// 우리 구현 출력을 참조하지 않고 산출한 값이다.
///
/// 잔여: LEA-128(=ARIA 와 동일 KEYLEN/BLOCKLEN 형상) 및 HIGHT-128(BLOCKLEN=8) 백엔드는
/// 외부 oracle 부재로 본 KAT 에 미포함 — KCAVP 러너 전용이며 KCAVP 채점 PASS (DRBG 44/44) 로
/// 확인된다 (문서화된 잔여 항목).
fn drbg_df_kat() -> Result<(), &'static str> {
    const ENTROPY: [u8; 48] = DRBG_DF_ENTROPY;
    const NONCE: [u8; 8] = DRBG_DF_NONCE;

    /// instantiate(df) → generate(버림) → generate(비교) — NIST CAVS 패턴.
    macro_rules! df_check {
        ($ty:ty, $entropy:expr, $expected:expr, $err_inst:literal, $err_gen:literal, $err_cmp:literal) => {{
            let mut drbg: Drbg<$ty> = Drbg::new_zeroed();
            drbg.instantiate_with_entropy($entropy, &NONCE, &[], true)
                .map_err(|_| $err_inst)?;
            let mut throwaway = [0u8; 64];
            drbg.generate(&mut throwaway, &[]).map_err(|_| $err_gen)?;
            let mut out = [0u8; 64];
            drbg.generate(&mut out, &[]).map_err(|_| $err_gen)?;
            if out != $expected {
                return Err($err_cmp);
            }
        }};
    }

    // --- AES-256 (운영 백엔드, seedlen 48) ---
    const AES256_DF: [u8; 64] = [
        0xe8, 0x1e, 0xe5, 0x3f, 0x19, 0x9f, 0x8d, 0x1c,
        0xd9, 0x6a, 0x9a, 0x9c, 0xe3, 0x55, 0xdb, 0x48,
        0xe9, 0x57, 0x37, 0xcc, 0xc5, 0x54, 0xe7, 0xe6,
        0x80, 0xe2, 0x61, 0x50, 0xf1, 0xe8, 0x93, 0x4c,
        0x73, 0xa0, 0xcd, 0x27, 0xd6, 0x1a, 0x80, 0xe2,
        0x4e, 0xde, 0xa2, 0xd5, 0x69, 0x59, 0xc4, 0xaf,
        0xba, 0x4c, 0x15, 0xdb, 0x39, 0x6b, 0x71, 0x76,
        0xa6, 0xf1, 0x42, 0x2f, 0xc3, 0x51, 0xfd, 0xb1,
    ];
    df_check!(
        AesKey256, &ENTROPY, AES256_DF,
        "KAT_DRBG_DF_AES_INSTANTIATE_FAIL", "KAT_DRBG_DF_AES_GEN_FAIL", "KAT_DRBG_DF_AES_MISMATCH"
    );

    // --- AES-256 Reseed (운영 백엔드) — SP 800-90A §11.3 은 instantiate/generate 뿐 아니라
    //     reseed 도 건전성 시험 대상으로 요구한다.
    drbg_df_reseed_check(&DRBG_DF_RESEED_ENTROPY)?;

    // --- ARIA-128 (seedlen 32) ---
    const ARIA128_DF: [u8; 64] = [
        0x45, 0x43, 0x3f, 0x1a, 0x0b, 0x03, 0xa9, 0x18,
        0x7e, 0x42, 0x98, 0x31, 0x61, 0x5d, 0xca, 0x49,
        0x54, 0xf2, 0x05, 0x25, 0x08, 0x5f, 0xb7, 0x6b,
        0x59, 0xb2, 0x78, 0xe6, 0x30, 0xdf, 0xa2, 0xc2,
        0x19, 0x9e, 0x93, 0x5d, 0xe7, 0x39, 0xad, 0x27,
        0x0a, 0xdd, 0x66, 0x2d, 0x57, 0x33, 0x78, 0x9e,
        0x63, 0xab, 0x5d, 0xad, 0xc3, 0xde, 0x83, 0xd7,
        0x3e, 0xfa, 0x5c, 0xbe, 0x4e, 0x93, 0x3b, 0x9f,
    ];
    df_check!(
        AriaKey128, &ENTROPY[..32], ARIA128_DF,
        "KAT_DRBG_DF_ARIA_INSTANTIATE_FAIL", "KAT_DRBG_DF_ARIA_GEN_FAIL", "KAT_DRBG_DF_ARIA_MISMATCH"
    );

    // --- SEED-128 (seedlen 32) ---
    const SEED128_DF: [u8; 64] = [
        0x80, 0xa2, 0x16, 0x77, 0x37, 0x11, 0x83, 0x46,
        0x03, 0xe1, 0xca, 0x64, 0xe6, 0x9f, 0x7a, 0x79,
        0x4b, 0xd3, 0x0b, 0xa5, 0xcb, 0x51, 0x22, 0x13,
        0x9e, 0xbb, 0x79, 0x7c, 0x10, 0xf2, 0x33, 0x57,
        0x82, 0x79, 0xc5, 0x5a, 0xf1, 0x7a, 0x01, 0x9b,
        0xf4, 0x4c, 0x13, 0xba, 0x52, 0x6d, 0x28, 0xcf,
        0x39, 0x7f, 0xa6, 0xc3, 0x96, 0x20, 0xb2, 0x9e,
        0xdd, 0x15, 0x29, 0xce, 0xec, 0x43, 0x46, 0xfe,
    ];
    df_check!(
        SeedKey128, &ENTROPY[..32], SEED128_DF,
        "KAT_DRBG_DF_SEED_INSTANTIATE_FAIL", "KAT_DRBG_DF_SEED_GEN_FAIL", "KAT_DRBG_DF_SEED_MISMATCH"
    );

    Ok(())
}

// ML-KEM-768 (FIPS 203) 단독 KAT — hybrid_kex_kat 의 round-trip 만으로는
// self-consistent 한 broken ML-KEM 을 잡지 못하므로, 고정 seed/message 의 공유비밀을
// 검증된 구현 출력(liboqs/NIST ACVP 교차검증)과 byte-exact 비교한다.
fn ml_kem_kat() -> Result<(), &'static str> {
    const SEED: [u8; 64] = [0x42u8; 64];
    const M: [u8; 32] = [0x01u8; 32];
    let (dk, ek) = crate::core::ml_kem::ml_kem768_keygen_from_seed(&SEED)
        .map_err(|_| "KAT_MLKEM_KEYGEN")?;
    let (ct, ss_e) = crate::core::ml_kem::ml_kem768_encap_from_message(&ek, &M)
        .map_err(|_| "KAT_MLKEM_ENCAP")?;
    if ss_e.as_bytes() != &MLKEM768_EXPECTED_SS {
        return Err("KAT_MLKEM_SS_MISMATCH");
    }
    let ss_d = crate::core::ml_kem::ml_kem768_decap(&dk, &ct)
        .map_err(|_| "KAT_MLKEM_DECAP")?;
    if ss_d.as_bytes() != &MLKEM768_EXPECTED_SS {
        return Err("KAT_MLKEM_DECAP_MISMATCH");
    }
    Ok(())
}

// ml_kem_kat 기대 공유비밀 — seed=0x42×64, m=0x01×32 의 검증된 구현 출력.
const MLKEM768_EXPECTED_SS_HEX: &str =
    "211925EFB65BB3DD90E1E0C79E8DEBB0C029E106872B1DEFE42C5C579EEA0D4F";
const MLKEM768_EXPECTED_SS: [u8; 32] = hex_arr(MLKEM768_EXPECTED_SS_HEX);

// NIST ACVP 공식 published 벡터 기반 ML-KEM-768 KAT (keyGen tcId 26 + encapsulation
// tcId 26, usnistgov/ACVP-Server internalProjection.json). ml_kem_kat 의
// self-generated 기대값과 달리 본 KAT 의 기대 ek/c/k 는 **표준기관(NIST) archive +
// liboqs 독립 구현** 양쪽으로 traceable — KCMVP "외부 출처 KAT" 권고 충족.
fn ml_kem_nist_acvp_kat() -> Result<(), &'static str> {
    // ── keyGen: seed = d ∥ z (FIPS 203 §7.1) → byte-exact ek ──
    let (_dk, ek_gen) = crate::core::ml_kem::ml_kem768_keygen_from_seed(&NIST_MLKEM768_KG_SEED)
        .map_err(|_| "KAT_MLKEM_ACVP_KEYGEN")?;
    if crate::core::ml_kem::ek_to_bytes(&ek_gen) != NIST_MLKEM768_KG_EK {
        return Err("KAT_MLKEM_ACVP_EK_MISMATCH");
    }

    // ── encapsulation: (ek, m) → byte-exact c + k (FIPS 203 §7.2) ──
    let ek = crate::core::ml_kem::ek_from_bytes(&NIST_MLKEM768_EN_EK)
        .map_err(|_| "KAT_MLKEM_ACVP_EK_DECODE")?;
    let (ct, ss) = crate::core::ml_kem::ml_kem768_encap_from_message(&ek, &NIST_MLKEM768_EN_M)
        .map_err(|_| "KAT_MLKEM_ACVP_ENCAP")?;
    if crate::core::ml_kem::ct_to_bytes(&ct) != NIST_MLKEM768_EN_C {
        return Err("KAT_MLKEM_ACVP_C_MISMATCH");
    }
    if ss.as_bytes() != &NIST_MLKEM768_EN_K {
        return Err("KAT_MLKEM_ACVP_K_MISMATCH");
    }
    Ok(())
}

// NIST ACVP ML-KEM-768 keyGen tcId 26 — seed = d(32) ∥ z(32).
const NIST_MLKEM768_KG_SEED_HEX: &str =
    "E582B7D75E6C80B05AE392A1FC9F7153B12390FD99930368CC67A768BAEBC8A01CDACB8740C0B87C4A379575F187B367CBFA3B300BF591B109F79816E9CBE8F0";
const NIST_MLKEM768_KG_SEED: [u8; 64] = hex_arr(NIST_MLKEM768_KG_SEED_HEX);
// NIST ACVP ML-KEM-768 keyGen tcId 26 — expected ek (1184 B).
const NIST_MLKEM768_KG_EK_HEX: &str =
    "28C793778741B80B02B4339F2AA4347255B099F17264E1B8CC0A2C7C2A1A79F7997B907FD0496C6E6C8AD7714F5F339D75F11F625591A869BE1175AE47F05FD4313468232BA6957D7807B824F445AC99A0D568AB1AD54DCA8249D1482E61275F52248C77F61A4248753188CD1794CD0A465EC0DC4B025985C461B74E76286E4C37E77405695CC9FD0654374B427A20343AEC0FF1A187768273BFC4905472A1DA387F14559D6CE87313F6A5B6138434539F9A13684055B177E543F8B40F432ABD7CC49989A50A9084C660913F45A8593B17499BC4CF936C2BC1851421CB986808A0EF30AFE97AAB5B8B8EB3F0B3506A95B91563A0E57DB7231044987EF141BDAB3537C316AD16F17805A81F29329879A94E96157E4B7447F7D59603B21BD896CC47B7CD4E232322EB9C5D2215696BCFFCA3A04EFCC4C5D9CC39AC9A6E8700D38C244B0169E7FA1FE81B4B10365E74E6A1F7F756D11ACDC84043F81006D62995376C22535958FEB53F78117EE0F61C4C862640D06DC57A2B8BE62A41A642AF3BC63F6BAC98BBBBFF70570F37B8F8D9572F2735657A6C98F96CAF57A849868720B2640B8BB2732237A1F984C18872D10289CE43C952C9257E06529AEB76AFD127B17596FD25C5216C9CABD9B18EFC50E87BBB04568BB7D5C4E9288C006483AF5912E19108573700BD10CD77224B80659EA75AA74270B33AC4008B738BFEE271E78658C8742FF13C96AD0781A03C7576CA26DD58B52980BA58C0505E446AFA140CDCEA0490DB1F9B18815D4314B2459CACC562441C91F4084E5426C88E632CF7482E79907911D06473260835D7B85E7856A829AEA0381707B939CE86882CC09C4448C6AE94A9C303107C5667EEFB8DF7763CC21189A3C590C40AA51F491503A7935EC08F4FC300CBE607ED8C9100C29FBF45584B13C8D780069337AEC76C36CEB70373E2AB6E7B934B466F53FB32EAF040055496B8540E23A2A277E534468608D5EC0F8D38CEA5BBB806C1BF4F164F6AC826FE733F95461E29DCC11200C0AADA1B8332023EAB329718CE25CC0A09555903F3578BBC863B1752CA94365DA556DF54C3B7E05CBB7115FBC1B6C57A172C31B9906560C8FB54F3C563A2256CC073243B8179B4A28D60E086CF51082EE429272996F0AABE03BA0EAFD3C8E7D954BD0933E2F60ED0C32CEDE7B820A28E48F3CA3C40913CCCAE2337ABFC59843F08C9863325D65A4E9E15C1F46172B118B2B5EB0F1D5158A00134F27B085488C3A0621FE4E5678698250FB74EE5152E3E35A66544A05D279EA99131FBC15165060B90F88EEB7B20892A4DE4CB1683495BD7DA037966B47CC040F1764C5DEB06B5499D4267391CEBBB47F734D8539E39528436A1858182854BF20B1F93279AFB706464C65CCC5AE099B37CC03556C26ABF4C3F8B9BA3A936707211A49A59B268F5284F7970C77612719450377417428C4BA47C9CA115CF95304C4759C5D8859B44985C06A6C924689237BA320D610960D61C53E85431789E67A40113F167FF93429C264F6CABC95448C903437D39A6577BE0CF0012852AA476351A9046A110A1A625A3D74C910B78BCE9CFCA735E4F91B8A4C57DBE489E849446098AACF73070AEE638FCC8896473D3C159D3AFB4B687B40DFBF371A9C2644B605187B71A14BC4C8678FE8247";
const NIST_MLKEM768_KG_EK: [u8; 1184] = hex_arr(NIST_MLKEM768_KG_EK_HEX);
// NIST ACVP ML-KEM-768 encapsulation tcId 26 — ek (1184 B).
const NIST_MLKEM768_EN_EK_HEX: &str =
    "B649B9AD5A59AA45640B03ACE153499BC1244465735DCA6E5ED0C7116070287758E7A31EE53BA171E7C8964B3615075286A4AF1EA12479AB0218608692A2606A024D12FCAE691C8114828F3547C9D0344AF9920D952BA6BCE6AAE6A47360DA1588697F91AB5475C5588AD6328389A34BA50E41514343C534AD7947C5AA4220C73D335BB24F6676CC2549FD40759CD4B54549B04D8932921B183ECB634B579A54742DD6734C7225741BA32AC196AA68FAAF3D1425D4A44CC563AAF8816A8258BF745842F1CA7D8EDA9A7A6CCD72966ABAB9061EE21EF3D2B1155133F4B8099B653BA8B5224360CF00295F2B3887D1B12D601B18BD407B80D167AEFA0D3F6A906FC2CD08A663B7766815A26C6E2BC83318AC99B5A56D338EC347ADBD9A57EC53359CE898FB637B32FC4A6FC216BFA30EEC501681751BEE46C5C02317C3B3B98F24AC67ACC53941CD20035FE2A59890E9AB7CF063FE07A62703643E0580D99C152343C5BDD8CB9F9C1FD0C194EE7281913A7D1F0473722C024DF76568A731D309CD5FA87FB3A0C771AA42EFD160AF89752C1C3EEAC74A934B163AF92D4EE74C709A31E901045FE6202DE9622B552ACD807829F46AD9C47087E2856F294B97546103568292A4B7462895F161891AF4A66D537E79087F87F63E4E5A7D767A5D6A4A52267C8CE41413EF6C3DC4B1C64EE5AD75D9542099361EF81246A64AD997885FE0631D02919AB6B967B8C441D73B67D52B5FA64AC7789D30E659D776334DA3A65A3B4081014455BC858637B23A991FE8EC315C687C36D81553C79F159C2B4B285604C0541AB62749CBA6C29472B5DC6AB61B2BE2E6A57A1942E729C1E95BA95C8100D4554FCEDC0D73AC8023F736A94AC757B7B5108807A5EABA507B6F22E627EF325C0EF3B28123BE7882840B7A8EFCBA7E0D82434C330B37B7C7F546B123D460A0D0C58893A7E4664F49ACC9150A5DFBB71FBEF44374A987E3192BE4A50FC1F1160A0488844864532689E9F29D55366969E014B19869251977C34049437BB41B334C2DE7A2EB63CC3FF21B042AA0E6839469E4BFA226CDBF8331CD1640E04B4CF2A89BFFC20283DC2D90706604C1021153417B26C650B483856463DF2C2C064AB4A9F316C5BA02109B1023370DDED31AB1DA2EB837BD8CCC52106712EB91A019119BD60951B3662F3F6291ECB76561B253DC4A1CB8E41B3A16B2EC87A252C4B747448823902845527B31C15A3EF18E174B644F548FAF30B3DA5610EDCCB73E3A8714BBBDD668C14A9472718B34EFC545FFF2783F033F13FC1665BC324CA244F1E91851D8CE2DF2B388EA24B2CB8EAB400F5A8AC1D01442F765688393CE21C4C63113BA49480B247C3FB4D49DF82B1F493430BFA78F6D948DA4E927BDD9BD2D18A7F230046853BD8BE51CD59178D0295509213B7E1B0798584DCE835B48312F0257A185D9360E0A702AD8BB0A53C119336889974B8E52B636328556CA1A9EEC413F5259C66503C90206A7857925C727815C94FD545F0112C6A7E89C2EF54AE897A4B0792F98F5710CA174288658F5C8596C7807008369831135E1D50D5AC77F6AE9641DE0622BCA6A8E746700818C4A22A9AD30C9BC660117F3462617BAF392280DE09F5695B3CDDA5E931C5B521BDAA455C3D0F0F7375153A754ED9620DA68DD";
const NIST_MLKEM768_EN_EK: [u8; 1184] = hex_arr(NIST_MLKEM768_EN_EK_HEX);
// NIST ACVP ML-KEM-768 encapsulation tcId 26 — m (32 B).
const NIST_MLKEM768_EN_M_HEX: &str =
    "7D5201502FAD05B1463BC2212D6AEC1C8503204C491F12D9366AE750144B7831";
const NIST_MLKEM768_EN_M: [u8; 32] = hex_arr(NIST_MLKEM768_EN_M_HEX);
// NIST ACVP ML-KEM-768 encapsulation tcId 26 — expected c (1088 B).
const NIST_MLKEM768_EN_C_HEX: &str =
    "04F4A18C69708A17F561778B2AC10D94380ABEA4A20835939C9015D78DAC41A5012CED1BED948AED6C79193F8B2FC6DEABD3B092EC33AE2F54778F1C54CE762A69521764E20C05BC2EF96992F463CA95D09DD588AF622C297BBD8805113E985388FC9E16FDA06B5EED42DA629D514F86ED84ACFF0A09418E720201B794B49D072DF15E7B7D6EC6D82379A212C71C7603A1C9BBE57FB1CB9A431DE1980ECADA0A4FBF5CACE9AD0CEEDBFDC40761839D9CC1C8590EB6335179075892A8015E04ECADAD37FDCD4644EC2284CF4CBB4620FBAB6055A163E3733E3A7747044B766EBC356436B33E28FA4E67B083592B05811361445C719F6AE8ADD4EF8CE145E3933CEE75D19E98BB964D58044B6DE2B46107F80C3D4690114CC84FB0D3B3D4C3AF671EA7B833746B54FCE5CC761CA4FD20CD163AFA849E5797619C31144A74140ABE1C7540D1A3C557A9F23AF6E6E3523667FFD13B92444CD3BE01B1581CA0CF7A536CE4C073DC17DE955BA22E469BC1C0EC213B3B7CEDDFC47567A7ECFC2A58A6C2A3C2185563277866F8979BBB86AF844349C6021EB9926ACFE0188FD0F809E056A8E0A8AAA2A4208562E775EF60C56CADD6E26A9E52D60187BF6ED0565616020E0C2BFD79D961B1069FF261B2ABF40C9EE2A2C442877F4EDB8D9AD717CB434FED67EF2EACD629DA1CE78023548853EEAF7D998923DB7CEB0174E67875E787F398435DA84C26B478FF6BF785C4714BC6F8E91804E10CC699E1BE342C952D57D3C84654D603709F4F6BB596E022E2E6149C81025226B9925045FF365D83991F7D4C8693544CA7BA6DA60F8E4F6723C9F14AC48882556336ED88C20163544C55AB4238E510AA910B04F445252D507AF02AD24E7467920C81F2D31A71A7241BE2726BB9F8B20BF2100633F616A1233801EB37597DDBE2DEF36EF0727515E7DA178DA7760A41EDF9FFE98FBAA3495A35025F2BD100B3D63E940BA7D997104AC67F653D0A24A2BA2C8A355AF1EE048CB116B1A492577CC7CF61226FBBBABD9CBB043839585F2E00AE673EE6BECAAF5DA7919921C90C74D5B8B173B8A1A650F379B3B5E5F1D04538B936FC2CD0D4F8B9DF9F5052ECD9E66602815B4F96586D038D5BD5A3E44BDE1EF9FF9CFCB6B9AECE3129EF1F026BEFD299A7A8AD324149B156BC5AB868099DF52A2056103432879B495B0655FC1FE8073B502F3F40D403548B1629118CE0EDD41558E4215E8E241A45637A3434BF070F17DAC885ED656F80783A4C47000464FE78B9DB0DBB55895E271D3376BF0C50CEC9A403A8729982DC5B9172B5E80A0EF03FA2A24873188F8022A6F9DA8CA4F2E24AA7E29987B1060ECFE0B08E039EE1F7FB55A0CD35A73B6C25DC26E469BBC2D034265DB5F74E644842BB99199F83947C97BF87532B37A8D40A06F8BC5508EFB117D11DFB07325D9482CDCE60AA34529546D4C8D8F98E3F5B34B5C757075FEE9C3443E0A1109253F5F0A905C571E5343B277E0636A5A46AB36BECF5672E93B712B9BC8E3CD3656CAD1B29C16E";
const NIST_MLKEM768_EN_C: [u8; 1088] = hex_arr(NIST_MLKEM768_EN_C_HEX);
// NIST ACVP ML-KEM-768 encapsulation tcId 26 — expected k (32 B).
const NIST_MLKEM768_EN_K_HEX: &str =
    "11B62291B1A9D307C8240D70BE0B45436DB445793173F6E79FCD2B273D7F3B01";
const NIST_MLKEM768_EN_K: [u8; 32] = hex_arr(NIST_MLKEM768_EN_K_HEX);

// =============================================================================
// 블록암호 (5종) — 단일 블록 고정 벡터: encrypt(PT) == CT, decrypt(CT) == PT
// =============================================================================

/// AES — FIPS 197 Appendix C.1/C.2/C.3.
fn aes_kat() -> Result<(), &'static str> {
    const PT: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ];

    // AES-128 (Appendix C.1)
    const K128: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    ];
    const CT128: [u8; 16] = [
        0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
        0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a,
    ];
    let k = AesKey128::new(&K128);
    if k.encrypt_block(&PT) != CT128 { return Err("KAT_AES128_ENC_FAIL"); }
    if k.decrypt_block(&CT128) != PT { return Err("KAT_AES128_DEC_FAIL"); }

    // AES-192 (Appendix C.2)
    const K192: [u8; 24] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    ];
    const CT192: [u8; 16] = [
        0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0,
        0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d, 0x71, 0x91,
    ];
    let k = AesKey192::new(&K192);
    if k.encrypt_block(&PT) != CT192 { return Err("KAT_AES192_ENC_FAIL"); }
    if k.decrypt_block(&CT192) != PT { return Err("KAT_AES192_DEC_FAIL"); }

    // AES-256 (Appendix C.3)
    const K256: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    ];
    const CT256: [u8; 16] = [
        0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
        0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89,
    ];
    let k = AesKey256::new(&K256);
    if k.encrypt_block(&PT) != CT256 { return Err("KAT_AES256_ENC_FAIL"); }
    if k.decrypt_block(&CT256) != PT { return Err("KAT_AES256_DEC_FAIL"); }

    // (AES-256-GCM 은 `gcm_kat` 가 고정 벡터로 암호화·복호·위조 거부를 검사한다.)
    Ok(())
}

/// LEA — TTAK.KO-12.0223 부록 A 공식 KAT.
fn lea_kat() -> Result<(), &'static str> {
    // LEA-128
    const K128: [u8; 16] = [
        0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
        0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
    ];
    const PT128: [u8; 16] = [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    ];
    const CT128: [u8; 16] = [
        0x9f, 0xc8, 0x4e, 0x35, 0x28, 0xc6, 0xc6, 0x18,
        0x55, 0x32, 0xc7, 0xa7, 0x04, 0x64, 0x8b, 0xfd,
    ];
    let k = LeaKey128::new(&K128);
    if k.encrypt_block(&PT128) != CT128 { return Err("KAT_LEA128_ENC_FAIL"); }
    if k.decrypt_block(&CT128) != PT128 { return Err("KAT_LEA128_DEC_FAIL"); }

    // LEA-192
    const K192: [u8; 24] = [
        0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
        0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
        0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
    ];
    const PT192: [u8; 16] = [
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    ];
    const CT192: [u8; 16] = [
        0x6f, 0xb9, 0x5e, 0x32, 0x5a, 0xad, 0x1b, 0x87,
        0x8c, 0xdc, 0xf5, 0x35, 0x76, 0x74, 0xc6, 0xf2,
    ];
    let k = LeaKey192::new(&K192);
    if k.encrypt_block(&PT192) != CT192 { return Err("KAT_LEA192_ENC_FAIL"); }
    if k.decrypt_block(&CT192) != PT192 { return Err("KAT_LEA192_DEC_FAIL"); }

    // LEA-256
    const K256: [u8; 32] = [
        0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
        0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
        0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
        0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f,
    ];
    const PT256: [u8; 16] = [
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
    ];
    const CT256: [u8; 16] = [
        0xd6, 0x51, 0xaf, 0xf6, 0x47, 0xb1, 0x89, 0xc1,
        0x3a, 0x89, 0x00, 0xca, 0x27, 0xf9, 0xe1, 0x97,
    ];
    let k = LeaKey256::new(&K256);
    if k.encrypt_block(&PT256) != CT256 { return Err("KAT_LEA256_ENC_FAIL"); }
    if k.decrypt_block(&CT256) != PT256 { return Err("KAT_LEA256_DEC_FAIL"); }

    Ok(())
}

/// ARIA — RFC 5794 §3.1/§3.2/§3.3.
fn aria_kat() -> Result<(), &'static str> {
    const PT: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ];

    // ARIA-128 §3.1
    const K128: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    ];
    const CT128: [u8; 16] = [
        0xd7, 0x18, 0xfb, 0xd6, 0xab, 0x64, 0x4c, 0x73,
        0x9d, 0xa9, 0x5f, 0x3b, 0xe6, 0x45, 0x17, 0x78,
    ];
    let k = AriaKey128::new(&K128);
    if k.encrypt_block(&PT) != CT128 { return Err("KAT_ARIA128_ENC_FAIL"); }
    if k.decrypt_block(&CT128) != PT { return Err("KAT_ARIA128_DEC_FAIL"); }

    // ARIA-192 §3.2
    const K192: [u8; 24] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    ];
    const CT192: [u8; 16] = [
        0x26, 0x44, 0x9c, 0x18, 0x05, 0xdb, 0xe7, 0xaa,
        0x25, 0xa4, 0x68, 0xce, 0x26, 0x3a, 0x9e, 0x79,
    ];
    let k = AriaKey192::new(&K192);
    if k.encrypt_block(&PT) != CT192 { return Err("KAT_ARIA192_ENC_FAIL"); }
    if k.decrypt_block(&CT192) != PT { return Err("KAT_ARIA192_DEC_FAIL"); }

    // ARIA-256 §3.3
    const K256: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    ];
    const CT256: [u8; 16] = [
        0xf9, 0x2b, 0xd7, 0xc7, 0x9f, 0xb7, 0x2e, 0x2f,
        0x2b, 0x8f, 0x80, 0xc1, 0x97, 0x2d, 0x24, 0xfc,
    ];
    let k = AriaKey256::new(&K256);
    if k.encrypt_block(&PT) != CT256 { return Err("KAT_ARIA256_ENC_FAIL"); }
    if k.decrypt_block(&CT256) != PT { return Err("KAT_ARIA256_DEC_FAIL"); }

    Ok(())
}

/// SEED-128 — RFC 4269 §B Test Case 1 (Python `cryptography.hazmat.decrepit.SEED` 교차검증).
fn seed_kat() -> Result<(), &'static str> {
    const KEY: [u8; 16] = [0u8; 16];
    const PT: [u8; 16] = [0u8; 16];
    const CT: [u8; 16] = [
        0x90, 0x69, 0x9d, 0xe4, 0x78, 0x93, 0x70, 0x1e,
        0x75, 0x11, 0x19, 0x6b, 0xe3, 0x12, 0xaf, 0x92,
    ];
    let k = SeedKey128::new(&KEY);
    if k.encrypt_block(&PT) != CT { return Err("KAT_SEED_ENC_FAIL"); }
    if k.decrypt_block(&CT) != PT { return Err("KAT_SEED_DEC_FAIL"); }
    Ok(())
}

/// HIGHT-128 — KCAVP Variable Plaintext Record 1 (NSR-PASS oracle, no-reverse byte order).
fn hight_kat() -> Result<(), &'static str> {
    const KEY: [u8; 16] = [0u8; 16];
    const PT: [u8; 8] = [0x80, 0, 0, 0, 0, 0, 0, 0];
    const CT: [u8; 8] = [0xd2, 0xb3, 0x66, 0xee, 0x33, 0x64, 0x8c, 0xce];
    let k = HightKey128::new(&KEY);
    if k.encrypt_block(&PT) != CT { return Err("KAT_HIGHT_ENC_FAIL"); }
    if k.decrypt_block(&CT) != PT { return Err("KAT_HIGHT_DEC_FAIL"); }
    Ok(())
}

// =============================================================================
// 해시 (SHA-2 4 변종) — 알고리즘: FIPS 180-4. "abc" 예제값: FIPS 180-2 부록 (+ Change Notice 1).
// FIPS 180-4 의 부록은 A 부가 정보 / B 참고문헌 / C 변경 이력뿐 — 예제값이 없다 (예제는 NIST CSRC
// "Examples with Intermediate Values" 로 이관). 인용 위치는 검색 발췌 기준 (원문 PDF 미대조),
// 다이제스트 값 자체는 Python hashlib 로 재계산해 일치 확인.
// =============================================================================

fn sha2_kat() -> Result<(), &'static str> {
    // SHA-224("abc") — FIPS 180-2 Change Notice 1 §2.1
    const SHA224_ABC: [u8; 28] = [
        0x23, 0x09, 0x7d, 0x22, 0x34, 0x05, 0xd8, 0x22,
        0x86, 0x42, 0xa4, 0x77, 0xbd, 0xa2, 0x55, 0xb3,
        0x2a, 0xad, 0xbc, 0xe4, 0xbd, 0xa0, 0xb3, 0xf7,
        0xe3, 0x6c, 0x9d, 0xa7,
    ];
    if sha224(b"abc") != SHA224_ABC { return Err("KAT_SHA224_FAIL"); }

    // SHA-256("abc") — FIPS 180-2 Appendix B.1
    const SHA256_ABC: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    ];
    if sha256(b"abc") != SHA256_ABC { return Err("KAT_SHA256_FAIL"); }

    // SHA-384("abc") — FIPS 180-2 Appendix D.1
    const SHA384_ABC: [u8; 48] = [
        0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b,
        0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50, 0x07,
        0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63,
        0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed,
        0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23,
        0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
    ];
    if sha384(b"abc") != SHA384_ABC { return Err("KAT_SHA384_FAIL"); }

    // SHA-512("abc") — FIPS 180-2 Appendix C.1
    const SHA512_ABC: [u8; 64] = [
        0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba,
        0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
        0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2,
        0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
        0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8,
        0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
        0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e,
        0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f,
    ];
    if sha512(b"abc") != SHA512_ABC { return Err("KAT_SHA512_FAIL"); }

    Ok(())
}

// =============================================================================
// MAC — RFC 4231 Test Case 1 + Test Case 6 (HMAC-SHA-256 + HMAC-SHA-512)
// =============================================================================

fn hmac_kat() -> Result<(), &'static str> {
    let key = [0x0bu8; 20];
    let data = b"Hi There";

    const HMAC256: [u8; 32] = [
        0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
        0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
        0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
        0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7,
    ];
    let tag = hmac_sha256(&key, data).map_err(|_| "KAT_HMAC256_COMPUTE_FAIL")?;
    if tag != HMAC256 { return Err("KAT_HMAC256_FAIL"); }

    const HMAC512: [u8; 64] = [
        0x87, 0xaa, 0x7c, 0xde, 0xa5, 0xef, 0x61, 0x9d,
        0x4f, 0xf0, 0xb4, 0x24, 0x1a, 0x1d, 0x6c, 0xb0,
        0x23, 0x79, 0xf4, 0xe2, 0xce, 0x4e, 0xc2, 0x78,
        0x7a, 0xd0, 0xb3, 0x05, 0x45, 0xe1, 0x7c, 0xde,
        0xda, 0xa8, 0x33, 0xb7, 0xd6, 0xb8, 0xa7, 0x02,
        0x03, 0x8b, 0x27, 0x4e, 0xae, 0xa3, 0xf4, 0xe4,
        0xbe, 0x9d, 0x91, 0x4e, 0xeb, 0x61, 0xf1, 0x70,
        0x2e, 0x69, 0x6c, 0x20, 0x3a, 0x12, 0x68, 0x54,
    ];
    let tag = hmac_sha512(&key, data).map_err(|_| "KAT_HMAC512_COMPUTE_FAIL")?;
    if tag != HMAC512 { return Err("KAT_HMAC512_FAIL"); }

    // 긴 키 경로 (키 > 블록 길이 → 키를 먼저 해시) — TC1 의 20-byte 키로는 실행되지 않는다.
    hmac_longkey_check(&HMAC256_TC6, &HMAC512_TC6)?;

    Ok(())
}

// RFC 4231 §4.7 Test Case 6 — key = 0xaa × 131 (SHA-256 블록 64 / SHA-512 블록 128 모두 초과),
// data = "Test Using Larger Than Block-Size Key - Hash Key First".
// 값은 RFC 본문 그대로이며 Python 표준 라이브러리 `hmac`/`hashlib` 로 재확인.
const HMAC256_TC6: [u8; 32] = [
    0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f,
    0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5, 0xb7, 0x7f,
    0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14,
    0x05, 0x46, 0x04, 0x0f, 0x0e, 0xe3, 0x7f, 0x54,
];
const HMAC512_TC6: [u8; 64] = [
    0x80, 0xb2, 0x42, 0x63, 0xc7, 0xc1, 0xa3, 0xeb,
    0xb7, 0x14, 0x93, 0xc1, 0xdd, 0x7b, 0xe8, 0xb4,
    0x9b, 0x46, 0xd1, 0xf4, 0x1b, 0x4a, 0xee, 0xc1,
    0x12, 0x1b, 0x01, 0x37, 0x83, 0xf8, 0xf3, 0x52,
    0x6b, 0x56, 0xd0, 0x37, 0xe0, 0x5f, 0x25, 0x98,
    0xbd, 0x0f, 0xd2, 0x21, 0x5d, 0x6a, 0x1e, 0x52,
    0x95, 0xe6, 0x4f, 0x73, 0xf6, 0x3f, 0x0a, 0xec,
    0x8b, 0x91, 0x5a, 0x98, 0x5d, 0x78, 0x65, 0x98,
];

/// HMAC 긴 키 KAT (RFC 4231 §4.7 TC6) — 두 해시의 "키 > 블록 길이" 분기를 검사.
fn hmac_longkey_check(expected256: &[u8; 32], expected512: &[u8; 64]) -> Result<(), &'static str> {
    let key = [0xaau8; 131];
    let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
    let tag = hmac_sha256(&key, data).map_err(|_| "KAT_HMAC256_COMPUTE_FAIL")?;
    if &tag != expected256 { return Err("KAT_HMAC256_LONGKEY_FAIL"); }
    let tag = hmac_sha512(&key, data).map_err(|_| "KAT_HMAC512_COMPUTE_FAIL")?;
    if &tag != expected512 { return Err("KAT_HMAC512_LONGKEY_FAIL"); }
    Ok(())
}

// =============================================================================
// KDF — KBKDF Counter Mode (Python cryptography.KBKDFHMAC 교차검증 V1)
// =============================================================================

fn kbkdf_kat() -> Result<(), &'static str> {
    // SP 800-108r1 §4.1 BeforeFixed, rlen=4, llen=4, HMAC-SHA-256.
    // V1 from src/core/kbkdf.rs tests (Python cryptography 일치).
    const EXPECTED: [u8; 32] = [
        0x93, 0x0e, 0x9e, 0xc5, 0x0f, 0x50, 0x39, 0xff,
        0x20, 0xf3, 0x47, 0x03, 0x0f, 0x20, 0x57, 0x79,
        0xcb, 0x12, 0xb2, 0x4f, 0x99, 0xd2, 0x79, 0x55,
        0x0c, 0xf0, 0x93, 0x96, 0x27, 0x72, 0x7b, 0xc0,
    ];
    kbkdf_check(&EXPECTED, "KAT_KBKDF_FAIL")?;
    // L = 80 byte: PRF 3회 반복 + 마지막 블록 절단 (32-byte 출력으로는 실행되지 않는 경로).
    kbkdf_check(&KBKDF_EXPECTED_80, "KAT_KBKDF_MULTIBLOCK_FAIL")?;
    two_step_kdf_kat()?;
    Ok(())
}

/// SP 800-56C Rev.2 §5.1 2단계 KDF (추출 HMAC-SHA-256(salt=0x00×64, Z) → 전개 KBKDF) 의 합성 KAT.
/// `derive_key_from_shared_secret` 서비스의 경로 — 두 구성요소는 각자 KAT 가 있지만
/// **합성**(salt, 단계 순서, K_DK 를 KI 로 쓰는지)은 이 벡터가 잠근다.
/// 벡터: Z = 01..20, Label "app-kex", Context "session-1", L = 48 byte
/// (Python hmac + cryptography KBKDFHMAC 로 독립 계산 — kbkdf.rs 시험과 동일).
fn two_step_kdf_kat() -> Result<(), &'static str> {
    const Z: [u8; 32] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    ];
    const EXPECTED: [u8; 48] = [
        0xb0, 0x68, 0x81, 0xde, 0x84, 0xe8, 0xc9, 0x00, 0x82, 0xc9, 0x9e, 0xe2, 0xf9, 0xeb, 0x03, 0xba,
        0x9a, 0xcd, 0xb9, 0xd0, 0x5a, 0x58, 0xc0, 0xbf, 0x84, 0x22, 0xd9, 0xb0, 0xbe, 0x4c, 0x9a, 0x8f,
        0xb0, 0x01, 0x78, 0x80, 0x67, 0xa6, 0x01, 0x43, 0x52, 0x2a, 0xcc, 0x32, 0x42, 0xaf, 0x79, 0xf9,
    ];
    let mut out = [0u8; 48];
    crate::core::kbkdf::two_step_kdf_hmac_sha256(&Z, b"app-kex", b"session-1", &mut out)
        .map_err(|_| "KAT_KDF_TWO_STEP_FAIL")?;
    if out != EXPECTED {
        return Err("KAT_KDF_TWO_STEP_FAIL");
    }
    Ok(())
}

// 같은 KI/Label/Context 로 L = 640 bit (80 byte) 도출값.
// 출처: SP 800-108r1 §4.1 카운터 모드를 손으로 옮긴 파이썬 모델 (표준 라이브러리 `hmac`).
// 같은 모델이 위 32-byte `EXPECTED` 를 byte-exact 재현한다. L 이 고정 입력에 들어가므로
// 앞 32 byte 는 `EXPECTED` 와 다르다.
const KBKDF_EXPECTED_80: [u8; 80] = [
    0xb0, 0xbf, 0x44, 0x0c, 0x7f, 0x9e, 0x40, 0x23,
    0x54, 0x05, 0x97, 0x1f, 0x5d, 0x07, 0xa0, 0x6c,
    0xd2, 0x42, 0x69, 0x4f, 0xaa, 0x9f, 0x39, 0x0a,
    0x66, 0x2d, 0x85, 0x20, 0xc0, 0xf0, 0xba, 0x85,
    0x18, 0xa5, 0xab, 0x93, 0x35, 0x17, 0xf5, 0xb3,
    0xec, 0xe9, 0xde, 0x6c, 0x41, 0x01, 0x06, 0x0e,
    0x2f, 0xe3, 0xb1, 0x62, 0xe9, 0x44, 0x25, 0xf7,
    0xa8, 0xe8, 0xe5, 0xb0, 0xec, 0xfe, 0x84, 0x40,
    0x36, 0x47, 0xcf, 0x50, 0x1e, 0x82, 0x30, 0x86,
    0xb7, 0x21, 0x2b, 0x25, 0x9c, 0x0a, 0x06, 0xe7,
];

/// KBKDF KAT 공용 — 고정 (KI, Label, Context) 로 `expected.len()` byte 를 도출해 비교.
/// 불일치 시 `err_mismatch` 반환. `expected` 는 80 byte 이하.
fn kbkdf_check(expected: &[u8], err_mismatch: &'static str) -> Result<(), &'static str> {
    const KI: [u8; 32] = [
        0x3e, 0xdc, 0x6b, 0x5b, 0x8f, 0x7a, 0xad, 0xbd,
        0x71, 0x37, 0x32, 0xb4, 0x82, 0xb8, 0xf9, 0x79,
        0x28, 0x6e, 0x1e, 0x3a, 0x8b, 0xab, 0x66, 0xa2,
        0xb9, 0xf0, 0xc2, 0xf0, 0xb6, 0xb8, 0x4c, 0x4f,
    ];
    let mut buf = [0u8; 80];
    let out = buf.get_mut(..expected.len()).ok_or("KAT_KBKDF_COMPUTE_FAIL")?;
    kbkdf_counter_hmac_sha256(&KI, b"kcmvp-test-v1", b"domain=alpha", out)
        .map_err(|_| "KAT_KBKDF_COMPUTE_FAIL")?;
    if out != expected { return Err(err_mismatch); }
    Ok(())
}

// =============================================================================
// 서명 — ECDSA P-256 (RFC 6979 §A.2.5 "sample" 결정적 서명)
// =============================================================================

fn ecdsa_kat() -> Result<(), &'static str> {
    // RFC 6979 §A.2.5 — d, "sample" 메시지, 결정적 (r, s) 정답.
    const D_BE: [u8; 32] = [
        0xC9, 0xAF, 0xA9, 0xD8, 0x45, 0xBA, 0x75, 0x16,
        0x6B, 0x5C, 0x21, 0x57, 0x67, 0xB1, 0xD6, 0x93,
        0x4E, 0x50, 0xC3, 0xDB, 0x36, 0xE8, 0x9B, 0x12,
        0x7B, 0x8A, 0x62, 0x2B, 0x12, 0x0F, 0x67, 0x21,
    ];
    const SAMPLE_R: [u8; 32] = [
        0xEF, 0xD4, 0x8B, 0x2A, 0xAC, 0xB6, 0xA8, 0xFD,
        0x11, 0x40, 0xDD, 0x9C, 0xD4, 0x5E, 0x81, 0xD6,
        0x9D, 0x2C, 0x87, 0x7B, 0x56, 0xAA, 0xF9, 0x91,
        0xC3, 0x4D, 0x0E, 0xA8, 0x4E, 0xAF, 0x37, 0x16,
    ];
    const SAMPLE_S: [u8; 32] = [
        0xF7, 0xCB, 0x1C, 0x94, 0x2D, 0x65, 0x7C, 0x41,
        0xD4, 0x36, 0xC7, 0xA1, 0xB6, 0xE2, 0x9F, 0x65,
        0xF3, 0xE9, 0x00, 0xDB, 0xB9, 0xAF, 0xF4, 0x06,
        0x4D, 0xC4, 0xAB, 0x2F, 0x84, 0x3A, 0xCD, 0xA8,
    ];

    let kp = EcdsaP256KeyPair::from_private_be(&D_BE)
        .map_err(|_| "KAT_ECDSA_KEYGEN_FAIL")?;
    let sig = kp.sign_deterministic(b"sample").map_err(|_| "KAT_ECDSA_SIGN_FAIL")?;
    if sig.r_be() != SAMPLE_R { return Err("KAT_ECDSA_SIGN_R_FAIL"); }
    if sig.s_be() != SAMPLE_S { return Err("KAT_ECDSA_SIGN_S_FAIL"); }

    // verify 경로도 검증 — sign/verify 비대칭 회귀 방지.
    if !EcdsaP256::verify(&kp.public_key(), b"sample", &sig) {
        return Err("KAT_ECDSA_VERIFY_FAIL");
    }
    // Tampered message 는 거부되어야.
    if EcdsaP256::verify(&kp.public_key(), b"tampered", &sig) {
        return Err("KAT_ECDSA_VERIFY_TAMPER_ACCEPTED");
    }

    Ok(())
}

// =============================================================================
// 키 합의 — ECDH P-256 (NIST CAVP KAS_ECC_CDH_PrimitiveTest COUNT=1 + PCT)
// =============================================================================

fn ecdh_kat() -> Result<(), &'static str> {
    // NIST 공식 P-256 ECDH KAT — KAS_ECC_CDH_PrimitiveTest COUNT=1.
    const QCAVS_X: [u8; 32] = [
        0x80, 0x9f, 0x04, 0x28, 0x9c, 0x64, 0x34, 0x8c,
        0x01, 0x51, 0x5e, 0xb0, 0x3d, 0x5c, 0xe7, 0xac,
        0x1a, 0x8c, 0xb9, 0x49, 0x8f, 0x5c, 0xaa, 0x50,
        0x19, 0x7e, 0x58, 0xd4, 0x3a, 0x86, 0xa7, 0xae,
    ];
    const QCAVS_Y: [u8; 32] = [
        0xb2, 0x9d, 0x84, 0xe8, 0x11, 0x19, 0x7f, 0x25,
        0xeb, 0xa8, 0xf5, 0x19, 0x40, 0x92, 0xcb, 0x6f,
        0xf4, 0x40, 0xe2, 0x6d, 0x44, 0x21, 0x01, 0x13,
        0x72, 0x46, 0x1f, 0x57, 0x92, 0x71, 0xcd, 0xa3,
    ];
    const D_IUT: [u8; 32] = [
        0x38, 0xf6, 0x5d, 0x6d, 0xce, 0x47, 0x67, 0x60,
        0x44, 0xd5, 0x8c, 0xe5, 0x13, 0x95, 0x82, 0xd5,
        0x68, 0xf6, 0x4b, 0xb1, 0x60, 0x98, 0xd1, 0x79,
        0xdb, 0xab, 0x07, 0x74, 0x1d, 0xd5, 0xca, 0xf5,
    ];
    const Z_IUT: [u8; 32] = [
        0x05, 0x7d, 0x63, 0x60, 0x96, 0xcb, 0x80, 0xb6,
        0x7a, 0x8c, 0x03, 0x8c, 0x89, 0x0e, 0x88, 0x7d,
        0x1a, 0xdf, 0xa4, 0x19, 0x5e, 0x9b, 0x3c, 0xe2,
        0x41, 0xc8, 0xa7, 0x78, 0xc5, 0x9c, 0xda, 0x67,
    ];

    let sk = EcdhP256PrivateKey::from_be_bytes(&D_IUT)
        .map_err(|_| "KAT_ECDH_PRIV_REJECT")?;
    let peer_pk = EcdhP256PublicKey::from_be_coords(&QCAVS_X, &QCAVS_Y)
        .map_err(|_| "KAT_ECDH_PEER_PK_REJECT")?;
    let z = EcdhP256::key_agreement(&sk, &peer_pk)
        .map_err(|_| "KAT_ECDH_AGREE_FAIL")?;
    if z.as_bytes() != &Z_IUT { return Err("KAT_ECDH_Z_MISMATCH"); }

    // PCT (Pairwise Consistency Test) — KCMVP §7.10 키쌍 생성마다 요구.
    // 두 결정적 키 d_a, d_b 로 양방향 합의 → Z 일치 확인 (수학적 정확성 보증).
    let d_a = [0x01u8; 32];
    let d_b = [0x02u8; 32];
    let sk_a = EcdhP256PrivateKey::from_be_bytes(&d_a).map_err(|_| "KAT_ECDH_PCT_SETUP_A")?;
    let sk_b = EcdhP256PrivateKey::from_be_bytes(&d_b).map_err(|_| "KAT_ECDH_PCT_SETUP_B")?;
    let pk_a = sk_a.public_key()?;
    let pk_b = sk_b.public_key()?;
    let z_ab = EcdhP256::key_agreement(&sk_a, &pk_b).map_err(|_| "KAT_ECDH_PCT_AB_FAIL")?;
    let z_ba = EcdhP256::key_agreement(&sk_b, &pk_a).map_err(|_| "KAT_ECDH_PCT_BA_FAIL")?;
    if z_ab.as_bytes() != z_ba.as_bytes() {
        return Err("KAT_ECDH_PCT_MISMATCH");
    }

    Ok(())
}

// =============================================================================
// 키 합의 — ECDH P-224 (NIST CAVP KAS_ECC_CDH P-224 COUNT=1 + PCT)
// =============================================================================

fn ecdh_p224_kat() -> Result<(), &'static str> {
    // NIST CAVP P-224 KAS_ECC_CDH COUNT=1 — ecdh_p224.rs 와 동일 벡터.
    const QCAVS_X: [u8; 28] = [
        0xaf, 0x33, 0xcd, 0x06, 0x29, 0xbc, 0x7e, 0x99, 0x63, 0x20, 0xa3, 0xf4, 0x03, 0x68,
        0xf7, 0x4d, 0xe8, 0x70, 0x4f, 0xa3, 0x7b, 0x8f, 0xab, 0x69, 0xab, 0xaa, 0xe2, 0x80,
    ];
    const QCAVS_Y: [u8; 28] = [
        0x88, 0x20, 0x92, 0xcc, 0xbb, 0xa7, 0x93, 0x0f, 0x41, 0x9a, 0x8a, 0x4f, 0x9b, 0xb1,
        0x69, 0x78, 0xbb, 0xc3, 0x83, 0x87, 0x29, 0x99, 0x25, 0x59, 0xa6, 0xf2, 0xe2, 0xd7,
    ];
    const D_IUT: [u8; 28] = [
        0x83, 0x46, 0xa6, 0x0f, 0xc6, 0xf2, 0x93, 0xca, 0x5a, 0x0d, 0x2a, 0xf6, 0x8b, 0xa7,
        0x1d, 0x1d, 0xd3, 0x89, 0xe5, 0xe4, 0x08, 0x37, 0x94, 0x2d, 0xf3, 0xe4, 0x3c, 0xbd,
    ];
    const Z_IUT: [u8; 28] = [
        0x7d, 0x96, 0xf9, 0xa3, 0xbd, 0x3c, 0x05, 0xcf, 0x5c, 0xc3, 0x7f, 0xeb, 0x8b, 0x9d,
        0x52, 0x09, 0xd5, 0xc2, 0x59, 0x74, 0x64, 0xde, 0xc3, 0xe9, 0x98, 0x37, 0x43, 0xe8,
    ];

    let sk = EcdhP224PrivateKey::from_be_bytes(&D_IUT)
        .map_err(|_| "KAT_ECDH_P224_PRIV_REJECT")?;
    let peer_pk = EcdhP224PublicKey::from_be_coords(&QCAVS_X, &QCAVS_Y)
        .map_err(|_| "KAT_ECDH_P224_PEER_PK_REJECT")?;
    let z = EcdhP224::key_agreement(&sk, &peer_pk)
        .map_err(|_| "KAT_ECDH_P224_AGREE_FAIL")?;
    if z.as_bytes() != &Z_IUT { return Err("KAT_ECDH_P224_Z_MISMATCH"); }

    // PCT — 결정적 양방향 합의.
    let d_a = [0x01u8; 28];
    let d_b = [0x02u8; 28];
    let sk_a = EcdhP224PrivateKey::from_be_bytes(&d_a).map_err(|_| "KAT_ECDH_P224_PCT_SETUP_A")?;
    let sk_b = EcdhP224PrivateKey::from_be_bytes(&d_b).map_err(|_| "KAT_ECDH_P224_PCT_SETUP_B")?;
    let pk_a = sk_a.public_key()?;
    let pk_b = sk_b.public_key()?;
    let z_ab = EcdhP224::key_agreement(&sk_a, &pk_b).map_err(|_| "KAT_ECDH_P224_PCT_AB_FAIL")?;
    let z_ba = EcdhP224::key_agreement(&sk_b, &pk_a).map_err(|_| "KAT_ECDH_P224_PCT_BA_FAIL")?;
    if z_ab.as_bytes() != z_ba.as_bytes() {
        return Err("KAT_ECDH_P224_PCT_MISMATCH");
    }

    Ok(())
}

// =============================================================================
// 하이브리드 KEX (ECDH P-256 ∥ ML-KEM-768 → KBKDF-HMAC-SHA256)
//   POST KAT — 결정적 DRBG 시드 → encap/decap round-trip → 양측 세션 키 일치 검증.
//   round-trip 결정성 + **고정 시드 세션 키 byte 잠금** (합성 회귀 방지) 병행.
//   하위 컴포넌트(ECDH/ML-KEM/KBKDF)는 각각 외부 기관 벡터로 별도 byte-exact 검증.
// =============================================================================

fn hybrid_kex_kat() -> Result<(), &'static str> {
    // 결정적 DRBG — KAT/POST 용 instantiate_with_entropy (DF mode).
    fn det_drbg(tag: u8) -> Result<Drbg<AesKey256>, &'static str> {
        let mut drbg: Drbg<AesKey256> = Drbg::new_zeroed();
        drbg.instantiate_with_entropy(&[tag; 48], &[], &[], true)
            .map_err(|_| "KAT_HYBRID_DRBG_INSTANTIATE")?;
        Ok(drbg)
    }

    // 1) Responder keygen (장기 ECDH + ML-KEM dk/ek). 내부 PCT 자동.
    let mut rdrbg = det_drbg(0xB0)?;
    let (kp, pub_b) = hybrid_kex::responder_keygen_with_drbg(&mut rdrbg)
        .map_err(|_| "KAT_HYBRID_RESPONDER_KEYGEN")?;

    // 2) Initiator encap → transport + sess_a.
    let mut idrbg = det_drbg(0xA0)?;
    let ctx: &[u8] = b"kcmvp-post-hybrid-kex-v1";
    let (transport, sess_a) =
        hybrid_kex::initiator_encapsulate(&mut idrbg, &pub_b, ctx)
            .map_err(|_| "KAT_HYBRID_ENCAP")?;

    // 3) Responder decap → sess_b. 양측 세션 키 byte-exact 일치 강제.
    let sess_b = hybrid_kex::responder_decapsulate(&kp, &transport, ctx)
        .map_err(|_| "KAT_HYBRID_DECAP")?;
    if sess_a != sess_b {
        return Err("KAT_HYBRID_SESSION_MISMATCH");
    }

    // 4) 도메인 분리 sanity — context 1 byte 변경 시 다른 키 도출.
    let sess_b_wrong = hybrid_kex::responder_decapsulate(
        &kp,
        &transport,
        b"kcmvp-post-hybrid-kex-v2",
    )
    .map_err(|_| "KAT_HYBRID_DECAP_DIFF_CTX")?;
    if sess_a == sess_b_wrong {
        return Err("KAT_HYBRID_CTX_NO_DOMAIN_SEPARATION");
    }

    // 5) 비-zero — 산술 사망 회귀 잠금.
    if sess_a.as_bytes().iter().all(|&b| b == 0) {
        return Err("KAT_HYBRID_SESSION_ALL_ZERO");
    }

    // 6) **합성(composition) 잠금** — round-trip 만으로는 encap/decap 이 *같은 방식으로*
    //    바뀌면 통과한다 (Label v2→v1 회귀, KI 순서 z_pqc‖z_classic 뒤바뀜, transcript
    //    필드 순서 변경, KBKDF 출력 절단 등). 그러면 모듈이 도출하는 모든 세션 키가
    //    바뀌는데도 POST 는 통과하고, 정상 peer 와의 상호운용만 조용히 깨진다.
    //    → 고정 시드(0xB0/0xA0) + 고정 context 의 세션 키를 byte 단위로 잠근다.
    //
    //    값의 출처: 하위 컴포넌트가 각각 외부 기관 벡터로 이미 byte-exact 검증되어
    //    있으므로(ECDH=NIST CAVP, ML-KEM=NIST ACVP, KBKDF=Python cryptography,
    //    HMAC/SHA-2=FIPS), 본 상수는 그 위에 얹힌 **합성 회귀 잠금**이다.
    //    (`dh_kat` / `ml_kem_kat` 와 동일한 캡처-검증 관례.)
    const HYBRID_SESSION_EXPECTED: [u8; 32] = [
        0x3f, 0x56, 0xd4, 0xb2, 0x8e, 0xb7, 0x3a, 0x09,
        0x83, 0x9e, 0x51, 0xc5, 0x91, 0xa6, 0x4f, 0xb2,
        0xfd, 0xe5, 0x18, 0x48, 0xec, 0xcd, 0x9a, 0xca,
        0xa6, 0x28, 0x87, 0x52, 0x14, 0xa3, 0x0c, 0xb6,
    ];
    if sess_a.as_bytes() != &HYBRID_SESSION_EXPECTED {
        return Err("KAT_HYBRID_SESSION_KEY_MISMATCH");
    }

    Ok(())
}

// =============================================================================
// FFDH (P2048-Q224) — NSR <vendor>_kex_I_0/DH_(P2048)(Q224)_KAT.req 첫 record
// (P, Q, G, rB, KTA1) → derive_public(rB) + derive_shared(rB, KTA1).
// 도출한 KTB1, KAB 를 하드코딩된 기대값과 **byte-exact 비교**한다.
// (NSR `.sam` 의 KTB1, KAB 는 ?로 미공개 — 기대값은 Python `pow(g,x,p)` 로 교차검증한 값.)
// =============================================================================

fn dh_kat() -> Result<(), &'static str> {
    // NSR DH_(P2048)(Q224)_KAT.req 첫 record (KCAVP 요청 record 에 실린 값 —
    // 검증 완료를 뜻하지 않는다. DH KAT 채점은 PASS 예상일 뿐 회신 미확인).
    // 내장 상수이므로 p 소수성 재증명(≈180 ms)은 생략 — 근거는 from_trusted_constants 주석.
    // 전체 검증 통과는 단위 시험 `dh_kat_constants_pass_full_validation` 이 고정.
    let params = DhParams::from_trusted_constants(&P2048_Q224_P, &P2048_Q224_Q, &P2048_Q224_G)
        .map_err(|_| "KAT_DH_PARAMS_REJECT")?;
    let sk = DhPrivateKey::from_be_bytes(&P2048_Q224_RB, 224)
        .map_err(|_| "KAT_DH_PRIV_DECODE")?;
    let our_pub = params.derive_public(&sk)
        .map_err(|_| "KAT_DH_DERIVE_PUBLIC")?;
    // 진짜 KAT — 검증된 구현 출력(Python pow(g,x,p) byte-exact 교차검증값)과 byte-exact 비교.
    if our_pub.as_be_bytes() != &P2048_Q224_EXPECTED_KTB1[..] {
        return Err("KAT_DH_KTB1_MISMATCH");
    }
    let peer = DhPublicKey::from_be_bytes(&P2048_Q224_KTA1, 2048)
        .map_err(|_| "KAT_DH_PEER_DECODE")?;
    let z = params.derive_shared(&sk, &peer)
        .map_err(|_| "KAT_DH_DERIVE_SHARED")?;
    if z.as_be_bytes() != &P2048_Q224_EXPECTED_KAB[..] {
        return Err("KAT_DH_KAB_MISMATCH");
    }
    Ok(())
}

// dh_kat 기대값 — 본 검증된 구현이 NSR KAT 첫 record 로 산출한 KTB1/KAB.
// (NSR .sam 은 ?로 미공개이므로, Python `pow(g,x,p)` byte-exact 교차검증된 우리 출력을 lock-in.)
const P2048_Q224_EXPECTED_KTB1_HEX: &str = "880EAD6BB1335EB10A91813F8CB9683E4F5823DEC77FAA78315B65842B087B521C4790F8BA30003E371C582FCE558E17B99CE3EC8E50DB1A96F6ED5A120D641FB4FA4372349DC6A44959E22948C5E96182D25552E61D4150487F1599C460881314971CE6E3FBB3BC639135F076CD7012839191849F5040E0AFADA50FEC696D20FA85D1FDA04E6E963D7B45B3ECCA25F55D7C348237FAC5DD928FB53A308DBDB9EC3EC00D328EDA1C96E0B7E674754E30E6668FF28D260C7332F5FBBA69229375D247281441ED86D9D9973B74A7433732AF37268B3CD04358B2D2CA058F3E818DE96A4DE166D2D78432CBB4BFB35420D205312AAF1CA05F1FEEF8B1CC68AF2302";
const P2048_Q224_EXPECTED_KTB1: [u8; 256] = hex_arr(P2048_Q224_EXPECTED_KTB1_HEX);
const P2048_Q224_EXPECTED_KAB_HEX: &str = "A238B3824195B0AFB22F22CA9670ECAA2E5A9BBDE3A9189A6DB9D759ECD9439624524993B8B928AAEFAB2C93F17228DEF08B24B0219B7C279A42523287C91627B4207D5EF166C4CFA78CF8145AADC01D4324614CE405D087F2935FEBF17F3966F64A74015B909D73EDA0B7EC0C37EFA7E13670C24410B29C4A02756D1E5733ACBEBA6BB30A3CF585B0CED40DDC7FED2B48591DD4F223A707C51E5EC40B0CA60088CCA34991DF2C2CEE210C2AB04850FC204F38623744875EA43E1EE2331068F1B6875F48EB794CA66FB40980B9CC0CC814E9B0BBA969AF27518878DB6F3887405E0BFF6C4C2B2F1E8C0FAD4AC746CFD289152B5193FEE775A61300C91DAAFD87";
const P2048_Q224_EXPECTED_KAB: [u8; 256] = hex_arr(P2048_Q224_EXPECTED_KAB_HEX);

// NSR DH_(P2048)(Q224)_KAT.req 첫 record — `power_on()` 진입 시 매번 재실행.
// 비밀키 (rB) 를 KAT 에 두는 것은 KCMVP 외부 노출이 아님 — bin 내부 const, OS 메모리 외 노출 없음.
const P2048_Q224_P_HEX: &str = "D7C7A46FFA38EBCCDAF540540F0C4A95F3D5F867990724C403C90C8D38C84B7FC39C7CECF1E94F1DDA813B119072ED58AB132ABE5D30A828861AE733C8D9D936E0078200BF1DD7D9D391AC7A74BF5B900688D326BA78BDC9B488440F942F39F6B1D6BEDFA70E5681E3EF555970932DE95004016AF533385B4D23598E7ECDAC624A6F53DA751AD69B06D990BCA06DF909E4EE915F2B54D5823D0A07AB7D8AC0A9AD1B49648925A242820C030F37A1D5F7603D0D94C34F5D901A5586DFCF576F69E442B4C22829DC5FFA85E7B39193D9981C974485C613C6D0DCF826700ED9D9CBCD96553C699E6ACCBD95D8E6DB02D7A616C276FB8FE6F642505F23173C204BB7";
const P2048_Q224_P: [u8; 256] = hex_arr(P2048_Q224_P_HEX);
const P2048_Q224_Q_HEX: &str = "D6258E460522542E1CEDAF87114D64DBFAB12211601D776402D597D1";
const P2048_Q224_Q: [u8; 28] = hex_arr(P2048_Q224_Q_HEX);
const P2048_Q224_G_HEX: &str = "29CD7BF7D86609B0A7D88CDEC859329FD10B233205E88A9F7715FFBCFAEC6A8C03EAE9535CD1AB28A7F5334CE5428224D323BEE6CE28C2DBDEC0524301E21A70F1DB09A2ADFCFD950C5B773EE2E1A8CB4EEB7D7F2C1493F8D22A6A161018F5CD85DFC81971B2B2A059FB09493AEAF94B80E3565A216F0859737ED57C297350AD3EB4549C76F8C5055A3D11C48E733FD588E58605D3468A65F7EDE91FD39CF3DC4048B6835F6E8FBB2A6060A924340F6D3B8573FEBA3DC178ED655AF32B362131AAA9F55000914FE9C5BBEA2A8FF613139024B8B83571967472F75C944144425CB533F9162138F7466A4A80F30D1E9A95D27F0322AA0F69EE06AF388A90F51505";
const P2048_Q224_G: [u8; 256] = hex_arr(P2048_Q224_G_HEX);
const P2048_Q224_RB_HEX: &str = "730B0AB3E9C6A362C51DF46C569E9CAF013AE3A08C6FCF3A090D70BC";
const P2048_Q224_RB: [u8; 28] = hex_arr(P2048_Q224_RB_HEX);
const P2048_Q224_KTA1_HEX: &str = "2AADBE3FC16B779C27A3F2D95EEB45080853392FFDBC2D1188CA26D52E01F3B3D8863E62CF2B5FBDA73BED671915078B9BF7599C12D11B3AB16A6E078EFF308EF632ABD578DD5B1DAF9CCB12DEB1E6BD61660C5375CF7B45010B12EC05BF3F77E074A43BA2F31319E6A9BDCBEA1FCBF0BF7484525BF25DCD26ED10921033B7B05A172DE5A732AC50228F569708CC55E867FEBA3D556941964523583203F86CAA4D84FD4183F9081E7B1DF808CA29982D0C7A3D50D02E507CA6EC846ED728D63FF2A49503D8FE1F7B26152BC5D25D78B4F5B2A9BF08AAABA5D8C9713A31781431218AF31C83C186BC74B81F10484DC8E0E1DA9647B2D827AA10F43F601A75BC50";
const P2048_Q224_KTA1: [u8; 256] = hex_arr(P2048_Q224_KTA1_HEX);

/// hex KAT 상수의 **컴파일-시점** 디코더. 길이가 `2 * N` 이 아니거나 hex 가 아닌 문자가
/// 있으면 const 평가 중 panic → **빌드 오류**. (예전 런타임 디코더는 비-hex 문자를 0xff 로,
/// 홀수 꼬리 nibble 을 버림으로 조용히 처리해, 상수 오타가 기동 시 `*_MISMATCH` →
/// ErrorCritical 로만 드러났다.)
///
/// ⚠️ 반드시 `const` 항목의 초기화식에서만 호출할 것 — 함수 본문에서 `let` 으로 부르면
/// 같은 panic 이 `power_on()` 런타임 panic 이 된다 (프로젝트 규칙 위반).
/// 입력은 전부 공개 시험 벡터이며 인덱스도 공개값이다 (비밀 의존 조회 없음).
const fn hex_arr<const N: usize>(s: &str) -> [u8; N] {
    let b = s.as_bytes();
    assert!(b.len() == 2 * N, "KAT hex 상수 길이 불일치");
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = (hex_nibble(b[2 * i]) << 4) | hex_nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}
const fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("KAT hex 상수에 hex 가 아닌 문자"),
    }
}

// =============================================================================
// DRBG — 결정적 instantiate + generate, 하드코딩된 입력 → 하드코딩된 출력
// (CTR_DRBG AES-256, no-DF, NIST CAVS-style 입력 형식)
// =============================================================================

fn drbg_kat() -> Result<(), &'static str> {
    // no-DF 모드: entropy_input 길이 = seedlen = KEYLEN(32) + BLOCKLEN(16) = 48 byte.
    // 하드코딩 entropy → instantiate → generate 두 번 (NIST CAVS 패턴)
    // → 두번째 출력이 EXPECTED 와 byte-exact 일치 (KCAVP DRBG no-DF, no-PR 카테고리).
    const ENTROPY: [u8; 48] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    ];
    // EXPECTED 는 동일 entropy 로 첫 build 시 확보 후 잠금 (회귀 방지).
    // 값 자체의 권위는 NSR PASS 한 generic CTR_DRBG 코어 (44/44 카테고리).
    const EXPECTED: [u8; 64] = [
        0x04, 0x56, 0x2a, 0xd3, 0x5e, 0x8e, 0xca, 0xfa,
        0xaf, 0xda, 0x16, 0x98, 0x1c, 0xda, 0xa1, 0x47,
        0x60, 0x6b, 0xee, 0xa6, 0x28, 0x01, 0x34, 0x2a,
        0xf1, 0x3c, 0x8b, 0x55, 0x35, 0xf7, 0x2f, 0x94,
        0x95, 0xb7, 0x43, 0x17, 0xc7, 0x62, 0xf0, 0xad,
        0xab, 0x7a, 0xbe, 0x71, 0x07, 0x97, 0x61, 0x21,
        0x76, 0xb6, 0x1b, 0x0e, 0x20, 0x83, 0x98, 0x11,
        0x3c, 0xf9, 0xc1, 0x70, 0x15, 0x7b, 0xc7, 0x5f,
    ];

    let mut drbg: Drbg<AesKey256> = Drbg::new_zeroed();
    drbg.instantiate_with_entropy(&ENTROPY, &[], &[], false)
        .map_err(|_| "KAT_DRBG_INSTANTIATE_FAIL")?;

    // 첫 generate 결과는 버림 (NIST CAVS 패턴 — 두 번째 출력만 비교).
    let mut throwaway = [0u8; 64];
    drbg.generate(&mut throwaway, &[]).map_err(|_| "KAT_DRBG_GEN1_FAIL")?;

    let mut out = [0u8; 64];
    drbg.generate(&mut out, &[]).map_err(|_| "KAT_DRBG_GEN2_FAIL")?;

    if out != EXPECTED { return Err("KAT_DRBG_OUTPUT_MISMATCH"); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 각 KAT 함수 단독 호출 — 하나라도 실패하면 알고리즘 단위로 회귀 식별 가능.
    #[test] fn kat_aes()    { aes_kat().unwrap(); }
    #[test] fn kat_lea()    { lea_kat().unwrap(); }
    #[test] fn kat_aria()   { aria_kat().unwrap(); }
    #[test] fn kat_seed()   { seed_kat().unwrap(); }
    #[test] fn kat_hight()  { hight_kat().unwrap(); }
    #[test] fn kat_sha2()   { sha2_kat().unwrap(); }
    #[test] fn kat_hmac()   { hmac_kat().unwrap(); }
    #[test] fn kat_kbkdf()  { kbkdf_kat().unwrap(); }
    #[test] fn kat_ecdsa()  { ecdsa_kat().unwrap(); }
    #[test] fn kat_ecdh()   { ecdh_kat().unwrap(); }
    #[test] fn kat_ecdh_p224() { ecdh_p224_kat().unwrap(); }
    #[test] fn kat_ml_kem() { ml_kem_kat().unwrap(); }
    #[test] fn kat_ml_kem_nist_acvp() { ml_kem_nist_acvp_kat().unwrap(); }
    #[test] fn kat_hybrid_kex() { hybrid_kex_kat().unwrap(); }
    #[test] fn kat_drbg()   { drbg_kat().unwrap(); }
    #[test] fn kat_drbg_df() { drbg_df_kat().unwrap(); }
    #[test] fn kat_gcm()    { gcm_kat().unwrap(); }
    #[test] fn kat_dh()     { dh_kat().unwrap(); }

    /// `dh_kat` 는 기동 시간 때문에 p 의 소수성 재증명을 생략한다
    /// (`DhParams::from_trusted_constants`). 그 생략이 안전하려면 내장 상수가 **전체 검증**을
    /// 통과해야 한다 — 이 시험이 그 전제를 `cargo test` 단계에서 고정한다.
    #[test]
    fn dh_kat_constants_pass_full_validation() {
        assert!(DhParams::from_components(&P2048_Q224_P, &P2048_Q224_Q, &P2048_Q224_G).is_ok());
    }

    /// ST-01: reseed KAT 가 실제로 reseed 경로를 검사하는지 — 올바른 entropy 는 통과,
    /// entropy 1 byte 가 달라지면 (= reseed 결과가 달라지면) MISMATCH 로 잡혀야 한다.
    #[test]
    fn kat_drbg_reseed_fault_is_detected() {
        assert_eq!(drbg_df_reseed_check(&DRBG_DF_RESEED_ENTROPY), Ok(()));
        let mut bad = DRBG_DF_RESEED_ENTROPY;
        bad[17] ^= 0x01;
        assert_eq!(drbg_df_reseed_check(&bad), Err("KAT_DRBG_DF_AES_RESEED_MISMATCH"));
    }

    /// ST-05: KBKDF 다중 블록(카운터 루프 + 마지막 블록 절단) 검사가 기대값에 민감한지.
    #[test]
    fn kat_kbkdf_multiblock_check() {
        assert_eq!(kbkdf_check(&KBKDF_EXPECTED_80, "X"), Ok(()));
        let mut bad = KBKDF_EXPECTED_80;
        bad[79] ^= 0x01; // 세 번째 PRF 블록의 절단 구간
        assert_eq!(kbkdf_check(&bad, "X"), Err("X"));
    }

    /// ST-05: HMAC 긴 키(> 블록 길이 → 키 선해시) 검사가 두 해시 각각의 기대값에 민감한지.
    #[test]
    fn kat_hmac_longkey_check() {
        assert_eq!(hmac_longkey_check(&HMAC256_TC6, &HMAC512_TC6), Ok(()));
        let mut bad256 = HMAC256_TC6;
        bad256[0] ^= 0x01;
        assert_eq!(hmac_longkey_check(&bad256, &HMAC512_TC6), Err("KAT_HMAC256_LONGKEY_FAIL"));
        let mut bad512 = HMAC512_TC6;
        bad512[63] ^= 0x80;
        assert_eq!(hmac_longkey_check(&HMAC256_TC6, &bad512), Err("KAT_HMAC512_LONGKEY_FAIL"));
    }

    /// ST-06: GCM 3단계 검사(암호화 비교 → 복호 비교 → 변조 태그 거부)가 결함 있는
    /// 복호기를 각각의 에러 코드로 잡아내는지 — 가짜 enc/dec 클로저로 확인.
    #[test]
    fn gcm_triple_check_detects_faulty_decryptor() {
        const PT: &[u8] = b"plaintext";
        const CT: &[u8] = b"cipher-xx";
        const TAG: [u8; 16] = [0x5a; 16];
        const ERRS: GcmKatErrs = GcmKatErrs {
            enc_fail: "E_ENC",
            mismatch: "E_MISMATCH",
            dec_fail: "E_DEC",
            dec_mismatch: "E_DEC_MISMATCH",
            forgery: "E_FORGERY",
        };
        let enc = || Ok((CT.to_vec(), TAG));
        // 정상 복호기: 올바른 태그만 수용.
        let good = |tag: &[u8; 16]| if tag == &TAG { Ok(PT.to_vec()) } else { Err("TAG") };
        assert_eq!(gcm_triple_check(enc, good, PT, CT, &TAG, &ERRS), Ok(()));
        // 어떤 태그든 수용하는 복호기 → 위조 수용.
        let accept_all = |_: &[u8; 16]| Ok(PT.to_vec());
        assert_eq!(gcm_triple_check(enc, accept_all, PT, CT, &TAG, &ERRS), Err("E_FORGERY"));
        // 틀린 평문을 돌려주는 복호기.
        let wrong_pt = |_: &[u8; 16]| Ok(b"plaintexu".to_vec());
        assert_eq!(gcm_triple_check(enc, wrong_pt, PT, CT, &TAG, &ERRS), Err("E_DEC_MISMATCH"));
        // 항상 거부하는 복호기 / 틀린 암호문·태그를 내는 암호기 / 실패하는 암호기.
        let reject_all = |_: &[u8; 16]| Err("TAG");
        assert_eq!(gcm_triple_check(enc, reject_all, PT, CT, &TAG, &ERRS), Err("E_DEC"));
        let bad_enc = || Ok((CT.to_vec(), [0u8; 16]));
        assert_eq!(gcm_triple_check(bad_enc, good, PT, CT, &TAG, &ERRS), Err("E_MISMATCH"));
        let fail_enc = || Err("X");
        assert_eq!(gcm_triple_check(fail_enc, good, PT, CT, &TAG, &ERRS), Err("E_ENC"));
    }

    /// ST-07: hex KAT 상수의 길이 고정 — typed 상수의 배열 길이가 표준이 정한 크기와 같은지.
    /// (문자 집합·길이 불일치는 `hex_arr` 가 컴파일 오류로 만든다.)
    #[test]
    fn kat_hex_constants_have_expected_lengths() {
        assert_eq!(MLKEM768_EXPECTED_SS.len(), 32);
        assert_eq!(NIST_MLKEM768_KG_SEED.len(), 64);
        assert_eq!(NIST_MLKEM768_KG_EK.len(), 1184);
        assert_eq!(NIST_MLKEM768_EN_EK.len(), 1184);
        assert_eq!(NIST_MLKEM768_EN_M.len(), 32);
        assert_eq!(NIST_MLKEM768_EN_C.len(), 1088);
        assert_eq!(NIST_MLKEM768_EN_K.len(), 32);
        assert_eq!(P2048_Q224_EXPECTED_KTB1.len(), 256);
        assert_eq!(P2048_Q224_EXPECTED_KAB.len(), 256);
        assert_eq!(P2048_Q224_P.len(), 256);
        assert_eq!(P2048_Q224_Q.len(), 28);
        assert_eq!(P2048_Q224_G.len(), 256);
        assert_eq!(P2048_Q224_RB.len(), 28);
        assert_eq!(P2048_Q224_KTA1.len(), 256);
    }

    /// ST-07: 컴파일-시점 디코더의 대소문자·자리 처리.
    #[test]
    fn hex_arr_decodes_mixed_case() {
        const V: [u8; 2] = hex_arr("0aF1");
        assert_eq!(V, [0x0a, 0xf1]);
    }

    fn post_kat_index(name: &str) -> usize {
        POST_KATS.iter().position(|(n, _)| *n == name).expect("표에 없는 KAT 이름")
    }

    /// ST-09: 실행 표는 18개 KAT 를 정확히 한 번씩 담는다 (누락·중복 금지).
    #[test]
    fn post_kat_table_is_complete_and_unique() {
        assert_eq!(POST_KATS.len(), 18);
        for (i, (name, kat)) in POST_KATS.iter().enumerate() {
            for (other_name, other_kat) in &POST_KATS[i + 1..] {
                assert_ne!(name, other_name, "이름 중복");
                assert!(!std::ptr::fn_addr_eq(*kat, *other_kat), "함수 중복: {name} / {other_name}");
            }
        }
        // 이름 ↔ 함수 대응: 표의 모든 이름이 예상 집합과 일치.
        let mut names: Vec<&str> = POST_KATS.iter().map(|(n, _)| *n).collect();
        names.sort_unstable();
        assert_eq!(names, [
            "aes", "aria", "dh", "drbg", "drbg_df", "ecdh", "ecdh_p224", "ecdsa", "gcm",
            "hight", "hmac", "hybrid_kex", "kbkdf", "lea", "ml_kem", "ml_kem_nist_acvp",
            "seed", "sha2",
        ]);
    }

    /// ST-09: 기본 요소 KAT 가 그것을 쓰는 합성 KAT 보다 먼저 실행된다.
    #[test]
    fn post_kat_primitives_precede_composites() {
        for prim in ["drbg", "drbg_df", "kbkdf", "ecdh", "ml_kem", "ml_kem_nist_acvp", "hmac", "sha2"] {
            assert!(post_kat_index(prim) < post_kat_index("hybrid_kex"), "{prim} → hybrid_kex");
        }
        for cipher in ["aes", "aria", "seed"] {
            assert!(post_kat_index(cipher) < post_kat_index("gcm"), "{cipher} → gcm");
            assert!(post_kat_index(cipher) < post_kat_index("drbg_df"), "{cipher} → drbg_df");
        }
        assert!(post_kat_index("sha2") < post_kat_index("hmac"));
        assert!(post_kat_index("hmac") < post_kat_index("kbkdf"));
        assert!(post_kat_index("hmac") < post_kat_index("ecdsa"));
    }

    /// 전체 일괄 — power_on() 이 호출하는 진입점.
    #[test]
    fn run_post_kats_passes() {
        run_post_kats().expect("모든 KAT PASS");
    }
}
