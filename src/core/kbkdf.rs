//! [Cryptographic Boundary] KBKDF (SP 800-108 Rev.1 Counter Mode, HMAC-SHA-256)
//!
//! Key-Based KDF — 기존 키(KI)로부터 새 키 재료를 유도. PRF 로는 HMAC-SHA-256.
//! 하이브리드 키 설정(우선순위 9)의 Z_classic || Z_pqc 결합용 필수 프리미티브.
//!
//! Counter Mode (§4.1, BeforeFixed location):
//!     K(i) = PRF(KI, [i]_32 || Label || 0x00 || Context || [L]_32)
//!     결과 = (K(1) || K(2) || … || K(n)) 를 L 비트로 trim
//! 여기서
//!     - `[i]_32`  : 4-byte big-endian counter, i = 1..n
//!     - `0x00`    : SP 800-108r1 §5.1 Figure 1 separator (Label ↔ Context 분리)
//!     - `[L]_32`  : 4-byte big-endian **비트** 단위 출력 길이
//!
//! KCMVP 정책:
//!     - KI ≥ 128 bit (16 byte)
//!     - 출력 ≥ 128 bit (16 byte) 권장 — 하한은 1 byte 허용 (truncation)
//!     - Label, Context 는 도메인 분리용. 빈 값도 허용하지만, KCMVP 심사 관점에서는
//!       비어 있지 않은 Label/Context 사용을 권장.
//!
//! 주의: `[L]` 은 **비트** 단위 (SP 800-108r1 §5.1 Figure 1). 바이트로 인코딩하면 벡터 불일치.

use zeroize::Zeroize;

use crate::core::mac::HmacSha256;

const PRF_OUTPUT_BYTES: usize = 32; // HMAC-SHA-256

/// KBKDF KI 최소 길이 (128 bit).
pub const KBKDF_MIN_KEY_BYTES: usize = 16;
/// 실용적 출력 상한 (KCMVP 맥락에서 이보다 큰 키 유도 요청은 오남용 신호).
pub const KBKDF_MAX_OUTPUT_BYTES: usize = 8192;

// 컴파일 타임 불변식 — 아래 함수의 `as u32` 캐스트와 PRF 초기화가 이 두 조건에 의존한다.
// 상수를 바꿔 조건이 깨지면 빌드가 실패한다 (런타임 도달 불가 검사를 대체).
//  1) 출력 비트 길이 L = out.len()*8 과 블록 카운터 i ≤ ceil(out.len()/32) 가 u32 에 들어간다.
const _: () = assert!(KBKDF_MAX_OUTPUT_BYTES <= (u32::MAX as usize) / 8);
//  2) KBKDF 의 KI 하한이 HMAC 의 키 하한 이상이다 → PRF 키 설정은 길이로 실패하지 않는다.
const _: () = assert!(KBKDF_MIN_KEY_BYTES >= crate::core::mac::KCMVP_MIN_KEY_BYTES);

/// Counter Mode KBKDF (HMAC-SHA-256 PRF).
///
/// `out` 의 길이 = 원하는 출력 바이트 수 (1..=`KBKDF_MAX_OUTPUT_BYTES`).
/// 함수 반환 시 `out` 에 유도된 키 재료가 채워져 있음.
///
/// 에러:
/// - `KBKDF_KEY_TOO_SHORT`       : KI < 16 byte
/// - `KBKDF_EMPTY_OUTPUT`        : out.is_empty()
/// - `KBKDF_OUTPUT_TOO_LARGE`    : out.len() > 8192
/// - `KBKDF_LABEL_CONTAINS_NUL`  : Label 에 0x00 포함 (인코딩 모호성 방지)
/// - `KBKDF_PRF_INIT_FAILED`     : 방어적 분기 — KI ≥ 16 byte ≥ HMAC 하한(14 byte)이
///   컴파일 타임에 보장되므로 발생하지 않아야 한다 (패닉 대신 에러로 유지)
pub fn kbkdf_counter_hmac_sha256(
    ki: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), &'static str> {
    if ki.len() < KBKDF_MIN_KEY_BYTES {
        return Err("KBKDF_KEY_TOO_SHORT");
    }
    // F2: 고정입력 `[i] ‖ Label ‖ 0x00 ‖ Context ‖ [L]` 은 Label 이 0x00 을 포함하면
    // (Label,Context) 경계가 모호해져 서로 다른 쌍이 동일 입력·동일 키로 충돌한다
    // (예: Label="A\0B",Ctx="C" vs Label="A",Ctx="B\0C"). SP 800-108r1 은 각 필드의 길이·순서를
    // 모호하지 않게 정의하라고만 요구한다 — Label 의 0x00 금지는 그 요구를 충족하려는 모듈 정책
    // (표준 문구가 아님) 으로, 인코딩 단사성(injectivity)을 보장한다. Context 는 마지막 가변
    // 필드(뒤에 고정폭 [L] 만)이므로 0x00 을 포함해도 모호성 없음.
    if label.contains(&0x00) {
        return Err("KBKDF_LABEL_CONTAINS_NUL");
    }
    if out.is_empty() {
        return Err("KBKDF_EMPTY_OUTPUT");
    }
    if out.len() > KBKDF_MAX_OUTPUT_BYTES {
        return Err("KBKDF_OUTPUT_TOO_LARGE");
    }

    // L = 출력 비트 길이. 위에서 out.len() ≤ KBKDF_MAX_OUTPUT_BYTES 를 확인했고, 그 상한이
    // u32::MAX/8 이하임은 상수 옆 const assert 가 보장 → 곱셈·캐스트 모두 손실 없음.
    let l_bits = (out.len() * 8) as u32;
    let l_bytes_be = l_bits.to_be_bytes();

    // n = ceil(L / PRF_output_bits) = ceil(out.len() / 32) ≤ out.len() → 카운터도 u32 범위.
    let n = out.len().div_ceil(PRF_OUTPUT_BYTES);

    // PRF 컨텍스트 하나를 이 프레임에 두고 블록마다 제자리에서 키 설정·종료한다.
    // (`HmacSha256::new(ki)?` + `prf.finalize()` 는 KI^opad 를 담은 컨텍스트를 두 번
    //  by-value 로 옮겨, 소거되지 않는 사본을 이 프레임에 남겼다.)
    let mut prf = HmacSha256::blank();
    for i in 1..=n {
        let counter_be = (i as u32).to_be_bytes();

        prf.init_in_place(ki)
            .map_err(|_| "KBKDF_PRF_INIT_FAILED")?;
        prf.update(&counter_be);
        prf.update(label);
        prf.update(&[0x00]);
        prf.update(context);
        prf.update(&l_bytes_be);
        // 제자리 종료 — 반환 전에 KI^opad 패드와 inner 상태가 소거된다.
        let mut block = prf.finalize_in_place();

        // 블록 i 출력 범위: [(i-1)*32, min(i*32, out.len()))
        let start = (i - 1) * PRF_OUTPUT_BYTES;
        let end = (start + PRF_OUTPUT_BYTES).min(out.len());
        out[start..end].copy_from_slice(&block[..end - start]);

        // 중간 PRF 블록은 민감 — 즉시 제로화.
        block.zeroize();
    }

    Ok(())
}

/// 편의 함수: 32-byte 출력 (AES-256 또는 HMAC-SHA-256 키 유도에 적합) 을 호출자 버퍼에
/// 제자리로 쓴다. 유도 키를 값으로 반환하면 (`Ok([u8; 32])`) 이 프레임의 사본이 소거되지
/// 않고 남으므로, 목적지는 호출자가 소유한 (ZeroizeOnDrop) 저장소여야 한다.
/// 실패 시 `out` 은 0 으로 채워진다.
pub fn kbkdf_derive_key_256_into(
    ki: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8; 32],
) -> Result<(), &'static str> {
    let r = kbkdf_counter_hmac_sha256(ki, label, context, out);
    if r.is_err() {
        out.zeroize();
    }
    r
}

/// 시험 전용 by-value 형태 — 운영 코드는 `kbkdf_derive_key_256_into` 를 쓴다.
#[cfg(test)]
pub(crate) fn kbkdf_derive_key_256(
    ki: &[u8],
    label: &[u8],
    context: &[u8],
) -> Result<[u8; 32], &'static str> {
    let mut out = [0u8; 32];
    kbkdf_derive_key_256_into(ki, label, context, &mut out)?;
    Ok(out)
}

/// SP 800-56C Rev.2 §5 2단계 키 유도의 기본 salt — HMAC 의 경우 해시 입력 블록 길이
/// (SHA-256: 512 bit = 64 byte) 의 전부 0 인 바이트열 (§5.1). 공개 상수이며 비밀이 아니다.
const TWO_STEP_DEFAULT_SALT: [u8; 64] = [0u8; 64];
// salt 는 추출 단계의 HMAC 키 — 길이가 HMAC 키 하한 이상이라 키 설정이 길이로 실패하지 않는다.
const _: () = assert!(TWO_STEP_DEFAULT_SALT.len() >= crate::core::mac::KCMVP_MIN_KEY_BYTES);

/// 키 합의 공유 비밀 Z → 키 재료. SP 800-56C Rev.2 §5 2단계 (extract-then-expand).
/// 두 단계 모두 §5.1 이 규정한다 (§5.2 는 MAC 선택·보안강도 표 4·5, §5.3 은 다중 확장 조건):
///
///   1. 추출:  K_DK = HMAC-SHA-256(salt = 0x00×64, Z)   — salt 가 HMAC 키, Z 가 메시지
///   2. 확장:  out  = KBKDF-CTR-HMAC-SHA-256(KI = K_DK, Label, Context, L)   — 추출과 같은 해시
///
/// 조항 대조는 2026-12 검색 발췌 기준 — 원문 PDF 전체 대조는 미실시.
///
/// Z 는 균일한 키가 아니므로 PRF 키로 직접 쓰지 않는다. K_DK 는 이 프레임에만 있고
/// 성공·실패 모든 경로에서 소거된다 (경계 밖으로 나가지 않음). 실패 시 `out` 은 0.
/// 에러 문구는 `kbkdf_counter_hmac_sha256` 과 같다.
#[inline(never)]
pub(crate) fn two_step_kdf_hmac_sha256(
    z: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), &'static str> {
    // 추출 — 컨텍스트를 제자리에서 키 설정·종료 (종료 시 패드·inner 상태 소거).
    let mut prf = HmacSha256::blank();
    if prf.init_in_place(&TWO_STEP_DEFAULT_SALT).is_err() {
        out.zeroize();
        return Err("KBKDF_PRF_INIT_FAILED");
    }
    prf.update(z);
    let mut k_dk = prf.finalize_in_place();

    // 확장 — K_DK 는 이 한 번의 확장에만 쓰고 바로 소거.
    let r = kbkdf_counter_hmac_sha256(&k_dk, label, context, out);
    k_dk.zeroize();
    if r.is_err() {
        out.zeroize();
    }
    r
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::mac::hmac_sha256;

    // -------------------------------------------------------------------------
    // Python cryptography.KBKDFHMAC 교차검증 벡터
    // (BeforeFixed / Counter / SHA-256 / rlen=4 / llen=4, label||0x00||context||[L]_32)
    //
    // 생성 스크립트:
    //   from cryptography.hazmat.primitives.kdf.kbkdf import *
    //   kdf = KBKDFHMAC(..., location=CounterLocation.BeforeFixed, ...)
    // 해당 설정은 SP 800-108r1 §4.1 + §5.1 Figure 1 표준 인코딩과 동일.
    // -------------------------------------------------------------------------

    /// V1: 32 byte 출력 (단일 PRF 블록).
    #[test]
    fn kbkdf_v1_single_block_32bytes() {
        let ki = hexb("3edc6b5b8f7aadbd713732b482b8f979286e1e3a8bab66a2b9f0c2f0b6b84c4f");
        let label = b"kcmvp-test-v1";
        let context = b"domain=alpha";
        let expected =
            hex32("930e9ec50f5039ff20f347030f205779cb12b24f99d279550cf0939627727bc0");

        let mut out = [0u8; 32];
        kbkdf_counter_hmac_sha256(&ki, label, context, &mut out).unwrap();
        assert_eq!(out, expected);
    }

    /// V2: 64 byte 출력 (2 PRF 블록).
    #[test]
    fn kbkdf_v2_two_blocks_64bytes() {
        let ki = hexb("a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00");
        let label = b"hybrid-kex";
        let context = b"session-001";
        let expected = hexv(
            "2750cfc7cd84f544c84efc9bc71391a91ab4dfb97e33dd32c3b3660b7811afcc\
             46f14091d194d9c9488c156feb81c7ae1f71511410bc02210eeb40f104cae682",
        );

        let mut out = [0u8; 64];
        kbkdf_counter_hmac_sha256(&ki, label, context, &mut out).unwrap();
        assert_eq!(&out[..], &expected[..]);
    }

    /// V3: 16 byte 출력 (단일 블록 truncation).
    #[test]
    fn kbkdf_v3_truncated_single_block_16bytes() {
        let ki = [0x0bu8; 20];
        let expected = hexv("d2159007839af0410780c2c1a37f0236");

        let mut out = [0u8; 16];
        kbkdf_counter_hmac_sha256(&ki, b"L", b"C", &mut out).unwrap();
        assert_eq!(&out[..], &expected[..]);
    }

    /// V4: 빈 label / context 허용.
    #[test]
    fn kbkdf_v4_empty_label_and_context() {
        let ki = hexb("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
        let expected =
            hex32("56eca02a486858267ed4ebd27d32c2bfdfde050fcf349d9dd6db65c9e736c9c4");

        let mut out = [0u8; 32];
        kbkdf_counter_hmac_sha256(&ki, b"", b"", &mut out).unwrap();
        assert_eq!(out, expected);
    }

    /// V5: 33 byte (경계 — 2 블록, 마지막 1 byte만 사용).
    #[test]
    fn kbkdf_v5_33byte_boundary() {
        let ki = hexb("3edc6b5b8f7aadbd713732b482b8f979286e1e3a8bab66a2b9f0c2f0b6b84c4f");
        let expected = hexv(
            "0f3ca80d5e0d57b2c71204b71ab948767cce90e3e8b21d0b0631eab559f32b0a\
             ca",
        );

        let mut out = [0u8; 33];
        kbkdf_counter_hmac_sha256(&ki, b"kcmvp-test-v5", b"boundary", &mut out).unwrap();
        assert_eq!(&out[..], &expected[..]);
    }

    /// V6: 128 byte (4 PRF 블록).
    #[test]
    fn kbkdf_v6_four_blocks_128bytes() {
        let ki = hexb("a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00");
        let expected = hexv(
            "ec83481e048471a65ca698c8432b2a16682f12438eb64fba2704071d117c1449\
             88413628add40ee57754cac6fd72bf55ff6d4fe6896eb7fa8acbdb1ec029efa7\
             07bee8192ea448c31658ce355d6784e8f4da2579dd934bce17f9159faa1c35e2\
             a5cfe7741bff33a3b82cba2cd3d238ad9a0e51bc27b3dfd9331a8745a54417fe",
        );

        let mut out = [0u8; 128];
        kbkdf_counter_hmac_sha256(&ki, b"long", b"four-blocks", &mut out).unwrap();
        assert_eq!(&out[..], &expected[..]);
    }

    /// V7: 1 byte (첫 블록의 첫 바이트만).
    #[test]
    fn kbkdf_v7_single_byte() {
        let ki = [0x0bu8; 20];
        let expected = [0x5bu8];

        let mut out = [0u8; 1];
        kbkdf_counter_hmac_sha256(&ki, b"tiny", b"one-byte", &mut out).unwrap();
        assert_eq!(out, expected);
    }

    // -------------------------------------------------------------------------
    // 편의 함수 derive_key_256
    // -------------------------------------------------------------------------

    /// 제자리 형태 — V1 벡터와 일치하고, 실패 시 목적지를 0 으로 남긴다.
    #[test]
    fn derive_key_256_into_matches_v1_and_clears_on_error() {
        let ki = hexb("3edc6b5b8f7aadbd713732b482b8f979286e1e3a8bab66a2b9f0c2f0b6b84c4f");
        let expected =
            hex32("930e9ec50f5039ff20f347030f205779cb12b24f99d279550cf0939627727bc0");

        let mut out = [0xEEu8; 32];
        kbkdf_derive_key_256_into(&ki, b"kcmvp-test-v1", b"domain=alpha", &mut out).unwrap();
        assert_eq!(out, expected);

        // 실패 경로 (짧은 KI, NUL 포함 Label) — 이전 내용이 남지 않는다.
        assert_eq!(
            kbkdf_derive_key_256_into(&[0u8; 15], b"L", b"C", &mut out),
            Err("KBKDF_KEY_TOO_SHORT")
        );
        assert_eq!(out, [0u8; 32]);
        out = [0xEEu8; 32];
        assert_eq!(
            kbkdf_derive_key_256_into(&ki, b"A\x00", b"C", &mut out),
            Err("KBKDF_LABEL_CONTAINS_NUL")
        );
        assert_eq!(out, [0u8; 32]);
    }

    #[test]
    fn derive_key_256_matches_32byte_out_buffer() {
        let ki = hexb("3edc6b5b8f7aadbd713732b482b8f979286e1e3a8bab66a2b9f0c2f0b6b84c4f");
        let label = b"kcmvp-test-v1";
        let context = b"domain=alpha";

        let k = kbkdf_derive_key_256(&ki, label, context).unwrap();

        let mut k2 = [0u8; 32];
        kbkdf_counter_hmac_sha256(&ki, label, context, &mut k2).unwrap();
        assert_eq!(k, k2);
    }

    // -------------------------------------------------------------------------
    // PRF 블록 경계 정확성 (n>1 일 때 블록 i 가 정확한 자리에 놓이는가)
    // -------------------------------------------------------------------------

    #[test]
    fn multi_block_output_matches_concatenated_prf_blocks() {
        // 수작업 재현: 3 블록 요청 (96 byte) → 개별 HMAC-SHA-256 로 계산한 3 블록과 일치
        let ki = [0x42u8; 32];
        let label = b"step-test";
        let context = b"xyz";
        let l_bits = (96u32 * 8).to_be_bytes();

        let mut expected = Vec::with_capacity(96);
        for i in 1u32..=3 {
            let mut msg = Vec::new();
            msg.extend_from_slice(&i.to_be_bytes());
            msg.extend_from_slice(label);
            msg.push(0x00);
            msg.extend_from_slice(context);
            msg.extend_from_slice(&l_bits);
            let block = hmac_sha256(&ki, &msg).unwrap();
            expected.extend_from_slice(&block);
        }

        let mut out = [0u8; 96];
        kbkdf_counter_hmac_sha256(&ki, label, context, &mut out).unwrap();
        assert_eq!(&out[..], &expected[..]);
    }

    /// 출력 상한(8192 byte = 65536 bit, 256 블록)에서 [L]_32 = 0x00010000 인코딩과
    /// 카운터 i = 1, 256 블록의 위치를 수작업 PRF 와 대조 — 상한에 묶인 u32 캐스트 고정.
    #[test]
    fn kbkdf_max_output_8192_bytes_matches_manual_prf() {
        let ki = [0x37u8; 32];
        let label = b"max-output";
        let context = b"ctx-8192";

        let mut out = vec![0u8; KBKDF_MAX_OUTPUT_BYTES];
        kbkdf_counter_hmac_sha256(&ki, label, context, &mut out).unwrap();

        let manual = |i: u32| {
            let mut msg = Vec::new();
            msg.extend_from_slice(&i.to_be_bytes());
            msg.extend_from_slice(label);
            msg.push(0x00);
            msg.extend_from_slice(context);
            msg.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]); // L = 65536 bit
            hmac_sha256(&ki, &msg).unwrap()
        };
        assert_eq!(&out[..32], &manual(1)[..], "첫 블록 (i = 1)");
        assert_eq!(&out[KBKDF_MAX_OUTPUT_BYTES - 32..], &manual(256)[..], "마지막 블록 (i = 256)");
        // 중간 블록 하나도 확인 (i = 129 → offset 128*32)
        assert_eq!(&out[128 * 32..129 * 32], &manual(129)[..], "중간 블록 (i = 129)");
    }

    // -------------------------------------------------------------------------
    // 에러 처리
    // -------------------------------------------------------------------------

    #[test]
    fn rejects_short_key() {
        let mut out = [0u8; 32];
        let ki = [0u8; 15]; // 120 bit < 128 bit
        assert!(matches!(
            kbkdf_counter_hmac_sha256(&ki, b"L", b"C", &mut out),
            Err("KBKDF_KEY_TOO_SHORT")
        ));
    }

    #[test]
    fn accepts_minimum_key() {
        let ki = [0u8; 16]; // 128 bit 정확
        let mut out = [0u8; 32];
        assert!(kbkdf_counter_hmac_sha256(&ki, b"L", b"C", &mut out).is_ok());
    }

    #[test]
    fn rejects_empty_output() {
        let ki = [0u8; 16];
        let mut out = [0u8; 0];
        assert!(matches!(
            kbkdf_counter_hmac_sha256(&ki, b"L", b"C", &mut out),
            Err("KBKDF_EMPTY_OUTPUT")
        ));
    }

    #[test]
    fn rejects_output_too_large() {
        let ki = [0u8; 16];
        let mut out = vec![0u8; KBKDF_MAX_OUTPUT_BYTES + 1];
        assert!(matches!(
            kbkdf_counter_hmac_sha256(&ki, b"L", b"C", &mut out),
            Err("KBKDF_OUTPUT_TOO_LARGE")
        ));
    }

    // -------------------------------------------------------------------------
    // 도메인 분리 — label 또는 context 변경 시 출력 달라야
    // -------------------------------------------------------------------------

    #[test]
    fn label_change_yields_different_output() {
        let ki = [0x5au8; 32];
        let k1 = kbkdf_derive_key_256(&ki, b"label-A", b"ctx").unwrap();
        let k2 = kbkdf_derive_key_256(&ki, b"label-B", b"ctx").unwrap();
        assert_ne!(k1, k2);
    }

    #[test]
    fn context_change_yields_different_output() {
        let ki = [0x5au8; 32];
        let k1 = kbkdf_derive_key_256(&ki, b"label", b"ctx-1").unwrap();
        let k2 = kbkdf_derive_key_256(&ki, b"label", b"ctx-2").unwrap();
        assert_ne!(k1, k2);
    }

    /// Separator 0x00 이 실제로 삽입됨을 검증 — label 끝과 context 시작이 섞여 같은
    /// PRF 입력이 되는 edge case 구별 (예: label="AB"+ctx="C" 와 label="A"+ctx="BC"
    /// 가 separator 덕분에 달라야).
    #[test]
    fn separator_byte_prevents_boundary_collision() {
        let ki = [0x11u8; 32];
        let k1 = kbkdf_derive_key_256(&ki, b"AB", b"C").unwrap();
        let k2 = kbkdf_derive_key_256(&ki, b"A", b"BC").unwrap();
        assert_ne!(k1, k2, "0x00 separator 로 label/context 경계 구분 되어야");
    }

    /// F2: Label 이 0x00 을 포함하면 (Label,Context) 경계가 모호해져 충돌 —
    /// 이런 Label 은 거부되어야 한다. (Label="AA\0", Ctx="BB") 와
    /// (Label="AA", Ctx="\0BB") 는 과거 동일 키를 냈다.
    #[test]
    fn label_with_nul_byte_is_rejected() {
        let ki = [0x42u8; 32];
        let mut out = [0u8; 32];
        assert_eq!(
            kbkdf_counter_hmac_sha256(&ki, b"AA\x00", b"BB", &mut out),
            Err("KBKDF_LABEL_CONTAINS_NUL"),
            "0x00 포함 Label 은 거부되어야 함"
        );
        // Context 의 0x00 은 허용 (마지막 가변 필드라 모호성 없음).
        assert!(
            kbkdf_counter_hmac_sha256(&ki, b"AA", b"\x00BB", &mut out).is_ok(),
            "Context 의 0x00 은 허용"
        );
    }

    // -------------------------------------------------------------------------
    // hex helpers
    // -------------------------------------------------------------------------

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        decode_hex(s, &mut out);
        out
    }

    fn hexb(s: &str) -> [u8; 32] {
        hex32(s)
    }

    fn hexv(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(clean.len() % 2 == 0);
        let mut out = vec![0u8; clean.len() / 2];
        decode_hex(&clean, &mut out);
        out
    }

    fn decode_hex(s: &str, out: &mut [u8]) {
        let bytes = s.as_bytes();
        assert_eq!(bytes.len(), out.len() * 2, "hex length mismatch");
        for (i, b) in out.iter_mut().enumerate() {
            *b = (nibble(bytes[2 * i]) << 4) | nibble(bytes[2 * i + 1]);
        }
    }

    fn nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("invalid hex char {}", b as char),
        }
    }

    // -------------------------------------------------------------------------
    // SP 800-56C Rev.2 2단계 유도 — Python 기준값 (hmac + SP 800-108 counter mode,
    // cryptography.KBKDFHMAC 로 확장 단계 재확인). Z = 01..20, 48 byte 출력.
    // -------------------------------------------------------------------------
    #[test]
    fn two_step_kdf_matches_python_reference_vector() {
        let z: Vec<u8> = (1u8..=32).collect();
        const K_DK: [u8; 32] = [
            0x23, 0x49, 0x9e, 0x7e, 0xdf, 0x0f, 0xbe, 0x6b, 0xaa, 0x13, 0x7d, 0xf0, 0xf2, 0x3b, 0xec, 0xae,
            0xfa, 0x72, 0x2a, 0xd1, 0x9f, 0xc2, 0x62, 0x85, 0x54, 0x09, 0xde, 0x8c, 0xd8, 0xb3, 0xc8, 0x97,
        ];
        const OKM: [u8; 48] = [
            0xb0, 0x68, 0x81, 0xde, 0x84, 0xe8, 0xc9, 0x00, 0x82, 0xc9, 0x9e, 0xe2, 0xf9, 0xeb, 0x03, 0xba,
            0x9a, 0xcd, 0xb9, 0xd0, 0x5a, 0x58, 0xc0, 0xbf, 0x84, 0x22, 0xd9, 0xb0, 0xbe, 0x4c, 0x9a, 0x8f,
            0xb0, 0x01, 0x78, 0x80, 0x67, 0xa6, 0x01, 0x43, 0x52, 0x2a, 0xcc, 0x32, 0x42, 0xaf, 0x79, 0xf9,
        ];
        // 추출 단계: 기본 salt = 0x00×64 (0 패딩이므로 0x00×32 와 같은 HMAC 키).
        assert_eq!(hmac_sha256(&[0u8; 64], &z).unwrap(), K_DK);
        assert_eq!(hmac_sha256(&[0u8; 32], &z).unwrap(), K_DK);

        let mut out = [0u8; 48];
        two_step_kdf_hmac_sha256(&z, b"app-kex", b"session-1", &mut out).unwrap();
        assert_eq!(out, OKM);

        // Z 를 KI 로 직접 쓴 1단계 값과 다르다.
        let mut one_step = [0u8; 48];
        kbkdf_counter_hmac_sha256(&z, b"app-kex", b"session-1", &mut one_step).unwrap();
        assert_ne!(out, one_step);
    }

    #[test]
    fn two_step_kdf_zeroes_output_on_error_and_keeps_kbkdf_error_codes() {
        let z = [0x5Au8; 32];
        let mut out = [0xAAu8; 32];
        assert_eq!(two_step_kdf_hmac_sha256(&z, b"a\0b", b"c", &mut out), Err("KBKDF_LABEL_CONTAINS_NUL"));
        assert_eq!(out, [0u8; 32]);
        assert_eq!(two_step_kdf_hmac_sha256(&z, b"l", b"c", &mut []), Err("KBKDF_EMPTY_OUTPUT"));
        let mut big = vec![0xAAu8; KBKDF_MAX_OUTPUT_BYTES + 1];
        assert_eq!(two_step_kdf_hmac_sha256(&z, b"l", b"c", &mut big), Err("KBKDF_OUTPUT_TOO_LARGE"));
        assert!(big.iter().all(|&b| b == 0));
        // 짧은 Z 도 추출을 거치면 K_DK 는 항상 32 byte — KI 길이 오류가 나지 않는다.
        assert!(two_step_kdf_hmac_sha256(&[1u8; 8], b"l", b"c", &mut out).is_ok());
    }
}
