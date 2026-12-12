//! `Drbg<B>` 회귀 테스트 — 초기의 AES-256 전용 구현(제거됨)에서 이식한 것 + 이후 추가분.
//!
//! `Drbg<AesKey256>` 가 그 AES-256 전용 구현과 바이트 단위로 동등함을 검증.
//! 골든 벡터 `golden_vector_zero_inputs` / `golden_vector_structured_inputs` 는 당시 구현과
//! 동일한 hex (= 회귀 앵커).

use crate::core::aes::AesKey256;
use crate::rng::drbg::core::{ct_block_eq, increment_counter, Drbg};
use zeroize::Zeroize;

type T = Drbg<AesKey256>;

// 헬퍼: bytes → lowercase hex
fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

// --- Phase 1: 실 generate / 내부 갱신 ---

#[test]
fn generate_handles_sub_block_buffer() {
    let mut drbg = T::new_zeroed();
    drbg.instantiate_with_entropy(&[0xAB; 48], &[], &[], true).unwrap();
    // CRNGT가 첫 호출에서 통과하도록 previous_block 프라이밍
    drbg.previous_block.copy_from_slice(&[0xff; 16]);
    let mut buf = [0u8; 12];
    drbg.generate(&mut buf, &[]).expect("12바이트 sub-block 버퍼 성공");
}

#[test]
fn generate_handles_exact_block_buffer() {
    let mut drbg = T::new_zeroed();
    drbg.instantiate_with_entropy(&[0xAB; 48], &[], &[], true).unwrap();
    drbg.previous_block.copy_from_slice(&[0xff; 16]);
    let mut buf = [0u8; 16];
    drbg.generate(&mut buf, &[]).expect("16바이트 정확 블록 버퍼 성공");
}

#[test]
fn drbg_generate_produces_distinct_blocks() {
    let mut drbg = T::new_zeroed();
    drbg.instantiate_with_entropy(&[0xAB; 48], &[], &[], true).unwrap();
    let mut buf = [0u8; 32];
    drbg.generate(&mut buf, &[]).expect("실 AES generate 성공");
    let block1 = &buf[..16];
    let block2 = &buf[16..];
    assert_ne!(block1, block2, "두 블록은 V 카운터 증가로 달라야");
}

#[test]
fn drbg_generate_updates_internal_state() {
    let mut drbg = T::new_zeroed();
    drbg.instantiate_with_entropy(&[0xAB; 48], &[], &[], true).unwrap();
    let key_before: Vec<u8> = drbg.state.key.to_vec();
    let v_before: Vec<u8> = drbg.state.v.to_vec();
    let counter_before = drbg.state.reseed_counter;

    let mut buf = [0u8; 16];
    drbg.generate(&mut buf, &[]).expect("generate 성공");

    assert_ne!(drbg.state.key.as_ref(), key_before.as_slice(), "key는 step 6 Update로 갱신");
    assert_ne!(drbg.state.v.as_ref(), v_before.as_slice(), "V도 갱신");
    assert_eq!(drbg.state.reseed_counter, counter_before + 1);
}

// --- Phase 1b: generate() 경계·심층방어 (D-1/D-3/D-4) ---

#[test]
fn generate_rejects_uninstantiated_state() {
    // 심층 방어: instantiate/reseed 전(reseed_counter==0, key/V all-zero)엔 generate 거부.
    let mut drbg = T::new_zeroed();
    let mut buf = [0u8; 16];
    assert_eq!(drbg.generate(&mut buf, &[]), Err("DRBG_NOT_INSTANTIATED"));
    assert_eq!(buf, [0u8; 16], "거부 시 출력 없음");
}

#[test]
fn generate_rejects_oversized_request() {
    // SP 800-90A Table 3 — 요청당 2^19 bit(65536 byte) 초과 거부.
    let mut drbg = T::new_zeroed();
    drbg.instantiate_with_entropy(&[0xAB; 48], &[], &[], true).unwrap();
    let mut too_big = vec![0u8; (1 << 19) / 8 + 1];
    assert_eq!(
        drbg.generate(&mut too_big, &[]),
        Err("GENERATE_REQUEST_TOO_LONG")
    );
    // 정확히 상한은 허용.
    let mut at_cap = vec![0u8; (1 << 19) / 8];
    assert!(drbg.generate(&mut at_cap, &[]).is_ok());
}

#[test]
fn crngt_failure_wipes_output_buffer() {
    // CRNGT 실패 시 caller 버퍼에 남은 진짜 keystream 을 소거함을 검증.
    let seed = [0x5Au8; 48];
    // A: 동일 시드 인스턴스에서 첫 출력 블록을 미리 학습.
    let mut a = T::new_zeroed();
    a.instantiate_with_entropy(&seed, &[], &[], true).unwrap();
    let mut first_block = [0u8; 16];
    a.generate(&mut first_block, &[]).unwrap();

    // B: 동일 상태에서 previous_block 을 첫 출력 블록으로 프라이밍 → 블록 0 에서 CRNGT 발화.
    let mut b = T::new_zeroed();
    b.instantiate_with_entropy(&seed, &[], &[], true).unwrap();
    b.previous_block.copy_from_slice(&first_block);
    let mut out = [0xEEu8; 16];
    assert_eq!(
        b.generate(&mut out, &[]),
        Err("CRITICAL_RNG_FAILURE_CRNGT")
    );
    assert_eq!(out, [0u8; 16], "CRNGT 실패 시 out_buffer 소거");
}

#[test]
fn zeroized_state_refuses_generate() {
    // I83: Key/V 를 소거한 상태는 "미인스턴스화" 여야 한다. reseed_counter 가 ≥1 로 남으면
    // generate 가 고정 스트림 E_0(1), E_0(2), ... 를 내보낸다.
    let mut drbg = T::new_zeroed();
    drbg.instantiate_with_entropy(&[0xAB; 48], &[], &[], true).unwrap();
    drbg.state.zeroize();
    assert_eq!(drbg.state.reseed_counter, 0, "소거된 상태는 미인스턴스화 표식(0)");
    let mut buf = [0xEEu8; 16];
    assert_eq!(drbg.generate(&mut buf, &[]), Err("DRBG_NOT_INSTANTIATED"));
    assert_eq!(buf, [0xEEu8; 16], "거부 시 버퍼 불변 (zero-key 출력 없음)");
}

#[test]
fn crngt_failure_is_sticky() {
    // CRNGT 실패 후 인스턴스는 Key/V 를 버리고 미인스턴스화 상태가 되어, 이후 generate 를
    // 계속 거부해야 한다 (과거: Key/V 가 살아 있어 두 번째 호출이 성공).
    let seed = [0x5Au8; 48];
    let mut a = T::new_zeroed();
    a.instantiate_with_entropy(&seed, &[], &[], true).unwrap();
    let mut first_block = [0u8; 16];
    a.generate(&mut first_block, &[]).unwrap();

    let mut b = T::new_zeroed();
    b.instantiate_with_entropy(&seed, &[], &[], true).unwrap();
    b.previous_block.copy_from_slice(&first_block);
    let mut out = [0xEEu8; 16];
    assert_eq!(b.generate(&mut out, &[]), Err("CRITICAL_RNG_FAILURE_CRNGT"));
    assert_eq!(out, [0u8; 16], "CRNGT 실패 시 out_buffer 소거");

    assert_eq!(b.peek_key_for_test(), vec![0u8; 32], "Key 소거");
    assert_eq!(b.state.v.as_ref(), &[0u8; 16][..], "V 소거");
    assert_eq!(b.peek_reseed_counter_for_test(), 0, "미인스턴스화 표식");
    assert_eq!(b.previous_block.as_ref(), &[0u8; 16][..], "직전 출력 블록 소거");

    let mut again = [0xEEu8; 16];
    assert_eq!(b.generate(&mut again, &[]), Err("DRBG_NOT_INSTANTIATED"));
    assert_eq!(again, [0xEEu8; 16]);
    // auto-reseed 래퍼도 RESEED_REQUIRED 에만 reseed 하므로 결함을 되살리지 않는다.
    assert_eq!(
        b.generate_with_auto_reseed(&mut again, &[]),
        Err("DRBG_NOT_INSTANTIATED")
    );
}

// --- Phase 2: reseed() ---

#[test]
fn reseed_changes_key_and_v_and_resets_counter() {
    let mut drbg = T::new_zeroed();
    let key_before: Vec<u8> = drbg.state.key.to_vec();
    let v_before: Vec<u8> = drbg.state.v.to_vec();
    assert_eq!(drbg.state.reseed_counter, 0);

    drbg.reseed().expect("reseed 성공 (이 플랫폼)");

    assert_ne!(drbg.state.key.as_ref(), key_before.as_slice(), "key는 reseed로 갱신");
    assert_ne!(drbg.state.v.as_ref(), v_before.as_slice(), "V도 reseed로 갱신");
    assert_eq!(drbg.state.reseed_counter, 1);
}

#[test]
fn reseed_twice_yields_different_states() {
    let mut drbg = T::new_zeroed();
    drbg.reseed().unwrap();
    let key1: Vec<u8> = drbg.state.key.to_vec();
    let v1: Vec<u8> = drbg.state.v.to_vec();

    drbg.reseed().unwrap();
    assert_ne!(drbg.state.key.as_ref(), key1.as_slice(), "2차 reseed는 다른 key");
    assert_ne!(drbg.state.v.as_ref(), v1.as_slice(), "2차 reseed는 다른 V");
    assert_eq!(drbg.state.reseed_counter, 1);
}

#[test]
fn reseed_after_generate_resets_counter() {
    let mut drbg = T::new_zeroed();
    drbg.instantiate_with_entropy(&[0xAB; 48], &[], &[], true).unwrap();
    drbg.generate(&mut [0u8; 16], &[]).unwrap();
    assert!(drbg.state.reseed_counter >= 1);
    drbg.reseed().unwrap();
    assert_eq!(drbg.state.reseed_counter, 1);
}

#[test]
fn drbg_consecutive_generates_produce_different_output() {
    let mut drbg = T::new_zeroed();
    drbg.instantiate_with_entropy(&[0xAB; 48], &[], &[], true).unwrap();
    let mut buf1 = [0u8; 16];
    drbg.generate(&mut buf1, &[]).expect("first generate");
    let mut buf2 = [0u8; 16];
    drbg.generate(&mut buf2, &[]).expect("second generate");
    assert_ne!(buf1, buf2, "내부 상태 갱신으로 출력 달라야");
}

// --- Phase 3: instantiate_with_entropy 결정적 진입점 ---

#[test]
fn instantiate_is_deterministic_given_inputs() {
    let entropy = [0x11u8; 32];
    let nonce = [0x22u8; 16];
    let perso = b"KCMVP CAVS test vector";

    let mut a = T::new_zeroed();
    let mut b = T::new_zeroed();
    a.instantiate_with_entropy(&entropy, &nonce, perso, true).unwrap();
    b.instantiate_with_entropy(&entropy, &nonce, perso, true).unwrap();
    assert_eq!(a.state.key, b.state.key);
    assert_eq!(a.state.v, b.state.v);
    assert_eq!(a.state.reseed_counter, 1);

    let mut out_a = [0u8; 64];
    let mut out_b = [0u8; 64];
    a.generate(&mut out_a, &[]).unwrap();
    b.generate(&mut out_b, &[]).unwrap();
    assert_eq!(out_a, out_b, "결정적 instantiate → 결정적 generate");
}

#[test]
fn instantiate_differs_on_different_entropy() {
    let nonce = [0x22u8; 16];
    let perso = b"";
    let mut a = T::new_zeroed();
    let mut b = T::new_zeroed();
    a.instantiate_with_entropy(&[0x11; 32], &nonce, perso, true).unwrap();
    b.instantiate_with_entropy(&[0x99; 32], &nonce, perso, true).unwrap();
    assert_ne!(a.state.key, b.state.key, "다른 엔트로피 → 다른 key");
}

#[test]
fn instantiate_differs_on_different_nonce() {
    let entropy = [0x11u8; 32];
    let perso = b"";
    let mut a = T::new_zeroed();
    let mut b = T::new_zeroed();
    a.instantiate_with_entropy(&entropy, &[0x22; 16], perso, true).unwrap();
    b.instantiate_with_entropy(&entropy, &[0xAA; 16], perso, true).unwrap();
    assert_ne!(a.state.key, b.state.key, "다른 nonce → 다른 key");
}

#[test]
fn instantiate_differs_on_different_personalization() {
    let entropy = [0x11u8; 32];
    let nonce = [0x22u8; 16];
    let mut a = T::new_zeroed();
    let mut b = T::new_zeroed();
    a.instantiate_with_entropy(&entropy, &nonce, b"perso A", true).unwrap();
    b.instantiate_with_entropy(&entropy, &nonce, b"perso B", true).unwrap();
    assert_ne!(a.state.key, b.state.key, "다른 perso → 다른 key");
}

#[test]
fn instantiate_then_generate_known_length() {
    let mut drbg = T::new_zeroed();
    drbg.instantiate_with_entropy(&[0x55; 32], &[0x66; 16], b"", true).unwrap();
    let mut out = [0u8; 64];
    drbg.generate(&mut out, &[]).expect("generate after instantiate");
    assert!(out.iter().any(|&b| b != 0));
    assert_ne!(&out[..16], &out[16..32], "V 카운터 증가로 두 블록 달라야");
}

// --- Phase 3: 골든 벡터 회귀 시험 (초기 AES-256 전용 구현과 hex 동일) ---

#[test]
fn golden_vector_zero_inputs() {
    let mut drbg = T::new_zeroed();
    drbg.instantiate_with_entropy(&[0u8; 32], &[0u8; 16], b"", true).unwrap();
    let mut out = [0u8; 64];
    drbg.generate(&mut out, &[]).unwrap();
    const GOLDEN: &str = concat!(
        "dfb7562471bc8733263067393a7f762d1183091668c39b8db5c676cde70abaf2",
        "e11199b7cd2f378c15be83835588d34ee72589dd297a40885bec6cb5c7b9288a",
    );
    assert_eq!(to_hex(&out), GOLDEN, "zero-inputs golden vector");
}

#[test]
fn golden_vector_structured_inputs() {
    let entropy: [u8; 32] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
    ];
    let nonce: [u8; 16] = [
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11,
        0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
    ];
    let perso = b"crypto-module KCMVP 2026-04-23";

    let mut drbg = T::new_zeroed();
    drbg.instantiate_with_entropy(&entropy, &nonce, perso, true).unwrap();
    let mut out = [0u8; 64];
    drbg.generate(&mut out, &[]).unwrap();
    const GOLDEN: &str = concat!(
        "3e051b731fde61fb136a240214e3df042c59ad6abd989714e667ccab41cbecd9",
        "e11c410eb34ce85bf0b417a688423987f8c17a60d0c3ddc439cac25bfc2a1f00",
    );
    assert_eq!(to_hex(&out), GOLDEN, "structured-inputs golden vector");
}

// --- Phase 3: counter overflow ---

#[test]
fn increment_counter_wraps_on_full_overflow() {
    let mut v = [0xFFu8; 16];
    increment_counter(&mut v);
    assert_eq!(v, [0u8; 16], "전 비트 1 → 다음은 0 (mod 2^128)");
}

// --- Task 7: PR (prediction resistance) mode ---

#[test]
fn pr_changes_state_and_output_per_call() {
    // 두 PR generate 호출은 각각 새 pr_entropy 로 reseed → 다른 출력 + 다른 key
    // reseed_counter 트레이스: instantiate=1 → PR call#1 (reseed→1, gen+1=2) →
    //                          PR call#2 (reseed→1, gen+1=2) ⇒ 최종 2
    let mut d: Drbg<AesKey256> = Drbg::new_zeroed();
    d.instantiate_with_entropy(&[0x10; 32], &[0x20; 16], b"", true).unwrap();

    let mut out1 = [0u8; 32];
    d.generate_with_pr(&mut out1, &[0xA0; 32], &[]).unwrap();
    let key_after_1 = d.peek_key_for_test();

    let mut out2 = [0u8; 32];
    d.generate_with_pr(&mut out2, &[0xB0; 32], &[]).unwrap();
    let key_after_2 = d.peek_key_for_test();

    assert_ne!(out1, out2);
    assert_ne!(key_after_1, key_after_2, "PR call마다 reseed → key 갱신");
    assert_eq!(d.peek_reseed_counter_for_test(), 2);
}

#[test]
fn pr_no_df_aes128_seedlen_validated() {
    // no-DF 모드 PR 호출: pr_entropy 길이 != seedlen 이면 reseed_with_entropy 가 거부
    use crate::core::aes::AesKey128;
    let mut d: Drbg<AesKey128> = Drbg::new_zeroed();
    d.instantiate_with_entropy(&[0xEE; 32], &[], b"", false).unwrap();
    let mut out = [0u8; 16];
    let r = d.generate_with_pr(&mut out, &[0u8; 24] /* wrong len */, &[]);
    assert!(r.is_err());
}

// --- Task 6: no-DF mode entropy length validation ---

#[test]
fn no_df_rejects_wrong_entropy_length() {
    // AES-256 no-DF 는 entropy_input 길이가 정확히 seedlen(=48)이어야 함.
    // 32바이트 입력은 거부.
    let mut d: Drbg<AesKey256> = Drbg::new_zeroed();
    let r = d.instantiate_with_entropy(&[0u8; 32], &[], b"", false /* no DF */);
    assert_eq!(r, Err("NO_DF_ENTROPY_LEN_MISMATCH"), "AES-256 no-DF는 entropy=48바이트 정확");
}

#[test]
fn no_df_aes256_accepts_seedlen_entropy() {
    // 정확한 seedlen(48) 입력 → 성공, generate 출력 비-영(non-zero)
    let mut d: Drbg<AesKey256> = Drbg::new_zeroed();
    d.instantiate_with_entropy(&[0xAB; 48], &[], b"", false).unwrap();
    let mut out = [0u8; 16];
    d.generate(&mut out, &[]).unwrap();
    assert!(out.iter().any(|&b| b != 0));
}

#[test]
fn no_df_aes128_seedlen_32() {
    // AES-128 의 seedlen = 16+16 = 32. no-DF + 32바이트 entropy 정상 동작
    use crate::core::aes::AesKey128;
    let mut d: Drbg<AesKey128> = Drbg::new_zeroed();
    d.instantiate_with_entropy(&[0xCD; 32], &[], b"", false).unwrap();
    let mut out = [0u8; 16];
    d.generate(&mut out, &[]).unwrap();
    assert!(out.iter().any(|&b| b != 0));
}

// --- Task 5: additional_input round-trip ---

#[test]
fn addl_input_changes_output() {
    // 동일 instantiate 입력 + 다른 addl → 다른 출력 (additional_input 이 generate 단계에 반영)
    let mut a: Drbg<AesKey256> = Drbg::new_zeroed();
    a.instantiate_with_entropy(&[0x11; 32], &[0x22; 16], b"", true).unwrap();
    let mut out_a = [0u8; 32];
    a.generate(&mut out_a, &[]).unwrap();

    let mut b: Drbg<AesKey256> = Drbg::new_zeroed();
    b.instantiate_with_entropy(&[0x11; 32], &[0x22; 16], b"", true).unwrap();
    let mut out_b = [0u8; 32];
    b.generate(&mut out_b, b"some addl").unwrap();
    assert_ne!(out_a, out_b, "additional_input은 출력에 영향");
}

#[test]
fn reseed_with_entropy_addl_round_trip() {
    // reseed_with_entropy: key 갱신 + reseed_counter=1 리셋
    let mut d: Drbg<AesKey256> = Drbg::new_zeroed();
    d.instantiate_with_entropy(&[0x33; 32], &[0x44; 16], b"", true).unwrap();
    let key_before = d.peek_key_for_test();
    d.reseed_with_entropy(&[0x55; 32], b"addl").unwrap();
    assert_ne!(d.peek_key_for_test(), key_before);
    assert_eq!(d.peek_reseed_counter_for_test(), 1);
}

// --- Task 8: LEA backend round-trip ---

#[test]
fn lea128_drbg_round_trip() {
    use crate::core::lea::LeaKey128;
    // LEA-128 seedlen = 16+16 = 32. use_df=true 이면 entropy 길이 임의지만 명료성 위해 32.
    let mut d: Drbg<LeaKey128> = Drbg::new_zeroed();
    d.instantiate_with_entropy(&[0x11; 32], &[0x22; 16], b"", true).unwrap();
    let mut a = [0u8; 32];
    d.generate(&mut a, &[]).unwrap();
    d.reseed_with_entropy(&[0x33; 32], &[]).unwrap();
    let mut b = [0u8; 32];
    d.generate(&mut b, &[]).unwrap();
    assert_ne!(a, b, "reseed 후 출력은 달라야");
}

#[test]
fn lea192_drbg_round_trip() {
    use crate::core::lea::LeaKey192;
    // LEA-192 seedlen = 24+16 = 40.
    let mut d: Drbg<LeaKey192> = Drbg::new_zeroed();
    d.instantiate_with_entropy(&[0x11; 40], &[0x22; 16], b"", true).unwrap();
    let mut a = [0u8; 32];
    d.generate(&mut a, &[]).unwrap();
    d.reseed_with_entropy(&[0x33; 40], &[]).unwrap();
    let mut b = [0u8; 32];
    d.generate(&mut b, &[]).unwrap();
    assert_ne!(a, b);
}

#[test]
fn lea256_drbg_round_trip() {
    use crate::core::lea::LeaKey256;
    // LEA-256 seedlen = 32+16 = 48.
    let mut d: Drbg<LeaKey256> = Drbg::new_zeroed();
    d.instantiate_with_entropy(&[0x11; 48], &[0x22; 16], b"", true).unwrap();
    let mut a = [0u8; 32];
    d.generate(&mut a, &[]).unwrap();
    d.reseed_with_entropy(&[0x33; 48], &[]).unwrap();
    let mut b = [0u8; 32];
    d.generate(&mut b, &[]).unwrap();
    assert_ne!(a, b);
}

// --- Task 14: 독립 Python 레퍼런스 (scripts/drbg_reference.py) 와의 5-튜플 교차검증 ---

#[test]
fn cross_check_python_reference_5_triples() {
    // Python 레퍼런스(SP 800-90A AES-256 CTR_DRBG, use_df=true, no PR)와
    // 동일 시퀀스(instantiate → generate(addl0) → reseed → generate(addl1)) 결과가
    // 바이트 단위로 일치해야 함. 기대 hex 는 scripts/drbg_reference.py 출력.
    struct Triple {
        entropy: &'static [u8],
        nonce: &'static [u8],
        perso: &'static [u8],
        addl0: &'static [u8],
        reseed_entropy: &'static [u8],
        reseed_addl: &'static [u8],
        addl1: &'static [u8],
        out_bits: usize,
        expected_hex: &'static str,
    }

    let triples: [Triple; 5] = [
        Triple {
            entropy: &[0x00; 32], nonce: &[0x00; 16], perso: b"",
            addl0: b"", reseed_entropy: &[0x00; 32], reseed_addl: b"", addl1: b"",
            out_bits: 512,
            expected_hex: "a0115ad13efd9adbde05ffd56e5f602f6df8540566448e5e5045d96ebd2a193ffff85c4704b84c6d1aa96ff78b7484ba79a2735367b0a5950b669344bc5acea4",
        },
        Triple {
            entropy: &[0x11; 32], nonce: &[0x22; 16], perso: b"",
            addl0: b"", reseed_entropy: &[0x33; 32], reseed_addl: b"", addl1: b"",
            out_bits: 256,
            expected_hex: "40b3fa254a2c7c8c0cfa5abf2a9120ee03395f82b57b6852944d190fcab7148f",
        },
        Triple {
            entropy: &[0xAA; 32], nonce: &[0xBB; 16], perso: b"persona1",
            addl0: b"addl-one", reseed_entropy: &[0xCC; 32], reseed_addl: b"rsd-addl", addl1: b"addl-two",
            out_bits: 512,
            expected_hex: "2564bc05e78113db7049905cb2e02bbe07d4a6391fd9d854c6808b08dc4fe62d123ec7458e45995e4126b3f75c1432e308e51e08c1281a8ace69e2d229577b75",
        },
        Triple {
            entropy: &[
                0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
                16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
            ],
            nonce: &[16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31],
            perso: b"",
            addl0: b"",
            reseed_entropy: &[
                32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,
                48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,
            ],
            reseed_addl: b"",
            addl1: b"",
            out_bits: 256,
            expected_hex: "b9923c2392db82743ab68930dfd70c056df72a69dc6a9a01f844792f87b45484",
        },
        Triple {
            entropy: &[0xFF; 32], nonce: &[0xEE; 16], perso: &[0x01; 16],
            addl0: &[0x02; 8], reseed_entropy: &[0xDD; 32], reseed_addl: &[0x03; 4], addl1: &[0x04; 16],
            out_bits: 384,
            expected_hex: "9550b5f53077df894b2b0ce95cd9ef553de223d1be506a8d3449ecea4948b0e37f360546d18f0504264d827e043a26df",
        },
    ];

    for (i, t) in triples.iter().enumerate() {
        let mut d: Drbg<AesKey256> = Drbg::new_zeroed();
        d.instantiate_with_entropy(t.entropy, t.nonce, t.perso, true).unwrap();
        let mut buf = vec![0u8; t.out_bits / 8];
        d.generate(&mut buf, t.addl0).unwrap();
        d.reseed_with_entropy(t.reseed_entropy, t.reseed_addl).unwrap();
        d.generate(&mut buf, t.addl1).unwrap();
        assert_eq!(to_hex(&buf), t.expected_hex, "triple {} mismatch", i);
    }
}

#[test]
fn increment_counter_carries_through_low_bytes() {
    let mut v = [0u8; 16];
    v[15] = 0xFF;
    v[14] = 0x01;
    increment_counter(&mut v);
    assert_eq!(v[15], 0x00);
    assert_eq!(v[14], 0x02, "하위 바이트 오버플로 → 다음 바이트 +1");
}

#[test]
fn increment_counter_matches_integer_reference() {
    // 16바이트(V, 블록 16) 는 u128, 8바이트(HIGHT V) 는 u64 big-endian 정수 +1 과 같아야 한다.
    let cases128: [u128; 10] = [
        0,
        0xFF,
        0xFFFF,
        u64::MAX as u128,
        1u128 << 127,
        u128::MAX,
        u128::MAX - 1,
        0x0123_4567_89AB_CDEF_0000_0000_01FF_FFFF, // 중간에서 멈추는 캐리
        0x00FF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF, // 최상위 바이트까지 전파
        0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FF00, // 캐리 없음
    ];
    for &x in cases128.iter() {
        let mut v = x.to_be_bytes();
        increment_counter(&mut v);
        assert_eq!(v, x.wrapping_add(1).to_be_bytes(), "u128 {:#x}", x);
    }
    let cases64: [u64; 7] = [
        0,
        0xFF,
        0xFFFF,
        u32::MAX as u64,
        1u64 << 63,
        u64::MAX,
        0x0123_4567_01FF_FFFF,
    ];
    for &x in cases64.iter() {
        let mut v = x.to_be_bytes();
        increment_counter(&mut v);
        assert_eq!(v, x.wrapping_add(1).to_be_bytes(), "u64 {:#x}", x);
    }
    // 연속 증가 (바이트 경계 여러 번 통과) 도 정수 참조와 일치.
    let mut v = (u128::MAX - 300).to_be_bytes();
    let mut r = u128::MAX - 300;
    for _ in 0..700 {
        increment_counter(&mut v);
        r = r.wrapping_add(1);
        assert_eq!(v, r.to_be_bytes());
    }
}

// --- Round 4 / DRBG-7: 과거 수정의 회귀 시험 (I29/I86) ---

#[test]
fn no_df_rejects_overlong_personalization() {
    // S-10: no-DF personalization 은 seedlen 이하. 초과분을 조용히 절단하지 않고 거부.
    use crate::core::aes::AesKey128;
    let mut d: Drbg<AesKey128> = Drbg::new_zeroed();
    assert_eq!(
        d.instantiate_with_entropy(&[0xCD; 32], &[], &[0x01; 33], false),
        Err("NO_DF_PERSONALIZATION_TOO_LONG")
    );
    assert_eq!(d.state.reseed_counter, 0, "거부 시 인스턴스화되지 않음");
    // 정확히 seedlen(32) 은 허용되고, personalization 이 실제로 반영된다.
    d.instantiate_with_entropy(&[0xCD; 32], &[], &[0x01; 32], false).unwrap();
    let mut plain: Drbg<AesKey128> = Drbg::new_zeroed();
    plain.instantiate_with_entropy(&[0xCD; 32], &[], &[], false).unwrap();
    assert_ne!(d.state.key, plain.state.key);
}

#[test]
fn rejected_instantiate_leaves_live_instance_intact() {
    // F3b: 입력 검증은 기존 상태 파기 **전에** 수행된다. 실패한 instantiate 가 살아있는
    // 인스턴스를 무력화(zero 상태)하거나 use_df 를 바꾸면 안 된다.
    // (새 인스턴스에서 Err 만 보는 시험은 "파기 후 검증" 구현에서도 통과하므로,
    //  반드시 살아있는 인스턴스로 확인한다.)
    let (mut a, mut b) = twins();

    assert_eq!(
        a.instantiate_with_entropy(&[0u8; 32], &[], b"", false),
        Err("NO_DF_ENTROPY_LEN_MISMATCH")
    );
    assert_eq!(
        a.instantiate_with_entropy(&[0u8; 48], &[], &[0u8; 49], false),
        Err("NO_DF_PERSONALIZATION_TOO_LONG")
    );
    assert!(a.state.use_df, "거부된 no-DF 요청이 use_df 를 바꾸지 않음");
    assert_eq!(a.state.key, b.state.key, "Key 보존");
    assert_eq!(a.state.v, b.state.v, "V 보존");
    assert_same_next_output(&mut a, &mut b, "거부된 instantiate 뒤에도 같은 스트림");
}

#[test]
fn generate_at_reseed_limit_boundary() {
    // reseed_counter == MAX_RESEED_LIMIT 는 허용 (검사는 `>`), +1 은 RESEED_REQUIRED.
    let mut d = T::new_zeroed();
    d.instantiate_with_entropy(&[0xAB; 48], &[], &[], true).unwrap();
    d.state.reseed_counter = T::MAX_RESEED_LIMIT;
    let mut out = [0u8; 16];
    d.generate(&mut out, &[]).expect("한계값 자체는 허용");
    assert_eq!(d.state.reseed_counter, T::MAX_RESEED_LIMIT + 1);

    let key = d.state.key.to_vec();
    let v = d.state.v.to_vec();
    let mut refused = [0xEEu8; 16];
    assert_eq!(d.generate(&mut refused, &[]), Err("RESEED_REQUIRED"));
    assert_eq!(refused, [0xEEu8; 16], "거부 시 출력 없음");
    assert_eq!(d.state.key.as_ref(), key.as_slice(), "거부 시 Key 불변");
    assert_eq!(d.state.v.as_ref(), v.as_slice(), "거부 시 V 불변");
    assert_eq!(d.state.reseed_counter, T::MAX_RESEED_LIMIT + 1, "거부 시 카운터 불변");
}

#[test]
fn no_df_generate_addl_longer_than_seedlen_is_truncated() {
    // **현행 동작 고정** — no-DF 경로의 additional_input 은 seedlen 초과분이 절단된다.
    // SP 800-90A 상 no-DF additional_input 은 ≤ seedlen 이므로 유효 벡터에서는 절단이
    // 일어나지 않는다. 이 경로는 KCAVP 채점 PASS(DRBG 44/44) 한 KCAVP 러너 전용이라 의도적으로
    // 거부로 바꾸지 않았다 (core.rs `reseed_with_entropy` 의 S-10 주석 참조). 정책을 바꾸면
    // 이 시험이 실패해 변경을 드러낸다.
    use crate::core::aes::AesKey128;
    let seed = [0xCD; 32];
    let mut long_addl = [0u8; 40];
    for (i, b) in long_addl.iter_mut().enumerate() {
        *b = i as u8 + 1;
    }

    let mut a: Drbg<AesKey128> = Drbg::new_zeroed();
    let mut b: Drbg<AesKey128> = Drbg::new_zeroed();
    a.instantiate_with_entropy(&seed, &[], &[], false).unwrap();
    b.instantiate_with_entropy(&seed, &[], &[], false).unwrap();
    let mut oa = [0u8; 32];
    let mut ob = [0u8; 32];
    a.generate(&mut oa, &long_addl).unwrap();
    b.generate(&mut ob, &long_addl[..32]).unwrap();
    assert_eq!(oa, ob, "generate: seedlen 초과분은 무시됨");

    // 쌍둥이 경로: reseed_with_entropy 의 no-DF addl 도 같은 절단.
    a.reseed_with_entropy(&[0x77; 32], &long_addl).unwrap();
    b.reseed_with_entropy(&[0x77; 32], &long_addl[..32]).unwrap();
    assert_eq!(a.state.key, b.state.key, "reseed: seedlen 초과분은 무시됨");
    assert_eq!(a.state.v, b.state.v);

    // 절단 범위 안의 차이는 반영된다 (addl 자체가 무시되는 것은 아님).
    let mut c: Drbg<AesKey128> = Drbg::new_zeroed();
    c.instantiate_with_entropy(&seed, &[], &[], false).unwrap();
    let mut oc = [0u8; 32];
    let mut other = long_addl;
    other[31] ^= 1;
    c.generate(&mut oc, &other).unwrap();
    assert_ne!(oa, oc);
}

/// 백엔드 공통 round-trip: 쌍둥이 결정성, 상태 버퍼 길이, 호출 간 출력 변화, reseed, no-DF.
fn backend_round_trip<B: crate::rng::drbg::DrbgBlockCipher>(keylen: usize, blocklen: usize) {
    let seedlen = keylen + blocklen;
    let entropy = vec![0x11u8; seedlen];
    let mut a: Drbg<B> = Drbg::new_zeroed();
    let mut b: Drbg<B> = Drbg::new_zeroed();
    a.instantiate_with_entropy(&entropy, &[0x22; 16], b"perso", true).unwrap();
    b.instantiate_with_entropy(&entropy, &[0x22; 16], b"perso", true).unwrap();
    assert_eq!(a.state.key.len(), keylen);
    assert_eq!(a.state.v.len(), blocklen);
    assert_eq!(a.previous_block.len(), blocklen);

    // 블록 경계에 걸치는 길이 (blocklen 의 배수가 아님) 로 두 번.
    let mut a1 = [0u8; 37];
    let mut a2 = [0u8; 37];
    let mut b1 = [0u8; 37];
    let mut b2 = [0u8; 37];
    a.generate(&mut a1, &[]).unwrap();
    a.generate(&mut a2, b"addl").unwrap();
    b.generate(&mut b1, &[]).unwrap();
    b.generate(&mut b2, b"addl").unwrap();
    assert_eq!(a1, b1, "쌍둥이 결정성 (1차)");
    assert_eq!(a2, b2, "쌍둥이 결정성 (2차, addl)");
    assert_ne!(a1, a2, "호출마다 다른 출력");
    assert_ne!(&a1[..blocklen], &a1[blocklen..2 * blocklen], "연속 블록은 달라야");
    assert_eq!(a.state.reseed_counter, 3);

    a.reseed_with_entropy(&vec![0x33u8; seedlen], b"rs").unwrap();
    b.reseed_with_entropy(&vec![0x33u8; seedlen], b"rs").unwrap();
    assert_eq!(a.state.reseed_counter, 1);
    a.generate(&mut a1, &[]).unwrap();
    b.generate(&mut b1, &[]).unwrap();
    assert_eq!(a1, b1, "reseed 후에도 결정적");
    assert_ne!(a1, a2);

    // no-DF: entropy 는 정확히 seedlen.
    let mut n: Drbg<B> = Drbg::new_zeroed();
    assert_eq!(
        n.instantiate_with_entropy(&entropy[..seedlen - 1], &[], &[], false),
        Err("NO_DF_ENTROPY_LEN_MISMATCH")
    );
    n.instantiate_with_entropy(&entropy, &[], &[], false).unwrap();
    let mut out = [0u8; 37];
    n.generate(&mut out, &[]).unwrap();
    assert!(out.iter().any(|&x| x != 0));
}

#[test]
fn hight_drbg_round_trip() {
    // 구조가 유일하게 다른 구성: BLOCKLEN=8, seedlen=24, Update/df 가 3 블록 반복.
    backend_round_trip::<crate::core::hight::HightKey128>(16, 8);
}

#[test]
fn seed128_drbg_round_trip() {
    backend_round_trip::<crate::core::seed::SeedKey128>(16, 16);
}

#[test]
fn aes192_drbg_round_trip() {
    // seedlen(40) 이 블록 배수가 아닌 유일한 계열 (AES/LEA/ARIA-192) — Update 가 48 바이트를
    // 만들고 40 만 쓴다.
    backend_round_trip::<crate::core::aes::AesKey192>(24, 16);
}

// --- Round 4 / DRBG-8: generate 의 processed_addl 버퍼 (힙 → 스택) 동작 고정 ---

#[test]
fn generate_with_addl_matches_across_backends_pin() {
    // AES-192 는 seedlen(40) 이 블록 배수가 아닌 구성 — processed_addl 이 정확히 40 바이트로
    // 쓰이는지(스택 버퍼 48 중 앞 40) 를 고정한다. 기대값은 버퍼를 스택으로 옮기기 **전**
    // 빌드에서 채취했다.
    use crate::core::aes::AesKey192;

    // (1) use DF: addl 은 df 를 거쳐 seedlen 바이트가 된다. 이어서 addl 없는 호출(0^seedlen).
    let mut d: Drbg<AesKey192> = Drbg::new_zeroed();
    d.instantiate_with_entropy(&[0x11; 40], &[0x22; 16], b"", true).unwrap();
    let mut out1 = [0u8; 40];
    let mut out2 = [0u8; 40];
    d.generate(&mut out1, &[0x5A; 40]).unwrap();
    d.generate(&mut out2, &[]).unwrap();
    assert_eq!(to_hex(&out1), PIN_AES192_DF_ADDL);
    assert_eq!(to_hex(&out2), PIN_AES192_DF_EMPTY);

    // (2) no DF: seedlen 보다 짧은 addl 은 zero-pad 된다.
    let mut n: Drbg<AesKey192> = Drbg::new_zeroed();
    n.instantiate_with_entropy(&[0x33; 40], &[], b"", false).unwrap();
    let mut out3 = [0u8; 40];
    n.generate(&mut out3, &[0xA7; 10]).unwrap();
    assert_eq!(to_hex(&out3), PIN_AES192_NODF_SHORT_ADDL);

    // (3) HIGHT (seedlen 24, 블록 8): 스택 버퍼의 앞 24 바이트만 쓰는 구성.
    use crate::core::hight::HightKey128;
    let mut h: Drbg<HightKey128> = Drbg::new_zeroed();
    h.instantiate_with_entropy(&[0x44; 24], &[0x55; 8], b"", true).unwrap();
    let mut out4 = [0u8; 24];
    h.generate(&mut out4, &[0x66; 24]).unwrap();
    assert_eq!(to_hex(&out4), PIN_HIGHT_DF_ADDL);
}

// AES-192 세 값은 독립 Python 레퍼런스(scripts/drbg_reference.py 를 KEYLEN=24 로 돌린 것,
// AES 는 Python `cryptography`)와도 바이트 단위로 일치함을 확인했다.
const PIN_AES192_DF_ADDL: &str =
    "89e022556dbd680e576ddfeb6b6bb4f6d547e7c8842c67c3c5f3c48c2a067c113244ff6be9f05795";
const PIN_AES192_DF_EMPTY: &str =
    "1c8555ca4c8b8cabd2d3c1fa7be441ad8e4d0d8b42a2a1d2fc7f65829b94d0d5a552d51537534a11";
const PIN_AES192_NODF_SHORT_ADDL: &str =
    "6b5673ba0b693a2f82e068fde265c82e85ec46b84cc39458b1bbf752656edb0a17c51525d744cc53";
// HIGHT 는 외부 오라클이 없어 현행 빌드 출력으로 고정 (회귀 앵커).
const PIN_HIGHT_DF_ADDL: &str = "978dee8a81fc53d4dcb3eb8475ce6ccc150b31ccce7319f8";

// --- Round 4 / DRBG-6: df 입력 길이 상한 (S36) ---

/// 같은 시드로 인스턴스화한 쌍둥이.
fn twins() -> (T, T) {
    let mut a = T::new_zeroed();
    let mut b = T::new_zeroed();
    a.instantiate_with_entropy(&[0x5A; 32], &[0xA5; 16], b"twin", true).unwrap();
    b.instantiate_with_entropy(&[0x5A; 32], &[0xA5; 16], b"twin", true).unwrap();
    (a, b)
}

/// 두 인스턴스의 다음 출력이 같으면 상태가 같다.
fn assert_same_next_output(a: &mut T, b: &mut T, why: &str) {
    assert_eq!(a.state.reseed_counter, b.state.reseed_counter, "{why}: reseed_counter");
    let mut oa = [0u8; 48];
    let mut ob = [0u8; 48];
    a.generate(&mut oa, &[]).unwrap();
    b.generate(&mut ob, &[]).unwrap();
    assert_eq!(oa, ob, "{why}");
}

#[test]
fn oversized_additional_input_is_rejected_without_state_change() {
    let cap = T::MAX_DF_INPUT_BYTES;
    assert_eq!(cap, 1 << 16);
    let (mut a, mut b) = twins();

    let too_long = vec![0u8; cap + 1];
    let mut out = [0xEEu8; 32];
    assert_eq!(a.generate(&mut out, &too_long), Err("DRBG_INPUT_TOO_LONG"));
    assert_eq!(out, [0xEEu8; 32], "거부 시 출력 없음");
    assert_same_next_output(&mut a, &mut b, "거부된 generate 는 상태를 건드리지 않음");

    // 정확히 상한은 허용 — 양쪽에 같은 addl 을 주면 계속 같은 출력.
    let at_cap = vec![0x11u8; cap];
    let mut oa = [0u8; 32];
    let mut ob = [0u8; 32];
    a.generate(&mut oa, &at_cap).expect("상한 길이 addl 허용");
    b.generate(&mut ob, &at_cap).unwrap();
    assert_eq!(oa, ob);
}

#[test]
fn oversized_additional_input_keeps_error_precedence() {
    // 기존 오류 우선순위 유지: 미인스턴스화 / reseed 필요 가 길이 오류보다 먼저.
    let too_long = vec![0u8; T::MAX_DF_INPUT_BYTES + 1];
    let mut out = [0u8; 16];

    let mut fresh = T::new_zeroed();
    assert_eq!(fresh.generate(&mut out, &too_long), Err("DRBG_NOT_INSTANTIATED"));

    let (mut a, _) = twins();
    a.state.reseed_counter = T::MAX_RESEED_LIMIT + 1;
    assert_eq!(a.generate(&mut out, &too_long), Err("RESEED_REQUIRED"));
}

#[test]
fn oversized_instantiate_input_is_rejected_without_state_change() {
    let cap = T::MAX_DF_INPUT_BYTES;
    let (mut a, mut b) = twins();

    // entropy + nonce + personalization 합이 상한 초과 → 거부, 살아있는 인스턴스는 그대로.
    let big = vec![0x22u8; cap];
    assert_eq!(
        a.instantiate_with_entropy(&big, &[0u8; 1], &[], true),
        Err("DRBG_INPUT_TOO_LONG")
    );
    assert_eq!(
        a.instantiate_with_entropy(&[0u8; 32], &[], &vec![0u8; cap - 31], true),
        Err("DRBG_INPUT_TOO_LONG")
    );
    assert_same_next_output(&mut a, &mut b, "거부된 instantiate 는 상태를 건드리지 않음");

    // 합이 정확히 상한이면 허용.
    let mut c = T::new_zeroed();
    c.instantiate_with_entropy(&big[..cap - 16], &[0u8; 16], &[], true)
        .expect("상한 길이 seed material 허용");
    assert_eq!(c.state.reseed_counter, 1);
}

#[test]
fn oversized_reseed_input_is_rejected_without_state_change() {
    let cap = T::MAX_DF_INPUT_BYTES;
    let (mut a, mut b) = twins();

    let big = vec![0x33u8; cap];
    assert_eq!(a.reseed_with_entropy(&big, &[0u8; 1]), Err("DRBG_INPUT_TOO_LONG"));
    assert_eq!(a.reseed_with_entropy(&[0u8; 1], &big), Err("DRBG_INPUT_TOO_LONG"));
    // PR 경로도 같은 검사를 거친다 (reseed_with_entropy 경유) — 출력 없음.
    let mut out = [0xEEu8; 16];
    assert_eq!(a.generate_with_pr(&mut out, &big, &[0u8; 1]), Err("DRBG_INPUT_TOO_LONG"));
    assert_eq!(out, [0xEEu8; 16]);
    assert_same_next_output(&mut a, &mut b, "거부된 reseed 는 상태를 건드리지 않음");

    // 합이 정확히 상한이면 허용.
    a.reseed_with_entropy(&big[..cap - 4], &[0u8; 4]).expect("상한 길이 허용");
    assert_eq!(a.state.reseed_counter, 1);
}

// --- Round 5: DF 모드 entropy_input 하한 (SP 800-90A §8.6.3 / Table 3 min_length) ---
//
// entropy_input 은 security strength 이상이어야 한다. 하한 = 백엔드 KEYLEN 바이트
// (AES/LEA/ARIA-128·SEED·HIGHT 16, -192 24, -256 32). nonce·personalization 은 대신할 수 없다.

#[test]
fn short_entropy_instantiate_is_rejected_without_state_change() {
    let (mut a, mut b) = twins();
    for short in [0usize, 1, 16, 31] {
        assert_eq!(
            a.instantiate_with_entropy(&vec![0x77u8; short], &[0xA5; 16], b"p", true),
            Err("DRBG_ENTROPY_TOO_SHORT"),
            "entropy {short} byte"
        );
    }
    // 긴 nonce / personalization 이 있어도 entropy 가 비면 거부.
    assert_eq!(
        a.instantiate_with_entropy(&[], &[0xA5; 64], &[0x5A; 64], true),
        Err("DRBG_ENTROPY_TOO_SHORT")
    );
    assert_same_next_output(&mut a, &mut b, "거부된 instantiate 는 상태를 건드리지 않음");

    // 새 인스턴스는 거부 뒤에도 미인스턴스화 그대로.
    let mut fresh = T::new_zeroed();
    assert_eq!(fresh.instantiate_with_entropy(&[], &[], &[], true), Err("DRBG_ENTROPY_TOO_SHORT"));
    assert_eq!(fresh.state.reseed_counter, 0);
    let mut out = [0xEEu8; 16];
    assert_eq!(fresh.generate(&mut out, &[]), Err("DRBG_NOT_INSTANTIATED"));
    assert_eq!(out, [0xEEu8; 16]);

    // 정확히 하한(32)이면 허용.
    fresh.instantiate_with_entropy(&[0x77u8; 32], &[], &[], true).expect("하한 길이 허용");
    assert_eq!(fresh.state.reseed_counter, 1);
}

#[test]
fn short_entropy_reseed_is_rejected_without_state_change() {
    let (mut a, mut b) = twins();
    for short in [0usize, 1, 16, 31] {
        assert_eq!(
            a.reseed_with_entropy(&vec![0x77u8; short], b"addl"),
            Err("DRBG_ENTROPY_TOO_SHORT"),
            "entropy {short} byte"
        );
    }
    // 긴 additional_input 이 entropy 를 대신할 수 없다.
    assert_eq!(a.reseed_with_entropy(&[], &[0x5A; 64]), Err("DRBG_ENTROPY_TOO_SHORT"));
    // PR 경로도 같은 검사를 거친다 — 출력 없음.
    let mut out = [0xEEu8; 16];
    assert_eq!(a.generate_with_pr(&mut out, &[0x77u8; 31], &[]), Err("DRBG_ENTROPY_TOO_SHORT"));
    assert_eq!(out, [0xEEu8; 16]);
    assert_same_next_output(&mut a, &mut b, "거부된 reseed 는 상태를 건드리지 않음");

    // 정확히 하한이면 허용, 두 인스턴스는 여전히 같은 길을 간다.
    a.reseed_with_entropy(&[0x77u8; 32], &[]).expect("하한 길이 허용");
    b.reseed_with_entropy(&[0x77u8; 32], &[]).unwrap();
    assert_same_next_output(&mut a, &mut b, "하한 길이 reseed");
}

/// 하한은 백엔드별 KEYLEN (= security strength / 8) — 11 종 전부.
fn check_entropy_floor<B: crate::rng::drbg::DrbgBlockCipher>() {
    let floor = B::KEYLEN;
    let mut d: Drbg<B> = Drbg::new_zeroed();
    assert_eq!(
        d.instantiate_with_entropy(&vec![0x3Cu8; floor - 1], &[0u8; 16], &[], true),
        Err("DRBG_ENTROPY_TOO_SHORT"),
        "{:?} instantiate floor-1",
        B::KIND
    );
    assert_eq!(d.state.reseed_counter, 0, "{:?}", B::KIND);
    d.instantiate_with_entropy(&vec![0x3Cu8; floor], &[0u8; 16], &[], true)
        .unwrap_or_else(|e| panic!("{:?} instantiate floor: {e}", B::KIND));
    assert_eq!(
        d.reseed_with_entropy(&vec![0x3Cu8; floor - 1], &[]),
        Err("DRBG_ENTROPY_TOO_SHORT"),
        "{:?} reseed floor-1",
        B::KIND
    );
    d.reseed_with_entropy(&vec![0x3Cu8; floor], &[])
        .unwrap_or_else(|e| panic!("{:?} reseed floor: {e}", B::KIND));
}

#[test]
fn entropy_floor_is_security_strength_for_every_backend() {
    use crate::core::aes::{AesKey128, AesKey192};
    use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
    use crate::core::hight::HightKey128;
    use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};
    use crate::core::seed::SeedKey128;

    check_entropy_floor::<AesKey128>();
    check_entropy_floor::<AesKey192>();
    check_entropy_floor::<AesKey256>();
    check_entropy_floor::<LeaKey128>();
    check_entropy_floor::<LeaKey192>();
    check_entropy_floor::<LeaKey256>();
    check_entropy_floor::<AriaKey128>();
    check_entropy_floor::<AriaKey192>();
    check_entropy_floor::<AriaKey256>();
    check_entropy_floor::<SeedKey128>();
    check_entropy_floor::<HightKey128>();
}

/// no-DF 는 entropy 가 정확히 seedlen 이어야 하므로 하한은 자동 충족 — 기존 오류 코드 유지.
#[test]
fn no_df_short_entropy_keeps_its_own_error_code() {
    let mut d = T::new_zeroed();
    assert_eq!(d.instantiate_with_entropy(&[], &[], &[], false), Err("NO_DF_ENTROPY_LEN_MISMATCH"));
    d.instantiate_with_entropy(&[0x21u8; 48], &[], &[], false).unwrap();
    assert_eq!(d.reseed_with_entropy(&[], &[]), Err("NO_DF_ENTROPY_LEN_MISMATCH"));
}

// --- Round 4 / DRBG-1: reseed() 엔트로피 주입 seam ---

/// RCT 가 발화하지 않는 비상수 패턴 (연속 동일 바이트 없음).
fn ramp32(start: u8, step: u8) -> [u8; 32] {
    let mut a = [0u8; 32];
    for (i, b) in a.iter_mut().enumerate() {
        *b = start.wrapping_add((i as u8).wrapping_mul(step));
    }
    a
}

#[test]
fn reseed_health_failure_faults_and_destroys_the_instance() {
    // 상수 스트림은 5번째 샘플에서 RCT 실패 → 오류 보고 + 인스턴스는 영구 결함 상태.
    // (과거: Key/V/counter 를 그대로 두어, 건전성 시험에 실패한 엔트로피원 위에서 계속
    //  generate 할 수 있었다 — 영구성은 엔진 FSM 에만 의존.)
    let mut drbg = T::new_zeroed();
    drbg.instantiate_with_entropy(&[0xAB; 48], &[], &[], true).unwrap();
    drbg.previous_block.copy_from_slice(&[0xEE; 16]);

    assert_eq!(
        drbg.seed_from_entropy(&[0u8; 32], None, &[0u8; 16]),
        Err("ENTROPY_HEALTH_TEST_FAILED")
    );
    assert!(drbg.is_faulted(), "건전성 시험 실패 → sticky 결함");
    assert_eq!(drbg.state.key.as_ref(), &[0u8; 32][..], "Key 소거");
    assert_eq!(drbg.state.v.as_ref(), &[0u8; 16][..], "V 소거");
    assert_eq!(drbg.state.reseed_counter, 0, "미인스턴스화 표식");
    assert_eq!(drbg.previous_block.as_ref(), &[0u8; 16][..], "직전 출력 블록 소거");

    // 정상 엔트로피를 줘도 되살아나지 않는다.
    assert_eq!(
        drbg.seed_from_entropy(&ramp32(1, 7), None, &[0u8; 16]),
        Err("DRBG_FAULTED")
    );
    let mut out = [0xEEu8; 16];
    assert_eq!(drbg.generate(&mut out, &[]), Err("DRBG_NOT_INSTANTIATED"));
    assert_eq!(out, [0xEEu8; 16]);
}

#[test]
fn reseed_health_failure_on_hw_half_is_reported() {
    // 커널 절반은 정상, RDRAND 절반이 고정값 → HW 쪽 시험에서 실패해야 한다.
    let mut drbg = T::new_zeroed();
    let kernel = ramp32(1, 7);
    assert_eq!(
        drbg.seed_from_entropy(&kernel, Some(&[0x77u8; 32]), &[0u8; 16]),
        Err("ENTROPY_HEALTH_TEST_FAILED")
    );
    assert_eq!(drbg.state.reseed_counter, 0, "실패 시 인스턴스화되지 않음");
}

#[test]
fn seed_from_entropy_mixes_hw() {
    // 같은 kernel/nonce 에 HW 엔트로피 유무만 다르면 Key 가 달라야 한다 (혼합 확인).
    // 건전성 시험 상태를 공유하지 않도록 인스턴스를 분리한다.
    let kernel = ramp32(1, 7);
    let hw = ramp32(0x80, 11);
    let nonce = [0x3Cu8; 16];

    let mut with_hw = T::new_zeroed();
    with_hw.seed_from_entropy(&kernel, Some(&hw), &nonce).unwrap();
    let mut without_hw = T::new_zeroed();
    without_hw.seed_from_entropy(&kernel, None, &nonce).unwrap();

    assert_ne!(with_hw.state.key, without_hw.state.key, "HW 엔트로피가 seed 에 혼합");
    assert_eq!(with_hw.state.reseed_counter, 1);
    assert_eq!(without_hw.state.reseed_counter, 1);

    // 결정성: 같은 입력이면 같은 상태.
    let mut twin = T::new_zeroed();
    twin.seed_from_entropy(&kernel, Some(&hw), &nonce).unwrap();
    assert_eq!(twin.state.key, with_hw.state.key);
    assert_eq!(twin.state.v, with_hw.state.v);
}

#[test]
fn seed_from_entropy_matches_instantiate_with_same_material() {
    // reseed 혼합은 Update(df(kernel || hw || nonce)) — 0 상태에서 시작하면 같은
    // 바이트열로 instantiate_with_entropy(use_df) 한 것과 같아야 한다 (연결 순서 고정).
    let kernel = ramp32(1, 7);
    let hw = ramp32(0x80, 11);
    let nonce = [0x3Cu8; 16];

    let mut a = T::new_zeroed();
    a.seed_from_entropy(&kernel, Some(&hw), &nonce).unwrap();

    let mut material = Vec::new();
    material.extend_from_slice(&kernel);
    material.extend_from_slice(&hw);
    let mut b = T::new_zeroed();
    b.instantiate_with_entropy(&material, &nonce, &[], true).unwrap();

    assert_eq!(a.state.key, b.state.key);
    assert_eq!(a.state.v, b.state.v);
}

// --- sticky 결함 상태 (5차: DRBG 자체의 영구 오류) ---

/// CRNGT 로 결함이 난 인스턴스를 만든다 (`crngt_failure_is_sticky` 와 같은 기법).
fn crngt_faulted_instance() -> T {
    let seed = [0x5Au8; 48];
    let mut a = T::new_zeroed();
    a.instantiate_with_entropy(&seed, &[], &[], true).unwrap();
    let mut first_block = [0u8; 16];
    a.generate(&mut first_block, &[]).unwrap();

    let mut b = T::new_zeroed();
    b.instantiate_with_entropy(&seed, &[], &[], true).unwrap();
    b.previous_block.copy_from_slice(&first_block);
    let mut out = [0u8; 16];
    assert_eq!(b.generate(&mut out, &[]), Err("CRITICAL_RNG_FAILURE_CRNGT"));
    b
}

fn assert_destroyed(d: &T) {
    assert!(d.is_faulted());
    assert_eq!(d.state.key.as_ref(), &[0u8; 32][..], "Key 소거");
    assert_eq!(d.state.v.as_ref(), &[0u8; 16][..], "V 소거");
    assert_eq!(d.state.reseed_counter, 0, "미인스턴스화 표식");
    assert_eq!(d.previous_block.as_ref(), &[0u8; 16][..], "직전 출력 블록 소거");
}

#[test]
fn new_instance_is_not_faulted_and_deterministic_paths_work() {
    let mut d = T::new_zeroed();
    assert!(!d.is_faulted());
    d.instantiate_with_entropy(&[0xAB; 48], &[], &[], true).unwrap();
    d.reseed_with_entropy(&[0xCD; 48], &[]).unwrap();
    let mut out = [0u8; 16];
    d.generate(&mut out, &[]).unwrap();
    d.generate_with_pr(&mut out, &[0xEF; 48], &[]).unwrap();
    assert!(!d.is_faulted());
}

#[test]
fn crngt_fault_refuses_reseed_instantiate_and_generate_forever() {
    // 과거: CRNGT 뒤 `reseed()` 가 같은 인스턴스를 새 엔트로피로 되살릴 수 있었다.
    let mut b = crngt_faulted_instance();
    assert_destroyed(&b);

    assert_eq!(b.reseed(), Err("DRBG_FAULTED"), "운영 reseed 로 되살릴 수 없다");
    assert_eq!(b.reseed_with_entropy(&[0xAB; 48], &[]), Err("DRBG_FAULTED"));
    assert_eq!(
        b.instantiate_with_entropy(&[0xAB; 48], &[], &[], true),
        Err("DRBG_FAULTED")
    );
    assert_eq!(
        b.instantiate_with_entropy(&[0xAB; 48], &[], &[], false),
        Err("DRBG_FAULTED")
    );
    assert_eq!(
        b.seed_from_entropy(&ramp32(1, 7), None, &[0u8; 16]),
        Err("DRBG_FAULTED")
    );
    let mut out = [0xEEu8; 16];
    assert_eq!(b.generate(&mut out, &[]), Err("DRBG_NOT_INSTANTIATED"));
    assert_eq!(b.generate_with_auto_reseed(&mut out, &[]), Err("DRBG_NOT_INSTANTIATED"));
    assert_eq!(b.generate_with_pr(&mut out, &[0xAB; 48], &[]), Err("DRBG_FAULTED"));
    assert_eq!(out, [0xEEu8; 16], "거부 시 버퍼 불변");
    assert_destroyed(&b);
}

#[test]
fn wipe_and_fault_destroys_a_live_instance() {
    let mut d = T::new_zeroed();
    d.instantiate_with_entropy(&[0xAB; 48], &[], &[], true).unwrap();
    let mut out = [0u8; 32];
    d.generate(&mut out, &[]).unwrap();
    assert_ne!(d.state.key.as_ref(), &[0u8; 32][..]);

    d.wipe_and_fault();
    assert_destroyed(&d);
    assert_eq!(d.reseed(), Err("DRBG_FAULTED"));
    // 멱등.
    d.wipe_and_fault();
    assert_destroyed(&d);
}

#[test]
fn fault_flag_alone_blocks_generate_even_with_live_state() {
    // 심층 방어: 결함 표식은 Key/V 소거와 독립적으로 generate 를 막는다.
    let mut d = T::new_zeroed();
    d.instantiate_with_entropy(&[0xAB; 48], &[], &[], true).unwrap();
    d.force_fault_flag_for_test();
    let mut out = [0xEEu8; 16];
    assert_eq!(d.generate(&mut out, &[]), Err("DRBG_FAULTED"));
    assert_eq!(d.generate_with_auto_reseed(&mut out, &[]), Err("DRBG_FAULTED"));
    assert_eq!(out, [0xEEu8; 16]);
}

// Reseed is not Instantiate (SP 800-90A §9.2): on a never-instantiated instance
// (Key = V = 0, reseed_counter = 0) it must fail and leave the instance uninstantiated,
// otherwise the `DRBG_NOT_INSTANTIATED` guard in `generate` is bypassed.
#[test]
fn reseed_with_entropy_rejects_uninstantiated_instance() {
    let mut d: T = Drbg::new_zeroed();
    let mut out = [0xEEu8; 16];
    assert_eq!(d.generate(&mut out, &[]), Err("DRBG_NOT_INSTANTIATED"));

    assert_eq!(d.reseed_with_entropy(&[0x55; 32], &[]), Err("DRBG_NOT_INSTANTIATED"));
    assert_eq!(d.peek_reseed_counter_for_test(), 0);
    assert_eq!(d.generate(&mut out, &[]), Err("DRBG_NOT_INSTANTIATED"));

    assert_eq!(d.generate_with_pr(&mut out, &[0x55; 32], &[]), Err("DRBG_NOT_INSTANTIATED"));
    assert_eq!(d.peek_reseed_counter_for_test(), 0);
    assert_eq!(out, [0xEEu8; 16]);
}

// The CRNGT block comparison (`ct_block_eq`) folds every byte instead of using slice `==`.
// A timing test is not practical here; this pins the result for a difference at every
// byte position and bit, for both block sizes in use (8 and 16), and for equal blocks.
#[test]
fn crngt_block_compare_detects_a_difference_at_every_position() {
    for len in [8usize, 16] {
        let a: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37) ^ 0xA5).collect();
        assert!(ct_block_eq(&a, &a.clone()));
        for pos in 0..len {
            for bit in 0..8 {
                let mut b = a.clone();
                b[pos] ^= 1 << bit;
                assert!(!ct_block_eq(&a, &b), "len {len} pos {pos} bit {bit}");
            }
        }
    }
    assert!(ct_block_eq(&[], &[]));
    assert!(!ct_block_eq(&[0u8; 8], &[0u8; 16]));
}

// no-DF Instantiate has no nonce input (SP 800-90A §10.2.1.3.1). A non-empty nonce used
// to be accepted and dropped, so two callers with different nonces got the same stream.
#[test]
fn no_df_instantiate_rejects_a_nonce_it_would_ignore() {
    let mut d: Drbg<crate::core::aes::AesKey128> = Drbg::new_zeroed();
    assert_eq!(
        d.instantiate_with_entropy(&[0x11; 32], &[0x01], &[], false),
        Err("NO_DF_NONCE_NOT_SUPPORTED")
    );
    // Rejected before any state change: still uninstantiated.
    assert_eq!(d.peek_reseed_counter_for_test(), 0);
    // Empty nonce (the only form the no-DF vectors use) is unchanged.
    d.instantiate_with_entropy(&[0x11; 32], &[], &[], false).unwrap();
}
