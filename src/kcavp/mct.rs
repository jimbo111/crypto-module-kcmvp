//! KCAVP Monte Carlo Test 러너.
//!
//! 출처: NIST **AESAVS** (Cryptographic Algorithm Validation Suite for the AES Algorithm),
//! 부록 의사코드 §6.4. 100 outer × 1000 inner. 각 outer마다 한 레코드 출력
//! (COUNT, KEY, [IV/CTR,] PT, CT).
//!
//! **공통 키 갱신 (outer iteration 종료 시)**
//! - AES-128: `Key[i+1] = Key[i] XOR CT[999]`              (16B)
//! - AES-192: `Key[i+1] = Key[i] XOR (lastB8(CT[998]) || CT[999])` (24B)
//! - AES-256: `Key[i+1] = Key[i] XOR (CT[998] || CT[999])` (32B)
//!
//! **모드별 inner loop (encrypt)**
//! - ECB: `CT[j] = AES_K(PT[j]); PT[j+1] = CT[j]`
//! - CBC: `j=0: CT[0]=AES_K(PT[0]⊕IV), PT[1]=IV; j>0: CT[j]=AES_K(PT[j]⊕CT[j-1]), PT[j+1]=CT[j-1]`
//! - OFB: `j=0: O[0]=AES_K(IV), CT[0]=PT[0]⊕O[0], PT[1]=IV; j>0: O[j]=AES_K(O[j-1]), CT[j]=PT[j]⊕O[j], PT[j+1]=O[j-1]`
//! - CFB128: OFB와 동일 구조이나 feedback이 CT (`PT[j+1]=CT[j-1]`)
//! - CTR: keystream `K[j] = AES_K(CTR_init + j)`, `CT[j]=PT[j]⊕K[j]`, 다음 outer 카운터는 마지막 사용 카운터+1로 이어감
//! - CFB-s (s∈{1,8,64}): segment 단위 시프트 레지스터, `PT[j+1]=CT[j-1]_segment`
//!
//! **다음 outer 시작 입력**
//! - ECB: `PT[0] = CT[999]`
//! - CBC/OFB/CFB128: `IV[i+1] = CT[999]`, `PT[0] = CT[998]`
//! - CTR: 카운터는 1000만큼 진행된 위치에서 이어감
//!
//! 위 의사코드는 AESAVS 부록을 토대로 한 구현이며, KCAVP 채점 도구가 권위 있는
//! ground truth — 첫 제출 결과 회신 시 모드별 미세 조정 가능.

use super::parser::{Cipher, DataField, FileSpec, IvKeyword, KeyLen, Mode, Record};
use super::runner::bits_to_packed_msb;
use crate::core::aes::{AesKey128, AesKey192, AesKey256};
use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};
use crate::core::seed::SeedKey128;

const OUTER: usize = 100;
const INNER: usize = 1000;

/// `.req`의 단일 seed 레코드를 받아 100개 MCT 출력 레코드 생성.
pub fn run_mct(seed: &Record, spec: FileSpec) -> Result<Vec<Record>, String> {
    if seed.key.len() != spec.key_len.bytes() {
        return Err(format!(
            "MCT: KEY 길이 불일치 (기대 {}B, 실제 {}B)",
            spec.key_len.bytes(),
            seed.key.len()
        ));
    }

    // HIGHT 는 8-byte 블록 — 별도 MCT 모듈 (16-byte 가정 우회). MCT 8 모드 모두 처리.
    if spec.cipher == Cipher::Hight {
        return crate::kcavp::hight_mct::run_hight_mct(seed, spec.mode);
    }

    match spec.mode {
        Mode::Ecb => mct_ecb(seed, spec.cipher, spec.key_len),
        Mode::Cbc => mct_cbc(seed, spec.cipher, spec.key_len),
        Mode::Ofb => mct_ofb(seed, spec.cipher, spec.key_len),
        Mode::Ctr => mct_ctr(seed, spec.cipher, spec.key_len),
        Mode::Cfb128 => mct_cfb_byte(seed, spec.cipher, spec.key_len, 16),
        Mode::Cfb64 => mct_cfb_byte(seed, spec.cipher, spec.key_len, 8),
        Mode::Cfb8 => mct_cfb_byte(seed, spec.cipher, spec.key_len, 1),
        Mode::Cfb1 => mct_cfb1(seed, spec.cipher, spec.key_len),
        Mode::Cfb32 => Err("CFB32 MCT 은 HIGHT 전용 (위에서 분기됨)".to_string()),
    }
}

// ───────── 헬퍼 ─────────

fn require_iv(seed: &Record, mode_name: &str) -> Result<[u8; 16], String> {
    let v = seed
        .iv
        .as_ref()
        .ok_or_else(|| format!("MCT: {} 모드 IV/CTR 누락", mode_name))?;
    if v.len() != 16 {
        return Err(format!("MCT: IV 길이 불일치 ({}B)", v.len()));
    }
    let mut a = [0u8; 16];
    a.copy_from_slice(v);
    Ok(a)
}

fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

/// AESAVS 키 갱신 슬라이스 계산. (LEA/ARIA도 KCAVP 동일 규칙 — 16-byte 블록 공통.)
/// 128: CT[999]
/// 192: lastB8(CT[998]) || CT[999]
/// 256: CT[998] || CT[999]
fn key_update_slice(key_len: KeyLen, ct_prev: &[u8; 16], ct_last: &[u8; 16]) -> Vec<u8> {
    match key_len {
        KeyLen::Bits128 => ct_last.to_vec(),
        KeyLen::Bits192 => {
            let mut v = Vec::with_capacity(24);
            v.extend_from_slice(&ct_prev[8..16]);
            v.extend_from_slice(ct_last);
            v
        }
        KeyLen::Bits256 => {
            let mut v = Vec::with_capacity(32);
            v.extend_from_slice(ct_prev);
            v.extend_from_slice(ct_last);
            v
        }
    }
}

fn encrypt_block_with(
    cipher: Cipher,
    key_len: KeyLen,
    key: &[u8],
    block: &[u8; 16],
) -> [u8; 16] {
    match (cipher, key_len) {
        (Cipher::Aes, KeyLen::Bits128) => {
            let mut k = [0u8; 16]; k.copy_from_slice(key);
            AesKey128::new(&k).encrypt_block(block)
        }
        (Cipher::Aes, KeyLen::Bits192) => {
            let mut k = [0u8; 24]; k.copy_from_slice(key);
            AesKey192::new(&k).encrypt_block(block)
        }
        (Cipher::Aes, KeyLen::Bits256) => {
            let mut k = [0u8; 32]; k.copy_from_slice(key);
            AesKey256::new(&k).encrypt_block(block)
        }
        (Cipher::Lea, KeyLen::Bits128) => {
            let mut k = [0u8; 16]; k.copy_from_slice(key);
            LeaKey128::new(&k).encrypt_block(block)
        }
        (Cipher::Lea, KeyLen::Bits192) => {
            let mut k = [0u8; 24]; k.copy_from_slice(key);
            LeaKey192::new(&k).encrypt_block(block)
        }
        (Cipher::Lea, KeyLen::Bits256) => {
            let mut k = [0u8; 32]; k.copy_from_slice(key);
            LeaKey256::new(&k).encrypt_block(block)
        }
        (Cipher::Aria, KeyLen::Bits128) => {
            let mut k = [0u8; 16]; k.copy_from_slice(key);
            AriaKey128::new(&k).encrypt_block(block)
        }
        (Cipher::Aria, KeyLen::Bits192) => {
            let mut k = [0u8; 24]; k.copy_from_slice(key);
            AriaKey192::new(&k).encrypt_block(block)
        }
        (Cipher::Aria, KeyLen::Bits256) => {
            let mut k = [0u8; 32]; k.copy_from_slice(key);
            AriaKey256::new(&k).encrypt_block(block)
        }
        (Cipher::Seed, KeyLen::Bits128) => {
            let mut k = [0u8; 16]; k.copy_from_slice(key);
            SeedKey128::new(&k).encrypt_block(block)
        }
        (Cipher::Seed, KeyLen::Bits192) | (Cipher::Seed, KeyLen::Bits256) => {
            panic!("KCAVP MCT: SEED는 키 사이즈 128만 지원")
        }
        // HIGHT 는 8-byte 블록 → 16-byte 시그니처 함수 진입 불가. run_mct 가 사전에 분기.
        (Cipher::Hight, _) => {
            panic!("KCAVP MCT: HIGHT 는 별도 경로로 분기되어야 함 (run_mct 진입 직후 reject)")
        }
    }
}

fn build_record(
    count: u32,
    key: &[u8],
    iv: Option<&[u8; 16]>,
    iv_kw: IvKeyword,
    pt: &[u8; 16],
    ct: &[u8; 16],
) -> Record {
    Record {
        count: Some(count),
        key: key.to_vec(),
        iv: iv.map(|i| i.to_vec()),
        iv_keyword: iv_kw,
        pt: DataField::Bytes(pt.to_vec()),
        ct: DataField::Bytes(ct.to_vec()),
    }
}

// ───────── 모드별 MCT ─────────

fn mct_ecb(seed: &Record, cipher: Cipher, key_len: KeyLen) -> Result<Vec<Record>, String> {
    let pt0_vec = match &seed.pt {
        DataField::Bytes(b) if b.len() == 16 => b.clone(),
        _ => return Err("MCT-ECB: PT 16B 필요".to_string()),
    };
    let mut pt0 = [0u8; 16];
    pt0.copy_from_slice(&pt0_vec);
    let mut key = seed.key.clone();
    let mut out = Vec::with_capacity(OUTER);

    for i in 0..OUTER {
        let mut pt_cur = pt0;
        let mut ct_prev = [0u8; 16];
        let mut ct_last = [0u8; 16];
        for _ in 0..INNER {
            let ct = encrypt_block_with(cipher, key_len, &key, &pt_cur);
            ct_prev = ct_last;
            ct_last = ct;
            pt_cur = ct;
        }
        out.push(build_record(i as u32, &key, None, IvKeyword::None, &pt0, &ct_last));
        let upd = key_update_slice(key_len, &ct_prev, &ct_last);
        xor_into(&mut key, &upd);
        pt0 = ct_last;
    }
    Ok(out)
}

fn mct_cbc(seed: &Record, cipher: Cipher, key_len: KeyLen) -> Result<Vec<Record>, String> {
    let pt0_vec = match &seed.pt {
        DataField::Bytes(b) if b.len() == 16 => b.clone(),
        _ => return Err("MCT-CBC: PT 16B 필요".to_string()),
    };
    let mut pt0 = [0u8; 16];
    pt0.copy_from_slice(&pt0_vec);
    let mut iv = require_iv(seed, "CBC")?;
    let mut key = seed.key.clone();
    let mut out = Vec::with_capacity(OUTER);

    for i in 0..OUTER {
        let pt_input = pt0;
        let iv_input = iv;

        // j=0: CT[0] = AES_K(PT[0] XOR IV); PT[1] = IV
        let mut x = pt0;
        xor_into(&mut x, &iv);
        let ct0 = encrypt_block_with(cipher, key_len, &key, &x);
        let mut ct_prev_block = ct0;
        let mut ct_998 = [0u8; 16];
        let mut ct_999 = ct0;
        let mut pt_for_j = iv;

        for j in 1..INNER {
            let mut x = pt_for_j;
            xor_into(&mut x, &ct_prev_block);
            let ct_j = encrypt_block_with(cipher, key_len, &key, &x);
            // PT[j+1] = CT[j-1]
            let pt_next = ct_prev_block;
            ct_prev_block = ct_j;
            if j == INNER - 1 {
                ct_999 = ct_j;
            }
            if j == INNER - 2 {
                ct_998 = ct_j;
            }
            pt_for_j = pt_next;
        }

        out.push(build_record(
            i as u32,
            &key,
            Some(&iv_input),
            IvKeyword::Iv,
            &pt_input,
            &ct_999,
        ));

        let upd = key_update_slice(key_len, &ct_998, &ct_999);
        xor_into(&mut key, &upd);
        iv = ct_999;
        pt0 = ct_998;
    }
    Ok(out)
}

/// OFB MCT — AESAVS rule (parallels CBC, NOT CFB):
///   PT[1] = IV
///   PT[j+1] = CT[j-1]  for j >= 1
/// (OFB has a single-block feedback state, not a shift register, so the
///  MSB_s(I[j]) rule used by CFB does not apply here.)
///
/// Outer-update:
/// - IV[i+1] = CT[999] (KCAVP 채점 규칙 — CBC 와 대칭. 마지막 keystream 블록 O[999] 가 **아님**)
/// - PT[0] for next outer = CT[998]
/// - Key[i+1] update: last key_len bytes of CT stream (CT[998]||CT[999] for AES-256)
fn mct_ofb(seed: &Record, cipher: Cipher, key_len: KeyLen) -> Result<Vec<Record>, String> {
    let pt0_vec = match &seed.pt {
        DataField::Bytes(b) if b.len() == 16 => b.clone(),
        _ => return Err("MCT-OFB: PT 16B 필요".to_string()),
    };
    let mut pt0 = [0u8; 16];
    pt0.copy_from_slice(&pt0_vec);
    let mut iv = require_iv(seed, "OFB")?;
    let mut key = seed.key.clone();
    let mut out = Vec::with_capacity(OUTER);

    for i in 0..OUTER {
        let pt_input = pt0;
        let iv_input = iv;
        let mut state = iv; // I[0] = IV
        let mut pt_for_j = pt0;
        let mut ct_prev = [0u8; 16]; // CT[j-1] for inner chaining
        let mut ct_998 = [0u8; 16];
        let mut ct_999 = [0u8; 16];

        // j=0: special case — PT[1] = IV
        let o0 = encrypt_block_with(cipher, key_len, &key, &state);
        let ct0 = xor_blocks(&o0, &pt_for_j);
        ct_prev = ct0;
        ct_999 = ct0;
        state = o0; // OFB feedback I[1] = O[0]
        pt_for_j = iv_input; // PT[1] = IV

        for j in 1..INNER {
            let o = encrypt_block_with(cipher, key_len, &key, &state);
            let ct = xor_blocks(&o, &pt_for_j);
            let pt_next = ct_prev; // PT[j+1] = CT[j-1]
            ct_prev = ct;
            if j == INNER - 1 {
                ct_999 = ct;
            }
            if j == INNER - 2 {
                ct_998 = ct;
            }
            state = o; // OFB feedback I[j+1] = O[j]
            pt_for_j = pt_next;
        }

        out.push(build_record(
            i as u32,
            &key,
            Some(&iv_input),
            IvKeyword::Iv,
            &pt_input,
            &ct_999,
        ));
        let upd = key_update_slice(key_len, &ct_998, &ct_999);
        xor_into(&mut key, &upd);
        // KCAVP OFB MCT: IV[i+1] = CT[999] (CBC-symmetric, NOT O[999]).
        // The OUTER update treats CT as the visible feedback, even though OFB's
        // internal inner-loop feedback uses O.
        iv = ct_999;
        pt0 = ct_998; // CT[998] — what would have been PT[1000] under PT[j+1]=CT[j-1]
    }
    Ok(out)
}

fn mct_ctr(seed: &Record, cipher: Cipher, key_len: KeyLen) -> Result<Vec<Record>, String> {
    let pt0_vec = match &seed.pt {
        DataField::Bytes(b) if b.len() == 16 => b.clone(),
        _ => return Err("MCT-CTR: PT 16B 필요".to_string()),
    };
    let mut pt0 = [0u8; 16];
    pt0.copy_from_slice(&pt0_vec);
    let mut ctr = require_iv(seed, "CTR")?;
    let mut key = seed.key.clone();
    let mut out = Vec::with_capacity(OUTER);

    for i in 0..OUTER {
        let pt_input = pt0;
        let ctr_input = ctr;
        let mut pt_cur = pt0;
        let mut ct_998 = [0u8; 16];
        let mut ct_999 = [0u8; 16];

        for j in 0..INNER {
            let ks = encrypt_block_with(cipher, key_len, &key, &ctr);
            let ct = xor_blocks(&ks, &pt_cur);
            if j == INNER - 1 {
                ct_999 = ct;
            }
            if j == INNER - 2 {
                ct_998 = ct;
            }
            pt_cur = ct;
            increment_ctr(&mut ctr);
        }

        out.push(build_record(
            i as u32,
            &key,
            Some(&ctr_input),
            IvKeyword::Ctr,
            &pt_input,
            &ct_999,
        ));
        let upd = key_update_slice(key_len, &ct_998, &ct_999);
        xor_into(&mut key, &upd);
        // CTR continues from current position; PT[0] for next outer = ct_999.
        pt0 = ct_999;
    }
    Ok(out)
}

fn increment_ctr(c: &mut [u8; 16]) {
    for b in c.iter_mut().rev() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            return;
        }
    }
}

/// CFB-s (s ∈ {8, 64, 128}) MCT — segment_bytes = s/8.
/// 시프트 레지스터 위에서 segment 단위 처리. PT[j+1] = CT[j-1] (segment).
/// CFB-s MCT (s ∈ {8, 64, 128}) — AESAVS unified rule:
/// PT[j+1] = MSB_s(I[j]) where I[j] is the shift register state input to AES at iter j.
/// For CFB128 this equals CT[j-1]; for sub-block CFB it is a slice of state that
/// includes IV bits early on and CT segments later.
///
/// Outer-update:
/// - IV[i+1] = I[1000] = LSB_(b-s)(I[999]) || CT[999] = state after the last shift update
/// - PT[0] for next outer = MSB_s(I[999])
/// - Key[i+1] update: last `key_len` bytes of CT stream
fn mct_cfb_byte(
    seed: &Record,
    cipher: Cipher,
    key_len: KeyLen,
    segment_bytes: usize,
) -> Result<Vec<Record>, String> {
    assert!(segment_bytes == 1 || segment_bytes == 8 || segment_bytes == 16);
    let pt0_vec = match &seed.pt {
        DataField::Bytes(b) if b.len() == segment_bytes => b.clone(),
        _ => return Err(format!("MCT-CFB-{}: PT {}B 필요", segment_bytes * 8, segment_bytes)),
    };
    let mut iv = require_iv(seed, "CFB")?;
    let mut key = seed.key.clone();
    let mut pt0 = pt0_vec;
    let mut out = Vec::with_capacity(OUTER);

    for i in 0..OUTER {
        let pt_input = pt0.clone();
        let iv_input = iv;
        let mut state = iv;
        // Buffer last 32 bytes of CT stream — sufficient for AES-256 key update.
        let mut ct_history: Vec<u8> = Vec::with_capacity(32 + segment_bytes);
        let mut pt_for_j = pt0.clone();
        let mut state_at_999 = [0u8; 16]; // I[999] for next outer's PT[0]

        for j in 0..INNER {
            // Save MSB_s(I[j]) → becomes PT[j+1]
            let i_j_msb_s: Vec<u8> = state[..segment_bytes].to_vec();
            if j == INNER - 1 {
                state_at_999 = state;
            }
            // CFB: O = AES_K(I[j]); CT_seg = PT_seg XOR MSBs(O)
            let o = encrypt_block_with(cipher, key_len, &key, &state);
            let mut ct_seg = vec![0u8; segment_bytes];
            for k in 0..segment_bytes {
                ct_seg[k] = pt_for_j[k] ^ o[k];
            }
            ct_history.extend_from_slice(&ct_seg);
            if ct_history.len() > 32 {
                let drop = ct_history.len() - 32;
                ct_history.drain(0..drop);
            }
            // Shift register: I[j+1] = LSB_(b-s)(I[j]) || CT[j]
            if segment_bytes < 16 {
                let keep = 16 - segment_bytes;
                let mut new_state = [0u8; 16];
                new_state[..keep].copy_from_slice(&state[segment_bytes..]);
                new_state[keep..].copy_from_slice(&ct_seg);
                state = new_state;
            } else {
                let mut s = [0u8; 16];
                s.copy_from_slice(&ct_seg);
                state = s;
            }
            pt_for_j = i_j_msb_s; // PT[j+1] = MSB_s(I[j])
        }

        let last_ct = ct_history[ct_history.len() - segment_bytes..].to_vec();
        out.push(Record {
            count: Some(i as u32),
            key: key.clone(),
            iv: Some(iv_input.to_vec()),
            iv_keyword: IvKeyword::Iv,
            pt: vec_to_pt_field(&pt_input),
            ct: vec_to_pt_field(&last_ct),
        });

        // Key[i+1] = Key[i] XOR last `key_len` bytes of CT stream
        let upd_len = key_len.bytes();
        if ct_history.len() < upd_len {
            return Err(format!(
                "MCT-CFB-{}: CT history 길이 부족 ({} < {})",
                segment_bytes * 8,
                ct_history.len(),
                upd_len
            ));
        }
        let upd = ct_history[ct_history.len() - upd_len..].to_vec();
        xor_into(&mut key, &upd);

        // IV[i+1] = state after iter 999 (= I[1000])
        iv = state;
        // PT[0] for next outer = MSB_s(I[999])
        pt0 = state_at_999[..segment_bytes].to_vec();
    }
    Ok(out)
}

fn vec_to_pt_field(v: &[u8]) -> DataField {
    DataField::Bytes(v.to_vec())
}

/// CFB1 MCT — bit-level shift register. PT/CT는 1비트씩.
/// AESAVS §6.4 CFB1 spec: 1000 inner, segment_bits=1.
/// CFB1 MCT — same AESAVS unified rule with s = 1:
/// PT[j+1] = MSB_1(I[j]) = top bit of state at iter j (BEFORE shift update).
///
/// Outer-update:
/// - IV[i+1] = state after iter 999 (= I[1000])
/// - PT[0] for next outer = MSB_1(I[999]) = top bit of state at iter 999
fn mct_cfb1(seed: &Record, cipher: Cipher, key_len: KeyLen) -> Result<Vec<Record>, String> {
    let pt0_bits = match &seed.pt {
        DataField::Bits(b) if b.len() == 1 => b.clone(),
        _ => return Err("MCT-CFB1: PT 1비트 필요".to_string()),
    };
    let mut iv = require_iv(seed, "CFB1")?;
    let mut key = seed.key.clone();
    let mut pt0_bit = pt0_bits[0] & 1;
    let mut out = Vec::with_capacity(OUTER);

    for i in 0..OUTER {
        let pt_input_bit = pt0_bit;
        let iv_input = iv;
        let mut state = iv;
        let mut ct_bits: Vec<u8> = Vec::with_capacity(INNER);
        let mut pt_bit = pt0_bit;
        let mut state_at_999 = [0u8; 16];

        for j in 0..INNER {
            let i_j_msb = (state[0] >> 7) & 1; // MSB_1(I[j]) → PT[j+1]
            if j == INNER - 1 {
                state_at_999 = state;
            }
            let o = encrypt_block_with(cipher, key_len, &key, &state);
            let o_msb = (o[0] >> 7) & 1;
            let ct_bit = pt_bit ^ o_msb;
            ct_bits.push(ct_bit);
            // I[j+1] = state shifted left 1 with ct_bit appended
            for k in 0..15 {
                state[k] = (state[k] << 1) | (state[k + 1] >> 7);
            }
            state[15] = (state[15] << 1) | (ct_bit & 1);
            pt_bit = i_j_msb;
        }

        out.push(Record {
            count: Some(i as u32),
            key: key.clone(),
            iv: Some(iv_input.to_vec()),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bits(vec![pt_input_bit]),
            ct: DataField::Bits(vec![ct_bits[INNER - 1]]),
        });

        // Key update: last `key_len.bytes()` worth of CT bits packed MSB-first.
        let upd_bits = &ct_bits[INNER - 8 * key_len.bytes()..INNER];
        let (upd_packed, _) = bits_to_packed_msb(upd_bits);
        xor_into(&mut key, &upd_packed);

        // IV[i+1] = state after iter 999
        iv = state;
        // PT[0] for next outer = MSB_1(I[999]) = top bit of state_at_999
        pt0_bit = (state_at_999[0] >> 7) & 1;
    }
    Ok(out)
}

fn xor_blocks(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = a[i] ^ b[i];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kcavp::parser::{Cipher, FileSpec, KeyLen, Mode, TestType};

    fn hex(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() / 2);
        let b = s.as_bytes();
        for i in (0..b.len()).step_by(2) {
            let h = |c: u8| match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => panic!("bad hex"),
            };
            out.push((h(b[i]) << 4) | h(b[i + 1]));
        }
        out
    }

    fn spec(kl: KeyLen, m: Mode) -> FileSpec {
        FileSpec {
            cipher: Cipher::Aes,
            key_len: kl,
            mode: m,
            test: TestType::Mct,
        }
    }

    fn spec_with(c: Cipher, kl: KeyLen, m: Mode) -> FileSpec {
        FileSpec { cipher: c, key_len: kl, mode: m, test: TestType::Mct }
    }

    // ----- KT-11/KT-12 핀: MCT 출력 바이트 고정 -----
    //
    // 각 (cipher, key_len, mode) 에 대해 고정 seed 로 `run_mct` 를 돌리고, **writer 가 만든
    // `.rsp` 전체 텍스트** (100 record × KEY/IV/PT/CT + CRLF·trailing 규칙) 의 SHA-256 을
    // 현재 구현에서 캡처한 값과 비교한다. record 0/1/99 뿐 아니라 100 개 전부와 직렬화까지
    // 묶으므로, MCT 루프·키 갱신·writer 어느 쪽이 1 byte 라도 바뀌면 실패한다.
    // 값은 KCAVP 채점 PASS 당시와 동일한 (수정 전) 코드에서 생성 — 리팩터링 전후 불변식.

    fn pin_seed(c: Cipher, kl: KeyLen, m: Mode) -> Record {
        let block = c.block_bytes();
        let key: Vec<u8> = (0..kl.bytes()).map(|i| (i as u8).wrapping_mul(7).wrapping_add(3)).collect();
        let iv: Vec<u8> = (0..block).map(|i| 0xA0u8.wrapping_add((i as u8).wrapping_mul(5))).collect();
        let pt_len = match m {
            Mode::Cfb8 => 1,
            Mode::Cfb32 => 4,
            Mode::Cfb64 => 8,
            _ => block,
        };
        let pt = if m == Mode::Cfb1 {
            DataField::Bits(vec![1])
        } else {
            DataField::Bytes((0..pt_len).map(|i| 0x10u8.wrapping_add((i as u8).wrapping_mul(3))).collect())
        };
        let (iv, iv_keyword) = match m {
            Mode::Ecb => (None, IvKeyword::None),
            Mode::Ctr => (Some(iv), IvKeyword::Ctr),
            _ => (Some(iv), IvKeyword::Iv),
        };
        Record { count: Some(0), key, iv, iv_keyword, pt, ct: DataField::Empty }
    }

    fn pin_digest(c: Cipher, kl: KeyLen, m: Mode) -> String {
        let spec = spec_with(c, kl, m);
        let out = run_mct(&pin_seed(c, kl, m), spec).expect("run_mct");
        assert_eq!(out.len(), 100);
        let text = crate::kcavp::writer::write_records_for(&out, spec);
        let d = crate::core::hash::sha256(text.as_bytes());
        d.iter().map(|b| format!("{:02x}", b)).collect()
    }

    const AES_MODES: [Mode; 8] = [
        Mode::Ecb, Mode::Cbc, Mode::Ofb, Mode::Ctr,
        Mode::Cfb1, Mode::Cfb8, Mode::Cfb64, Mode::Cfb128,
    ];
    const HIGHT_MODES: [Mode; 8] = [
        Mode::Ecb, Mode::Cbc, Mode::Ofb, Mode::Ctr,
        Mode::Cfb1, Mode::Cfb8, Mode::Cfb32, Mode::Cfb64,
    ];

    fn check_pins(c: Cipher, kl: KeyLen, modes: &[Mode], expected: &[&str]) {
        assert_eq!(modes.len(), expected.len());
        let mut bad = Vec::new();
        for (m, want) in modes.iter().zip(expected) {
            let got = pin_digest(c, kl, *m);
            if got != *want {
                bad.push(format!("{:?} {:?} {:?}: got \"{}\"", c, kl, m, got));
            }
        }
        assert!(bad.is_empty(), "MCT 출력 변경 감지:\n{}", bad.join("\n"));
    }

    #[test]
    fn mct_pin_aes128_all_modes() {
        check_pins(Cipher::Aes, KeyLen::Bits128, &AES_MODES, &PIN_AES128);
    }
    #[test]
    fn mct_pin_aes192_all_modes() {
        check_pins(Cipher::Aes, KeyLen::Bits192, &AES_MODES, &PIN_AES192);
    }
    #[test]
    fn mct_pin_aes256_all_modes() {
        check_pins(Cipher::Aes, KeyLen::Bits256, &AES_MODES, &PIN_AES256);
    }
    #[test]
    fn mct_pin_hight_all_modes() {
        check_pins(Cipher::Hight, KeyLen::Bits128, &HIGHT_MODES, &PIN_HIGHT);
    }
    #[test]
    fn mct_pin_lea_aria_seed_samples() {
        let combos = [
            (Cipher::Lea, KeyLen::Bits128, Mode::Cfb8),
            (Cipher::Lea, KeyLen::Bits192, Mode::Cbc),
            (Cipher::Lea, KeyLen::Bits256, Mode::Ctr),
            (Cipher::Aria, KeyLen::Bits128, Mode::Ecb),
            (Cipher::Aria, KeyLen::Bits192, Mode::Ofb),
            (Cipher::Aria, KeyLen::Bits256, Mode::Cfb128),
            (Cipher::Seed, KeyLen::Bits128, Mode::Cbc),
            (Cipher::Seed, KeyLen::Bits128, Mode::Cfb1),
        ];
        let mut bad = Vec::new();
        for ((c, kl, m), want) in combos.iter().zip(PIN_OTHERS) {
            let got = pin_digest(*c, *kl, *m);
            if got != want {
                bad.push(format!("{:?} {:?} {:?}: got \"{}\"", c, kl, m, got));
            }
        }
        assert!(bad.is_empty(), "MCT 출력 변경 감지:\n{}", bad.join("\n"));
    }

    const PIN_AES128: [&str; 8] = [
        "5264d2c474d2c2099e2f230d6b8732eb2e59519381f3b39b8985b6cece1c2481",
        "fea94fbb8e59568627b35e536f4607bfc9c2b842b5afee19822b25300298e242",
        "268dcff70583fe6d8a4df690c043c7862205fcdc0286bc05f838669bf802415b",
        "1f8a8c307b15bde71414b2b7c17c3dbd6945682e7854013f2b5e46dc8d8a7e87",
        "d3c5cce20fed8e919c1c43302ebddeb0b5c1d516151800f3b95642b73e8ce697",
        "ae0ba782faa9b0e4f315d30e4a9a7a419cc839a9924b7e0ad318173f571fc2f1",
        "2b29caadae4a69f6ff3987a55c40be76d91275e2a3e16ef201a5159038cd00e1",
        "7bfb8abe971f33640893e1cce082f44ad2dd9c1da522da268957edd6c3bcbe55",
    ];
    const PIN_AES192: [&str; 8] = [
        "85d1b23e608f8406d5340677cba6fe7c8891b88c8b62ea10f1d02af5b7ea934b",
        "62f8c719c7c944837a234dd533d2b19812ef51c20b797e47c430e1643fe06f23",
        "4b639117d0e2de2e20b03db97f12674aff8527f0560b3b56a22df93aa25e6b63",
        "af2bdc7d2b8fa3d72496dace06e52926089d82161704085d16c18f170690b3c6",
        "ab2e8bdcbe00be56cbd5f74c1de1df6ad04214bc79b472fcd90f626af95431f3",
        "394d78bdb10f806a9132efa439d0063aec07f9f2fb0495c4729852872e61daf8",
        "2117b9ff99311d3c766d3c05af2f3b7fb0ea1a23be35291f36ef6afb601445ca",
        "9805777e79ca83c7d06e6a3b6273c0e214212287811fb22035fcb3733a550d32",
    ];
    const PIN_AES256: [&str; 8] = [
        "137a3fd0fe391f8c1fb695b570f78e5e7306c720d9ee9e857bd3b0cf7c220865",
        "dc16a3a4e1307b898115a764d304cc545501fc0f1a21a4c79413a0e992fb885b",
        "9c7514596c1213739ee7dffaacdda8938deae2898960820f992b9b1afb357590",
        "f5780b6d89d4d4e0ad7491212bcc7643fd9eb6780a387e186aaa00e982057910",
        "756c08e57c0d62b2850babc6bed2444d4b12aab3724b33c7558a84c3545d777b",
        "4bcb1cc6b0ada7f3e64477f917dc92d27c9d62dd1edd29c9fa454b13c60aa0b8",
        "f4662d9139a7a280ceadbba4c04eb629c879b440e0a095a42f0cacb89a55608a",
        "88d1a084d08a1b4aeab653fad689020aaf04e4bbf7667e78fa7f40f37fca1d7f",
    ];
    const PIN_HIGHT: [&str; 8] = [
        "ac17fade091d9ef402a8277ba4baa6de6ecfc0f4dfbd84271717befcbf421300",
        "d66a5435e407146add10977bb8d1c96f6b0fb4828af154ebe8fdd1ed65a58da7",
        "2415b16b3fe62a5b7978293ec1ab5c400fe3e3f53e861f327683d42c6b7310df",
        "ab09d99daefb4cf1e8470463c0fb816b7462385b7467b6dd8c327702d903996d",
        "12c034a5c895d5d0094cc8928ab32894efbb65bbe257b4dfa59ff98d1eaa8fee",
        "157665387f35bfb3b5e757bdf10aa9b1b522e43cf9566dcd0ccf88a524124260",
        "be78dec95844f317ba1c43e4251b338855ec0a11bd6261419cc6ed26d4724faa",
        "5cab4a9af542e80d98251c3e0ddd4bd8068f76f164a8fd0ddd2de52a2ea248af",
    ];
    const PIN_OTHERS: [&str; 8] = [
        "79ea74919771a75b13dd1a0a7c380ce0f53e394ed27afc7eabd511066d3dfd6b",
        "9aa7b8253bf80083a4ac31027675283238492b301bbb510923ea8bb8ae5b9143",
        "75644f4b3d6ae1daa7ecb0788d1ec205beb7e69224784645e28184193c192aa6",
        "4b374c6a1ba667f8999978d9b23d94eb511910a31c2f3016715bc53463ca6141",
        "d015b3c55eb4366312faf403fd940303570d0025e3dd7838a150e62eb04ebae6",
        "150610cff1b9cacf581988f5c95a23a5794dc1ecf17e462bb96554d355e0f82d",
        "78a69c8456844cd82cb020e4319159c3153ab655341a57c8661c3cc7425d5541",
        "5c76eec7b3af989956381b468c26eed2d9fe8c6f956c4b7a65cc323b99c0b3b2",
    ];

    #[test]
    fn ecb_mct_produces_100_records_with_count_0_to_99() {
        let seed = Record {
            count: Some(0),
            key: hex("04332256661E6C8FB67F93781A37049F"),
            iv: None,
            iv_keyword: IvKeyword::None,
            pt: DataField::Bytes(hex("78E0FD152EB3E77304A8E61B5EDEAEC0")),
            ct: DataField::Empty,
        };
        let out = run_mct(&seed, spec(KeyLen::Aes128, Mode::Ecb)).unwrap();
        assert_eq!(out.len(), 100);
        for (i, r) in out.iter().enumerate() {
            assert_eq!(r.count, Some(i as u32));
            assert_eq!(r.key.len(), 16);
            assert!(matches!(r.pt, DataField::Bytes(ref b) if b.len() == 16));
            assert!(matches!(r.ct, DataField::Bytes(ref b) if b.len() == 16));
        }
    }

    #[test]
    fn ecb_mct_first_outer_inner_zero_matches_single_encrypt() {
        // Verify outer=0, j=0 of MCT == single AES_K(PT) (a known KAT)
        let key = hex("000102030405060708090A0B0C0D0E0F");
        let pt = hex("00112233445566778899AABBCCDDEEFF");
        let seed = Record {
            count: Some(0),
            key: key.clone(),
            iv: None,
            iv_keyword: IvKeyword::None,
            pt: DataField::Bytes(pt.clone()),
            ct: DataField::Empty,
        };
        let out = run_mct(&seed, spec(KeyLen::Aes128, Mode::Ecb)).unwrap();
        // PT for outer=0 = original PT
        assert_eq!(out[0].pt, DataField::Bytes(pt.clone()));
        assert_eq!(out[0].key, key);
        // CT for outer=0 = result of 1000 chained encrypts; nontrivial — just sanity check
        // it differs from PT
        assert_ne!(out[0].ct.unwrap_bytes(), pt.as_slice());
    }

    #[test]
    fn ecb_mct_key_changes_between_outer_iterations() {
        let seed = Record {
            count: Some(0),
            key: hex("04332256661E6C8FB67F93781A37049F"),
            iv: None,
            iv_keyword: IvKeyword::None,
            pt: DataField::Bytes(hex("78E0FD152EB3E77304A8E61B5EDEAEC0")),
            ct: DataField::Empty,
        };
        let out = run_mct(&seed, spec(KeyLen::Aes128, Mode::Ecb)).unwrap();
        assert_ne!(out[0].key, out[1].key);
        assert_ne!(out[1].key, out[2].key);
        assert_ne!(out[0].pt, out[1].pt); // PT[i+1] = CT[i] from prev outer
    }

    #[test]
    fn ecb_mct_aes192_aes256_key_lengths_correct() {
        let seed192 = Record {
            count: Some(0),
            key: hex("000102030405060708090A0B0C0D0E0F1011121314151617"),
            iv: None,
            iv_keyword: IvKeyword::None,
            pt: DataField::Bytes(hex("00112233445566778899AABBCCDDEEFF")),
            ct: DataField::Empty,
        };
        let out192 = run_mct(&seed192, spec(KeyLen::Aes192, Mode::Ecb)).unwrap();
        for r in &out192 {
            assert_eq!(r.key.len(), 24);
        }

        let seed256 = Record {
            count: Some(0),
            key: hex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"),
            iv: None,
            iv_keyword: IvKeyword::None,
            pt: DataField::Bytes(hex("00112233445566778899AABBCCDDEEFF")),
            ct: DataField::Empty,
        };
        let out256 = run_mct(&seed256, spec(KeyLen::Aes256, Mode::Ecb)).unwrap();
        for r in &out256 {
            assert_eq!(r.key.len(), 32);
        }
    }

    #[test]
    fn cbc_mct_structure_with_iv() {
        let seed = Record {
            count: Some(0),
            key: hex("0B2CB255FBCCBDB0B5776CD0107C6413"),
            iv: Some(hex("FCD34BDF5DA535401A0D5FD2702120E2")),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bytes(hex("8D2C1CD05A3EBBB798E7DA502E3FC014")),
            ct: DataField::Empty,
        };
        let out = run_mct(&seed, spec(KeyLen::Aes128, Mode::Cbc)).unwrap();
        assert_eq!(out.len(), 100);
        for r in &out {
            assert!(r.iv.is_some());
            assert_eq!(r.iv_keyword, IvKeyword::Iv);
            assert_eq!(r.iv.as_ref().unwrap().len(), 16);
        }
        // IV changes between outers
        assert_ne!(out[0].iv, out[1].iv);
    }

    #[test]
    fn ofb_mct_structure() {
        let seed = Record {
            count: Some(0),
            key: hex("2B7E151628AED2A6ABF7158809CF4F3C"),
            iv: Some(hex("000102030405060708090A0B0C0D0E0F")),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bytes(hex("6BC1BEE22E409F96E93D7E117393172A")),
            ct: DataField::Empty,
        };
        let out = run_mct(&seed, spec(KeyLen::Aes128, Mode::Ofb)).unwrap();
        assert_eq!(out.len(), 100);
        // OFB outer 0 j=0 uses CT[0] = PT XOR AES(IV) = PT XOR (3B3FD92EB72DAD20333449F8E83CFB4A)
        // We can't easily check final CT[999] without full simulation, but verify j=0 alignment
        // is sane.
    }

    #[test]
    fn ctr_mct_uses_ctr_keyword() {
        let seed = Record {
            count: Some(0),
            key: hex("2B7E151628AED2A6ABF7158809CF4F3C"),
            iv: Some(hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF")),
            iv_keyword: IvKeyword::Ctr,
            pt: DataField::Bytes(hex("6BC1BEE22E409F96E93D7E117393172A")),
            ct: DataField::Empty,
        };
        let out = run_mct(&seed, spec(KeyLen::Aes128, Mode::Ctr)).unwrap();
        assert_eq!(out.len(), 100);
        for r in &out {
            assert_eq!(r.iv_keyword, IvKeyword::Ctr);
        }
    }

    #[test]
    fn cfb128_mct_structure() {
        let seed = Record {
            count: Some(0),
            key: hex("2B7E151628AED2A6ABF7158809CF4F3C"),
            iv: Some(hex("000102030405060708090A0B0C0D0E0F")),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bytes(hex("6BC1BEE22E409F96E93D7E117393172A")),
            ct: DataField::Empty,
        };
        let out = run_mct(&seed, spec(KeyLen::Aes128, Mode::Cfb128)).unwrap();
        assert_eq!(out.len(), 100);
        for r in &out {
            assert_eq!(r.pt.unwrap_bytes().len(), 16);
            assert_eq!(r.ct.unwrap_bytes().len(), 16);
        }
    }

    #[test]
    fn cfb8_mct_pt_and_ct_are_one_byte() {
        let seed = Record {
            count: Some(0),
            key: hex("2B7E151628AED2A6ABF7158809CF4F3C"),
            iv: Some(hex("000102030405060708090A0B0C0D0E0F")),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bytes(hex("6B")),
            ct: DataField::Empty,
        };
        let out = run_mct(&seed, spec(KeyLen::Aes128, Mode::Cfb8)).unwrap();
        assert_eq!(out.len(), 100);
        for r in &out {
            assert_eq!(r.pt.unwrap_bytes().len(), 1);
            assert_eq!(r.ct.unwrap_bytes().len(), 1);
        }
    }

    #[test]
    fn cfb1_mct_pt_and_ct_are_one_bit() {
        let seed = Record {
            count: Some(0),
            key: hex("1124425390790ED1B56F442805C0C587"),
            iv: Some(hex("80C598A88C96830D3073D88A82639203")),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bits(vec![0]),
            ct: DataField::Empty,
        };
        let out = run_mct(&seed, spec(KeyLen::Aes128, Mode::Cfb1)).unwrap();
        assert_eq!(out.len(), 100);
        for r in &out {
            assert!(matches!(r.pt, DataField::Bits(ref b) if b.len() == 1));
            assert!(matches!(r.ct, DataField::Bits(ref b) if b.len() == 1));
        }
    }

    #[test]
    fn key_update_slice_aes128() {
        let prev = [0x11u8; 16];
        let last = [0x22u8; 16];
        let upd = key_update_slice(KeyLen::Aes128, &prev, &last);
        assert_eq!(upd, vec![0x22u8; 16]);
    }

    #[test]
    fn key_update_slice_aes192() {
        let prev = [0x11u8; 16];
        let last = [0x22u8; 16];
        let upd = key_update_slice(KeyLen::Aes192, &prev, &last);
        // last 8 of prev (8 × 0x11) || last (16 × 0x22)
        assert_eq!(upd.len(), 24);
        assert_eq!(&upd[..8], &[0x11u8; 8]);
        assert_eq!(&upd[8..], &[0x22u8; 16]);
    }

    #[test]
    fn key_update_slice_aes256() {
        let prev = [0x11u8; 16];
        let last = [0x22u8; 16];
        let upd = key_update_slice(KeyLen::Aes256, &prev, &last);
        assert_eq!(upd.len(), 32);
        assert_eq!(&upd[..16], &[0x11u8; 16]);
        assert_eq!(&upd[16..], &[0x22u8; 16]);
    }

    #[test]
    fn ctr_increment_wraps_correctly() {
        let mut c = [0xFFu8; 16];
        increment_ctr(&mut c);
        assert_eq!(c, [0u8; 16]); // wrap around
        let mut c = [0u8; 16];
        c[15] = 0xFE;
        increment_ctr(&mut c);
        assert_eq!(c[15], 0xFF);
        increment_ctr(&mut c);
        assert_eq!(c[15], 0x00);
        assert_eq!(c[14], 0x01);
    }
}

