//! HIGHT 전용 Monte Carlo Test (8-byte block).
//!
//! AES MCT 와 동일한 AESVS Appendix C 패턴이지만 블록 크기가 16B → 8B 로 변경:
//! - 키 길이 16B = 2 × 블록 (AES-256 의 key=2× block 패턴 그대로 유사)
//! - 키 갱신: `KEY[i+1] = KEY[i] XOR (CT[998] || CT[999])` — 8B + 8B = 16B
//!
//! 8 모드 (ECB/CBC/OFB/CTR/CFB1/8/32/64) 모두 NSR 채점 PASS (2026-05-03, OFB 는 PT chain 을
//! CT 기반으로 고친 뒤 통과 — `mct_ofb` 주석 참고). 이 파일의 루프는 채점 PASS 한 출력 그대로이며
//! `mct.rs` 테스트의 `mct_pin_hight_all_modes` 가 `.rsp` 바이트를 고정한다.

use crate::core::hight::HightKey128;
use crate::kcavp::parser::{DataField, IvKeyword, Mode, Record};
use crate::kcavp::runner::bits_to_packed_msb;

const OUTER: usize = 100;
const INNER: usize = 1000;

#[inline(always)]
fn enc8(key: &[u8; 16], block: &[u8; 8]) -> [u8; 8] {
    HightKey128::new(key).encrypt_block(block)
}

#[inline(always)]
fn xor8(a: &[u8; 8], b: &[u8; 8]) -> [u8; 8] {
    let mut o = [0u8; 8];
    for i in 0..8 { o[i] = a[i] ^ b[i]; }
    o
}

fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) { *d ^= *s; }
}

/// 키 갱신: 16B = CT[998] || CT[999] (8B + 8B).
fn key_update(key: &mut Vec<u8>, ct_998: &[u8; 8], ct_999: &[u8; 8]) {
    debug_assert_eq!(key.len(), 16);
    for i in 0..8 { key[i]   ^= ct_998[i]; }
    for i in 0..8 { key[i+8] ^= ct_999[i]; }
}

fn require_iv8(seed: &Record, mode_name: &str) -> Result<[u8; 8], String> {
    let v = seed.iv.as_ref().ok_or_else(|| format!("HIGHT MCT-{}: IV/CTR 누락", mode_name))?;
    if v.len() != 8 {
        return Err(format!("HIGHT MCT-{}: IV 길이 {}B (기대 8)", mode_name, v.len()));
    }
    let mut a = [0u8; 8]; a.copy_from_slice(v); Ok(a)
}

fn build_record(
    count: u32,
    key: &[u8],
    iv: Option<&[u8; 8]>,
    iv_kw: IvKeyword,
    pt: DataField,
    ct: DataField,
) -> Record {
    Record {
        count: Some(count),
        key: key.to_vec(),
        iv: iv.map(|i| i.to_vec()),
        iv_keyword: iv_kw,
        pt,
        ct,
    }
}

/// HIGHT MCT entry — mode 별 dispatch.
pub fn run_hight_mct(seed: &Record, mode: Mode) -> Result<Vec<Record>, String> {
    if seed.key.len() != 16 {
        return Err(format!("HIGHT MCT: KEY 길이 {}B (기대 16)", seed.key.len()));
    }

    match mode {
        Mode::Ecb => mct_ecb(seed),
        Mode::Cbc => mct_cbc(seed),
        Mode::Ofb => mct_ofb(seed),
        Mode::Ctr => mct_ctr(seed),
        Mode::Cfb64 => mct_cfb_byte(seed, 8),
        Mode::Cfb32 => mct_cfb_byte(seed, 4),
        Mode::Cfb8  => mct_cfb_byte(seed, 1),
        Mode::Cfb1  => mct_cfb1(seed),
        Mode::Cfb128 => Err("HIGHT 는 8-byte 블록이라 CFB128 MCT 불가".to_string()),
    }
}

// ─────────────────────────────────────────────────────────────────────────
// ECB MCT
// ─────────────────────────────────────────────────────────────────────────
fn mct_ecb(seed: &Record) -> Result<Vec<Record>, String> {
    let pt0_v = match &seed.pt {
        DataField::Bytes(b) if b.len() == 8 => b.clone(),
        _ => return Err("HIGHT MCT-ECB: PT 8B 필요".to_string()),
    };
    let mut pt0 = [0u8; 8]; pt0.copy_from_slice(&pt0_v);
    let mut key = seed.key.clone();
    let mut out = Vec::with_capacity(OUTER);

    for i in 0..OUTER {
        let mut pt_cur = pt0;
        let mut ct_998 = [0u8; 8];
        let mut ct_999 = [0u8; 8];
        for j in 0..INNER {
            let mut k_arr = [0u8; 16]; k_arr.copy_from_slice(&key);
            let ct = enc8(&k_arr, &pt_cur);
            if j == INNER - 1 { ct_999 = ct; }
            if j == INNER - 2 { ct_998 = ct; }
            pt_cur = ct;
        }
        out.push(build_record(i as u32, &key, None, IvKeyword::None,
            DataField::Bytes(pt0.to_vec()), DataField::Bytes(ct_999.to_vec())));
        key_update(&mut key, &ct_998, &ct_999);
        pt0 = ct_999;
    }
    Ok(out)
}

// ─────────────────────────────────────────────────────────────────────────
// CBC MCT (AESVS Appendix C pattern: PT[1]=IV, PT[j+1]=CT[j-1])
// ─────────────────────────────────────────────────────────────────────────
fn mct_cbc(seed: &Record) -> Result<Vec<Record>, String> {
    let pt0_v = match &seed.pt {
        DataField::Bytes(b) if b.len() == 8 => b.clone(),
        _ => return Err("HIGHT MCT-CBC: PT 8B 필요".to_string()),
    };
    let mut pt0 = [0u8; 8]; pt0.copy_from_slice(&pt0_v);
    let mut iv = require_iv8(seed, "CBC")?;
    let mut key = seed.key.clone();
    let mut out = Vec::with_capacity(OUTER);

    for i in 0..OUTER {
        let pt_input = pt0;
        let iv_input = iv;
        let mut k_arr = [0u8; 16]; k_arr.copy_from_slice(&key);

        // j=0: CT[0] = enc(K, PT[0] XOR IV); PT[1] = IV
        let x0 = xor8(&pt0, &iv);
        let ct0 = enc8(&k_arr, &x0);
        let mut ct_prev = ct0;
        let mut ct_998 = [0u8; 8];
        let mut ct_999 = ct0;
        let mut pt_for_j = iv;

        for j in 1..INNER {
            let x = xor8(&pt_for_j, &ct_prev);
            let ct_j = enc8(&k_arr, &x);
            let pt_next = ct_prev;
            ct_prev = ct_j;
            if j == INNER - 1 { ct_999 = ct_j; }
            if j == INNER - 2 { ct_998 = ct_j; }
            pt_for_j = pt_next;
        }

        out.push(build_record(i as u32, &key, Some(&iv_input), IvKeyword::Iv,
            DataField::Bytes(pt_input.to_vec()), DataField::Bytes(ct_999.to_vec())));
        key_update(&mut key, &ct_998, &ct_999);
        iv = ct_999;
        pt0 = ct_998;
    }
    Ok(out)
}

// ─────────────────────────────────────────────────────────────────────────
// OFB MCT (AESVS rule — parallels CBC, NOT CFB):
//   PT[1] = IV
//   PT[j+1] = CT[j-1]  for j >= 1
// (OFB feedback chain은 keystream O — internal — 이지만, MCT의 PT chain은
//  CT 를 사용. 즉 inner loop state I[j+1] = O[j] (OFB normal) 와는 별개로
//  PT[j+1]은 CT[j-1] 로 결정. 우리 AES OFB MCT 가 NSR PASS 한 패턴 그대로.)
// ─────────────────────────────────────────────────────────────────────────
//
// 6d 후속 수정 (2026-05-03): 1차 시도에서 PT[j+1]=O[j-1] 사용하여 OFB MCT 만 NSR FAIL.
// 다른 7개 모드 (ECB/CBC/CTR/CFB1/8/32/64) 모두 PASS 한 결정적 단서.
// AES OFB MCT (mct.rs::mct_ofb) 와 일치하도록 PT chain 을 CT-based 로 수정.
fn mct_ofb(seed: &Record) -> Result<Vec<Record>, String> {
    let pt0_v = match &seed.pt {
        DataField::Bytes(b) if b.len() == 8 => b.clone(),
        _ => return Err("HIGHT MCT-OFB: PT 8B 필요".to_string()),
    };
    let mut pt0 = [0u8; 8]; pt0.copy_from_slice(&pt0_v);
    let mut iv = require_iv8(seed, "OFB")?;
    let mut key = seed.key.clone();
    let mut out = Vec::with_capacity(OUTER);

    for i in 0..OUTER {
        let pt_input = pt0;
        let iv_input = iv;
        let mut k_arr = [0u8; 16]; k_arr.copy_from_slice(&key);

        // j=0: O[0] = enc(K, IV); CT[0] = PT[0] XOR O[0]
        let o0 = enc8(&k_arr, &iv);
        let ct0 = xor8(&pt0, &o0);
        let mut ct_prev = ct0;          // CT[j-1] for PT chain
        let mut state = o0;             // OFB internal feedback I[1] = O[0]
        let mut ct_998 = [0u8; 8];
        let mut ct_999 = ct0;
        let mut pt_for_j = iv;          // PT[1] = IV

        for j in 1..INNER {
            let o = enc8(&k_arr, &state);
            let ct_j = xor8(&pt_for_j, &o);
            let pt_next = ct_prev;      // PT[j+1] = CT[j-1]  (CBC-like rule per AESVS)
            ct_prev = ct_j;
            state = o;                  // OFB internal feedback I[j+1] = O[j]
            if j == INNER - 1 { ct_999 = ct_j; }
            if j == INNER - 2 { ct_998 = ct_j; }
            pt_for_j = pt_next;
        }

        out.push(build_record(i as u32, &key, Some(&iv_input), IvKeyword::Iv,
            DataField::Bytes(pt_input.to_vec()), DataField::Bytes(ct_999.to_vec())));
        key_update(&mut key, &ct_998, &ct_999);
        // KCAVP OFB MCT: IV[i+1] = CT[999], PT[0]_next = CT[998]
        iv = ct_999;
        pt0 = ct_998;
    }
    Ok(out)
}

// ─────────────────────────────────────────────────────────────────────────
// CTR MCT — counter chain across all 1000 ops + 100 outers.
// ─────────────────────────────────────────────────────────────────────────
fn mct_ctr(seed: &Record) -> Result<Vec<Record>, String> {
    let pt0_v = match &seed.pt {
        DataField::Bytes(b) if b.len() == 8 => b.clone(),
        _ => return Err("HIGHT MCT-CTR: PT 8B 필요".to_string()),
    };
    let mut pt0 = [0u8; 8]; pt0.copy_from_slice(&pt0_v);
    let init_ctr = require_iv8(seed, "CTR")?;
    let mut counter = u64::from_be_bytes(init_ctr);
    let mut key = seed.key.clone();
    let mut out = Vec::with_capacity(OUTER);

    for i in 0..OUTER {
        let pt_input = pt0;
        let ctr_input = counter.to_be_bytes();
        let mut k_arr = [0u8; 16]; k_arr.copy_from_slice(&key);
        let mut pt_cur = pt0;
        let mut ct_998 = [0u8; 8];
        let mut ct_999 = [0u8; 8];

        for j in 0..INNER {
            let ks = enc8(&k_arr, &counter.to_be_bytes());
            let ct = xor8(&ks, &pt_cur);
            if j == INNER - 1 { ct_999 = ct; }
            if j == INNER - 2 { ct_998 = ct; }
            pt_cur = ct;
            counter = counter.wrapping_add(1);
        }

        out.push(build_record(i as u32, &key, Some(&ctr_input), IvKeyword::Ctr,
            DataField::Bytes(pt_input.to_vec()), DataField::Bytes(ct_999.to_vec())));
        key_update(&mut key, &ct_998, &ct_999);
        pt0 = ct_999;
    }
    Ok(out)
}

// ─────────────────────────────────────────────────────────────────────────
// CFB-s (s ∈ {1, 4, 8}) byte-wise MCT — AESVS unified rule:
//   PT[j+1] = MSB_s(I[j])  (state's leading segment_bytes BEFORE shift update)
//   I[j+1] = LSB_(b-s)(I[j]) || CT[j]
// Outer: IV[i+1] = state after iter 999; PT[0] = MSB_s(I[999])
// ─────────────────────────────────────────────────────────────────────────
fn mct_cfb_byte(seed: &Record, segment_bytes: usize) -> Result<Vec<Record>, String> {
    assert!(segment_bytes == 1 || segment_bytes == 4 || segment_bytes == 8);
    let pt0_v = match &seed.pt {
        DataField::Bytes(b) if b.len() == segment_bytes => b.clone(),
        _ => return Err(format!("HIGHT MCT-CFB-{}: PT {}B 필요", segment_bytes * 8, segment_bytes)),
    };
    let mut iv = require_iv8(seed, "CFB")?;
    let mut key = seed.key.clone();
    let mut pt0 = pt0_v;
    let mut out = Vec::with_capacity(OUTER);

    for i in 0..OUTER {
        let pt_input = pt0.clone();
        let iv_input = iv;
        let mut k_arr = [0u8; 16]; k_arr.copy_from_slice(&key);
        let mut state = iv;
        let mut ct_history: Vec<u8> = Vec::with_capacity(16 + segment_bytes);
        let mut pt_for_j = pt0.clone();
        let mut state_at_999 = [0u8; 8];

        for j in 0..INNER {
            let i_j_msb_s: Vec<u8> = state[..segment_bytes].to_vec();
            if j == INNER - 1 { state_at_999 = state; }

            let o = enc8(&k_arr, &state);
            let mut ct_seg = vec![0u8; segment_bytes];
            for k in 0..segment_bytes { ct_seg[k] = pt_for_j[k] ^ o[k]; }
            ct_history.extend_from_slice(&ct_seg);
            if ct_history.len() > 16 {
                let drop = ct_history.len() - 16;
                ct_history.drain(0..drop);
            }

            // Shift register: I[j+1] = LSB_(8-s)(I[j]) || CT[j]
            if segment_bytes < 8 {
                let keep = 8 - segment_bytes;
                let mut new_state = [0u8; 8];
                new_state[..keep].copy_from_slice(&state[segment_bytes..]);
                new_state[keep..].copy_from_slice(&ct_seg);
                state = new_state;
            } else {
                let mut s = [0u8; 8]; s.copy_from_slice(&ct_seg);
                state = s;
            }
            pt_for_j = i_j_msb_s;
        }

        let last_ct = ct_history[ct_history.len() - segment_bytes..].to_vec();
        out.push(build_record(i as u32, &key, Some(&iv_input), IvKeyword::Iv,
            DataField::Bytes(pt_input.clone()), DataField::Bytes(last_ct)));

        // Key update: last 16 bytes of CT history (= CT[998]||CT[999] for full-block segment,
        // 또는 마지막 16/seg segments 의 concatenation for sub-block).
        if ct_history.len() < 16 {
            return Err(format!("HIGHT MCT-CFB-{}: CT history < 16B ({}B)", segment_bytes * 8, ct_history.len()));
        }
        let ct_998_full: [u8; 8] = ct_history[ct_history.len()-16..ct_history.len()-8].try_into().unwrap();
        let ct_999_full: [u8; 8] = ct_history[ct_history.len()-8..].try_into().unwrap();
        key_update(&mut key, &ct_998_full, &ct_999_full);

        iv = state;
        pt0 = state_at_999[..segment_bytes].to_vec();
    }
    Ok(out)
}

// ─────────────────────────────────────────────────────────────────────────
// CFB1 MCT — bit-level shift register (state는 64-bit)
// ─────────────────────────────────────────────────────────────────────────
fn mct_cfb1(seed: &Record) -> Result<Vec<Record>, String> {
    let pt0_bits = match &seed.pt {
        DataField::Bits(b) if b.len() == 1 => b.clone(),
        _ => return Err("HIGHT MCT-CFB1: PT 1bit 필요".to_string()),
    };
    let mut iv = require_iv8(seed, "CFB1")?;
    let mut key = seed.key.clone();
    let mut pt0_bit = pt0_bits[0] & 1;
    let mut out = Vec::with_capacity(OUTER);

    for i in 0..OUTER {
        let pt_input_bit = pt0_bit;
        let iv_input = iv;
        let mut k_arr = [0u8; 16]; k_arr.copy_from_slice(&key);
        let mut state = iv;
        let mut ct_bits: Vec<u8> = Vec::with_capacity(INNER);
        let mut pt_bit = pt0_bit;
        let mut state_at_999 = [0u8; 8];

        for j in 0..INNER {
            let i_j_msb = (state[0] >> 7) & 1;  // MSB_1(I[j]) → PT[j+1]
            if j == INNER - 1 { state_at_999 = state; }

            let o = enc8(&k_arr, &state);
            let o_msb = (o[0] >> 7) & 1;
            let ct_bit = pt_bit ^ o_msb;
            ct_bits.push(ct_bit);

            // I[j+1] = state shifted left 1 bit + ct_bit
            for k in 0..7 {
                state[k] = (state[k] << 1) | (state[k+1] >> 7);
            }
            state[7] = (state[7] << 1) | (ct_bit & 1);
            pt_bit = i_j_msb;
        }

        out.push(build_record(i as u32, &key, Some(&iv_input), IvKeyword::Iv,
            DataField::Bits(vec![pt_input_bit]), DataField::Bits(vec![ct_bits[INNER - 1]])));

        // Key update: last 128 bits (= 16B) of ct_bits packed MSB-first
        let upd_bits = &ct_bits[INNER - 128..INNER];
        let (upd_packed, _) = bits_to_packed_msb(upd_bits);
        debug_assert_eq!(upd_packed.len(), 16);
        let ct_998_full: [u8; 8] = upd_packed[..8].try_into().unwrap();
        let ct_999_full: [u8; 8] = upd_packed[8..].try_into().unwrap();
        key_update(&mut key, &ct_998_full, &ct_999_full);

        iv = state;
        // PT[0] for next outer = MSB_1(I[999])
        pt0_bit = (state_at_999[0] >> 7) & 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kcavp::parser::{Cipher, FileSpec, KeyLen, TestType};

    fn hex(s: &str) -> Vec<u8> {
        let s = s.replace(' ', "");
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2], 16).unwrap()).collect()
    }

    fn seed_record(key_hex: &str, iv_hex: Option<&str>, pt: DataField, iv_kw: IvKeyword) -> Record {
        Record {
            count: None,
            key: hex(key_hex),
            iv: iv_hex.map(|s| hex(s)),
            iv_keyword: iv_kw,
            pt,
            ct: DataField::Empty,
        }
    }

    /// ECB MCT first 3 records — Python no-reverse oracle 으로 검증된 값.
    /// (Python: /tmp/hight_mct.py mct_ecb 출력 첫 3개)
    #[test]
    fn ecb_mct_first_3_records_match_python_oracle() {
        let seed = seed_record(
            "66C7974123482984AA053EA1803DA96E", None,
            DataField::Bytes(hex("341587E1EFDF7479")), IvKeyword::None);
        let chain = mct_ecb(&seed).unwrap();
        assert_eq!(chain.len(), 100);

        // COUNT=0
        assert_eq!(hex_upper(&chain[0].key), "66C7974123482984AA053EA1803DA96E");
        assert_eq!(hex_upper(chain[0].pt.unwrap_bytes()), "341587E1EFDF7479");
        assert_eq!(hex_upper(chain[0].ct.unwrap_bytes()), "BFE1E6252A4CE0B4");

        // COUNT=1
        assert_eq!(hex_upper(&chain[1].key), "7CD2D4149704E30215E4D884AA7149DA");
        assert_eq!(hex_upper(chain[1].pt.unwrap_bytes()), "BFE1E6252A4CE0B4");
        assert_eq!(hex_upper(chain[1].ct.unwrap_bytes()), "4BFCE251736457A6");

        // COUNT=2
        assert_eq!(hex_upper(&chain[2].key), "8A156DA87C95B02F5E183AD5D9151E7C");
        assert_eq!(hex_upper(chain[2].pt.unwrap_bytes()), "4BFCE251736457A6");
        assert_eq!(hex_upper(chain[2].ct.unwrap_bytes()), "C8BE72909EF0FF88");
    }

    fn hex_upper(b: &[u8]) -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for &x in b { s.push_str(&format!("{:02X}", x)); }
        s
    }

    /// run_hight_mct dispatch entry — Mode::Ecb 동일 결과
    #[test]
    fn run_hight_mct_dispatches_ecb() {
        let seed = seed_record(
            "66C7974123482984AA053EA1803DA96E", None,
            DataField::Bytes(hex("341587E1EFDF7479")), IvKeyword::None);
        let chain = run_hight_mct(&seed, Mode::Ecb).unwrap();
        assert_eq!(chain.len(), 100);
        assert_eq!(hex_upper(chain[0].ct.unwrap_bytes()), "BFE1E6252A4CE0B4");
    }

    #[test]
    fn run_hight_mct_rejects_cfb128() {
        let seed = seed_record(
            "66C7974123482984AA053EA1803DA96E", Some("0102030405060708"),
            DataField::Bytes(vec![0u8; 16]), IvKeyword::Iv);
        assert!(run_hight_mct(&seed, Mode::Cfb128).is_err());
    }

    /// CBC MCT runs to completion + key update applied
    #[test]
    fn cbc_mct_runs_100_outers() {
        let seed = seed_record(
            "66C7974123482984AA053EA1803DA96E", Some("0102030405060708"),
            DataField::Bytes(hex("341587E1EFDF7479")), IvKeyword::Iv);
        let chain = run_hight_mct(&seed, Mode::Cbc).unwrap();
        assert_eq!(chain.len(), 100);
        // Key 가 갱신됐는지
        assert_ne!(chain[0].key, chain[99].key);
    }

    /// CTR MCT — counter chain
    #[test]
    fn ctr_mct_counter_progresses() {
        let seed = seed_record(
            "66C7974123482984AA053EA1803DA96E", Some("0000000000000000"),
            DataField::Bytes(hex("341587E1EFDF7479")), IvKeyword::Ctr);
        let chain = run_hight_mct(&seed, Mode::Ctr).unwrap();
        assert_eq!(chain.len(), 100);
        // 첫 record CTR = 0, 두번째는 0+1000 = 1000
        let ctr0 = u64::from_be_bytes(chain[0].iv.as_ref().unwrap().as_slice().try_into().unwrap());
        let ctr1 = u64::from_be_bytes(chain[1].iv.as_ref().unwrap().as_slice().try_into().unwrap());
        assert_eq!(ctr0, 0);
        assert_eq!(ctr1, 1000);
    }

    /// OFB MCT first 3 records — Python no-reverse oracle 으로 검증된 값.
    /// (NSR 1차 FAIL → PT[j+1] = O[j-1] → CT[j-1] AESVS rule 수정 후 영구 회귀.)
    #[test]
    fn ofb_mct_first_3_records_match_python_oracle_after_fix() {
        let seed = seed_record(
            "66C7974123482984AA053EA1803DA96E", Some("0102030405060708"),
            DataField::Bytes(hex("341587E1EFDF7479")), IvKeyword::Iv);
        let chain = mct_ofb(&seed).unwrap();
        assert_eq!(chain.len(), 100);

        // COUNT=0
        assert_eq!(hex_upper(&chain[0].key), "66C7974123482984AA053EA1803DA96E");
        assert_eq!(hex_upper(chain[0].iv.as_ref().unwrap()), "0102030405060708");
        assert_eq!(hex_upper(chain[0].pt.unwrap_bytes()), "341587E1EFDF7479");
        assert_eq!(hex_upper(chain[0].ct.unwrap_bytes()), "8A11839BFC97F8A9");

        // COUNT=1
        assert_eq!(hex_upper(&chain[1].key), "824536D8734D2F652014BD3A7CAA51C7");
        assert_eq!(hex_upper(chain[1].iv.as_ref().unwrap()), "8A11839BFC97F8A9");
        assert_eq!(hex_upper(chain[1].pt.unwrap_bytes()), "E482A199500506E1");
        assert_eq!(hex_upper(chain[1].ct.unwrap_bytes()), "2D68F85A82CB0E19");

        // COUNT=2
        assert_eq!(hex_upper(&chain[2].key), "973C3E9BCCF6030E0D7C4560FE615FDE");
        assert_eq!(hex_upper(chain[2].iv.as_ref().unwrap()), "2D68F85A82CB0E19");
        assert_eq!(hex_upper(chain[2].pt.unwrap_bytes()), "15790843BFBB2C6B");
        assert_eq!(hex_upper(chain[2].ct.unwrap_bytes()), "B2666A6F7883EA8B");
    }

    /// CFB64 / CFB32 / CFB8 / CFB1 모두 100 outer 완성 + 키 변경 sanity
    #[test]
    fn cfb_modes_run_to_completion() {
        for (mode, pt) in [
            (Mode::Cfb64, DataField::Bytes(hex("341587E1EFDF7479"))),
            (Mode::Cfb32, DataField::Bytes(hex("34158FE1"))),
            (Mode::Cfb8,  DataField::Bytes(hex("34"))),
            (Mode::Cfb1,  DataField::Bits(vec![1])),
        ] {
            let seed = seed_record(
                "66C7974123482984AA053EA1803DA96E", Some("0102030405060708"),
                pt, IvKeyword::Iv);
            let chain = run_hight_mct(&seed, mode).unwrap();
            assert_eq!(chain.len(), 100);
            assert_ne!(chain[0].key, chain[99].key, "{:?} 키 갱신 실패", mode);
        }
    }

    /// FileSpec dispatch test
    #[test]
    fn filespec_dispatch_to_hight_mct() {
        let _ = FileSpec {
            cipher: Cipher::Hight, key_len: KeyLen::Bits128,
            mode: Mode::Ecb, test: TestType::Mct,
        };
        // 단순 placeholder — 실제 dispatch 는 mct.rs::run_mct 에서 수행
    }
}
