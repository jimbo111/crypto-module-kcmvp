//! 국산 알고리즘 HIGHT-128 (ISO/IEC 18033-3 §6.3 / TTAS.KO-12.0040 / draft-kisa-hight-00)
//!
//! - 블록: **64 비트 (8 바이트)** ← AES/ARIA/SEED/LEA(16바이트)와 차이
//! - 키: 128 비트, 라운드: 32 (generalized Feistel + ARX)
//! - 보조 함수 F0(x) = ROL(x,1) ^ ROL(x,2) ^ ROL(x,7), F1(x) = ROL(x,3) ^ ROL(x,4) ^ ROL(x,6)
//! - 키 인덱싱: K[0] = 입력 array 의 첫 byte = KCAVP `KEY` hex 의 맨 왼쪽 byte
//!   (hex "00 11 ... FF" 에서 K[0]=0x00, K[15]=0xFF). 명세의 `K_15||...||K_0` 는 수학
//!   표기일 뿐이며 **byte reversal 은 하지 않는다** — 아래 "키/블록 byte 인덱싱" 주석 참조.
//! - 8 whitening key WK[0..7], 128 subkey SK[0..127] (LFSR-derived δ)
//!
//! ⚠️ **GCM 금지** — SP 800-38D §5.2.1.1: GCM 은 128bit 블록 전용. 64bit 블록은 birthday bound (Sweet32).
//! ⚠️ **CFB 변종** — segment ∈ {1, 8, 32, 64} (CFB128 부재 — 8바이트 블록 한계).
//!
//! 8-byte 블록이라 AES generic mode helper 재사용 불가 → HIGHT 전용 mode wrapper 작성.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

// ============================================================================
// δ (delta) constants — LFSR generated (RFC kisa-hight §3.2(b))
// ============================================================================

/// 7-bit LFSR δ 상수 128 byte.
/// s0..s6 = [0,1,0,1,1,0,1], 점화식 s(i+6) = s(i+2) ^ s(i-1) for i ≥ 1.
/// d_i = s(i+6) || s(i+5) || ... || s(i+0) (7-bit big-endian-bit-pack).
const DELTA: [u8; 128] = build_delta();

const fn build_delta() -> [u8; 128] {
    // s 배열 — 134 = 128 + 6 (i+6 까지 인덱싱) 필요
    let mut s = [0u8; 134];
    s[0] = 0; s[1] = 1; s[2] = 0; s[3] = 1; s[4] = 1; s[5] = 0; s[6] = 1;

    let mut i = 1;
    while i < 128 {
        // s(i+6) = s(i+2) ^ s(i-1)
        s[i + 6] = s[i + 2] ^ s[i - 1];
        i += 1;
    }

    let mut delta = [0u8; 128];
    delta[0] = (s[6] << 6) | (s[5] << 5) | (s[4] << 4) | (s[3] << 3) | (s[2] << 2) | (s[1] << 1) | s[0];
    let mut i = 1;
    while i < 128 {
        delta[i] = (s[i + 6] << 6) | (s[i + 5] << 5) | (s[i + 4] << 4)
                 | (s[i + 3] << 3) | (s[i + 2] << 2) | (s[i + 1] << 1) | s[i];
        i += 1;
    }
    delta
}

// ============================================================================
// F0 / F1
// ============================================================================

#[inline(always)]
fn f0(x: u8) -> u8 {
    x.rotate_left(1) ^ x.rotate_left(2) ^ x.rotate_left(7)
}

#[inline(always)]
fn f1(x: u8) -> u8 {
    x.rotate_left(3) ^ x.rotate_left(4) ^ x.rotate_left(6)
}

// ============================================================================
// HIGHT-128
// ============================================================================

// 키/블록 byte 인덱싱:
// 우선순위 6d 1차 PR 에서는 IETF draft-kisa-hight P[0]=LSB 표기 그대로 reverse 했으나,
// **NSR 채점 결과 전체 FAIL** (2026-05-03). 원인:
//   - KCAVP `.req` 가 hex 표시 그대로 array 를 채움 (KEY[0]=첫 byte, PT[0]=첫 byte)
//   - DenseLance/HIGHT-Python, OpenSoCPlus C, Hacker-Code-J HIGHT 등 3개 독립 구현체
//     모두 K[0]=첫 array byte 컨벤션 (no-reverse)
//   - AES/LEA/ARIA/SEED 모두 byte 직접 파싱으로 NSR PASS — HIGHT 만 reverse 추가했고
//     HIGHT 만 실패 → reverse 가 버그
// 수정: byte reversal 완전 제거. P[0] / K[0] = 입력 array 의 첫 byte 그대로.
// IETF draft TV1/TV2 도 새 컨벤션으로 재계산한 값으로 업데이트.

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HightKey128 {
    /// 8 whitening keys (initial 4 + final 4)
    wk: [u8; 8],
    /// 128 round subkeys
    sk: [u8; 128],
}

impl HightKey128 {
    /// 16바이트 키. K[0] = 첫 array byte (KCAVP `.req` 의 KEY hex 좌측 첫 byte).
    //
    // 서브키 scratch 는 `Zeroizing` drop-guard 로 감싼다. 구조체에 Drop (ZeroizeOnDrop)
    // 이 있어 rustc 가 반환 슬롯에 직접 만들지 않고 스택 `sk` 를 복사해 내보내므로,
    // 원본이 죽은 스택(대부분 red zone)에 남는다. SK = K + 공개 δ 이므로 잔류물은
    // 곧 마스터키다. 구조체를 만든 뒤 `sk.zeroize()` 를 부르는 방식은 결과를 이름
    // 붙은 지역 변수에 담아야 해서 미소거 사본이 하나 더 생긴다 — 반드시 `*sk` 를
    // tail expression 으로 복사하고 guard 의 drop 에 소거를 맡길 것.
    // `#[inline(never)]`: 감사 대상 본체를 하나로 고정 (호출자에 인라인된 사본은
    // scripts/check_lea_hight_wipe.sh 가 볼 수 없다).
    #[inline(never)]
    pub fn new(key: &[u8; 16]) -> Self {
        // 마스터키 로컬 사본을 만들지 않고 `key` 를 직접 색인한다 (CSP 사본 1개 제거).
        // no reverse — KCAVP/DenseLance/OpenSoC convention.
        let wk = [
            key[12], key[13], key[14], key[15],  // WK0..WK3 (initial)
            key[0],  key[1],  key[2],  key[3],   // WK4..WK7 (final)
        ];

        // SK[16i + j]     = K[(j - i) & 7]     + δ[16i + j]      for j=0..7
        // SK[16i + j + 8] = K[((j - i) & 7) + 8] + δ[16i + j + 8] for j=0..7
        let mut sk = Zeroizing::new([0u8; 128]);
        for i in 0..8 {
            for j in 0..8 {
                let kidx_low  = ((j as isize - i as isize) & 7) as usize;
                let kidx_high = (((j as isize - i as isize) & 7) + 8) as usize;
                sk[16 * i + j]     = key[kidx_low].wrapping_add(DELTA[16 * i + j]);
                sk[16 * i + j + 8] = key[kidx_high].wrapping_add(DELTA[16 * i + j + 8]);
            }
        }

        HightKey128 { wk, sk: *sk }
    }

    /// 64bit 블록 암호화. P[0] = 첫 array byte (KCAVP convention, no reverse).
    pub fn encrypt_block(&self, p: &[u8; 8]) -> [u8; 8] {
        // Initial transformation
        let mut x = [
            p[0].wrapping_add(self.wk[0]),
            p[1],
            p[2] ^ self.wk[1],
            p[3],
            p[4].wrapping_add(self.wk[2]),
            p[5],
            p[6] ^ self.wk[3],
            p[7],
        ];

        // Rounds 0..30 (31 rounds, with rotational left shift of state)
        for i in 0..31 {
            let new_x = [
                x[7] ^ f0(x[6]).wrapping_add(self.sk[4*i + 3]),
                x[0],
                x[1].wrapping_add(f1(x[0]) ^ self.sk[4*i]),
                x[2],
                x[3] ^ f0(x[2]).wrapping_add(self.sk[4*i + 1]),
                x[4],
                x[5].wrapping_add(f1(x[4]) ^ self.sk[4*i + 2]),
                x[6],
            ];
            x = new_x;
        }

        // Round 31 (final — no rotation, in-place)
        let r31 = [
            x[0],
            x[1].wrapping_add(f1(x[0]) ^ self.sk[124]),
            x[2],
            x[3] ^ f0(x[2]).wrapping_add(self.sk[125]),
            x[4],
            x[5].wrapping_add(f1(x[4]) ^ self.sk[126]),
            x[6],
            x[7] ^ f0(x[6]).wrapping_add(self.sk[127]),
        ];

        // Final transformation (출력도 array 순서 그대로, no reverse)
        [
            r31[0].wrapping_add(self.wk[4]),
            r31[1],
            r31[2] ^ self.wk[5],
            r31[3],
            r31[4].wrapping_add(self.wk[6]),
            r31[5],
            r31[6] ^ self.wk[7],
            r31[7],
        ]
    }

    /// 64bit 블록 복호화 — 암호화의 정확한 역연산.
    pub fn decrypt_block(&self, c: &[u8; 8]) -> [u8; 8] {
        // Reverse final transformation
        let mut x = [
            c[0].wrapping_sub(self.wk[4]),
            c[1],
            c[2] ^ self.wk[5],
            c[3],
            c[4].wrapping_sub(self.wk[6]),
            c[5],
            c[6] ^ self.wk[7],
            c[7],
        ];

        // Reverse round 31 (in-place):
        //   r31[1] = x[1] + (F1(x[0]) ^ SK124)  →  x[1] = r31[1] - (F1(x[0]) ^ SK124)
        //   r31[3] = x[3] ^ (F0(x[2]) + SK125)  →  x[3] = r31[3] ^ (F0(x[2]) + SK125)
        // x[0], x[2], x[4], x[6] 는 그대로.
        let new_x = [
            x[0],
            x[1].wrapping_sub(f1(x[0]) ^ self.sk[124]),
            x[2],
            x[3] ^ f0(x[2]).wrapping_add(self.sk[125]),
            x[4],
            x[5].wrapping_sub(f1(x[4]) ^ self.sk[126]),
            x[6],
            x[7] ^ f0(x[6]).wrapping_add(self.sk[127]),
        ];
        x = new_x;

        // Reverse rounds 30..0 (descending):
        //   forward: new_x[0] = x[7] ^ (F0(x[6]) + SK[4i+3])
        //            new_x[1] = x[0]
        //            new_x[2] = x[1] + (F1(x[0]) ^ SK[4i])
        //            new_x[3] = x[2]
        //            new_x[4] = x[3] ^ (F0(x[2]) + SK[4i+1])
        //            new_x[5] = x[4]
        //            new_x[6] = x[5] + (F1(x[4]) ^ SK[4i+2])
        //            new_x[7] = x[6]
        //   inverse (given new_x, recover x):
        //     x[0] = new_x[1]
        //     x[2] = new_x[3]
        //     x[4] = new_x[5]
        //     x[6] = new_x[7]
        //     x[1] = new_x[2] - (F1(x[0]) ^ SK[4i])
        //     x[3] = new_x[4] ^ (F0(x[2]) + SK[4i+1])
        //     x[5] = new_x[6] - (F1(x[4]) ^ SK[4i+2])
        //     x[7] = new_x[0] ^ (F0(x[6]) + SK[4i+3])
        for i in (0..31).rev() {
            let new_x = [
                x[1],                                                       // old x[0]
                x[2].wrapping_sub(f1(x[1]) ^ self.sk[4*i]),                 // old x[1]
                x[3],                                                       // old x[2]
                x[4] ^ f0(x[3]).wrapping_add(self.sk[4*i + 1]),             // old x[3]
                x[5],                                                       // old x[4]
                x[6].wrapping_sub(f1(x[5]) ^ self.sk[4*i + 2]),             // old x[5]
                x[7],                                                       // old x[6]
                x[0] ^ f0(x[7]).wrapping_add(self.sk[4*i + 3]),             // old x[7]
            ];
            x = new_x;
        }

        // Reverse initial transformation (no reverse — array 순서 그대로)
        [
            x[0].wrapping_sub(self.wk[0]),
            x[1],
            x[2] ^ self.wk[1],
            x[3],
            x[4].wrapping_sub(self.wk[2]),
            x[5],
            x[6] ^ self.wk[3],
            x[7],
        ]
    }
}

// ============================================================================
// 8-byte 모드 wrapper (HIGHT 전용 — AES helper 의 16-byte 가정 불가)
// ============================================================================

const BLK: usize = 8;

/// ECB — 데이터 길이는 BLK 의 배수여야 함.
pub(crate) fn hight_ecb_process(
    cipher: impl Fn(&[u8; 8]) -> [u8; 8],
    data: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if data.len() % BLK != 0 {
        return Err("HIGHT-ECB: 데이터 길이는 8 의 배수여야 함");
    }
    let mut out = Vec::with_capacity(data.len());
    // 블록 함수에 참조로 넘기는 스택 블록(암호화 경로에선 평문)과 그 출력(복호화
    // 경로에선 평문)을 소거한다 — AES `ecb_process` 와 같은 정책.
    let mut blk = [0u8; BLK];
    for chunk in data.chunks_exact(BLK) {
        blk.copy_from_slice(chunk);
        let mut ob = cipher(&blk);
        out.extend_from_slice(&ob);
        ob.zeroize();
    }
    blk.zeroize();
    Ok(out)
}

/// CBC PKCS#7 패딩 암호화.
pub(crate) fn hight_cbc_encrypt_pkcs7(
    key: &HightKey128,
    iv: &[u8; BLK],
    pt: &[u8],
) -> Vec<u8> {
    let pad_len = BLK - (pt.len() % BLK);
    // F4: 용량을 미리 확보해 `.extend` 의 realloc 을 회피한다. `pt.to_vec()`(용량=len)
    // 후 extend 하면 realloc 이 평문 첫 할당을 미소거 상태로 free 한다(AES pkcs7_pad 와 동일 정책).
    let mut padded = Vec::with_capacity(pt.len() + pad_len);
    padded.extend_from_slice(pt);
    padded.extend(std::iter::repeat(pad_len as u8).take(pad_len));
    let mut prev = *iv;
    let mut out = Vec::with_capacity(padded.len());
    for chunk in padded.chunks_exact(BLK) {
        let mut blk = [0u8; BLK];
        for i in 0..BLK { blk[i] = chunk[i] ^ prev[i]; }
        let ct = key.encrypt_block(&blk);
        out.extend_from_slice(&ct);
        prev = ct;
        blk.zeroize(); // 평문⊕prev 블록 소거
    }
    padded.zeroize(); // 평문 힙 사본 소거 (AES aes_cbc_encrypt_pkcs7 와 동일)
    out
}

pub(crate) fn hight_cbc_decrypt_pkcs7(
    key: &HightKey128,
    iv: &[u8; BLK],
    ct: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if ct.len() % BLK != 0 || ct.is_empty() {
        return Err("HIGHT-CBC: ciphertext 길이는 8 의 배수 + non-empty");
    }
    let mut prev = *iv;
    let mut out = Vec::with_capacity(ct.len());
    for chunk in ct.chunks_exact(BLK) {
        let blk: [u8; BLK] = chunk.try_into().unwrap();
        let mut dec = key.decrypt_block(&blk);
        for i in 0..BLK { out.push(dec[i] ^ prev[i]); }
        prev = blk;
        dec.zeroize(); // 블록 복호값(pre-XOR, 평문 등가) 소거 — AES CBC 복호와 같은 정책
    }
    // PKCS#7 unpad — 상수시간 검증 (padding oracle 방어).
    // 마지막 BLK 바이트 전체를 항상 검사 (조기 종료 없음), 실패 사유는 단일 Err 로 통일.
    let n = out.len();   // n >= BLK 보장 (위에서 비어있음·비배수 거부).
    let last = out[n - 1];
    // pad_len 범위: 1 ≤ last ≤ BLK. 분기 없는 비트 마스크.
    let range_ok = ((last >= 1) as u8) & ((last <= BLK as u8) as u8);
    // 패딩 영역(마지막 last 바이트)은 모두 last 와 같아야 함. i + last >= BLK 이면 영역 내.
    let mut diff: u8 = 0;
    for i in 0..BLK {
        let in_padding = ((i as u32) + (last as u32) >= BLK as u32) as u8;
        let mask = 0u8.wrapping_sub(in_padding);
        diff |= mask & (out[n - BLK + i] ^ last);
    }
    // F5: black_box 로 옵티마이저가 diff==0 를 조기-단락 분기로 치환하는 것을 차단.
    // 범위 검사 결과는 배리어 **앞에서** 누적값에 접어 넣는다 (range_ok ∈ {0,1} 이므로
    // 범위 밖일 때만 diff 가 0 이 아니게 된다). `range_ok & (black_box(diff)==0)` 처럼
    // 배리어 밖에 두면 컴파일러가 비밀인 pad 길이 바이트의 범위로 먼저 분기하고
    // (`cmp $0x7; ja`) 그 뒤에야 diff 를 검사해, "길이 바이트 불량" 과 "패딩 바이트
    // 불일치" 가 서로 다른 경로를 탄다. 접어 넣으면 판정은 spill 된 diff 에 대한 단일
    // 분기가 된다 (scripts/check_lea_hight_wipe.sh 가 기계어로 확인).
    diff |= range_ok ^ 1;
    let valid = (core::hint::black_box(diff) == 0) as u8;
    if valid == 1 {
        out.truncate(n - last as usize);
        Ok(out)
    } else {
        out.zeroize(); // 패딩 실패 경로의 복호 평문 사본 소거 (AES aes_cbc_decrypt_pkcs7 와 동일)
        Err("HIGHT-CBC: 패딩 검증 실패")
    }
}

/// CBC no-padding (KCAVP 정렬 입력 전용).
pub(crate) fn hight_cbc_encrypt_nopad(
    key: &HightKey128,
    iv: &[u8; BLK],
    pt: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if pt.len() % BLK != 0 {
        return Err("HIGHT-CBC nopad: pt 길이는 8 의 배수여야 함");
    }
    let mut prev = *iv;
    let mut out = Vec::with_capacity(pt.len());
    let mut blk = [0u8; BLK];
    for chunk in pt.chunks_exact(BLK) {
        for i in 0..BLK { blk[i] = chunk[i] ^ prev[i]; }
        let ct = key.encrypt_block(&blk);
        out.extend_from_slice(&ct);
        prev = ct;
    }
    blk.zeroize(); // 마지막 평문⊕prev 블록 소거 (PKCS#7 경로·AES nopad 와 같은 정책)
    Ok(out)
}

pub(crate) fn hight_cbc_decrypt_nopad(
    key: &HightKey128,
    iv: &[u8; BLK],
    ct: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if ct.len() % BLK != 0 {
        return Err("HIGHT-CBC nopad: ct 길이는 8 의 배수여야 함");
    }
    let mut prev = *iv;
    let mut out = Vec::with_capacity(ct.len());
    for chunk in ct.chunks_exact(BLK) {
        let blk: [u8; BLK] = chunk.try_into().unwrap();
        let mut dec = key.decrypt_block(&blk);
        for i in 0..BLK { out.push(dec[i] ^ prev[i]); }
        prev = blk;
        dec.zeroize(); // 블록 복호값(pre-XOR, 평문 등가) 소거 — AES CBC 복호와 같은 정책
    }
    Ok(out)
}

/// CTR — 64-bit big-endian counter increment.
pub(crate) fn hight_ctr_crypt(
    key: &HightKey128,
    init_counter: &[u8; BLK],
    data: &[u8],
) -> Vec<u8> {
    let mut counter = u64::from_be_bytes(*init_counter);
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(BLK) {
        let mut ks = key.encrypt_block(&counter.to_be_bytes());
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
        counter = counter.wrapping_add(1);
        ks.zeroize(); // S-7: keystream 블록 소거 (AES ctr 와 동일 정책)
    }
    out
}

/// OFB — keystream 자기 chaining.
pub(crate) fn hight_ofb_crypt(
    key: &HightKey128,
    iv: &[u8; BLK],
    data: &[u8],
) -> Vec<u8> {
    let mut state = *iv;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(BLK) {
        state = key.encrypt_block(&state);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ state[i]);
        }
    }
    state.zeroize(); // S-7: 마지막 keystream 블록 소거 (AES ofb 와 동일 정책)
    out
}

/// CFB segment encryption (segment_bits ∈ {8, 32, 64}).
/// data 길이는 segment_bits/8 의 배수여야 함.
pub(crate) fn hight_cfb_segment_crypt(
    key: &HightKey128,
    iv: &[u8; BLK],
    data: &[u8],
    segment_bits: usize,
    encrypt: bool,
) -> Result<Vec<u8>, &'static str> {
    if !matches!(segment_bits, 8 | 32 | 64) {
        return Err("HIGHT-CFB: segment_bits ∈ {8, 32, 64}");
    }
    let seg_bytes = segment_bits / 8;
    if data.len() % seg_bytes != 0 {
        return Err("HIGHT-CFB: data 길이는 segment_bits/8 의 배수여야 함");
    }
    let mut state = *iv;
    let mut out = Vec::with_capacity(data.len());
    // 세그먼트 작업 버퍼는 고정 스택 배열 하나를 재사용한다 (세그먼트마다 힙 Vec 을
    // 할당·소거·해제하지 않는다 — CFB8 에서는 바이트당 할당 1회였다). 루프 뒤 1회 소거.
    let mut seg = [0u8; BLK];
    for chunk in data.chunks_exact(seg_bytes) {
        let mut ks = key.encrypt_block(&state);
        for i in 0..seg_bytes { seg[i] = chunk[i] ^ ks[i]; }

        // state 업데이트: 좌측 (BLK - seg_bytes) 바이트는 이전 state 의 우측에서 가져오고,
        //                우측 seg_bytes 는 segment_ct (encrypt) 또는 segment_pt (decrypt)
        let feedback = if encrypt { &seg[..seg_bytes] } else { chunk };
        let mut new_state = [0u8; BLK];
        new_state[..BLK - seg_bytes].copy_from_slice(&state[seg_bytes..]);
        new_state[BLK - seg_bytes..].copy_from_slice(feedback);
        state = new_state;

        out.extend_from_slice(&seg[..seg_bytes]);
        ks.zeroize();      // S-7: keystream 블록 소거
    }
    seg.zeroize();         // S-7: 세그먼트 작업 버퍼 소거 (복호 시 평문 세그먼트)
    state.zeroize();       // S-7: 시프트 레지스터 소거
    Ok(out)
}

/// CFB1 — 비트 단위. input_bits = MSB-first 패킹된 바이트.
pub(crate) fn hight_cfb1_crypt(
    key: &HightKey128,
    iv: &[u8; BLK],
    input_packed: &[u8],
    bit_count: usize,
    encrypt: bool,
) -> Result<Vec<u8>, &'static str> {
    // 바이트 길이로 비교한다 (AES aes_cfb1_crypt 와 같은 모양). `len * 8` 과
    // `bit_count + 7` 은 병적인 길이에서 overflow 할 수 있다 — 수용/거부 집합은 동일.
    let nbytes = bit_count.div_ceil(8);
    if input_packed.len() < nbytes {
        return Err("HIGHT-CFB1: 입력 바이트 < bit_count/8");
    }
    let mut state_u64 = u64::from_be_bytes(*iv);
    let mut out = vec![0u8; nbytes];
    for i in 0..bit_count {
        let mut ks_block = key.encrypt_block(&state_u64.to_be_bytes());
        let ks_msb = (ks_block[0] >> 7) & 1;
        ks_block.zeroize(); // S-7: keystream 블록 소거
        let pt_bit = (input_packed[i / 8] >> (7 - (i % 8))) & 1;
        let ct_bit = pt_bit ^ ks_msb;
        // branchless 출력 비트 설정 — 복호화 시 ct_bit 는 복원 평문 비트(비밀)이므로
        // secret-dependent 분기 제거 (AES CFB1 과 동일 패턴).
        out[i / 8] |= ct_bit << (7 - (i % 8));
        let feedback = if encrypt { ct_bit } else { pt_bit };
        state_u64 = (state_u64 << 1) | feedback as u64;
    }
    state_u64.zeroize(); // 시프트 레지스터 소거 (IV/암호문 비트뿐이지만 AES CFB1 과 같은 정책)
    Ok(out)
}

// ============================================================================
// HightKey128 메서드 인터페이스 (LEA/SEED 패턴 미러)
// ============================================================================

impl HightKey128 {
    pub fn ecb_encrypt(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
        hight_ecb_process(|b| self.encrypt_block(b), data)
    }
    pub fn ecb_decrypt(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
        hight_ecb_process(|b| self.decrypt_block(b), data)
    }
    pub fn cbc_encrypt(&self, pt: &[u8], iv: &[u8; 8]) -> Vec<u8> {
        hight_cbc_encrypt_pkcs7(self, iv, pt)
    }
    pub fn cbc_decrypt(&self, ct: &[u8], iv: &[u8; 8]) -> Result<Vec<u8>, &'static str> {
        hight_cbc_decrypt_pkcs7(self, iv, ct)
    }
    pub fn cbc_encrypt_nopad(&self, pt: &[u8], iv: &[u8; 8]) -> Result<Vec<u8>, &'static str> {
        hight_cbc_encrypt_nopad(self, iv, pt)
    }
    pub fn cbc_decrypt_nopad(&self, ct: &[u8], iv: &[u8; 8]) -> Result<Vec<u8>, &'static str> {
        hight_cbc_decrypt_nopad(self, iv, ct)
    }
    pub fn ctr_crypt(&self, data: &[u8], init_counter: &[u8; 8]) -> Vec<u8> {
        hight_ctr_crypt(self, init_counter, data)
    }
    pub fn ofb_crypt(&self, data: &[u8], iv: &[u8; 8]) -> Vec<u8> {
        hight_ofb_crypt(self, iv, data)
    }
    pub fn cfb_encrypt(&self, data: &[u8], iv: &[u8; 8], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        hight_cfb_segment_crypt(self, iv, data, segment_bits, true)
    }
    pub fn cfb_decrypt(&self, data: &[u8], iv: &[u8; 8], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        hight_cfb_segment_crypt(self, iv, data, segment_bits, false)
    }
    pub fn cfb1_encrypt(&self, input_bits: &[u8], bit_count: usize, iv: &[u8; 8]) -> Result<Vec<u8>, &'static str> {
        hight_cfb1_crypt(self, iv, input_bits, bit_count, true)
    }
    pub fn cfb1_decrypt(&self, input_bits: &[u8], bit_count: usize, iv: &[u8; 8]) -> Result<Vec<u8>, &'static str> {
        hight_cfb1_crypt(self, iv, input_bits, bit_count, false)
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s = s.replace(' ', "");
        (0..s.len()).step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i+2], 16).unwrap())
            .collect()
    }
    fn arr16(s: &str) -> [u8; 16] {
        let v = hex(s); let mut a = [0u8; 16]; a.copy_from_slice(&v); a
    }
    fn arr8(s: &str) -> [u8; 8] {
        let v = hex(s); let mut a = [0u8; 8]; a.copy_from_slice(&v); a
    }

    /// δ_0..δ_4 (RFC kisa-hight LFSR — 알려진 시작값).
    #[test]
    fn delta_lfsr_matches_known_prefix() {
        // 출처: tinycrypt blog + multiple academic references
        assert_eq!(DELTA[0], 0x5A);
        assert_eq!(DELTA[1], 0x6D);
        assert_eq!(DELTA[2], 0x36);
        assert_eq!(DELTA[3], 0x1B);
        assert_eq!(DELTA[4], 0x0D);
        assert_eq!(DELTA[5], 0x06);
        assert_eq!(DELTA[6], 0x03);
        assert_eq!(DELTA[7], 0x41);
    }

    /// 키 스케줄 검증: K[0]=첫 byte 컨벤션 (no reverse) 으로 SK[0..3] 계산.
    /// KEY=00112233...ff → K[0]=0x00, K[1]=0x11, K[2]=0x22, K[3]=0x33
    /// SK[0] = K[0] + δ[0] = 0x00 + 0x5A = 0x5A
    /// SK[1] = K[1] + δ[1] = 0x11 + 0x6D = 0x7E
    /// SK[2] = K[2] + δ[2] = 0x22 + 0x36 = 0x58
    /// SK[3] = K[3] + δ[3] = 0x33 + 0x1B = 0x4E
    #[test]
    fn key_schedule_first_four_subkeys_no_reverse() {
        let key = arr16("00112233445566778899aabbccddeeff");
        let cipher = HightKey128::new(&key);
        assert_eq!(cipher.sk[0], 0x5A);
        assert_eq!(cipher.sk[1], 0x7E);
        assert_eq!(cipher.sk[2], 0x58);
        assert_eq!(cipher.sk[3], 0x4E);
    }

    // IETF draft-kisa-hight TV1/TV2 *원문 출력값* (00f418ae..., 23ce9f72...)은
    // K[0]=LSB reverse 컨벤션 가정. 우리는 KCAVP/DenseLance/OpenSoC convention
    // (no reverse) 로 통일했으므로 같은 입력에 대해 다른 CT 출력 — 새 KAT 사용.
    // DenseLance HIGHT-Python (no reverse) 으로 검증된 oracle.

    /// KCAVP convention TV1 (DenseLance no-reverse): K=00..ff, PT=00..00 → CT=ca4cb60291ff8131
    #[test]
    fn kcavp_test_vector_1_encrypt() {
        let key = arr16("00112233445566778899aabbccddeeff");
        let pt  = arr8("0000000000000000");
        let expected_ct = arr8("ca4cb60291ff8131");
        let cipher = HightKey128::new(&key);
        assert_eq!(cipher.encrypt_block(&pt), expected_ct);
    }

    /// KCAVP convention TV2 (DenseLance no-reverse): K=ff..00, PT=0011..77 → CT=ba10fc4e3e3e8473
    #[test]
    fn kcavp_test_vector_2_encrypt() {
        let key = arr16("ffeeddccbbaa99887766554433221100");
        let pt  = arr8("0011223344556677");
        let expected_ct = arr8("ba10fc4e3e3e8473");
        let cipher = HightKey128::new(&key);
        assert_eq!(cipher.encrypt_block(&pt), expected_ct);
    }

    #[test]
    fn kcavp_test_vector_1_decrypt() {
        let key = arr16("00112233445566778899aabbccddeeff");
        let pt  = arr8("0000000000000000");
        let ct  = arr8("ca4cb60291ff8131");
        let cipher = HightKey128::new(&key);
        assert_eq!(cipher.decrypt_block(&ct), pt);
    }

    #[test]
    fn kcavp_test_vector_2_decrypt() {
        let key = arr16("ffeeddccbbaa99887766554433221100");
        let pt  = arr8("0011223344556677");
        let ct  = arr8("ba10fc4e3e3e8473");
        let cipher = HightKey128::new(&key);
        assert_eq!(cipher.decrypt_block(&ct), pt);
    }

    /// KCAVP Variable Plaintext KAT 패턴 — KEY=0, PT=8000... → CT=d2b366ee33648cce
    /// (DenseLance no-reverse oracle). NSR 채점 결과 이 값이 정답이어야 함.
    #[test]
    fn kcavp_variable_plaintext_record_1() {
        let key = arr16("00000000000000000000000000000000");
        let pt  = arr8("8000000000000000");
        let expected_ct = arr8("d2b366ee33648cce");
        let cipher = HightKey128::new(&key);
        assert_eq!(cipher.encrypt_block(&pt), expected_ct);
    }

    #[test]
    fn round_trip_random_plaintexts() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let cipher = HightKey128::new(&key);
        for byte in 0..=255u8 {
            let pt = [byte; 8];
            let ct = cipher.encrypt_block(&pt);
            let recovered = cipher.decrypt_block(&ct);
            assert_eq!(recovered, pt);
        }
    }

    #[test]
    fn distinct_round_keys() {
        let key = arr16("00112233445566778899aabbccddeeff");
        let cipher = HightKey128::new(&key);
        let mut distinct = std::collections::HashSet::new();
        for &k in cipher.sk.iter() { distinct.insert(k); }
        // 128 round keys 가운데 distinct count 가 충분히 분산되어야 함 (LFSR + key 합)
        assert!(distinct.len() >= 32, "round keys 다양성 부족: {} unique", distinct.len());
    }

    // --- 모드 라운드트립 ---

    #[test]
    fn ecb_round_trip_aligned() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let cipher = HightKey128::new(&key);
        let pt = b"HIGHT 8B!extra16";  // 16 bytes = 2 blocks
        let ct = cipher.ecb_encrypt(pt).unwrap();
        let dec = cipher.ecb_decrypt(&ct).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn ecb_rejects_unaligned() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let cipher = HightKey128::new(&key);
        assert!(cipher.ecb_encrypt(&[1, 2, 3]).is_err());
    }

    #[test]
    fn cbc_pkcs7_round_trip() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let iv = arr8("fedcba9876543210");
        let cipher = HightKey128::new(&key);
        let pt = b"HIGHT-CBC test message";  // 22 bytes (non-aligned)
        let ct = cipher.cbc_encrypt(pt, &iv);
        let dec = cipher.cbc_decrypt(&ct, &iv).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn cbc_pkcs7_invalid_padding_errors_are_indistinguishable() {
        // padding oracle 방어: 서로 다른 패딩 결함이 동일한 Err 메시지여야 한다.
        // (다른 메시지를 주면 공격자가 결함 유형을 구분 → oracle).
        let key = HightKey128::new(&arr16("000102030405060708090a0b0c0d0e0f"));
        let iv = arr8("0000000000000000");

        // 결함 A: 마지막 평문 바이트 = 0x00 → pad length 0 (무효 범위).
        let block_badlen = [0u8; 8];
        let ct_a = hight_cbc_encrypt_nopad(&key, &iv, &block_badlen).unwrap();
        let err_a = hight_cbc_decrypt_pkcs7(&key, &iv, &ct_a).unwrap_err();

        // 결함 B: 마지막 바이트 = 0x03 이지만 직전 패딩 바이트 불일치 → byte mismatch.
        let block_badbyte = [0, 0, 0, 0, 0, 0x00, 0x01, 0x03];
        let ct_b = hight_cbc_encrypt_nopad(&key, &iv, &block_badbyte).unwrap();
        let err_b = hight_cbc_decrypt_pkcs7(&key, &iv, &ct_b).unwrap_err();

        assert_eq!(err_a, err_b, "패딩 오류 메시지가 구분 가능하면 padding oracle");
    }

    /// PKCS#7 unpad 수용 집합 전수 핀: 마지막 평문 바이트 v ∈ 0x00..=0xff 전부와
    /// 잘못된 패딩 바이트의 모든 위치에 대해, "1 ≤ v ≤ 8 이고 꼬리 v 바이트가 모두 v"
    /// 일 때만 Ok(길이 n - v), 그 외에는 정확히 동일한 단일 Err 문자열이어야 한다.
    /// (v = 0x01 은 항상 유효 — "변조하면 무조건 실패" 가 아니다.)
    #[test]
    fn cbc_pkcs7_unpad_accept_set_is_exact() {
        const ERR: &str = "HIGHT-CBC: 패딩 검증 실패";
        let key = HightKey128::new(&arr16("000102030405060708090a0b0c0d0e0f"));
        let iv = arr8("0123456789abcdef");

        let check = |pt: &[u8; 16]| {
            let v = pt[15];
            let vlen = v as usize;
            // 독립 참조 술어 (production 의 마스크 누적과 무관하게 계산).
            let valid = (1..=8).contains(&vlen) && pt[16 - vlen..].iter().all(|&b| b == v);
            let ct = hight_cbc_encrypt_nopad(&key, &iv, pt).unwrap();
            let got = hight_cbc_decrypt_pkcs7(&key, &iv, &ct);
            if valid {
                assert_eq!(got, Ok(pt[..16 - vlen].to_vec()), "v={v:#04x} pt={pt:02x?}");
            } else {
                assert_eq!(got, Err(ERR), "v={v:#04x} pt={pt:02x?}");
            }
        };

        for v in 0..=255u8 {
            // 꼬리가 올바르게 채워진 블록 (v 가 범위 밖이면 블록 전체를 v 로).
            let mut pt = [0xA5u8; 16];
            let fill = (v as usize).clamp(1, 8);
            for b in pt[16 - fill..].iter_mut() { *b = v; }
            check(&pt);
            // 마지막 블록의 각 위치를 하나씩 v 와 다른 값으로 바꾼다 (패딩 안/밖 모두).
            for pos in 8..15 {
                let mut bad = pt;
                bad[pos] = v ^ 0x5A;
                check(&bad);
            }
        }
    }

    #[test]
    fn cbc_nopad_aligned() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let iv = arr8("0000000000000000");
        let cipher = HightKey128::new(&key);
        let pt = [0xAAu8; 16];
        let ct = cipher.cbc_encrypt_nopad(&pt, &iv).unwrap();
        let dec = cipher.cbc_decrypt_nopad(&ct, &iv).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn cbc_nopad_rejects_unaligned() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let iv = arr8("0000000000000000");
        let cipher = HightKey128::new(&key);
        assert!(cipher.cbc_encrypt_nopad(&[1, 2, 3], &iv).is_err());
    }

    #[test]
    fn ctr_round_trip_partial_block() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let counter = arr8("0000000000000000");
        let cipher = HightKey128::new(&key);
        for &len in &[0usize, 1, 7, 8, 9, 15, 16, 17, 100] {
            let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let ct = cipher.ctr_crypt(&pt, &counter);
            assert_eq!(ct.len(), len);
            let pt2 = cipher.ctr_crypt(&ct, &counter);
            assert_eq!(pt, pt2);
        }
    }

    #[test]
    fn ofb_round_trip() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let iv = arr8("0102030405060708");
        let cipher = HightKey128::new(&key);
        let pt = b"OFB HIGHT test message of variable length";
        let ct = cipher.ofb_crypt(pt, &iv);
        let dec = cipher.ofb_crypt(&ct, &iv);
        assert_eq!(dec, pt);
    }

    #[test]
    fn cfb64_round_trip() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let iv = arr8("0102030405060708");
        let cipher = HightKey128::new(&key);
        let pt = b"CFB64 message__exact 16 byt";  // multi-of-8 body
        let pt_aligned = &pt[..24];  // 24 bytes = 3 × 8
        let ct = cipher.cfb_encrypt(pt_aligned, &iv, 64).unwrap();
        let dec = cipher.cfb_decrypt(&ct, &iv, 64).unwrap();
        assert_eq!(dec, pt_aligned);
    }

    #[test]
    fn cfb32_round_trip() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let iv = arr8("0102030405060708");
        let cipher = HightKey128::new(&key);
        let pt = [0x55u8; 12];  // 12 bytes = 3 × 4
        let ct = cipher.cfb_encrypt(&pt, &iv, 32).unwrap();
        let dec = cipher.cfb_decrypt(&ct, &iv, 32).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn cfb8_round_trip() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let iv = arr8("0102030405060708");
        let cipher = HightKey128::new(&key);
        let pt = b"CFB8";
        let ct = cipher.cfb_encrypt(pt, &iv, 8).unwrap();
        let dec = cipher.cfb_decrypt(&ct, &iv, 8).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn cfb_rejects_invalid_segment() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let iv = arr8("0102030405060708");
        let cipher = HightKey128::new(&key);
        // CFB128 은 8-byte 블록에서 불가능
        assert!(cipher.cfb_encrypt(&[0; 16], &iv, 128).is_err());
        // CFB16 비표준
        assert!(cipher.cfb_encrypt(&[0; 16], &iv, 16).is_err());
    }

    #[test]
    fn cfb1_round_trip() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let iv = arr8("0102030405060708");
        let cipher = HightKey128::new(&key);
        let pt_bits = [0b10110100u8, 0b01010101];
        let bit_count = 16;
        let ct = cipher.cfb1_encrypt(&pt_bits, bit_count, &iv).unwrap();
        let dec = cipher.cfb1_decrypt(&ct, bit_count, &iv).unwrap();
        assert_eq!(dec, &pt_bits[..]);
    }

    // ------------------------------------------------------------------
    // 독립 재구성 핀 — 모드 함수를 encrypt_block/decrypt_block 위에 테스트 안에서
    // 직접 다시 짠 참조와 byte 단위로 비교한다. 라운드트립은 자기일관적인 오류
    // (잘못된 feedback 원천, 카운터 증가 방향 등)를 잡지 못한다. 참조는 production
    // helper 를 재사용하지 않는다. KCAVP 채점 PASS 한 현재 동작을 고정하는 용도.
    // ------------------------------------------------------------------

    fn pin_key() -> HightKey128 {
        HightKey128::new(&arr16("0f1e2d3c4b5a69788796a5b4c3d2e1f0"))
    }
    fn pin_data(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i as u8).wrapping_mul(37).wrapping_add(11)).collect()
    }
    fn blk8(b: &[u8]) -> [u8; 8] {
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        a
    }
    fn xor_into(a: &[u8], b: &[u8]) -> Vec<u8> {
        a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect()
    }

    fn ref_cbc_enc(k: &HightKey128, iv: &[u8; 8], pt: &[u8]) -> Vec<u8> {
        let mut prev = iv.to_vec();
        let mut out = Vec::new();
        for c in pt.chunks(8) {
            let ct = k.encrypt_block(&blk8(&xor_into(c, &prev)));
            out.extend_from_slice(&ct);
            prev = ct.to_vec();
        }
        out
    }
    fn ref_cbc_dec(k: &HightKey128, iv: &[u8; 8], ct: &[u8]) -> Vec<u8> {
        let mut prev = iv.to_vec();
        let mut out = Vec::new();
        for c in ct.chunks(8) {
            out.extend(xor_into(&k.decrypt_block(&blk8(c)), &prev));
            prev = c.to_vec();
        }
        out
    }
    /// CFB-s 참조: 시프트 레지스터를 Vec 로 들고 매 세그먼트마다 왼쪽으로 밀어낸다.
    fn ref_cfb(k: &HightKey128, iv: &[u8; 8], data: &[u8], seg: usize, encrypt: bool) -> Vec<u8> {
        let mut sr = iv.to_vec();
        let mut out = Vec::new();
        for c in data.chunks(seg) {
            let ks = k.encrypt_block(&blk8(&sr));
            let o = xor_into(c, &ks[..seg]);
            let ct_seg = if encrypt { o.clone() } else { c.to_vec() };
            sr.drain(..seg);
            sr.extend_from_slice(&ct_seg);
            out.extend(o);
        }
        out
    }
    /// CFB1 참조: 비트 벡터로 풀어서 처리 (MSB-first 패킹).
    fn ref_cfb1(k: &HightKey128, iv: &[u8; 8], input: &[u8], bits: usize, encrypt: bool) -> Vec<u8> {
        let mut sr: Vec<u8> = iv.iter().flat_map(|b| (0..8).rev().map(move |s| (b >> s) & 1)).collect();
        let mut out = vec![0u8; (bits + 7) / 8];
        for i in 0..bits {
            let packed: Vec<u8> = sr.chunks(8).map(|c| c.iter().fold(0u8, |a, &b| (a << 1) | b)).collect();
            let ks = k.encrypt_block(&blk8(&packed))[0] >> 7;
            let inb = (input[i / 8] >> (7 - i % 8)) & 1;
            let o = inb ^ ks;
            out[i / 8] |= o << (7 - i % 8);
            sr.remove(0);
            sr.push(if encrypt { o } else { inb });
        }
        out
    }

    #[test]
    fn ecb_matches_blockwise_recomposition() {
        let k = pin_key();
        for len in [0usize, 8, 16, 40] {
            let pt = pin_data(len);
            let want: Vec<u8> = pt.chunks(8).flat_map(|c| k.encrypt_block(&blk8(c))).collect();
            assert_eq!(k.ecb_encrypt(&pt).unwrap(), want, "ECB enc len={len}");
            let back: Vec<u8> = want.chunks(8).flat_map(|c| k.decrypt_block(&blk8(c))).collect();
            assert_eq!(back, pt);
            assert_eq!(k.ecb_decrypt(&want).unwrap(), pt, "ECB dec len={len}");
        }
    }

    #[test]
    fn cbc_nopad_matches_recomposition() {
        let k = pin_key();
        let iv = arr8("a1b2c3d4e5f60718");
        for len in [0usize, 8, 16, 40] {
            let pt = pin_data(len);
            let want = ref_cbc_enc(&k, &iv, &pt);
            assert_eq!(k.cbc_encrypt_nopad(&pt, &iv).unwrap(), want, "CBC nopad enc len={len}");
            assert_eq!(ref_cbc_dec(&k, &iv, &want), pt);
            assert_eq!(k.cbc_decrypt_nopad(&want, &iv).unwrap(), pt, "CBC nopad dec len={len}");
        }
    }

    #[test]
    fn cbc_pkcs7_matches_recomposition() {
        let k = pin_key();
        let iv = arr8("a1b2c3d4e5f60718");
        for len in [0usize, 1, 7, 8, 9, 16, 22, 40] {
            let pt = pin_data(len);
            let pad = 8 - len % 8;
            let mut padded = pt.clone();
            padded.resize(len + pad, pad as u8);
            let want = ref_cbc_enc(&k, &iv, &padded);
            let ct = k.cbc_encrypt(&pt, &iv);
            assert_eq!(ct, want, "CBC PKCS#7 enc len={len}");
            assert_eq!(k.cbc_decrypt(&ct, &iv).unwrap(), pt, "CBC PKCS#7 dec len={len}");
        }
        // 빈 ciphertext / 비정렬 길이는 거부.
        assert!(k.cbc_decrypt(&[], &iv).is_err());
        assert!(k.cbc_decrypt(&[0u8; 9], &iv).is_err());
    }

    /// 정렬 길이(0/8/16)는 0x08 로 채운 블록 하나가 통째로 붙는다.
    #[test]
    fn cbc_pkcs7_aligned_lengths_add_full_padding_block() {
        let k = pin_key();
        let iv = arr8("0000000000000000");
        for len in [0usize, 8, 16] {
            let pt = pin_data(len);
            let ct = k.cbc_encrypt(&pt, &iv);
            assert_eq!(ct.len(), len + 8, "len={len}");
            assert_eq!(&k.cbc_decrypt_nopad(&ct, &iv).unwrap()[len..], &[8u8; 8]);
            assert_eq!(k.cbc_decrypt(&ct, &iv).unwrap(), pt);
        }
    }

    #[test]
    fn ctr_matches_counter_recomposition_including_carry() {
        let k = pin_key();
        // 0x..ff → 바이트 캐리, 0x..ffff → 2바이트 캐리, ff..ff → 2^64 wrap (현재 동작 핀).
        for ctr_hex in ["0123456789abcdef", "00000000000000ff", "000000000000ffff", "ffffffffffffffff"] {
            let ctr = arr8(ctr_hex);
            let base = u64::from_be_bytes(ctr) as u128;
            for len in [0usize, 1, 7, 8, 9, 15, 16, 17, 40] {
                let data = pin_data(len);
                let mut want = Vec::new();
                for (i, c) in data.chunks(8).enumerate() {
                    let n = ((base + i as u128) % (1u128 << 64)) as u64;
                    let ks = k.encrypt_block(&n.to_be_bytes());
                    want.extend(xor_into(c, &ks));
                }
                assert_eq!(want.len(), len);
                assert_eq!(k.ctr_crypt(&data, &ctr), want, "CTR ctr={ctr_hex} len={len}");
                assert_eq!(k.ctr_crypt(&want, &ctr), data);
            }
        }
    }

    #[test]
    fn ofb_matches_recomposition() {
        let k = pin_key();
        let iv = arr8("a1b2c3d4e5f60718");
        for len in [0usize, 1, 7, 8, 9, 15, 16, 41] {
            let data = pin_data(len);
            let mut st = iv;
            let mut want = Vec::new();
            for c in data.chunks(8) {
                st = k.encrypt_block(&st);
                want.extend(xor_into(c, &st));
            }
            assert_eq!(k.ofb_crypt(&data, &iv), want, "OFB len={len}");
            assert_eq!(k.ofb_crypt(&want, &iv), data);
        }
    }

    #[test]
    fn cfb_segments_match_recomposition() {
        let k = pin_key();
        let iv = arr8("a1b2c3d4e5f60718");
        for seg_bits in [8usize, 32, 64] {
            let seg = seg_bits / 8;
            for nseg in [0usize, 1, 2, 3, 9, 20] {
                let pt = pin_data(nseg * seg);
                let ct = ref_cfb(&k, &iv, &pt, seg, true);
                assert_eq!(k.cfb_encrypt(&pt, &iv, seg_bits).unwrap(), ct, "CFB{seg_bits} enc n={nseg}");
                assert_eq!(ref_cfb(&k, &iv, &ct, seg, false), pt);
                assert_eq!(k.cfb_decrypt(&ct, &iv, seg_bits).unwrap(), pt, "CFB{seg_bits} dec n={nseg}");
            }
        }
        // 세그먼트 배수가 아닌 길이는 거부.
        assert!(k.cfb_encrypt(&[0u8; 5], &iv, 32).is_err());
        assert!(k.cfb_decrypt(&[0u8; 9], &iv, 64).is_err());
    }

    #[test]
    fn cfb1_matches_bitwise_recomposition() {
        let k = pin_key();
        let iv = arr8("a1b2c3d4e5f60718");
        let input = [0b1011_0100u8, 0b0101_1101];
        for bits in [0usize, 1, 7, 8, 9, 16] {
            let ct = ref_cfb1(&k, &iv, &input, bits, true);
            assert_eq!(ct.len(), (bits + 7) / 8);
            assert_eq!(k.cfb1_encrypt(&input, bits, &iv).unwrap(), ct, "CFB1 enc bits={bits}");
            let pt = ref_cfb1(&k, &iv, &ct, bits, false);
            assert_eq!(k.cfb1_decrypt(&ct, bits, &iv).unwrap(), pt, "CFB1 dec bits={bits}");
            // bit_count 밖의 비트는 0 으로 남는다 → 입력의 앞 bits 비트만 복원.
            for i in 0..bits {
                assert_eq!((pt[i / 8] >> (7 - i % 8)) & 1, (input[i / 8] >> (7 - i % 8)) & 1);
            }
        }
        // 긴 입력 (다중 블록 분량의 시프트)
        let long = pin_data(13);
        let ct = ref_cfb1(&k, &iv, &long, 101, true);
        assert_eq!(k.cfb1_encrypt(&long, 101, &iv).unwrap(), ct);
        assert_eq!(k.cfb1_decrypt(&ct, 101, &iv).unwrap(), ref_cfb1(&k, &iv, &ct, 101, false));
    }

    #[test]
    fn cfb1_rejects_bit_count_beyond_input() {
        let k = pin_key();
        let iv = arr8("a1b2c3d4e5f60718");
        const ERR: &str = "HIGHT-CFB1: 입력 바이트 < bit_count/8";
        for bits in [17usize, 24, usize::MAX / 8 + 1, usize::MAX - 6, usize::MAX] {
            assert_eq!(k.cfb1_encrypt(&[0u8; 2], bits, &iv), Err(ERR), "bits={bits}");
            assert_eq!(k.cfb1_decrypt(&[0u8; 2], bits, &iv), Err(ERR), "bits={bits}");
        }
        assert_eq!(k.cfb1_encrypt(&[], 1, &iv), Err(ERR));
        assert_eq!(k.cfb1_encrypt(&[], 0, &iv), Ok(Vec::new()));
    }
}
