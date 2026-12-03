//! [SHA-2] FIPS 180-4 SHA-224 / SHA-256 / SHA-384 / SHA-512
//!
//! 우선순위 3 — KCMVP 승인 해시. HMAC·ECDSA·자가시험 무결성 검사·PQC의 전제 알고리즘.
//!
//! - 외부 crate 의존 금지 (KCMVP 소스코드 심사 대상)
//! - 라운드 상수 K, 초기값 H 하드코딩 (FIPS 180-4 §4.2.2 / §4.2.3)
//! - 스트리밍 API: `new()` → `update(&[u8])`* → `finalize() -> [u8; N]`
//! - 일회성 편의: `sha224(data)`, `sha256(data)`, `sha384(data)`, `sha512(data)`
//! - crate 내부는 `finalize_in_place()` 사용 — 상태를 제자리에서 소거 (by-value 사본 방지)
//!
//! ## 설계 노트
//!
//! - 내부 워드는 big-endian. 입력 바이트는 매 블록 시작에서 W[0..16]로 BE-변환.
//! - 패딩: `0x80` 추가 → 0 패딩 → 메시지 비트길이 BE (SHA-256 64bit, SHA-512 128bit).
//! - 블록 경계와 정확히 맞물리는 메시지는 추가 블록 1개 더 처리 (FIPS 180-4 §5.1).
//! - 누적 길이 카운터 SHA-256 u64 (≤ 2^64-1 비트), SHA-512 u128 (≤ 2^128-1 비트).
//!   실 사용에서 한계는 사실상 무한.

use zeroize::{Zeroize, ZeroizeOnDrop};

// ============================================================================
// SHA-256 (FIPS 180-4 §6.2)
// ============================================================================

const SHA256_BLOCK_BYTES: usize = 64;
const SHA256_OUTPUT_BYTES: usize = 32;

/// FIPS 180-4 §5.3.3 초기값 H(0)
const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// FIPS 180-4 §4.2.2 라운드 상수 K[0..64]
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// SHA-256 누적 컨텍스트 (FIPS 180-4 §6.2).
///
/// 임의 길이 입력을 청크 단위로 누적하다 `finalize()`에서 패딩 + 최종 블록 처리.
// CSP zeroize: HMAC inner 상태·ECDSA/HMAC 키 파생물이 누적 컨텍스트에 남으므로 Drop 시 소거.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Sha256 {
    h: [u32; 8],                 // 누적 해시 상태 (8 × u32 = 256비트)
    buffer: [u8; SHA256_BLOCK_BYTES], // 부분 블록 버퍼
    buffer_len: usize,           // 버퍼에 쌓인 바이트 수 (< 64)
    bit_len: u64,                // 누적 메시지 비트 길이 (패딩에 BE-인코딩)
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            h: SHA256_H0,
            buffer: [0; SHA256_BLOCK_BYTES],
            buffer_len: 0,
            bit_len: 0,
        }
    }

    /// 컨텍스트를 제자리에서 초기 상태(H(0), 빈 버퍼)로 되돌린다. 이전 내용은 소거된다.
    /// `finalize_in_place` 로 소거된 컨텍스트를 다시 쓸 때, 또는 HMAC 재초기화에 사용.
    pub(crate) fn reset(&mut self) {
        self.zeroize();
        self.h = SHA256_H0;
    }

    /// 임의 길이 데이터 누적. 호출 횟수·청크 크기 무관.
    pub fn update(&mut self, data: &[u8]) {
        // 비트 길이 누산 (오버플로 시 wrapping은 spec 한계 초과 — 실무상 무관)
        self.bit_len = self.bit_len.wrapping_add((data.len() as u64) * 8);

        let mut input = data;

        // 1) 기존 버퍼와 합쳐 64바이트 도달 시 즉시 처리
        if self.buffer_len > 0 {
            let need = SHA256_BLOCK_BYTES - self.buffer_len;
            if input.len() >= need {
                self.buffer[self.buffer_len..].copy_from_slice(&input[..need]);
                sha256_compress(&mut self.h, &self.buffer);
                self.buffer_len = 0;
                input = &input[need..];
            } else {
                self.buffer[self.buffer_len..self.buffer_len + input.len()]
                    .copy_from_slice(input);
                self.buffer_len += input.len();
                return;
            }
        }

        // 2) 64바이트 단위 직접 처리
        // 입력 슬라이스를 블록 단위로 직접 차용 — 스택 사본을 만들지 않는다
        // (HMAC 의 첫 블록 K'^ipad 는 호출자 버퍼에만 존재).
        while let Some((block, rest)) = input.split_first_chunk::<SHA256_BLOCK_BYTES>() {
            sha256_compress(&mut self.h, block);
            input = rest;
        }

        // 3) 잔여 부분 버퍼링
        if !input.is_empty() {
            self.buffer[..input.len()].copy_from_slice(input);
            self.buffer_len = input.len();
        }
    }

    /// 패딩 + 최종 블록 처리 후 32바이트 다이제스트 반환. context는 소비됨.
    /// 패딩 + 최종 블록 처리 후 다이제스트를 반환하고 **컨텍스트를 제자리에서 소거**한다.
    ///
    /// by-value `finalize(self)` 는 호출자가 컨텍스트를 인자 임시 슬롯으로 memcpy 한 뒤
    /// 그 사본만 Drop 으로 소거되어, 원본(연쇄값 + 버퍼된 메시지 꼬리)이 호출자 스택에
    /// 남는다. 이 함수는 `&mut self` 로 받아 상태가 놓인 그 주소에서 소거한다.
    ///
    /// 반환 후 `self` 는 전부 0 (H(0) 도 아님) — **그대로는 재사용 불가**. 다시 쓰려면 새
    /// 컨텍스트를 만들거나 (`reset()` 이 있는 타입은) `reset()` 해야 한다. 비밀 중간상태에서
    /// 이어 해시되는 일은 없다.
    #[inline(never)]
    pub(crate) fn finalize_in_place(&mut self) -> [u8; SHA256_OUTPUT_BYTES] {
        let bit_len_be = self.bit_len.to_be_bytes();

        // FIPS 180-4 §5.1.1 패딩: 0x80 → 0x00..0x00 → 64bit BE 길이
        // 부분 블록에 0x80 추가
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        // 길이 8바이트가 안 들어가면 현재 블록 채워 압축한 뒤 새 블록 시작
        if self.buffer_len > SHA256_BLOCK_BYTES - 8 {
            // 현재 블록 끝까지 0 패딩 후 압축
            for b in &mut self.buffer[self.buffer_len..] {
                *b = 0;
            }
            sha256_compress(&mut self.h, &self.buffer);
            self.buffer_len = 0;
        }

        // 길이 필드 직전까지 0 패딩
        for b in &mut self.buffer[self.buffer_len..SHA256_BLOCK_BYTES - 8] {
            *b = 0;
        }
        // 마지막 8바이트: 메시지 비트길이 BE
        self.buffer[SHA256_BLOCK_BYTES - 8..].copy_from_slice(&bit_len_be);
        sha256_compress(&mut self.h, &self.buffer);

        // H[0..8] → 32바이트 BE 출력
        let mut out = [0u8; SHA256_OUTPUT_BYTES];
        for (i, w) in self.h.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
        }
        // 다이제스트 추출 후 상태 전체 소거 (h, buffer, 길이 카운터).
        self.zeroize();
        out
    }

    /// 다이제스트 반환. context 는 소비됨 (`finalize_in_place` 위임 — Drop 이 재소거).
    // 호출자는 `dh_params::PgtHash::digest` (kcavp PGT 경로) 와 시험뿐 — 같은 게이트.
    #[cfg(any(test, feature = "kcavp"))]
    pub fn finalize(mut self) -> [u8; SHA256_OUTPUT_BYTES] {
        self.finalize_in_place()
    }
}

impl Default for Sha256 {
    fn default() -> Self { Self::new() }
}

/// 일회성 SHA-256.
pub fn sha256(data: &[u8]) -> [u8; SHA256_OUTPUT_BYTES] {
    let mut h = Sha256::new();
    h.update(data);
    // 제자리 종료 — 해시 상태가 이 프레임의 `h` 주소에서 소거된다 (by-value 사본 없음).
    h.finalize_in_place()
}

/// FIPS 180-4 §6.2.2 압축 함수. `h` 8워드 상태를 64바이트 블록으로 갱신.
fn sha256_compress(h: &mut [u32; 8], block: &[u8; SHA256_BLOCK_BYTES]) {
    // 1) W[0..64] 메시지 스케줄
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    // 2) 작업변수 a..h
    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
        (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);

    // 3) 64라운드
    for i in 0..64 {
        let big_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = hh
            .wrapping_add(big_s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let big_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = big_s0.wrapping_add(maj);

        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }

    // 4) 누적
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
    // 메시지 스케줄 소거 — w[0..16] 은 원문 블록, HMAC ipad/opad·RFC6979 비밀키 경유 CSP.
    w.zeroize();
}

// ============================================================================
// SHA-512 (FIPS 180-4 §6.4)
// ============================================================================

const SHA512_BLOCK_BYTES: usize = 128;
const SHA512_OUTPUT_BYTES: usize = 64;

/// FIPS 180-4 §5.3.5 초기값 H(0)
const SHA512_H0: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];

/// FIPS 180-4 §4.2.3 라운드 상수 K[0..80]
const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

/// SHA-512 누적 컨텍스트 (FIPS 180-4 §6.4).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Sha512 {
    h: [u64; 8],
    buffer: [u8; SHA512_BLOCK_BYTES],
    buffer_len: usize,
    bit_len: u128, // SHA-512는 128bit 길이 필드
}

impl Sha512 {
    pub fn new() -> Self {
        Self {
            h: SHA512_H0,
            buffer: [0; SHA512_BLOCK_BYTES],
            buffer_len: 0,
            bit_len: 0,
        }
    }

    /// 컨텍스트를 제자리에서 초기 상태(H(0), 빈 버퍼)로 되돌린다. 이전 내용은 소거된다.
    /// `finalize_in_place` 로 소거된 컨텍스트를 다시 쓸 때, 또는 HMAC 재초기화에 사용.
    pub(crate) fn reset(&mut self) {
        self.zeroize();
        self.h = SHA512_H0;
    }

    pub fn update(&mut self, data: &[u8]) {
        self.bit_len = self.bit_len.wrapping_add((data.len() as u128) * 8);
        let mut input = data;

        if self.buffer_len > 0 {
            let need = SHA512_BLOCK_BYTES - self.buffer_len;
            if input.len() >= need {
                self.buffer[self.buffer_len..].copy_from_slice(&input[..need]);
                sha512_compress(&mut self.h, &self.buffer);
                self.buffer_len = 0;
                input = &input[need..];
            } else {
                self.buffer[self.buffer_len..self.buffer_len + input.len()]
                    .copy_from_slice(input);
                self.buffer_len += input.len();
                return;
            }
        }

        // 입력 슬라이스를 블록 단위로 직접 차용 — 스택 사본을 만들지 않는다
        // (HMAC 의 첫 블록 K'^ipad 는 호출자 버퍼에만 존재).
        while let Some((block, rest)) = input.split_first_chunk::<SHA512_BLOCK_BYTES>() {
            sha512_compress(&mut self.h, block);
            input = rest;
        }

        if !input.is_empty() {
            self.buffer[..input.len()].copy_from_slice(input);
            self.buffer_len = input.len();
        }
    }

    /// 패딩 + 최종 블록 처리 후 다이제스트를 반환하고 **컨텍스트를 제자리에서 소거**한다.
    ///
    /// by-value `finalize(self)` 는 호출자가 컨텍스트를 인자 임시 슬롯으로 memcpy 한 뒤
    /// 그 사본만 Drop 으로 소거되어, 원본(연쇄값 + 버퍼된 메시지 꼬리)이 호출자 스택에
    /// 남는다. 이 함수는 `&mut self` 로 받아 상태가 놓인 그 주소에서 소거한다.
    ///
    /// 반환 후 `self` 는 전부 0 (H(0) 도 아님) — **그대로는 재사용 불가**. 다시 쓰려면 새
    /// 컨텍스트를 만들거나 (`reset()` 이 있는 타입은) `reset()` 해야 한다. 비밀 중간상태에서
    /// 이어 해시되는 일은 없다.
    #[inline(never)]
    pub(crate) fn finalize_in_place(&mut self) -> [u8; SHA512_OUTPUT_BYTES] {
        let bit_len_be = self.bit_len.to_be_bytes(); // 16바이트 BE

        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        // SHA-512 길이 필드는 16바이트 → 패딩 임계값은 BLOCK - 16
        if self.buffer_len > SHA512_BLOCK_BYTES - 16 {
            for b in &mut self.buffer[self.buffer_len..] {
                *b = 0;
            }
            sha512_compress(&mut self.h, &self.buffer);
            self.buffer_len = 0;
        }

        for b in &mut self.buffer[self.buffer_len..SHA512_BLOCK_BYTES - 16] {
            *b = 0;
        }
        self.buffer[SHA512_BLOCK_BYTES - 16..].copy_from_slice(&bit_len_be);
        sha512_compress(&mut self.h, &self.buffer);

        let mut out = [0u8; SHA512_OUTPUT_BYTES];
        for (i, w) in self.h.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_be_bytes());
        }
        // 다이제스트 추출 후 상태 전체 소거 (h, buffer, 길이 카운터).
        self.zeroize();
        out
    }

    /// 다이제스트 반환. context 는 소비됨 (`finalize_in_place` 위임 — Drop 이 재소거).
    // 기본(제출) 빌드에는 호출자가 없어 컴파일하지 않는다 — 시험·kcavp 공개 API 전용.
    #[cfg(any(test, feature = "kcavp"))]
    pub fn finalize(mut self) -> [u8; SHA512_OUTPUT_BYTES] {
        self.finalize_in_place()
    }
}

impl Default for Sha512 {
    fn default() -> Self { Self::new() }
}

/// 일회성 SHA-512.
pub fn sha512(data: &[u8]) -> [u8; SHA512_OUTPUT_BYTES] {
    let mut h = Sha512::new();
    h.update(data);
    // 제자리 종료 — 해시 상태가 이 프레임의 `h` 주소에서 소거된다 (by-value 사본 없음).
    h.finalize_in_place()
}

/// FIPS 180-4 §6.4.2 SHA-512 압축 함수.
fn sha512_compress(h: &mut [u64; 8], block: &[u8; SHA512_BLOCK_BYTES]) {
    let mut w = [0u64; 80];
    for i in 0..16 {
        w[i] = u64::from_be_bytes([
            block[i * 8],
            block[i * 8 + 1],
            block[i * 8 + 2],
            block[i * 8 + 3],
            block[i * 8 + 4],
            block[i * 8 + 5],
            block[i * 8 + 6],
            block[i * 8 + 7],
        ]);
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
        (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);

    for i in 0..80 {
        let big_s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ (!e & g);
        let t1 = hh
            .wrapping_add(big_s1)
            .wrapping_add(ch)
            .wrapping_add(SHA512_K[i])
            .wrapping_add(w[i]);
        let big_s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = big_s0.wrapping_add(maj);

        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }

    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
    // 메시지 스케줄 소거 — w[0..16] 은 원문 블록, HMAC ipad/opad·RFC6979 비밀키 경유 CSP.
    w.zeroize();
}

// ============================================================================
// SHA-224 (FIPS 180-4 §6.3) — SHA-256 compression + 다른 H(0) + 224-bit 트렁케이션
// ============================================================================

const SHA224_OUTPUT_BYTES: usize = 28;

/// FIPS 180-4 §5.3.2 초기값 H(0). SHA-384 H(0) 의 하위 32비트와 동일
/// (SHA-384 H(0)[i] = upper_32 || lower_32 중 lower_32).
const SHA224_H0: [u32; 8] = [
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939,
    0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
];

/// SHA-224 누적 컨텍스트. SHA-256 과 같은 512-bit 블록·64-bit 길이 필드 사용.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Sha224 {
    h: [u32; 8],
    buffer: [u8; SHA256_BLOCK_BYTES],
    buffer_len: usize,
    bit_len: u64,
}

impl Sha224 {
    pub fn new() -> Self {
        Self {
            h: SHA224_H0,
            buffer: [0; SHA256_BLOCK_BYTES],
            buffer_len: 0,
            bit_len: 0,
        }
    }

    /// 내부 압축은 SHA-256 과 동일 (`sha256_compress` 재사용).
    pub fn update(&mut self, data: &[u8]) {
        self.bit_len = self.bit_len.wrapping_add((data.len() as u64) * 8);
        let mut input = data;

        if self.buffer_len > 0 {
            let need = SHA256_BLOCK_BYTES - self.buffer_len;
            if input.len() >= need {
                self.buffer[self.buffer_len..].copy_from_slice(&input[..need]);
                sha256_compress(&mut self.h, &self.buffer);
                self.buffer_len = 0;
                input = &input[need..];
            } else {
                self.buffer[self.buffer_len..self.buffer_len + input.len()]
                    .copy_from_slice(input);
                self.buffer_len += input.len();
                return;
            }
        }

        // 입력 슬라이스를 블록 단위로 직접 차용 — 스택 사본을 만들지 않는다
        // (HMAC 의 첫 블록 K'^ipad 는 호출자 버퍼에만 존재).
        while let Some((block, rest)) = input.split_first_chunk::<SHA256_BLOCK_BYTES>() {
            sha256_compress(&mut self.h, block);
            input = rest;
        }

        if !input.is_empty() {
            self.buffer[..input.len()].copy_from_slice(input);
            self.buffer_len = input.len();
        }
    }

    /// 패딩 후 앞 7개 워드(28 바이트) 만 출력 (FIPS 180-4 §6.3.2).
    /// 패딩 + 최종 블록 처리 후 다이제스트를 반환하고 **컨텍스트를 제자리에서 소거**한다.
    ///
    /// by-value `finalize(self)` 는 호출자가 컨텍스트를 인자 임시 슬롯으로 memcpy 한 뒤
    /// 그 사본만 Drop 으로 소거되어, 원본(연쇄값 + 버퍼된 메시지 꼬리)이 호출자 스택에
    /// 남는다. 이 함수는 `&mut self` 로 받아 상태가 놓인 그 주소에서 소거한다.
    ///
    /// 반환 후 `self` 는 전부 0 (H(0) 도 아님) — **그대로는 재사용 불가**. 다시 쓰려면 새
    /// 컨텍스트를 만들거나 (`reset()` 이 있는 타입은) `reset()` 해야 한다. 비밀 중간상태에서
    /// 이어 해시되는 일은 없다.
    #[inline(never)]
    pub(crate) fn finalize_in_place(&mut self) -> [u8; SHA224_OUTPUT_BYTES] {
        let bit_len_be = self.bit_len.to_be_bytes();

        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > SHA256_BLOCK_BYTES - 8 {
            for b in &mut self.buffer[self.buffer_len..] {
                *b = 0;
            }
            sha256_compress(&mut self.h, &self.buffer);
            self.buffer_len = 0;
        }

        for b in &mut self.buffer[self.buffer_len..SHA256_BLOCK_BYTES - 8] {
            *b = 0;
        }
        self.buffer[SHA256_BLOCK_BYTES - 8..].copy_from_slice(&bit_len_be);
        sha256_compress(&mut self.h, &self.buffer);

        // H[0..7] → 28 바이트 BE (H[7] 는 버림)
        let mut out = [0u8; SHA224_OUTPUT_BYTES];
        for i in 0..7 {
            out[i * 4..(i + 1) * 4].copy_from_slice(&self.h[i].to_be_bytes());
        }
        // 다이제스트 추출 후 상태 전체 소거 (h, buffer, 길이 카운터).
        self.zeroize();
        out
    }

    /// 다이제스트 반환. context 는 소비됨 (`finalize_in_place` 위임 — Drop 이 재소거).
    // 호출자는 `dh_params::PgtHash::digest` (kcavp PGT 경로) 와 시험뿐 — 같은 게이트.
    #[cfg(any(test, feature = "kcavp"))]
    pub fn finalize(mut self) -> [u8; SHA224_OUTPUT_BYTES] {
        self.finalize_in_place()
    }
}

impl Default for Sha224 {
    fn default() -> Self { Self::new() }
}

/// 일회성 SHA-224.
pub fn sha224(data: &[u8]) -> [u8; SHA224_OUTPUT_BYTES] {
    let mut h = Sha224::new();
    h.update(data);
    // 제자리 종료 — 해시 상태가 이 프레임의 `h` 주소에서 소거된다 (by-value 사본 없음).
    h.finalize_in_place()
}

// ============================================================================
// SHA-384 (FIPS 180-4 §6.5) — SHA-512 compression + 다른 H(0) + 384-bit 트렁케이션
// ============================================================================

const SHA384_OUTPUT_BYTES: usize = 48;

/// FIPS 180-4 §5.3.4 초기값 H(0).
const SHA384_H0: [u64; 8] = [
    0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
    0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
];

/// SHA-384 누적 컨텍스트. SHA-512 와 같은 1024-bit 블록·128-bit 길이 필드 사용.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Sha384 {
    h: [u64; 8],
    buffer: [u8; SHA512_BLOCK_BYTES],
    buffer_len: usize,
    bit_len: u128,
}

impl Sha384 {
    pub fn new() -> Self {
        Self {
            h: SHA384_H0,
            buffer: [0; SHA512_BLOCK_BYTES],
            buffer_len: 0,
            bit_len: 0,
        }
    }

    /// 내부 압축은 SHA-512 와 동일 (`sha512_compress` 재사용).
    pub fn update(&mut self, data: &[u8]) {
        self.bit_len = self.bit_len.wrapping_add((data.len() as u128) * 8);
        let mut input = data;

        if self.buffer_len > 0 {
            let need = SHA512_BLOCK_BYTES - self.buffer_len;
            if input.len() >= need {
                self.buffer[self.buffer_len..].copy_from_slice(&input[..need]);
                sha512_compress(&mut self.h, &self.buffer);
                self.buffer_len = 0;
                input = &input[need..];
            } else {
                self.buffer[self.buffer_len..self.buffer_len + input.len()]
                    .copy_from_slice(input);
                self.buffer_len += input.len();
                return;
            }
        }

        // 입력 슬라이스를 블록 단위로 직접 차용 — 스택 사본을 만들지 않는다
        // (HMAC 의 첫 블록 K'^ipad 는 호출자 버퍼에만 존재).
        while let Some((block, rest)) = input.split_first_chunk::<SHA512_BLOCK_BYTES>() {
            sha512_compress(&mut self.h, block);
            input = rest;
        }

        if !input.is_empty() {
            self.buffer[..input.len()].copy_from_slice(input);
            self.buffer_len = input.len();
        }
    }

    /// 패딩 후 앞 6개 워드(48 바이트) 만 출력 (FIPS 180-4 §6.5.2).
    /// 패딩 + 최종 블록 처리 후 다이제스트를 반환하고 **컨텍스트를 제자리에서 소거**한다.
    ///
    /// by-value `finalize(self)` 는 호출자가 컨텍스트를 인자 임시 슬롯으로 memcpy 한 뒤
    /// 그 사본만 Drop 으로 소거되어, 원본(연쇄값 + 버퍼된 메시지 꼬리)이 호출자 스택에
    /// 남는다. 이 함수는 `&mut self` 로 받아 상태가 놓인 그 주소에서 소거한다.
    ///
    /// 반환 후 `self` 는 전부 0 (H(0) 도 아님) — **그대로는 재사용 불가**. 다시 쓰려면 새
    /// 컨텍스트를 만들거나 (`reset()` 이 있는 타입은) `reset()` 해야 한다. 비밀 중간상태에서
    /// 이어 해시되는 일은 없다.
    #[inline(never)]
    pub(crate) fn finalize_in_place(&mut self) -> [u8; SHA384_OUTPUT_BYTES] {
        let bit_len_be = self.bit_len.to_be_bytes();

        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > SHA512_BLOCK_BYTES - 16 {
            for b in &mut self.buffer[self.buffer_len..] {
                *b = 0;
            }
            sha512_compress(&mut self.h, &self.buffer);
            self.buffer_len = 0;
        }

        for b in &mut self.buffer[self.buffer_len..SHA512_BLOCK_BYTES - 16] {
            *b = 0;
        }
        self.buffer[SHA512_BLOCK_BYTES - 16..].copy_from_slice(&bit_len_be);
        sha512_compress(&mut self.h, &self.buffer);

        // H[0..6] → 48 바이트 BE (H[6], H[7] 는 버림)
        let mut out = [0u8; SHA384_OUTPUT_BYTES];
        for i in 0..6 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&self.h[i].to_be_bytes());
        }
        // 다이제스트 추출 후 상태 전체 소거 (h, buffer, 길이 카운터).
        self.zeroize();
        out
    }

    /// 다이제스트 반환. context 는 소비됨 (`finalize_in_place` 위임 — Drop 이 재소거).
    // 기본(제출) 빌드에는 호출자가 없어 컴파일하지 않는다 — 시험·kcavp 공개 API 전용.
    #[cfg(any(test, feature = "kcavp"))]
    pub fn finalize(mut self) -> [u8; SHA384_OUTPUT_BYTES] {
        self.finalize_in_place()
    }
}

impl Default for Sha384 {
    fn default() -> Self { Self::new() }
}

/// 일회성 SHA-384.
pub fn sha384(data: &[u8]) -> [u8; SHA384_OUTPUT_BYTES] {
    let mut h = Sha384::new();
    h.update(data);
    // 제자리 종료 — 해시 상태가 이 프레임의 `h` 주소에서 소거된다 (by-value 사본 없음).
    h.finalize_in_place()
}

// ============================================================================
// 테스트
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // 헬퍼: hex 문자열 → 바이트 비교
    fn to_hex(b: &[u8]) -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for x in b { s.push_str(&format!("{:02x}", x)); }
        s
    }

    // ------------------------------------------------------------------
    // SHA-256 KAT (FIPS 180-2 Appendix B 예제 + 잘 알려진 NIST CAVP 벡터 (FIPS 180-4 에는 예제 부록이 없다))
    // ------------------------------------------------------------------

    #[test]
    fn sha256_empty() {
        // 잘 알려진 SHA-256("") 다이제스트
        assert_eq!(
            to_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn sha256_abc() {
        // FIPS 180-2 Appendix B.1
        assert_eq!(
            to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha256_two_block_message() {
        // FIPS 180-2 Appendix B.2 (448 비트 메시지)
        let msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(
            to_hex(&sha256(msg)),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sha256_million_a() {
        // FIPS 180-2 Appendix B.3 — 1,000,000개 'a'
        let mut h = Sha256::new();
        let chunk = vec![b'a'; 1024];
        for _ in 0..(1_000_000 / 1024) {
            h.update(&chunk);
        }
        h.update(&vec![b'a'; 1_000_000 % 1024]);
        assert_eq!(
            to_hex(&h.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn sha256_block_boundary_55_bytes() {
        // 55바이트: 패딩 1바이트(0x80) + 8바이트 길이가 정확히 64에 맞음 → 단일 블록 패딩
        let msg = vec![0x61u8; 55]; // 55개의 'a'
        // 알려진 SHA-256 of 55 'a's
        assert_eq!(
            to_hex(&sha256(&msg)),
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
            "55-byte 입력 (boundary - 9): 단일 블록 패딩 (OpenSSL shasum 교차확인)"
        );
    }

    #[test]
    fn sha256_block_boundary_56_bytes() {
        // 56바이트: 0x80 추가 후 길이 8바이트가 안 들어감 → 두 번째 블록 필요
        let msg = vec![0x61u8; 56];
        assert_eq!(
            to_hex(&sha256(&msg)),
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
            "56-byte 입력: 추가 블록 필요한 패딩 경계"
        );
    }

    #[test]
    fn sha256_exact_block_64_bytes() {
        // 정확히 64바이트: 0x80 + 길이가 새 블록으로 넘어감
        let msg = vec![0x61u8; 64];
        assert_eq!(
            to_hex(&sha256(&msg)),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
            "64-byte 입력: 새 패딩 블록 강제"
        );
    }

    // --- 스트리밍 동치성 ---

    #[test]
    fn sha256_streaming_equals_oneshot_random_chunks() {
        // 동일 메시지를 (a) 한 번에 (b) 다양한 크기 청크로 → 결과 동일해야 함
        let msg: Vec<u8> = (0..1000u32).map(|i| (i & 0xff) as u8).collect();
        let one_shot = sha256(&msg);

        // 1바이트씩
        let mut h = Sha256::new();
        for &b in &msg { h.update(&[b]); }
        assert_eq!(h.finalize(), one_shot, "1바이트 청크");

        // 63·64·65바이트 청크 (블록 경계 직전·정확·직후)
        for chunk_size in [63, 64, 65, 100, 200] {
            let mut h = Sha256::new();
            for c in msg.chunks(chunk_size) { h.update(c); }
            assert_eq!(h.finalize(), one_shot, "청크크기={}", chunk_size);
        }
    }

    #[test]
    fn sha256_clone_preserves_state() {
        // 누적 도중 clone하면 두 인스턴스가 독립적으로 진행 가능해야 함
        let mut a = Sha256::new();
        a.update(b"hello, ");
        let mut b = a.clone();
        a.update(b"world!");
        b.update(b"world!");
        assert_eq!(a.finalize(), b.finalize());
    }

    // ------------------------------------------------------------------
    // SHA-512 KAT (FIPS 180-2 Appendix C)
    // ------------------------------------------------------------------

    #[test]
    fn sha512_empty() {
        assert_eq!(
            to_hex(&sha512(b"")),
            concat!(
                "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce",
                "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
            )
        );
    }

    #[test]
    fn sha512_abc() {
        // FIPS 180-2 Appendix C.1
        assert_eq!(
            to_hex(&sha512(b"abc")),
            concat!(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a",
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            )
        );
    }

    #[test]
    fn sha512_two_block_message() {
        // FIPS 180-2 Appendix C.2 — 896 비트 메시지
        let msg = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert_eq!(
            to_hex(&sha512(msg)),
            concat!(
                "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018",
                "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
            )
        );
    }

    #[test]
    fn sha512_million_a() {
        // FIPS 180-2 Appendix C.3 — 1,000,000개 'a'
        let mut h = Sha512::new();
        let chunk = vec![b'a'; 1024];
        for _ in 0..(1_000_000 / 1024) {
            h.update(&chunk);
        }
        h.update(&vec![b'a'; 1_000_000 % 1024]);
        assert_eq!(
            to_hex(&h.finalize()),
            concat!(
                "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb",
                "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",
            )
        );
    }

    #[test]
    fn sha512_block_boundary_111_bytes() {
        // 111바이트 = SHA-512 블록(128) - 17. 0x80 + 16바이트 길이 = 17 → 단일 블록 경계.
        // python hashlib.sha512 교차확인.
        let msg = vec![0x61u8; 111];
        assert_eq!(
            to_hex(&sha512(&msg)),
            concat!(
                "fa9121c7b32b9e01733d034cfc78cbf67f926c7ed83e82200ef86818196921760",
                "b4beff48404df811b953828274461673c68d04e297b0eb7b2b4d60fc6b566a2",
            )
        );
    }

    #[test]
    fn sha512_block_boundary_112_bytes() {
        // 112바이트 = SHA-512 블록(128) - 16. 0x80 추가 후 길이 16바이트가 안 들어가
        // → 두 번째 블록 패딩 강제.
        let msg = vec![0x61u8; 112];
        assert_eq!(
            to_hex(&sha512(&msg)),
            concat!(
                "c01d080efd492776a1c43bd23dd99d0a2e626d481e16782e75d54c2503b5dc32",
                "bd05f0f1ba33e568b88fd2d970929b719ecbb152f58f130a407c8830604b70ca",
            )
        );
    }

    #[test]
    fn sha512_exact_block_128_bytes() {
        // 정확히 128바이트: 0x80 + 길이가 새 블록으로 강제 이동.
        let msg = vec![0x61u8; 128];
        assert_eq!(
            to_hex(&sha512(&msg)),
            concat!(
                "b73d1929aa615934e61a871596b3f3b33359f42b8175602e89f7e06e5f658a24",
                "3667807ed300314b95cacdd579f3e33abdfbe351909519a846d465c59582f321",
            )
        );
    }

    #[test]
    fn sha512_streaming_equals_oneshot() {
        let msg: Vec<u8> = (0..2000u32).map(|i| (i & 0xff) as u8).collect();
        let one_shot = sha512(&msg);

        for chunk_size in [1, 63, 127, 128, 129, 256] {
            let mut h = Sha512::new();
            for c in msg.chunks(chunk_size) { h.update(c); }
            assert_eq!(h.finalize(), one_shot, "SHA-512 청크크기={}", chunk_size);
        }
    }

    // --- 회귀: 1비트·1바이트 메시지 (단순 디버깅용) ---

    #[test]
    fn sha256_single_byte() {
        // SHA-256(0x00) = 6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d
        assert_eq!(
            to_hex(&sha256(&[0x00])),
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
        );
    }

    // ------------------------------------------------------------------
    // SHA-224 KAT (FIPS 180-4 §6.3 + Python hashlib 교차확인)
    // ------------------------------------------------------------------

    #[test]
    fn sha224_empty() {
        assert_eq!(
            to_hex(&sha224(b"")),
            "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
        );
    }

    #[test]
    fn sha224_abc() {
        // FIPS 180-2 Change Notice 1 예제 1
        assert_eq!(
            to_hex(&sha224(b"abc")),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
    }

    #[test]
    fn sha224_two_block_message() {
        // FIPS 180-2 Change Notice 1 예제 2 — 448 비트 메시지
        let msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(
            to_hex(&sha224(msg)),
            "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525"
        );
    }

    #[test]
    fn sha224_million_a() {
        // FIPS 180-2 Change Notice 1 예제 3 — 1,000,000 개 'a'
        let mut h = Sha224::new();
        let chunk = vec![b'a'; 1024];
        for _ in 0..(1_000_000 / 1024) { h.update(&chunk); }
        h.update(&vec![b'a'; 1_000_000 % 1024]);
        assert_eq!(
            to_hex(&h.finalize()),
            "20794655980c91d8bbb4c1ea97618a4bf03f42581948b2ee4ee7ad67"
        );
    }

    #[test]
    fn sha224_block_boundary_55_56_64_bytes() {
        // SHA-256 과 같은 512-bit 블록 경계
        assert_eq!(to_hex(&sha224(&vec![b'a'; 55])),
            "fb0bd626a70c28541dfa781bb5cc4d7d7f56622a58f01a0b1ddd646f");
        assert_eq!(to_hex(&sha224(&vec![b'a'; 56])),
            "d40854fc9caf172067136f2e29e1380b14626bf6f0dd06779f820dcd");
        assert_eq!(to_hex(&sha224(&vec![b'a'; 64])),
            "a88cd5cde6d6fe9136a4e58b49167461ea95d388ca2bdb7afdc3cbf4");
    }

    #[test]
    fn sha224_streaming_equals_oneshot() {
        let msg: Vec<u8> = (0..1000u32).map(|i| (i & 0xff) as u8).collect();
        let one_shot = sha224(&msg);
        for chunk_size in [1, 63, 64, 65, 100] {
            let mut h = Sha224::new();
            for c in msg.chunks(chunk_size) { h.update(c); }
            assert_eq!(h.finalize(), one_shot, "SHA-224 chunk={}", chunk_size);
        }
    }

    #[test]
    fn sha224_output_is_truncated_sha256_with_different_iv() {
        // SHA-224 는 SHA-256 과 초기값만 다르고 출력은 앞 7 워드만 사용 — H[7] 가 섞여 들어가지 않음을 확인.
        // SHA-224("abc") 의 앞 28 바이트는 SHA-256("abc") 과 절대 일치하지 않음 (IV 다름).
        let a = sha224(b"abc");
        let b = sha256(b"abc");
        assert_ne!(a[..], b[..28], "SHA-224 는 단순 SHA-256 truncation 이 아님 (IV 다름)");
    }

    // ------------------------------------------------------------------
    // SHA-384 KAT (FIPS 180-4 §D + Python hashlib 교차확인)
    // ------------------------------------------------------------------

    #[test]
    fn sha384_empty() {
        assert_eq!(
            to_hex(&sha384(b"")),
            concat!(
                "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf",
                "63f6e1da274edebfe76f65fbd51ad2f14898b95b",
            )
        );
    }

    #[test]
    fn sha384_abc() {
        // FIPS 180-4 §D.1
        assert_eq!(
            to_hex(&sha384(b"abc")),
            concat!(
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a",
                "43ff5bed8086072ba1e7cc2358baeca134c825a7",
            )
        );
    }

    #[test]
    fn sha384_two_block_message() {
        // FIPS 180-4 §D.2 — 896 비트 메시지
        let msg = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert_eq!(
            to_hex(&sha384(msg)),
            concat!(
                "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086",
                "e3b0f712fcc7c71a557e2db966c3e9fa91746039",
            )
        );
    }

    #[test]
    fn sha384_million_a() {
        // FIPS 180-4 §D.3
        let mut h = Sha384::new();
        let chunk = vec![b'a'; 1024];
        for _ in 0..(1_000_000 / 1024) { h.update(&chunk); }
        h.update(&vec![b'a'; 1_000_000 % 1024]);
        assert_eq!(
            to_hex(&h.finalize()),
            concat!(
                "9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5",
                "704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985",
            )
        );
    }

    #[test]
    fn sha384_block_boundary_111_112_128_bytes() {
        assert_eq!(to_hex(&sha384(&vec![b'a'; 111])), concat!(
            "3c37955051cb5c3026f94d551d5b5e2ac38d572ae4e07172085fed81",
            "f8466b8f90dc23a8ffcdea0b8d8e58e8fdacc80a",
        ));
        assert_eq!(to_hex(&sha384(&vec![b'a'; 112])), concat!(
            "187d4e07cb306103c69967bf544d0dfbe9042577599c73c330abc0cb",
            "64c61236d5ed565ee19119d8c31779a38f791fcd",
        ));
        assert_eq!(to_hex(&sha384(&vec![b'a'; 128])), concat!(
            "edb12730a366098b3b2beac75a3bef1b0969b15c48e2163c23d96994",
            "f8d1bef760c7e27f3c464d3829f56c0d53808b0b",
        ));
    }

    #[test]
    fn sha384_streaming_equals_oneshot() {
        let msg: Vec<u8> = (0..2000u32).map(|i| (i & 0xff) as u8).collect();
        let one_shot = sha384(&msg);
        for chunk_size in [1, 63, 127, 128, 129, 256] {
            let mut h = Sha384::new();
            for c in msg.chunks(chunk_size) { h.update(c); }
            assert_eq!(h.finalize(), one_shot, "SHA-384 chunk={}", chunk_size);
        }
    }

    #[test]
    fn sha384_output_differs_from_truncated_sha512() {
        // SHA-384 는 SHA-512 의 앞 48 바이트가 아님 (IV 다름).
        let a = sha384(b"abc");
        let b = sha512(b"abc");
        assert_ne!(a[..], b[..48], "SHA-384 는 단순 SHA-512 truncation 이 아님 (IV 다름)");
    }

    #[test]
    fn sha224_and_sha384_clone_preserves_state() {
        let mut a = Sha224::new();
        a.update(b"partial ");
        let b = a.clone();
        let mut a = a; let mut b = b;
        a.update(b"message"); b.update(b"message");
        assert_eq!(a.finalize(), b.finalize());

        let mut x = Sha384::new();
        x.update(b"partial ");
        let y = x.clone();
        let mut x = x; let mut y = y;
        x.update(b"message"); y.update(b"message");
        assert_eq!(x.finalize(), y.finalize());
    }

    // ------------------------------------------------------------------
    // finalize_in_place ≡ finalize, 길이 0..=300 전수 (HMK-3)
    //
    // 0..=300 은 SHA-256 계열의 55/56/64/119/120/128 과 SHA-512 계열의
    // 111/112/128/239/240/256 패딩 경계를 모두 지난다.
    // 지문 오라클 (Python hashlib, 구현과 독립):
    //   m[i] = (7*i + 3) & 0xff
    //   fp = sha256( H(m[..0]) || H(m[..1]) || ... || H(m[..300]) ).hexdigest()
    // ------------------------------------------------------------------

    fn all_lengths_msg() -> Vec<u8> {
        (0..300usize).map(|i| ((7 * i + 3) & 0xff) as u8).collect()
    }

    macro_rules! all_lengths_test {
        ($name:ident, $ty:ident, $oneshot:ident, $fp:expr) => {
            #[test]
            fn $name() {
                let msg = all_lengths_msg();
                let mut acc = Sha256::new();
                for n in 0..=300usize {
                    let m = &msg[..n];
                    let one = $oneshot(m);
                    // 청크 분할 3종: 1 byte / 7 byte / 블록 경계를 걸치는 61 byte
                    for chunk in [1usize, 7, 61] {
                        let mut a = $ty::new();
                        let mut b = $ty::new();
                        for c in m.chunks(chunk) {
                            a.update(c);
                            b.update(c);
                        }
                        let by_value = a.finalize();
                        let in_place = b.finalize_in_place();
                        assert_eq!(by_value, one, "by-value len={} chunk={}", n, chunk);
                        assert_eq!(in_place, one, "in-place len={} chunk={}", n, chunk);
                    }
                    acc.update(&one);
                }
                assert_eq!(to_hex(&acc.finalize()), $fp, "0..=300 전수 지문 (Python hashlib)");
            }
        };
    }

    all_lengths_test!(
        sha256_finalize_in_place_matches_finalize_all_lengths, Sha256, sha256,
        "7d917fbd2cf49ddff9ad0a8706bba32d204e92e71d2e369c5a03d6af29278c9f"
    );
    all_lengths_test!(
        sha224_finalize_in_place_matches_finalize_all_lengths, Sha224, sha224,
        "9e8cc3bacf01de2927fc29ac5d24a5384b37b724402d774b19fb6aabc03e92ae"
    );
    all_lengths_test!(
        sha512_finalize_in_place_matches_finalize_all_lengths, Sha512, sha512,
        "60aaa3762fae9f89010087979a48af59703cbdd193aa92fd1ffe54f969edc0e7"
    );
    all_lengths_test!(
        sha384_finalize_in_place_matches_finalize_all_lengths, Sha384, sha384,
        "62039f7bb4f7b6c675871fa001ccdba5223d520e59109074a975dc858d67a6b4"
    );

    /// finalize_in_place 이후 컨텍스트는 전부 0 — 비밀 중간상태가 남지 않는다.
    #[test]
    fn finalize_in_place_wipes_state() {
        let mut a = Sha256::new();
        a.update(b"secret-midstate-and-tail");
        let _ = a.finalize_in_place();
        assert_eq!(a.h, [0u32; 8]);
        assert_eq!(a.buffer, [0u8; SHA256_BLOCK_BYTES]);
        assert_eq!((a.buffer_len, a.bit_len), (0, 0));

        let mut b = Sha512::new();
        b.update(b"secret-midstate-and-tail");
        let _ = b.finalize_in_place();
        assert_eq!(b.h, [0u64; 8]);
        assert_eq!(b.buffer, [0u8; SHA512_BLOCK_BYTES]);
        assert_eq!((b.buffer_len, b.bit_len), (0, 0));

        let mut c = Sha224::new();
        c.update(b"secret-midstate-and-tail");
        let _ = c.finalize_in_place();
        assert_eq!(c.h, [0u32; 8]);
        assert_eq!(c.buffer, [0u8; SHA256_BLOCK_BYTES]);

        let mut d = Sha384::new();
        d.update(b"secret-midstate-and-tail");
        let _ = d.finalize_in_place();
        assert_eq!(d.h, [0u64; 8]);
        assert_eq!(d.buffer, [0u8; SHA512_BLOCK_BYTES]);
    }

    /// reset() 은 사용 중이던/소거된 컨텍스트를 새 컨텍스트와 동일하게 만든다.
    #[test]
    fn reset_restores_fresh_state() {
        let mut a = Sha256::new();
        a.update(b"discarded input that spans more than one block ................................");
        a.reset();
        a.update(b"abc");
        assert_eq!(a.finalize_in_place(), sha256(b"abc"));
        a.reset(); // 소거된 상태에서도
        a.update(b"abc");
        assert_eq!(a.finalize_in_place(), sha256(b"abc"));

        let mut b = Sha512::new();
        b.update(&[0x61u8; 200]);
        b.reset();
        b.update(b"abc");
        assert_eq!(b.finalize_in_place(), sha512(b"abc"));
        b.reset();
        b.update(b"abc");
        assert_eq!(b.finalize_in_place(), sha512(b"abc"));
    }

    /// by-value `finalize` 는 기본 빌드에 호출자가 없다 — 기본(제출) 빌드에 컴파일되면 안 된다.
    #[test]
    fn by_value_finalize_not_compiled_into_shipped_module() {
        const GATE: &str = "#[cfg(any(test, feature = \"kcavp\"))]";
        let src = include_str!("hash.rs");
        let production = src.split("#[cfg(test)]\nmod tests {").next().unwrap();
        let lines: Vec<&str> = production.lines().map(str::trim).collect();
        let mut seen = 0;
        for (i, line) in lines.iter().enumerate() {
            // SHA-256/224 의 호출자(dh_params PGT)도 같은 게이트 뒤에 있다 — 4 종 모두 대상.
            if [
                "pub fn finalize(mut self) -> [u8; SHA256_OUTPUT_BYTES]",
                "pub fn finalize(mut self) -> [u8; SHA224_OUTPUT_BYTES]",
                "pub fn finalize(mut self) -> [u8; SHA384_OUTPUT_BYTES]",
                "pub fn finalize(mut self) -> [u8; SHA512_OUTPUT_BYTES]",
            ].iter().any(|p| line.starts_with(p)) {
                seen += 1;
                assert_eq!(lines[i - 1], GATE, "게이트 없음: {line}");
            }
        }
        assert_eq!(seen, 4, "대상 항목을 찾지 못함 — 가드 갱신 필요");
        // dead_code 억제로 살려 두는 방식은 금지 (게이트만 허용).
        let allow = ["#[allow(", "dead_code)]"].concat();
        assert!(!production.contains(allow.as_str()), "hash.rs 운영 코드에 dead_code 억제");
    }
}
