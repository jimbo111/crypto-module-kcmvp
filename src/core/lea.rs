//! 국산 알고리즘 LEA 구현 (TTAK.KO-12.0223)
//!
//! LEA (Lightweight Encryption Algorithm) — NSR 개발, 2012년 표준화.
//! - 블록: 128 비트, 키: 128/192/256, 라운드: 24/28/32
//! - ARX (Addition-Rotation-XOR) 구조
//! - 입출력은 little-endian 32-bit word

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// TTAK.KO-12.0223 §5.1 델타 상수
const DELTA: [u32; 8] = [
    0xc3efe9db, 0x44626b02, 0x79e27c8a, 0x78df30ec,
    0x715ea49e, 0xc785da0a, 0xe04ef22a, 0xe5c40957,
];

const ROUNDS_128: usize = 24;
const ROUNDS_192: usize = 28;
const ROUNDS_256: usize = 32;

#[inline(always)]
fn rol(x: u32, n: u32) -> u32 { x.rotate_left(n) }
#[inline(always)]
fn ror(x: u32, n: u32) -> u32 { x.rotate_right(n) }

#[inline(always)]
fn load_u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
#[inline(always)]
fn store_u32_le(out: &mut [u8], x: u32) {
    out[..4].copy_from_slice(&x.to_le_bytes());
}

fn block_to_words(block: &[u8; 16]) -> [u32; 4] {
    [
        load_u32_le(&block[0..4]),
        load_u32_le(&block[4..8]),
        load_u32_le(&block[8..12]),
        load_u32_le(&block[12..16]),
    ]
}
fn words_to_block(w: &[u32; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    store_u32_le(&mut out[0..4], w[0]);
    store_u32_le(&mut out[4..8], w[1]);
    store_u32_le(&mut out[8..12], w[2]);
    store_u32_le(&mut out[12..16], w[3]);
    out
}

// 라운드 함수 (TTAK.KO-12.0223 §5.2)
#[inline(always)]
fn lea_round_enc(x: [u32; 4], rk: &[u32; 6]) -> [u32; 4] {
    let y0 = rol((x[0] ^ rk[0]).wrapping_add(x[1] ^ rk[1]), 9);
    let y1 = ror((x[1] ^ rk[2]).wrapping_add(x[2] ^ rk[3]), 5);
    let y2 = ror((x[2] ^ rk[4]).wrapping_add(x[3] ^ rk[5]), 3);
    let y3 = x[0];
    [y0, y1, y2, y3]
}

#[inline(always)]
fn lea_round_dec(x: [u32; 4], rk: &[u32; 6]) -> [u32; 4] {
    // 역연산: new X = [old X[3], ROR9(X[0]) - (X[3] ^ rk[1]) ^ ... ]
    // 정라운드: y0 = ROL9((x0^rk0)+(x1^rk1));
    //          y1 = ROR5((x1^rk2)+(x2^rk3));
    //          y2 = ROR3((x2^rk4)+(x3^rk5));
    //          y3 = x0
    // 따라서 x0 = y3
    //        x1 = ROR9(y0) - (x0^rk0) ^ ... = (ROR9(y0).wrapping_sub(x0 ^ rk0)) ^ rk1
    //        x2 = (ROL5(y1).wrapping_sub(x1 ^ rk2)) ^ rk3
    //        x3 = (ROL3(y2).wrapping_sub(x2 ^ rk4)) ^ rk5
    let nx0 = x[3];
    let nx1 = (ror(x[0], 9).wrapping_sub(nx0 ^ rk[0])) ^ rk[1];
    let nx2 = (rol(x[1], 5).wrapping_sub(nx1 ^ rk[2])) ^ rk[3];
    let nx3 = (rol(x[2], 3).wrapping_sub(nx2 ^ rk[4])) ^ rk[5];
    [nx0, nx1, nx2, nx3]
}

// ----- LEA-128 -----

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct LeaKey128 {
    rk: [[u32; 6]; ROUNDS_128],
}

impl LeaKey128 {
    // 라운드키 scratch 는 `Zeroizing` drop-guard 로 감싼다. 구조체에 Drop
    // (ZeroizeOnDrop) 이 있어 rustc 가 반환 슬롯에 직접 만들지 않고 스택 `rk` 를
    // memcpy 해 내보내므로, 원본은 죽은 스택에 그대로 남는다 (LEA-128 스케줄은
    // 가역 → 마스터키와 동치). 구조체를 만든 뒤 `rk.zeroize()` 를 부르는 방식은
    // 결과를 이름 붙은 지역 변수에 담아야 해서 미소거 사본이 하나 더 생긴다 —
    // 반드시 `*rk` 를 tail expression 으로 복사하고 guard 의 drop 에 소거를 맡길 것.
    // `#[inline(never)]`: 감사 대상 본체를 하나로 고정 (호출자에 인라인된 사본은
    // scripts/check_lea_hight_wipe.sh 가 볼 수 없다).
    #[inline(never)]
    pub fn new(key: &[u8; 16]) -> Self {
        let mut t = [
            load_u32_le(&key[0..4]),
            load_u32_le(&key[4..8]),
            load_u32_le(&key[8..12]),
            load_u32_le(&key[12..16]),
        ];
        let mut rk = Zeroizing::new([[0u32; 6]; ROUNDS_128]);
        for i in 0..ROUNDS_128 {
            let d = DELTA[i % 4];
            t[0] = rol(t[0].wrapping_add(rol(d, i as u32)), 1);
            t[1] = rol(t[1].wrapping_add(rol(d, (i as u32) + 1)), 3);
            t[2] = rol(t[2].wrapping_add(rol(d, (i as u32) + 2)), 6);
            t[3] = rol(t[3].wrapping_add(rol(d, (i as u32) + 3)), 11);
            rk[i] = [t[0], t[1], t[2], t[1], t[3], t[1]];
        }
        t.zeroize();
        LeaKey128 { rk: *rk }
    }

    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut x = block_to_words(block);
        for i in 0..ROUNDS_128 {
            x = lea_round_enc(x, &self.rk[i]);
        }
        words_to_block(&x)
    }

    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut x = block_to_words(block);
        for i in (0..ROUNDS_128).rev() {
            x = lea_round_dec(x, &self.rk[i]);
        }
        words_to_block(&x)
    }
}

// ----- LEA-192 -----

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct LeaKey192 {
    rk: [[u32; 6]; ROUNDS_192],
}

impl LeaKey192 {
    // scratch 소거·`#[inline(never)]` 사유는 `LeaKey128::new` 주석 참조.
    #[inline(never)]
    pub fn new(key: &[u8; 24]) -> Self {
        let mut t = [
            load_u32_le(&key[0..4]),
            load_u32_le(&key[4..8]),
            load_u32_le(&key[8..12]),
            load_u32_le(&key[12..16]),
            load_u32_le(&key[16..20]),
            load_u32_le(&key[20..24]),
        ];
        let mut rk = Zeroizing::new([[0u32; 6]; ROUNDS_192]);
        for i in 0..ROUNDS_192 {
            let d = DELTA[i % 6];
            t[0] = rol(t[0].wrapping_add(rol(d, i as u32)), 1);
            t[1] = rol(t[1].wrapping_add(rol(d, (i as u32) + 1)), 3);
            t[2] = rol(t[2].wrapping_add(rol(d, (i as u32) + 2)), 6);
            t[3] = rol(t[3].wrapping_add(rol(d, (i as u32) + 3)), 11);
            t[4] = rol(t[4].wrapping_add(rol(d, (i as u32) + 4)), 13);
            t[5] = rol(t[5].wrapping_add(rol(d, (i as u32) + 5)), 17);
            rk[i] = [t[0], t[1], t[2], t[3], t[4], t[5]];
        }
        t.zeroize();
        LeaKey192 { rk: *rk }
    }

    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut x = block_to_words(block);
        for i in 0..ROUNDS_192 {
            x = lea_round_enc(x, &self.rk[i]);
        }
        words_to_block(&x)
    }

    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut x = block_to_words(block);
        for i in (0..ROUNDS_192).rev() {
            x = lea_round_dec(x, &self.rk[i]);
        }
        words_to_block(&x)
    }
}

// ----- LEA-256 -----

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct LeaKey256 {
    rk: [[u32; 6]; ROUNDS_256],
}

impl LeaKey256 {
    // scratch 소거·`#[inline(never)]` 사유는 `LeaKey128::new` 주석 참조.
    #[inline(never)]
    pub fn new(key: &[u8; 32]) -> Self {
        let mut t = [
            load_u32_le(&key[0..4]),
            load_u32_le(&key[4..8]),
            load_u32_le(&key[8..12]),
            load_u32_le(&key[12..16]),
            load_u32_le(&key[16..20]),
            load_u32_le(&key[20..24]),
            load_u32_le(&key[24..28]),
            load_u32_le(&key[28..32]),
        ];
        let mut rk = Zeroizing::new([[0u32; 6]; ROUNDS_256]);
        for i in 0..ROUNDS_256 {
            let d = DELTA[i % 8];
            let i0 = (6 * i) % 8;
            let i1 = (6 * i + 1) % 8;
            let i2 = (6 * i + 2) % 8;
            let i3 = (6 * i + 3) % 8;
            let i4 = (6 * i + 4) % 8;
            let i5 = (6 * i + 5) % 8;
            t[i0] = rol(t[i0].wrapping_add(rol(d, i as u32)), 1);
            t[i1] = rol(t[i1].wrapping_add(rol(d, (i as u32) + 1)), 3);
            t[i2] = rol(t[i2].wrapping_add(rol(d, (i as u32) + 2)), 6);
            t[i3] = rol(t[i3].wrapping_add(rol(d, (i as u32) + 3)), 11);
            t[i4] = rol(t[i4].wrapping_add(rol(d, (i as u32) + 4)), 13);
            t[i5] = rol(t[i5].wrapping_add(rol(d, (i as u32) + 5)), 17);
            rk[i] = [t[i0], t[i1], t[i2], t[i3], t[i4], t[i5]];
        }
        t.zeroize();
        LeaKey256 { rk: *rk }
    }

    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut x = block_to_words(block);
        for i in 0..ROUNDS_256 {
            x = lea_round_enc(x, &self.rk[i]);
        }
        words_to_block(&x)
    }

    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut x = block_to_words(block);
        for i in (0..ROUNDS_256).rev() {
            x = lea_round_dec(x, &self.rk[i]);
        }
        words_to_block(&x)
    }
}

// =============================================================================
// 운용모드 — AES와 동일한 generic 모드 함수 재사용 (블록 크기 128-bit 동일)
// =============================================================================
//
// `core::aes` 모듈의 `pub(crate)` 모드 함수들은 `F: Fn(&[u8;16])->[u8;16]` 클로저로
// 추상화되어 있어 LEA 블록 함수를 그대로 주입 가능. 모든 모드의 KAT 충실도는
// AES KAT 시리즈로 검증됨 — LEA 측은 블록 wrapping 정확성만 확인.

use crate::core::aes::{
    aes_cbc_decrypt_nopad, aes_cbc_decrypt_pkcs7, aes_cbc_encrypt_nopad,
    aes_cbc_encrypt_pkcs7, aes_cfb1_crypt, aes_cfb_segment_crypt, aes_ctr_crypt,
    aes_ofb_crypt, ecb_process,
};
// LEA-GCM 은 Engine 서비스·POST KAT 이 없다 — 기본(제출) 빌드에는 컴파일하지 않는다.
#[cfg(any(test, feature = "kcavp"))]
use crate::core::aes::{aes_gcm_decrypt_var, aes_gcm_encrypt_var};

macro_rules! impl_lea_modes {
    ($key_ty:ty) => {
        impl $key_ty {
            // ECB
            pub fn ecb_encrypt(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
                ecb_process(data, |b| self.encrypt_block(b))
            }
            pub fn ecb_decrypt(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
                ecb_process(data, |b| self.decrypt_block(b))
            }
            // CBC (PKCS#7)
            pub fn cbc_encrypt(&self, pt: &[u8], iv: &[u8; 16]) -> Vec<u8> {
                aes_cbc_encrypt_pkcs7(pt, iv, |b| self.encrypt_block(b))
            }
            pub fn cbc_decrypt(&self, ct: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
                aes_cbc_decrypt_pkcs7(ct, iv, |b| self.decrypt_block(b))
            }
            // CBC (no padding) — KCAVP nopad 벡터용
            pub fn cbc_encrypt_nopad(&self, pt: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
                aes_cbc_encrypt_nopad(pt, iv, |b| self.encrypt_block(b))
            }
            pub fn cbc_decrypt_nopad(&self, ct: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
                aes_cbc_decrypt_nopad(ct, iv, |b| self.decrypt_block(b))
            }
            // CTR (대칭 — 동일 함수가 enc/dec 양쪽 처리)
            pub fn ctr_crypt(&self, data: &[u8], init_counter: &[u8; 16]) -> Vec<u8> {
                aes_ctr_crypt(data, init_counter, |b| self.encrypt_block(b))
            }
            // OFB (대칭 — 키스트림 동치성)
            pub fn ofb_crypt(&self, data: &[u8], iv: &[u8; 16]) -> Vec<u8> {
                aes_ofb_crypt(data, iv, |b| self.encrypt_block(b))
            }
            // CFB (segment_bits ∈ {8, 64, 128}) — KCAVP CFB8/64/128 카테고리용
            pub fn cfb_encrypt(
                &self, data: &[u8], iv: &[u8; 16], segment_bits: usize,
            ) -> Result<Vec<u8>, &'static str> {
                aes_cfb_segment_crypt(data, iv, segment_bits, true, |b| self.encrypt_block(b))
            }
            pub fn cfb_decrypt(
                &self, data: &[u8], iv: &[u8; 16], segment_bits: usize,
            ) -> Result<Vec<u8>, &'static str> {
                aes_cfb_segment_crypt(data, iv, segment_bits, false, |b| self.encrypt_block(b))
            }
            // CFB1 — 비트 단위. input은 MSB-first 패킹된 바이트.
            pub fn cfb1_encrypt(
                &self, input_bits: &[u8], bit_count: usize, iv: &[u8; 16],
            ) -> Result<Vec<u8>, &'static str> {
                aes_cfb1_crypt(input_bits, bit_count, iv, true, |b| self.encrypt_block(b))
            }
            pub fn cfb1_decrypt(
                &self, input_bits: &[u8], bit_count: usize, iv: &[u8; 16],
            ) -> Result<Vec<u8>, &'static str> {
                aes_cfb1_crypt(input_bits, bit_count, iv, false, |b| self.encrypt_block(b))
            }
            // GCM (가변 IV / 가변 태그 길이) — 시험·kcavp 빌드 전용 (기본 빌드 제외)
            #[cfg(any(test, feature = "kcavp"))]
            pub fn gcm_encrypt_with_tag_len(
                &self, pt: &[u8], aad: &[u8], iv: &[u8], tag_bits: usize,
            ) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
                aes_gcm_encrypt_var(pt, aad, iv, tag_bits, |b| self.encrypt_block(b))
            }
            #[cfg(any(test, feature = "kcavp"))]
            pub fn gcm_decrypt_with_tag_len(
                &self, ct: &[u8], aad: &[u8], iv: &[u8], tag: &[u8],
            ) -> Result<Vec<u8>, &'static str> {
                aes_gcm_decrypt_var(ct, aad, iv, tag, |b| self.encrypt_block(b))
            }
            // 128-bit 태그 편의 API
            #[cfg(any(test, feature = "kcavp"))]
            pub fn gcm_encrypt(
                &self, pt: &[u8], aad: &[u8], iv: &[u8],
            ) -> Result<(Vec<u8>, [u8; 16]), &'static str> {
                let (ct, tv) = self.gcm_encrypt_with_tag_len(pt, aad, iv, 128)?;
                let mut tag = [0u8; 16];
                tag.copy_from_slice(&tv);
                Ok((ct, tag))
            }
            #[cfg(any(test, feature = "kcavp"))]
            pub fn gcm_decrypt(
                &self, ct: &[u8], aad: &[u8], iv: &[u8], tag: &[u8; 16],
            ) -> Result<Vec<u8>, &'static str> {
                self.gcm_decrypt_with_tag_len(ct, aad, iv, tag)
            }
        }
    };
}

impl_lea_modes!(LeaKey128);
impl_lea_modes!(LeaKey192);
impl_lea_modes!(LeaKey256);

#[cfg(test)]
mod tests {
    use super::*;

    // TTAK.KO-12.0223 부록 A — 공식 KAT 벡터
    // LEA-128
    #[test]
    fn lea128_ttak_kat() {
        let key: [u8; 16] = [
            0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
            0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
        ];
        let pt: [u8; 16] = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let expected: [u8; 16] = [
            0x9f, 0xc8, 0x4e, 0x35, 0x28, 0xc6, 0xc6, 0x18,
            0x55, 0x32, 0xc7, 0xa7, 0x04, 0x64, 0x8b, 0xfd,
        ];
        let k = LeaKey128::new(&key);
        let ct = k.encrypt_block(&pt);
        assert_eq!(ct, expected, "LEA-128 enc 불일치");
        let pt2 = k.decrypt_block(&ct);
        assert_eq!(pt2, pt, "LEA-128 왕복 불일치");
    }

    // LEA-192
    #[test]
    fn lea192_ttak_kat() {
        let key: [u8; 24] = [
            0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
            0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
            0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
        ];
        let pt: [u8; 16] = [
            0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
            0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        ];
        let expected: [u8; 16] = [
            0x6f, 0xb9, 0x5e, 0x32, 0x5a, 0xad, 0x1b, 0x87,
            0x8c, 0xdc, 0xf5, 0x35, 0x76, 0x74, 0xc6, 0xf2,
        ];
        let k = LeaKey192::new(&key);
        let ct = k.encrypt_block(&pt);
        assert_eq!(ct, expected, "LEA-192 enc 불일치");
        let pt2 = k.decrypt_block(&ct);
        assert_eq!(pt2, pt, "LEA-192 왕복 불일치");
    }

    // LEA-256
    #[test]
    fn lea256_ttak_kat() {
        let key: [u8; 32] = [
            0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
            0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
            0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
            0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f,
        ];
        let pt: [u8; 16] = [
            0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
            0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
        ];
        let expected: [u8; 16] = [
            0xd6, 0x51, 0xaf, 0xf6, 0x47, 0xb1, 0x89, 0xc1,
            0x3a, 0x89, 0x00, 0xca, 0x27, 0xf9, 0xe1, 0x97,
        ];
        let k = LeaKey256::new(&key);
        let ct = k.encrypt_block(&pt);
        assert_eq!(ct, expected, "LEA-256 enc 불일치");
        let pt2 = k.decrypt_block(&ct);
        assert_eq!(pt2, pt, "LEA-256 왕복 불일치");
    }

    // 왕복 무작위 — 키 스케줄 안정성
    #[test]
    fn lea128_roundtrip_various() {
        let key = [0xa5u8; 16];
        let k = LeaKey128::new(&key);
        for seed in 0..16u8 {
            let pt = [seed; 16];
            assert_eq!(k.decrypt_block(&k.encrypt_block(&pt)), pt);
        }
    }
    #[test]
    fn lea192_roundtrip_various() {
        let key = [0x5au8; 24];
        let k = LeaKey192::new(&key);
        for seed in 0..16u8 {
            let pt = [seed; 16];
            assert_eq!(k.decrypt_block(&k.encrypt_block(&pt)), pt);
        }
    }
    #[test]
    fn lea256_roundtrip_various() {
        let key = [0x3cu8; 32];
        let k = LeaKey256::new(&key);
        for seed in 0..16u8 {
            let pt = [seed; 16];
            assert_eq!(k.decrypt_block(&k.encrypt_block(&pt)), pt);
        }
    }

    // -------- 운용모드 라운드트립 (모드 wrapping 정확성 — 모드 KAT는 AES 측에서 검증) --------

    #[test]
    fn lea128_ecb_roundtrip() {
        let k = LeaKey128::new(&[0x11u8; 16]);
        let pt: Vec<u8> = (0..64u8).collect();
        let ct = k.ecb_encrypt(&pt).unwrap();
        assert_ne!(ct, pt);
        assert_eq!(k.ecb_decrypt(&ct).unwrap(), pt);
    }

    #[test]
    fn lea192_ecb_roundtrip() {
        let k = LeaKey192::new(&[0x22u8; 24]);
        let pt: Vec<u8> = (0..32u8).collect();
        let ct = k.ecb_encrypt(&pt).unwrap();
        assert_eq!(k.ecb_decrypt(&ct).unwrap(), pt);
    }

    #[test]
    fn lea256_ecb_roundtrip() {
        let k = LeaKey256::new(&[0x33u8; 32]);
        let pt: Vec<u8> = (0..48u8).collect();
        let ct = k.ecb_encrypt(&pt).unwrap();
        assert_eq!(k.ecb_decrypt(&ct).unwrap(), pt);
    }

    #[test]
    fn lea128_cbc_pkcs7_roundtrip_various_lengths() {
        let k = LeaKey128::new(&[0x44u8; 16]);
        let iv = [0x55u8; 16];
        for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 100] {
            let pt: Vec<u8> = (0..len as u8).collect();
            let ct = k.cbc_encrypt(&pt, &iv);
            assert_eq!(k.cbc_decrypt(&ct, &iv).unwrap(), pt, "CBC PKCS#7 len={}", len);
        }
    }

    #[test]
    fn lea256_cbc_nopad_roundtrip() {
        let k = LeaKey256::new(&[0x66u8; 32]);
        let iv = [0x77u8; 16];
        let pt: Vec<u8> = (0..48u8).collect(); // 16 배수
        let ct = k.cbc_encrypt_nopad(&pt, &iv).unwrap();
        assert_eq!(k.cbc_decrypt_nopad(&ct, &iv).unwrap(), pt);
    }

    #[test]
    fn lea_cbc_nopad_rejects_unaligned() {
        let k = LeaKey128::new(&[0u8; 16]);
        let iv = [0u8; 16];
        assert!(k.cbc_encrypt_nopad(&[1, 2, 3], &iv).is_err());
        assert!(k.cbc_decrypt_nopad(&[1, 2, 3], &iv).is_err());
    }

    #[test]
    fn lea192_ctr_roundtrip_partial_block() {
        let k = LeaKey192::new(&[0x88u8; 24]);
        let counter = [0x99u8; 16];
        for len in [1usize, 15, 16, 17, 32, 100] {
            let pt: Vec<u8> = (0..len as u8).collect();
            let ct = k.ctr_crypt(&pt, &counter);
            // CTR은 자기 역원 — 다시 호출하면 평문 복원
            let pt2 = k.ctr_crypt(&ct, &counter);
            assert_eq!(pt2, pt, "CTR len={}", len);
        }
    }

    #[test]
    fn lea128_gcm_roundtrip_96bit_iv() {
        let k = LeaKey128::new(&[0xaau8; 16]);
        let iv = [0xbbu8; 12];
        let aad = b"associated data";
        let pt = b"hello LEA-GCM world!".to_vec();
        let (ct, tag) = k.gcm_encrypt(&pt, aad, &iv).unwrap();
        let dec = k.gcm_decrypt(&ct, aad, &iv, &tag).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn lea256_gcm_non96bit_iv_and_truncated_tag() {
        let k = LeaKey256::new(&[0xccu8; 32]);
        let iv = [0xddu8; 8]; // 비-96 IV → GHASH-based J0
        let aad = b"";
        let pt = b"truncated tag test".to_vec();
        for tag_bits in [32usize, 64, 96, 128] {
            let (ct, tag) = k.gcm_encrypt_with_tag_len(&pt, aad, &iv, tag_bits).unwrap();
            assert_eq!(tag.len(), tag_bits / 8);
            let dec = k.gcm_decrypt_with_tag_len(&ct, aad, &iv, &tag).unwrap();
            assert_eq!(dec, pt, "GCM tag_bits={}", tag_bits);
        }
    }

    #[test]
    fn lea192_gcm_rejects_tampered_tag() {
        let k = LeaKey192::new(&[0xeeu8; 24]);
        let iv = [0xffu8; 12];
        let pt = b"auth me".to_vec();
        let (ct, mut tag) = k.gcm_encrypt(&pt, b"", &iv).unwrap();
        tag[0] ^= 1;
        assert!(k.gcm_decrypt(&ct, b"", &iv, &tag).is_err());
    }

    // ------------------------------------------------------------------
    // OFB / CFB8·64·128 / CFB1 독립 재구성 핀 (3 키 크기 × 양방향).
    // 기본 테스트 빌드에서 이 wrapper 들(특히 cfb_*/cfb1_* 의 true/false 방향
    // 플래그)을 실제로 태우는 테스트가 없었다. 참조는 `encrypt_block` 위에 테스트
    // 안에서 직접 다시 짠 것으로, `core::aes` 의 모드 helper 를 재사용하지 않는다.
    // ------------------------------------------------------------------

    fn pin_data(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i as u8).wrapping_mul(29).wrapping_add(7)).collect()
    }
    fn blk16(b: &[u8]) -> [u8; 16] {
        let mut a = [0u8; 16];
        a.copy_from_slice(b);
        a
    }
    fn xor_into(a: &[u8], b: &[u8]) -> Vec<u8> {
        a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect()
    }
    type Enc<'a> = &'a dyn Fn(&[u8; 16]) -> [u8; 16];

    fn ref_ofb(enc: Enc, iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
        let mut st = *iv;
        let mut out = Vec::new();
        for c in data.chunks(16) {
            st = enc(&st);
            out.extend(xor_into(c, &st));
        }
        out
    }
    /// CFB-s 참조: 시프트 레지스터를 Vec 로 들고 매 세그먼트마다 왼쪽으로 밀어낸다.
    fn ref_cfb(enc: Enc, iv: &[u8; 16], data: &[u8], seg: usize, encrypt: bool) -> Vec<u8> {
        let mut sr = iv.to_vec();
        let mut out = Vec::new();
        for c in data.chunks(seg) {
            let ks = enc(&blk16(&sr));
            let o = xor_into(c, &ks[..seg]);
            let ct_seg = if encrypt { o.clone() } else { c.to_vec() };
            sr.drain(..seg);
            sr.extend_from_slice(&ct_seg);
            out.extend(o);
        }
        out
    }
    /// CFB1 참조: 128-bit 시프트 레지스터를 u128 로 (MSB-first 패킹).
    fn ref_cfb1(enc: Enc, iv: &[u8; 16], input: &[u8], bits: usize, encrypt: bool) -> Vec<u8> {
        let mut sr = u128::from_be_bytes(*iv);
        let mut out = vec![0u8; (bits + 7) / 8];
        for i in 0..bits {
            let ks = enc(&sr.to_be_bytes())[0] >> 7;
            let inb = (input[i / 8] >> (7 - i % 8)) & 1;
            let o = inb ^ ks;
            out[i / 8] |= o << (7 - i % 8);
            sr = (sr << 1) | (if encrypt { o } else { inb }) as u128;
        }
        out
    }

    macro_rules! lea_mode_pins {
        ($name:ident, $key_ty:ty, $key:expr) => {
            #[test]
            fn $name() {
                let k = <$key_ty>::new(&$key);
                let enc = |b: &[u8; 16]| k.encrypt_block(b);
                let iv: [u8; 16] = [
                    0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18,
                    0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90,
                ];

                // OFB (부분 블록 포함)
                for len in [0usize, 1, 15, 16, 17, 33, 80] {
                    let data = pin_data(len);
                    let want = ref_ofb(&enc, &iv, &data);
                    assert_eq!(k.ofb_crypt(&data, &iv), want, "OFB len={len}");
                    assert_eq!(k.ofb_crypt(&want, &iv), data);
                }

                // CFB8 / CFB64 / CFB128 — 양방향
                for seg_bits in [8usize, 64, 128] {
                    let seg = seg_bits / 8;
                    for nseg in [0usize, 1, 2, 3, 5, 35] {
                        let pt = pin_data(nseg * seg);
                        let ct = ref_cfb(&enc, &iv, &pt, seg, true);
                        assert_eq!(k.cfb_encrypt(&pt, &iv, seg_bits).unwrap(), ct,
                                   "CFB{seg_bits} enc n={nseg}");
                        assert_eq!(ref_cfb(&enc, &iv, &ct, seg, false), pt);
                        assert_eq!(k.cfb_decrypt(&ct, &iv, seg_bits).unwrap(), pt,
                                   "CFB{seg_bits} dec n={nseg}");
                    }
                }

                // CFB1 — 8 의 배수가 아닌 bit_count 포함, 양방향
                let input = pin_data(21);
                for bits in [0usize, 1, 7, 8, 9, 16, 131, 168] {
                    let ct = ref_cfb1(&enc, &iv, &input, bits, true);
                    assert_eq!(k.cfb1_encrypt(&input, bits, &iv).unwrap(), ct, "CFB1 enc bits={bits}");
                    let pt = ref_cfb1(&enc, &iv, &ct, bits, false);
                    assert_eq!(k.cfb1_decrypt(&ct, bits, &iv).unwrap(), pt, "CFB1 dec bits={bits}");
                    for i in 0..bits {
                        assert_eq!((pt[i / 8] >> (7 - i % 8)) & 1, (input[i / 8] >> (7 - i % 8)) & 1);
                    }
                }
                // bit_count > 8 * len 은 거부
                assert!(k.cfb1_encrypt(&input, 169, &iv).is_err());
                assert!(k.cfb1_decrypt(&input, 169, &iv).is_err());
                assert!(k.cfb1_encrypt(&input, usize::MAX, &iv).is_err());
            }
        };
    }

    lea_mode_pins!(lea128_ofb_cfb_cfb1_match_recomposition, LeaKey128, [
        0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
        0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
    ]);
    lea_mode_pins!(lea192_ofb_cfb_cfb1_match_recomposition, LeaKey192, [
        0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
        0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
        0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
    ]);
    lea_mode_pins!(lea256_ofb_cfb_cfb1_match_recomposition, LeaKey256, [
        0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
        0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
        0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
        0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f,
    ]);

    /// LEA-GCM 은 Engine 서비스·POST KAT 이 없다 — 기본(제출) 빌드에 컴파일되면 안 된다.
    #[test]
    fn lea_gcm_not_compiled_into_shipped_module() {
        const GATE: &str = "#[cfg(any(test, feature = \"kcavp\"))]";
        let src = include_str!("lea.rs");
        let production = src.split("#[cfg(test)]\nmod tests {").next().unwrap();
        let lines: Vec<&str> = production.lines().map(str::trim).collect();
        let mut seen = 0;
        for (i, line) in lines.iter().enumerate() {
            if ["pub fn gcm_"].iter().any(|p| line.starts_with(p)) {
                seen += 1;
                assert_eq!(lines[i - 1], GATE, "게이트 없음: {line}");
            }
        }
        assert!(seen > 0, "대상 항목을 찾지 못함 — 가드 갱신 필요");
    }
}
