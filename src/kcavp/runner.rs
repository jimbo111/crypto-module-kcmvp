//! KCAVP KAT/MMT 러너 — 한 레코드를 받아 우리 AES 구현으로 암호화 → CT 채운 레코드 반환.
//!
//! 디스패치:
//! - ECB: `encrypt_ecb`
//! - CBC: `cbc_encrypt_nopad` (KCAVP는 모두 블록 정렬, no-padding)
//! - CTR: `ctr_crypt`
//! - OFB: `ofb_crypt`
//! - CFB128/64/8: `cfb_encrypt(data, iv, segment_bits)`
//! - CFB1: `cfb1_encrypt(input_bits_packed, bit_count, iv)` — 비트 패킹 변환 필요
//!
//! 키 길이별 (AES-128/192/256) 구조체 분기는 enum dispatch.

use super::parser::{Cipher, DataField, FileSpec, KeyLen, Mode, Record};
use crate::core::aes::{AesKey128, AesKey192, AesKey256};
use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};
use crate::core::seed::SeedKey128;

/// 한 레코드를 암호화하여 CT가 채워진 새 레코드 반환.
/// PT는 보존 (`.rsp`에 그대로 출력).
pub fn process_record(rec: &Record, spec: FileSpec) -> Result<Record, String> {
    if rec.key.len() != spec.key_len.bytes() {
        return Err(format!(
            "KCAVP runner: KEY 길이 불일치 (기대 {}B, 실제 {}B)",
            spec.key_len.bytes(),
            rec.key.len()
        ));
    }

    let ct = match (spec.mode, &rec.pt) {
        (Mode::Cfb1, DataField::Bits(bits)) => {
            let (packed, count) = bits_to_packed_msb(bits);
            let out_packed = if spec.cipher == Cipher::Hight {
                let iv = require_iv_hight(rec, "CFB1")?;
                encrypt_cfb1_hight(&rec.key, &packed, count, &iv)?
            } else {
                let iv = require_iv(rec, "CFB1")?;
                encrypt_cfb1(spec.cipher, spec.key_len, &rec.key, &packed, count, &iv)?
            };
            DataField::Bits(packed_to_bits_msb(&out_packed, count))
        }
        (Mode::Cfb1, _) => {
            return Err("KCAVP runner: CFB1 모드인데 PT가 비트 시퀀스가 아님".to_string());
        }
        (mode, DataField::Bytes(pt)) => {
            let bytes = if spec.cipher == Cipher::Hight {
                encrypt_bytes_hight(mode, &rec.key, rec.iv.as_deref(), pt)?
            } else {
                encrypt_bytes(spec.cipher, mode, spec.key_len, &rec.key, rec.iv.as_deref(), pt)?
            };
            DataField::Bytes(bytes)
        }
        (_, DataField::Bits(_)) => {
            return Err("KCAVP runner: 비-CFB1 모드인데 PT가 비트 시퀀스".to_string());
        }
        (_, DataField::Empty) => {
            return Err("KCAVP runner: PT가 비어있음 (`.req`에 PT 누락)".to_string());
        }
    };

    Ok(Record {
        count: rec.count,
        key: rec.key.clone(),
        iv: rec.iv.clone(),
        iv_keyword: rec.iv_keyword,
        pt: rec.pt.clone(),
        ct,
    })
}

fn require_iv(rec: &Record, mode_name: &str) -> Result<[u8; 16], String> {
    let iv_vec = rec
        .iv
        .as_ref()
        .ok_or_else(|| format!("KCAVP runner: {} 모드인데 IV/CTR 누락", mode_name))?;
    if iv_vec.len() != 16 {
        return Err(format!(
            "KCAVP runner: IV 길이 불일치 (기대 16B, 실제 {}B)",
            iv_vec.len()
        ));
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(iv_vec);
    Ok(iv)
}

/// 키 사이즈·알고리즘 패밀리에 무관한 공통 모드 API를 노출하는 내부 어댑터 트레잇.
/// AES/LEA/ARIA 9종 모두 동일 시그니처(블록 16-byte) → 단일 trait로 dispatch.
trait BlockCipherAny {
    fn encrypt_ecb(&self, data: &[u8]) -> Result<Vec<u8>, &'static str>;
    fn cbc_encrypt_nopad(&self, data: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str>;
    fn ctr_crypt(&self, data: &[u8], iv: &[u8; 16]) -> Vec<u8>;
    fn ofb_crypt(&self, data: &[u8], iv: &[u8; 16]) -> Vec<u8>;
    fn cfb_encrypt(
        &self,
        data: &[u8],
        iv: &[u8; 16],
        segment_bits: usize,
    ) -> Result<Vec<u8>, &'static str>;
    fn cfb1_encrypt(
        &self,
        bits: &[u8],
        bit_count: usize,
        iv: &[u8; 16],
    ) -> Result<Vec<u8>, &'static str>;
}

macro_rules! impl_block_cipher_any {
    ($t:ty, $ecb_method:ident) => {
        impl BlockCipherAny for $t {
            fn encrypt_ecb(&self, d: &[u8]) -> Result<Vec<u8>, &'static str> {
                Self::$ecb_method(self, d)
            }
            fn cbc_encrypt_nopad(&self, d: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
                Self::cbc_encrypt_nopad(self, d, iv)
            }
            fn ctr_crypt(&self, d: &[u8], iv: &[u8; 16]) -> Vec<u8> {
                Self::ctr_crypt(self, d, iv)
            }
            fn ofb_crypt(&self, d: &[u8], iv: &[u8; 16]) -> Vec<u8> {
                Self::ofb_crypt(self, d, iv)
            }
            fn cfb_encrypt(
                &self,
                d: &[u8],
                iv: &[u8; 16],
                s: usize,
            ) -> Result<Vec<u8>, &'static str> {
                Self::cfb_encrypt(self, d, iv, s)
            }
            fn cfb1_encrypt(
                &self,
                bits: &[u8],
                n: usize,
                iv: &[u8; 16],
            ) -> Result<Vec<u8>, &'static str> {
                Self::cfb1_encrypt(self, bits, n, iv)
            }
        }
    };
}
// AES 키 타입은 `encrypt_ecb` 라는 이름. ARIA/LEA 는 `ecb_encrypt` — 매크로 인자로 분기.
impl_block_cipher_any!(AesKey128, encrypt_ecb);
impl_block_cipher_any!(AesKey192, encrypt_ecb);
impl_block_cipher_any!(AesKey256, encrypt_ecb);
impl_block_cipher_any!(LeaKey128, ecb_encrypt);
impl_block_cipher_any!(LeaKey192, ecb_encrypt);
impl_block_cipher_any!(LeaKey256, ecb_encrypt);
impl_block_cipher_any!(AriaKey128, ecb_encrypt);
impl_block_cipher_any!(AriaKey192, ecb_encrypt);
impl_block_cipher_any!(AriaKey256, ecb_encrypt);
impl_block_cipher_any!(SeedKey128, ecb_encrypt);

fn make_cipher(cipher: Cipher, key_len: KeyLen, key: &[u8]) -> Box<dyn BlockCipherAny> {
    match (cipher, key_len) {
        (Cipher::Aes, KeyLen::Bits128) => {
            let mut k = [0u8; 16]; k.copy_from_slice(key);
            Box::new(AesKey128::new(&k))
        }
        (Cipher::Aes, KeyLen::Bits192) => {
            let mut k = [0u8; 24]; k.copy_from_slice(key);
            Box::new(AesKey192::new(&k))
        }
        (Cipher::Aes, KeyLen::Bits256) => {
            let mut k = [0u8; 32]; k.copy_from_slice(key);
            Box::new(AesKey256::new(&k))
        }
        (Cipher::Lea, KeyLen::Bits128) => {
            let mut k = [0u8; 16]; k.copy_from_slice(key);
            Box::new(LeaKey128::new(&k))
        }
        (Cipher::Lea, KeyLen::Bits192) => {
            let mut k = [0u8; 24]; k.copy_from_slice(key);
            Box::new(LeaKey192::new(&k))
        }
        (Cipher::Lea, KeyLen::Bits256) => {
            let mut k = [0u8; 32]; k.copy_from_slice(key);
            Box::new(LeaKey256::new(&k))
        }
        (Cipher::Aria, KeyLen::Bits128) => {
            let mut k = [0u8; 16]; k.copy_from_slice(key);
            Box::new(AriaKey128::new(&k))
        }
        (Cipher::Aria, KeyLen::Bits192) => {
            let mut k = [0u8; 24]; k.copy_from_slice(key);
            Box::new(AriaKey192::new(&k))
        }
        (Cipher::Aria, KeyLen::Bits256) => {
            let mut k = [0u8; 32]; k.copy_from_slice(key);
            Box::new(AriaKey256::new(&k))
        }
        // SEED는 단일 키 사이즈(128bit). 192/256 조합은 잘못된 파일명으로만 도달 가능 → panic.
        (Cipher::Seed, KeyLen::Bits128) => {
            let mut k = [0u8; 16]; k.copy_from_slice(key);
            Box::new(SeedKey128::new(&k))
        }
        (Cipher::Seed, KeyLen::Bits192) | (Cipher::Seed, KeyLen::Bits256) => {
            panic!("KCAVP runner: SEED는 키 사이즈 128만 지원 (입력 파일명 오류)")
        }
        // HIGHT 는 8-byte 블록 → BlockCipherAny (16-byte 가정) 에 들어갈 수 없음.
        // 호출자가 spec.cipher == Cipher::Hight 일 때 분기해서 별도 함수 (encrypt_bytes_hight 등) 호출.
        (Cipher::Hight, _) => {
            panic!("KCAVP runner: HIGHT 는 별도 8-byte 경로 (encrypt_bytes_hight)로 분기되어야 함")
        }
    }
}

fn encrypt_bytes(
    cipher: Cipher,
    mode: Mode,
    key_len: KeyLen,
    key: &[u8],
    iv: Option<&[u8]>,
    pt: &[u8],
) -> Result<Vec<u8>, String> {
    let bc = make_cipher(cipher, key_len, key);
    let iv16 = if mode != Mode::Ecb {
        let v = iv.ok_or_else(|| format!("KCAVP runner: {:?} 모드 IV 누락", mode))?;
        if v.len() != 16 {
            return Err("KCAVP runner: IV 길이 16B 아님".to_string());
        }
        let mut a = [0u8; 16];
        a.copy_from_slice(v);
        Some(a)
    } else {
        None
    };

    match mode {
        Mode::Ecb => bc.encrypt_ecb(pt).map_err(|e| e.to_string()),
        Mode::Cbc => bc.cbc_encrypt_nopad(pt, &iv16.unwrap()).map_err(|e| e.to_string()),
        Mode::Ctr => Ok(bc.ctr_crypt(pt, &iv16.unwrap())),
        Mode::Ofb => Ok(bc.ofb_crypt(pt, &iv16.unwrap())),
        Mode::Cfb8 => bc.cfb_encrypt(pt, &iv16.unwrap(), 8).map_err(|e| e.to_string()),
        Mode::Cfb64 => bc.cfb_encrypt(pt, &iv16.unwrap(), 64).map_err(|e| e.to_string()),
        Mode::Cfb128 => bc.cfb_encrypt(pt, &iv16.unwrap(), 128).map_err(|e| e.to_string()),
        Mode::Cfb32 => Err("CFB32 은 HIGHT 전용 (16-byte 블록 패밀리에 부재)".to_string()),
        Mode::Cfb1 => unreachable!("CFB1은 호출자에서 분기"),
    }
}

fn encrypt_cfb1(
    cipher: Cipher,
    key_len: KeyLen,
    key: &[u8],
    packed: &[u8],
    bit_count: usize,
    iv: &[u8; 16],
) -> Result<Vec<u8>, String> {
    make_cipher(cipher, key_len, key)
        .cfb1_encrypt(packed, bit_count, iv)
        .map_err(|e| e.to_string())
}

// ============================================================================
// HIGHT 전용 8-byte 경로 — BlockCipherAny (16-byte 가정) 우회
// ============================================================================

fn require_iv_hight(rec: &Record, mode_name: &str) -> Result<[u8; 8], String> {
    let iv_vec = rec
        .iv
        .as_ref()
        .ok_or_else(|| format!("KCAVP runner: HIGHT-{} IV/CTR 누락", mode_name))?;
    if iv_vec.len() != 8 {
        return Err(format!(
            "KCAVP runner: HIGHT-{} IV 길이 불일치 (기대 8B, 실제 {}B)",
            mode_name, iv_vec.len()
        ));
    }
    let mut iv = [0u8; 8];
    iv.copy_from_slice(iv_vec);
    Ok(iv)
}

fn encrypt_bytes_hight(
    mode: Mode,
    key: &[u8],
    iv: Option<&[u8]>,
    pt: &[u8],
) -> Result<Vec<u8>, String> {
    let mut k = [0u8; 16];
    if key.len() != 16 {
        return Err("KCAVP runner: HIGHT 키 길이 16B 아님".to_string());
    }
    k.copy_from_slice(key);
    let cipher = crate::core::hight::HightKey128::new(&k);

    let iv8 = if mode != Mode::Ecb {
        let v = iv.ok_or_else(|| format!("KCAVP runner: HIGHT-{:?} IV 누락", mode))?;
        if v.len() != 8 {
            return Err("KCAVP runner: HIGHT IV 길이 8B 아님".to_string());
        }
        let mut a = [0u8; 8];
        a.copy_from_slice(v);
        Some(a)
    } else {
        None
    };

    match mode {
        Mode::Ecb => cipher.ecb_encrypt(pt).map_err(|e| e.to_string()),
        Mode::Cbc => cipher.cbc_encrypt_nopad(pt, &iv8.unwrap()).map_err(|e| e.to_string()),
        Mode::Ctr => Ok(cipher.ctr_crypt(pt, &iv8.unwrap())),
        Mode::Ofb => Ok(cipher.ofb_crypt(pt, &iv8.unwrap())),
        Mode::Cfb8 => cipher.cfb_encrypt(pt, &iv8.unwrap(), 8).map_err(|e| e.to_string()),
        Mode::Cfb32 => cipher.cfb_encrypt(pt, &iv8.unwrap(), 32).map_err(|e| e.to_string()),
        Mode::Cfb64 => cipher.cfb_encrypt(pt, &iv8.unwrap(), 64).map_err(|e| e.to_string()),
        Mode::Cfb128 => Err("HIGHT 는 8-byte 블록이라 CFB128 불가".to_string()),
        Mode::Cfb1 => unreachable!("CFB1은 호출자에서 분기"),
    }
}

fn encrypt_cfb1_hight(
    key: &[u8],
    packed: &[u8],
    bit_count: usize,
    iv: &[u8; 8],
) -> Result<Vec<u8>, String> {
    let mut k = [0u8; 16];
    if key.len() != 16 {
        return Err("KCAVP runner: HIGHT 키 길이 16B 아님".to_string());
    }
    k.copy_from_slice(key);
    crate::core::hight::HightKey128::new(&k)
        .cfb1_encrypt(packed, bit_count, iv)
        .map_err(|e| e.to_string())
}

/// 한 비트 = 한 u8 시퀀스 → MSB-first 패킹된 바이트 + 비트 수.
pub fn bits_to_packed_msb(bits: &[u8]) -> (Vec<u8>, usize) {
    let n = bits.len();
    let nbytes = (n + 7) / 8;
    let mut out = vec![0u8; nbytes];
    for (i, &b) in bits.iter().enumerate() {
        if b & 1 == 1 {
            out[i / 8] |= 1 << (7 - (i % 8));
        }
    }
    (out, n)
}

/// MSB-first 패킹된 바이트 → 한 비트 = 한 u8 시퀀스.
pub fn packed_to_bits_msb(packed: &[u8], bit_count: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(bit_count);
    for i in 0..bit_count {
        out.push((packed[i / 8] >> (7 - (i % 8))) & 1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kcavp::parser::{parse_records, Cipher, FileSpec, IvKeyword, KeyLen, Mode, TestType};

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

    fn spec(kl: KeyLen, m: Mode, t: TestType) -> FileSpec {
        FileSpec {
            cipher: Cipher::Aes,
            key_len: kl,
            mode: m,
            test: t,
        }
    }

    fn spec_with(c: Cipher, kl: KeyLen, m: Mode, t: TestType) -> FileSpec {
        FileSpec { cipher: c, key_len: kl, mode: m, test: t }
    }

    // ECB AES-128, FIPS-197 Appendix C.1
    #[test]
    fn ecb_aes128_fips197_c1() {
        let r = Record {
            count: None,
            key: hex("000102030405060708090A0B0C0D0E0F"),
            iv: None,
            iv_keyword: IvKeyword::None,
            pt: DataField::Bytes(hex("00112233445566778899AABBCCDDEEFF")),
            ct: DataField::Empty,
        };
        let out = process_record(&r, spec(KeyLen::Aes128, Mode::Ecb, TestType::Kat)).unwrap();
        assert_eq!(
            out.ct.unwrap_bytes(),
            hex("69C4E0D86A7B0430D8CDB78070B4C55A").as_slice()
        );
    }

    // ECB AES-192, FIPS-197 Appendix C.2
    #[test]
    fn ecb_aes192_fips197_c2() {
        let r = Record {
            count: None,
            key: hex("000102030405060708090A0B0C0D0E0F1011121314151617"),
            iv: None,
            iv_keyword: IvKeyword::None,
            pt: DataField::Bytes(hex("00112233445566778899AABBCCDDEEFF")),
            ct: DataField::Empty,
        };
        let out = process_record(&r, spec(KeyLen::Aes192, Mode::Ecb, TestType::Kat)).unwrap();
        assert_eq!(
            out.ct.unwrap_bytes(),
            hex("DDA97CA4864CDFE06EAF70A0EC0D7191").as_slice()
        );
    }

    // ECB AES-256, FIPS-197 Appendix C.3
    #[test]
    fn ecb_aes256_fips197_c3() {
        let r = Record {
            count: None,
            key: hex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"),
            iv: None,
            iv_keyword: IvKeyword::None,
            pt: DataField::Bytes(hex("00112233445566778899AABBCCDDEEFF")),
            ct: DataField::Empty,
        };
        let out = process_record(&r, spec(KeyLen::Aes256, Mode::Ecb, TestType::Kat)).unwrap();
        assert_eq!(
            out.ct.unwrap_bytes(),
            hex("8EA2B7CA516745BFEAFC49904B496089").as_slice()
        );
    }

    // CBC AES-128, SP 800-38A F.2.1 (block 1)
    #[test]
    fn cbc_aes128_sp38a_f2_1_block0() {
        let r = Record {
            count: None,
            key: hex("2B7E151628AED2A6ABF7158809CF4F3C"),
            iv: Some(hex("000102030405060708090A0B0C0D0E0F")),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bytes(hex("6BC1BEE22E409F96E93D7E117393172A")),
            ct: DataField::Empty,
        };
        let out = process_record(&r, spec(KeyLen::Aes128, Mode::Cbc, TestType::Kat)).unwrap();
        assert_eq!(
            out.ct.unwrap_bytes(),
            hex("7649ABAC8119B246CEE98E9B12E9197D").as_slice()
        );
    }

    // CTR AES-128, SP 800-38A F.5.1 (block 1)
    #[test]
    fn ctr_aes128_sp38a_f5_1_block0() {
        let r = Record {
            count: None,
            key: hex("2B7E151628AED2A6ABF7158809CF4F3C"),
            iv: Some(hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF")),
            iv_keyword: IvKeyword::Ctr,
            pt: DataField::Bytes(hex("6BC1BEE22E409F96E93D7E117393172A")),
            ct: DataField::Empty,
        };
        let out = process_record(&r, spec(KeyLen::Aes128, Mode::Ctr, TestType::Kat)).unwrap();
        assert_eq!(
            out.ct.unwrap_bytes(),
            hex("874D6191B620E3261BEF6864990DB6CE").as_slice()
        );
    }

    // OFB AES-128, SP 800-38A F.4.1 (block 1)
    #[test]
    fn ofb_aes128_sp38a_f4_1_block0() {
        let r = Record {
            count: None,
            key: hex("2B7E151628AED2A6ABF7158809CF4F3C"),
            iv: Some(hex("000102030405060708090A0B0C0D0E0F")),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bytes(hex("6BC1BEE22E409F96E93D7E117393172A")),
            ct: DataField::Empty,
        };
        let out = process_record(&r, spec(KeyLen::Aes128, Mode::Ofb, TestType::Kat)).unwrap();
        assert_eq!(
            out.ct.unwrap_bytes(),
            hex("3B3FD92EB72DAD20333449F8E83CFB4A").as_slice()
        );
    }

    // CFB128 AES-128, SP 800-38A F.3.13 (block 1)
    #[test]
    fn cfb128_aes128_sp38a_f3_13_block0() {
        let r = Record {
            count: None,
            key: hex("2B7E151628AED2A6ABF7158809CF4F3C"),
            iv: Some(hex("000102030405060708090A0B0C0D0E0F")),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bytes(hex("6BC1BEE22E409F96E93D7E117393172A")),
            ct: DataField::Empty,
        };
        let out = process_record(&r, spec(KeyLen::Aes128, Mode::Cfb128, TestType::Kat)).unwrap();
        assert_eq!(
            out.ct.unwrap_bytes(),
            hex("3B3FD92EB72DAD20333449F8E83CFB4A").as_slice()
        );
    }

    // CFB8 AES-128, SP 800-38A F.3.7 (first 18 bytes)
    #[test]
    fn cfb8_aes128_sp38a_f3_7_first_18_bytes() {
        let r = Record {
            count: None,
            key: hex("2B7E151628AED2A6ABF7158809CF4F3C"),
            iv: Some(hex("000102030405060708090A0B0C0D0E0F")),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bytes(hex("6BC1BEE22E409F96E93D7E117393172AAE2D")),
            ct: DataField::Empty,
        };
        let out = process_record(&r, spec(KeyLen::Aes128, Mode::Cfb8, TestType::Kat)).unwrap();
        assert_eq!(
            out.ct.unwrap_bytes(),
            hex("3B79424C9C0DD436BACE9E0ED4586A4F32B9").as_slice()
        );
    }

    #[test]
    fn cfb1_aes128_first_bit_zero_pt() {
        // OFB AES-128 first block CT[0] = 0x3B → MSB = 0
        // For CFB1 with PT=0: CT bit = 0 XOR MSB(AES_K(IV)) = MSB(AES_K(IV))
        // AES_K(IV) first byte from OFB = 0x3B XOR PT[0] = 0x3B XOR 0x6B = 0x50
        // MSB(0x50) = 0 → CT bit = 0
        let r = Record {
            count: None,
            key: hex("2B7E151628AED2A6ABF7158809CF4F3C"),
            iv: Some(hex("000102030405060708090A0B0C0D0E0F")),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bits(vec![0]),
            ct: DataField::Empty,
        };
        let out = process_record(&r, spec(KeyLen::Aes128, Mode::Cfb1, TestType::Kat)).unwrap();
        assert_eq!(out.ct.unwrap_bits(), &[0u8]);
    }

    #[test]
    fn process_preserves_count_and_iv_keyword() {
        let r = Record {
            count: Some(42),
            key: hex("2B7E151628AED2A6ABF7158809CF4F3C"),
            iv: Some(hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF")),
            iv_keyword: IvKeyword::Ctr,
            pt: DataField::Bytes(hex("6BC1BEE22E409F96E93D7E117393172A")),
            ct: DataField::Empty,
        };
        let out = process_record(&r, spec(KeyLen::Aes128, Mode::Ctr, TestType::Kat)).unwrap();
        assert_eq!(out.count, Some(42));
        assert_eq!(out.iv_keyword, IvKeyword::Ctr);
        assert_eq!(out.iv.as_ref().unwrap(), &hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF"));
    }

    #[test]
    fn process_rejects_wrong_key_length() {
        let r = Record {
            count: None,
            key: hex("000102030405"),
            iv: None,
            iv_keyword: IvKeyword::None,
            pt: DataField::Bytes(hex("00112233445566778899AABBCCDDEEFF")),
            ct: DataField::Empty,
        };
        assert!(process_record(&r, spec(KeyLen::Aes128, Mode::Ecb, TestType::Kat)).is_err());
    }

    #[test]
    fn process_rejects_cfb1_with_byte_pt() {
        let r = Record {
            count: None,
            key: hex("2B7E151628AED2A6ABF7158809CF4F3C"),
            iv: Some(hex("000102030405060708090A0B0C0D0E0F")),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bytes(hex("6B")),
            ct: DataField::Empty,
        };
        assert!(process_record(&r, spec(KeyLen::Aes128, Mode::Cfb1, TestType::Kat)).is_err());
    }

    #[test]
    fn bits_packed_round_trip() {
        let bits = vec![1, 0, 1, 1, 0, 0, 1, 0, 1, 1];
        let (packed, n) = bits_to_packed_msb(&bits);
        assert_eq!(n, 10);
        // 1011_0010, 11000000 → 0xB2, 0xC0
        assert_eq!(packed, vec![0xB2, 0xC0]);
        let back = packed_to_bits_msb(&packed, n);
        assert_eq!(back, bits);
    }

    // ───────── LEA / ARIA dispatch sanity ─────────

    #[test]
    fn lea128_ecb_dispatch_matches_direct_call() {
        let key = [0xAAu8; 16];
        let pt = [0x11u8; 16];
        let direct = crate::core::lea::LeaKey128::new(&key).encrypt_block(&pt);
        let r = Record {
            count: None,
            key: key.to_vec(),
            iv: None,
            iv_keyword: IvKeyword::None,
            pt: DataField::Bytes(pt.to_vec()),
            ct: DataField::Empty,
        };
        let out = process_record(&r, spec_with(Cipher::Lea, KeyLen::Bits128, Mode::Ecb, TestType::Kat)).unwrap();
        assert_eq!(out.ct.unwrap_bytes(), direct.as_slice());
    }

    #[test]
    fn lea256_cbc_dispatch_matches_direct_call() {
        let key = [0xBBu8; 32];
        let iv = [0xCCu8; 16];
        let pt = [0x33u8; 32];
        let direct = crate::core::lea::LeaKey256::new(&key).cbc_encrypt_nopad(&pt, &iv).unwrap();
        let r = Record {
            count: None,
            key: key.to_vec(),
            iv: Some(iv.to_vec()),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bytes(pt.to_vec()),
            ct: DataField::Empty,
        };
        let out = process_record(&r, spec_with(Cipher::Lea, KeyLen::Bits256, Mode::Cbc, TestType::Kat)).unwrap();
        assert_eq!(out.ct.unwrap_bytes(), direct.as_slice());
    }

    #[test]
    fn aria192_ofb_dispatch_matches_direct_call() {
        let key = [0xDDu8; 24];
        let iv = [0xEEu8; 16];
        let pt = [0x55u8; 32];
        let direct = crate::core::aria::AriaKey192::new(&key).ofb_crypt(&pt, &iv);
        let r = Record {
            count: None,
            key: key.to_vec(),
            iv: Some(iv.to_vec()),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bytes(pt.to_vec()),
            ct: DataField::Empty,
        };
        let out = process_record(&r, spec_with(Cipher::Aria, KeyLen::Bits192, Mode::Ofb, TestType::Kat)).unwrap();
        assert_eq!(out.ct.unwrap_bytes(), direct.as_slice());
    }

    #[test]
    fn aria128_cfb1_dispatch_works() {
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let r = Record {
            count: None,
            key: key.to_vec(),
            iv: Some(iv.to_vec()),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bits(vec![1, 0, 1, 1, 0]),
            ct: DataField::Empty,
        };
        let out = process_record(&r, spec_with(Cipher::Aria, KeyLen::Bits128, Mode::Cfb1, TestType::Kat)).unwrap();
        // 5 bits in → 5 bits out (binary 0/1 each)
        assert!(matches!(out.ct, DataField::Bits(ref b) if b.len() == 5 && b.iter().all(|x| *x <= 1)));
    }

    #[test]
    fn lea_aria_dispatch_distinct_outputs_for_same_input() {
        let key = [0x77u8; 16];
        let pt = [0x88u8; 16];
        let r = Record {
            count: None,
            key: key.to_vec(),
            iv: None,
            iv_keyword: IvKeyword::None,
            pt: DataField::Bytes(pt.to_vec()),
            ct: DataField::Empty,
        };
        let aes_ct = process_record(&r, spec_with(Cipher::Aes, KeyLen::Bits128, Mode::Ecb, TestType::Kat)).unwrap();
        let lea_ct = process_record(&r, spec_with(Cipher::Lea, KeyLen::Bits128, Mode::Ecb, TestType::Kat)).unwrap();
        let aria_ct = process_record(&r, spec_with(Cipher::Aria, KeyLen::Bits128, Mode::Ecb, TestType::Kat)).unwrap();
        assert_ne!(aes_ct.ct, lea_ct.ct);
        assert_ne!(lea_ct.ct, aria_ct.ct);
        assert_ne!(aes_ct.ct, aria_ct.ct);
    }

    #[test]
    fn parse_then_process_then_write_full_pipeline() {
        // Mimic processing one .req file end-to-end.
        let req = "\
KEY = 2B7E151628AED2A6ABF7158809CF4F3C
IV = 000102030405060708090A0B0C0D0E0F
PT = 6BC1BEE22E409F96E93D7E117393172A

KEY = 2B7E151628AED2A6ABF7158809CF4F3C
IV = 7649ABAC8119B246CEE98E9B12E9197D
PT = AE2D8A571E03AC9C9EB76FAC45AF8E51
";
        let recs = parse_records(req, Mode::Cbc).unwrap();
        let mut processed = Vec::with_capacity(recs.len());
        for r in &recs {
            processed.push(process_record(r, spec(KeyLen::Aes128, Mode::Cbc, TestType::Kat)).unwrap());
        }
        // Block 0 CT and Block 1 CT from SP 800-38A F.2.1
        assert_eq!(
            processed[0].ct.unwrap_bytes(),
            hex("7649ABAC8119B246CEE98E9B12E9197D").as_slice()
        );
        assert_eq!(
            processed[1].ct.unwrap_bytes(),
            hex("5086CB9B507219EE95DB113A917678B2").as_slice()
        );
    }
}
