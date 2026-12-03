//! AES 백엔드 — `AesKey128/192/256` → `DrbgBlockCipher` impl.
//!
//! AES key 타입의 실제 시그니처:
//!   - `pub fn new(key: &[u8; N]) -> Self` (panic-free, 길이 컴파일타임 강제)
//!   - `pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16]` (반환 by value)
//! trait은 슬라이스 기반(`&[u8]` / `&mut [u8]`)이므로 어댑터로 변환.

use super::trait_def::{BlockCipherKind, DrbgBlockCipher};
use zeroize::Zeroize;
use crate::core::aes::{AesKey128, AesKey192, AesKey256};

impl DrbgBlockCipher for AesKey128 {
    const KEYLEN: usize = 16;
    const BLOCKLEN: usize = 16;
    const KIND: BlockCipherKind = BlockCipherKind::Aes128;

    fn new(key: &[u8]) -> Result<Self, &'static str> {
        let arr: &[u8; 16] = key.try_into().map_err(|_| "AES-128 키 길이는 16바이트")?;
        Ok(<AesKey128>::new(arr))
    }

    fn encrypt_block(&self, in_block: &[u8], out_block: &mut [u8]) {
        debug_assert_eq!(in_block.len(), 16);
        debug_assert_eq!(out_block.len(), 16);
        let pt: &[u8; 16] = in_block.try_into().expect("BLOCKLEN invariant");
        let mut ct = <AesKey128>::encrypt_block(self, pt);
        out_block.copy_from_slice(&ct);
        ct.zeroize();
    }
}

impl DrbgBlockCipher for AesKey192 {
    const KEYLEN: usize = 24;
    const BLOCKLEN: usize = 16;
    const KIND: BlockCipherKind = BlockCipherKind::Aes192;

    fn new(key: &[u8]) -> Result<Self, &'static str> {
        let arr: &[u8; 24] = key.try_into().map_err(|_| "AES-192 키 길이는 24바이트")?;
        Ok(<AesKey192>::new(arr))
    }

    fn encrypt_block(&self, in_block: &[u8], out_block: &mut [u8]) {
        debug_assert_eq!(in_block.len(), 16);
        debug_assert_eq!(out_block.len(), 16);
        let pt: &[u8; 16] = in_block.try_into().expect("BLOCKLEN invariant");
        let mut ct = <AesKey192>::encrypt_block(self, pt);
        out_block.copy_from_slice(&ct);
        ct.zeroize();
    }
}

impl DrbgBlockCipher for AesKey256 {
    const KEYLEN: usize = 32;
    const BLOCKLEN: usize = 16;
    const KIND: BlockCipherKind = BlockCipherKind::Aes256;

    fn new(key: &[u8]) -> Result<Self, &'static str> {
        let arr: &[u8; 32] = key.try_into().map_err(|_| "AES-256 키 길이는 32바이트")?;
        Ok(<AesKey256>::new(arr))
    }

    fn encrypt_block(&self, in_block: &[u8], out_block: &mut [u8]) {
        debug_assert_eq!(in_block.len(), 16);
        debug_assert_eq!(out_block.len(), 16);
        let pt: &[u8; 16] = in_block.try_into().expect("BLOCKLEN invariant");
        let mut ct = <AesKey256>::encrypt_block(self, pt);
        out_block.copy_from_slice(&ct);
        ct.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::super::trait_def::{BlockCipherKind, DrbgBlockCipher};
    use crate::core::aes::{AesKey128, AesKey192, AesKey256};

    #[test]
    fn aes128_trait_dispatch_matches_direct() {
        let key = [0xAAu8; 16];
        let pt = [0x11u8; 16];
        let direct = AesKey128::new(&key).encrypt_block(&pt);

        let cipher = <AesKey128 as DrbgBlockCipher>::new(&key).expect("new");
        let mut out = [0u8; 16];
        DrbgBlockCipher::encrypt_block(&cipher, &pt, &mut out);

        assert_eq!(direct, out);
        assert_eq!(<AesKey128 as DrbgBlockCipher>::KEYLEN, 16);
        assert_eq!(<AesKey128 as DrbgBlockCipher>::BLOCKLEN, 16);
        assert_eq!(<AesKey128 as DrbgBlockCipher>::KIND, BlockCipherKind::Aes128);
    }

    #[test]
    fn aes192_trait_dispatch_matches_direct() {
        let key = [0xAAu8; 24];
        let pt = [0x22u8; 16];
        let direct = AesKey192::new(&key).encrypt_block(&pt);

        let cipher = <AesKey192 as DrbgBlockCipher>::new(&key).expect("new");
        let mut out = [0u8; 16];
        DrbgBlockCipher::encrypt_block(&cipher, &pt, &mut out);

        assert_eq!(direct, out);
        assert_eq!(<AesKey192 as DrbgBlockCipher>::KEYLEN, 24);
        assert_eq!(<AesKey192 as DrbgBlockCipher>::BLOCKLEN, 16);
        assert_eq!(<AesKey192 as DrbgBlockCipher>::KIND, BlockCipherKind::Aes192);
    }

    #[test]
    fn aes256_trait_dispatch_matches_direct() {
        let key = [0xAAu8; 32];
        let pt = [0x33u8; 16];
        let direct = AesKey256::new(&key).encrypt_block(&pt);

        let cipher = <AesKey256 as DrbgBlockCipher>::new(&key).expect("new");
        let mut out = [0u8; 16];
        DrbgBlockCipher::encrypt_block(&cipher, &pt, &mut out);

        assert_eq!(direct, out);
        assert_eq!(<AesKey256 as DrbgBlockCipher>::KEYLEN, 32);
        assert_eq!(<AesKey256 as DrbgBlockCipher>::BLOCKLEN, 16);
        assert_eq!(<AesKey256 as DrbgBlockCipher>::KIND, BlockCipherKind::Aes256);
    }
}
