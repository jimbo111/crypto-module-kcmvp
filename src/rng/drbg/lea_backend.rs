//! LEA 백엔드 — `LeaKey128/192/256` → `DrbgBlockCipher` impl.
//!
//! LEA 키 타입의 실제 시그니처 (AES와 동일 패턴):
//!   - `pub fn new(key: &[u8; N]) -> Self` (panic-free, 길이 컴파일타임 강제)
//!   - `pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16]` (반환 by value)
//! trait은 슬라이스 기반(`&[u8]` / `&mut [u8]`)이므로 어댑터로 변환.

use super::trait_def::{BlockCipherKind, DrbgBlockCipher};
use zeroize::Zeroize;
use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};

impl DrbgBlockCipher for LeaKey128 {
    const KEYLEN: usize = 16;
    const BLOCKLEN: usize = 16;
    const KIND: BlockCipherKind = BlockCipherKind::Lea128;

    fn new(key: &[u8]) -> Result<Self, &'static str> {
        let arr: &[u8; 16] = key.try_into().map_err(|_| "LEA-128 키 길이는 16바이트")?;
        Ok(<LeaKey128>::new(arr))
    }

    fn encrypt_block(&self, in_block: &[u8], out_block: &mut [u8]) {
        debug_assert_eq!(in_block.len(), 16);
        debug_assert_eq!(out_block.len(), 16);
        let pt: &[u8; 16] = in_block.try_into().expect("BLOCKLEN invariant");
        let mut ct = <LeaKey128>::encrypt_block(self, pt);
        out_block.copy_from_slice(&ct);
        ct.zeroize();
    }
}

impl DrbgBlockCipher for LeaKey192 {
    const KEYLEN: usize = 24;
    const BLOCKLEN: usize = 16;
    const KIND: BlockCipherKind = BlockCipherKind::Lea192;

    fn new(key: &[u8]) -> Result<Self, &'static str> {
        let arr: &[u8; 24] = key.try_into().map_err(|_| "LEA-192 키 길이는 24바이트")?;
        Ok(<LeaKey192>::new(arr))
    }

    fn encrypt_block(&self, in_block: &[u8], out_block: &mut [u8]) {
        debug_assert_eq!(in_block.len(), 16);
        debug_assert_eq!(out_block.len(), 16);
        let pt: &[u8; 16] = in_block.try_into().expect("BLOCKLEN invariant");
        let mut ct = <LeaKey192>::encrypt_block(self, pt);
        out_block.copy_from_slice(&ct);
        ct.zeroize();
    }
}

impl DrbgBlockCipher for LeaKey256 {
    const KEYLEN: usize = 32;
    const BLOCKLEN: usize = 16;
    const KIND: BlockCipherKind = BlockCipherKind::Lea256;

    fn new(key: &[u8]) -> Result<Self, &'static str> {
        let arr: &[u8; 32] = key.try_into().map_err(|_| "LEA-256 키 길이는 32바이트")?;
        Ok(<LeaKey256>::new(arr))
    }

    fn encrypt_block(&self, in_block: &[u8], out_block: &mut [u8]) {
        debug_assert_eq!(in_block.len(), 16);
        debug_assert_eq!(out_block.len(), 16);
        let pt: &[u8; 16] = in_block.try_into().expect("BLOCKLEN invariant");
        let mut ct = <LeaKey256>::encrypt_block(self, pt);
        out_block.copy_from_slice(&ct);
        ct.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::super::trait_def::{BlockCipherKind, DrbgBlockCipher};
    use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};

    #[test]
    fn lea128_trait_dispatch_matches_direct() {
        let key = [0xAAu8; 16];
        let pt = [0x11u8; 16];
        let direct = LeaKey128::new(&key).encrypt_block(&pt);

        let cipher = <LeaKey128 as DrbgBlockCipher>::new(&key).expect("new");
        let mut out = [0u8; 16];
        DrbgBlockCipher::encrypt_block(&cipher, &pt, &mut out);

        assert_eq!(direct, out);
        assert_eq!(<LeaKey128 as DrbgBlockCipher>::KEYLEN, 16);
        assert_eq!(<LeaKey128 as DrbgBlockCipher>::BLOCKLEN, 16);
        assert_eq!(<LeaKey128 as DrbgBlockCipher>::KIND, BlockCipherKind::Lea128);
    }

    #[test]
    fn lea192_trait_dispatch_matches_direct() {
        let key = [0xAAu8; 24];
        let pt = [0x22u8; 16];
        let direct = LeaKey192::new(&key).encrypt_block(&pt);

        let cipher = <LeaKey192 as DrbgBlockCipher>::new(&key).expect("new");
        let mut out = [0u8; 16];
        DrbgBlockCipher::encrypt_block(&cipher, &pt, &mut out);

        assert_eq!(direct, out);
        assert_eq!(<LeaKey192 as DrbgBlockCipher>::KEYLEN, 24);
        assert_eq!(<LeaKey192 as DrbgBlockCipher>::KIND, BlockCipherKind::Lea192);
    }

    #[test]
    fn lea256_trait_dispatch_matches_direct() {
        let key = [0xAAu8; 32];
        let pt = [0x33u8; 16];
        let direct = LeaKey256::new(&key).encrypt_block(&pt);

        let cipher = <LeaKey256 as DrbgBlockCipher>::new(&key).expect("new");
        let mut out = [0u8; 16];
        DrbgBlockCipher::encrypt_block(&cipher, &pt, &mut out);

        assert_eq!(direct, out);
        assert_eq!(<LeaKey256 as DrbgBlockCipher>::KEYLEN, 32);
        assert_eq!(<LeaKey256 as DrbgBlockCipher>::KIND, BlockCipherKind::Lea256);
    }
}
