//! ARIA 백엔드 — `AriaKey128/192/256` → `DrbgBlockCipher` impl.
//!
//! ARIA 키 타입의 실제 시그니처:
//!   - `pub fn new(key: &[u8; N]) -> Self` (panic-free, 길이 컴파일타임 강제)
//!   - `pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16]` (반환 by value)
//! trait은 슬라이스 기반(`&[u8]` / `&mut [u8]`)이므로 어댑터로 변환.
//!
//! KCAVP CTR_DRBG ARIA-128/192/256 × 4 mode = 12 카테고리 활성화.

use super::trait_def::{BlockCipherKind, DrbgBlockCipher};
use zeroize::Zeroize;
use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};

impl DrbgBlockCipher for AriaKey128 {
    const KEYLEN: usize = 16;
    const BLOCKLEN: usize = 16;
    const KIND: BlockCipherKind = BlockCipherKind::Aria128;

    fn new(key: &[u8]) -> Result<Self, &'static str> {
        let arr: &[u8; 16] = key.try_into().map_err(|_| "ARIA-128 키 길이는 16바이트")?;
        Ok(<AriaKey128>::new(arr))
    }

    fn encrypt_block(&self, in_block: &[u8], out_block: &mut [u8]) {
        debug_assert_eq!(in_block.len(), 16);
        debug_assert_eq!(out_block.len(), 16);
        let pt: &[u8; 16] = in_block.try_into().expect("BLOCKLEN invariant");
        let mut ct = <AriaKey128>::encrypt_block(self, pt);
        out_block.copy_from_slice(&ct);
        ct.zeroize();
    }
}

impl DrbgBlockCipher for AriaKey192 {
    const KEYLEN: usize = 24;
    const BLOCKLEN: usize = 16;
    const KIND: BlockCipherKind = BlockCipherKind::Aria192;

    fn new(key: &[u8]) -> Result<Self, &'static str> {
        let arr: &[u8; 24] = key.try_into().map_err(|_| "ARIA-192 키 길이는 24바이트")?;
        Ok(<AriaKey192>::new(arr))
    }

    fn encrypt_block(&self, in_block: &[u8], out_block: &mut [u8]) {
        debug_assert_eq!(in_block.len(), 16);
        debug_assert_eq!(out_block.len(), 16);
        let pt: &[u8; 16] = in_block.try_into().expect("BLOCKLEN invariant");
        let mut ct = <AriaKey192>::encrypt_block(self, pt);
        out_block.copy_from_slice(&ct);
        ct.zeroize();
    }
}

impl DrbgBlockCipher for AriaKey256 {
    const KEYLEN: usize = 32;
    const BLOCKLEN: usize = 16;
    const KIND: BlockCipherKind = BlockCipherKind::Aria256;

    fn new(key: &[u8]) -> Result<Self, &'static str> {
        let arr: &[u8; 32] = key.try_into().map_err(|_| "ARIA-256 키 길이는 32바이트")?;
        Ok(<AriaKey256>::new(arr))
    }

    fn encrypt_block(&self, in_block: &[u8], out_block: &mut [u8]) {
        debug_assert_eq!(in_block.len(), 16);
        debug_assert_eq!(out_block.len(), 16);
        let pt: &[u8; 16] = in_block.try_into().expect("BLOCKLEN invariant");
        let mut ct = <AriaKey256>::encrypt_block(self, pt);
        out_block.copy_from_slice(&ct);
        ct.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::super::trait_def::{BlockCipherKind, DrbgBlockCipher};
    use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
    use crate::rng::drbg::Drbg;

    #[test]
    fn aria128_trait_dispatch_matches_direct() {
        let key = [0xAAu8; 16];
        let pt = [0x11u8; 16];
        let direct = AriaKey128::new(&key).encrypt_block(&pt);

        let cipher = <AriaKey128 as DrbgBlockCipher>::new(&key).expect("new");
        let mut out = [0u8; 16];
        DrbgBlockCipher::encrypt_block(&cipher, &pt, &mut out);

        assert_eq!(direct, out);
        assert_eq!(<AriaKey128 as DrbgBlockCipher>::KEYLEN, 16);
        assert_eq!(<AriaKey128 as DrbgBlockCipher>::BLOCKLEN, 16);
        assert_eq!(<AriaKey128 as DrbgBlockCipher>::KIND, BlockCipherKind::Aria128);
    }

    #[test]
    fn aria192_trait_dispatch_matches_direct() {
        let key = [0xAAu8; 24];
        let pt = [0x22u8; 16];
        let direct = AriaKey192::new(&key).encrypt_block(&pt);

        let cipher = <AriaKey192 as DrbgBlockCipher>::new(&key).expect("new");
        let mut out = [0u8; 16];
        DrbgBlockCipher::encrypt_block(&cipher, &pt, &mut out);

        assert_eq!(direct, out);
        assert_eq!(<AriaKey192 as DrbgBlockCipher>::KEYLEN, 24);
        assert_eq!(<AriaKey192 as DrbgBlockCipher>::KIND, BlockCipherKind::Aria192);
    }

    #[test]
    fn aria256_trait_dispatch_matches_direct() {
        let key = [0xAAu8; 32];
        let pt = [0x33u8; 16];
        let direct = AriaKey256::new(&key).encrypt_block(&pt);

        let cipher = <AriaKey256 as DrbgBlockCipher>::new(&key).expect("new");
        let mut out = [0u8; 16];
        DrbgBlockCipher::encrypt_block(&cipher, &pt, &mut out);

        assert_eq!(direct, out);
        assert_eq!(<AriaKey256 as DrbgBlockCipher>::KEYLEN, 32);
        assert_eq!(<AriaKey256 as DrbgBlockCipher>::KIND, BlockCipherKind::Aria256);
    }

    /// `Drbg<AriaKey128>` end-to-end smoke — instantiate + generate + reseed + generate.
    /// SEEDLEN = 16+16 = 32. DF mode (가변 entropy 길이).
    #[test]
    fn drbg_aria128_instantiate_generate_reseed_generate_smoke() {
        let entropy = [0x11u8; 16];
        let nonce = [0x22u8; 8];
        let perso = b"ARIA-128 DRBG smoke";

        let mut drbg: Drbg<AriaKey128> = Drbg::new_zeroed();
        drbg.instantiate_with_entropy(&entropy, &nonce, perso, true).expect("inst");

        let mut out1 = [0u8; 32];
        drbg.generate(&mut out1, &[]).expect("gen1");
        assert_ne!(out1, [0u8; 32]);

        let reseed_entropy = [0x33u8; 16];
        drbg.reseed_with_entropy(&reseed_entropy, &[]).expect("reseed");

        let mut out2 = [0u8; 32];
        drbg.generate(&mut out2, &[]).expect("gen2");
        assert_ne!(out1, out2, "post-reseed 출력은 독립적");
    }

    /// `Drbg<AriaKey256>` smoke — 더 큰 키 사이즈에서 instantiate + generate.
    #[test]
    fn drbg_aria256_instantiate_generate_smoke() {
        let entropy = [0x44u8; 32];
        let nonce = [0x55u8; 16];
        let mut drbg: Drbg<AriaKey256> = Drbg::new_zeroed();
        drbg.instantiate_with_entropy(&entropy, &nonce, b"ARIA-256", true).expect("inst");
        let mut out = [0u8; 64];
        drbg.generate(&mut out, &[]).expect("gen");
        assert_ne!(out, [0u8; 64]);
    }
}
