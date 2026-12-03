//! SEED 백엔드 — `SeedKey128` → `DrbgBlockCipher` impl.
//!
//! 우선순위 6c (RFC 4269 SEED 본 구현) 완료 후 stub 제거 + 정식 어댑터 활성화.
//! SEED 는 단일 키 길이 (128bit, 16바이트) 이므로 1개 impl.

use super::trait_def::{BlockCipherKind, DrbgBlockCipher};
use zeroize::Zeroize;
use crate::core::seed::SeedKey128;

impl DrbgBlockCipher for SeedKey128 {
    const KEYLEN: usize = 16;
    const BLOCKLEN: usize = 16;
    const KIND: BlockCipherKind = BlockCipherKind::Seed128;

    fn new(key: &[u8]) -> Result<Self, &'static str> {
        let arr: &[u8; 16] = key.try_into().map_err(|_| "SEED-128 키 길이는 16바이트")?;
        Ok(SeedKey128::new(arr))
    }

    fn encrypt_block(&self, in_block: &[u8], out_block: &mut [u8]) {
        debug_assert_eq!(in_block.len(), 16);
        debug_assert_eq!(out_block.len(), 16);
        let pt: &[u8; 16] = in_block.try_into().expect("BLOCKLEN invariant");
        let mut ct = SeedKey128::encrypt_block(self, pt);
        out_block.copy_from_slice(&ct);
        ct.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::super::trait_def::{BlockCipherKind, DrbgBlockCipher};
    use crate::core::seed::SeedKey128;

    #[test]
    fn seed128_trait_dispatch_matches_direct() {
        let key = [0xAAu8; 16];
        let pt = [0x11u8; 16];
        let direct = SeedKey128::new(&key).encrypt_block(&pt);

        let cipher = <SeedKey128 as DrbgBlockCipher>::new(&key).expect("new");
        let mut out = [0u8; 16];
        DrbgBlockCipher::encrypt_block(&cipher, &pt, &mut out);

        assert_eq!(direct, out);
        assert_eq!(<SeedKey128 as DrbgBlockCipher>::KEYLEN, 16);
        assert_eq!(<SeedKey128 as DrbgBlockCipher>::BLOCKLEN, 16);
        assert_eq!(<SeedKey128 as DrbgBlockCipher>::KIND, BlockCipherKind::Seed128);
    }

    #[test]
    fn seed128_drbg_smoke_round_trip() {
        // Smoke: SeedKey128 백엔드 어댑터가 슬라이스 길이 invariant 를 보존하는지.
        let key = [0u8; 16];
        let cipher = <SeedKey128 as DrbgBlockCipher>::new(&key).unwrap();
        let mut out = [0u8; 16];
        DrbgBlockCipher::encrypt_block(&cipher, &[0u8; 16], &mut out);
        // RFC 4269 §B.1: SEED(0x00..0x00) 으로 0x00..0x00 암호화 = 0x90699de47893701e7511196be312af92
        assert_eq!(out, [
            0x90, 0x69, 0x9d, 0xe4, 0x78, 0x93, 0x70, 0x1e,
            0x75, 0x11, 0x19, 0x6b, 0xe3, 0x12, 0xaf, 0x92,
        ]);
    }
}
