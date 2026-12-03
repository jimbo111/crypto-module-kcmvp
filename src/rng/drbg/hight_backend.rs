//! HIGHT 백엔드 — `HightKey128` → `DrbgBlockCipher` impl.
//!
//! 우선순위 6d (ISO/IEC 18033-3 §6.3 본 구현) 정식 활성화. **HIGHT 는 8바이트
//! 블록** (BLOCKLEN=8) → `Drbg<HightKey128>` 의 seedlen 은 16+8 = 24 바이트,
//! df.rs 의 `(seedlen + blocklen - 1) / blocklen = 3` 분기가 정확히 동작.
//! KCAVP `.req` 의 `[EntropyInputLen=192]` (24 바이트) 가 이를 반영.
//!
//! GCM 카테고리는 부재 (SP 800-38D §5.2.1.1 — 64bit block birthday bound).
//! 모드 wrapper 측 결정이며 본 trait 계약과는 무관 (DRBG 는 ECB primitive 만 사용).

use super::trait_def::{BlockCipherKind, DrbgBlockCipher};
use zeroize::Zeroize;
use crate::core::hight::HightKey128;

impl DrbgBlockCipher for HightKey128 {
    const KEYLEN: usize = 16;
    const BLOCKLEN: usize = 8;
    const KIND: BlockCipherKind = BlockCipherKind::Hight128;

    fn new(key: &[u8]) -> Result<Self, &'static str> {
        let arr: &[u8; 16] = key.try_into().map_err(|_| "HIGHT 키 길이는 16바이트")?;
        Ok(HightKey128::new(arr))
    }

    fn encrypt_block(&self, in_block: &[u8], out_block: &mut [u8]) {
        debug_assert_eq!(in_block.len(), 8);
        debug_assert_eq!(out_block.len(), 8);
        let pt: &[u8; 8] = in_block.try_into().expect("BLOCKLEN invariant");
        let mut ct = HightKey128::encrypt_block(self, pt);
        out_block.copy_from_slice(&ct);
        ct.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::super::trait_def::{BlockCipherKind, DrbgBlockCipher};
    use crate::core::hight::HightKey128;

    #[test]
    fn hight_trait_dispatch_matches_direct() {
        let key = [0xAAu8; 16];
        let pt = [0x11u8; 8];
        let direct = HightKey128::new(&key).encrypt_block(&pt);

        let cipher = <HightKey128 as DrbgBlockCipher>::new(&key).expect("new");
        let mut out = [0u8; 8];
        DrbgBlockCipher::encrypt_block(&cipher, &pt, &mut out);

        assert_eq!(direct, out);
        assert_eq!(<HightKey128 as DrbgBlockCipher>::KEYLEN, 16);
        assert_eq!(<HightKey128 as DrbgBlockCipher>::BLOCKLEN, 8);
        assert_eq!(<HightKey128 as DrbgBlockCipher>::KIND, BlockCipherKind::Hight128);
    }

    #[test]
    fn hight_drbg_smoke_kcavp_test_vector_1() {
        // KCAVP convention (no reverse, DenseLance oracle):
        //   KEY=00..ff, PT=0...0, CT=ca4cb60291ff8131
        let key = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];
        let cipher = <HightKey128 as DrbgBlockCipher>::new(&key).unwrap();
        let mut out = [0u8; 8];
        DrbgBlockCipher::encrypt_block(&cipher, &[0u8; 8], &mut out);
        assert_eq!(out, [0xca, 0x4c, 0xb6, 0x02, 0x91, 0xff, 0x81, 0x31]);
    }
}
