//! DRBG 블록 암호 추상화.
//!
//! ## 결정사항: associated `const SEEDLEN`을 두지 않는다
//! Rust 1.78에서 `const SEEDLEN: usize = Self::KEYLEN + Self::BLOCKLEN;`을 trait에
//! 정의하더라도 `[u8; B::SEEDLEN]` 같은 generic 컨텍스트 배열 길이로 사용하려면
//! `feature(generic_const_exprs)` 가 필요. 이 기능은 unstable이므로 회피.
//!
//! 대안: 핵심 상태 버퍼를 `Box<[u8]>` 로 보유하고 `B::KEYLEN + B::BLOCKLEN` 으로
//! 런타임 사이즈 결정. 디버그 빌드에서 `debug_assert_eq!` 로 길이 invariant 보호.

use zeroize::Zeroize;

/// SP 800-90A CTR_DRBG의 블록 암호 백엔드. 구현체는 키 자료에 대해 `Zeroize` 필수.
pub trait DrbgBlockCipher: Sized + Zeroize {
    /// 키 길이 (바이트). AES-128 = 16, AES-192 = 24, AES-256 = 32, LEA-128 = 16, ...
    const KEYLEN: usize;
    /// 블록 길이 (바이트). AES/LEA/ARIA/SEED = 16, HIGHT = 8.
    const BLOCKLEN: usize;
    /// 알고리즘 식별자 (KCAVP `.req` 헤더 매칭 + Engine 디스패치용).
    const KIND: BlockCipherKind;

    /// 키 자료로 keyed cipher 인스턴스 생성. `key.len() == KEYLEN` 위반 시 Err.
    fn new(key: &[u8]) -> Result<Self, &'static str>;

    /// 단일 블록 암호화. `in_block.len() == BLOCKLEN`, `out_block.len() == BLOCKLEN`.
    /// 길이 위반 시 `debug_assert!` 로 즉시 정지 (호출자 책임).
    ///
    /// S34: 출력 블록은 다음 Key/V·출력 keystream·df 의 K'/X 가 된다. 구현체가 블록을
    /// 값으로 받아 `out_block` 에 복사한다면 그 사본(`ct`)을 복사 직후 `zeroize` 해야 한다
    /// (`tests::every_backend_wipes_its_block_copy` 가 전 백엔드에 대해 강제).
    fn encrypt_block(&self, in_block: &[u8], out_block: &mut [u8]);
}

/// Engine 레이어에서 런타임 디스패치용. KCAVP `.req` 헤더 토큰과 1:1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockCipherKind {
    Aes128, Aes192, Aes256,
    Lea128, Lea192, Lea256,
    Aria128, Aria192, Aria256,
    Seed128,
    Hight128,
}

impl BlockCipherKind {
    pub fn keylen(&self) -> usize {
        use BlockCipherKind::*;
        match self {
            Aes128 | Lea128 | Aria128 | Seed128 | Hight128 => 16,
            Aes192 | Lea192 | Aria192 => 24,
            Aes256 | Lea256 | Aria256 => 32,
        }
    }
    pub fn blocklen(&self) -> usize {
        if matches!(self, BlockCipherKind::Hight128) { 8 } else { 16 }
    }
    pub fn seedlen(&self) -> usize { self.keylen() + self.blocklen() }

    /// KCAVP `.req` 헤더 첫 줄의 알고리즘 토큰 파싱 (예: `[AES-256 use DF]` → Aes256).
    pub fn parse_header_token(token: &str) -> Option<Self> {
        match token {
            "AES-128" => Some(Self::Aes128),
            "AES-192" => Some(Self::Aes192),
            "AES-256" => Some(Self::Aes256),
            "LEA-128" => Some(Self::Lea128),
            "LEA-192" => Some(Self::Lea192),
            "LEA-256" => Some(Self::Lea256),
            "ARIA-128" => Some(Self::Aria128),
            "ARIA-192" => Some(Self::Aria192),
            "ARIA-256" => Some(Self::Aria256),
            "SEED-128" | "SEED" => Some(Self::Seed128),
            "HIGHT" => Some(Self::Hight128),
            _ => None,
        }
    }
}
