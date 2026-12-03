mod golden;

use super::trait_def::*;

#[test]
fn block_cipher_kind_seedlens_match_spec() {
    // 11 종 전부 — (kind, keylen, blocklen, seedlen). SP 800-90A Table 3 + KCAVP EntropyInputLen.
    use BlockCipherKind::*;
    let spec: [(BlockCipherKind, usize, usize, usize); 11] = [
        (Aes128, 16, 16, 32),
        (Aes192, 24, 16, 40),
        (Aes256, 32, 16, 48),
        (Lea128, 16, 16, 32),
        (Lea192, 24, 16, 40),
        (Lea256, 32, 16, 48),
        (Aria128, 16, 16, 32),
        (Aria192, 24, 16, 40),
        (Aria256, 32, 16, 48),
        (Seed128, 16, 16, 32),
        (Hight128, 16, 8, 24), // 16 + 8
    ];
    for (kind, keylen, blocklen, seedlen) in spec.iter() {
        assert_eq!(kind.keylen(), *keylen, "{kind:?} keylen");
        assert_eq!(kind.blocklen(), *blocklen, "{kind:?} blocklen");
        assert_eq!(kind.seedlen(), *seedlen, "{kind:?} seedlen");
    }
}

/// `BlockCipherKind::{keylen, blocklen, seedlen}` 는 각 백엔드의 associated const 를 손으로
/// 다시 적은 것이다. KCAVP 러너는 enum 으로 디스패치하고 `Drbg<B>` 는 trait const 로 버퍼
/// 크기를 정하므로, 둘이 어긋나면 오류 없이 잘못된 길이가 쓰인다 — 여기서 묶어 둔다.
fn check_backend_consts<B: DrbgBlockCipher>() {
    assert_eq!(B::KIND.keylen(), B::KEYLEN, "{:?} keylen", B::KIND);
    assert_eq!(B::KIND.blocklen(), B::BLOCKLEN, "{:?} blocklen", B::KIND);
    assert_eq!(B::KIND.seedlen(), B::KEYLEN + B::BLOCKLEN, "{:?} seedlen", B::KIND);
    // `new` 는 정확히 KEYLEN 바이트만 받는다.
    assert!(B::new(&vec![0u8; B::KEYLEN]).is_ok());
    assert!(B::new(&vec![0u8; B::KEYLEN + 1]).is_err());
    assert!(B::new(&vec![0u8; B::KEYLEN - 1]).is_err());
}

#[test]
fn backend_consts_agree_with_block_cipher_kind() {
    use crate::core::aes::{AesKey128, AesKey192, AesKey256};
    use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
    use crate::core::hight::HightKey128;
    use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};
    use crate::core::seed::SeedKey128;

    check_backend_consts::<AesKey128>();
    check_backend_consts::<AesKey192>();
    check_backend_consts::<AesKey256>();
    check_backend_consts::<LeaKey128>();
    check_backend_consts::<LeaKey192>();
    check_backend_consts::<LeaKey256>();
    check_backend_consts::<AriaKey128>();
    check_backend_consts::<AriaKey192>();
    check_backend_consts::<AriaKey256>();
    check_backend_consts::<SeedKey128>();
    check_backend_consts::<HightKey128>();

    // 11 개 백엔드의 KIND 가 서로 다른지 (복붙으로 같은 KIND 를 두 번 쓰는 실수 방지).
    let kinds = [
        AesKey128::KIND, AesKey192::KIND, AesKey256::KIND,
        LeaKey128::KIND, LeaKey192::KIND, LeaKey256::KIND,
        AriaKey128::KIND, AriaKey192::KIND, AriaKey256::KIND,
        SeedKey128::KIND, HightKey128::KIND,
    ];
    for i in 0..kinds.len() {
        for j in i + 1..kinds.len() {
            assert_ne!(kinds[i], kinds[j], "KIND 중복");
        }
    }
}

#[test]
fn parse_header_token_maps_every_token() {
    // 역함수는 없으므로 토큰 → kind 방향만 고정한다 (`SEED` 별칭 포함).
    use BlockCipherKind::*;
    let tokens: [(&str, BlockCipherKind); 12] = [
        ("AES-128", Aes128),
        ("AES-192", Aes192),
        ("AES-256", Aes256),
        ("LEA-128", Lea128),
        ("LEA-192", Lea192),
        ("LEA-256", Lea256),
        ("ARIA-128", Aria128),
        ("ARIA-192", Aria192),
        ("ARIA-256", Aria256),
        ("SEED-128", Seed128),
        ("SEED", Seed128),
        ("HIGHT", Hight128),
    ];
    for (token, kind) in tokens.iter() {
        assert_eq!(BlockCipherKind::parse_header_token(token), Some(*kind), "{token}");
    }
    // 미지원/변형 토큰은 거부 (대소문자·공백·미승인 키 길이).
    for bad in ["", "AES", "aes-256", "AES-256 ", "AES-512", "HIGHT-128", "DES", "SEED-256"] {
        assert_eq!(BlockCipherKind::parse_header_token(bad), None, "{bad:?}");
    }
}

/// S34 소스 린트 — 모든 백엔드 어댑터가 블록 복사본(`ct`)을 소거하는지 확인한다.
///
/// 어댑터가 받는 블록은 다음 Key/V, 출력 keystream, df 의 K'/X 이다. 값 반환된 `ct` 를
/// `out_block` 에 복사한 뒤 지우지 않으면 어댑터 프레임에 사본이 남는다. 동작 시험으로는
/// 스택 잔류물을 볼 수 없으므로, "방어 패턴은 쌍둥이 전부에" 규칙을 소스 수준에서 강제한다 —
/// 새 백엔드를 소거 없이 추가하면 이 테스트가 실패한다.
#[test]
fn every_backend_wipes_its_block_copy() {
    // 헤더 주석의 `pub fn encrypt_block(&self, block: ...)` 와 구분되도록 trait 시그니처 전체로 센다.
    const ADAPTER_SIG: &str = "fn encrypt_block(&self, in_block: &[u8], out_block: &mut [u8])";
    let backends: [(&str, &str, usize); 5] = [
        ("aes_backend.rs", include_str!("../aes_backend.rs"), 3),
        ("lea_backend.rs", include_str!("../lea_backend.rs"), 3),
        ("aria_backend.rs", include_str!("../aria_backend.rs"), 3),
        ("seed_backend.rs", include_str!("../seed_backend.rs"), 1),
        ("hight_backend.rs", include_str!("../hight_backend.rs"), 1),
    ];
    for (name, src, expected_adapters) in backends.iter() {
        let adapters = src.matches(ADAPTER_SIG).count();
        let wipes = src.matches("ct.zeroize();").count();
        assert_eq!(adapters, *expected_adapters, "{name}: 어댑터 수");
        assert_eq!(wipes, adapters, "{name}: 어댑터마다 ct.zeroize() 가 있어야 함");
        // 소거는 복사 **직후**여야 한다 (복사 전에 지우면 0 블록을 내보낸다).
        assert_eq!(
            src.matches("out_block.copy_from_slice(&ct);\n        ct.zeroize();").count(),
            adapters,
            "{name}: copy 직후 소거"
        );
    }
}
