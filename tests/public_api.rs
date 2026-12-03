//! 공개 API 만 사용하는 외부 소비자 관점 통합 테스트.
//!
//! crate 내부 단위 테스트는 private 필드에 접근할 수 있어, "외부에서는 호출할 수
//! 없는 서비스" 를 통과시켜 버린다 (2026-11 리뷰: `SecretKey` 를 외부에서 만들 수
//! 없어 AES-GCM 서비스가 제품 빌드에서 도달 불가였다). 이 파일은 별도 crate 로
//! 컴파일되므로 `pub` 표면만 볼 수 있다.
//!
//! 4차 리뷰 (ENG-R4-06): AES-GCM 3건뿐이던 범위를 보안정책서의 전 서비스로 넓혔다 —
//! (1) 자가시험 게이트 표, (2) 공개 표면만으로의 왕복, (3) 적대적 입력 무-패닉.

use std::sync::OnceLock;

use crypto_module::{
    CryptoEngine, DhParams, DhPrivateKey, DhPublicKey, EcdhP224PrivateKey, EcdhP224PublicKey,
    EcdhP256PrivateKey, EcdhP256PublicKey, EcdsaP256PublicKey, EcdsaP256Signature,
    HybridPublicKey, HybridResponderKeyPair, HybridTransport, ModuleState, SharedSecret,
    WrappableKey, HYBRID_KEX_SESSION_KEY_LEN,
};

fn ready_engine() -> CryptoEngine {
    let engine = CryptoEngine::new();
    engine.power_on().expect("power_on");
    engine
}

/// power_on 은 POST 전량을 돌리므로, 왕복/적대적 입력 테스트는 준비된 엔진 하나를 공유한다.
/// (게이트 표와 power_on 이중 호출 테스트만 새 엔진을 쓴다.)
fn shared() -> &'static CryptoEngine {
    static ENGINE: OnceLock<CryptoEngine> = OnceLock::new();
    ENGINE.get_or_init(ready_engine)
}

/// POST 가 쓰는 P2048-Q224 FFC 그룹 상수 — 원본(`src/core/self_test.rs`)에서 읽는다.
fn post_const_hex(name: &str) -> Vec<u8> {
    let src = include_str!("../src/core/self_test.rs");
    let marker = format!("const {name}: &str = \"");
    let start = src.find(&marker).unwrap_or_else(|| panic!("{name} 상수를 찾지 못함")) + marker.len();
    let len = src[start..].find('"').expect("hex 리터럴 끝");
    let hex = &src[start..start + len];
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// 검증된 FFC 그룹 (Miller-Rabin 이 느리므로 한 번만 구성).
fn dh_group() -> &'static DhParams {
    static GROUP: OnceLock<DhParams> = OnceLock::new();
    GROUP.get_or_init(|| {
        shared()
            .dh_params_from_components(
                &post_const_hex("P2048_Q224_P_HEX"),
                &post_const_hex("P2048_Q224_Q_HEX"),
                &post_const_hex("P2048_Q224_G_HEX"),
            )
            .expect("POST 그룹은 검증 통과")
    })
}

/// 공유 비밀 Z 는 경계 밖에서 읽을 수 없다 — 비교는 경계 안에서 유도한 키로 한다.
fn derived<S: SharedSecret>(e: &CryptoEngine, z: &S, label: &[u8], context: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    e.derive_key_from_shared_secret(z, label, context, &mut out).expect("공유 비밀 키 유도");
    out
}

const K16: [u8; 16] = [0x11; 16];
const K24: [u8; 24] = [0x12; 24];
const K32: [u8; 32] = [0x13; 32];
const IV16: [u8; 16] = [0x22; 16];
const IV8: [u8; 8] = [0x33; 8];
const BLOCKS: [u8; 32] = [0x44; 32];
const MSG: &[u8] = b"public api message of odd length.";

// =============================================================================
// 기존 AES-GCM 테스트
// =============================================================================

#[test]
fn aes_gcm_round_trip_through_public_api_only() {
    let engine = ready_engine();
    let key = engine.aes256_import_key(&[0x42u8; 32]).expect("import");
    let pt = b"kcmvp public api aes-gcm round trip";

    let pkg = engine.encrypt_aes_gcm(&key, pt).expect("encrypt");
    assert_eq!(pkg.len(), 12 + pt.len() + 16);
    assert_eq!(engine.decrypt_aes_gcm(&key, &pkg).expect("decrypt"), pt);
}

#[test]
fn aes_gcm_rejects_tampered_package_and_wrong_key() {
    let engine = ready_engine();
    let key = engine.aes256_import_key(&[0x42u8; 32]).expect("import");
    let pkg = engine.encrypt_aes_gcm(&key, b"payload").expect("encrypt");

    let mut tampered = pkg.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(engine.decrypt_aes_gcm(&key, &tampered).is_err());

    let other = engine.aes256_import_key(&[0x43u8; 32]).expect("import");
    assert!(engine.decrypt_aes_gcm(&other, &pkg).is_err());
}

#[test]
fn aes256_import_key_is_gated_by_self_test() {
    // power_on 이전에는 어떤 서비스도 제공되면 안 된다 (KCMVP 자가시험 게이트).
    let engine = CryptoEngine::new();
    assert!(engine.aes256_import_key(&[0x42u8; 32]).is_err());
}

// =============================================================================
// ARIA-GCM / SEED-GCM 복호 서비스 — 모듈이 봉인한 것을 공개 표면만으로 연다.
// =============================================================================

type GcmSvc = fn(&CryptoEngine, &[u8]) -> Result<Vec<u8>, &'static str>;

/// (이름, 암호화, 같은 키 복호, 1 bit 다른 키 복호, 길이 오류 코드, 인증 실패 코드)
fn aria_seed_gcm_services() -> [(&'static str, GcmSvc, GcmSvc, GcmSvc, &'static str, &'static str); 4] {
    const W16: [u8; 16] = { let mut k = K16; k[15] ^= 0x01; k };
    const W24: [u8; 24] = { let mut k = K24; k[23] ^= 0x01; k };
    const W32: [u8; 32] = { let mut k = K32; k[31] ^= 0x01; k };
    [
        (
            "aria_gcm_128",
            |e, pt| e.encrypt_aria_gcm_128(&K16, pt),
            |e, pkg| e.decrypt_aria_gcm_128(&K16, pkg),
            |e, pkg| e.decrypt_aria_gcm_128(&W16, pkg),
            "ARIA_GCM_PKG_TOO_SHORT",
            "ARIA_GCM_DECRYPT_FAIL",
        ),
        (
            "aria_gcm_192",
            |e, pt| e.encrypt_aria_gcm_192(&K24, pt),
            |e, pkg| e.decrypt_aria_gcm_192(&K24, pkg),
            |e, pkg| e.decrypt_aria_gcm_192(&W24, pkg),
            "ARIA_GCM_PKG_TOO_SHORT",
            "ARIA_GCM_DECRYPT_FAIL",
        ),
        (
            "aria_gcm_256",
            |e, pt| e.encrypt_aria_gcm_256(&K32, pt),
            |e, pkg| e.decrypt_aria_gcm_256(&K32, pkg),
            |e, pkg| e.decrypt_aria_gcm_256(&W32, pkg),
            "ARIA_GCM_PKG_TOO_SHORT",
            "ARIA_GCM_DECRYPT_FAIL",
        ),
        (
            "seed_gcm_128",
            |e, pt| e.encrypt_seed_gcm_128(&K16, pt),
            |e, pkg| e.decrypt_seed_gcm_128(&K16, pkg),
            |e, pkg| e.decrypt_seed_gcm_128(&W16, pkg),
            "SEED_GCM_PKG_TOO_SHORT",
            "SEED_GCM_DECRYPT_FAIL",
        ),
    ]
}

#[test]
fn aria_and_seed_gcm_round_trip_through_public_api_only() {
    let e = shared();
    for (name, enc, dec, _, _, _) in aria_seed_gcm_services() {
        // 빈 평문 / 블록 미만 / 블록 경계 / 여러 블록 + 자투리.
        for len in [0usize, 1, 15, 16, 17, 33, 1000] {
            let pt: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let pkg = enc(e, &pt).unwrap_or_else(|err| panic!("{name} enc len={len}: {err}"));
            assert_eq!(pkg.len(), 12 + len + 16, "{name}: nonce(12) || ct || tag(16)");
            assert_eq!(dec(e, &pkg), Ok(pt), "{name} len={len} 왕복");
        }
        // 패키지는 자기-기술적 — 같은 키 바이트를 가진 다른 엔진이 연다.
        let pkg = enc(e, MSG).unwrap();
        assert_eq!(dec(&ready_engine(), &pkg).as_deref(), Ok(MSG), "{name}: 다른 엔진");
    }
}

#[test]
fn aria_and_seed_gcm_decrypt_rejects_tampering_and_wrong_key() {
    let e = shared();
    for (name, enc, dec, dec_wrong_key, too_short, auth_fail) in aria_seed_gcm_services() {
        let pkg = enc(e, MSG).unwrap();
        let n = pkg.len();
        assert_eq!(dec(e, &pkg).as_deref(), Ok(MSG), "{name}: 변조 전에는 열린다");

        // 구역별 변조: nonce [0,12) / 암호문 [12,n-16) / 태그 [n-16,n). 평문은 나오지 않는다.
        for (region, range) in [("nonce", 0..12), ("ciphertext", 12..n - 16), ("tag", n - 16..n)] {
            for i in range {
                for bit in [0x01u8, 0x80] {
                    let mut bad = pkg.clone();
                    bad[i] ^= bit;
                    assert_eq!(dec(e, &bad), Err(auth_fail), "{name}: {region} byte {i} 변조가 통과");
                }
            }
        }
        // 다른 키 (1 bit 차이), 잘린/늘어난 패키지.
        assert_eq!(dec_wrong_key(e, &pkg), Err(auth_fail), "{name}: 다른 키");
        assert_eq!(dec(e, &pkg[..n - 1]), Err(auth_fail), "{name}: 잘린 패키지");
        let mut extended = pkg.clone();
        extended.push(0);
        assert_eq!(dec(e, &extended), Err(auth_fail), "{name}: 늘어난 패키지");

        // 길이 오류는 인증 실패와 구분 (decrypt_aes_gcm 과 같은 경계: 28 byte 미만).
        assert_eq!(dec(e, &[]), Err(too_short), "{name}: 빈 패키지");
        assert_eq!(dec(e, &[0u8; 27]), Err(too_short), "{name}: 27 byte");
        assert_eq!(dec(e, &[0u8; 28]), Err(auth_fail), "{name}: 28 byte 0");
        assert_eq!(dec(e, &[0xA5u8; 4096]), Err(auth_fail), "{name}: 4096 byte 쓰레기");

        // 거부는 모듈을 잠그지 않는다 — 이후에도 정상 패키지는 열린다.
        assert_eq!(e.state(), Ok(ModuleState::Idle));
        assert_eq!(dec(e, &pkg).as_deref(), Ok(MSG));
    }
}

#[test]
fn aria_and_seed_gcm_packages_do_not_open_under_another_cipher() {
    // 같은 키 바이트·같은 패키지 형식이라도 알고리즘이 다르면 인증 실패.
    let e = shared();
    let aria = e.encrypt_aria_gcm_128(&K16, MSG).unwrap();
    let seed = e.encrypt_seed_gcm_128(&K16, MSG).unwrap();
    assert_eq!(e.decrypt_seed_gcm_128(&K16, &aria), Err("SEED_GCM_DECRYPT_FAIL"));
    assert_eq!(e.decrypt_aria_gcm_128(&K16, &seed), Err("ARIA_GCM_DECRYPT_FAIL"));
}

#[test]
fn aria_and_seed_gcm_decrypt_is_refused_before_power_on() {
    let ready = shared();
    let off = CryptoEngine::new();
    for (name, enc, dec, _, _, _) in aria_seed_gcm_services() {
        let pkg = enc(ready, MSG).unwrap();
        // 유효한 패키지·키인데도 거부 → 사유는 게이트뿐. 길이 검사보다 게이트가 먼저.
        let gate = Err("엔진이 암호 서비스 가능한 상태가 아닙니다.");
        assert_eq!(dec(&off, &pkg), gate, "{name}: 자가시험 전 복호 제공");
        assert_eq!(dec(&off, &[]), gate, "{name}: 게이트가 입력 검사보다 먼저");
    }
    assert_eq!(off.state(), Ok(ModuleState::PowerOff));
}

// =============================================================================
// (1) 자가시험 게이트 — PowerOff 엔진은 공개 서비스 전부를 거부한다.
// =============================================================================

#[test]
fn every_public_service_is_refused_before_power_on() {
    // 키 객체가 필요한 서비스의 인자는 준비된 엔진에서 만든다 (객체는 엔진과 독립).
    let ready = shared();
    let aes_key = ready.aes256_import_key(&K32).unwrap();
    let gcm_pkg = ready.encrypt_aes_gcm(&aes_key, MSG).unwrap();
    let aria128_pkg = ready.encrypt_aria_gcm_128(&K16, MSG).unwrap();
    let aria192_pkg = ready.encrypt_aria_gcm_192(&K24, MSG).unwrap();
    let aria256_pkg = ready.encrypt_aria_gcm_256(&K32, MSG).unwrap();
    let seed_pkg = ready.encrypt_seed_gcm_128(&K16, MSG).unwrap();
    let (sig, ecdsa_pk) = ready.ecdsa_p256_sign(&[0x42; 32], MSG).unwrap();
    let (p256_sk, p256_pk) = ready.ecdh_p256_keygen().unwrap();
    let (p224_sk, p224_pk) = ready.ecdh_p224_keygen().unwrap();
    let group = dh_group();
    let (dh_sk, dh_pk) = ready.dh_keygen(group).unwrap();
    let p256_z = ready.ecdh_p256_agree(&p256_sk, &p256_pk).unwrap();
    let (hy_kp, hy_pub) = ready.hybrid_kex_responder_keygen().unwrap();
    let (hy_transport, _) = ready.hybrid_kex_initiator_encapsulate(&hy_pub, b"ctx").unwrap();
    let cbc_ct = [
        ready.aes_cbc_encrypt_pkcs7(&K16, &IV16, MSG).unwrap(),
        ready.lea_cbc_encrypt_pkcs7(&K16, &IV16, MSG).unwrap(),
        ready.aria_cbc_encrypt_pkcs7(&K16, &IV16, MSG).unwrap(),
        ready.seed_cbc_encrypt_pkcs7(&K16, &IV16, MSG).unwrap(),
        ready.hight_cbc_encrypt_pkcs7(&K16, &IV8, MSG).unwrap(),
    ];
    let p256_blob = ready.wrap_private_key(&aes_key, &p256_sk, &(), &p256_pk).unwrap();
    let p224_blob = ready.wrap_private_key(&aes_key, &p224_sk, &(), &p224_pk).unwrap();
    let dh_blob = ready.wrap_private_key(&aes_key, &dh_sk, group, &dh_pk).unwrap();
    let hy_blob = ready.wrap_private_key(&aes_key, &hy_kp, &(), &hy_pub).unwrap();
    let mut dh_x = vec![0u8; group.q_byte_len()];
    *dh_x.last_mut().unwrap() = 2;
    let (p, q, g) = (
        post_const_hex("P2048_Q224_P_HEX"),
        post_const_hex("P2048_Q224_Q_HEX"),
        post_const_hex("P2048_Q224_G_HEX"),
    );

    // 같은 호출 목록을 PowerOff 엔진(전부 거부)과 준비된 엔진(전부 성공)에 적용한다.
    // 준비된 엔진에서 전부 성공해야 "거부 사유가 게이트뿐" 임이 보장된다.
    let run = |e: &CryptoEngine| -> Vec<(&'static str, bool)> {
        macro_rules! call {
            ($v:ident, $name:ident $(::<$t:ty>)? ( $($arg:expr),* )) => {
                $v.push((stringify!($name), e.$name$(::<$t>)?($($arg),*).is_ok()));
            };
        }
        let mut v: Vec<(&'static str, bool)> = Vec::new();
        let mut kdf_out = [0u8; 32];
        let d = &BLOCKS[..16];

        call!(v, derive_kdf_key(&K32, b"label", b"ctx", &mut kdf_out));
        call!(v, derive_key_from_shared_secret(&p256_z, b"label", b"ctx", &mut kdf_out));
        call!(v, ecdsa_p256_sign(&[0x42; 32], MSG));
        call!(v, ecdsa_p256_verify(&ecdsa_pk, MSG, &sig));
        call!(v, ecdh_p256_keygen());
        call!(v, ecdh_p256_agree(&p256_sk, &p256_pk));
        call!(v, ecdh_p256_import_private_key(&[0x01; 32]));
        call!(v, ecdh_p224_keygen());
        call!(v, ecdh_p224_agree(&p224_sk, &p224_pk));
        call!(v, ecdh_p224_import_private_key(&[0x01; 28]));
        call!(v, dh_params_from_components(&p, &q, &g));
        call!(v, dh_keygen(group));
        call!(v, dh_agree(group, &dh_sk, &dh_pk));
        call!(v, dh_import_private_key(group, &dh_x));
        call!(v, dh_validate_public_key(group, &dh_pk));
        call!(v, hybrid_kex_responder_keygen());
        call!(v, hybrid_kex_initiator_encapsulate(&hy_pub, b"ctx"));
        call!(v, hybrid_kex_responder_decapsulate(&hy_kp, &hy_transport, b"ctx"));
        call!(v, aes256_import_key(&K32));
        call!(v, encrypt_aes_gcm(&aes_key, MSG));
        call!(v, decrypt_aes_gcm(&aes_key, &gcm_pkg));
        call!(v, encrypt_aria_gcm_128(&K16, MSG));
        call!(v, encrypt_aria_gcm_192(&K24, MSG));
        call!(v, encrypt_aria_gcm_256(&K32, MSG));
        call!(v, encrypt_seed_gcm_128(&K16, MSG));
        call!(v, decrypt_aria_gcm_128(&K16, &aria128_pkg));
        call!(v, decrypt_aria_gcm_192(&K24, &aria192_pkg));
        call!(v, decrypt_aria_gcm_256(&K32, &aria256_pkg));
        call!(v, decrypt_seed_gcm_128(&K16, &seed_pkg));
        call!(v, encrypt_hight_ctr(&K16, MSG));
        // 키 래핑 — 네 키 종류 모두 (제네릭 서비스 2 개 × 4).
        call!(v, wrap_private_key(&aes_key, &p256_sk, &(), &p256_pk));
        call!(v, wrap_private_key(&aes_key, &p224_sk, &(), &p224_pk));
        call!(v, wrap_private_key(&aes_key, &dh_sk, group, &dh_pk));
        call!(v, wrap_private_key(&aes_key, &hy_kp, &(), &hy_pub));
        call!(v, unwrap_private_key::<EcdhP256PrivateKey>(&aes_key, &p256_blob, &(), &p256_pk));
        call!(v, unwrap_private_key::<EcdhP224PrivateKey>(&aes_key, &p224_blob, &(), &p224_pk));
        call!(v, unwrap_private_key::<DhPrivateKey>(&aes_key, &dh_blob, group, &dh_pk));
        call!(v, unwrap_private_key::<HybridResponderKeyPair>(&aes_key, &hy_blob, &(), &hy_pub));

        call!(v, aes_ecb_encrypt(&K16, d));
        call!(v, aes_ecb_decrypt(&K16, d));
        call!(v, aes_cbc_encrypt_pkcs7(&K16, &IV16, d));
        call!(v, aes_cbc_decrypt_pkcs7(&K16, &IV16, &cbc_ct[0]));
        call!(v, aes_cbc_encrypt_nopad(&K16, &IV16, d));
        call!(v, aes_cbc_decrypt_nopad(&K16, &IV16, d));
        call!(v, aes_ctr_crypt(&K16, &IV16, d));
        call!(v, aes_ofb_crypt(&K16, &IV16, d));
        call!(v, aes_cfb_encrypt(&K16, &IV16, d, 8));
        call!(v, aes_cfb_decrypt(&K16, &IV16, d, 8));
        call!(v, aes_cfb1_encrypt(&K16, &IV16, d, 8));
        call!(v, aes_cfb1_decrypt(&K16, &IV16, d, 8));

        call!(v, lea_ecb_encrypt(&K16, d));
        call!(v, lea_ecb_decrypt(&K16, d));
        call!(v, lea_cbc_encrypt_pkcs7(&K16, &IV16, d));
        call!(v, lea_cbc_decrypt_pkcs7(&K16, &IV16, &cbc_ct[1]));
        call!(v, lea_cbc_encrypt_nopad(&K16, &IV16, d));
        call!(v, lea_cbc_decrypt_nopad(&K16, &IV16, d));
        call!(v, lea_ctr_crypt(&K16, &IV16, d));
        call!(v, lea_ofb_crypt(&K16, &IV16, d));
        call!(v, lea_cfb_encrypt(&K16, &IV16, d, 8));
        call!(v, lea_cfb_decrypt(&K16, &IV16, d, 8));
        call!(v, lea_cfb1_encrypt(&K16, &IV16, d, 8));
        call!(v, lea_cfb1_decrypt(&K16, &IV16, d, 8));

        call!(v, aria_ecb_encrypt(&K16, d));
        call!(v, aria_ecb_decrypt(&K16, d));
        call!(v, aria_cbc_encrypt_pkcs7(&K16, &IV16, d));
        call!(v, aria_cbc_decrypt_pkcs7(&K16, &IV16, &cbc_ct[2]));
        call!(v, aria_cbc_encrypt_nopad(&K16, &IV16, d));
        call!(v, aria_cbc_decrypt_nopad(&K16, &IV16, d));
        call!(v, aria_ctr_crypt(&K16, &IV16, d));
        call!(v, aria_ofb_crypt(&K16, &IV16, d));
        call!(v, aria_cfb_encrypt(&K16, &IV16, d, 8));
        call!(v, aria_cfb_decrypt(&K16, &IV16, d, 8));
        call!(v, aria_cfb1_encrypt(&K16, &IV16, d, 8));
        call!(v, aria_cfb1_decrypt(&K16, &IV16, d, 8));

        call!(v, seed_ecb_encrypt(&K16, d));
        call!(v, seed_ecb_decrypt(&K16, d));
        call!(v, seed_cbc_encrypt_pkcs7(&K16, &IV16, d));
        call!(v, seed_cbc_decrypt_pkcs7(&K16, &IV16, &cbc_ct[3]));
        call!(v, seed_cbc_encrypt_nopad(&K16, &IV16, d));
        call!(v, seed_cbc_decrypt_nopad(&K16, &IV16, d));
        call!(v, seed_ctr_crypt(&K16, &IV16, d));
        call!(v, seed_ofb_crypt(&K16, &IV16, d));
        call!(v, seed_cfb_encrypt(&K16, &IV16, d, 8));
        call!(v, seed_cfb_decrypt(&K16, &IV16, d, 8));
        call!(v, seed_cfb1_encrypt(&K16, &IV16, d, 8));
        call!(v, seed_cfb1_decrypt(&K16, &IV16, d, 8));

        call!(v, hight_ecb_encrypt(&K16, d));
        call!(v, hight_ecb_decrypt(&K16, d));
        call!(v, hight_cbc_encrypt_pkcs7(&K16, &IV8, d));
        call!(v, hight_cbc_decrypt_pkcs7(&K16, &IV8, &cbc_ct[4]));
        call!(v, hight_cbc_encrypt_nopad(&K16, &IV8, d));
        call!(v, hight_cbc_decrypt_nopad(&K16, &IV8, d));
        call!(v, hight_ctr_crypt_with_counter(&K16, &IV8, d));
        call!(v, hight_ofb_crypt(&K16, &IV8, d));
        call!(v, hight_cfb_encrypt(&K16, &IV8, d, 8));
        call!(v, hight_cfb_decrypt(&K16, &IV8, d, 8));
        call!(v, hight_cfb1_encrypt(&K16, &IV8, d, 8));
        call!(v, hight_cfb1_decrypt(&K16, &IV8, d, 8));
        v
    };

    let on_ready = run(ready);
    let broken: Vec<&str> = on_ready.iter().filter(|(_, ok)| !ok).map(|(n, _)| *n).collect();
    assert!(broken.is_empty(), "준비된 엔진에서 공개 표면으로 도달 불가/실패한 서비스: {broken:?}");
    assert_eq!(on_ready.len(), 98, "게이트 표의 서비스 수");

    let off = CryptoEngine::new();
    assert_eq!(off.state(), Ok(ModuleState::PowerOff));
    let on_off = run(&off);
    let leaked: Vec<&str> = on_off.iter().filter(|(_, ok)| *ok).map(|(n, _)| *n).collect();
    assert!(leaked.is_empty(), "자가시험 전에 제공된 서비스: {leaked:?}");
    assert_eq!(off.state(), Ok(ModuleState::PowerOff), "거부는 상태를 바꾸지 않는다");
}

// =============================================================================
// (2) 공개 표면만으로의 왕복
// =============================================================================

#[test]
fn ecdsa_sign_verify_after_reencoding_key_and_signature() {
    let e = shared();
    let (sig, pk) = e.ecdsa_p256_sign(&[0x42; 32], MSG).expect("sign");

    // 다른 노드가 받은 것처럼 좌표·(r,s) 바이트에서 다시 구성.
    let (qx, qy) = pk.to_affine_be();
    let pk2 = EcdsaP256PublicKey::from_affine_be(&qx, &qy).expect("공개키 재구성");
    let sig2 = EcdsaP256Signature::from_be(&sig.r_be(), &sig.s_be()).expect("서명 재구성");

    assert_eq!(e.ecdsa_p256_verify(&pk2, MSG, &sig2), Ok(true));
    assert_eq!(e.ecdsa_p256_verify(&pk2, b"tampered message", &sig2), Ok(false));

    // RFC 6979 결정적 서명 — 같은 입력은 같은 서명.
    let (sig3, _) = e.ecdsa_p256_sign(&[0x42; 32], MSG).unwrap();
    assert_eq!((sig3.r_be(), sig3.s_be()), (sig.r_be(), sig.s_be()));

    // 다른 키의 서명은 검증 실패, (r,s) = 0 과 곡선 밖 공개키는 구성 단계에서 거부.
    let (other_sig, _) = e.ecdsa_p256_sign(&[0x43; 32], MSG).unwrap();
    assert_eq!(e.ecdsa_p256_verify(&pk2, MSG, &other_sig), Ok(false));
    assert!(EcdsaP256Signature::from_be(&[0; 32], &sig.s_be()).is_err());
    assert!(EcdsaP256PublicKey::from_affine_be(&[0x01; 32], &[0x01; 32]).is_err());
    assert!(e.ecdsa_p256_sign(&[0; 32], MSG).is_err(), "d = 0 거부");
}

#[test]
fn ecdh_p256_and_p224_agree_with_reencoded_public_keys() {
    let e = shared();

    let (sk_a, pk_a) = e.ecdh_p256_keygen().unwrap();
    let (sk_b, pk_b) = e.ecdh_p256_keygen().unwrap();
    let pk_a2 = EcdhP256PublicKey::from_be_coords(&pk_a.x_be(), &pk_a.y_be()).expect("P-256 재구성");
    let pk_b2 = EcdhP256PublicKey::from_be_coords(&pk_b.x_be(), &pk_b.y_be()).expect("P-256 재구성");
    let z_ab = e.ecdh_p256_agree(&sk_a, &pk_b2).unwrap();
    let z_ba = e.ecdh_p256_agree(&sk_b, &pk_a2).unwrap();
    assert_eq!(derived(e, &z_ab, b"l", b"c"), derived(e, &z_ba, b"l", b"c"));
    assert!(EcdhP256PublicKey::from_be_coords(&[0x01; 32], &[0x01; 32]).is_err(), "곡선 밖 점 거부");
    assert!(EcdhP256PublicKey::from_be_coords(&[0; 32], &[0; 32]).is_err());

    // 반입한 장기 키도 합의에 쓸 수 있다 (static-ephemeral).
    let sk_static = e.ecdh_p256_import_private_key(&[0x07; 32]).unwrap();
    assert!(e.ecdh_p256_agree(&sk_static, &pk_a2).is_ok());
    assert!(e.ecdh_p256_import_private_key(&[0; 32]).is_err(), "d = 0 거부");
    assert!(e.ecdh_p256_import_private_key(&[0xFF; 32]).is_err(), "d >= n 거부");

    let (sk_a, pk_a) = e.ecdh_p224_keygen().unwrap();
    let (sk_b, pk_b) = e.ecdh_p224_keygen().unwrap();
    let pk_a2 = EcdhP224PublicKey::from_be_coords(&pk_a.x_be(), &pk_a.y_be()).expect("P-224 재구성");
    let pk_b2 = EcdhP224PublicKey::from_be_coords(&pk_b.x_be(), &pk_b.y_be()).expect("P-224 재구성");
    let z_ab = e.ecdh_p224_agree(&sk_a, &pk_b2).unwrap();
    let z_ba = e.ecdh_p224_agree(&sk_b, &pk_a2).unwrap();
    assert_eq!(derived(e, &z_ab, b"l", b"c"), derived(e, &z_ba, b"l", b"c"));
    assert!(EcdhP224PublicKey::from_be_coords(&[0x01; 28], &[0x01; 28]).is_err(), "곡선 밖 점 거부");
    assert!(e.ecdh_p224_import_private_key(&[0; 28]).is_err(), "d = 0 거부");
    assert!(e.ecdh_p224_import_private_key(&[0xFF; 28]).is_err(), "d >= n 거부");
}

#[test]
fn ffdh_round_trip_with_reencoded_public_keys() {
    let e = shared();
    let group = dh_group();
    assert_eq!((group.p_bits(), group.q_bits()), (2048, 224));

    let (sk_a, pk_a) = e.dh_keygen(group).unwrap();
    let (sk_b, pk_b) = e.dh_keygen(group).unwrap();
    let pk_a2 = DhPublicKey::from_be_bytes(pk_a.as_be_bytes(), group.p_bits()).unwrap();
    let pk_b2 = DhPublicKey::from_be_bytes(pk_b.as_be_bytes(), group.p_bits()).unwrap();
    e.dh_validate_public_key(group, &pk_a2).expect("Full PK Validation");

    let z_ab = e.dh_agree(group, &sk_a, &pk_b2).unwrap();
    let z_ba = e.dh_agree(group, &sk_b, &pk_a2).unwrap();
    assert_eq!(derived(e, &z_ab, b"l", b"c"), derived(e, &z_ba, b"l", b"c"));

    // 범위 밖 공개키와 잘못된 비밀키 바이트는 거부.
    let mut one = vec![0u8; group.p_byte_len()];
    *one.last_mut().unwrap() = 1;
    let pk_one = DhPublicKey::from_be_bytes(&one, group.p_bits()).unwrap();
    assert!(e.dh_validate_public_key(group, &pk_one).is_err());
    assert!(e.dh_agree(group, &sk_a, &pk_one).is_err());
    assert!(DhPublicKey::from_be_bytes(&one[1..], group.p_bits()).is_err());
    assert!(e.dh_import_private_key(group, &vec![0u8; group.q_byte_len()]).is_err());
    assert!(e.dh_import_private_key(group, &vec![0xFFu8; group.q_byte_len()]).is_err());
    assert!(e.dh_import_private_key(group, &[]).is_err());
    assert!(e.dh_import_private_key(group, &[1u8; 27]).is_err());
    // 소수가 아닌 p / 뒤바뀐 인자 / 빈 입력은 그룹 검증에서 거부.
    let p = post_const_hex("P2048_Q224_P_HEX");
    let q = post_const_hex("P2048_Q224_Q_HEX");
    assert!(e.dh_params_from_components(&p, &q, &p).is_err());
    assert!(e.dh_params_from_components(&q, &p, &q).is_err());
    assert!(e.dh_params_from_components(&[], &[], &[]).is_err());
    assert_eq!(e.state(), Ok(ModuleState::Idle));
}

#[test]
fn hybrid_kex_round_trip_over_both_wire_formats() {
    let e = shared();
    let (kp, pub_b) = e.hybrid_kex_responder_keygen().expect("responder keygen");

    let pub_wire = pub_b.to_bytes();
    let pub_decoded = HybridPublicKey::from_bytes(&pub_wire).expect("공개키 wire 디코딩");
    let ctx = b"public-api-session";
    let (transport, key_a) = e.hybrid_kex_initiator_encapsulate(&pub_decoded, ctx).expect("encap");

    let t_wire = transport.to_bytes();
    let t_decoded = HybridTransport::from_bytes(&t_wire).expect("transport wire 디코딩");
    let key_b = e.hybrid_kex_responder_decapsulate(&kp, &t_decoded, ctx).expect("decap");
    assert_eq!(key_a.as_bytes(), key_b.as_bytes());
    assert_eq!(key_a.as_bytes().len(), HYBRID_KEX_SESSION_KEY_LEN);

    // context 불일치 → 다른 키 (설계된 안전 실패). 빈 context 는 양쪽 모두 거부.
    let key_other = e.hybrid_kex_responder_decapsulate(&kp, &t_decoded, b"other-session").unwrap();
    assert_ne!(key_a.as_bytes(), key_other.as_bytes());
    assert!(e.hybrid_kex_initiator_encapsulate(&pub_decoded, &[]).is_err());
    assert!(e.hybrid_kex_responder_decapsulate(&kp, &t_decoded, &[]).is_err());

    // 변조된 transport (ML-KEM 암호문 1 bit) → 암묵적 거부로 다른 키 또는 Err, 같은 키는 절대 아님.
    let mut bad = t_wire.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    if let Ok(t_bad) = HybridTransport::from_bytes(&bad) {
        if let Ok(k) = e.hybrid_kex_responder_decapsulate(&kp, &t_bad, ctx) {
            assert_ne!(k.as_bytes(), key_a.as_bytes());
        }
    }
}

#[test]
fn block_cipher_modes_round_trip_for_every_family() {
    let e = shared();
    let aligned = &BLOCKS[..];

    // AES / LEA / ARIA — 세 키 길이 모두, 모드 그룹별 1회.
    for key in [&K16[..], &K24[..], &K32[..]] {
        let ct = e.aes_ecb_encrypt(key, aligned).unwrap();
        assert_ne!(ct, aligned);
        assert_eq!(e.aes_ecb_decrypt(key, &ct).unwrap(), aligned);
        let ct = e.aes_cbc_encrypt_pkcs7(key, &IV16, MSG).unwrap();
        assert_eq!(e.aes_cbc_decrypt_pkcs7(key, &IV16, &ct).unwrap(), MSG);
        let ct = e.aes_cbc_encrypt_nopad(key, &IV16, aligned).unwrap();
        assert_eq!(e.aes_cbc_decrypt_nopad(key, &IV16, &ct).unwrap(), aligned);
        let ct = e.aes_ctr_crypt(key, &IV16, MSG).unwrap();
        assert_eq!(e.aes_ctr_crypt(key, &IV16, &ct).unwrap(), MSG);
        let ct = e.aes_ofb_crypt(key, &IV16, MSG).unwrap();
        assert_eq!(e.aes_ofb_crypt(key, &IV16, &ct).unwrap(), MSG);
        for seg in [8usize, 64, 128] {
            let ct = e.aes_cfb_encrypt(key, &IV16, aligned, seg).unwrap();
            assert_eq!(e.aes_cfb_decrypt(key, &IV16, &ct, seg).unwrap(), aligned);
        }
        let ct = e.aes_cfb1_encrypt(key, &IV16, MSG, 13).unwrap();
        let pt = e.aes_cfb1_decrypt(key, &IV16, &ct, 13).unwrap();
        assert_eq!((pt[0], pt[1] & 0xF8), (MSG[0], MSG[1] & 0xF8));

        let ct = e.lea_ecb_encrypt(key, aligned).unwrap();
        assert_eq!(e.lea_ecb_decrypt(key, &ct).unwrap(), aligned);
        let ct = e.lea_cbc_encrypt_pkcs7(key, &IV16, MSG).unwrap();
        assert_eq!(e.lea_cbc_decrypt_pkcs7(key, &IV16, &ct).unwrap(), MSG);
        let ct = e.lea_cbc_encrypt_nopad(key, &IV16, aligned).unwrap();
        assert_eq!(e.lea_cbc_decrypt_nopad(key, &IV16, &ct).unwrap(), aligned);
        let ct = e.lea_ctr_crypt(key, &IV16, MSG).unwrap();
        assert_eq!(e.lea_ctr_crypt(key, &IV16, &ct).unwrap(), MSG);
        let ct = e.lea_ofb_crypt(key, &IV16, MSG).unwrap();
        assert_eq!(e.lea_ofb_crypt(key, &IV16, &ct).unwrap(), MSG);
        let ct = e.lea_cfb_encrypt(key, &IV16, aligned, 128).unwrap();
        assert_eq!(e.lea_cfb_decrypt(key, &IV16, &ct, 128).unwrap(), aligned);
        let ct = e.lea_cfb1_encrypt(key, &IV16, MSG, 16).unwrap();
        assert_eq!(e.lea_cfb1_decrypt(key, &IV16, &ct, 16).unwrap()[..2], MSG[..2]);

        let ct = e.aria_ecb_encrypt(key, aligned).unwrap();
        assert_eq!(e.aria_ecb_decrypt(key, &ct).unwrap(), aligned);
        let ct = e.aria_cbc_encrypt_pkcs7(key, &IV16, MSG).unwrap();
        assert_eq!(e.aria_cbc_decrypt_pkcs7(key, &IV16, &ct).unwrap(), MSG);
        let ct = e.aria_cbc_encrypt_nopad(key, &IV16, aligned).unwrap();
        assert_eq!(e.aria_cbc_decrypt_nopad(key, &IV16, &ct).unwrap(), aligned);
        let ct = e.aria_ctr_crypt(key, &IV16, MSG).unwrap();
        assert_eq!(e.aria_ctr_crypt(key, &IV16, &ct).unwrap(), MSG);
        let ct = e.aria_ofb_crypt(key, &IV16, MSG).unwrap();
        assert_eq!(e.aria_ofb_crypt(key, &IV16, &ct).unwrap(), MSG);
        let ct = e.aria_cfb_encrypt(key, &IV16, aligned, 128).unwrap();
        assert_eq!(e.aria_cfb_decrypt(key, &IV16, &ct, 128).unwrap(), aligned);
        let ct = e.aria_cfb1_encrypt(key, &IV16, MSG, 16).unwrap();
        assert_eq!(e.aria_cfb1_decrypt(key, &IV16, &ct, 16).unwrap()[..2], MSG[..2]);
    }

    // SEED — 128-bit 키.
    let ct = e.seed_ecb_encrypt(&K16, aligned).unwrap();
    assert_eq!(e.seed_ecb_decrypt(&K16, &ct).unwrap(), aligned);
    let ct = e.seed_cbc_encrypt_pkcs7(&K16, &IV16, MSG).unwrap();
    assert_eq!(e.seed_cbc_decrypt_pkcs7(&K16, &IV16, &ct).unwrap(), MSG);
    let ct = e.seed_cbc_encrypt_nopad(&K16, &IV16, aligned).unwrap();
    assert_eq!(e.seed_cbc_decrypt_nopad(&K16, &IV16, &ct).unwrap(), aligned);
    let ct = e.seed_ctr_crypt(&K16, &IV16, MSG).unwrap();
    assert_eq!(e.seed_ctr_crypt(&K16, &IV16, &ct).unwrap(), MSG);
    let ct = e.seed_ofb_crypt(&K16, &IV16, MSG).unwrap();
    assert_eq!(e.seed_ofb_crypt(&K16, &IV16, &ct).unwrap(), MSG);
    let ct = e.seed_cfb_encrypt(&K16, &IV16, aligned, 128).unwrap();
    assert_eq!(e.seed_cfb_decrypt(&K16, &IV16, &ct, 128).unwrap(), aligned);
    let ct = e.seed_cfb1_encrypt(&K16, &IV16, MSG, 16).unwrap();
    assert_eq!(e.seed_cfb1_decrypt(&K16, &IV16, &ct, 16).unwrap()[..2], MSG[..2]);

    // HIGHT — 8-byte 블록.
    let ct = e.hight_ecb_encrypt(&K16, aligned).unwrap();
    assert_eq!(e.hight_ecb_decrypt(&K16, &ct).unwrap(), aligned);
    let ct = e.hight_cbc_encrypt_pkcs7(&K16, &IV8, MSG).unwrap();
    assert_eq!(e.hight_cbc_decrypt_pkcs7(&K16, &IV8, &ct).unwrap(), MSG);
    let ct = e.hight_cbc_encrypt_nopad(&K16, &IV8, aligned).unwrap();
    assert_eq!(e.hight_cbc_decrypt_nopad(&K16, &IV8, &ct).unwrap(), aligned);
    let ct = e.hight_ctr_crypt_with_counter(&K16, &IV8, MSG).unwrap();
    assert_eq!(e.hight_ctr_crypt_with_counter(&K16, &IV8, &ct).unwrap(), MSG);
    let ct = e.hight_ofb_crypt(&K16, &IV8, MSG).unwrap();
    assert_eq!(e.hight_ofb_crypt(&K16, &IV8, &ct).unwrap(), MSG);
    for seg in [8usize, 32, 64] {
        let ct = e.hight_cfb_encrypt(&K16, &IV8, aligned, seg).unwrap();
        assert_eq!(e.hight_cfb_decrypt(&K16, &IV8, &ct, seg).unwrap(), aligned);
    }
    let ct = e.hight_cfb1_encrypt(&K16, &IV8, MSG, 16).unwrap();
    assert_eq!(e.hight_cfb1_decrypt(&K16, &IV8, &ct, 16).unwrap()[..2], MSG[..2]);

    // DRBG 가 초기 카운터를 뽑는 HIGHT-CTR: 패키지의 카운터로 호출자-카운터 API 가 복호.
    let pkg = e.encrypt_hight_ctr(&K16, MSG).unwrap();
    assert_eq!(pkg.len(), 8 + MSG.len());
    let counter: [u8; 8] = pkg[..8].try_into().unwrap();
    assert_eq!(e.hight_ctr_crypt_with_counter(&K16, &counter, &pkg[8..]).unwrap(), MSG);
}

#[test]
fn drbg_nonce_services_never_repeat_a_nonce_and_keep_the_package_layout() {
    let e = shared();
    let aes_key = e.aes256_import_key(&K32).unwrap();
    let mut nonces = std::collections::HashSet::new();
    for _ in 0..16 {
        let packages = [
            e.encrypt_aes_gcm(&aes_key, MSG).unwrap(),
            e.encrypt_aria_gcm_128(&K16, MSG).unwrap(),
            e.encrypt_aria_gcm_192(&K24, MSG).unwrap(),
            e.encrypt_aria_gcm_256(&K32, MSG).unwrap(),
            e.encrypt_seed_gcm_128(&K16, MSG).unwrap(),
        ];
        for pkg in packages {
            assert_eq!(pkg.len(), 12 + MSG.len() + 16, "nonce(12) || ct || tag(16)");
            assert!(nonces.insert(pkg[..12].to_vec()), "DRBG nonce 가 반복됨");
        }
    }
    // 독립 엔진도 다른 nonce 열을 만든다 (운영 DRBG 는 엔진마다 실 엔트로피로 시딩).
    let other = ready_engine();
    let other_key = other.aes256_import_key(&K32).unwrap();
    let pkg = other.encrypt_aes_gcm(&other_key, MSG).unwrap();
    assert!(nonces.insert(pkg[..12].to_vec()));
    // 같은 키 바이트를 반입한 다른 엔진이 복호할 수 있다 (패키지는 자기-기술적).
    assert_eq!(e.decrypt_aes_gcm(&aes_key, &pkg).unwrap(), MSG);
}

#[test]
fn kdf_is_deterministic_and_domain_separated() {
    let e = shared();
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    e.derive_kdf_key(&K32, b"label", b"context", &mut a).unwrap();
    e.derive_kdf_key(&K32, b"label", b"context", &mut b).unwrap();
    assert_eq!(a, b, "같은 입력 → 같은 키");
    assert_ne!(a, [0u8; 32]);

    e.derive_kdf_key(&K32, b"label", b"other", &mut b).unwrap();
    assert_ne!(a, b, "Context 가 다르면 다른 키");
    e.derive_kdf_key(&K32, b"other", b"context", &mut b).unwrap();
    assert_ne!(a, b, "Label 이 다르면 다른 키");
    e.derive_kdf_key(&[0x14; 32], b"label", b"context", &mut b).unwrap();
    assert_ne!(a, b, "KI 가 다르면 다른 키");

    // 다른 엔진 인스턴스도 같은 값 (결정적 서비스, 엔진 상태 비의존).
    ready_engine().derive_kdf_key(&K32, b"label", b"context", &mut b).unwrap();
    assert_eq!(a, b);

    assert!(e.derive_kdf_key(&[0u8; 13], b"l", b"c", &mut b).is_err(), "112 bit 미만 키 거부");
    assert!(e.derive_kdf_key(&K32, b"l", b"c", &mut []).is_err(), "길이 0 출력 거부");
}

// =============================================================================
// (2b) 공유 비밀 Z 는 경계를 넘지 않는다 — 경계 안 KBKDF 로만 소비 (SP 800-56A §5.8).
// =============================================================================

/// 기본 빌드에서 세 공유 비밀 타입에 원시 바이트 접근자가 **없음**을 컴파일 시점에 증명한다.
/// 고유(inherent) 메서드는 트레이트 메서드보다 먼저 선택되므로, `as_bytes`/`as_be_bytes`
/// 가 공개로 남아 있으면 아래 `&'static str` 대입이 타입 오류가 되어 이 파일이 컴파일되지 않는다.
/// (`kcavp` 빌드는 검증 응답 생성을 위해 접근자를 의도적으로 노출 → 이 시험 제외.)
#[cfg(not(feature = "kcavp"))]
#[test]
fn shared_secret_types_have_no_raw_byte_accessor_in_the_default_build() {
    trait NoRawAccessor {
        fn as_bytes(&self) -> &'static str { "no inherent as_bytes" }
        fn as_be_bytes(&self) -> &'static str { "no inherent as_be_bytes" }
    }
    impl NoRawAccessor for crypto_module::EcdhP256SharedSecret {}
    impl NoRawAccessor for crypto_module::EcdhP224SharedSecret {}
    impl NoRawAccessor for crypto_module::DhSharedSecret {}

    let e = shared();
    let (sk, pk) = e.ecdh_p256_keygen().unwrap();
    let z = e.ecdh_p256_agree(&sk, &pk).unwrap();
    let (a, b): (&'static str, &'static str) = (z.as_bytes(), z.as_be_bytes());
    assert_eq!((a, b), ("no inherent as_bytes", "no inherent as_be_bytes"));

    let (sk, pk) = e.ecdh_p224_keygen().unwrap();
    let z = e.ecdh_p224_agree(&sk, &pk).unwrap();
    let (a, b): (&'static str, &'static str) = (z.as_bytes(), z.as_be_bytes());
    assert_eq!((a, b), ("no inherent as_bytes", "no inherent as_be_bytes"));

    let group = dh_group();
    let (sk, pk) = e.dh_keygen(group).unwrap();
    let z = e.dh_agree(group, &sk, &pk).unwrap();
    let (a, b): (&'static str, &'static str) = (z.as_bytes(), z.as_be_bytes());
    assert_eq!((a, b), ("no inherent as_bytes", "no inherent as_be_bytes"));
}

/// 한 방식의 양 당사자 공유 비밀에 대해: 같은 (Label, Context) → 같은 키, 도메인 분리,
/// 빈 Label/Context·잘못된 출력 길이 거부, 자가시험 전 거부.
fn check_shared_secret_kdf<S: SharedSecret>(name: &str, z_ab: &S, z_ba: &S, z_other: &S) {
    let e = shared();
    let k_ab = derived(e, z_ab, b"app-kex", b"session-1");
    let k_ba = derived(e, z_ba, b"app-kex", b"session-1");
    assert_eq!(k_ab, k_ba, "{name}: 양 당사자가 같은 키를 유도");
    assert_ne!(k_ab, [0u8; 32], "{name}");
    assert_eq!(k_ab, derived(&ready_engine(), z_ab, b"app-kex", b"session-1"), "{name}: 엔진 비의존");

    assert_ne!(k_ab, derived(e, z_ab, b"app-kex2", b"session-1"), "{name}: Label 분리");
    assert_ne!(k_ab, derived(e, z_ab, b"app-kex", b"session-2"), "{name}: Context 분리");
    assert_ne!(k_ab, derived(e, z_other, b"app-kex", b"session-1"), "{name}: 다른 Z → 다른 키");

    // 긴 출력의 앞부분은 짧은 출력과 다르다 (L 이 PRF 입력에 들어감) — 길이별 독립 키.
    let mut long = [0u8; 80];
    e.derive_key_from_shared_secret(z_ab, b"app-kex", b"session-1", &mut long).unwrap();
    assert_ne!(&long[..32], &k_ab[..], "{name}");
    assert!(long[48..].iter().any(|&b| b != 0), "{name}: 여러 PRF 블록 출력");

    // 거부: 빈 Label / 빈 Context / Label 의 0x00 / 길이 0·상한 초과 출력. 실패 시 출력은 0.
    let mut out = [0xAAu8; 32];
    assert_eq!(
        e.derive_key_from_shared_secret(z_ab, b"", b"session-1", &mut out),
        Err("SHARED_SECRET_KDF_EMPTY_LABEL"), "{name}"
    );
    assert_eq!(out, [0u8; 32], "{name}: 실패 시 출력 버퍼 소거");
    let mut out = [0xAAu8; 32];
    assert_eq!(
        e.derive_key_from_shared_secret(z_ab, b"app-kex", b"", &mut out),
        Err("SHARED_SECRET_KDF_EMPTY_CONTEXT"), "{name}"
    );
    assert_eq!(out, [0u8; 32], "{name}");
    assert_eq!(
        e.derive_key_from_shared_secret(z_ab, b"a\0b", b"c", &mut out),
        Err("KBKDF_LABEL_CONTAINS_NUL"), "{name}"
    );
    assert_eq!(
        e.derive_key_from_shared_secret(z_ab, b"l", b"c", &mut []),
        Err("KBKDF_EMPTY_OUTPUT"), "{name}"
    );
    assert_eq!(
        e.derive_key_from_shared_secret(z_ab, b"l", b"c", &mut vec![0u8; 8193]),
        Err("KBKDF_OUTPUT_TOO_LARGE"), "{name}"
    );

    // 자가시험 전에는 거부 (derive_kdf_key 와 같은 문구) + 출력 버퍼 소거.
    let off = CryptoEngine::new();
    let mut out = [0xAAu8; 32];
    assert_eq!(
        off.derive_key_from_shared_secret(z_ab, b"app-kex", b"session-1", &mut out),
        off.derive_kdf_key(&K32, b"l", b"c", &mut [0u8; 32]), "{name}"
    );
    assert!(off.derive_key_from_shared_secret(z_ab, b"app-kex", b"session-1", &mut out).is_err());
    assert_eq!(out, [0u8; 32], "{name}: 거부 시에도 출력 버퍼 소거");
    assert_eq!(off.state(), Ok(ModuleState::PowerOff));
    assert_eq!(e.state(), Ok(ModuleState::Idle), "{name}: 호출자 오류는 모듈을 잠그지 않는다");
}

#[test]
fn ecdh_p256_shared_secret_is_consumed_by_the_in_boundary_kdf() {
    let e = shared();
    let (sk_a, pk_a) = e.ecdh_p256_keygen().unwrap();
    let (sk_b, pk_b) = e.ecdh_p256_keygen().unwrap();
    let (sk_c, _) = e.ecdh_p256_keygen().unwrap();
    check_shared_secret_kdf(
        "ECDH P-256",
        &e.ecdh_p256_agree(&sk_a, &pk_b).unwrap(),
        &e.ecdh_p256_agree(&sk_b, &pk_a).unwrap(),
        &e.ecdh_p256_agree(&sk_c, &pk_a).unwrap(),
    );
}

#[test]
fn ecdh_p224_shared_secret_is_consumed_by_the_in_boundary_kdf() {
    let e = shared();
    let (sk_a, pk_a) = e.ecdh_p224_keygen().unwrap();
    let (sk_b, pk_b) = e.ecdh_p224_keygen().unwrap();
    let (sk_c, _) = e.ecdh_p224_keygen().unwrap();
    check_shared_secret_kdf(
        "ECDH P-224",
        &e.ecdh_p224_agree(&sk_a, &pk_b).unwrap(),
        &e.ecdh_p224_agree(&sk_b, &pk_a).unwrap(),
        &e.ecdh_p224_agree(&sk_c, &pk_a).unwrap(),
    );
}

#[test]
fn ffdh_shared_secret_is_consumed_by_the_in_boundary_kdf() {
    let e = shared();
    let group = dh_group();
    let (sk_a, pk_a) = e.dh_keygen(group).unwrap();
    let (sk_b, pk_b) = e.dh_keygen(group).unwrap();
    let (sk_c, _) = e.dh_keygen(group).unwrap();
    check_shared_secret_kdf(
        "FFDH P2048-Q224",
        &e.dh_agree(group, &sk_a, &pk_b).unwrap(),
        &e.dh_agree(group, &sk_b, &pk_a).unwrap(),
        &e.dh_agree(group, &sk_c, &pk_a).unwrap(),
    );
}

// =============================================================================
// (3) 적대적 입력 — 패닉 없이 Err, 그리고 모듈을 잠그지 않는다.
// =============================================================================

#[test]
fn hostile_inputs_return_errors_without_panicking_or_locking_the_module() {
    let e = shared();
    let data = &BLOCKS[..];

    // CFB segment_bits: 0, 비-바이트 배수, 블록 초과, 최댓값.
    for seg in [0usize, 3, 129, usize::MAX] {
        assert!(e.aes_cfb_encrypt(&K16, &IV16, data, seg).is_err(), "aes cfb enc seg={seg}");
        assert!(e.aes_cfb_decrypt(&K16, &IV16, data, seg).is_err(), "aes cfb dec seg={seg}");
        assert!(e.lea_cfb_encrypt(&K16, &IV16, data, seg).is_err(), "lea cfb enc seg={seg}");
        assert!(e.lea_cfb_decrypt(&K16, &IV16, data, seg).is_err(), "lea cfb dec seg={seg}");
        assert!(e.aria_cfb_encrypt(&K16, &IV16, data, seg).is_err(), "aria cfb enc seg={seg}");
        assert!(e.aria_cfb_decrypt(&K16, &IV16, data, seg).is_err(), "aria cfb dec seg={seg}");
        assert!(e.seed_cfb_encrypt(&K16, &IV16, data, seg).is_err(), "seed cfb enc seg={seg}");
        assert!(e.seed_cfb_decrypt(&K16, &IV16, data, seg).is_err(), "seed cfb dec seg={seg}");
        assert!(e.hight_cfb_encrypt(&K16, &IV8, data, seg).is_err(), "hight cfb enc seg={seg}");
        assert!(e.hight_cfb_decrypt(&K16, &IV8, data, seg).is_err(), "hight cfb dec seg={seg}");
    }
    // segment 는 유효하지만 데이터 길이가 배수가 아님.
    assert!(e.aes_cfb_encrypt(&K16, &IV16, &data[..17], 128).is_err());
    assert!(e.hight_cfb_encrypt(&K16, &IV8, &data[..7], 64).is_err());

    // CFB1 bit_count 가 입력보다 큼 (usize::MAX 는 (n+7)/8 오버플로 후보).
    for bits in [usize::MAX, usize::MAX - 6, data.len() * 8 + 1] {
        assert!(e.aes_cfb1_encrypt(&K16, &IV16, data, bits).is_err(), "aes cfb1 enc bits={bits}");
        assert!(e.aes_cfb1_decrypt(&K16, &IV16, data, bits).is_err(), "aes cfb1 dec bits={bits}");
        assert!(e.lea_cfb1_encrypt(&K16, &IV16, data, bits).is_err(), "lea cfb1 enc bits={bits}");
        assert!(e.lea_cfb1_decrypt(&K16, &IV16, data, bits).is_err(), "lea cfb1 dec bits={bits}");
        assert!(e.aria_cfb1_encrypt(&K16, &IV16, data, bits).is_err(), "aria cfb1 enc bits={bits}");
        assert!(e.aria_cfb1_decrypt(&K16, &IV16, data, bits).is_err(), "aria cfb1 dec bits={bits}");
        assert!(e.seed_cfb1_encrypt(&K16, &IV16, data, bits).is_err(), "seed cfb1 enc bits={bits}");
        assert!(e.seed_cfb1_decrypt(&K16, &IV16, data, bits).is_err(), "seed cfb1 dec bits={bits}");
        assert!(e.hight_cfb1_encrypt(&K16, &IV8, data, bits).is_err(), "hight cfb1 enc bits={bits}");
        assert!(e.hight_cfb1_decrypt(&K16, &IV8, data, bits).is_err(), "hight cfb1 dec bits={bits}");
    }

    // 키 길이 0 / 17 / 33 — 가변 키 wrapper 전부.
    for bad in [&[][..], &[0u8; 17][..], &[0u8; 33][..]] {
        assert_eq!(e.aes_ecb_encrypt(bad, data), Err("AES_KEY_LEN_INVALID"));
        assert_eq!(e.aes_ecb_decrypt(bad, data), Err("AES_KEY_LEN_INVALID"));
        assert_eq!(e.aes_cbc_encrypt_pkcs7(bad, &IV16, data), Err("AES_KEY_LEN_INVALID"));
        assert_eq!(e.aes_cbc_decrypt_pkcs7(bad, &IV16, data), Err("AES_KEY_LEN_INVALID"));
        assert_eq!(e.aes_cbc_encrypt_nopad(bad, &IV16, data), Err("AES_KEY_LEN_INVALID"));
        assert_eq!(e.aes_cbc_decrypt_nopad(bad, &IV16, data), Err("AES_KEY_LEN_INVALID"));
        assert_eq!(e.aes_ctr_crypt(bad, &IV16, data), Err("AES_KEY_LEN_INVALID"));
        assert_eq!(e.aes_ofb_crypt(bad, &IV16, data), Err("AES_KEY_LEN_INVALID"));
        assert_eq!(e.aes_cfb_encrypt(bad, &IV16, data, 128), Err("AES_KEY_LEN_INVALID"));
        assert_eq!(e.aes_cfb_decrypt(bad, &IV16, data, 128), Err("AES_KEY_LEN_INVALID"));
        assert_eq!(e.aes_cfb1_encrypt(bad, &IV16, data, 8), Err("AES_KEY_LEN_INVALID"));
        assert_eq!(e.aes_cfb1_decrypt(bad, &IV16, data, 8), Err("AES_KEY_LEN_INVALID"));
        assert_eq!(e.lea_ecb_encrypt(bad, data), Err("LEA_KEY_LEN_INVALID"));
        assert_eq!(e.lea_cbc_decrypt_pkcs7(bad, &IV16, data), Err("LEA_KEY_LEN_INVALID"));
        assert_eq!(e.lea_ctr_crypt(bad, &IV16, data), Err("LEA_KEY_LEN_INVALID"));
        assert_eq!(e.lea_cfb1_decrypt(bad, &IV16, data, 8), Err("LEA_KEY_LEN_INVALID"));
        assert!(e.aria_ecb_encrypt(bad, data).is_err());
        assert!(e.aria_cbc_decrypt_pkcs7(bad, &IV16, data).is_err());
        assert!(e.aria_ofb_crypt(bad, &IV16, data).is_err());
        assert!(e.aria_cfb1_encrypt(bad, &IV16, data, 8).is_err());
    }

    // 블록 정렬이 안 된 ECB / no-pad CBC, 빈·비정렬 PKCS#7 암호문.
    assert!(e.aes_ecb_encrypt(&K16, &data[..15]).is_err());
    assert!(e.lea_ecb_decrypt(&K16, &data[..17]).is_err());
    assert!(e.aria_cbc_encrypt_nopad(&K16, &IV16, &data[..1]).is_err());
    assert!(e.seed_cbc_decrypt_nopad(&K16, &IV16, &data[..31]).is_err());
    assert!(e.hight_ecb_encrypt(&K16, &data[..7]).is_err());
    assert!(e.aes_cbc_decrypt_pkcs7(&K16, &IV16, &[]).is_err());
    assert!(e.lea_cbc_decrypt_pkcs7(&K16, &IV16, &data[..15]).is_err());
    assert!(e.seed_cbc_decrypt_pkcs7(&K16, &IV16, &[]).is_err());
    assert!(e.hight_cbc_decrypt_pkcs7(&K16, &IV8, &data[..9]).is_err());
    // 빈 입력은 스트림 모드에서 빈 출력.
    assert_eq!(e.aes_ctr_crypt(&K16, &IV16, &[]), Ok(vec![]));
    assert_eq!(e.hight_ofb_crypt(&K16, &IV8, &[]), Ok(vec![]));

    // AES-GCM 패키지: 0 / 27 byte 는 길이 오류, 28 byte 이상은 인증 실패.
    let aes_key = e.aes256_import_key(&K32).unwrap();
    assert_eq!(e.decrypt_aes_gcm(&aes_key, &[]), Err("AES_GCM_PKG_TOO_SHORT"));
    assert_eq!(e.decrypt_aes_gcm(&aes_key, &[0u8; 27]), Err("AES_GCM_PKG_TOO_SHORT"));
    assert_eq!(e.decrypt_aes_gcm(&aes_key, &[0u8; 28]), Err("AES_GCM_DECRYPT_FAIL"));
    assert_eq!(e.decrypt_aes_gcm(&aes_key, &[0xA5u8; 4096]), Err("AES_GCM_DECRYPT_FAIL"));
    // 패키지의 모든 바이트 위치에서 1 bit 변조 → 전부 거부.
    let pkg = e.encrypt_aes_gcm(&aes_key, b"abc").unwrap();
    for i in 0..pkg.len() {
        let mut bad = pkg.clone();
        bad[i] ^= 0x80;
        assert!(e.decrypt_aes_gcm(&aes_key, &bad).is_err(), "byte {i} 변조가 통과");
    }
    assert!(e.decrypt_aes_gcm(&aes_key, &pkg[..pkg.len() - 1]).is_err(), "잘린 패키지");

    // 하이브리드 wire 디코딩: 길이 오류 / 전부 0 / 전부 0xFF.
    for len in [0usize, 1, 1247, 1249, 4096] {
        assert!(HybridPublicKey::from_bytes(&vec![0u8; len]).is_err(), "pub len={len}");
    }
    assert!(HybridPublicKey::from_bytes(&vec![0u8; 1248]).is_err(), "곡선 밖 ECDH 점");
    assert!(HybridPublicKey::from_bytes(&vec![0xFFu8; 1248]).is_err());
    for len in [0usize, 1, 1151, 1153] {
        assert!(HybridTransport::from_bytes(&vec![0u8; len]).is_err(), "transport len={len}");
    }
    assert!(HybridTransport::from_bytes(&vec![0u8; 1152]).is_err(), "곡선 밖 ephemeral 점");

    // 어떤 호출자 입력 오류도 모듈을 잠그지 않는다.
    assert_eq!(e.state(), Ok(ModuleState::Idle));
    assert!(e.aes_ecb_encrypt(&K16, data).is_ok());
}

#[test]
fn power_on_twice_is_rejected_and_leaves_the_module_usable() {
    let e = ready_engine();
    assert_eq!(e.state(), Ok(ModuleState::Idle));
    assert!(e.power_on().is_err(), "두 번째 power_on 은 거부");
    assert_eq!(e.state(), Ok(ModuleState::Idle), "거부된 power_on 이 상태를 바꾸지 않는다");
    assert!(e.ecdh_p256_keygen().is_ok(), "서비스는 계속 제공");
}

// =============================================================================
// (4) 장기 비밀키의 암호화 반출·반입 (키 래핑, AES-256-GCM).
//     평문 CSP 는 경계를 넘지 않는다 — 동등성은 **동작**으로 증명한다.
// =============================================================================

const KEK: [u8; 32] = [0x6b; 32];
const WRAP_HDR: usize = 2; // version ∥ key-type id
const WRAP_NONCE: usize = 12;
const WRAP_TAG: usize = 16;

/// 두 번째 엔진 인스턴스 ("재기동 후" 를 대신한다 — 첫 엔진과 상태를 공유하지 않는다).
fn second() -> &'static CryptoEngine {
    static ENGINE: OnceLock<CryptoEngine> = OnceLock::new();
    ENGINE.get_or_init(ready_engine)
}

/// 블롭의 모든 바이트를 하나씩 뒤집어 넣어 본다. 어느 영역이든 거부되어야 하고,
/// 영역별 오류 코드는 고정이다 (버전 / 종류 / 그 밖은 전부 인증 실패 하나).
fn assert_every_byte_is_authenticated(blob: &[u8], unwrap: &dyn Fn(&[u8]) -> Option<&'static str>) {
    assert_eq!(unwrap(blob), None, "원본 블롭은 열려야 한다");
    for i in 0..blob.len() {
        for bit in [0x01u8, 0x80] {
            let mut bad = blob.to_vec();
            bad[i] ^= bit;
            let want = match i {
                0 => "KEY_WRAP_UNSUPPORTED_VERSION",
                1 => "KEY_WRAP_TYPE_MISMATCH",
                _ => "KEY_WRAP_AUTH_FAIL",
            };
            assert_eq!(unwrap(&bad), Some(want), "byte {i} bit {bit:#x}");
        }
    }
    // 길이 변조: 잘림·덧붙임·빈 입력.
    assert_eq!(unwrap(&blob[..blob.len() - 1]), Some("KEY_WRAP_BLOB_LEN"));
    let mut longer = blob.to_vec();
    longer.push(0);
    assert_eq!(unwrap(&longer), Some("KEY_WRAP_BLOB_LEN"));
    assert_eq!(unwrap(&blob[..WRAP_HDR + WRAP_NONCE + WRAP_TAG - 1]), Some("KEY_WRAP_BLOB_TOO_SHORT"));
    assert_eq!(unwrap(&[]), Some("KEY_WRAP_BLOB_TOO_SHORT"));
}

#[test]
fn wrapped_ecdh_p256_key_is_restored_in_a_second_engine() {
    let (e1, e2) = (shared(), second());
    let kek1 = e1.aes256_import_key(&KEK).unwrap();
    let (sk, pk) = e1.ecdh_p256_keygen().unwrap();
    let (peer_sk, peer_pk) = e1.ecdh_p256_keygen().unwrap();
    let before = derived(e1, &e1.ecdh_p256_agree(&sk, &peer_pk).unwrap(), b"l", b"c");

    let blob = e1.wrap_private_key(&kek1, &sk, &(), &pk).unwrap();
    assert_eq!(blob.len(), WRAP_HDR + WRAP_NONCE + 32 + WRAP_TAG);
    assert_eq!(&blob[..2], &[0x01, 0x01], "version 1, 종류 1 = ECDH P-256");
    drop(sk);
    drop(kek1);

    let kek2 = e2.aes256_import_key(&KEK).unwrap();
    let pk2 = EcdhP256PublicKey::from_be_coords(&pk.x_be(), &pk.y_be()).unwrap();
    let restored: EcdhP256PrivateKey = e2.unwrap_private_key(&kek2, &blob, &(), &pk2).unwrap();
    let after = derived(e2, &e2.ecdh_p256_agree(&restored, &peer_pk).unwrap(), b"l", b"c");
    assert_eq!(before, after, "복원한 키는 원래 키와 같은 공유 비밀을 만든다");
    // 반대 방향 (상대가 우리 공개키로 합의) 도 같은 값.
    let peer_side = derived(e2, &e2.ecdh_p256_agree(&peer_sk, &pk2).unwrap(), b"l", b"c");
    assert_eq!(after, peer_side);

    assert_every_byte_is_authenticated(&blob, &|b| {
        e2.unwrap_private_key::<EcdhP256PrivateKey>(&kek2, b, &(), &pk2).err()
    });
    // 다른 KEK, 다른 키의 공개키 (블롭 바꿔치기) 는 인증 실패.
    let other_kek = e2.aes256_import_key(&[0x6c; 32]).unwrap();
    assert_eq!(
        e2.unwrap_private_key::<EcdhP256PrivateKey>(&other_kek, &blob, &(), &pk2).err(),
        Some("KEY_WRAP_AUTH_FAIL")
    );
    assert_eq!(
        e2.unwrap_private_key::<EcdhP256PrivateKey>(&kek2, &blob, &(), &peer_pk).err(),
        Some("KEY_WRAP_AUTH_FAIL")
    );
    assert_eq!(e2.state(), Ok(ModuleState::Idle), "호출자 입력 오류는 모듈을 잠그지 않는다");
}

#[test]
fn wrapped_ecdh_p224_key_is_restored_in_a_second_engine() {
    let (e1, e2) = (shared(), second());
    let kek1 = e1.aes256_import_key(&KEK).unwrap();
    let (sk, pk) = e1.ecdh_p224_keygen().unwrap();
    let (_peer_sk, peer_pk) = e1.ecdh_p224_keygen().unwrap();
    let before = derived(e1, &e1.ecdh_p224_agree(&sk, &peer_pk).unwrap(), b"l", b"c");

    let blob = e1.wrap_private_key(&kek1, &sk, &(), &pk).unwrap();
    assert_eq!(blob.len(), WRAP_HDR + WRAP_NONCE + 28 + WRAP_TAG);
    assert_eq!(&blob[..2], &[0x01, 0x02], "종류 2 = ECDH P-224");
    drop(sk);

    let kek2 = e2.aes256_import_key(&KEK).unwrap();
    let restored: EcdhP224PrivateKey = e2.unwrap_private_key(&kek2, &blob, &(), &pk).unwrap();
    let after = derived(e2, &e2.ecdh_p224_agree(&restored, &peer_pk).unwrap(), b"l", b"c");
    assert_eq!(before, after);

    assert_every_byte_is_authenticated(&blob, &|b| {
        e2.unwrap_private_key::<EcdhP224PrivateKey>(&kek2, b, &(), &pk).err()
    });
    let other_kek = e2.aes256_import_key(&[0x6c; 32]).unwrap();
    assert_eq!(
        e2.unwrap_private_key::<EcdhP224PrivateKey>(&other_kek, &blob, &(), &pk).err(),
        Some("KEY_WRAP_AUTH_FAIL")
    );
    assert_eq!(
        e2.unwrap_private_key::<EcdhP224PrivateKey>(&kek2, &blob, &(), &peer_pk).err(),
        Some("KEY_WRAP_AUTH_FAIL")
    );
    assert_eq!(e2.state(), Ok(ModuleState::Idle));
}

#[test]
fn wrapped_ffdh_key_is_restored_in_a_second_engine_and_is_bound_to_its_group() {
    let (e1, e2) = (shared(), second());
    let group = dh_group();
    let kek1 = e1.aes256_import_key(&KEK).unwrap();
    let (sk, pk) = e1.dh_keygen(group).unwrap();
    let (_peer_sk, peer_pk) = e1.dh_keygen(group).unwrap();
    let before = derived(e1, &e1.dh_agree(group, &sk, &peer_pk).unwrap(), b"l", b"c");

    let blob = e1.wrap_private_key(&kek1, &sk, group, &pk).unwrap();
    assert_eq!(blob.len(), WRAP_HDR + WRAP_NONCE + group.q_byte_len() + WRAP_TAG);
    assert_eq!(&blob[..2], &[0x01, 0x03], "종류 3 = FFDH");

    // 다른 그룹: 같은 p, q 에 생성원만 다른 (g' = 부분군의 다른 원소) 유효한 그룹.
    let other_group = e2
        .dh_params_from_components(
            &post_const_hex("P2048_Q224_P_HEX"),
            &post_const_hex("P2048_Q224_Q_HEX"),
            peer_pk.as_be_bytes(),
        )
        .expect("부분군의 원소는 유효한 생성원");
    drop(sk);

    let kek2 = e2.aes256_import_key(&KEK).unwrap();
    let pk2 = DhPublicKey::from_be_bytes(pk.as_be_bytes(), group.p_bits()).unwrap();
    let restored: DhPrivateKey = e2.unwrap_private_key(&kek2, &blob, group, &pk2).unwrap();
    let after = derived(e2, &e2.dh_agree(group, &restored, &peer_pk).unwrap(), b"l", b"c");
    assert_eq!(before, after);

    assert_every_byte_is_authenticated(&blob, &|b| {
        e2.unwrap_private_key::<DhPrivateKey>(&kek2, b, group, &pk2).err()
    });
    let other_kek = e2.aes256_import_key(&[0x6c; 32]).unwrap();
    assert_eq!(
        e2.unwrap_private_key::<DhPrivateKey>(&other_kek, &blob, group, &pk2).err(),
        Some("KEY_WRAP_AUTH_FAIL")
    );
    assert_eq!(
        e2.unwrap_private_key::<DhPrivateKey>(&kek2, &blob, group, &peer_pk).err(),
        Some("KEY_WRAP_AUTH_FAIL")
    );

    // 길이가 전부 같아도 그룹이 AAD 에 묶여 있어 다른 그룹 아래에서는 열리지 않는다.
    assert_eq!(
        e2.unwrap_private_key::<DhPrivateKey>(&kek2, &blob, &other_group, &pk2).err(),
        Some("KEY_WRAP_AUTH_FAIL")
    );
    // 같은 크기의 **다른 그룹** 을 넘겨 래핑하면 저장 시점에 거부된다. x < q' 는 통과하지만
    // 그 그룹에서 도출한 y' = g'^x 가 호출자의 공개키와 다르다 — 예전에는 여기서 "성공" 하고
    // 실제 그룹·공개키로는 영영 열 수 없는 블롭이 나왔다 (키 핸들을 버리면 키 유실).
    assert_eq!(
        e2.wrap_private_key(&kek2, &restored, &other_group, &pk2).err(),
        Some("KEY_WRAP_PUBLIC_KEY_MISMATCH"),
        "다른 그룹 아래의 wrap 은 블롭을 내지 않는다"
    );
    // 올바른 그룹 + 다른 키의 공개키도 같은 코드로 거부.
    assert_eq!(
        e2.wrap_private_key(&kek2, &restored, group, &peer_pk).err(),
        Some("KEY_WRAP_PUBLIC_KEY_MISMATCH")
    );
    // 거부는 입력 오류 — 잠그지 않고, 올바른 인자로는 다시 래핑된다.
    let again = e2.wrap_private_key(&kek2, &restored, group, &pk2).expect("올바른 그룹·공개키");
    e2.unwrap_private_key::<DhPrivateKey>(&kek2, &again, group, &pk2).expect("재저장 블롭");
    assert_eq!(e2.state(), Ok(ModuleState::Idle));
}

#[test]
fn wrapped_hybrid_responder_keypair_is_restored_in_a_second_engine() {
    let (e1, e2) = (shared(), second());
    let kek1 = e1.aes256_import_key(&KEK).unwrap();
    let (kp, public) = e1.hybrid_kex_responder_keygen().unwrap();
    let (_other_kp, other_public) = e1.hybrid_kex_responder_keygen().unwrap();
    // 저장 전에 만들어진 transport — 복원한 키쌍으로도 같은 세션 키가 나와야 한다.
    let (transport, key_a) = e1.hybrid_kex_initiator_encapsulate(&public, b"wrap-ctx").unwrap();
    let before = e1.hybrid_kex_responder_decapsulate(&kp, &transport, b"wrap-ctx").unwrap();
    assert_eq!(before.as_bytes(), key_a.as_bytes());

    let blob = e1.wrap_private_key(&kek1, &kp, &(), &public).unwrap();
    assert_eq!(blob.len(), WRAP_HDR + WRAP_NONCE + 32 + 64 + WRAP_TAG);
    assert_eq!(&blob[..2], &[0x01, 0x04], "종류 4 = 하이브리드 responder 키쌍");
    let public_wire = public.to_bytes();
    drop(kp);

    let kek2 = e2.aes256_import_key(&KEK).unwrap();
    let public2 = HybridPublicKey::from_bytes(&public_wire).unwrap();
    let restored: HybridResponderKeyPair = e2.unwrap_private_key(&kek2, &blob, &(), &public2).unwrap();
    let after = e2.hybrid_kex_responder_decapsulate(&restored, &transport, b"wrap-ctx").unwrap();
    assert_eq!(after.as_bytes(), key_a.as_bytes(), "복원한 키쌍이 이전 transport 를 연다");
    // 복원 뒤 새로 캡슐화한 것도 연다.
    let (t2, k2) = e2.hybrid_kex_initiator_encapsulate(&public2, b"wrap-ctx-2").unwrap();
    let k2_b = e2.hybrid_kex_responder_decapsulate(&restored, &t2, b"wrap-ctx-2").unwrap();
    assert_eq!(k2.as_bytes(), k2_b.as_bytes());
    // 복원한 키쌍을 다시 래핑할 수 있다 (재저장).
    let blob2 = e2.wrap_private_key(&kek2, &restored, &(), &public2).unwrap();
    e2.unwrap_private_key::<HybridResponderKeyPair>(&kek2, &blob2, &(), &public2).expect("재저장 블롭");

    assert_every_byte_is_authenticated(&blob, &|b| {
        e2.unwrap_private_key::<HybridResponderKeyPair>(&kek2, b, &(), &public2).err()
    });
    let other_kek = e2.aes256_import_key(&[0x6c; 32]).unwrap();
    assert_eq!(
        e2.unwrap_private_key::<HybridResponderKeyPair>(&other_kek, &blob, &(), &public2).err(),
        Some("KEY_WRAP_AUTH_FAIL")
    );
    assert_eq!(
        e2.unwrap_private_key::<HybridResponderKeyPair>(&kek2, &blob, &(), &other_public).err(),
        Some("KEY_WRAP_AUTH_FAIL")
    );
    assert_eq!(e2.state(), Ok(ModuleState::Idle));
}

#[test]
fn a_wrapped_key_of_one_type_does_not_open_as_another_type() {
    let e = shared();
    let group = dh_group();
    let kek = e.aes256_import_key(&KEK).unwrap();
    let (p256_sk, p256_pk) = e.ecdh_p256_keygen().unwrap();
    let (p224_sk, p224_pk) = e.ecdh_p224_keygen().unwrap();
    let (dh_sk, dh_pk) = e.dh_keygen(group).unwrap();
    let (hy_kp, hy_pub) = e.hybrid_kex_responder_keygen().unwrap();
    let blobs = [
        e.wrap_private_key(&kek, &p256_sk, &(), &p256_pk).unwrap(),
        e.wrap_private_key(&kek, &p224_sk, &(), &p224_pk).unwrap(),
        e.wrap_private_key(&kek, &dh_sk, group, &dh_pk).unwrap(),
        e.wrap_private_key(&kek, &hy_kp, &(), &hy_pub).unwrap(),
    ];
    let open = |as_type: usize, blob: &[u8]| -> Option<&'static str> {
        match as_type {
            0 => e.unwrap_private_key::<EcdhP256PrivateKey>(&kek, blob, &(), &p256_pk).err(),
            1 => e.unwrap_private_key::<EcdhP224PrivateKey>(&kek, blob, &(), &p224_pk).err(),
            2 => e.unwrap_private_key::<DhPrivateKey>(&kek, blob, group, &dh_pk).err(),
            _ => e.unwrap_private_key::<HybridResponderKeyPair>(&kek, blob, &(), &hy_pub).err(),
        }
    };
    for (made_as, blob) in blobs.iter().enumerate() {
        for as_type in 0..4 {
            let want = if made_as == as_type { None } else { Some("KEY_WRAP_TYPE_MISMATCH") };
            assert_eq!(open(as_type, blob), want, "{made_as} → {as_type}");
        }
    }
    // 종류 바이트만 고쳐 쓴 블롭: P-224 (28 byte) 와 FFDH-Q224 (28 byte) 는 길이가 같지만
    // 종류가 AAD 에 묶여 있어 인증에서 걸린다.
    let mut forged = blobs[1].clone();
    forged[1] = 0x03;
    assert_eq!(open(2, &forged), Some("KEY_WRAP_AUTH_FAIL"));
    let mut forged = blobs[2].clone();
    forged[1] = 0x02;
    assert_eq!(open(1, &forged), Some("KEY_WRAP_AUTH_FAIL"));
    // 알 수 없는 종류·버전.
    let mut forged = blobs[0].clone();
    forged[1] = 0x7f;
    assert_eq!(open(0, &forged), Some("KEY_WRAP_TYPE_MISMATCH"));
    let mut forged = blobs[0].clone();
    forged[0] = 0x02;
    assert_eq!(open(0, &forged), Some("KEY_WRAP_UNSUPPORTED_VERSION"));
    assert_eq!(e.state(), Ok(ModuleState::Idle));
}

#[test]
fn wrapping_the_same_key_twice_gives_different_blobs() {
    let e = shared();
    let kek = e.aes256_import_key(&KEK).unwrap();
    let (sk, pk) = e.ecdh_p256_keygen().unwrap();
    let a = e.wrap_private_key(&kek, &sk, &(), &pk).unwrap();
    let b = e.wrap_private_key(&kek, &sk, &(), &pk).unwrap();
    let nonce = WRAP_HDR..WRAP_HDR + WRAP_NONCE;
    assert_ne!(a[nonce.clone()], b[nonce.clone()], "wrap 마다 새 DRBG nonce");
    assert_ne!(a[nonce.end..], b[nonce.end..], "암호문·태그도 다르다");
    for blob in [&a, &b] {
        e.unwrap_private_key::<EcdhP256PrivateKey>(&kek, blob, &(), &pk).expect("둘 다 열린다");
    }
    // 같은 KEK 를 쥔 일반 AES-GCM 복호 서비스는 블롭을 열지 못한다 — 평문 비밀키를 꺼내는
    // 우회로가 없다 (헤더를 떼어 nonce ∥ ct ∥ tag 패키지 모양으로 넣어도 AAD 가 다르다).
    assert_eq!(e.decrypt_aes_gcm(&kek, &a[WRAP_HDR..]), Err("AES_GCM_DECRYPT_FAIL"));
    assert_eq!(e.decrypt_aes_gcm(&kek, &a), Err("AES_GCM_DECRYPT_FAIL"));
    // 반대로 일반 AES-GCM 패키지에 헤더를 붙여도 키로 반입되지 않는다.
    let mut fake = vec![0x01, 0x01];
    fake.extend_from_slice(&e.encrypt_aes_gcm(&kek, &[0x01; 32]).unwrap());
    assert_eq!(
        e.unwrap_private_key::<EcdhP256PrivateKey>(&kek, &fake, &(), &pk).err(),
        Some("KEY_WRAP_AUTH_FAIL")
    );
}

#[test]
fn key_wrapping_is_refused_before_power_on_and_only_accepts_module_key_types() {
    let ready = shared();
    let kek = ready.aes256_import_key(&KEK).unwrap();
    let (sk, pk) = ready.ecdh_p256_keygen().unwrap();
    let blob = ready.wrap_private_key(&kek, &sk, &(), &pk).unwrap();

    let off = CryptoEngine::new();
    assert!(off.wrap_private_key(&kek, &sk, &(), &pk).is_err());
    assert!(off.unwrap_private_key::<EcdhP256PrivateKey>(&kek, &blob, &(), &pk).is_err());
    assert_eq!(off.state(), Ok(ModuleState::PowerOff));

    // 래핑 가능한 종류는 모듈의 네 비밀키 타입뿐 (봉인된 트레이트).
    fn wrappable<K: WrappableKey>() {}
    wrappable::<EcdhP256PrivateKey>();
    wrappable::<EcdhP224PrivateKey>();
    wrappable::<DhPrivateKey>();
    wrappable::<HybridResponderKeyPair>();
}

/// wrap 은 호출자가 준 공개키가 그 비밀키의 짝인지 확인한다 (unwrap 과 대칭) — 네 종류 모두.
/// 짝이 아니면 블롭을 내지 않고 `KEY_WRAP_PUBLIC_KEY_MISMATCH`, 모듈은 잠기지 않는다.
#[test]
fn wrap_rejects_a_public_key_that_is_not_the_pair_of_the_private_key() {
    let e = shared();
    let group = dh_group();
    let kek = e.aes256_import_key(&KEK).unwrap();
    const MISMATCH: Option<&str> = Some("KEY_WRAP_PUBLIC_KEY_MISMATCH");

    let (sk, pk) = e.ecdh_p256_keygen().unwrap();
    let (_, other) = e.ecdh_p256_keygen().unwrap();
    assert_eq!(e.wrap_private_key(&kek, &sk, &(), &other).err(), MISMATCH, "P-256");
    e.wrap_private_key(&kek, &sk, &(), &pk).expect("P-256 짝 공개키");

    let (sk, pk) = e.ecdh_p224_keygen().unwrap();
    let (_, other) = e.ecdh_p224_keygen().unwrap();
    assert_eq!(e.wrap_private_key(&kek, &sk, &(), &other).err(), MISMATCH, "P-224");
    e.wrap_private_key(&kek, &sk, &(), &pk).expect("P-224 짝 공개키");

    let (sk, pk) = e.dh_keygen(group).unwrap();
    let (_, other) = e.dh_keygen(group).unwrap();
    assert_eq!(e.wrap_private_key(&kek, &sk, group, &other).err(), MISMATCH, "FFDH");
    e.wrap_private_key(&kek, &sk, group, &pk).expect("FFDH 짝 공개키");

    let (kp, public) = e.hybrid_kex_responder_keygen().unwrap();
    let (_, other) = e.hybrid_kex_responder_keygen().unwrap();
    assert_eq!(e.wrap_private_key(&kek, &kp, &(), &other).err(), MISMATCH, "하이브리드");
    e.wrap_private_key(&kek, &kp, &(), &public).expect("하이브리드 짝 공개키");

    assert_eq!(e.state(), Ok(ModuleState::Idle), "호출자 입력 오류는 모듈을 잠그지 않는다");
}
