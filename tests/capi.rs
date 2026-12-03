//! C ABI (`--features capi`) 통합 시험 — C 소비자와 똑같이 `extern "C"` 선언으로만 호출한다.
//!
//! 선언은 `include/crypto_module.h` 를 손으로 옮긴 것이다 (헤더 ↔ export 심볼 대조는
//! `scripts/check_capi.sh`). 결정적 서비스는 Rust API 출력과 바이트 단위로 비교한다.
#![cfg(feature = "capi")]
#![allow(clippy::too_many_arguments)]

use std::ffi::c_char;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;

use crypto_module::CryptoEngine;

// ---- 불투명 핸들 타입 (헤더의 typedef struct …) ----
macro_rules! opaque { ($($n:ident),*) => { $( #[repr(C)] pub struct $n { _p: [u8; 0] } )* } }
opaque!(CmEngine, CmAesKey, CmEcdhP256Key, CmEcdhP224Key, CmDhParams, CmDhKey, CmSharedSecret, CmHybridKeyPair);

const CM_OK: i32 = 0;
const CM_ERR_NULL_POINTER: i32 = -1;
const CM_ERR_INVALID_HANDLE: i32 = -2;
const CM_ERR_INVALID_ARGUMENT: i32 = -3;
const CM_ERR_BUFFER_TOO_SMALL: i32 = -4;
const CM_ERR_OVERLAP: i32 = -5;
const CM_ERR_SERVICE: i32 = -6;

const CM_STATE_POWER_OFF: i32 = 0;
const CM_STATE_IDLE: i32 = 2;

const AES: i32 = 1;
const ARIA: i32 = 2;
const SEED: i32 = 3;
const LEA: i32 = 4;
const HIGHT: i32 = 5;

const ECB: i32 = 1;
const CBC_PKCS7: i32 = 2;
const CBC_NOPAD: i32 = 3;
const CTR: i32 = 4;
const OFB: i32 = 5;
const CFB: i32 = 6;
const CFB1: i32 = 7;

const DEC: i32 = 0;
const ENC: i32 = 1;

extern "C" {
    fn cm_abi_version() -> u32;
    fn cm_engine_new() -> *mut CmEngine;
    fn cm_engine_free(engine: *mut CmEngine) -> i32;
    fn cm_power_on(engine: *mut CmEngine) -> i32;
    fn cm_state(engine: *mut CmEngine, out_state: *mut i32) -> i32;
    fn cm_last_error(engine: *mut CmEngine, buf: *mut c_char, cap: usize, out_len: *mut usize) -> i32;

    fn cm_cipher(
        engine: *mut CmEngine, alg: i32, mode: i32, direction: i32, mode_param: usize,
        key: *const u8, key_len: usize, iv: *const u8, iv_len: usize,
        input: *const u8, in_len: usize, out: *mut u8, out_cap: usize, out_len: *mut usize,
    ) -> i32;

    fn cm_aes256_key_import(engine: *mut CmEngine, key: *const u8, key_len: usize, out_key: *mut *mut CmAesKey) -> i32;
    fn cm_aes256_key_free(key: *mut CmAesKey) -> i32;
    fn cm_aes256_gcm_encrypt(engine: *mut CmEngine, key: *mut CmAesKey, pt: *const u8, pt_len: usize,
        out: *mut u8, out_cap: usize, out_len: *mut usize) -> i32;
    fn cm_aes256_gcm_decrypt(engine: *mut CmEngine, key: *mut CmAesKey, pkg: *const u8, pkg_len: usize,
        out: *mut u8, out_cap: usize, out_len: *mut usize) -> i32;
    fn cm_gcm_encrypt(engine: *mut CmEngine, alg: i32, key: *const u8, key_len: usize, pt: *const u8, pt_len: usize,
        out: *mut u8, out_cap: usize, out_len: *mut usize) -> i32;
    fn cm_gcm_decrypt(engine: *mut CmEngine, alg: i32, key: *const u8, key_len: usize, pkg: *const u8, pkg_len: usize,
        out: *mut u8, out_cap: usize, out_len: *mut usize) -> i32;
    fn cm_hight_ctr_encrypt(engine: *mut CmEngine, key: *const u8, key_len: usize, pt: *const u8, pt_len: usize,
        out: *mut u8, out_cap: usize, out_len: *mut usize) -> i32;

    fn cm_kdf_derive(engine: *mut CmEngine, ki: *const u8, ki_len: usize, label: *const u8, label_len: usize,
        context: *const u8, context_len: usize, out: *mut u8, out_len: usize) -> i32;
    fn cm_shared_secret_derive(engine: *mut CmEngine, secret: *mut CmSharedSecret, label: *const u8, label_len: usize,
        context: *const u8, context_len: usize, out: *mut u8, out_len: usize) -> i32;
    fn cm_shared_secret_free(secret: *mut CmSharedSecret) -> i32;

    fn cm_ecdsa_p256_sign(engine: *mut CmEngine, d: *const u8, d_len: usize, msg: *const u8, msg_len: usize,
        sig: *mut u8, sig_cap: usize, sig_len: *mut usize, pubk: *mut u8, pub_cap: usize, pub_len: *mut usize) -> i32;
    fn cm_ecdsa_p256_verify(engine: *mut CmEngine, pubk: *const u8, pub_len: usize, msg: *const u8, msg_len: usize,
        sig: *const u8, sig_len: usize, out_valid: *mut i32) -> i32;

    fn cm_ecdh_p256_keygen(engine: *mut CmEngine, out_key: *mut *mut CmEcdhP256Key,
        pubk: *mut u8, pub_cap: usize, pub_len: *mut usize) -> i32;
    fn cm_ecdh_p256_key_import(engine: *mut CmEngine, d: *const u8, d_len: usize, out_key: *mut *mut CmEcdhP256Key) -> i32;
    fn cm_ecdh_p256_validate_public_key(engine: *mut CmEngine, pubk: *const u8, pub_len: usize) -> i32;
    fn cm_ecdh_p256_agree(engine: *mut CmEngine, key: *mut CmEcdhP256Key, peer: *const u8, peer_len: usize,
        out_secret: *mut *mut CmSharedSecret) -> i32;
    fn cm_ecdh_p256_key_free(key: *mut CmEcdhP256Key) -> i32;

    fn cm_ecdh_p224_keygen(engine: *mut CmEngine, out_key: *mut *mut CmEcdhP224Key,
        pubk: *mut u8, pub_cap: usize, pub_len: *mut usize) -> i32;
    fn cm_ecdh_p224_key_import(engine: *mut CmEngine, d: *const u8, d_len: usize, out_key: *mut *mut CmEcdhP224Key) -> i32;
    fn cm_ecdh_p224_validate_public_key(engine: *mut CmEngine, pubk: *const u8, pub_len: usize) -> i32;
    fn cm_ecdh_p224_agree(engine: *mut CmEngine, key: *mut CmEcdhP224Key, peer: *const u8, peer_len: usize,
        out_secret: *mut *mut CmSharedSecret) -> i32;
    fn cm_ecdh_p224_key_free(key: *mut CmEcdhP224Key) -> i32;

    fn cm_dh_params_new(engine: *mut CmEngine, p: *const u8, p_len: usize, q: *const u8, q_len: usize,
        g: *const u8, g_len: usize, out_params: *mut *mut CmDhParams) -> i32;
    fn cm_dh_params_free(params: *mut CmDhParams) -> i32;
    fn cm_dh_keygen(engine: *mut CmEngine, params: *mut CmDhParams, out_key: *mut *mut CmDhKey,
        pubk: *mut u8, pub_cap: usize, pub_len: *mut usize) -> i32;
    fn cm_dh_key_import(engine: *mut CmEngine, params: *mut CmDhParams, x: *const u8, x_len: usize,
        out_key: *mut *mut CmDhKey) -> i32;
    fn cm_dh_validate_public_key(engine: *mut CmEngine, params: *mut CmDhParams, pubk: *const u8, pub_len: usize) -> i32;
    fn cm_dh_agree(engine: *mut CmEngine, params: *mut CmDhParams, key: *mut CmDhKey, peer: *const u8, peer_len: usize,
        out_secret: *mut *mut CmSharedSecret) -> i32;
    fn cm_dh_key_free(key: *mut CmDhKey) -> i32;

    fn cm_hybrid_kex_responder_keygen(engine: *mut CmEngine, out_keypair: *mut *mut CmHybridKeyPair,
        pubk: *mut u8, pub_cap: usize, pub_len: *mut usize) -> i32;
    fn cm_hybrid_kex_initiator_encapsulate(engine: *mut CmEngine, peer_pub: *const u8, peer_pub_len: usize,
        context: *const u8, context_len: usize, transport: *mut u8, transport_cap: usize, transport_len: *mut usize,
        session_key: *mut u8, session_key_cap: usize, session_key_len: *mut usize) -> i32;
    fn cm_hybrid_kex_responder_decapsulate(engine: *mut CmEngine, keypair: *mut CmHybridKeyPair,
        transport: *const u8, transport_len: usize, context: *const u8, context_len: usize,
        session_key: *mut u8, session_key_cap: usize, session_key_len: *mut usize) -> i32;
    fn cm_hybrid_keypair_free(keypair: *mut CmHybridKeyPair) -> i32;
}

// =============================================================================
// 도우미
// =============================================================================

const GATE: &str = "엔진이 암호 서비스 가능한 상태가 아닙니다.";
const K16: [u8; 16] = [0x11; 16];
const K24: [u8; 24] = [0x12; 24];
const K32: [u8; 32] = [0x13; 32];
const IV16: [u8; 16] = [0x22; 16];
const IV8: [u8; 8] = [0x33; 8];
const MSG: &[u8] = b"c abi message of odd length...";
const FILL: u8 = 0xAA;

/// `Send + Sync` 로 감싼 핸들 (C 에서는 그냥 포인터 값).
struct H<T>(*mut T);
impl<T> Clone for H<T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> Copy for H<T> {}
unsafe impl<T> Send for H<T> {}
unsafe impl<T> Sync for H<T> {}

fn new_engine() -> *mut CmEngine {
    let e = unsafe { cm_engine_new() };
    assert!(!e.is_null());
    e
}

fn ready_engine() -> *mut CmEngine {
    let e = new_engine();
    assert_eq!(unsafe { cm_power_on(e) }, CM_OK, "power_on: {}", last_error(e));
    e
}

/// POST 는 느리므로 대부분의 시험은 준비된 엔진 하나를 공유한다 (해제하지 않는다).
fn shared() -> *mut CmEngine {
    static E: OnceLock<H<CmEngine>> = OnceLock::new();
    E.get_or_init(|| H(ready_engine())).0
}

fn rust_engine() -> &'static CryptoEngine {
    static E: OnceLock<CryptoEngine> = OnceLock::new();
    E.get_or_init(|| {
        let e = CryptoEngine::new();
        e.power_on().expect("power_on");
        e
    })
}

fn state(e: *mut CmEngine) -> i32 {
    let mut s = -99;
    assert_eq!(unsafe { cm_state(e, &mut s) }, CM_OK);
    s
}

fn last_error(e: *mut CmEngine) -> String {
    let mut buf = [0u8; 256];
    let mut n = 0usize;
    let st = unsafe { cm_last_error(e, buf.as_mut_ptr().cast(), buf.len(), &mut n) };
    assert_eq!(st, CM_OK);
    assert_eq!(buf[n], 0, "NUL 종단");
    String::from_utf8(buf[..n].to_vec()).expect("UTF-8")
}

/// 가변 길이 출력 호출: (상태, 용량 전체 버퍼, out_len). 버퍼는 0xAA 로 미리 채운다.
fn outcall(cap: usize, f: impl FnOnce(*mut u8, usize, *mut usize) -> i32) -> (i32, Vec<u8>, usize) {
    let mut buf = vec![FILL; cap];
    let mut n = usize::MAX;
    let st = f(buf.as_mut_ptr(), cap, &mut n);
    (st, buf, n)
}

/// 성공해야 하는 가변 길이 출력 호출 → 쓴 바이트만.
fn ok_out(e: *mut CmEngine, cap: usize, f: impl FnOnce(*mut u8, usize, *mut usize) -> i32) -> Vec<u8> {
    let (st, mut buf, n) = outcall(cap, f);
    assert_eq!(st, CM_OK, "status {st}, last error {:?}", last_error(e));
    assert!(n <= cap);
    assert!(buf[n..].iter().all(|&b| b == FILL), "out_len 뒤를 건드리지 않는다");
    buf.truncate(n);
    buf
}

fn cipher(e: *mut CmEngine, alg: i32, mode: i32, dir: i32, param: usize, key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    ok_out(e, data.len() + 16, |o, c, n| unsafe {
        cm_cipher(e, alg, mode, dir, param, key.as_ptr(), key.len(), iv.as_ptr(), iv.len(), data.as_ptr(), data.len(), o, c, n)
    })
}

fn derive(e: *mut CmEngine, z: *mut CmSharedSecret) -> [u8; 32] {
    let mut out = [0u8; 32];
    let st = unsafe { cm_shared_secret_derive(e, z, b"label".as_ptr(), 5, b"ctx".as_ptr(), 3, out.as_mut_ptr(), 32) };
    assert_eq!(st, CM_OK, "{}", last_error(e));
    out
}

fn post_const_hex(name: &str) -> Vec<u8> {
    let src = include_str!("../src/core/self_test.rs");
    let marker = format!("const {name}: &str = \"");
    let start = src.find(&marker).unwrap_or_else(|| panic!("{name} 상수를 찾지 못함")) + marker.len();
    let len = src[start..].find('"').expect("hex 리터럴 끝");
    let hex = &src[start..start + len];
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
}

fn pqg() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    (post_const_hex("P2048_Q224_P_HEX"), post_const_hex("P2048_Q224_Q_HEX"), post_const_hex("P2048_Q224_G_HEX"))
}

/// 검증된 FFC 그룹 핸들 (Miller-Rabin 이 느리므로 한 번만).
fn dh_group() -> *mut CmDhParams {
    static G: OnceLock<H<CmDhParams>> = OnceLock::new();
    G.get_or_init(|| {
        let (p, q, g) = pqg();
        let mut h = null_mut();
        let st = unsafe { cm_dh_params_new(shared(), p.as_ptr(), p.len(), q.as_ptr(), q.len(), g.as_ptr(), g.len(), &mut h) };
        assert_eq!(st, CM_OK, "{}", last_error(shared()));
        assert!(!h.is_null());
        H(h)
    })
    .0
}

// =============================================================================
// 수명주기
// =============================================================================

#[test]
fn lifecycle_new_power_on_state_free() {
    assert_eq!(unsafe { cm_abi_version() }, 1);
    let e = new_engine();
    assert_eq!(state(e), CM_STATE_POWER_OFF);
    assert_eq!(last_error(e), "", "기록된 오류 없음");
    assert_eq!(unsafe { cm_power_on(e) }, CM_OK);
    assert_eq!(state(e), CM_STATE_IDLE);

    // 두 번째 power_on 은 거부 — Rust API 와 같은 코드.
    assert_eq!(unsafe { cm_power_on(e) }, CM_ERR_SERVICE);
    assert_eq!(Err(last_error(e).as_str()), rust_engine().power_on());
    assert_eq!(state(e), CM_STATE_IDLE);

    assert_eq!(unsafe { cm_engine_free(e) }, CM_OK);
    // 해제 뒤 사용: 역참조 없이 거부된다 (토큰은 재사용되지 않는다).
    let mut s = 7;
    assert_eq!(unsafe { cm_state(e, &mut s) }, CM_ERR_INVALID_HANDLE);
    assert_eq!(s, 0, "실패 시 출력 정수는 0");
    assert_eq!(unsafe { cm_power_on(e) }, CM_ERR_INVALID_HANDLE);
    assert_eq!(unsafe { cm_engine_free(e) }, CM_ERR_INVALID_HANDLE, "이중 해제는 탐지");
    assert_eq!(unsafe { cm_engine_free(null_mut()) }, CM_OK, "NULL 해제는 no-op");
}

#[test]
fn every_service_family_is_refused_before_power_on() {
    let off = new_engine();
    let on = shared();
    // 핸들이 필요한 서비스의 인자는 준비된 엔진에서 만든다 (객체는 엔진과 독립).
    let mut aes = null_mut();
    assert_eq!(unsafe { cm_aes256_key_import(on, K32.as_ptr(), 32, &mut aes) }, CM_OK);
    let pkg = ok_out(on, MSG.len() + 28, |o, c, n| unsafe { cm_aes256_gcm_encrypt(on, aes, MSG.as_ptr(), MSG.len(), o, c, n) });
    let mut sk = null_mut();
    let pk = ok_out(on, 64, |o, c, n| unsafe { cm_ecdh_p256_keygen(on, &mut sk, o, c, n) });
    let mut sk224 = null_mut();
    let pk224 = ok_out(on, 56, |o, c, n| unsafe { cm_ecdh_p224_keygen(on, &mut sk224, o, c, n) });
    let mut z = null_mut();
    assert_eq!(unsafe { cm_ecdh_p256_agree(on, sk, pk.as_ptr(), 64, &mut z) }, CM_OK);
    let group = dh_group();
    let mut dh_sk = null_mut();
    let dh_pk = ok_out(on, 256, |o, c, n| unsafe { cm_dh_keygen(on, group, &mut dh_sk, o, c, n) });
    let mut kp = null_mut();
    let hpub = ok_out(on, 1248, |o, c, n| unsafe { cm_hybrid_kex_responder_keygen(on, &mut kp, o, c, n) });
    let mut tr = vec![0u8; 1152];
    let (mut tl, mut kl) = (0usize, 0usize);
    let mut skey = [0u8; 32];
    assert_eq!(
        unsafe {
            cm_hybrid_kex_initiator_encapsulate(on, hpub.as_ptr(), 1248, b"c".as_ptr(), 1, tr.as_mut_ptr(), 1152, &mut tl,
                skey.as_mut_ptr(), 32, &mut kl)
        },
        CM_OK
    );
    let (p, q, g) = pqg();
    let sig_pub = {
        let mut sig = [0u8; 64];
        let mut pubk = [0u8; 64];
        let (mut a, mut b) = (0usize, 0usize);
        assert_eq!(
            unsafe { cm_ecdsa_p256_sign(on, [0x42u8; 32].as_ptr(), 32, MSG.as_ptr(), MSG.len(), sig.as_mut_ptr(), 64, &mut a, pubk.as_mut_ptr(), 64, &mut b) },
            CM_OK
        );
        (sig, pubk)
    };
    let mut x = vec![0u8; 28];
    x[27] = 2;

    // 같은 호출 목록을 준비된 엔진(전부 성공)과 PowerOff 엔진(전부 거부)에 적용한다.
    let run = |e: *mut CmEngine| -> Vec<(&'static str, i32, bool)> {
        let mut v = Vec::new();
        // (이름, 상태, 실패 시 출력이 0 으로 지워졌는가)
        let mut push_out = |name: &'static str, cap: usize, f: &mut dyn FnMut(*mut u8, usize, *mut usize) -> i32| {
            let (st, buf, n) = outcall(cap, |o, c, l| f(o, c, l));
            let wiped = st == CM_OK || (n == 0 && buf.iter().all(|&b| b == 0));
            v.push((name, st, wiped));
        };
        unsafe {
            push_out("cipher", 64, &mut |o, c, n| cm_cipher(e, AES, CBC_PKCS7, ENC, 0, K16.as_ptr(), 16, IV16.as_ptr(), 16, MSG.as_ptr(), MSG.len(), o, c, n));
            push_out("aes_gcm_enc", 128, &mut |o, c, n| cm_aes256_gcm_encrypt(e, aes, MSG.as_ptr(), MSG.len(), o, c, n));
            push_out("aes_gcm_dec", 128, &mut |o, c, n| cm_aes256_gcm_decrypt(e, aes, pkg.as_ptr(), pkg.len(), o, c, n));
            push_out("gcm_enc", 128, &mut |o, c, n| cm_gcm_encrypt(e, ARIA, K16.as_ptr(), 16, MSG.as_ptr(), MSG.len(), o, c, n));
            push_out("hight_ctr", 128, &mut |o, c, n| cm_hight_ctr_encrypt(e, K16.as_ptr(), 16, MSG.as_ptr(), MSG.len(), o, c, n));
            push_out("ecdh_p256_keygen", 64, &mut |o, c, n| {
                let mut h = null_mut();
                let st = cm_ecdh_p256_keygen(e, &mut h, o, c, n);
                assert_eq!(h.is_null(), st != CM_OK);
                cm_ecdh_p256_key_free(h);
                st
            });
            push_out("ecdh_p224_keygen", 56, &mut |o, c, n| {
                let mut h = null_mut();
                let st = cm_ecdh_p224_keygen(e, &mut h, o, c, n);
                assert_eq!(h.is_null(), st != CM_OK);
                cm_ecdh_p224_key_free(h);
                st
            });
            push_out("dh_keygen", 256, &mut |o, c, n| {
                let mut h = null_mut();
                let st = cm_dh_keygen(e, group, &mut h, o, c, n);
                assert_eq!(h.is_null(), st != CM_OK);
                cm_dh_key_free(h);
                st
            });
            push_out("hybrid_keygen", 1248, &mut |o, c, n| {
                let mut h = null_mut();
                let st = cm_hybrid_kex_responder_keygen(e, &mut h, o, c, n);
                assert_eq!(h.is_null(), st != CM_OK);
                cm_hybrid_keypair_free(h);
                st
            });
            push_out("hybrid_decap", 32, &mut |o, c, n| cm_hybrid_kex_responder_decapsulate(e, kp, tr.as_ptr(), 1152, b"c".as_ptr(), 1, o, c, n));
            push_out("hybrid_encap", 1152, &mut |o, c, n| {
                let mut k = [FILL; 32];
                let mut kl = 9usize;
                let st = cm_hybrid_kex_initiator_encapsulate(e, hpub.as_ptr(), 1248, b"c".as_ptr(), 1, o, c, n, k.as_mut_ptr(), 32, &mut kl);
                assert!(st == CM_OK || (k == [0u8; 32] && kl == 0), "세션 키 출력 소거");
                st
            });
            push_out("ecdsa_sign", 64, &mut |o, c, n| {
                let mut pubk = [FILL; 64];
                let mut pl = 9usize;
                let st = cm_ecdsa_p256_sign(e, [0x42u8; 32].as_ptr(), 32, MSG.as_ptr(), MSG.len(), o, c, n, pubk.as_mut_ptr(), 64, &mut pl);
                assert!(st == CM_OK || (pubk == [0u8; 64] && pl == 0));
                st
            });
        }
        let mut push = |name: &'static str, st: i32| v.push((name, st, true));
        unsafe {
            let mut out = [FILL; 32];
            let st = cm_kdf_derive(e, K32.as_ptr(), 32, b"l".as_ptr(), 1, b"c".as_ptr(), 1, out.as_mut_ptr(), 32);
            assert!(st == CM_OK || out == [0u8; 32]);
            push("kdf", st);
            let mut out = [FILL; 32];
            let st = cm_shared_secret_derive(e, z, b"l".as_ptr(), 1, b"c".as_ptr(), 1, out.as_mut_ptr(), 32);
            assert!(st == CM_OK || out == [0u8; 32]);
            push("shared_secret_derive", st);
            let mut valid = 5;
            let st = cm_ecdsa_p256_verify(e, sig_pub.1.as_ptr(), 64, MSG.as_ptr(), MSG.len(), sig_pub.0.as_ptr(), 64, &mut valid);
            assert_eq!(valid, (st == CM_OK) as i32);
            push("ecdsa_verify", st);
            let mut h = null_mut();
            push("aes_import", cm_aes256_key_import(e, K32.as_ptr(), 32, &mut h));
            cm_aes256_key_free(h);
            let mut h = null_mut();
            push("ecdh_p256_import", cm_ecdh_p256_key_import(e, [1u8; 32].as_ptr(), 32, &mut h));
            cm_ecdh_p256_key_free(h);
            let mut h = null_mut();
            push("ecdh_p224_import", cm_ecdh_p224_key_import(e, [1u8; 28].as_ptr(), 28, &mut h));
            cm_ecdh_p224_key_free(h);
            push("ecdh_p256_validate", cm_ecdh_p256_validate_public_key(e, pk.as_ptr(), 64));
            push("ecdh_p224_validate", cm_ecdh_p224_validate_public_key(e, pk224.as_ptr(), 56));
            let mut h = null_mut();
            push("ecdh_p256_agree", cm_ecdh_p256_agree(e, sk, pk.as_ptr(), 64, &mut h));
            cm_shared_secret_free(h);
            let mut h = null_mut();
            push("ecdh_p224_agree", cm_ecdh_p224_agree(e, sk224, pk224.as_ptr(), 56, &mut h));
            cm_shared_secret_free(h);
            let mut h = null_mut();
            push("dh_params_new", cm_dh_params_new(e, p.as_ptr(), p.len(), q.as_ptr(), q.len(), g.as_ptr(), g.len(), &mut h));
            cm_dh_params_free(h);
            let mut h = null_mut();
            push("dh_import", cm_dh_key_import(e, group, x.as_ptr(), x.len(), &mut h));
            cm_dh_key_free(h);
            push("dh_validate", cm_dh_validate_public_key(e, group, dh_pk.as_ptr(), dh_pk.len()));
            let mut h = null_mut();
            push("dh_agree", cm_dh_agree(e, group, dh_sk, dh_pk.as_ptr(), dh_pk.len(), &mut h));
            cm_shared_secret_free(h);
            let mut pt = vec![0u8; 64];
            let mut n = 0usize;
            let apkg = ok_out(on, 128, |o, c, l| cm_gcm_encrypt(on, SEED, K16.as_ptr(), 16, MSG.as_ptr(), MSG.len(), o, c, l));
            push("gcm_dec", cm_gcm_decrypt(e, SEED, K16.as_ptr(), 16, apkg.as_ptr(), apkg.len(), pt.as_mut_ptr(), 64, &mut n));
        }
        v
    };

    let on_ready = run(on);
    let broken: Vec<_> = on_ready.iter().filter(|(_, st, _)| *st != CM_OK).collect();
    assert!(broken.is_empty(), "준비된 엔진에서 실패: {broken:?} ({})", last_error(on));
    assert_eq!(on_ready.len(), 27);

    let on_off = run(off);
    for (name, st, wiped) in &on_off {
        assert_eq!(*st, CM_ERR_SERVICE, "{name}: 자가시험 전에 제공됨");
        assert!(wiped, "{name}: 거부 시 출력이 지워지지 않음");
    }
    assert_eq!(state(off), CM_STATE_POWER_OFF, "거부는 상태를 바꾸지 않는다");
    // 마지막 호출(gcm_dec)의 코드 = Rust 게이트 문구.
    assert_eq!(last_error(off), GATE);
    unsafe { cm_engine_free(off) };
}

// =============================================================================
// 블록암호 모드 — Rust API 와 바이트 동일 + 왕복
// =============================================================================

#[test]
fn cipher_matches_the_rust_api_and_round_trips_for_every_family_and_mode() {
    let e = shared();
    let r = rust_engine();
    let aligned = [0x44u8; 32];

    // (alg, 키 목록, 블록, iv)
    let fams: [(i32, Vec<&[u8]>, usize, &[u8]); 5] = [
        (AES, vec![&K16, &K24, &K32], 16, &IV16),
        (ARIA, vec![&K16, &K24, &K32], 16, &IV16),
        (LEA, vec![&K16, &K24, &K32], 16, &IV16),
        (SEED, vec![&K16], 16, &IV16),
        (HIGHT, vec![&K16], 8, &IV8),
    ];
    for (alg, keys, bs, iv) in fams {
        for key in keys {
            let ct = cipher(e, alg, ECB, ENC, 0, key, &[], &aligned);
            assert_ne!(ct, aligned);
            assert_eq!(cipher(e, alg, ECB, DEC, 0, key, &[], &ct), aligned, "alg {alg} ECB");

            let ct = cipher(e, alg, CBC_PKCS7, ENC, 0, key, iv, MSG);
            assert_eq!(ct.len(), (MSG.len() / bs + 1) * bs);
            assert_eq!(cipher(e, alg, CBC_PKCS7, DEC, 0, key, iv, &ct), MSG, "alg {alg} CBC-PKCS7");

            let ct = cipher(e, alg, CBC_NOPAD, ENC, 0, key, iv, &aligned);
            assert_eq!(cipher(e, alg, CBC_NOPAD, DEC, 0, key, iv, &ct), aligned, "alg {alg} CBC-nopad");

            for mode in [CTR, OFB] {
                let ct = cipher(e, alg, mode, ENC, 0, key, iv, MSG);
                assert_eq!(ct.len(), MSG.len());
                assert_ne!(ct, MSG);
                assert_eq!(cipher(e, alg, mode, DEC, 0, key, iv, &ct), MSG, "alg {alg} mode {mode}");
            }
            for seg in if bs == 16 { [8usize, 64, 128] } else { [8usize, 32, 64] } {
                let ct = cipher(e, alg, CFB, ENC, seg, key, iv, &aligned);
                assert_eq!(cipher(e, alg, CFB, DEC, seg, key, iv, &ct), aligned, "alg {alg} CFB{seg}");
            }
            let ct = cipher(e, alg, CFB1, ENC, 16, key, iv, MSG);
            assert_eq!(cipher(e, alg, CFB1, DEC, 16, key, iv, &ct)[..2], MSG[..2], "alg {alg} CFB1");
        }
    }

    // Rust API 와 바이트 동일 (가족·모드 그룹별 대표).
    assert_eq!(cipher(e, AES, ECB, ENC, 0, &K24, &[], &aligned), r.aes_ecb_encrypt(&K24, &aligned).unwrap());
    assert_eq!(cipher(e, AES, CBC_PKCS7, ENC, 0, &K32, &IV16, MSG), r.aes_cbc_encrypt_pkcs7(&K32, &IV16, MSG).unwrap());
    assert_eq!(cipher(e, AES, CFB1, ENC, 13, &K16, &IV16, MSG), r.aes_cfb1_encrypt(&K16, &IV16, MSG, 13).unwrap());
    assert_eq!(cipher(e, ARIA, CTR, ENC, 0, &K16, &IV16, MSG), r.aria_ctr_crypt(&K16, &IV16, MSG).unwrap());
    assert_eq!(cipher(e, ARIA, CBC_NOPAD, DEC, 0, &K24, &IV16, &aligned), r.aria_cbc_decrypt_nopad(&K24, &IV16, &aligned).unwrap());
    assert_eq!(cipher(e, LEA, OFB, ENC, 0, &K32, &IV16, MSG), r.lea_ofb_crypt(&K32, &IV16, MSG).unwrap());
    assert_eq!(cipher(e, LEA, CFB, DEC, 64, &K16, &IV16, &aligned), r.lea_cfb_decrypt(&K16, &IV16, &aligned, 64).unwrap());
    assert_eq!(cipher(e, SEED, CFB, ENC, 128, &K16, &IV16, &aligned), r.seed_cfb_encrypt(&K16, &IV16, &aligned, 128).unwrap());
    assert_eq!(cipher(e, SEED, ECB, DEC, 0, &K16, &[], &aligned), r.seed_ecb_decrypt(&K16, &aligned).unwrap());
    assert_eq!(cipher(e, HIGHT, CBC_PKCS7, ENC, 0, &K16, &IV8, MSG), r.hight_cbc_encrypt_pkcs7(&K16, &IV8, MSG).unwrap());
    assert_eq!(cipher(e, HIGHT, CTR, ENC, 0, &K16, &IV8, MSG), r.hight_ctr_crypt_with_counter(&K16, &IV8, MSG).unwrap());
    assert_eq!(cipher(e, HIGHT, CFB1, DEC, 9, &K16, &IV8, MSG), r.hight_cfb1_decrypt(&K16, &IV8, MSG, 9).unwrap());

    // 빈 입력 (NULL, 0) 은 허용: CTR 은 0 byte, CBC-PKCS7 은 패딩 블록 하나.
    let (st, _, n) = outcall(16, |o, c, l| unsafe { cm_cipher(e, AES, CTR, ENC, 0, K16.as_ptr(), 16, IV16.as_ptr(), 16, null(), 0, o, c, l) });
    assert_eq!((st, n), (CM_OK, 0));
    let (st, buf, n) = outcall(16, |o, c, l| unsafe { cm_cipher(e, AES, CBC_PKCS7, ENC, 0, K16.as_ptr(), 16, IV16.as_ptr(), 16, null(), 0, o, c, l) });
    assert_eq!((st, n), (CM_OK, 16));
    assert_eq!(buf, r.aes_cbc_encrypt_pkcs7(&K16, &IV16, &[]).unwrap());
}

#[test]
fn cipher_rejects_bad_ids_lengths_and_module_errors_keep_their_codes() {
    let e = shared();
    let call = |alg: i32, mode: i32, dir: i32, param: usize, key: &[u8], iv: &[u8], data: &[u8]| -> (i32, Vec<u8>, usize) {
        outcall(64, |o, c, n| unsafe {
            cm_cipher(e, alg, mode, dir, param, key.as_ptr(), key.len(), iv.as_ptr(), iv.len(), data.as_ptr(), data.len(), o, c, n)
        })
    };
    let wiped = |r: &(i32, Vec<u8>, usize)| r.2 == 0 && r.1.iter().all(|&b| b == 0);
    let blk = [0u8; 16];

    for (what, r) in [
        ("alg 0", call(0, ECB, ENC, 0, &K16, &[], &blk)),
        ("alg 6", call(6, ECB, ENC, 0, &K16, &[], &blk)),
        ("mode 0", call(AES, 0, ENC, 0, &K16, &[], &blk)),
        ("mode 8", call(AES, 8, ENC, 0, &K16, &IV16, &blk)),
        ("direction 2", call(AES, ECB, 2, 0, &K16, &[], &blk)),
        ("direction -1", call(AES, CBC_NOPAD, -1, 0, &K16, &IV16, &blk)),
        ("ECB 에 IV", call(AES, ECB, ENC, 0, &K16, &IV16, &blk)),
        ("CBC IV 8", call(AES, CBC_NOPAD, ENC, 0, &K16, &IV8, &blk)),
        ("CBC IV 없음", call(AES, CBC_NOPAD, ENC, 0, &K16, &[], &blk)),
        ("HIGHT IV 16", call(HIGHT, CTR, ENC, 0, &K16, &IV16, &blk)),
        ("SEED 키 24", call(SEED, ECB, ENC, 0, &K24, &[], &blk)),
        ("HIGHT 키 32", call(HIGHT, ECB, ENC, 0, &K32, &[], &blk)),
        ("CTR 에 mode_param", call(AES, CTR, ENC, 8, &K16, &IV16, &blk)),
    ] {
        assert_eq!(r.0, CM_ERR_INVALID_ARGUMENT, "{what}");
        assert!(wiped(&r), "{what}: 출력 소거");
    }
    assert_eq!(last_error(e), "CM_ERR_INVALID_ARGUMENT");

    // 모듈이 판정하는 오류는 Rust 호출자가 보는 코드 그대로.
    let r = rust_engine();
    // 호출 직후의 기록을 함께 잡는다 (배열 원소는 순서대로 평가된다).
    let call = |alg: i32, mode: i32, dir: i32, param: usize, key: &[u8], iv: &[u8], data: &[u8]| {
        let res = call(alg, mode, dir, param, key, iv, data);
        (res, last_error(e))
    };
    for ((res, recorded), want) in [
        (call(AES, ECB, ENC, 0, &[0u8; 17], &[], &blk), r.aes_ecb_encrypt(&[0u8; 17], &blk)),
        (call(ARIA, CTR, ENC, 0, &[], &IV16, &blk), r.aria_ctr_crypt(&[], &IV16, &blk)),
        (call(AES, ECB, ENC, 0, &K16, &[], &blk[..15]), r.aes_ecb_encrypt(&K16, &blk[..15])),
        (call(LEA, CBC_NOPAD, DEC, 0, &K16, &IV16, &blk[..7]), r.lea_cbc_decrypt_nopad(&K16, &IV16, &blk[..7])),
        (call(AES, CFB, ENC, 7, &K16, &IV16, &blk), r.aes_cfb_encrypt(&K16, &IV16, &blk, 7)),
        (call(AES, CFB1, ENC, 129, &K16, &IV16, &blk), r.aes_cfb1_encrypt(&K16, &IV16, &blk, 129)),
        // 패딩 오류: 평문 없이 거부.
        (call(AES, CBC_PKCS7, DEC, 0, &K16, &IV16, &blk), r.aes_cbc_decrypt_pkcs7(&K16, &IV16, &blk)),
        (call(HIGHT, CBC_PKCS7, DEC, 0, &K16, &IV8, &blk), r.hight_cbc_decrypt_pkcs7(&K16, &IV8, &blk)),
    ] {
        let code = want.expect_err("Rust API 도 거부해야 한다");
        assert_eq!(res.0, CM_ERR_SERVICE, "{code}");
        assert!(wiped(&res), "{code}: 출력 소거");
        assert_eq!(recorded, code);
    }
    assert_eq!(state(e), CM_STATE_IDLE, "호출자 오류는 모듈을 잠그지 않는다");
}

// =============================================================================
// AEAD / HIGHT-CTR
// =============================================================================

#[test]
fn aes_gcm_round_trip_tamper_and_cross_check_with_rust() {
    let e = shared();
    let mut key = null_mut();
    assert_eq!(unsafe { cm_aes256_key_import(e, K32.as_ptr(), 32, &mut key) }, CM_OK);
    assert!(!key.is_null());

    for len in [0usize, 1, 16, 33, 1000] {
        let pt: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        let pkg = ok_out(e, len + 28, |o, c, n| unsafe { cm_aes256_gcm_encrypt(e, key, pt.as_ptr(), len, o, c, n) });
        assert_eq!(pkg.len(), len + 28);
        let back = ok_out(e, len, |o, c, n| unsafe { cm_aes256_gcm_decrypt(e, key, pkg.as_ptr(), pkg.len(), o, c, n) });
        assert_eq!(back, pt);
        // 같은 키 바이트를 반입한 Rust 엔진이 연다 / Rust 가 봉인한 것을 C ABI 가 연다.
        let rk = rust_engine().aes256_import_key(&K32).unwrap();
        assert_eq!(rust_engine().decrypt_aes_gcm(&rk, &pkg).unwrap(), pt);
        let rpkg = rust_engine().encrypt_aes_gcm(&rk, &pt).unwrap();
        let back = ok_out(e, len, |o, c, n| unsafe { cm_aes256_gcm_decrypt(e, key, rpkg.as_ptr(), rpkg.len(), o, c, n) });
        assert_eq!(back, pt);
    }

    // 변조 (nonce / 암호문 / 태그), 다른 키, 짧은 패키지 → 평문 없음.
    let pkg = ok_out(e, MSG.len() + 28, |o, c, n| unsafe { cm_aes256_gcm_encrypt(e, key, MSG.as_ptr(), MSG.len(), o, c, n) });
    for i in [0, 12, pkg.len() - 1] {
        let mut bad = pkg.clone();
        bad[i] ^= 1;
        let (st, buf, n) = outcall(MSG.len(), |o, c, l| unsafe { cm_aes256_gcm_decrypt(e, key, bad.as_ptr(), bad.len(), o, c, l) });
        assert_eq!((st, n), (CM_ERR_SERVICE, 0), "byte {i}");
        assert!(buf.iter().all(|&b| b == 0), "인증 실패 시 평문 없음");
        assert_eq!(last_error(e), "AES_GCM_DECRYPT_FAIL");
    }
    let mut other = null_mut();
    assert_eq!(unsafe { cm_aes256_key_import(e, [0x14u8; 32].as_ptr(), 32, &mut other) }, CM_OK);
    let (st, _, _) = outcall(MSG.len(), |o, c, l| unsafe { cm_aes256_gcm_decrypt(e, other, pkg.as_ptr(), pkg.len(), o, c, l) });
    assert_eq!(st, CM_ERR_SERVICE);
    let (st, _, _) = outcall(8, |o, c, l| unsafe { cm_aes256_gcm_decrypt(e, key, pkg.as_ptr(), 27, o, c, l) });
    assert_eq!(st, CM_ERR_SERVICE);
    assert_eq!(last_error(e), "AES_GCM_PKG_TOO_SHORT");

    // 키 길이는 32 byte 만.
    let mut h = 1usize as *mut CmAesKey;
    assert_eq!(unsafe { cm_aes256_key_import(e, K16.as_ptr(), 16, &mut h) }, CM_ERR_INVALID_ARGUMENT);
    assert!(h.is_null(), "실패 시 출력 핸들은 NULL");

    assert_eq!(unsafe { cm_aes256_key_free(other) }, CM_OK);
    assert_eq!(unsafe { cm_aes256_key_free(key) }, CM_OK);
    let (st, _, _) = outcall(64, |o, c, l| unsafe { cm_aes256_gcm_encrypt(e, key, MSG.as_ptr(), MSG.len(), o, c, l) });
    assert_eq!(st, CM_ERR_INVALID_HANDLE, "해제된 키");
    assert_eq!(state(e), CM_STATE_IDLE);
}

#[test]
fn aria_and_seed_gcm_round_trip_tamper_and_cross_check_with_rust() {
    let e = shared();
    let r = rust_engine();
    let cases: [(i32, &[u8], &str); 4] = [
        (ARIA, &K16, "ARIA_GCM_DECRYPT_FAIL"),
        (ARIA, &K24, "ARIA_GCM_DECRYPT_FAIL"),
        (ARIA, &K32, "ARIA_GCM_DECRYPT_FAIL"),
        (SEED, &K16, "SEED_GCM_DECRYPT_FAIL"),
    ];
    for (alg, key, auth_fail) in cases {
        let enc = |pt: &[u8]| ok_out(e, pt.len() + 28, |o, c, n| unsafe { cm_gcm_encrypt(e, alg, key.as_ptr(), key.len(), pt.as_ptr(), pt.len(), o, c, n) });
        let dec = |pkg: &[u8]| outcall(pkg.len(), |o, c, n| unsafe { cm_gcm_decrypt(e, alg, key.as_ptr(), key.len(), pkg.as_ptr(), pkg.len(), o, c, n) });
        for len in [0usize, 15, 17, 500] {
            let pt = vec![0x5Au8; len];
            let pkg = enc(&pt);
            assert_eq!(pkg.len(), len + 28);
            let (st, buf, n) = dec(&pkg);
            assert_eq!((st, n), (CM_OK, len));
            assert_eq!(&buf[..n], &pt[..]);
        }
        // Rust API 가 연다.
        let pkg = enc(MSG);
        let opened = match (alg, key.len()) {
            (ARIA, 16) => r.decrypt_aria_gcm_128(key.try_into().unwrap(), &pkg),
            (ARIA, 24) => r.decrypt_aria_gcm_192(key.try_into().unwrap(), &pkg),
            (ARIA, 32) => r.decrypt_aria_gcm_256(key.try_into().unwrap(), &pkg),
            _ => r.decrypt_seed_gcm_128(key.try_into().unwrap(), &pkg),
        };
        assert_eq!(opened.as_deref(), Ok(MSG));
        // 변조.
        for i in [0, 13, pkg.len() - 1] {
            let mut bad = pkg.clone();
            bad[i] ^= 0x80;
            let (st, buf, n) = dec(&bad);
            assert_eq!((st, n), (CM_ERR_SERVICE, 0));
            assert!(buf.iter().all(|&b| b == 0));
            assert_eq!(last_error(e), auth_fail);
        }
        let (st, _, _) = dec(&pkg[..20]);
        assert_eq!(st, CM_ERR_SERVICE);
        assert!(last_error(e).ends_with("_GCM_PKG_TOO_SHORT"));
    }
    // 지원하지 않는 조합.
    for (alg, klen) in [(AES, 32usize), (LEA, 16), (HIGHT, 16), (SEED, 32), (ARIA, 20), (0, 16)] {
        let (st, _, _) = outcall(64, |o, c, n| unsafe { cm_gcm_encrypt(e, alg, K32.as_ptr(), klen, MSG.as_ptr(), MSG.len(), o, c, n) });
        assert_eq!(st, CM_ERR_INVALID_ARGUMENT, "alg {alg} key {klen}");
        let (st, _, _) = outcall(64, |o, c, n| unsafe { cm_gcm_decrypt(e, alg, K32.as_ptr(), klen, [0u8; 40].as_ptr(), 40, o, c, n) });
        assert_eq!(st, CM_ERR_INVALID_ARGUMENT, "alg {alg} key {klen}");
    }
}

#[test]
fn hight_ctr_package_decrypts_through_cm_cipher() {
    let e = shared();
    let pkg = ok_out(e, MSG.len() + 8, |o, c, n| unsafe { cm_hight_ctr_encrypt(e, K16.as_ptr(), 16, MSG.as_ptr(), MSG.len(), o, c, n) });
    assert_eq!(pkg.len(), MSG.len() + 8);
    assert_eq!(cipher(e, HIGHT, CTR, DEC, 0, &K16, &pkg[..8], &pkg[8..]), MSG);
    let (st, _, _) = outcall(64, |o, c, n| unsafe { cm_hight_ctr_encrypt(e, K32.as_ptr(), 32, MSG.as_ptr(), MSG.len(), o, c, n) });
    assert_eq!(st, CM_ERR_INVALID_ARGUMENT);
}

// =============================================================================
// KDF / ECDSA
// =============================================================================

#[test]
fn kdf_matches_the_rust_api_and_reports_its_error_codes() {
    let e = shared();
    let r = rust_engine();
    for len in [1usize, 32, 80, 8192] {
        let mut out = vec![FILL; len + 4];
        let st = unsafe { cm_kdf_derive(e, K32.as_ptr(), 32, b"label".as_ptr(), 5, b"context".as_ptr(), 7, out.as_mut_ptr(), len) };
        assert_eq!(st, CM_OK);
        let mut want = vec![0u8; len];
        r.derive_kdf_key(&K32, b"label", b"context", &mut want).unwrap();
        assert_eq!(&out[..len], &want[..]);
        assert_eq!(&out[len..], &[FILL; 4], "out_len 뒤를 쓰지 않는다");
    }
    // 빈 Label/Context (NULL, 0) 는 KBKDF 서비스에서 허용.
    let mut out = [0u8; 32];
    assert_eq!(unsafe { cm_kdf_derive(e, K32.as_ptr(), 32, null(), 0, null(), 0, out.as_mut_ptr(), 32) }, CM_OK);
    let mut want = [0u8; 32];
    r.derive_kdf_key(&K32, b"", b"", &mut want).unwrap();
    assert_eq!(out, want);

    // 입력 키 하한 = 16 byte (헤더의 CM_KDF_MIN_KEY_LEN = kbkdf 의 KBKDF_MIN_KEY_BYTES).
    for (ki_len, st) in [(14usize, CM_ERR_SERVICE), (15, CM_ERR_SERVICE), (16, CM_OK), (17, CM_OK)] {
        let mut out = [0u8; 32];
        assert_eq!(unsafe { cm_kdf_derive(e, K32.as_ptr(), ki_len, b"l".as_ptr(), 1, b"c".as_ptr(), 1, out.as_mut_ptr(), 32) }, st, "ki {ki_len}");
        if st != CM_OK {
            assert_eq!(last_error(e), "KBKDF_KEY_TOO_SHORT");
        }
    }
    // Label 의 0x00 은 거부 (헤더에 적힌 제약).
    let mut out = [0u8; 32];
    assert_eq!(unsafe { cm_kdf_derive(e, K32.as_ptr(), 32, b"a\0b".as_ptr(), 3, b"c".as_ptr(), 1, out.as_mut_ptr(), 32) }, CM_ERR_SERVICE);
    assert_eq!(last_error(e), "KBKDF_LABEL_CONTAINS_NUL");

    for (ki_len, out_len, want) in [
        (13usize, 32usize, r.derive_kdf_key(&K32[..13], b"l", b"c", &mut [0u8; 32])),
        (32, 0, r.derive_kdf_key(&K32, b"l", b"c", &mut [])),
        (32, 8193, r.derive_kdf_key(&K32, b"l", b"c", &mut vec![0u8; 8193])),
    ] {
        let mut out = vec![FILL; 8193];
        let st = unsafe { cm_kdf_derive(e, K32.as_ptr(), ki_len, b"l".as_ptr(), 1, b"c".as_ptr(), 1, out.as_mut_ptr(), out_len) };
        assert_eq!(st, CM_ERR_SERVICE);
        assert_eq!(Err(last_error(e).as_str()), want);
        assert!(out[..out_len].iter().all(|&b| b == 0), "실패 시 출력 소거");
    }
}

#[test]
fn ecdsa_sign_matches_rust_and_verify_distinguishes_invalid_from_malformed() {
    let e = shared();
    let d = [0x42u8; 32];
    let mut sig = [0u8; 64];
    let mut pubk = [0u8; 64];
    let (mut sl, mut pl) = (0usize, 0usize);
    let st = unsafe { cm_ecdsa_p256_sign(e, d.as_ptr(), 32, MSG.as_ptr(), MSG.len(), sig.as_mut_ptr(), 64, &mut sl, pubk.as_mut_ptr(), 64, &mut pl) };
    assert_eq!((st, sl, pl), (CM_OK, 64, 64));

    let (rsig, rpk) = rust_engine().ecdsa_p256_sign(&d, MSG).unwrap();
    assert_eq!(&sig[..32], &rsig.r_be());
    assert_eq!(&sig[32..], &rsig.s_be());
    let (qx, qy) = rpk.to_affine_be();
    assert_eq!((&pubk[..32], &pubk[32..]), (&qx[..], &qy[..]));

    let verify = |pubk: &[u8], msg: &[u8], sig: &[u8]| -> (i32, i32) {
        let mut valid = 77;
        let st = unsafe { cm_ecdsa_p256_verify(e, pubk.as_ptr(), pubk.len(), msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len(), &mut valid) };
        (st, valid)
    };
    assert_eq!(verify(&pubk, MSG, &sig), (CM_OK, 1));
    assert_eq!(verify(&pubk, b"tampered", &sig), (CM_OK, 0));
    assert_eq!(verify(&pubk, &[], &sig), (CM_OK, 0), "빈 메시지");
    let mut bad = sig;
    bad[40] ^= 1;
    assert_eq!(verify(&pubk, MSG, &bad), (CM_OK, 0));

    // 형식 오류: 곡선 밖 공개키, r = 0, 잘못된 길이.
    assert_eq!(verify(&[1u8; 64], MSG, &sig), (CM_ERR_SERVICE, 0));
    let mut zero_r = sig;
    zero_r[..32].fill(0);
    assert_eq!(verify(&pubk, MSG, &zero_r), (CM_ERR_SERVICE, 0));
    assert_eq!(last_error(e), "r == 0");
    assert_eq!(verify(&pubk[..63], MSG, &sig), (CM_ERR_INVALID_ARGUMENT, 0));
    assert_eq!(verify(&pubk, MSG, &sig[..63]), (CM_ERR_INVALID_ARGUMENT, 0));

    // d = 0 / d 길이 오류 → 서명·공개키 출력 없음.
    let mut sig2 = [FILL; 64];
    let mut pub2 = [FILL; 64];
    let st = unsafe { cm_ecdsa_p256_sign(e, [0u8; 32].as_ptr(), 32, MSG.as_ptr(), MSG.len(), sig2.as_mut_ptr(), 64, &mut sl, pub2.as_mut_ptr(), 64, &mut pl) };
    assert_eq!((st, sl, pl), (CM_ERR_SERVICE, 0, 0));
    assert_eq!((sig2, pub2), ([0u8; 64], [0u8; 64]));
    let st = unsafe { cm_ecdsa_p256_sign(e, d.as_ptr(), 31, MSG.as_ptr(), MSG.len(), sig2.as_mut_ptr(), 64, &mut sl, pub2.as_mut_ptr(), 64, &mut pl) };
    assert_eq!(st, CM_ERR_INVALID_ARGUMENT);
}

// =============================================================================
// ECDH / FFDH / 하이브리드
// =============================================================================

#[test]
fn ecdh_p256_and_p224_agree_import_and_validate() {
    let e = shared();
    unsafe {
        // P-256
        let (mut a, mut b) = (null_mut(), null_mut());
        let pa = ok_out(e, 64, |o, c, n| cm_ecdh_p256_keygen(e, &mut a, o, c, n));
        let pb = ok_out(e, 64, |o, c, n| cm_ecdh_p256_keygen(e, &mut b, o, c, n));
        assert_eq!((pa.len(), pb.len()), (64, 64));
        assert_ne!(pa, pb);
        assert_eq!(cm_ecdh_p256_validate_public_key(e, pa.as_ptr(), 64), CM_OK);
        let (mut zab, mut zba) = (null_mut(), null_mut());
        assert_eq!(cm_ecdh_p256_agree(e, a, pb.as_ptr(), 64, &mut zab), CM_OK);
        assert_eq!(cm_ecdh_p256_agree(e, b, pa.as_ptr(), 64, &mut zba), CM_OK);
        assert_ne!(zab, zba, "서로 다른 객체");
        assert_eq!(derive(e, zab), derive(e, zba), "양 당사자가 같은 키");
        assert_ne!(derive(e, zab), [0u8; 32]);

        // Rust 측 키와 상호운용: C 가 만든 공개키로 Rust 가 합의 → 같은 유도 키.
        let r = rust_engine();
        let (rsk, rpk) = r.ecdh_p256_keygen().unwrap();
        let mut peer = [0u8; 64];
        peer[..32].copy_from_slice(&rpk.x_be());
        peer[32..].copy_from_slice(&rpk.y_be());
        let mut z = null_mut();
        assert_eq!(cm_ecdh_p256_agree(e, a, peer.as_ptr(), 64, &mut z), CM_OK);
        let rz = r
            .ecdh_p256_agree(&rsk, &crypto_module::EcdhP256PublicKey::from_be_coords(pa[..32].try_into().unwrap(), pa[32..].try_into().unwrap()).unwrap())
            .unwrap();
        let mut want = [0u8; 32];
        r.derive_key_from_shared_secret(&rz, b"label", b"ctx", &mut want).unwrap();
        assert_eq!(derive(e, z), want);

        // 곡선 밖 / 0 / 길이 오류 공개키.
        let mut h = 1usize as *mut CmSharedSecret;
        assert_eq!(cm_ecdh_p256_agree(e, a, [1u8; 64].as_ptr(), 64, &mut h), CM_ERR_SERVICE);
        assert!(h.is_null());
        assert_eq!(cm_ecdh_p256_validate_public_key(e, [0u8; 64].as_ptr(), 64), CM_ERR_SERVICE);
        assert_eq!(cm_ecdh_p256_validate_public_key(e, pa.as_ptr(), 56), CM_ERR_INVALID_ARGUMENT);
        assert_eq!(cm_ecdh_p256_agree(e, a, pb.as_ptr(), 63, &mut h), CM_ERR_INVALID_ARGUMENT);

        // 반입: 범위 검증, 반입한 키로 합의.
        let mut imp = null_mut();
        assert_eq!(cm_ecdh_p256_key_import(e, [7u8; 32].as_ptr(), 32, &mut imp), CM_OK);
        let mut zi = null_mut();
        assert_eq!(cm_ecdh_p256_agree(e, imp, pa.as_ptr(), 64, &mut zi), CM_OK);
        let mut bad = 1usize as *mut CmEcdhP256Key;
        assert_eq!(cm_ecdh_p256_key_import(e, [0u8; 32].as_ptr(), 32, &mut bad), CM_ERR_SERVICE);
        assert!(bad.is_null());
        assert_eq!(cm_ecdh_p256_key_import(e, [0xFFu8; 32].as_ptr(), 32, &mut bad), CM_ERR_SERVICE);
        assert_eq!(cm_ecdh_p256_key_import(e, [7u8; 32].as_ptr(), 28, &mut bad), CM_ERR_INVALID_ARGUMENT);

        for z in [zab, zba, z, zi] {
            assert_eq!(cm_shared_secret_free(z), CM_OK);
        }
        for k in [a, b, imp] {
            assert_eq!(cm_ecdh_p256_key_free(k), CM_OK);
        }

        // P-224
        let (mut a, mut b) = (null_mut(), null_mut());
        let pa = ok_out(e, 56, |o, c, n| cm_ecdh_p224_keygen(e, &mut a, o, c, n));
        let pb = ok_out(e, 56, |o, c, n| cm_ecdh_p224_keygen(e, &mut b, o, c, n));
        assert_eq!(pa.len(), 56);
        assert_eq!(cm_ecdh_p224_validate_public_key(e, pb.as_ptr(), 56), CM_OK);
        assert_eq!(cm_ecdh_p224_validate_public_key(e, [1u8; 56].as_ptr(), 56), CM_ERR_SERVICE);
        let (mut zab, mut zba) = (null_mut(), null_mut());
        assert_eq!(cm_ecdh_p224_agree(e, a, pb.as_ptr(), 56, &mut zab), CM_OK);
        assert_eq!(cm_ecdh_p224_agree(e, b, pa.as_ptr(), 56, &mut zba), CM_OK);
        assert_eq!(derive(e, zab), derive(e, zba));
        let mut imp = null_mut();
        assert_eq!(cm_ecdh_p224_key_import(e, [7u8; 28].as_ptr(), 28, &mut imp), CM_OK);
        assert_eq!(cm_ecdh_p224_key_import(e, [0u8; 28].as_ptr(), 28, &mut bad.cast()), CM_ERR_SERVICE);
        assert_eq!(cm_ecdh_p224_key_import(e, [7u8; 32].as_ptr(), 32, &mut bad.cast()), CM_ERR_INVALID_ARGUMENT);
        cm_shared_secret_free(zab);
        cm_shared_secret_free(zba);
        for k in [a, b, imp] {
            assert_eq!(cm_ecdh_p224_key_free(k), CM_OK);
        }
    }
}

#[test]
fn shared_secret_derivation_is_domain_separated_and_rejects_empty_label_or_context() {
    let e = shared();
    unsafe {
        let mut a = null_mut();
        let pa = ok_out(e, 64, |o, c, n| cm_ecdh_p256_keygen(e, &mut a, o, c, n));
        let mut z = null_mut();
        assert_eq!(cm_ecdh_p256_agree(e, a, pa.as_ptr(), 64, &mut z), CM_OK);
        let d = |label: &[u8], ctx: &[u8], len: usize| -> (i32, Vec<u8>) {
            let mut out = vec![FILL; len];
            let st = cm_shared_secret_derive(e, z, label.as_ptr(), label.len(), ctx.as_ptr(), ctx.len(), out.as_mut_ptr(), len);
            (st, out)
        };
        let base = d(b"l", b"c", 32);
        assert_eq!(base.0, CM_OK);
        assert_eq!(d(b"l", b"c", 32), base, "결정적 / Z 는 소비되지 않는다");
        assert_ne!(d(b"l2", b"c", 32).1, base.1);
        assert_ne!(d(b"l", b"c2", 32).1, base.1);
        for (label, ctx, len, code) in [
            (&b""[..], &b"c"[..], 32usize, "SHARED_SECRET_KDF_EMPTY_LABEL"),
            (b"l", b"", 32, "SHARED_SECRET_KDF_EMPTY_CONTEXT"),
            (b"a\0b", b"c", 32, "KBKDF_LABEL_CONTAINS_NUL"),
            (b"l", b"c", 0, "KBKDF_EMPTY_OUTPUT"),
            (b"l", b"c", 8193, "KBKDF_OUTPUT_TOO_LARGE"),
        ] {
            let (st, out) = d(label, ctx, len);
            assert_eq!(st, CM_ERR_SERVICE, "{code}");
            assert_eq!(last_error(e), code);
            assert!(out.iter().all(|&b| b == 0));
        }
        cm_shared_secret_free(z);
        cm_ecdh_p256_key_free(a);
    }
}

#[test]
fn ffdh_keygen_import_validate_agree() {
    let e = shared();
    let g = dh_group();
    unsafe {
        let (mut a, mut b) = (null_mut(), null_mut());
        let pa = ok_out(e, 256, |o, c, n| cm_dh_keygen(e, g, &mut a, o, c, n));
        let pb = ok_out(e, 300, |o, c, n| cm_dh_keygen(e, g, &mut b, o, c, n));
        assert_eq!((pa.len(), pb.len()), (256, 256));
        assert_eq!(cm_dh_validate_public_key(e, g, pa.as_ptr(), 256), CM_OK);
        let (mut zab, mut zba) = (null_mut(), null_mut());
        assert_eq!(cm_dh_agree(e, g, a, pb.as_ptr(), 256, &mut zab), CM_OK);
        assert_eq!(cm_dh_agree(e, g, b, pa.as_ptr(), 256, &mut zba), CM_OK);
        assert_eq!(derive(e, zab), derive(e, zba));

        // y = 1 은 범위 밖, 길이 오류는 Rust 와 같은 코드.
        let mut one = vec![0u8; 256];
        one[255] = 1;
        assert_eq!(cm_dh_validate_public_key(e, g, one.as_ptr(), 256), CM_ERR_SERVICE);
        let mut h = 1usize as *mut CmSharedSecret;
        assert_eq!(cm_dh_agree(e, g, a, one.as_ptr(), 256, &mut h), CM_ERR_SERVICE);
        assert!(h.is_null());
        assert_eq!(cm_dh_validate_public_key(e, g, one.as_ptr(), 255), CM_ERR_SERVICE);
        assert_eq!(last_error(e), "DH_PUB_LEN_NOT_PBITS");

        // 반입: x ∈ [1, q-1], 길이 = q.
        let mut x = vec![0u8; 28];
        x[27] = 5;
        let mut imp = null_mut();
        assert_eq!(cm_dh_key_import(e, g, x.as_ptr(), 28, &mut imp), CM_OK);
        let mut zi = null_mut();
        assert_eq!(cm_dh_agree(e, g, imp, pa.as_ptr(), 256, &mut zi), CM_OK);
        let mut bad = 1usize as *mut CmDhKey;
        assert_eq!(cm_dh_key_import(e, g, [0u8; 28].as_ptr(), 28, &mut bad), CM_ERR_SERVICE);
        assert!(bad.is_null());
        assert_eq!(cm_dh_key_import(e, g, [0xFFu8; 28].as_ptr(), 28, &mut bad), CM_ERR_SERVICE);
        assert_eq!(cm_dh_key_import(e, g, null(), 0, &mut bad), CM_ERR_SERVICE);

        // 잘못된 그룹 (g = p) 은 거부, 핸들 없음.
        let (p, q, _) = pqg();
        let mut gp = 1usize as *mut CmDhParams;
        assert_eq!(cm_dh_params_new(e, p.as_ptr(), p.len(), q.as_ptr(), q.len(), p.as_ptr(), p.len(), &mut gp), CM_ERR_SERVICE);
        assert!(gp.is_null());
        assert_eq!(cm_dh_params_new(e, null(), 0, null(), 0, null(), 0, &mut gp), CM_ERR_SERVICE);

        for z in [zab, zba, zi] {
            cm_shared_secret_free(z);
        }
        for k in [a, b, imp] {
            assert_eq!(cm_dh_key_free(k), CM_OK);
        }
        assert_eq!(state(e), CM_STATE_IDLE);
    }
}

#[test]
fn hybrid_kex_round_trip_and_interop_with_the_rust_api() {
    let e = shared();
    unsafe {
        let mut kp = null_mut();
        let pubk = ok_out(e, 1248, |o, c, n| cm_hybrid_kex_responder_keygen(e, &mut kp, o, c, n));
        assert_eq!(pubk.len(), 1248);

        let encap = |peer: &[u8], ctx: &[u8]| -> (i32, Vec<u8>, usize, [u8; 32], usize) {
            let mut tr = vec![FILL; 1152];
            let mut key = [FILL; 32];
            let (mut tl, mut kl) = (9usize, 9usize);
            let st = cm_hybrid_kex_initiator_encapsulate(e, peer.as_ptr(), peer.len(), ctx.as_ptr(), ctx.len(),
                tr.as_mut_ptr(), 1152, &mut tl, key.as_mut_ptr(), 32, &mut kl);
            (st, tr, tl, key, kl)
        };
        let decap = |tr: &[u8], ctx: &[u8]| -> (i32, [u8; 32], usize) {
            let mut key = [FILL; 32];
            let mut kl = 9usize;
            let st = cm_hybrid_kex_responder_decapsulate(e, kp, tr.as_ptr(), tr.len(), ctx.as_ptr(), ctx.len(), key.as_mut_ptr(), 32, &mut kl);
            (st, key, kl)
        };

        let (st, tr, tl, key_a, kl) = encap(&pubk, b"session");
        assert_eq!((st, tl, kl), (CM_OK, 1152, 32));
        let (st, key_b, kl) = decap(&tr, b"session");
        assert_eq!((st, kl), (CM_OK, 32));
        assert_eq!(key_a, key_b);
        assert_ne!(key_a, [0u8; 32]);

        // context 불일치 → 다른 키. 빈 context → 거부 + 출력 소거.
        assert_ne!(decap(&tr, b"other").1, key_a);
        let (st, tr0, tl, k0, kl) = encap(&pubk, b"");
        assert_eq!((st, tl, kl), (CM_ERR_SERVICE, 0, 0));
        assert_eq!(last_error(e), "HYBRID_KEX_EMPTY_CONTEXT");
        assert!(tr0.iter().all(|&b| b == 0) && k0 == [0u8; 32]);
        assert_eq!(decap(&tr, b"").0, CM_ERR_SERVICE);

        // 변조된 ML-KEM 암호문 → 암묵적 거부 (다른 키), 같은 키는 절대 아님.
        let mut bad = tr.clone();
        bad[1151] ^= 1;
        let (st, k, _) = decap(&bad, b"session");
        assert!(st == CM_ERR_SERVICE || k != key_a);
        // 잘못된 길이 / 곡선 밖 좌표.
        assert_eq!(decap(&tr[..1151], b"session").0, CM_ERR_SERVICE);
        assert_eq!(last_error(e), "HYBRID_TRANSPORT_LEN");
        assert_eq!(encap(&pubk[..1247], b"session").0, CM_ERR_SERVICE);
        assert_eq!(last_error(e), "HYBRID_PUBKEY_LEN");
        let mut off_curve = pubk.clone();
        off_curve[..64].fill(1);
        assert_eq!(encap(&off_curve, b"session").0, CM_ERR_SERVICE);

        // Rust initiator ↔ C responder.
        let r = rust_engine();
        let rpub = crypto_module::HybridPublicKey::from_bytes(&pubk).unwrap();
        let (rtr, rkey) = r.hybrid_kex_initiator_encapsulate(&rpub, b"interop").unwrap();
        let (st, key, _) = decap(&rtr.to_bytes(), b"interop");
        assert_eq!(st, CM_OK);
        assert_eq!(&key, rkey.as_bytes());

        assert_eq!(cm_hybrid_keypair_free(kp), CM_OK);
        assert_eq!(decap(&tr, b"session"), (CM_ERR_INVALID_HANDLE, [0u8; 32], 0));
    }
}

// =============================================================================
// 메모리 안전 규칙 — NULL / 짧은·과대 버퍼 / 겹침 / 핸들 종류
// =============================================================================

#[test]
fn null_pointers_are_rejected_and_null_with_zero_length_is_an_empty_input() {
    let e = shared();
    let mut out = [FILL; 64];
    let mut n = 9usize;
    unsafe {
        // 엔진 핸들 NULL.
        assert_eq!(cm_power_on(null_mut()), CM_ERR_NULL_POINTER);
        assert_eq!(cm_state(null_mut(), &mut 0), CM_ERR_NULL_POINTER);
        assert_eq!(cm_state(e, null_mut()), CM_ERR_NULL_POINTER);
        assert_eq!(cm_last_error(e, null_mut(), 16, &mut n), CM_ERR_NULL_POINTER);
        assert_eq!(cm_last_error(e, out.as_mut_ptr().cast(), 16, null_mut()), CM_ERR_NULL_POINTER);

        // 입력 포인터 NULL + 길이 > 0.
        let c = |key: *const u8, iv: *const u8, data: *const u8, o: *mut u8, l: *mut usize| {
            cm_cipher(e, AES, CBC_NOPAD, ENC, 0, key, 16, iv, 16, data, 16, o, 64, l)
        };
        let blk = [0u8; 16];
        assert_eq!(c(null(), IV16.as_ptr(), blk.as_ptr(), out.as_mut_ptr(), &mut n), CM_ERR_NULL_POINTER);
        assert_eq!((n, out), (0, [0u8; 64]), "유효한 출력은 지워진다");
        assert_eq!(c(K16.as_ptr(), null(), blk.as_ptr(), out.as_mut_ptr(), &mut n), CM_ERR_NULL_POINTER);
        assert_eq!(c(K16.as_ptr(), IV16.as_ptr(), null(), out.as_mut_ptr(), &mut n), CM_ERR_NULL_POINTER);
        // 출력 포인터 NULL + 용량 > 0, out_len NULL.
        assert_eq!(c(K16.as_ptr(), IV16.as_ptr(), blk.as_ptr(), null_mut(), &mut n), CM_ERR_NULL_POINTER);
        assert_eq!(n, 0);
        assert_eq!(c(K16.as_ptr(), IV16.as_ptr(), blk.as_ptr(), out.as_mut_ptr(), null_mut()), CM_ERR_NULL_POINTER);
        assert_eq!(last_error(e), "CM_ERR_NULL_POINTER");

        // 출력 핸들 자리 NULL.
        assert_eq!(cm_aes256_key_import(e, K32.as_ptr(), 32, null_mut()), CM_ERR_NULL_POINTER);
        assert_eq!(cm_ecdh_p256_keygen(e, null_mut(), out.as_mut_ptr(), 64, &mut n), CM_ERR_NULL_POINTER);
        assert_eq!(cm_dh_params_new(e, K16.as_ptr(), 16, K16.as_ptr(), 16, K16.as_ptr(), 16, null_mut()), CM_ERR_NULL_POINTER);
        assert_eq!(cm_ecdsa_p256_verify(e, out.as_ptr(), 64, MSG.as_ptr(), 4, out.as_ptr(), 64, null_mut()), CM_ERR_NULL_POINTER);
        // 핸들 인자 NULL.
        assert_eq!(cm_aes256_gcm_encrypt(e, null_mut(), MSG.as_ptr(), 4, out.as_mut_ptr(), 64, &mut n), CM_ERR_NULL_POINTER);
        assert_eq!(cm_kdf_derive(e, null(), 32, null(), 0, null(), 0, out.as_mut_ptr(), 32), CM_ERR_NULL_POINTER);
        assert_eq!(cm_kdf_derive(e, K32.as_ptr(), 32, null(), 1, null(), 0, out.as_mut_ptr(), 32), CM_ERR_NULL_POINTER);
        assert_eq!(cm_kdf_derive(e, K32.as_ptr(), 32, null(), 0, null(), 0, null_mut(), 32), CM_ERR_NULL_POINTER);

        // NULL + 길이 0 은 빈 입력 (ECDSA 빈 메시지 서명).
        let mut sig = [0u8; 64];
        let mut pubk = [0u8; 64];
        let (mut a, mut b) = (0usize, 0usize);
        assert_eq!(
            cm_ecdsa_p256_sign(e, [0x42u8; 32].as_ptr(), 32, null(), 0, sig.as_mut_ptr(), 64, &mut a, pubk.as_mut_ptr(), 64, &mut b),
            CM_OK
        );
        let (rsig, _) = rust_engine().ecdsa_p256_sign(&[0x42; 32], &[]).unwrap();
        assert_eq!(&sig[..32], &rsig.r_be());
    }
    assert_eq!(state(e), CM_STATE_IDLE);
}

#[test]
fn short_buffers_report_the_needed_size_and_oversized_lengths_are_rejected() {
    let e = shared();
    unsafe {
        // 크기 질의 (NULL, 0) → 필요한 용량, 아무것도 계산하지 않음.
        let mut n = 0usize;
        let q = |mode: i32, dir: i32, len: usize, n: &mut usize| {
            cm_cipher(e, AES, mode, dir, 0, K16.as_ptr(), 16, IV16.as_ptr(), 16, [0u8; 64].as_ptr(), len, null_mut(), 0, n)
        };
        assert_eq!((q(CBC_PKCS7, ENC, 30, &mut n), n), (CM_ERR_BUFFER_TOO_SMALL, 32));
        assert_eq!((q(CBC_PKCS7, ENC, 32, &mut n), n), (CM_ERR_BUFFER_TOO_SMALL, 48));
        assert_eq!((q(CBC_PKCS7, DEC, 32, &mut n), n), (CM_ERR_BUFFER_TOO_SMALL, 32));
        assert_eq!((q(CTR, ENC, 30, &mut n), n), (CM_ERR_BUFFER_TOO_SMALL, 30));
        assert_eq!(last_error(e), "CM_ERR_BUFFER_TOO_SMALL");

        // 1 byte 모자란 버퍼: 지워지고 필요한 크기 보고. 딱 맞는 버퍼: 성공.
        let (st, buf, n) = outcall(31, |o, c, l| cm_cipher(e, AES, CBC_PKCS7, ENC, 0, K16.as_ptr(), 16, IV16.as_ptr(), 16, MSG.as_ptr(), 30, o, c, l));
        assert_eq!((st, n), (CM_ERR_BUFFER_TOO_SMALL, 32));
        assert!(buf.iter().all(|&b| b == 0));
        let (st, _, n) = outcall(32, |o, c, l| cm_cipher(e, AES, CBC_PKCS7, ENC, 0, K16.as_ptr(), 16, IV16.as_ptr(), 16, MSG.as_ptr(), 30, o, c, l));
        assert_eq!((st, n), (CM_OK, 32));

        // 고정 길이 출력들.
        let mut key = null_mut();
        assert_eq!(cm_aes256_key_import(e, K32.as_ptr(), 32, &mut key), CM_OK);
        let (st, _, n) = outcall(MSG.len() + 27, |o, c, l| cm_aes256_gcm_encrypt(e, key, MSG.as_ptr(), MSG.len(), o, c, l));
        assert_eq!((st, n), (CM_ERR_BUFFER_TOO_SMALL, MSG.len() + 28));
        let pkg = ok_out(e, 128, |o, c, l| cm_aes256_gcm_encrypt(e, key, MSG.as_ptr(), MSG.len(), o, c, l));
        let (st, _, n) = outcall(MSG.len() - 1, |o, c, l| cm_aes256_gcm_decrypt(e, key, pkg.as_ptr(), pkg.len(), o, c, l));
        assert_eq!((st, n), (CM_ERR_BUFFER_TOO_SMALL, MSG.len()));
        let (st, _, n) = outcall(7, |o, c, l| cm_hight_ctr_encrypt(e, K16.as_ptr(), 16, MSG.as_ptr(), 0, o, c, l));
        assert_eq!((st, n), (CM_ERR_BUFFER_TOO_SMALL, 8));

        let mut h = 1usize as *mut CmEcdhP256Key;
        let (st, _, n) = outcall(63, |o, c, l| cm_ecdh_p256_keygen(e, &mut h, o, c, l));
        assert_eq!((st, n), (CM_ERR_BUFFER_TOO_SMALL, 64));
        assert!(h.is_null(), "버퍼가 모자라면 키도 만들지 않는다");
        let mut h = 1usize as *mut CmEcdhP224Key;
        let (st, _, n) = outcall(55, |o, c, l| cm_ecdh_p224_keygen(e, &mut h, o, c, l));
        assert_eq!((st, n), (CM_ERR_BUFFER_TOO_SMALL, 56));
        let mut h = 1usize as *mut CmDhKey;
        let (st, _, n) = outcall(255, |o, c, l| cm_dh_keygen(e, dh_group(), &mut h, o, c, l));
        assert_eq!((st, n), (CM_ERR_BUFFER_TOO_SMALL, 256));
        assert!(h.is_null());
        let mut h = 1usize as *mut CmHybridKeyPair;
        let (st, _, n) = outcall(1247, |o, c, l| cm_hybrid_kex_responder_keygen(e, &mut h, o, c, l));
        assert_eq!((st, n), (CM_ERR_BUFFER_TOO_SMALL, 1248));
        assert!(h.is_null());

        // 서명: 두 출력 모두 필요한 크기를 보고.
        let mut sig = [FILL; 64];
        let mut pubk = [FILL; 64];
        let (mut sl, mut pl) = (0usize, 0usize);
        let st = cm_ecdsa_p256_sign(e, [0x42u8; 32].as_ptr(), 32, MSG.as_ptr(), 4, sig.as_mut_ptr(), 10, &mut sl, pubk.as_mut_ptr(), 64, &mut pl);
        assert_eq!((st, sl, pl), (CM_ERR_BUFFER_TOO_SMALL, 64, 64));
        assert_eq!(&sig[..10], &[0u8; 10]);
        assert_eq!(&sig[10..], &[FILL; 54], "용량 밖은 건드리지 않는다");
        assert_eq!(pubk, [0u8; 64]);

        // 하이브리드 캡슐화: 세션 키 버퍼가 모자라면 아무것도 내보내지 않는다.
        let mut kp = null_mut();
        let hpub = ok_out(e, 1248, |o, c, l| cm_hybrid_kex_responder_keygen(e, &mut kp, o, c, l));
        let mut tr = vec![FILL; 1152];
        let mut k = [FILL; 32];
        let (mut tl, mut kl) = (0usize, 0usize);
        let st = cm_hybrid_kex_initiator_encapsulate(e, hpub.as_ptr(), 1248, b"c".as_ptr(), 1, tr.as_mut_ptr(), 1152, &mut tl, k.as_mut_ptr(), 31, &mut kl);
        assert_eq!((st, tl, kl), (CM_ERR_BUFFER_TOO_SMALL, 1152, 32));
        assert!(tr.iter().all(|&b| b == 0));

        // cm_last_error: 모자란 버퍼.
        let mut small = [FILL; 4];
        let mut n = 0usize;
        assert_eq!(cm_last_error(e, small.as_mut_ptr().cast(), 4, &mut n), CM_ERR_BUFFER_TOO_SMALL);
        assert_eq!(n, "CM_ERR_BUFFER_TOO_SMALL".len() + 1, "NUL 포함 필요 용량");
        assert_eq!(small, [0u8; 4]);
        assert_eq!(last_error(e), "CM_ERR_BUFFER_TOO_SMALL", "cm_last_error 는 기록을 바꾸지 않는다");

        // 과대 길이 (> isize::MAX): 슬라이스를 만들지 않고 거부. 포인터는 역참조되지 않는다.
        let huge = usize::MAX / 2 + 1;
        let dangling = 0x1000usize as *const u8;
        let mut out = [FILL; 32];
        let mut n = 9usize;
        assert_eq!(
            cm_cipher(e, AES, CTR, ENC, 0, K16.as_ptr(), 16, IV16.as_ptr(), 16, dangling, huge, out.as_mut_ptr(), 32, &mut n),
            CM_ERR_INVALID_ARGUMENT
        );
        assert_eq!((n, out), (0, [0u8; 32]));
        assert_eq!(
            cm_cipher(e, AES, CTR, ENC, 0, K16.as_ptr(), 16, IV16.as_ptr(), 16, K16.as_ptr(), 16, dangling as *mut u8, huge, &mut n),
            CM_ERR_INVALID_ARGUMENT
        );
        assert_eq!(cm_cipher(e, AES, CTR, ENC, 0, dangling, usize::MAX, IV16.as_ptr(), 16, K16.as_ptr(), 16, out.as_mut_ptr(), 32, &mut n), CM_ERR_INVALID_ARGUMENT);
        assert_eq!(cm_kdf_derive(e, K32.as_ptr(), 32, dangling, huge, null(), 0, out.as_mut_ptr(), 32), CM_ERR_INVALID_ARGUMENT);
        assert_eq!(cm_kdf_derive(e, K32.as_ptr(), 32, null(), 0, null(), 0, dangling as *mut u8, usize::MAX), CM_ERR_INVALID_ARGUMENT);
        // 주소 공간 끝을 넘는 범위.
        let near_end = (usize::MAX - 8) as *const u8;
        assert_eq!(cm_cipher(e, AES, CTR, ENC, 0, K16.as_ptr(), 16, IV16.as_ptr(), 16, near_end, 64, out.as_mut_ptr(), 32, &mut n), CM_ERR_INVALID_ARGUMENT);

        cm_hybrid_keypair_free(kp);
        cm_aes256_key_free(key);
    }
    assert_eq!(state(e), CM_STATE_IDLE);
}

#[test]
fn overlapping_output_regions_are_rejected() {
    let e = shared();
    unsafe {
        // 제자리 암호화 (in == out), 부분 겹침, 출력 ↔ 키 / IV 겹침.
        let mut buf = [0x55u8; 64];
        let mut n = 9usize;
        let p = buf.as_mut_ptr();
        assert_eq!(cm_cipher(e, AES, CTR, ENC, 0, K16.as_ptr(), 16, IV16.as_ptr(), 16, p, 32, p, 32, &mut n), CM_ERR_OVERLAP);
        assert_eq!(n, 0);
        assert_eq!(cm_cipher(e, AES, CTR, ENC, 0, K16.as_ptr(), 16, IV16.as_ptr(), 16, p, 32, p.add(31), 32, &mut n), CM_ERR_OVERLAP);
        assert_eq!(cm_cipher(e, AES, CTR, ENC, 0, p.add(40), 16, IV16.as_ptr(), 16, K16.as_ptr(), 16, p.add(32), 32, &mut n), CM_ERR_OVERLAP);
        assert_eq!(cm_cipher(e, AES, CTR, ENC, 0, K16.as_ptr(), 16, p, 16, K16.as_ptr(), 16, p.add(8), 32, &mut n), CM_ERR_OVERLAP);
        assert_eq!(last_error(e), "CM_ERR_OVERLAP");
        // 맞닿기만 한 영역은 허용.
        p.write_bytes(0x55, 64);
        assert_eq!(cm_cipher(e, AES, CTR, ENC, 0, K16.as_ptr(), 16, IV16.as_ptr(), 16, p, 32, p.add(32), 32, &mut n), CM_OK);
        assert_eq!(n, 32);
        assert_eq!(&buf[..32], &[0x55u8; 32], "입력은 그대로");

        // out_len 저장소가 출력 버퍼 안 / 입력 안에 있는 경우.
        let mut words = [0usize; 8];
        let wp = words.as_mut_ptr();
        assert_eq!(cm_cipher(e, AES, CTR, ENC, 0, K16.as_ptr(), 16, IV16.as_ptr(), 16, K16.as_ptr(), 16, wp.cast(), 64, wp.add(1)), CM_ERR_OVERLAP);
        assert_eq!(cm_cipher(e, AES, CTR, ENC, 0, K16.as_ptr(), 16, IV16.as_ptr(), 16, wp.cast(), 16, p, 64, wp.add(1)), CM_ERR_OVERLAP);

        // 두 출력이 겹치는 서명 / 캡슐화.
        let mut both = [0u8; 128];
        let bp = both.as_mut_ptr();
        let (mut a, mut b) = (0usize, 0usize);
        assert_eq!(cm_ecdsa_p256_sign(e, [0x42u8; 32].as_ptr(), 32, MSG.as_ptr(), 4, bp, 64, &mut a, bp.add(32), 64, &mut b), CM_ERR_OVERLAP);
        let ap: *mut usize = &mut a;
        assert_eq!(cm_ecdsa_p256_sign(e, [0x42u8; 32].as_ptr(), 32, MSG.as_ptr(), 4, bp, 64, ap, bp.add(64), 64, ap), CM_ERR_OVERLAP, "같은 out_len 두 번");
        // KDF 출력 ↔ 키 겹침, 출력 핸들 자리 ↔ 입력 겹침.
        assert_eq!(cm_kdf_derive(e, bp, 32, b"l".as_ptr(), 1, b"c".as_ptr(), 1, bp.add(16), 32), CM_ERR_OVERLAP);
        let mut slot = [null_mut::<CmAesKey>(); 8];
        assert_eq!(cm_aes256_key_import(e, slot.as_ptr().cast(), 32, slot.as_mut_ptr().add(1)), CM_ERR_OVERLAP);

        // 입력끼리 겹치는 것은 허용 (읽기 전용): key == iv == data.
        let (st, _, n) = outcall(16, |o, c, l| cm_cipher(e, AES, CBC_NOPAD, ENC, 0, K16.as_ptr(), 16, K16.as_ptr(), 16, K16.as_ptr(), 16, o, c, l));
        assert_eq!((st, n), (CM_OK, 16));
    }
    assert_eq!(state(e), CM_STATE_IDLE);
}

#[test]
fn wrong_kind_stale_and_forged_handles_are_detected_without_dereferencing() {
    let e = shared();
    unsafe {
        let mut aes = null_mut();
        assert_eq!(cm_aes256_key_import(e, K32.as_ptr(), 32, &mut aes), CM_OK);
        let mut sk = null_mut();
        let pk = ok_out(e, 64, |o, c, n| cm_ecdh_p256_keygen(e, &mut sk, o, c, n));
        let mut sk224 = null_mut();
        let pk224 = ok_out(e, 56, |o, c, n| cm_ecdh_p224_keygen(e, &mut sk224, o, c, n));
        let mut z = null_mut();
        assert_eq!(cm_ecdh_p256_agree(e, sk, pk.as_ptr(), 64, &mut z), CM_OK);

        let mut out = [FILL; 64];
        let mut n = 9usize;
        let mut h = 1usize as *mut CmSharedSecret;

        // 다른 종류의 핸들.
        assert_eq!(cm_aes256_gcm_encrypt(e, sk.cast(), MSG.as_ptr(), 4, out.as_mut_ptr(), 64, &mut n), CM_ERR_INVALID_HANDLE);
        assert_eq!((n, out), (0, [0u8; 64]));
        assert_eq!(cm_aes256_gcm_encrypt(e, e.cast(), MSG.as_ptr(), 4, out.as_mut_ptr(), 64, &mut n), CM_ERR_INVALID_HANDLE);
        assert_eq!(cm_ecdh_p256_agree(e, sk224.cast(), pk.as_ptr(), 64, &mut h), CM_ERR_INVALID_HANDLE);
        assert!(h.is_null());
        assert_eq!(cm_ecdh_p224_agree(e, sk.cast(), pk224.as_ptr(), 56, &mut h), CM_ERR_INVALID_HANDLE);
        assert_eq!(cm_shared_secret_derive(e, aes.cast(), b"l".as_ptr(), 1, b"c".as_ptr(), 1, out.as_mut_ptr(), 32), CM_ERR_INVALID_HANDLE);
        assert_eq!(cm_dh_agree(e, sk.cast(), z.cast(), pk.as_ptr(), 64, &mut h), CM_ERR_INVALID_HANDLE);
        assert_eq!(cm_dh_keygen(e, aes.cast(), &mut null_mut(), out.as_mut_ptr(), 64, &mut n), CM_ERR_INVALID_HANDLE);
        assert_eq!(cm_hybrid_kex_responder_decapsulate(e, z.cast(), out.as_ptr(), 64, b"c".as_ptr(), 1, out.as_mut_ptr().add(64), 0, &mut n), CM_ERR_INVALID_HANDLE);
        // 엔진 자리에 다른 핸들.
        assert_eq!(cm_power_on(aes.cast()), CM_ERR_INVALID_HANDLE);
        assert_eq!(cm_state(z.cast(), &mut 0), CM_ERR_INVALID_HANDLE);
        assert_eq!(cm_kdf_derive(sk.cast(), K32.as_ptr(), 32, null(), 0, null(), 0, out.as_mut_ptr(), 32), CM_ERR_INVALID_HANDLE);
        // 다른 종류의 free 는 객체를 해제하지 않는다.
        assert_eq!(cm_aes256_key_free(sk.cast()), CM_ERR_INVALID_HANDLE);
        assert_eq!(cm_engine_free(aes.cast()), CM_ERR_INVALID_HANDLE);
        assert_eq!(cm_shared_secret_free(e.cast()), CM_ERR_INVALID_HANDLE);
        assert_eq!(state(e), CM_STATE_IDLE);
        assert_eq!(cm_ecdh_p256_agree(e, sk, pk.as_ptr(), 64, &mut h), CM_OK, "거부된 free 뒤에도 키는 유효");
        cm_shared_secret_free(h);

        // 위조 핸들: 스택/힙 주소, 정렬되지 않은 값, 작은 정수 — 역참조하면 죽는다.
        let mut on_stack = [0u8; 64];
        let heap = Box::into_raw(Box::new([0u8; 64]));
        for forged in [on_stack.as_mut_ptr() as usize, heap as usize, 1usize, 0xDEAD_BEEF, usize::MAX, usize::MAX - 15] {
            assert_eq!(cm_state(forged as *mut CmEngine, &mut 0), CM_ERR_INVALID_HANDLE, "{forged:#x}");
            assert_eq!(cm_engine_free(forged as *mut CmEngine), CM_ERR_INVALID_HANDLE);
            assert_eq!(cm_aes256_gcm_encrypt(e, forged as *mut CmAesKey, MSG.as_ptr(), 4, out.as_mut_ptr(), 64, &mut n), CM_ERR_INVALID_HANDLE);
            assert_eq!(cm_shared_secret_free(forged as *mut CmSharedSecret), CM_ERR_INVALID_HANDLE);
        }
        drop(Box::from_raw(heap));

        // 해제된 핸들 + 이중 해제 + 해제 뒤 새로 만든 객체는 옛 토큰을 재사용하지 않는다.
        assert_eq!(cm_ecdh_p256_key_free(sk), CM_OK);
        assert_eq!(cm_ecdh_p256_key_free(sk), CM_ERR_INVALID_HANDLE);
        let mut sk2 = null_mut();
        ok_out(e, 64, |o, c, n| cm_ecdh_p256_keygen(e, &mut sk2, o, c, n));
        assert_ne!(sk2, sk);
        assert_eq!(cm_ecdh_p256_agree(e, sk, pk.as_ptr(), 64, &mut h), CM_ERR_INVALID_HANDLE);
        assert_eq!(cm_shared_secret_free(z), CM_OK);
        assert_eq!(cm_shared_secret_derive(e, z, b"l".as_ptr(), 1, b"c".as_ptr(), 1, out.as_mut_ptr(), 32), CM_ERR_INVALID_HANDLE);
        assert_eq!(&out[..32], &[0u8; 32]);

        // NULL free 는 전 종류 no-op.
        assert_eq!(cm_aes256_key_free(null_mut()), CM_OK);
        assert_eq!(cm_ecdh_p256_key_free(null_mut()), CM_OK);
        assert_eq!(cm_ecdh_p224_key_free(null_mut()), CM_OK);
        assert_eq!(cm_dh_params_free(null_mut()), CM_OK);
        assert_eq!(cm_dh_key_free(null_mut()), CM_OK);
        assert_eq!(cm_shared_secret_free(null_mut()), CM_OK);
        assert_eq!(cm_hybrid_keypair_free(null_mut()), CM_OK);

        cm_ecdh_p256_key_free(sk2);
        cm_ecdh_p224_key_free(sk224);
        cm_aes256_key_free(aes);
    }
}

#[test]
fn objects_outlive_their_engine_and_work_with_another_engine() {
    let e1 = ready_engine();
    unsafe {
        let mut aes = null_mut();
        assert_eq!(cm_aes256_key_import(e1, K32.as_ptr(), 32, &mut aes), CM_OK);
        let pkg = ok_out(e1, 128, |o, c, n| cm_aes256_gcm_encrypt(e1, aes, MSG.as_ptr(), MSG.len(), o, c, n));
        assert_eq!(cm_engine_free(e1), CM_OK);
        // 엔진이 사라져도 키 객체는 유효 — 다른 엔진으로 연다.
        let e2 = shared();
        let pt = ok_out(e2, 128, |o, c, n| cm_aes256_gcm_decrypt(e2, aes, pkg.as_ptr(), pkg.len(), o, c, n));
        assert_eq!(pt, MSG);
        let (st, _, _) = outcall(128, |o, c, n| cm_aes256_gcm_decrypt(e1, aes, pkg.as_ptr(), pkg.len(), o, c, n));
        assert_eq!(st, CM_ERR_INVALID_HANDLE, "해제된 엔진");
        cm_aes256_key_free(aes);
    }
}

// =============================================================================
// 동시성
// =============================================================================

#[test]
fn concurrent_use_from_several_threads_and_per_thread_last_error() {
    let e = H(shared());
    let mut aes = null_mut();
    assert_eq!(unsafe { cm_aes256_key_import(e.0, K32.as_ptr(), 32, &mut aes) }, CM_OK);
    let aes = H(aes);

    let nonces = std::sync::Mutex::new(std::collections::HashSet::new());
    std::thread::scope(|s| {
        for t in 0..8usize {
            let nonces = &nonces;
            s.spawn(move || unsafe {
                let (e, aes) = (e, aes);
                let (e, aes) = (e.0, aes.0);
                for i in 0..40usize {
                    let pt = vec![(t * 31 + i) as u8; 1 + (i % 50)];
                    let pkg = ok_out(e, pt.len() + 28, |o, c, n| cm_aes256_gcm_encrypt(e, aes, pt.as_ptr(), pt.len(), o, c, n));
                    assert!(nonces.lock().unwrap().insert(pkg[..12].to_vec()), "DRBG nonce 반복");
                    let back = ok_out(e, pt.len(), |o, c, n| cm_aes256_gcm_decrypt(e, aes, pkg.as_ptr(), pkg.len(), o, c, n));
                    assert_eq!(back, pt);
                    let ct = cipher(e, LEA, CTR, ENC, 0, &K16, &IV16, &pt);
                    assert_eq!(cipher(e, LEA, CTR, DEC, 0, &K16, &IV16, &ct), pt);
                    if i % 10 == 0 {
                        let (mut a, mut b) = (null_mut(), null_mut());
                        let pa = ok_out(e, 64, |o, c, n| cm_ecdh_p256_keygen(e, &mut a, o, c, n));
                        let pb = ok_out(e, 64, |o, c, n| cm_ecdh_p256_keygen(e, &mut b, o, c, n));
                        let (mut zab, mut zba) = (null_mut(), null_mut());
                        assert_eq!(cm_ecdh_p256_agree(e, a, pb.as_ptr(), 64, &mut zab), CM_OK);
                        assert_eq!(cm_ecdh_p256_agree(e, b, pa.as_ptr(), 64, &mut zba), CM_OK);
                        assert_eq!(derive(e, zab), derive(e, zba));
                        for z in [zab, zba] {
                            assert_eq!(cm_shared_secret_free(z), CM_OK);
                        }
                        for k in [a, b] {
                            assert_eq!(cm_ecdh_p256_key_free(k), CM_OK);
                        }
                    }
                    // 스레드별 마지막 오류: 짝수 스레드는 NULL 오류, 홀수 스레드는 인자 오류를 낸다.
                    let mut n = 0usize;
                    if t % 2 == 0 {
                        assert_eq!(cm_cipher(e, AES, CTR, ENC, 0, null(), 16, IV16.as_ptr(), 16, null(), 0, null_mut(), 0, &mut n), CM_ERR_NULL_POINTER);
                        assert_eq!(last_error(e), "CM_ERR_NULL_POINTER");
                    } else {
                        assert_eq!(cm_cipher(e, 99, CTR, ENC, 0, K16.as_ptr(), 16, IV16.as_ptr(), 16, null(), 0, null_mut(), 0, &mut n), CM_ERR_INVALID_ARGUMENT);
                        assert_eq!(last_error(e), "CM_ERR_INVALID_ARGUMENT");
                    }
                }
            });
        }
    });
    assert_eq!(nonces.lock().unwrap().len(), 8 * 40);
    assert_eq!(state(e.0), CM_STATE_IDLE);
    unsafe { cm_aes256_key_free(aes.0) };
}

#[test]
fn freeing_handles_while_other_threads_use_them_is_safe() {
    // 한 스레드가 키·엔진을 해제하는 동안 다른 스레드들이 계속 호출한다.
    // 진행 중인 호출은 정상 완료, 이후 호출은 CM_ERR_INVALID_HANDLE — 그 외 결과는 없다.
    for _ in 0..4 {
        let e = H(ready_engine());
        let mut aes = null_mut();
        assert_eq!(unsafe { cm_aes256_key_import(e.0, K32.as_ptr(), 32, &mut aes) }, CM_OK);
        let aes = H(aes);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(move || unsafe {
                    let (e, aes) = (e, aes);
                    let mut seen_invalid = false;
                    let mut after = 0;
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
                    while after < 200 {
                        assert!(std::time::Instant::now() < deadline, "해제가 관측되지 않음");
                        if seen_invalid {
                            after += 1;
                        }
                        let (st, buf, n) = outcall(64, |o, c, l| cm_aes256_gcm_encrypt(e.0, aes.0, MSG.as_ptr(), MSG.len(), o, c, l));
                        match st {
                            CM_OK => {
                                assert!(!seen_invalid, "해제된 뒤 다시 성공할 수 없다");
                                assert_eq!(n, MSG.len() + 28);
                            }
                            CM_ERR_INVALID_HANDLE => {
                                seen_invalid = true;
                                assert!(n == 0 && buf.iter().all(|&b| b == 0));
                            }
                            other => panic!("예상 밖 상태 {other}"),
                        }
                    }
                    assert!(seen_invalid);
                });
            }
            s.spawn(move || unsafe {
                let (e, aes) = (e, aes);
                std::thread::sleep(std::time::Duration::from_millis(3));
                assert_eq!(cm_aes256_key_free(aes.0), CM_OK);
                assert_eq!(cm_engine_free(e.0), CM_OK);
            });
        });
    }
}

// =============================================================================
// C 스모크 프로그램 — 실제 cdylib 을 C 컴파일러로 링크해 실행
// =============================================================================

/// 이 시험과 같은 feature·profile 의 cdylib 을 빌드해 그 경로를 돌려준다.
///
/// `cargo test` 는 lib 를 의존성으로만 빌드하므로 `target/<profile>/libcrypto_module.so`
/// 를 갱신하지 않는다 — 거기 있는 파일은 다른 feature 의 이전 빌드일 수 있다 (C ABI 가 없는
/// .so 에 링크하게 된다). 그래서 여기서 lib 를 루트 타깃으로 한 번 빌드한다 (이미 컴파일된
/// 단위를 재사용하므로 빠르다).
fn built_cdylib() -> std::path::PathBuf {
    let exe = std::env::current_exe().expect("current_exe");
    // target/<profile>/deps/capi-… → target/<profile> → target
    let profile_dir = exe.parent().and_then(|p| p.parent()).expect("profile 디렉터리");
    let target_dir = profile_dir.parent().expect("target 디렉터리");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = std::process::Command::new(cargo);
    cmd.args(["build", "--lib", "--locked", "--quiet", "--features"])
        .arg(if cfg!(feature = "kcavp") { "capi,kcavp" } else { "capi" })
        .arg("--manifest-path")
        .arg(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
        .arg("--target-dir")
        .arg(target_dir);
    if profile_dir.file_name().is_some_and(|n| n == "release") {
        cmd.arg("--release");
    }
    let out = cmd.output().expect("cargo build 실행");
    assert!(out.status.success(), "cdylib 빌드 실패:\n{}", String::from_utf8_lossy(&out.stderr));
    let so = profile_dir.join("libcrypto_module.so");
    assert!(so.is_file(), "{} 가 없다", so.display());
    so
}

#[test]
fn c_smoke_program_links_against_the_shared_object() {
    if !cfg!(target_os = "linux") {
        eprintln!("SKIP c_smoke: Linux 전용 (cdylib 이름/rpath)");
        return;
    }
    let cc_ok = std::process::Command::new("cc").arg("--version").output().map(|o| o.status.success()).unwrap_or(false);
    if !cc_ok {
        eprintln!("\n*** SKIP c_smoke_program_links_against_the_shared_object: `cc` 없음 — C 스모크 시험을 실행하지 못했다 ***\n");
        assert!(std::env::var_os("CAPI_REQUIRE_CC").is_none(), "CAPI_REQUIRE_CC 가 설정됐는데 cc 가 없다");
        return;
    }
    let so = built_cdylib();
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let work = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("capi_smoke_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).unwrap();
    // 납품 이름 그대로 복사 (sidecar 없음).
    let so_copy = work.join("libcrypto_module.so");
    std::fs::copy(&so, &so_copy).unwrap();

    let exe = work.join("capi_smoke");
    let out = std::process::Command::new("cc")
        .args(["-std=c99", "-Wall", "-Wextra", "-Werror", "-pedantic", "-O1"])
        .arg("-I").arg(manifest.join("include"))
        .arg(manifest.join("tests/capi_smoke/smoke.c"))
        .arg("-o").arg(&exe)
        .arg("-L").arg(&work)
        .arg("-lcrypto_module")
        .arg(format!("-Wl,-rpath,{}", work.display()))
        .output()
        .expect("cc 실행");
    assert!(out.status.success(), "헤더가 C99 -Wall -Wextra -Werror -pedantic 으로 컴파일되어야 한다:\n{}", String::from_utf8_lossy(&out.stderr));

    let run = |expect: &str| {
        // cargo 가 시험 프로세스에 넣는 LD_LIBRARY_PATH (target/<profile>) 는 RUNPATH 보다 먼저
        // 검색된다 — 지우지 않으면 사본이 아니라 원본 .so 가 로드된다.
        let o = std::process::Command::new(&exe).arg(expect).env_remove("LD_LIBRARY_PATH").output().expect("스모크 실행");
        (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
    };

    // (1) sidecar 없는 모듈 공유객체 → power_on 거부 (실제 이미지 계층이 처음으로 실행된다).
    let (code, log) = run("INTEGRITY_SIDECAR_REQUIRED");
    assert_eq!(code, Some(0), "sidecar 없는 .so:\n{log}");

    // (2) 스탬프는 `kcavp` 빌드의 도구가 한다 — 그 feature 가 켜져 있을 때만 전 과정을 돈다.
    #[cfg(feature = "kcavp")]
    {
        crypto_module::core::integrity::stamp_file_sidecar(&so_copy).expect("stamp");
        let (code, log) = run("OK");
        assert_eq!(code, Some(0), "스탬프된 .so 에서 전 서비스 스모크:\n{log}");
        // sidecar 1 bit 변조 → 이미지 불일치.
        let sidecar = work.join("libcrypto_module.so.hmac");
        let mut mac = std::fs::read(&sidecar).unwrap();
        mac[0] ^= 1;
        std::fs::write(&sidecar, &mac).unwrap();
        let (code, log) = run("INTEGRITY_BINARY_FAILURE");
        assert_eq!(code, Some(0), "변조된 sidecar:\n{log}");
    }
    #[cfg(not(feature = "kcavp"))]
    eprintln!("NOTE c_smoke: `--features capi,kcavp` 또는 scripts/check_capi.sh 가 스탬프 후 전 서비스 스모크를 실행한다");

    let _ = std::fs::remove_dir_all(&work);
}

// =============================================================================
// 키 래핑 — 장기 비밀키의 암호화 반출·반입 (KEK = AES-256 키 핸들)
// =============================================================================

extern "C" {
    fn cm_ecdh_p256_key_wrap(engine: *mut CmEngine, kek: *mut CmAesKey, key: *mut CmEcdhP256Key, pubk: *const u8, pub_len: usize,
        blob: *mut u8, blob_cap: usize, blob_len: *mut usize) -> i32;
    fn cm_ecdh_p256_key_unwrap(engine: *mut CmEngine, kek: *mut CmAesKey, blob: *const u8, blob_len: usize,
        pubk: *const u8, pub_len: usize, out_key: *mut *mut CmEcdhP256Key) -> i32;
    fn cm_ecdh_p224_key_wrap(engine: *mut CmEngine, kek: *mut CmAesKey, key: *mut CmEcdhP224Key, pubk: *const u8, pub_len: usize,
        blob: *mut u8, blob_cap: usize, blob_len: *mut usize) -> i32;
    fn cm_ecdh_p224_key_unwrap(engine: *mut CmEngine, kek: *mut CmAesKey, blob: *const u8, blob_len: usize,
        pubk: *const u8, pub_len: usize, out_key: *mut *mut CmEcdhP224Key) -> i32;
    fn cm_dh_key_wrap(engine: *mut CmEngine, kek: *mut CmAesKey, params: *mut CmDhParams, key: *mut CmDhKey, pubk: *const u8, pub_len: usize,
        blob: *mut u8, blob_cap: usize, blob_len: *mut usize) -> i32;
    fn cm_dh_key_unwrap(engine: *mut CmEngine, kek: *mut CmAesKey, params: *mut CmDhParams, blob: *const u8, blob_len: usize,
        pubk: *const u8, pub_len: usize, out_key: *mut *mut CmDhKey) -> i32;
    fn cm_hybrid_keypair_wrap(engine: *mut CmEngine, kek: *mut CmAesKey, keypair: *mut CmHybridKeyPair, pubk: *const u8, pub_len: usize,
        blob: *mut u8, blob_cap: usize, blob_len: *mut usize) -> i32;
    fn cm_hybrid_keypair_unwrap(engine: *mut CmEngine, kek: *mut CmAesKey, blob: *const u8, blob_len: usize,
        pubk: *const u8, pub_len: usize, out_keypair: *mut *mut CmHybridKeyPair) -> i32;
}

const KEK: [u8; 32] = [0x6b; 32];
const WRAP_OVERHEAD: usize = 2 + 12 + 16;

/// 두 번째 엔진 ("재기동 후" 를 대신한다).
fn second() -> *mut CmEngine {
    static E: OnceLock<H<CmEngine>> = OnceLock::new();
    E.get_or_init(|| H(ready_engine())).0
}

fn kek(e: *mut CmEngine, bytes: &[u8; 32]) -> *mut CmAesKey {
    let mut h = null_mut();
    assert_eq!(unsafe { cm_aes256_key_import(e, bytes.as_ptr(), 32, &mut h) }, CM_OK);
    h
}

/// 블롭 변조·잘림·다른 KEK 가 모두 거부되고 핸들이 나오지 않는지 확인한다.
/// `unwrap(kek, blob)` 은 (상태, 핸들이 NULL 인가) 를 돌려준다 (성공 시 핸들은 해제).
fn assert_blob_is_authenticated(e: *mut CmEngine, good_kek: *mut CmAesKey, blob: &[u8], unwrap: &dyn Fn(*mut CmAesKey, &[u8]) -> (i32, bool)) {
    assert_eq!(unwrap(good_kek, blob), (CM_OK, false), "원본 블롭은 열려야 한다: {}", last_error(e));
    for i in 0..blob.len() {
        let mut bad = blob.to_vec();
        bad[i] ^= 0x01;
        assert_eq!(unwrap(good_kek, &bad), (CM_ERR_SERVICE, true), "byte {i} 변조가 통과");
        let want = match i {
            0 => "KEY_WRAP_UNSUPPORTED_VERSION",
            1 => "KEY_WRAP_TYPE_MISMATCH",
            _ => "KEY_WRAP_AUTH_FAIL",
        };
        assert_eq!(last_error(e), want, "byte {i}");
    }
    for cut in [0usize, 1, 29, blob.len() - 1] {
        assert_eq!(unwrap(good_kek, &blob[..cut]), (CM_ERR_SERVICE, true), "잘린 블롭 {cut}");
        assert!(last_error(e).starts_with("KEY_WRAP_BLOB_"), "{}", last_error(e));
    }
    let mut longer = blob.to_vec();
    longer.push(0);
    assert_eq!(unwrap(good_kek, &longer), (CM_ERR_SERVICE, true));
    let other = kek(e, &[0x6c; 32]);
    assert_eq!(unwrap(other, blob), (CM_ERR_SERVICE, true), "다른 KEK");
    assert_eq!(last_error(e), "KEY_WRAP_AUTH_FAIL");
    unsafe { cm_aes256_key_free(other) };
    // KEK 자리에 다른 종류의 핸들 / 해제된 핸들 / NULL.
    assert_eq!(unwrap(e.cast(), blob), (CM_ERR_INVALID_HANDLE, true));
    assert_eq!(unwrap(other, blob), (CM_ERR_INVALID_HANDLE, true));
    assert_eq!(unwrap(null_mut(), blob), (CM_ERR_NULL_POINTER, true));
    assert_eq!(state(e), CM_STATE_IDLE, "호출자 입력 오류는 모듈을 잠그지 않는다");
}

#[test]
fn wrapped_ecdh_keys_are_restored_in_a_second_engine() {
    let (e1, e2) = (shared(), second());
    unsafe {
        // ---- P-256 ----
        let kek1 = kek(e1, &KEK);
        let (mut sk, mut peer) = (null_mut(), null_mut());
        let pk = ok_out(e1, 64, |o, c, n| cm_ecdh_p256_keygen(e1, &mut sk, o, c, n));
        let peer_pk = ok_out(e1, 64, |o, c, n| cm_ecdh_p256_keygen(e1, &mut peer, o, c, n));
        let mut z = null_mut();
        assert_eq!(cm_ecdh_p256_agree(e1, sk, peer_pk.as_ptr(), 64, &mut z), CM_OK);
        let before = derive(e1, z);
        cm_shared_secret_free(z);

        // 크기 질의 → 정확한 용량, 1 byte 모자라면 거부.
        let (st, _, n) = outcall(0, |_, _, l| cm_ecdh_p256_key_wrap(e1, kek1, sk, pk.as_ptr(), 64, null_mut(), 0, l));
        assert_eq!((st, n), (CM_ERR_BUFFER_TOO_SMALL, WRAP_OVERHEAD + 32));
        let (st, buf, n) = outcall(61, |o, c, l| cm_ecdh_p256_key_wrap(e1, kek1, sk, pk.as_ptr(), 64, o, c, l));
        assert_eq!((st, n), (CM_ERR_BUFFER_TOO_SMALL, 62));
        assert!(buf.iter().all(|&b| b == 0));
        let blob = ok_out(e1, 100, |o, c, l| cm_ecdh_p256_key_wrap(e1, kek1, sk, pk.as_ptr(), 64, o, c, l));
        assert_eq!(blob.len(), 62);
        assert_eq!(&blob[..2], &[0x01, 0x01], "version 1, 종류 1 = ECDH P-256");
        let blob2 = ok_out(e1, 62, |o, c, l| cm_ecdh_p256_key_wrap(e1, kek1, sk, pk.as_ptr(), 64, o, c, l));
        assert_ne!(blob, blob2, "호출마다 새 DRBG nonce");
        // 짝이 아닌 공개키 (다른 키의 것) / 곡선 밖 / 길이 오류 → 블롭 없음, 모듈은 잠기지 않는다.
        let (st, buf, n) = outcall(100, |o, c, l| cm_ecdh_p256_key_wrap(e1, kek1, sk, peer_pk.as_ptr(), 64, o, c, l));
        assert_eq!((st, n), (CM_ERR_SERVICE, 0));
        assert_eq!(last_error(e1), "KEY_WRAP_PUBLIC_KEY_MISMATCH");
        assert!(buf.iter().all(|&b| b == 0));
        let (st, _, _) = outcall(100, |o, c, l| cm_ecdh_p256_key_wrap(e1, kek1, sk, [1u8; 64].as_ptr(), 64, o, c, l));
        assert_eq!(st, CM_ERR_SERVICE);
        let (st, _, _) = outcall(100, |o, c, l| cm_ecdh_p256_key_wrap(e1, kek1, sk, pk.as_ptr(), 63, o, c, l));
        assert_eq!(st, CM_ERR_INVALID_ARGUMENT);
        let (st, _, _) = outcall(100, |o, c, l| cm_ecdh_p256_key_wrap(e1, kek1, sk, null(), 64, o, c, l));
        assert_eq!(st, CM_ERR_NULL_POINTER);
        assert_eq!(state(e1), CM_STATE_IDLE);
        // 핸들 종류: 키 자리에 KEK, KEK 자리에 키.
        let (st, _, _) = outcall(100, |o, c, l| cm_ecdh_p256_key_wrap(e1, kek1, kek1.cast(), pk.as_ptr(), 64, o, c, l));
        assert_eq!(st, CM_ERR_INVALID_HANDLE);
        let (st, _, _) = outcall(100, |o, c, l| cm_ecdh_p256_key_wrap(e1, sk.cast(), sk, pk.as_ptr(), 64, o, c, l));
        assert_eq!(st, CM_ERR_INVALID_HANDLE);

        assert_eq!(cm_ecdh_p256_key_free(sk), CM_OK);
        assert_eq!(cm_aes256_key_free(kek1), CM_OK);

        // 두 번째 엔진에서 복원 → 같은 공유 비밀.
        let kek2 = kek(e2, &KEK);
        let mut restored = null_mut();
        assert_eq!(cm_ecdh_p256_key_unwrap(e2, kek2, blob.as_ptr(), blob.len(), pk.as_ptr(), 64, &mut restored), CM_OK, "{}", last_error(e2));
        let mut z = null_mut();
        assert_eq!(cm_ecdh_p256_agree(e2, restored, peer_pk.as_ptr(), 64, &mut z), CM_OK);
        assert_eq!(derive(e2, z), before, "복원한 키는 원래 키와 같은 공유 비밀을 만든다");
        cm_shared_secret_free(z);
        // 상대가 우리 공개키로 합의해도 같은 값.
        let mut z = null_mut();
        assert_eq!(cm_ecdh_p256_agree(e1, peer, pk.as_ptr(), 64, &mut z), CM_OK);
        assert_eq!(derive(e1, z), before);
        cm_shared_secret_free(z);
        // Rust API 가 같은 KEK 바이트로 같은 블롭을 연다 (형식 동일).
        let r = rust_engine();
        let rkek = r.aes256_import_key(&KEK).unwrap();
        let rpk = crypto_module::EcdhP256PublicKey::from_be_coords(pk[..32].try_into().unwrap(), pk[32..].try_into().unwrap()).unwrap();
        let rsk: crypto_module::EcdhP256PrivateKey = r.unwrap_private_key(&rkek, &blob, &(), &rpk).expect("Rust unwrap");
        let rpeer = crypto_module::EcdhP256PublicKey::from_be_coords(peer_pk[..32].try_into().unwrap(), peer_pk[32..].try_into().unwrap()).unwrap();
        let mut want = [0u8; 32];
        r.derive_key_from_shared_secret(&r.ecdh_p256_agree(&rsk, &rpeer).unwrap(), b"label", b"ctx", &mut want).unwrap();
        assert_eq!(want, before);

        let unwrap = |k: *mut CmAesKey, b: &[u8]| {
            let mut h = 1usize as *mut CmEcdhP256Key;
            let st = cm_ecdh_p256_key_unwrap(e2, k, b.as_ptr(), b.len(), pk.as_ptr(), 64, &mut h);
            let null = h.is_null();
            cm_ecdh_p256_key_free(h);
            (st, null)
        };
        assert_blob_is_authenticated(e2, kek2, &blob, &unwrap);
        // 다른 키의 공개키 (블롭 바꿔치기), 곡선 밖 / 길이 오류 공개키.
        let mut h = 1usize as *mut CmEcdhP256Key;
        assert_eq!(cm_ecdh_p256_key_unwrap(e2, kek2, blob.as_ptr(), 62, peer_pk.as_ptr(), 64, &mut h), CM_ERR_SERVICE);
        assert_eq!(last_error(e2), "KEY_WRAP_AUTH_FAIL");
        assert!(h.is_null());
        assert_eq!(cm_ecdh_p256_key_unwrap(e2, kek2, blob.as_ptr(), 62, [1u8; 64].as_ptr(), 64, &mut h), CM_ERR_SERVICE);
        assert_eq!(cm_ecdh_p256_key_unwrap(e2, kek2, blob.as_ptr(), 62, pk.as_ptr(), 63, &mut h), CM_ERR_INVALID_ARGUMENT);
        assert_eq!(cm_ecdh_p256_key_unwrap(e2, kek2, blob.as_ptr(), 62, pk.as_ptr(), 64, null_mut()), CM_ERR_NULL_POINTER);

        // ---- P-224 ----
        let (mut sk224, mut peer224) = (null_mut(), null_mut());
        let pk224 = ok_out(e1, 56, |o, c, n| cm_ecdh_p224_keygen(e1, &mut sk224, o, c, n));
        let peer_pk224 = ok_out(e1, 56, |o, c, n| cm_ecdh_p224_keygen(e1, &mut peer224, o, c, n));
        let mut z = null_mut();
        assert_eq!(cm_ecdh_p224_agree(e1, sk224, peer_pk224.as_ptr(), 56, &mut z), CM_OK);
        let before = derive(e1, z);
        cm_shared_secret_free(z);
        let kek1 = kek(e1, &KEK);
        let (st, _, n) = outcall(58, |o, c, l| cm_ecdh_p224_key_wrap(e1, kek1, sk224, peer_pk224.as_ptr(), 56, o, c, l));
        assert_eq!((st, n), (CM_ERR_SERVICE, 0));
        assert_eq!(last_error(e1), "KEY_WRAP_PUBLIC_KEY_MISMATCH");
        let blob224 = ok_out(e1, 58, |o, c, l| cm_ecdh_p224_key_wrap(e1, kek1, sk224, pk224.as_ptr(), 56, o, c, l));
        assert_eq!((blob224.len(), &blob224[..2]), (58, &[0x01u8, 0x02][..]));
        cm_ecdh_p224_key_free(sk224);
        cm_aes256_key_free(kek1);
        let mut restored224 = null_mut();
        assert_eq!(cm_ecdh_p224_key_unwrap(e2, kek2, blob224.as_ptr(), 58, pk224.as_ptr(), 56, &mut restored224), CM_OK);
        let mut z = null_mut();
        assert_eq!(cm_ecdh_p224_agree(e2, restored224, peer_pk224.as_ptr(), 56, &mut z), CM_OK);
        assert_eq!(derive(e2, z), before);
        cm_shared_secret_free(z);
        let unwrap224 = |k: *mut CmAesKey, b: &[u8]| {
            let mut h = 1usize as *mut CmEcdhP224Key;
            let st = cm_ecdh_p224_key_unwrap(e2, k, b.as_ptr(), b.len(), pk224.as_ptr(), 56, &mut h);
            let null = h.is_null();
            cm_ecdh_p224_key_free(h);
            (st, null)
        };
        assert_blob_is_authenticated(e2, kek2, &blob224, &unwrap224);

        // ---- 다른 종류의 블롭: P-256 블롭을 P-224 로, P-224 블롭을 P-256 으로 ----
        assert_eq!(unwrap224(kek2, &blob), (CM_ERR_SERVICE, true));
        assert_eq!(last_error(e2), "KEY_WRAP_TYPE_MISMATCH");
        assert_eq!(unwrap(kek2, &blob224), (CM_ERR_SERVICE, true));
        assert_eq!(last_error(e2), "KEY_WRAP_TYPE_MISMATCH");
        // 종류 byte 를 고치고 길이까지 맞춰도 AAD 에 묶여 있어 열리지 않는다.
        let mut forged = blob224.clone();
        forged[1] = 0x01;
        forged.extend_from_slice(&[0; 4]);
        assert_eq!(unwrap(kek2, &forged), (CM_ERR_SERVICE, true));
        assert_eq!(last_error(e2), "KEY_WRAP_AUTH_FAIL");

        for k in [restored, peer] {
            assert_eq!(cm_ecdh_p256_key_free(k), CM_OK);
        }
        for k in [restored224, peer224] {
            assert_eq!(cm_ecdh_p224_key_free(k), CM_OK);
        }
        cm_aes256_key_free(kek2);
    }
}

#[test]
fn wrapped_ffdh_key_is_restored_in_a_second_engine() {
    let (e1, e2) = (shared(), second());
    let g = dh_group();
    unsafe {
        let kek1 = kek(e1, &KEK);
        let (mut sk, mut peer) = (null_mut(), null_mut());
        let pk = ok_out(e1, 256, |o, c, n| cm_dh_keygen(e1, g, &mut sk, o, c, n));
        let peer_pk = ok_out(e1, 256, |o, c, n| cm_dh_keygen(e1, g, &mut peer, o, c, n));
        let mut z = null_mut();
        assert_eq!(cm_dh_agree(e1, g, sk, peer_pk.as_ptr(), 256, &mut z), CM_OK);
        let before = derive(e1, z);
        cm_shared_secret_free(z);

        let (st, _, n) = outcall(57, |o, c, l| cm_dh_key_wrap(e1, kek1, g, sk, pk.as_ptr(), 256, o, c, l));
        assert_eq!((st, n), (CM_ERR_BUFFER_TOO_SMALL, WRAP_OVERHEAD + 28));
        let blob = ok_out(e1, 58, |o, c, l| cm_dh_key_wrap(e1, kek1, g, sk, pk.as_ptr(), 256, o, c, l));
        assert_eq!((blob.len(), &blob[..2]), (58, &[0x01u8, 0x03][..]));
        // 같은 크기의 다른 그룹 (같은 p, q 에 생성원만 다름) 아래에서 래핑 → 저장 시점에 거부.
        // 예전에는 "성공" 하고 실제 그룹·공개키로는 열 수 없는 블롭이 나왔다.
        let (p, q, _) = pqg();
        let mut g2 = null_mut();
        assert_eq!(cm_dh_params_new(e1, p.as_ptr(), p.len(), q.as_ptr(), q.len(), peer_pk.as_ptr(), 256, &mut g2), CM_OK);
        let (st, buf, n) = outcall(58, |o, c, l| cm_dh_key_wrap(e1, kek1, g2, sk, pk.as_ptr(), 256, o, c, l));
        assert_eq!((st, n), (CM_ERR_SERVICE, 0), "다른 그룹 아래의 wrap 은 블롭을 내지 않는다");
        assert_eq!(last_error(e1), "KEY_WRAP_PUBLIC_KEY_MISMATCH");
        assert!(buf.iter().all(|&b| b == 0));
        assert_eq!(cm_dh_params_free(g2), CM_OK);
        // 올바른 그룹 + 다른 키의 공개키, 길이 오류 공개키.
        let (st, _, _) = outcall(58, |o, c, l| cm_dh_key_wrap(e1, kek1, g, sk, peer_pk.as_ptr(), 256, o, c, l));
        assert_eq!(st, CM_ERR_SERVICE);
        assert_eq!(last_error(e1), "KEY_WRAP_PUBLIC_KEY_MISMATCH");
        let (st, _, _) = outcall(58, |o, c, l| cm_dh_key_wrap(e1, kek1, g, sk, pk.as_ptr(), 255, o, c, l));
        assert_eq!(st, CM_ERR_SERVICE);
        assert_eq!(last_error(e1), "DH_PUB_LEN_NOT_PBITS");
        assert_eq!(state(e1), CM_STATE_IDLE);
        // 핸들 종류: 그룹 자리에 키, 키 자리에 그룹.
        let (st, _, _) = outcall(58, |o, c, l| cm_dh_key_wrap(e1, kek1, sk.cast(), sk, pk.as_ptr(), 256, o, c, l));
        assert_eq!(st, CM_ERR_INVALID_HANDLE);
        let (st, _, _) = outcall(58, |o, c, l| cm_dh_key_wrap(e1, kek1, g, g.cast(), pk.as_ptr(), 256, o, c, l));
        assert_eq!(st, CM_ERR_INVALID_HANDLE);
        assert_eq!(cm_dh_key_free(sk), CM_OK);
        cm_aes256_key_free(kek1);

        let kek2 = kek(e2, &KEK);
        let mut restored = null_mut();
        assert_eq!(cm_dh_key_unwrap(e2, kek2, g, blob.as_ptr(), blob.len(), pk.as_ptr(), 256, &mut restored), CM_OK, "{}", last_error(e2));
        let mut z = null_mut();
        assert_eq!(cm_dh_agree(e2, g, restored, peer_pk.as_ptr(), 256, &mut z), CM_OK);
        assert_eq!(derive(e2, z), before);
        cm_shared_secret_free(z);

        let unwrap = |k: *mut CmAesKey, b: &[u8]| {
            let mut h = 1usize as *mut CmDhKey;
            let st = cm_dh_key_unwrap(e2, k, g, b.as_ptr(), b.len(), pk.as_ptr(), 256, &mut h);
            let null = h.is_null();
            cm_dh_key_free(h);
            (st, null)
        };
        assert_blob_is_authenticated(e2, kek2, &blob, &unwrap);
        let mut h = 1usize as *mut CmDhKey;
        assert_eq!(cm_dh_key_unwrap(e2, kek2, g, blob.as_ptr(), 58, peer_pk.as_ptr(), 256, &mut h), CM_ERR_SERVICE);
        assert_eq!(last_error(e2), "KEY_WRAP_AUTH_FAIL");
        assert!(h.is_null());
        assert_eq!(cm_dh_key_unwrap(e2, kek2, g, blob.as_ptr(), 58, pk.as_ptr(), 255, &mut h), CM_ERR_SERVICE);
        assert_eq!(last_error(e2), "DH_PUB_LEN_NOT_PBITS");
        assert_eq!(cm_dh_key_unwrap(e2, kek2, restored.cast(), blob.as_ptr(), 58, pk.as_ptr(), 256, &mut h), CM_ERR_INVALID_HANDLE);

        cm_dh_key_free(restored);
        cm_dh_key_free(peer);
        cm_aes256_key_free(kek2);
    }
}

#[test]
fn wrapped_hybrid_keypair_is_restored_in_a_second_engine() {
    let (e1, e2) = (shared(), second());
    unsafe {
        let kek1 = kek(e1, &KEK);
        let (mut kp, mut other_kp) = (null_mut(), null_mut());
        let public = ok_out(e1, 1248, |o, c, n| cm_hybrid_kex_responder_keygen(e1, &mut kp, o, c, n));
        let other_public = ok_out(e1, 1248, |o, c, n| cm_hybrid_kex_responder_keygen(e1, &mut other_kp, o, c, n));
        // 저장 전에 만들어진 transport — 복원한 키쌍으로도 같은 세션 키가 나와야 한다.
        let mut tr = vec![0u8; 1152];
        let mut key_a = [0u8; 32];
        let (mut tl, mut kl) = (0usize, 0usize);
        assert_eq!(
            cm_hybrid_kex_initiator_encapsulate(e1, public.as_ptr(), 1248, b"ctx".as_ptr(), 3, tr.as_mut_ptr(), 1152, &mut tl, key_a.as_mut_ptr(), 32, &mut kl),
            CM_OK
        );

        let (st, _, n) = outcall(125, |o, c, l| cm_hybrid_keypair_wrap(e1, kek1, kp, public.as_ptr(), 1248, o, c, l));
        assert_eq!((st, n), (CM_ERR_BUFFER_TOO_SMALL, WRAP_OVERHEAD + 96));
        let (st, _, n) = outcall(126, |o, c, l| cm_hybrid_keypair_wrap(e1, kek1, kp, other_public.as_ptr(), 1248, o, c, l));
        assert_eq!((st, n), (CM_ERR_SERVICE, 0));
        assert_eq!(last_error(e1), "KEY_WRAP_PUBLIC_KEY_MISMATCH");
        assert_eq!(state(e1), CM_STATE_IDLE);
        let blob = ok_out(e1, 126, |o, c, l| cm_hybrid_keypair_wrap(e1, kek1, kp, public.as_ptr(), 1248, o, c, l));
        assert_eq!((blob.len(), &blob[..2]), (126, &[0x01u8, 0x04][..]));
        assert_eq!(cm_hybrid_keypair_free(kp), CM_OK);
        cm_aes256_key_free(kek1);

        let kek2 = kek(e2, &KEK);
        let mut restored = null_mut();
        assert_eq!(cm_hybrid_keypair_unwrap(e2, kek2, blob.as_ptr(), blob.len(), public.as_ptr(), 1248, &mut restored), CM_OK, "{}", last_error(e2));
        let mut key_b = [0u8; 32];
        assert_eq!(cm_hybrid_kex_responder_decapsulate(e2, restored, tr.as_ptr(), 1152, b"ctx".as_ptr(), 3, key_b.as_mut_ptr(), 32, &mut kl), CM_OK);
        assert_eq!(key_a, key_b, "복원한 키쌍이 저장 전 transport 를 연다");

        let unwrap = |k: *mut CmAesKey, b: &[u8]| {
            let mut h = 1usize as *mut CmHybridKeyPair;
            let st = cm_hybrid_keypair_unwrap(e2, k, b.as_ptr(), b.len(), public.as_ptr(), 1248, &mut h);
            let null = h.is_null();
            cm_hybrid_keypair_free(h);
            (st, null)
        };
        assert_blob_is_authenticated(e2, kek2, &blob, &unwrap);
        let mut h = 1usize as *mut CmHybridKeyPair;
        assert_eq!(cm_hybrid_keypair_unwrap(e2, kek2, blob.as_ptr(), 126, other_public.as_ptr(), 1248, &mut h), CM_ERR_SERVICE);
        assert_eq!(last_error(e2), "KEY_WRAP_AUTH_FAIL");
        assert!(h.is_null());
        assert_eq!(cm_hybrid_keypair_unwrap(e2, kek2, blob.as_ptr(), 126, public.as_ptr(), 1247, &mut h), CM_ERR_SERVICE);
        assert_eq!(last_error(e2), "HYBRID_PUBKEY_LEN");

        cm_hybrid_keypair_free(restored);
        cm_hybrid_keypair_free(other_kp);
        cm_aes256_key_free(kek2);
    }
}

#[test]
fn key_wrapping_is_refused_before_power_on() {
    let on = shared();
    let off = new_engine();
    let g = dh_group();
    unsafe {
        let k = kek(on, &KEK);
        let (mut p256, mut p224, mut dh, mut hy) = (null_mut(), null_mut(), null_mut(), null_mut());
        let pk256 = ok_out(on, 64, |o, c, n| cm_ecdh_p256_keygen(on, &mut p256, o, c, n));
        let pk224 = ok_out(on, 56, |o, c, n| cm_ecdh_p224_keygen(on, &mut p224, o, c, n));
        let pkdh = ok_out(on, 256, |o, c, n| cm_dh_keygen(on, g, &mut dh, o, c, n));
        let pkhy = ok_out(on, 1248, |o, c, n| cm_hybrid_kex_responder_keygen(on, &mut hy, o, c, n));
        let b256 = ok_out(on, 200, |o, c, l| cm_ecdh_p256_key_wrap(on, k, p256, pk256.as_ptr(), 64, o, c, l));
        let b224 = ok_out(on, 200, |o, c, l| cm_ecdh_p224_key_wrap(on, k, p224, pk224.as_ptr(), 56, o, c, l));
        let bdh = ok_out(on, 200, |o, c, l| cm_dh_key_wrap(on, k, g, dh, pkdh.as_ptr(), 256, o, c, l));
        let bhy = ok_out(on, 200, |o, c, l| cm_hybrid_keypair_wrap(on, k, hy, pkhy.as_ptr(), 1248, o, c, l));

        // 같은 (유효한) 인자를 PowerOff 엔진에 — 거부 사유는 게이트뿐.
        let wraps: [(&str, (i32, Vec<u8>, usize)); 4] = [
            ("p256", outcall(200, |o, c, l| cm_ecdh_p256_key_wrap(off, k, p256, pk256.as_ptr(), 64, o, c, l))),
            ("p224", outcall(200, |o, c, l| cm_ecdh_p224_key_wrap(off, k, p224, pk224.as_ptr(), 56, o, c, l))),
            ("dh", outcall(200, |o, c, l| cm_dh_key_wrap(off, k, g, dh, pkdh.as_ptr(), 256, o, c, l))),
            ("hybrid", outcall(200, |o, c, l| cm_hybrid_keypair_wrap(off, k, hy, pkhy.as_ptr(), 1248, o, c, l))),
        ];
        for (name, (st, buf, n)) in wraps {
            assert_eq!(st, CM_ERR_SERVICE, "{name}: 자가시험 전 wrap 제공");
            assert!(n == 0 && buf.iter().all(|&b| b == 0), "{name}: 출력 소거");
        }
        assert_eq!(last_error(off), GATE);
        let mut h = 1usize as *mut CmEcdhP256Key;
        assert_eq!(cm_ecdh_p256_key_unwrap(off, k, b256.as_ptr(), b256.len(), pk256.as_ptr(), 64, &mut h), CM_ERR_SERVICE);
        assert!(h.is_null());
        let mut h = 1usize as *mut CmEcdhP224Key;
        assert_eq!(cm_ecdh_p224_key_unwrap(off, k, b224.as_ptr(), b224.len(), pk224.as_ptr(), 56, &mut h), CM_ERR_SERVICE);
        assert!(h.is_null());
        let mut h = 1usize as *mut CmDhKey;
        assert_eq!(cm_dh_key_unwrap(off, k, g, bdh.as_ptr(), bdh.len(), pkdh.as_ptr(), 256, &mut h), CM_ERR_SERVICE);
        assert!(h.is_null());
        let mut h = 1usize as *mut CmHybridKeyPair;
        assert_eq!(cm_hybrid_keypair_unwrap(off, k, bhy.as_ptr(), bhy.len(), pkhy.as_ptr(), 1248, &mut h), CM_ERR_SERVICE);
        assert!(h.is_null());
        assert_eq!(last_error(off), GATE);
        assert_eq!(state(off), CM_STATE_POWER_OFF);

        cm_ecdh_p256_key_free(p256);
        cm_ecdh_p224_key_free(p224);
        cm_dh_key_free(dh);
        cm_hybrid_keypair_free(hy);
        cm_aes256_key_free(k);
        cm_engine_free(off);
    }
}
