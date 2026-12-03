//! liboqs (Open Quantum Safe) cross-check — feature `liboqs-interop`.
//!
//! 두 번째 독립 ML-KEM 구현 (liboqs C 라이브러리) 과 wire format 양방향 일치 검증.
//!
//! 시스템 요구: `brew install liboqs cmake` (macOS) 또는 `apt install liboqs-dev cmake` (Debian).
//!
//! 시나리오 (3 param × 2 방향 + param 커버리지 메타 1 + ML-DSA × 2 = 9 tests):
//! - **A. Our → liboqs**: 우리 keygen → ek 직렬화 → liboqs encap → ct 직렬화 → 우리 decap → ss 일치
//! - **B. liboqs → Our**: liboqs keygen → ek → 우리 encap → ct → liboqs decap → ss 일치
//!
//! 통과 시: 우리 wrapper 의 (ek, dk, ct, ss, vk, sig) byte format 이 NIST FIPS 표준
//! 과 100% 호환된다는 두 번째 독립 증거 (RustCrypto 와 무관한 oracle).

#![cfg(feature = "liboqs-interop")]

mod common;

use common::{MlKemParam, ALL_PARAMS};
use crypto_module_pqc_pending::ml_dsa as our_dsa;

// ===========================================================================
// ML-KEM 양방향 interop — 3 param × 2 방향 = 6 tests, 매크로로 일괄 생성.
// ===========================================================================

macro_rules! mlkem_interop_pair {
    (
        $ours_to_oqs:ident,
        $oqs_to_ours:ident,
        $param_variant:ident,
        $oqs_alg:ident
    ) => {
        #[test]
        fn $ours_to_oqs() {
            use oqs::kem;
            oqs::init();
            let oqs_kem = kem::Kem::new(kem::Algorithm::$oqs_alg)
                .expect("liboqs KEM init");
            let param = MlKemParam::$param_variant;

            // 1) Our keygen.
            let seed = [0xA5u8; 64];
            let (our_ek_bytes, dk_handle) = common::our_keygen(param, &seed);
            assert_eq!(our_ek_bytes.len(), param.ek_bytes());

            // 2) liboqs encap on our ek.
            let oqs_pk = oqs_kem
                .public_key_from_bytes(&our_ek_bytes)
                .expect("liboqs accepts our ek bytes");
            let (oqs_ct, oqs_ss) = oqs_kem.encapsulate(oqs_pk).expect("liboqs encap");
            let oqs_ct_bytes = oqs_ct.as_ref();
            assert_eq!(oqs_ct_bytes.len(), param.ct_bytes());

            // 3) Our decap.
            let our_ss = common::our_decap(&dk_handle, oqs_ct_bytes);

            // 4) Compare ss byte-exact.
            assert_eq!(
                our_ss.as_bytes()[..],
                oqs_ss.as_ref()[..],
                "{}: liboqs encap → our decap: ss 일치",
                param.name()
            );
        }

        #[test]
        fn $oqs_to_ours() {
            use oqs::kem;
            oqs::init();
            let oqs_kem = kem::Kem::new(kem::Algorithm::$oqs_alg)
                .expect("liboqs KEM init");
            let param = MlKemParam::$param_variant;

            // 1) liboqs keygen.
            let (oqs_pk, oqs_sk) = oqs_kem.keypair().expect("liboqs keypair");
            let oqs_pk_bytes = oqs_pk.as_ref();
            assert_eq!(oqs_pk_bytes.len(), param.ek_bytes());

            // 2) Our encap on liboqs pk (직접 ek 만 있으면 됨 — 우리가 dk 모름 OK).
            let m = [0x5Au8; 32];
            let (our_ct_bytes, our_ss) = common::our_encap(param, oqs_pk_bytes, &m);
            assert_eq!(our_ct_bytes.len(), param.ct_bytes());

            // 3) liboqs decap.
            let oqs_ct = oqs_kem
                .ciphertext_from_bytes(&our_ct_bytes)
                .expect("liboqs accepts our ct bytes");
            let oqs_ss = oqs_kem.decapsulate(&oqs_sk, oqs_ct).expect("liboqs decap");

            // 4) Compare.
            assert_eq!(
                our_ss.as_bytes()[..],
                oqs_ss.as_ref()[..],
                "{}: our encap → liboqs decap: ss 일치",
                param.name()
            );
        }
    };
}

mlkem_interop_pair!(ml_kem_512_ours_to_liboqs,  ml_kem_512_liboqs_to_ours,  Mlkem512, MlKem512);
mlkem_interop_pair!(ml_kem_768_ours_to_liboqs,  ml_kem_768_liboqs_to_ours,  Mlkem768, MlKem768);
mlkem_interop_pair!(ml_kem_1024_ours_to_liboqs, ml_kem_1024_liboqs_to_ours, Mlkem1024, MlKem1024);

/// Sanity — `ALL_PARAMS` 가 매크로 invocation 과 동기 (모든 param 커버).
#[test]
fn all_params_covered_by_macro_invocations() {
    assert_eq!(ALL_PARAMS.len(), 3, "신규 param 추가 시 매크로 invocation 동기화 필요");
}

// ===========================================================================
// ML-DSA-65 양방향 interop — 2 tests.
// ===========================================================================

#[test]
fn ml_dsa_65_ours_to_liboqs() {
    use oqs::sig;
    oqs::init();
    let oqs_sig = sig::Sig::new(sig::Algorithm::MlDsa65).expect("liboqs ML-DSA-65");

    let xi = [0xC3u8; 32];
    let (our_sk, our_vk) = our_dsa::ml_dsa65_keygen_from_seed(&xi).unwrap();
    let msg = b"liboqs interop test message";
    let our_sig = our_dsa::ml_dsa65_sign(&our_sk, msg, &[]).unwrap();
    let our_sig_bytes = our_dsa::sig_to_bytes(&our_sig);
    let our_vk_bytes = our_dsa::vk_to_bytes(&our_vk);

    let oqs_pk = oqs_sig
        .public_key_from_bytes(&our_vk_bytes)
        .expect("liboqs accepts our vk bytes");
    let oqs_sig_obj = oqs_sig
        .signature_from_bytes(&our_sig_bytes)
        .expect("liboqs accepts our sig bytes");
    oqs_sig
        .verify(msg, oqs_sig_obj, oqs_pk)
        .expect("liboqs verifies our signature");
}

#[test]
fn ml_dsa_65_liboqs_to_ours() {
    use oqs::sig;
    oqs::init();
    let oqs_sig = sig::Sig::new(sig::Algorithm::MlDsa65).expect("liboqs ML-DSA-65");

    let (oqs_pk, oqs_sk) = oqs_sig.keypair().expect("liboqs keypair");
    let msg = b"liboqs interop test message";
    let oqs_signature = oqs_sig.sign(msg, &oqs_sk).expect("liboqs sign");

    let our_vk = our_dsa::vk_from_bytes(oqs_pk.as_ref()).expect("our vk_from_bytes");
    let our_sig = our_dsa::sig_from_bytes(oqs_signature.as_ref()).expect("our sig_from_bytes");
    assert!(
        our_dsa::ml_dsa65_verify(&our_vk, msg, &[], &our_sig),
        "our wrapper verifies liboqs signature"
    );
}
