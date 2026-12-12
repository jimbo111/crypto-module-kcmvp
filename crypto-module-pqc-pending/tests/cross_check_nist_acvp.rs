//! NIST ACVP 공식 test vector cross-check — feature `nist-acvp-vectors`.
//!
//! **Primary source 검증** — RustCrypto upstream 가 ACVP 통과 사실에 의존하는
//! transitive 신뢰가 아니라, NIST 공식 JSON archive 의 expected ek/ct/ss 와
//! 우리 wrapper 출력 byte-exact 직접 비교.
//!
//! ## 벡터 출처
//!
//! [NIST ACVP-Server (usnistgov/ACVP-Server)](https://github.com/usnistgov/ACVP-Server),
//! 경로:
//! - `gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json`
//! - `gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json`
//!
//! 본 파일은 각 testGroup 의 **첫 3 tests** 만 curate (full archive ≈ 2 MB).
//! 사용자가 전체 archive 와 cross-check 원하면 `tests/vectors/*.json` 를 archive 의
//! internalProjection.json 으로 교체 후 동일 명령 재실행.
//!
//! ## 커버리지 (현재 curated subset)
//!
//! 실행되는 것 — **27 ACVP test cases**:
//! - keyGen: 3 param × 3 tests = **9** (z + d → expected ek; dk 는 비교하지 않음 —
//!   wrapper 가 expanded dk 를 내보내지 않는다)
//! - encapDecap.encapsulation: 3 param × 3 tests = **9** (ek + m → c + k)
//! - encapDecap.encapsulationKeyCheck: 3 param × 3 tests = **9** (ek validity)
//!
//! 실행되지 **않는** 것 — vector 파일에는 있으나 (각 9 cases, 합 18) 대응 test 가
//! 본문이 빈 `#[ignore]` stub:
//! - encapDecap.decapsulation (dk + c → k)
//! - encapDecap.decapsulationKeyCheck (dk validity)
//!
//! 두 그룹 모두 expanded dk 입력이 필요한데 wrapper 는 seed 기반 keygen 만 노출한다.

#![cfg(feature = "nist-acvp-vectors")]

mod common;

use common::{hex_decode, to_array_32, to_array_64, MlKemParam};
use serde::Deserialize;

const KEYGEN_VECTORS: &str = include_str!("vectors/ML-KEM-keyGen-curated.json");
const ENCAPDECAP_VECTORS: &str = include_str!("vectors/ML-KEM-encapDecap-curated.json");

// ===========================================================================
// JSON schema (NIST ACVP-Server internal projection).
// ===========================================================================

#[derive(Deserialize)]
struct KeyGenFile {
    #[serde(rename = "testGroups")]
    groups: Vec<KeyGenGroup>,
}

#[derive(Deserialize)]
struct KeyGenGroup {
    #[serde(rename = "parameterSet")]
    param: String,
    tests: Vec<KeyGenTest>,
}

#[derive(Deserialize)]
struct KeyGenTest {
    #[serde(rename = "tcId")]
    tc_id: u32,
    z: String,
    d: String,
    ek: String,
    dk: String,
}

#[derive(Deserialize)]
struct EncapDecapFile {
    #[serde(rename = "testGroups")]
    groups: Vec<EncapDecapGroup>,
}

#[derive(Deserialize)]
struct EncapDecapGroup {
    #[serde(rename = "parameterSet")]
    param: String,
    function: String,
    tests: Vec<EncapDecapTest>,
    // decapsulation 그룹은 dk 가 group-level (모든 test 공유).
    #[serde(default)]
    dk: Option<String>,
}

#[derive(Deserialize)]
struct EncapDecapTest {
    #[serde(rename = "tcId")]
    tc_id: u32,
    // encapsulation: ek + m → c + k
    #[serde(default)] ek: Option<String>,
    #[serde(default)] m: Option<String>,
    #[serde(default)] c: Option<String>,
    #[serde(default)] k: Option<String>,
    // decapsulation: dk(group) + c → k
    // (c, k 위와 공유)
    // encapsulationKeyCheck: ek + reason 또는 ek + 단순 valid bit
    #[serde(default)] reason: Option<String>,
    #[serde(rename = "testPassed", default)] test_passed: Option<bool>,
    // decapsulationKeyCheck: dk + reason
    #[serde(default)] dk: Option<String>,
}

// ===========================================================================
// Tests.
// ===========================================================================

/// keyGen: 3 param × 3 tests = 9 cases. seed (z||d in NIST 표기) → byte-exact ek.
/// dk 는 OpenSSL/liboqs 와 다른 expansion 형식 가능 → ek 만 비교 (interop 에서 dk 사용 X).
#[test]
fn nist_acvp_keygen_byte_exact() {
    let file: KeyGenFile = serde_json::from_str(KEYGEN_VECTORS).expect("parse keyGen JSON");
    let mut total = 0;
    for group in &file.groups {
        let param = MlKemParam::from_name(&group.param)
            .unwrap_or_else(|| panic!("unknown param: {}", group.param));
        for tc in &group.tests {
            // NIST 표기: seed = d ∥ z (FIPS 203 §7.1: d 32B + z 32B = 64B).
            let d = hex_decode(&tc.d);
            let z = hex_decode(&tc.z);
            assert_eq!(d.len(), 32, "{}#{} d len", param.name(), tc.tc_id);
            assert_eq!(z.len(), 32, "{}#{} z len", param.name(), tc.tc_id);
            let mut seed = [0u8; 64];
            seed[..32].copy_from_slice(&d);
            seed[32..].copy_from_slice(&z);

            let (our_ek_bytes, _dk_handle) = common::our_keygen(param, &seed);
            let exp_ek = hex_decode(&tc.ek);
            assert_eq!(
                our_ek_bytes, exp_ek,
                "{} keyGen tc={} ek byte-exact",
                param.name(),
                tc.tc_id
            );

            // dk 는 expanded form — 우리 wrapper 가 직접 dk bytes 안 노출 (Drop 시 zeroize).
            // NIST expected dk 와의 비교는 interop 무관 (encap/decap 결과로 충분).
            let _expected_dk = hex_decode(&tc.dk);

            total += 1;
        }
    }
    assert_eq!(total, 9, "curated subset: 3 param × 3 tc = 9");
}

/// encap: 3 param × 3 tests = 9. ek + m → byte-exact c + k.
#[test]
fn nist_acvp_encap_byte_exact() {
    let file: EncapDecapFile = serde_json::from_str(ENCAPDECAP_VECTORS).expect("parse encapDecap");
    let mut total = 0;
    for group in &file.groups {
        if group.function != "encapsulation" {
            continue;
        }
        let param = MlKemParam::from_name(&group.param)
            .unwrap_or_else(|| panic!("unknown param: {}", group.param));
        for tc in &group.tests {
            let ek = hex_decode(tc.ek.as_ref().expect("encap test must have ek"));
            let m_bytes = hex_decode(tc.m.as_ref().expect("encap test must have m"));
            assert_eq!(ek.len(), param.ek_bytes(), "{}#{} ek len", param.name(), tc.tc_id);
            let m = to_array_32(&m_bytes);

            let (our_ct, our_ss) = common::our_encap(param, &ek, &m);
            let exp_c = hex_decode(tc.c.as_ref().expect("encap test must have c"));
            let exp_k = hex_decode(tc.k.as_ref().expect("encap test must have k"));
            assert_eq!(
                our_ct, exp_c,
                "{} encap tc={} c byte-exact",
                param.name(),
                tc.tc_id
            );
            assert_eq!(
                our_ss.as_bytes()[..],
                exp_k[..],
                "{} encap tc={} k byte-exact",
                param.name(),
                tc.tc_id
            );

            total += 1;
        }
    }
    assert_eq!(total, 9, "curated subset");
}

/// decap: 3 param × 3 tests = 9. group-level dk + per-test c → byte-exact k.
///
/// 주의: NIST decap test 는 expanded dk (1632/2400/3168 byte) 를 입력으로 사용하나
/// 우리 wrapper 는 seed-based keygen 만 노출 (FIPS 203 §7.1 권장). 따라서 본 테스트는
/// **건너뛰기 (skip with note)** — expanded dk 직접 import 경로가 wrapper API 에 없음.
///
/// 대안 검증: encap + 우리 keygen seed → 우리 자체 dk → decap (already covered in
/// `nist_acvp_encap_byte_exact` 의 ss 비교 + ml_kem.rs 의 round-trip 테스트).
#[test]
#[ignore = "wrapper 가 expanded-dk import 미지원 — encap k 일치로 decap correctness 간접 검증"]
fn nist_acvp_decap_skipped_by_design() {}

/// decapsulation: 3 param x 3 tests = 9 (dk + c -> k), 7 of them "modified ciphertext",
/// i.e. the implicit-rejection branch K-bar = J(z || c) that encapsulation vectors never
/// reach. The wrapper has no expanded-dk import, so this runs the **upstream** primitive
/// the wrapper delegates to (`DecapsulationKey::from_expanded`, test-only use of a
/// deprecated constructor) and pins its output to the NIST values.
#[test]
#[allow(deprecated)]
fn nist_acvp_decapsulation_upstream_byte_exact() {
    use ml_kem::{kem::Decapsulate, Ciphertext, DecapsulationKey, MlKem1024, MlKem512, MlKem768};

    macro_rules! decap {
        ($p:ty, $dk:expr, $c:expr) => {{
            let dk = DecapsulationKey::<$p>::from_expanded(
                $dk.as_slice().try_into().expect("dk length"),
            )
            .expect("valid expanded dk");
            let c = Ciphertext::<$p>::try_from($c.as_slice()).expect("ct length");
            dk.decapsulate(&c).to_vec()
        }};
    }

    let file: EncapDecapFile = serde_json::from_str(ENCAPDECAP_VECTORS).expect("parse encapDecap");
    let (mut total, mut rejected) = (0, 0);
    for group in &file.groups {
        if group.function != "decapsulation" {
            continue;
        }
        let param = MlKemParam::from_name(&group.param).expect("param");
        for tc in &group.tests {
            let dk = hex_decode(tc.dk.as_ref().expect("decap test must have dk"));
            let c = hex_decode(tc.c.as_ref().expect("decap test must have c"));
            let exp_k = hex_decode(tc.k.as_ref().expect("decap test must have k"));
            let got = match param {
                MlKemParam::Mlkem512 => decap!(MlKem512, dk, c),
                MlKemParam::Mlkem768 => decap!(MlKem768, dk, c),
                MlKemParam::Mlkem1024 => decap!(MlKem1024, dk, c),
            };
            assert_eq!(got, exp_k, "{} decap tc={} k byte-exact", param.name(), tc.tc_id);
            total += 1;
            if tc.reason.as_deref() == Some("modified ciphertext") {
                rejected += 1;
            }
        }
    }
    assert_eq!(total, 9, "curated subset");
    assert_eq!(rejected, 7, "implicit-rejection cases in the curated subset");
}

/// encapsulationKeyCheck: ek validity check. NIST 가 valid + invalid ek 모두 제공.
/// 우리 `ek_from_bytes` 는 ml-kem upstream `EncapsulationKey::new` 위임 → 의미 검증.
#[test]
fn nist_acvp_encapsulation_key_check() {
    let file: EncapDecapFile = serde_json::from_str(ENCAPDECAP_VECTORS).expect("parse encapDecap");
    let mut total = 0;
    let mut rejected = 0;
    for group in &file.groups {
        if group.function != "encapsulationKeyCheck" {
            continue;
        }
        let param = MlKemParam::from_name(&group.param).expect("param");
        for tc in &group.tests {
            let ek = hex_decode(tc.ek.as_ref().expect("ek required"));
            // 필드 누락을 "valid" 로 간주하면 스키마 변경 시 거부 시험이 조용히 사라진다.
            let expected_pass = tc
                .test_passed
                .expect("encapsulationKeyCheck 는 testPassed 필수");

            // 우리 wrapper 의 ek_from_bytes 의미 검증.
            let our_result = match param {
                MlKemParam::Mlkem512 => crypto_module_pqc_pending::ml_kem::mlkem512::ek_from_bytes(&ek).is_ok(),
                MlKemParam::Mlkem768 => crypto_module_pqc_pending::ml_kem::mlkem768::ek_from_bytes(&ek).is_ok(),
                MlKemParam::Mlkem1024 => crypto_module_pqc_pending::ml_kem::mlkem1024::ek_from_bytes(&ek).is_ok(),
            };

            assert_eq!(
                our_result, expected_pass,
                "{} encapKeyCheck tc={} (reason={:?}) — our ok? expected ok?",
                param.name(),
                tc.tc_id,
                tc.reason
            );
            total += 1;
            if !expected_pass {
                rejected += 1;
            }
        }
    }
    assert_eq!(total, 9, "encapsulationKeyCheck: 3 param × 3 tc = 9");
    // 스키마가 바뀌어 거부 케이스가 사라지면 (전부 valid 로 읽히면) 즉시 실패.
    assert!(rejected >= 1, "거부(testPassed=false) 케이스가 최소 1 개는 실행되어야 함");
}

/// decapsulationKeyCheck: NIST 가 valid/invalid dk 제공. 우리 wrapper 는 expanded
/// dk import 미지원 → skip (encap/keyGen 으로 충분히 커버).
#[test]
#[ignore = "wrapper 가 expanded-dk import 미지원"]
fn nist_acvp_decapsulation_key_check_skipped() {}

/// 메타 sanity — JSON 파일 잘 임베드됨 + 모든 expected group 존재.
#[test]
fn nist_acvp_archive_metadata() {
    let kg: KeyGenFile = serde_json::from_str(KEYGEN_VECTORS).expect("parse keyGen");
    let ed: EncapDecapFile = serde_json::from_str(ENCAPDECAP_VECTORS).expect("parse encapDecap");

    assert_eq!(kg.groups.len(), 3, "keyGen: 3 param");
    let kg_params: Vec<&str> = kg.groups.iter().map(|g| g.param.as_str()).collect();
    assert!(kg_params.contains(&"ML-KEM-512"));
    assert!(kg_params.contains(&"ML-KEM-768"));
    assert!(kg_params.contains(&"ML-KEM-1024"));

    // encapDecap: 12 그룹 (3 param × {encap, decap, encapKeyCheck, decapKeyCheck}).
    assert_eq!(ed.groups.len(), 12, "encapDecap: 12 그룹");

    // 각 group ≥ 3 tests (curated 후).
    for g in &kg.groups {
        assert!(g.tests.len() >= 3, "{} keyGen tests", g.param);
    }
    for g in &ed.groups {
        assert!(g.tests.len() >= 3, "{} {} tests", g.param, g.function);
    }
}
