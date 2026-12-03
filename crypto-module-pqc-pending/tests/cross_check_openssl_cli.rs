//! OpenSSL 3.4+ CLI cross-check — feature `openssl-cli-interop`.
//!
//! 외부 production binary (OpenSSL 3.4+ native ML-KEM provider) 와의 wire format
//! 호환 검증. RustCrypto 와 무관한 3rd-party oracle.
//!
//! ## 시스템 요구
//!
//! - OpenSSL 3.4 이상 (ML-KEM provider 내장).
//! - 게이트: `openssl version` 의 제품명이 `OpenSSL` 이고 버전 ≥ 3.4 이며
//!   `openssl list -kem-algorithms` 에 ML-KEM 이 있어야 한다. 미충족 (미설치 /
//!   구버전 / LibreSSL 등 다른 제품 / ML-KEM 없는 빌드) 시 본 test 자동 skip (panic X).
//!
//! ## 시나리오 (7 tests)
//!
//! - **cross-check × 3 param (3 tests)**: OpenSSL keygen → PKCS#8 에서 seed 추출 →
//!   우리 wrapper 가 동일 seed 로 keygen → OpenSSL 이 자기 공개키로 encap →
//!   우리 decap → ss 일치. **ek byte 는 직접 비교하지 않는다** (길이만 확인) —
//!   seed 에서 유도한 우리 dk 로 OpenSSL ct 를 풀어 ss 가 일치함으로 간접 검증.
//! - **OpenSSL 자체 round-trip (1 test)**: 3 param 을 한 test 안에서 순회.
//! - **메타 (3 tests)**: skip 신호 출력 / 버전 문자열 판정 (`parse_supports`) /
//!   임시 디렉터리 (0700, 배타적 생성, Drop 시 삭제). 이 셋은 OpenSSL 없이도 실행.
//!
//! 반대 방향 (우리 encap → OpenSSL decap) 은 본 파일에 없다.
//!
//! ## 구현 노트
//!
//! - OpenSSL 의 ML-KEM PKCS8 PEM/DER 는 `seed (64B) + expanded_dk` 두 OCTET STRING
//!   을 갖는 inner SEQUENCE 형식. seed 는 hand-rolled ASN.1 reader 로 추출.
//! - 임시 파일은 `tempfile` crate 대신 test 별 전용 디렉터리 (`TempDir`) 에 둔다 —
//!   비밀키 파일이 공유 temp 디렉터리에 추측 가능한 이름 + 기본 권한으로 놓이지 않게.

#![cfg(feature = "openssl-cli-interop")]

mod common;

use common::{to_array_64, MlKemParam, ALL_PARAMS};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

// ===========================================================================
// OpenSSL 호출 헬퍼.
// ===========================================================================

/// `openssl` 실행 + 종료 코드 0 보장. stderr 포함 출력 반환 (디버그 친화).
fn openssl(args: &[&str]) -> Output {
    let out = Command::new("openssl")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("openssl 명령 실행 실패 — PATH 확인");
    if !out.status.success() {
        panic!(
            "openssl {:?} 실패: stderr={}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    out
}

/// `openssl version` stdout 이 ML-KEM 지원 버전인지 판정 (순수 함수 — 단위 시험 대상).
///
/// 첫 토큰이 정확히 `OpenSSL` 이고 버전이 3.4 이상이어야 한다. 버전 숫자만 보면
/// "LibreSSL 3.9.2" 같은 다른 제품이 게이트를 통과해 버린다.
fn parse_supports(version_stdout: &str) -> bool {
    // "OpenSSL 3.6.1 27 Jan 2026 ..." 형식.
    let mut tokens = version_stdout.split_whitespace();
    if tokens.next() != Some("OpenSSL") {
        return false;
    }
    let mut parts = tokens.next().unwrap_or("").split('.');
    let (Some(major), Some(minor)) = (parts.next(), parts.next()) else {
        return false;
    };
    let (Ok(major), Ok(minor)) = (major.parse::<u32>(), minor.parse::<u32>()) else {
        return false;
    };
    (major, minor) >= (3, 4)
}

/// OpenSSL ≥ 3.4 이고 실제로 ML-KEM KEM 알고리즘을 제공하는지 확인.
/// 미충족 (미설치 / 구버전 / 다른 제품 / ML-KEM 없는 빌드) 시 panic 대신 false → test skip.
///
/// 기능 probe (`openssl list -kem-algorithms`) 는 panic 하는 `openssl()` helper 가 아니라
/// 직접 `Command` 로 실행한다 — 실행 실패나 0 이 아닌 종료 코드도 skip 으로 취급.
fn openssl_version_supports_mlkem() -> bool {
    let ok = openssl_cli_has_mlkem();
    // 건너뛴 시험이 "passed" 로 집계되는 것을 막는 스위치 (제출 머신용) —
    // `XCHECK_REQUIRE_PQC_ORACLE=1` 이면 oracle 부재를 실패로 처리한다.
    if !ok && std::env::var("XCHECK_REQUIRE_PQC_ORACLE").map_or(false, |v| v == "1") {
        panic!("openssl CLI ≥ 3.4 (ML-KEM) 없음 — XCHECK_REQUIRE_PQC_ORACLE=1 이므로 skip 대신 실패");
    }
    ok
}

fn openssl_cli_has_mlkem() -> bool {
    let Ok(out) = Command::new("openssl").arg("version").output() else {
        return false;
    };
    if !out.status.success() || !parse_supports(&String::from_utf8_lossy(&out.stdout)) {
        return false;
    }
    let Ok(list) = Command::new("openssl")
        .args(["list", "-kem-algorithms"])
        .stdin(Stdio::null())
        .output()
    else {
        return false;
    };
    list.status.success() && String::from_utf8_lossy(&list.stdout).contains("ML-KEM")
}

#[test]
fn parse_supports_requires_openssl_3_4_or_later() {
    assert!(parse_supports("OpenSSL 3.6.1 27 Jan 2026 (Library: OpenSSL 3.6.1 27 Jan 2026)"));
    assert!(parse_supports("OpenSSL 3.4.0 22 Oct 2024"));
    assert!(parse_supports("OpenSSL 4.0.0 1 Jan 2027"));
    assert!(!parse_supports("OpenSSL 3.0.13 30 Jan 2024"));
    assert!(!parse_supports("OpenSSL 3.3.2 3 Sep 2024"));
    // 버전 숫자만 보면 통과해 버리는 다른 제품 — ML-KEM 미지원.
    assert!(!parse_supports("LibreSSL 3.9.2"));
    assert!(!parse_supports("LibreSSL 4.1.0"));
    assert!(!parse_supports(""));
    assert!(!parse_supports("OpenSSL"));
    assert!(!parse_supports("OpenSSL x.y"));
}

/// test 전용 임시 디렉터리 — 비밀키 (PKCS#8) 와 shared secret 파일을 담는다.
///
/// - `create_dir` 는 이미 존재하면 실패하므로 (배타적 생성) 다른 사용자가 같은 이름을
///   미리 만들어 둔 디렉터리/심볼릭 링크를 따라가지 않는다.
/// - unix 에서는 mode 0700 으로 생성 — 공유 temp 디렉터리의 다른 사용자가 읽지 못한다.
/// - Drop 시 디렉터리째 삭제.
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let pid = std::process::id();
        for attempt in 0..16u32 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let mut p = std::env::temp_dir();
            p.push(format!("kcmvp_xchk_{pid}_{nanos}_{attempt}_{label}"));
            match Self::create_private(&p) {
                Ok(()) => return Self(p),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("임시 디렉터리 생성 실패 {}: {e}", p.display()),
            }
        }
        panic!("임시 디렉터리 이름 충돌 — 16 회 재시도 실패");
    }

    #[cfg(unix)]
    fn create_private(p: &std::path::Path) -> std::io::Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(p)
    }

    #[cfg(not(unix))]
    fn create_private(p: &std::path::Path) -> std::io::Result<()> {
        fs::create_dir(p)
    }

    /// 디렉터리 안의 파일 경로 (문자열 — openssl 인자로 바로 전달).
    fn file(&self, name: &str) -> String {
        self.0.join(name).to_str().expect("UTF-8 경로").to_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn temp_dir_is_private_exclusive_and_removed_on_drop() {
    let path;
    {
        let dir = TempDir::new("selftest");
        path = dir.0.clone();
        assert!(path.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "소유자 전용이어야 함");
        }
        // 같은 이름 재생성은 실패해야 한다 (배타적 생성).
        let again = TempDir::create_private(&path).unwrap_err();
        assert_eq!(again.kind(), std::io::ErrorKind::AlreadyExists);
        fs::write(dir.file("x.bin"), b"x").unwrap();
    }
    assert!(!path.exists(), "Drop 시 디렉터리째 삭제");
}

// ===========================================================================
// PKCS8 ASN.1 reader — OpenSSL ML-KEM key 의 seed (64B) 추출.
//
// 구조 (OpenSSL 3.6.1 관찰):
//   SEQUENCE {              -- PrivateKeyInfo
//     INTEGER 0,            -- version
//     SEQUENCE { OID },     -- algorithm (ML-KEM-512/768/1024)
//     OCTET STRING {        -- privateKey 컨테이너
//       SEQUENCE {          -- inner
//         OCTET STRING (64) -- seed (d || z)  ← 우리가 추출
//         OCTET STRING (X)  -- expanded dk    ← skip
//       }
//     }
//   }
// ===========================================================================

/// DER 의 (tag, length) 읽고 length 반환 + 다음 byte index.
/// short form (length < 128) 와 long form (0x82 nn nn) 만 지원 — PKCS8 ML-KEM 충분.
fn read_tag_len(der: &[u8], pos: usize) -> Result<(u8, usize, usize), &'static str> {
    if pos >= der.len() {
        return Err("DER underrun");
    }
    let tag = der[pos];
    if pos + 1 >= der.len() {
        return Err("DER length underrun");
    }
    let lb = der[pos + 1];
    if lb < 0x80 {
        Ok((tag, lb as usize, pos + 2))
    } else if lb == 0x82 {
        if pos + 3 >= der.len() {
            return Err("DER long-length underrun");
        }
        let len = ((der[pos + 2] as usize) << 8) | der[pos + 3] as usize;
        Ok((tag, len, pos + 4))
    } else if lb == 0x81 {
        if pos + 2 >= der.len() {
            return Err("DER one-byte length underrun");
        }
        Ok((tag, der[pos + 2] as usize, pos + 3))
    } else {
        Err("unsupported DER length form")
    }
}

/// OpenSSL ML-KEM PKCS8 DER → 64-byte seed.
fn extract_seed_from_pkcs8_der(der: &[u8]) -> Result<[u8; 64], &'static str> {
    // outer SEQUENCE
    let (tag, _len, mut pos) = read_tag_len(der, 0)?;
    if tag != 0x30 { return Err("expected outer SEQUENCE"); }

    // INTEGER (version)
    let (tag, len, np) = read_tag_len(der, pos)?;
    if tag != 0x02 { return Err("expected version INTEGER"); }
    pos = np + len;

    // SEQUENCE (algorithm)
    let (tag, len, np) = read_tag_len(der, pos)?;
    if tag != 0x30 { return Err("expected algorithm SEQUENCE"); }
    pos = np + len;

    // OCTET STRING (privateKey container)
    let (tag, _len, np) = read_tag_len(der, pos)?;
    if tag != 0x04 { return Err("expected privateKey OCTET STRING"); }
    pos = np;

    // inner SEQUENCE
    let (tag, _len, np) = read_tag_len(der, pos)?;
    if tag != 0x30 { return Err("expected inner SEQUENCE"); }
    pos = np;

    // first inner OCTET STRING — seed (64 byte)
    let (tag, len, np) = read_tag_len(der, pos)?;
    if tag != 0x04 { return Err("expected seed OCTET STRING"); }
    if len != 64 { return Err("expected 64-byte seed"); }
    if np + 64 > der.len() { return Err("seed bytes underrun"); }

    Ok(to_array_64(&der[np..np + 64]))
}

// ===========================================================================
// Cross-check tests — 3 param sets.
// ===========================================================================

/// OpenSSL keygen → seed 추출 → 우리 wrapper 동일 seed → OpenSSL encap → 우리 decap → ss 일치.
/// (ek byte 는 직접 비교하지 않는다.)
fn cross_check_param(param: MlKemParam) {
    if !openssl_version_supports_mlkem() {
        eprintln!("⚠ OpenSSL ≥ 3.4 (ML-KEM 지원) 아님 → {} skip", param.name());
        return;
    }

    let dir = TempDir::new(param.name());
    let priv_pem = dir.file("priv.pem");
    let priv_der = dir.file("priv.der");
    let pub_pem = dir.file("pub.pem");
    let ct_bin = dir.file("ct.bin");
    let ss_oqs = dir.file("ss_openssl.bin");

    // 1) OpenSSL keygen → PEM + DER (DER 가 ASN.1 파싱 친화).
    openssl(&[
        "genpkey", "-algorithm", param.name(),
        "-out", &priv_pem,
    ]);
    openssl(&[
        "pkey", "-in", &priv_pem,
        "-outform", "DER",
        "-out", &priv_der,
    ]);

    // 2) DER 에서 seed 추출.
    let der = fs::read(&priv_der).expect("read priv DER");
    let openssl_seed = extract_seed_from_pkcs8_der(&der).expect("extract seed");

    // 3) 우리 wrapper 가 동일 seed 로 keygen. 여기서는 ek **길이만** 확인한다 —
    //    ek byte 자체는 OpenSSL 것과 비교하지 않는다 (아래 6 의 ss 일치로 간접 검증).
    let (our_ek_bytes, our_dk_handle) = common::our_keygen(param, &openssl_seed);
    assert_eq!(our_ek_bytes.len(), param.ek_bytes());

    // 4) OpenSSL pubkey 추출 (5 의 encap 입력용 — ek 비교는 하지 않음).
    openssl(&[
        "pkey", "-in", &priv_pem,
        "-pubout",
        "-out", &pub_pem,
    ]);
    // OpenSSL ek 는 PEM SubjectPublicKeyInfo 형식. raw ek 직접 비교 (DER 끝의
    // EK_BYTES 와 대조) 는 OpenSSL ≥ 3.4 환경에서 검증한 뒤 추가할 후속 과제.

    // 5) OpenSSL encap on its own pub → ct + ss.
    openssl(&[
        "pkeyutl", "-encap",
        "-inkey", &pub_pem,
        "-pubin",
        "-out", &ct_bin,
        "-secret", &ss_oqs,
    ]);

    let ct_bytes = fs::read(&ct_bin).expect("read ct");
    let oqs_ss_bytes = fs::read(&ss_oqs).expect("read oqs ss");
    assert_eq!(ct_bytes.len(), param.ct_bytes(), "ct size");
    assert_eq!(oqs_ss_bytes.len(), 32, "ss size");

    // 6) 우리 wrapper decap 으로 동일 ct → ss 일치 (양 wrapper 가 동일 dk_seed 사용 했으므로).
    let our_ss = common::our_decap(&our_dk_handle, &ct_bytes);

    assert_eq!(
        &our_ss.as_bytes()[..],
        &oqs_ss_bytes[..],
        "{}: OpenSSL encap → our decap (동일 seed) → ss 일치 (wire format 호환)",
        param.name()
    );
}

#[test]
fn openssl_cli_cross_check_ml_kem_512() {
    cross_check_param(MlKemParam::Mlkem512);
}

#[test]
fn openssl_cli_cross_check_ml_kem_768() {
    cross_check_param(MlKemParam::Mlkem768);
}

#[test]
fn openssl_cli_cross_check_ml_kem_1024() {
    cross_check_param(MlKemParam::Mlkem1024);
}

/// OpenSSL 자체 round-trip — OpenSSL keygen → encap → decap → ss 일치
/// (OpenSSL 동작 자체 sanity, 우리 wrapper 무관).
#[test]
fn openssl_self_round_trip_sanity() {
    if !openssl_version_supports_mlkem() {
        eprintln!("⚠ OpenSSL ≥ 3.4 (ML-KEM 지원) 아님 → skip");
        return;
    }
    for param in ALL_PARAMS {
        let dir = TempDir::new(&format!("rt_{}", param.name()));
        let priv_pem = dir.file("priv.pem");
        let pub_pem = dir.file("pub.pem");
        let ct = dir.file("ct.bin");
        let ss_a = dir.file("ss_a.bin");
        let ss_b = dir.file("ss_b.bin");

        openssl(&["genpkey", "-algorithm", param.name(), "-out", &priv_pem]);
        openssl(&["pkey", "-in", &priv_pem, "-pubout", "-out", &pub_pem]);
        openssl(&[
            "pkeyutl", "-encap",
            "-inkey", &pub_pem, "-pubin",
            "-out", &ct,
            "-secret", &ss_a,
        ]);
        openssl(&[
            "pkeyutl", "-decap",
            "-inkey", &priv_pem,
            "-in", &ct,
            "-secret", &ss_b,
        ]);
        let a = fs::read(&ss_a).unwrap();
        let b = fs::read(&ss_b).unwrap();
        assert_eq!(a, b, "{}: OpenSSL self round-trip", param.name());
    }
}

/// Meta — OpenSSL 미설치/구버전 시 어떤 동작인지 명시.
#[test]
fn openssl_version_check_emits_clear_signal() {
    let supported = openssl_version_supports_mlkem();
    if !supported {
        eprintln!("ℹ OpenSSL ≥ 3.4 (ML-KEM 지원) 아님 또는 미설치 — 모든 cross-check skip 됨 (panic 없이).");
    }
    // 본 test 는 항상 통과 — 환경 정보 출력 목적.
}
