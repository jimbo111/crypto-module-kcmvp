//! KCAVP 검증 도구(러너 binary + 교차검증 스크립트)의 프로세스 수준 동작 테스트.
//!
//! 러너의 종료 코드와 "무엇을 SKIP/ERR 로 분류하는가" 는 lib 단위 테스트로는 볼 수 없다.
//! 이 파일은 실제 binary 를 임시 디렉터리에 대해 실행해 확인한다.
//!
//! 실행: `cargo test --features kcavp --test kcavp_tooling`
//! (`kcavp` feature 가 없으면 러너 binary 가 빌드되지 않으므로 파일 전체가 비활성.)
//! `kcavp_requests/` 실 요청 파일은 필요 없다 — 모든 입력은 인라인 합성.
#![cfg(feature = "kcavp")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// 테스트별 임시 디렉터리. drop 시 삭제.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "kcavp_tooling_{}_{}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("임시 디렉터리 생성");
        TempDir(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
    fn sub(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        fs::create_dir_all(&p).expect("하위 디렉터리 생성");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_bin(exe: &str, input: &Path, output: &Path) -> Output {
    Command::new(exe)
        .arg(input)
        .arg(output)
        .output()
        .expect("러너 실행")
}

fn describe(out: &Output) -> String {
    format!(
        "status={:?}\nstdout={}\nstderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

const DH_RUNNER: &str = env!("CARGO_BIN_EXE_dh_runner");
const ECDH_RUNNER: &str = env!("CARGO_BIN_EXE_ecdh_runner");

// ----------------------------------------------------------------------------
// KT-05: 출력 디렉터리를 만들 수 없을 때 패닉(101) 이 아니라 종료 코드 2.
// ----------------------------------------------------------------------------

#[test]
fn kex_runners_exit_2_when_output_dir_cannot_be_created() {
    let tmp = TempDir::new("outdir");
    let input = tmp.sub("in");
    // 일반 파일 아래에는 디렉터리를 만들 수 없다.
    let blocker = tmp.path().join("blocker");
    fs::write(&blocker, b"x").unwrap();
    let output = blocker.join("out");

    for exe in [DH_RUNNER, ECDH_RUNNER] {
        let out = run_bin(exe, &input, &output);
        assert_eq!(out.status.code(), Some(2), "{}\n{}", exe, describe(&out));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("panicked"), "{}\n{}", exe, describe(&out));
    }
}

// ----------------------------------------------------------------------------
// KT-06: drbg_runner 는 알 수 없는 cipher 헤더를 SKIP(종료 0) 이 아니라 ERR 로 본다.
// ----------------------------------------------------------------------------

const DRBG_RUNNER: &str = env!("CARGO_BIN_EXE_drbg_runner");

/// 인라인 AES-128 use DF / no PR 요청 1건. `cipher` 만 바꿔 헤더 손상을 흉내낸다.
fn drbg_req(cipher: &str) -> String {
    format!(
        "[{} use DF]\r\n[PredictionResistance = False]\r\n[EntropyInputLen = 128]\r\n\
         [NonceLen = 64]\r\n[PersonalizationStringLen = 0]\r\n[AdditionalInputLen = 0]\r\n\
         [ReturnedBitsLen = 128]\r\n\r\nCOUNT = 0\r\n\
         EntropyInput = 000102030405060708090A0B0C0D0E0F\r\nNonce = 0011223344556677\r\n\
         PersonalizationString = \r\nEntropyInputReseed = 101112131415161718191A1B1C1D1E1F\r\n\
         AdditionalInputReseed = \r\nAdditionalInput = \r\nAdditionalInput = \r\n\
         ReturnedBits = ?",
        cipher
    )
}

#[test]
fn drbg_runner_treats_unknown_cipher_header_as_error() {
    let tmp = TempDir::new("drbg_unknown");
    let input = tmp.sub("in");
    let output = tmp.sub("out");
    let name = "CTR_DRBG_(use DF)(no PR)_AES-512_KAT.req";
    fs::write(input.join(name), drbg_req("AES-512")).unwrap();

    let out = run_bin(DRBG_RUNNER, &input, &output);
    assert!(!out.status.success(), "손상된 헤더인데 종료 0\n{}", describe(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("ERR"),
        "{}",
        describe(&out)
    );
    assert!(!output.join(name.replace(".req", ".rsp")).exists());
}

/// 정상 입력은 종료 0 + `.rsp` 바이트 고정 (핀 — lib 테스트의 핀 값과 동일).
#[test]
fn drbg_runner_valid_inline_request_is_byte_stable() {
    let tmp = TempDir::new("drbg_ok");
    let input = tmp.sub("in");
    let output = tmp.sub("out");
    let name = "CTR_DRBG_(use DF)(no PR)_AES-128_KAT.req";
    let req = drbg_req("AES-128");
    fs::write(input.join(name), &req).unwrap();

    let out = run_bin(DRBG_RUNNER, &input, &output);
    assert!(out.status.success(), "{}", describe(&out));
    let rsp = fs::read_to_string(output.join(name.replace(".req", ".rsp"))).unwrap();
    let expected = req.replace(
        "ReturnedBits = ?",
        "ReturnedBits = 125F1DCF32882336EFF6B18140708D86",
    );
    assert_eq!(rsp, expected);
}

// ----------------------------------------------------------------------------
// KT-07: 처리 대상이 하나도 없으면 "Total OK=0" + 종료 0 이 아니라 종료 1.
// ----------------------------------------------------------------------------

const GCMVS_RUNNER: &str = env!("CARGO_BIN_EXE_gcmvs_runner");
const SHAVS_RUNNER: &str = env!("CARGO_BIN_EXE_shavs_runner");
const KCAVP_RUNNER: &str = env!("CARGO_BIN_EXE_kcavp_runner");
const LEA_RUNNER: &str = env!("CARGO_BIN_EXE_lea_runner");

#[test]
fn kex_runners_exit_nonzero_on_empty_input_dir() {
    for exe in [DH_RUNNER, ECDH_RUNNER] {
        let tmp = TempDir::new("kex_empty");
        let input = tmp.sub("in");
        let output = tmp.sub("out");
        let out = run_bin(exe, &input, &output);
        assert_eq!(out.status.code(), Some(1), "{}\n{}", exe, describe(&out));
    }
}

/// 입력 디렉터리에 다른 카테고리 파일만 있으면 (경로를 잘못 준 경우) 종료 1.
#[test]
fn runners_exit_nonzero_when_nothing_in_scope_was_processed() {
    // (러너, 그 러너의 대상이 아닌 파일명)
    let cases = [
        (DH_RUNNER, "AES-128_(ECB)_KAT.req"),
        (ECDH_RUNNER, "AES-128_(ECB)_KAT.req"),
        (DRBG_RUNNER, "AES-128_(ECB)_KAT.req"),
        (GCMVS_RUNNER, "AES-128_(ECB)_KAT.req"),
        (SHAVS_RUNNER, "AES-128_(ECB)_KAT.req"),
        (KCAVP_RUNNER, "SHA2-256_(Byte)_SMT.req"),
        (LEA_RUNNER, "AES-128_(ECB)_KAT.req"),
    ];
    for (i, (exe, name)) in cases.iter().enumerate() {
        let tmp = TempDir::new(&format!("scope{}", i));
        let input = tmp.sub("in");
        let output = tmp.sub("out");
        fs::write(input.join(name), b"KEY = 00\r\n").unwrap();
        let out = run_bin(exe, &input, &output);
        assert_eq!(out.status.code(), Some(1), "{}\n{}", exe, describe(&out));
    }
}

/// 디렉터리 순회는 심볼릭 링크를 따라가지 않는다 (디렉터리 링크 루프 방지).
#[cfg(unix)]
#[test]
fn kex_runner_does_not_follow_directory_symlinks() {
    let tmp = TempDir::new("symlink");
    let input = tmp.sub("in");
    let output = tmp.sub("out");
    fs::write(input.join("ECDH_(P-256)_PKV.req"), pkv_req()).unwrap();
    // 자기 자신을 가리키는 디렉터리 링크 — 따라가면 ELOOP 로 실패한다.
    std::os::unix::fs::symlink(&input, input.join("loop")).unwrap();

    for exe in [DH_RUNNER, ECDH_RUNNER] {
        let out = run_bin(exe, &input, &output);
        let want = if exe == ECDH_RUNNER { Some(0) } else { Some(1) };
        assert_eq!(out.status.code(), want, "{}\n{}", exe, describe(&out));
    }
}

const P256_GX: &str = "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296";
const P256_GY: &str = "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5";
const ONE_32: &str = "0000000000000000000000000000000000000000000000000000000000000001";

/// P-256 생성원 G (유효) + (1, 1) (곡선 밖) 두 점.
fn pkv_req() -> String {
    format!(
        "[P-256]\r\nQx = {}\r\nQy = {}\r\nResult = ?\r\n\r\nQx = {}\r\nQy = {}\r\nResult = ?",
        P256_GX, P256_GY, ONE_32, ONE_32
    )
}

// ----------------------------------------------------------------------------
// KT-08 / KT-09: 교차검증 스크립트는 "아무것도 검사하지 않고 종료 0" 이면 안 된다.
// 필요한 외부 도구(python3 / openssl)가 없으면 해당 테스트는 SKIP.
// ----------------------------------------------------------------------------

fn script(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts").join(name)
}

fn have(tool: &str, arg: &str) -> bool {
    let found = Command::new(tool)
        .arg(arg)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !found {
        eprintln!("SKIP: {} 없음", tool);
    }
    found
}

fn run_script(interp: &str, name: &str, args: &[&Path]) -> Output {
    Command::new(interp)
        .arg(script(name))
        .args(args)
        .output()
        .expect("스크립트 실행")
}

/// OpenSSL 파서가 받아들이는 DSA-style 파라미터 1 record (값의 수학적 유효성은 무관 —
/// 이 스크립트가 증명하는 것은 "well-formed" 뿐이다).
const PGT_OK: &str = "|P| = 2048\r\n|Q| = 224\r\n\r\nSeed = AB\r\nJ = 01\r\nCount = 1\r\n\
                      h = 02\r\nP = 17\r\nQ = 0B\r\nG = 04\r\n\r\n";

#[test]
fn dh_openssl_cross_check_fails_on_zero_coverage() {
    if !have("openssl", "version") || !have("python3", "--version") {
        return;
    }
    // (a) 빈 디렉터리 — 예전에는 `Files OK: 0, Files FAIL: 0` + 종료 0.
    let tmp = TempDir::new("ossl_empty");
    let out = run_script("bash", "dh_openssl_cross_check.sh", &[tmp.path()]);
    assert_eq!(out.status.code(), Some(1), "{}", describe(&out));

    // (d) record 가 하나도 파싱되지 않는 PGT 파일 — 예전에는 OK=0, FAIL=0 으로 통과.
    let tmp = TempDir::new("ossl_norecord");
    fs::write(tmp.path().join("DH_(P2048)(Q224)_PGT.rsp"), "|P| = 2048\r\n").unwrap();
    let out = run_script("bash", "dh_openssl_cross_check.sh", &[tmp.path()]);
    assert_eq!(out.status.code(), Some(1), "{}", describe(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("Files FAIL: 1"),
        "{}",
        describe(&out)
    );
}

#[test]
fn dh_openssl_cross_check_counts_failures_and_prints_summary() {
    if !have("openssl", "version") || !have("python3", "--version") {
        return;
    }
    // (b) P 가 hex 가 아닌 파일 — 예전에는 `set -e` 로 요약 출력 전에 스크립트가 죽었다.
    let tmp = TempDir::new("ossl_bad");
    fs::write(
        tmp.path().join("DH_(P2048)(Q224)_PGT.rsp"),
        PGT_OK.replace("P = 17", "P = ZZ"),
    )
    .unwrap();
    fs::write(tmp.path().join("DH_(P2048)(Q256)_PGT.rsp"), PGT_OK).unwrap();
    let out = run_script("bash", "dh_openssl_cross_check.sh", &[tmp.path()]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{}", describe(&out));
    assert!(
        stdout.contains("Files OK: 1") && stdout.contains("Files FAIL: 1"),
        "{}",
        describe(&out)
    );
}

#[test]
fn dh_openssl_cross_check_finds_files_in_subdirectories() {
    if !have("openssl", "version") || !have("python3", "--version") {
        return;
    }
    // (c) 문서의 사용 예는 상위 디렉터리(`target/kcavp_output`)를 넘긴다.
    let tmp = TempDir::new("ossl_sub");
    let sub = tmp.sub("Vendor_kex_I_0");
    fs::write(sub.join("DH_(P2048)(Q224)_PGT.rsp"), PGT_OK).unwrap();
    let out = run_script("bash", "dh_openssl_cross_check.sh", &[tmp.path()]);
    assert_eq!(out.status.code(), Some(0), "{}", describe(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("Files OK: 1, Files FAIL: 0"),
        "{}",
        describe(&out)
    );
}

// ----- KT-09: python 증거 스크립트 -----

/// `sympy` / `Crypto` import 가 실패하도록 만드는 stub 디렉터리 (PYTHONPATH 맨 앞에 둔다).
fn no_prime_oracle_path(tmp: &TempDir) -> PathBuf {
    let stub = tmp.sub("pystub");
    fs::write(stub.join("sympy.py"), "raise ImportError('stub: no sympy')\n").unwrap();
    fs::create_dir_all(stub.join("Crypto")).unwrap();
    fs::write(
        stub.join("Crypto/__init__.py"),
        "raise ImportError('stub: no pycryptodome')\n",
    )
    .unwrap();
    stub
}

fn run_py_with_path(name: &str, arg: &Path, pythonpath: &Path) -> Output {
    Command::new("python3")
        .arg(script(name))
        .arg(arg)
        .env("PYTHONPATH", pythonpath)
        .output()
        .expect("python3 실행")
}

/// p=23, q=11, g=4 장난감 군: KTB1 = 4^3 = 18, KTA1 = 4^5 = 12, KAB = 12^3 = 3 (mod 23).
const TOY_KAT_RSP: &str = "PLen = 2048\r\nQLen = 224\r\n\r\nP = 17\r\nQ = 0B\r\nG = 04\r\n\
                           rB = 03\r\nKTA1 = 0C\r\nKTB1 = 12\r\nKAB = 03";
const TOY_PVT_RSP: &str = "|P| = 2048\r\n|Q| = 224\r\n\r\nP = 17\r\nQ = 0B\r\nG = 04\r\n\
                           IsPrime(P) = PRIME\r\nIsPrime(Q) = PRIME\r\nIsValid(G) = SUCCESS";

#[test]
fn dh_python_checks_fail_on_zero_coverage() {
    if !have("python3", "--version") {
        return;
    }
    // 빈 디렉터리 — 예전에는 `Files: 0 ... Failed: 0` / `0/0 records OK` + 종료 0.
    let tmp = TempDir::new("py_empty");
    for name in ["dh_cross_check.py", "dh_pgt_ttak_check.py"] {
        let out = run_script("python3", name, &[tmp.path()]);
        assert_eq!(out.status.code(), Some(1), "{}\n{}", name, describe(&out));
    }
    // record 가 하나도 없는 파일도 통과가 아니다.
    let tmp = TempDir::new("py_norecord");
    fs::write(tmp.path().join("DH_(P2048)(Q224)_KAT.rsp"), "PLen = 2048\r\n").unwrap();
    let out = run_script("python3", "dh_cross_check.py", &[tmp.path()]);
    assert_eq!(out.status.code(), Some(1), "{}", describe(&out));
}

/// KAT 는 `pow()` 만 쓰므로 소수 판정 oracle 없이도 검사된다 (핀).
#[test]
fn dh_cross_check_kat_needs_no_prime_oracle() {
    if !have("python3", "--version") {
        return;
    }
    let tmp = TempDir::new("py_kat");
    let stub = no_prime_oracle_path(&tmp);
    let dir = tmp.sub("rsp");
    fs::write(dir.join("DH_(P2048)(Q224)_KAT.rsp"), TOY_KAT_RSP).unwrap();
    let out = run_py_with_path("dh_cross_check.py", &dir, &stub);
    assert_eq!(out.status.code(), Some(0), "{}", describe(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("Files: 1, Records: 1, Failed: 0"),
        "{}",
        describe(&out)
    );
    // 틀린 KAB 는 여전히 실패.
    fs::write(
        dir.join("DH_(P2048)(Q224)_KAT.rsp"),
        TOY_KAT_RSP.replace("KAB = 03", "KAB = 04"),
    )
    .unwrap();
    let out = run_py_with_path("dh_cross_check.py", &dir, &stub);
    assert_eq!(out.status.code(), Some(1), "{}", describe(&out));
}

/// PVT/PGT 파일이 있는데 소수 판정 oracle 이 없으면 "0 records, 종료 0" 이 아니라 종료 3.
#[test]
fn dh_python_checks_exit_3_without_prime_oracle() {
    if !have("python3", "--version") {
        return;
    }
    let tmp = TempDir::new("py_nooracle");
    let stub = no_prime_oracle_path(&tmp);
    let dir = tmp.sub("rsp");
    fs::write(dir.join("DH_(P2048)(Q224)_KAT.rsp"), TOY_KAT_RSP).unwrap();
    fs::write(dir.join("DH_(P2048)(Q224)_PVT.rsp"), TOY_PVT_RSP).unwrap();
    let out = run_py_with_path("dh_cross_check.py", &dir, &stub);
    assert_eq!(out.status.code(), Some(3), "{}", describe(&out));

    let dir = tmp.sub("pgt");
    fs::write(dir.join("DH_(P2048)(Q224)_PGT.rsp"), PGT_OK).unwrap();
    let out = run_py_with_path("dh_pgt_ttak_check.py", &dir, &stub);
    assert_eq!(out.status.code(), Some(3), "{}", describe(&out));
}

#[test]
fn ttak_pgt_verify_requires_vector_file_argument() {
    if !have("python3", "--version") {
        return;
    }
    // 예전에는 저장소에 없는 `/tmp/kcdsa_ref/...` 를 하드코딩 → traceback.
    let out = Command::new("python3")
        .arg(script("ttak_pgt_verify.py"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", describe(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("사용법"),
        "{}",
        describe(&out)
    );
    let tmp = TempDir::new("ttak");
    let missing = tmp.path().join("nope.go");
    let out = run_script("python3", "ttak_pgt_verify.py", &[&missing]);
    assert_eq!(out.status.code(), Some(2), "{}", describe(&out));
    // 벡터가 하나도 파싱되지 않는 파일도 통과가 아니다.
    let empty = tmp.path().join("empty.go");
    fs::write(&empty, "package kcdsa\n").unwrap();
    let out = run_script("python3", "ttak_pgt_verify.py", &[&empty]);
    assert_eq!(out.status.code(), Some(2), "{}", describe(&out));
}

/// FIPS-197 Appendix C.1 AES-128 ECB.
const XCHECK_AES_CASE: &str = r#"{"t":"blk","alg":"aes","ks":16,"mode":"ecb","key":"000102030405060708090a0b0c0d0e0f","pt":"00112233445566778899aabbccddeeff","ct":"69c4e0d86a7b0430d8cdb78070b4c55a"}"#;
/// SEED CFB1 케이스 — SEED oracle 이 없는 환경에서는 검사할 수 없다 (ct 값은 무의미).
const XCHECK_SEED_CFB1_CASE: &str = r#"{"t":"blk","alg":"seed","ks":16,"mode":"cfb1","bits":8,"key":"000102030405060708090a0b0c0d0e0f","iv":"00000000000000000000000000000000","pt":"00","ct":"00"}"#;

#[test]
fn xcheck_diff_empty_input_is_not_all_ok() {
    if !have("python3", "--version") || !py_has_cryptography() {
        return;
    }
    let tmp = TempDir::new("xc_empty");
    let cases = tmp.path().join("cases.jsonl");
    fs::write(&cases, "\n").unwrap();
    let out = run_script("python3", "xcheck_diff.py", &[&cases]);
    assert_eq!(out.status.code(), Some(1), "{}", describe(&out));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("ALL OK"));

    // 정상 1 건은 그대로 통과 (핀).
    fs::write(&cases, XCHECK_AES_CASE).unwrap();
    let out = run_script("python3", "xcheck_diff.py", &[&cases]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}", describe(&out));
    assert!(stdout.contains("checked 1 cases") && stdout.contains("ALL OK"), "{}", describe(&out));

    // 틀린 ct 는 여전히 실패.
    fs::write(&cases, XCHECK_AES_CASE.replace("69c4", "0000")).unwrap();
    let out = run_script("python3", "xcheck_diff.py", &[&cases]);
    assert_eq!(out.status.code(), Some(1), "{}", describe(&out));
}

fn py_has_cryptography() -> bool {
    let ok = Command::new("python3")
        .args(["-c", "import cryptography"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !ok {
        eprintln!("SKIP: python cryptography 없음");
    }
    ok
}

/// SEED oracle 이 없으면 SEED 케이스는 "검사됨" 으로 세지 않고 skipped 로 보고한다.
/// (예전: CFB1 은 `Cipher(None, …)` 로 크래시, 나머지 모드는 조용히 통과로 집계.)
#[test]
fn xcheck_diff_reports_seed_cases_as_skipped_without_oracle() {
    if !have("python3", "--version") || !py_has_cryptography() {
        return;
    }
    let tmp = TempDir::new("xc_seed");
    let cases = tmp.path().join("cases.jsonl");
    let seed_ecb = XCHECK_SEED_CFB1_CASE
        .replace(r#""mode":"cfb1","bits":8,"#, r#""mode":"ecb","#)
        .replace(r#""pt":"00","ct":"00""#, &format!(r#""pt":"{0}","ct":"{0}""#, "00".repeat(16)));
    fs::write(
        &cases,
        format!("{}\n{}\n{}\n", XCHECK_AES_CASE, XCHECK_SEED_CFB1_CASE, seed_ecb),
    )
    .unwrap();
    // 스크립트를 모듈로 불러 SEED oracle 을 제거한 뒤 main() 실행.
    let driver = "import importlib.util, sys\n\
                  spec = importlib.util.spec_from_file_location('xcheck_diff', sys.argv[1])\n\
                  m = importlib.util.module_from_spec(spec)\n\
                  spec.loader.exec_module(m)\n\
                  m.SEED_ALG = None\n\
                  sys.argv = [sys.argv[1], sys.argv[2]]\n\
                  m.main()\n";
    let out = Command::new("python3")
        // 모듈로 import 하므로 그대로 두면 `scripts/__pycache__/` 가 작업 트리에 생긴다.
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg("-c")
        .arg(driver)
        .arg(script("xcheck_diff.py"))
        .arg(&cases)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}", describe(&out));
    assert!(
        stdout.contains("checked 1 cases") && stdout.contains("skipped=2"),
        "{}",
        describe(&out)
    );
}

/// 정상 입력의 `.rsp` 바이트와 종료 코드는 그대로 (핀). 하위 디렉터리 구조도 미러링.
#[test]
fn ecdh_runner_pkv_output_is_byte_stable() {
    let tmp = TempDir::new("pkv");
    let input = tmp.sub("in");
    let output = tmp.sub("out");
    fs::create_dir_all(input.join("Vendor_kex_I_0")).unwrap();
    fs::write(input.join("Vendor_kex_I_0/ECDH_(P-256)_PKV.req"), pkv_req()).unwrap();
    // 대상이 아닌 파일은 SKIP 으로만 집계되고 종료 코드에 영향 없음.
    fs::write(input.join("AES-128_(ECB)_KAT.req"), b"KEY = 00\r\n").unwrap();

    let out = run_bin(ECDH_RUNNER, &input, &output);
    assert_eq!(out.status.code(), Some(0), "{}", describe(&out));
    let rsp = fs::read_to_string(output.join("Vendor_kex_I_0/ECDH_(P-256)_PKV.rsp")).unwrap();
    let expected = format!(
        "[P-256]\r\nQx = {}\r\nQy = {}\r\nResult = P\r\n\r\nQx = {}\r\nQy = {}\r\nResult = F",
        P256_GX, P256_GY, ONE_32, ONE_32
    );
    assert_eq!(rsp, expected);
}

// ----------------------------------------------------------------------------
// r5 (입력 견고성): 손상된 `.req` 가 "OK" 로 보고되면 안 된다.
// 정상 입력의 `.rsp` 바이트는 기존 핀 값 (lib 테스트 / POST KAT 상수) 과 같아야 한다.
// ----------------------------------------------------------------------------

/// 한 파일만 든 입력 디렉터리에 대해 러너를 돌리고 (종료 상태, `.rsp` 내용) 을 돌려준다.
fn run_single(exe: &str, tag: &str, name: &str, req: &[u8]) -> (Output, Option<Vec<u8>>) {
    let tmp = TempDir::new(tag);
    let input = tmp.sub("in");
    let output = tmp.sub("out");
    fs::write(input.join(name), req).unwrap();
    let out = run_bin(exe, &input, &output);
    let rsp = fs::read(output.join(name.replace(".req", ".rsp"))).ok();
    (out, rsp)
}

fn assert_rejected(exe: &str, tag: &str, name: &str, req: &[u8], needle: &str) {
    let (out, rsp) = run_single(exe, tag, name, req);
    assert!(!out.status.success(), "손상 입력인데 종료 0\n{}", describe(&out));
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!all.contains("panicked"), "{}", describe(&out));
    assert!(all.contains(needle), "'{}' 없음\n{}", needle, describe(&out));
    assert!(rsp.is_none(), "손상 입력인데 .rsp 가 만들어짐");
}

// ----- (1) DH PGT: 빈/손상 요청과 과대 개수 -----

const DH_PGT_NAME: &str = "DH_(P2048)(Q224)_PGT.req";

#[test]
fn dh_runner_rejects_empty_or_corrupt_pgt_request() {
    // 예전에는 Seed 줄이 없으면 무조건 10 record 를 생성하고 OK.
    assert_rejected(DH_RUNNER, "pgt_empty", DH_PGT_NAME, b"", "PGT");
    assert_rejected(DH_RUNNER, "pgt_blank", DH_PGT_NAME, b"\r\n\r\n", "PGT");
    assert_rejected(DH_RUNNER, "pgt_garbage", DH_PGT_NAME, b"\x00\xFF\xFEnot a request\r\n", "PGT");
    // 헤더가 파일명과 다른 길이를 말함.
    assert_rejected(DH_RUNNER, "pgt_mismatch", DH_PGT_NAME, b"|P| = 3072\r\n|Q| = 256\r\n\r\n", "PGT");
}

#[test]
fn dh_runner_rejects_pgt_request_over_the_record_cap() {
    let req = format!("|P| = 2048\r\n|Q| = 224\r\n\r\n{}", "Seed = ?\r\n\r\n".repeat(101));
    assert_rejected(DH_RUNNER, "pgt_cap", DH_PGT_NAME, req.as_bytes(), "허용 범위");
}

// ----- (4) DH KAT/PVT: 모르는 필드 이름 -----

// NSR `DH_(P2048)(Q224)_KAT.req` 첫 record 와 그 기대 출력 — `src/core/self_test.rs`
// `dh_kat()` 의 POST 상수와 같은 값 (Python `pow` 교차검증).
const DH_P: &str = "D7C7A46FFA38EBCCDAF540540F0C4A95F3D5F867990724C403C90C8D38C84B7FC39C7CECF1E94F1DDA813B119072ED58AB132ABE5D30A828861AE733C8D9D936E0078200BF1DD7D9D391AC7A74BF5B900688D326BA78BDC9B488440F942F39F6B1D6BEDFA70E5681E3EF555970932DE95004016AF533385B4D23598E7ECDAC624A6F53DA751AD69B06D990BCA06DF909E4EE915F2B54D5823D0A07AB7D8AC0A9AD1B49648925A242820C030F37A1D5F7603D0D94C34F5D901A5586DFCF576F69E442B4C22829DC5FFA85E7B39193D9981C974485C613C6D0DCF826700ED9D9CBCD96553C699E6ACCBD95D8E6DB02D7A616C276FB8FE6F642505F23173C204BB7";
const DH_Q: &str = "D6258E460522542E1CEDAF87114D64DBFAB12211601D776402D597D1";
const DH_G: &str = "29CD7BF7D86609B0A7D88CDEC859329FD10B233205E88A9F7715FFBCFAEC6A8C03EAE9535CD1AB28A7F5334CE5428224D323BEE6CE28C2DBDEC0524301E21A70F1DB09A2ADFCFD950C5B773EE2E1A8CB4EEB7D7F2C1493F8D22A6A161018F5CD85DFC81971B2B2A059FB09493AEAF94B80E3565A216F0859737ED57C297350AD3EB4549C76F8C5055A3D11C48E733FD588E58605D3468A65F7EDE91FD39CF3DC4048B6835F6E8FBB2A6060A924340F6D3B8573FEBA3DC178ED655AF32B362131AAA9F55000914FE9C5BBEA2A8FF613139024B8B83571967472F75C944144425CB533F9162138F7466A4A80F30D1E9A95D27F0322AA0F69EE06AF388A90F51505";
const DH_RB: &str = "730B0AB3E9C6A362C51DF46C569E9CAF013AE3A08C6FCF3A090D70BC";
const DH_KTA1: &str = "2AADBE3FC16B779C27A3F2D95EEB45080853392FFDBC2D1188CA26D52E01F3B3D8863E62CF2B5FBDA73BED671915078B9BF7599C12D11B3AB16A6E078EFF308EF632ABD578DD5B1DAF9CCB12DEB1E6BD61660C5375CF7B45010B12EC05BF3F77E074A43BA2F31319E6A9BDCBEA1FCBF0BF7484525BF25DCD26ED10921033B7B05A172DE5A732AC50228F569708CC55E867FEBA3D556941964523583203F86CAA4D84FD4183F9081E7B1DF808CA29982D0C7A3D50D02E507CA6EC846ED728D63FF2A49503D8FE1F7B26152BC5D25D78B4F5B2A9BF08AAABA5D8C9713A31781431218AF31C83C186BC74B81F10484DC8E0E1DA9647B2D827AA10F43F601A75BC50";
const DH_KTB1: &str = "880EAD6BB1335EB10A91813F8CB9683E4F5823DEC77FAA78315B65842B087B521C4790F8BA30003E371C582FCE558E17B99CE3EC8E50DB1A96F6ED5A120D641FB4FA4372349DC6A44959E22948C5E96182D25552E61D4150487F1599C460881314971CE6E3FBB3BC639135F076CD7012839191849F5040E0AFADA50FEC696D20FA85D1FDA04E6E963D7B45B3ECCA25F55D7C348237FAC5DD928FB53A308DBDB9EC3EC00D328EDA1C96E0B7E674754E30E6668FF28D260C7332F5FBBA69229375D247281441ED86D9D9973B74A7433732AF37268B3CD04358B2D2CA058F3E818DE96A4DE166D2D78432CBB4BFB35420D205312AAF1CA05F1FEEF8B1CC68AF2302";
const DH_KAB: &str = "A238B3824195B0AFB22F22CA9670ECAA2E5A9BBDE3A9189A6DB9D759ECD9439624524993B8B928AAEFAB2C93F17228DEF08B24B0219B7C279A42523287C91627B4207D5EF166C4CFA78CF8145AADC01D4324614CE405D087F2935FEBF17F3966F64A74015B909D73EDA0B7EC0C37EFA7E13670C24410B29C4A02756D1E5733ACBEBA6BB30A3CF585B0CED40DDC7FED2B48591DD4F223A707C51E5EC40B0CA60088CCA34991DF2C2CEE210C2AB04850FC204F38623744875EA43E1EE2331068F1B6875F48EB794CA66FB40980B9CC0CC814E9B0BBA969AF27518878DB6F3887405E0BFF6C4C2B2F1E8C0FAD4AC746CFD289152B5193FEE775A61300C91DAAFD87";

const DH_KAT_NAME: &str = "DH_(P2048)(Q224)_KAT.req";
const DH_PVT_NAME: &str = "DH_(P2048)(Q224)_PVT.req";

/// 같은 record 를 두 번 (둘째는 P/Q/G 재기재) — 출력 필드 `?` 포함, 마지막 줄 CRLF 없음.
fn dh_kat_req() -> String {
    let rec = format!(
        "P = {}\r\nQ = {}\r\nG = {}\r\nrB = {}\r\nKTA1 = {}\r\nKTB1 = ?\r\nKAB = ?",
        DH_P, DH_Q, DH_G, DH_RB, DH_KTA1
    );
    format!("PLen = 2048\r\nQLen = 224\r\n\r\n{}\r\n\r\n{}", rec, rec)
}

fn dh_pvt_req() -> String {
    let rec = format!("P = {}\r\nQ = {}\r\nG = {}", DH_P, DH_Q, DH_G);
    // 둘째 record: G 를 1 로 바꿔 (부분군 생성원 아님) FAILED 경로도 고정.
    let bad_g = format!("{}01", "00".repeat(255));
    format!(
        "|P| = 2048\r\n|Q| = 224\r\n\r\n{}\r\n\r\nP = {}\r\nQ = {}\r\nG = {}",
        rec, DH_P, DH_Q, bad_g
    )
}

#[test]
fn dh_runner_kat_output_is_byte_stable() {
    let (out, rsp) = run_single(DH_RUNNER, "dh_kat_ok", DH_KAT_NAME, dh_kat_req().as_bytes());
    assert_eq!(out.status.code(), Some(0), "{}", describe(&out));
    let rec = format!(
        "P = {}\r\nQ = {}\r\nG = {}\r\nrB = {}\r\nKTA1 = {}\r\nKTB1 = {}\r\nKAB = {}",
        DH_P, DH_Q, DH_G, DH_RB, DH_KTA1, DH_KTB1, DH_KAB
    );
    let expected = format!("PLen = 2048\r\nQLen = 224\r\n\r\n{}\r\n\r\n{}", rec, rec);
    assert_eq!(String::from_utf8(rsp.expect(".rsp")).unwrap(), expected);
}

#[test]
fn dh_runner_pvt_output_is_byte_stable() {
    let (out, rsp) = run_single(DH_RUNNER, "dh_pvt_ok", DH_PVT_NAME, dh_pvt_req().as_bytes());
    assert_eq!(out.status.code(), Some(0), "{}", describe(&out));
    let bad_g = format!("{}01", "00".repeat(255));
    let expected = format!(
        "|P| = 2048\r\n|Q| = 224\r\n\r\nP = {}\r\nQ = {}\r\nG = {}\r\n\
         IsPrime(P) = PRIME\r\nIsPrime(Q) = PRIME\r\nIsValid(G) = SUCCESS\r\n\r\n\
         P = {}\r\nQ = {}\r\nG = {}\r\n\
         IsPrime(P) = PRIME\r\nIsPrime(Q) = PRIME\r\nIsValid(G) = FAILED",
        DH_P, DH_Q, DH_G, DH_P, DH_Q, bad_g
    );
    assert_eq!(String::from_utf8(rsp.expect(".rsp")).unwrap(), expected);
}

#[test]
fn dh_runner_rejects_misspelled_field_names() {
    // KAT: 둘째 record 의 마지막 필드 오타 → 예전에는 1 record 짜리 .rsp 를 OK 로 보고.
    let req = dh_kat_req();
    let cut = req.rfind("KTA1 = ").unwrap();
    let bad = format!("{}KTA = {}", &req[..cut], &req[cut + "KTA1 = ".len()..]);
    assert_rejected(DH_RUNNER, "dh_kat_typo", DH_KAT_NAME, bad.as_bytes(), "알 수 없는 필드");

    // PVT: 둘째 record 의 `G` 오타 → 예전에는 1 record 짜리 .rsp 를 OK 로 보고.
    let req = dh_pvt_req();
    let cut = req.rfind("G = ").unwrap();
    let bad = format!("{}GG = {}", &req[..cut], &req[cut + "G = ".len()..]);
    assert_rejected(DH_RUNNER, "dh_pvt_typo", DH_PVT_NAME, bad.as_bytes(), "알 수 없는 필드");
}

#[test]
fn dh_runner_rejects_truncated_last_record() {
    let req = dh_kat_req();
    let bad = &req[..req.rfind("KTA1 = ").unwrap()];
    assert_rejected(DH_RUNNER, "dh_kat_cut", DH_KAT_NAME, bad.as_bytes(), "KTA1 없음");

    let req = dh_pvt_req();
    let bad = &req[..req.rfind("G = ").unwrap()];
    assert_rejected(DH_RUNNER, "dh_pvt_cut", DH_PVT_NAME, bad.as_bytes(), "G 없음");
}

// ----- (2) MCT: seed record 는 정확히 1 개 -----

const MCT_NAME: &str = "AES-128_(ECB)_MCT.req";
/// `src/kcavp/mct.rs` 의 핀 seed (`pin_seed`) 와 같은 KEY/PT.
const MCT_REQ: &str = "COUNT = 0\r\nKEY = 030A11181F262D343B424950575E656C\r\n\
                       PT = 101316191C1F2225282B2E3134373A3D\r\nCT = ?";

#[test]
fn kcavp_runner_mct_output_is_byte_stable() {
    let (out, rsp) = run_single(KCAVP_RUNNER, "mct_ok", MCT_NAME, MCT_REQ.as_bytes());
    assert_eq!(out.status.code(), Some(0), "{}", describe(&out));
    let rsp = rsp.expect(".rsp");
    let digest: String = crypto_module::core::hash::sha256(&rsp)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect();
    // `mct.rs` PIN_AES128[ECB] — KCAVP 채점 PASS 당시 코드에서 캡처한 값.
    assert_eq!(digest, "5264d2c474d2c2099e2f230d6b8732eb2e59519381f3b39b8985b6cece1c2481");
}

#[test]
fn kcavp_runner_rejects_mct_request_with_extra_records() {
    // 예전에는 둘째 record 를 조용히 버리고 첫 record 만으로 OK.
    let req = format!(
        "{}\r\n\r\nCOUNT = 1\r\nKEY = 000102030405060708090A0B0C0D0E0F\r\n\
         PT = 00112233445566778899AABBCCDDEEFF\r\nCT = ?",
        MCT_REQ
    );
    assert_rejected(KCAVP_RUNNER, "mct_two", MCT_NAME, req.as_bytes(), "MCT");
}

// ----- (3) ECDH KPG: 개수는 기대한 모양에서만 -----

const KPG_NAME: &str = "ECDH_(P-256)_KPG.req";

/// 실 NSR KPG `.req` 모양: `[P-256]` + cp949 "시험기관에 N개의 키쌍을 생성하여 제출하시기 바랍니다."
fn kpg_req(count: &str) -> Vec<u8> {
    let mut b = b"[P-256]\r\n\xBD\xC3\xC7\xE8\xB1\xE2\xB0\xFC\xBF\xA1 ".to_vec();
    b.extend_from_slice(count.as_bytes());
    b.extend_from_slice(b"\xB0\xB3\xC0\xC7 \xC5\xB0\xBD\xD6\xC0\xBB \xBB\xFD\xBC\xBA\xC7\xCF\xBF\xA9 ");
    b.extend_from_slice(b"\xC1\xA6\xC3\xE2\xC7\xCF\xBD\xC3\xB1\xE2 \xB9\xD9\xB6\xF8\xB4\xCF\xB4\xD9.\r\n");
    b
}

#[test]
fn ecdh_runner_kpg_real_shape_yields_requested_count() {
    let (out, rsp) = run_single(ECDH_RUNNER, "kpg_ok", KPG_NAME, &kpg_req("15"));
    assert_eq!(out.status.code(), Some(0), "{}", describe(&out));
    let rsp = String::from_utf8(rsp.expect(".rsp")).unwrap();
    // 키쌍은 무작위 — 구조 (헤더, record 수, 줄 길이, 종결) 만 고정.
    assert!(rsp.starts_with("[P-256]\r\n\r\nd = "), "{}", rsp);
    assert!(rsp.ends_with("\r\n\r\n") && !rsp.ends_with("\r\n\r\n\r\n"));
    let blocks: Vec<&str> = rsp["[P-256]\r\n\r\n".len()..rsp.len() - 4].split("\r\n\r\n").collect();
    assert_eq!(blocks.len(), 15);
    for b in blocks {
        let lines: Vec<&str> = b.split("\r\n").collect();
        assert_eq!(lines.len(), 3, "{}", b);
        for (line, key) in lines.iter().zip(["d = ", "Qx = ", "Qy = "]) {
            assert!(line.starts_with(key) && line.len() == key.len() + 64, "{}", line);
        }
    }
}

#[test]
fn ecdh_runner_rejects_kpg_count_shadowed_by_curve_name() {
    // 괄호 없는 곡선 이름 — 예전에는 256 개를 생성하고 OK.
    assert_rejected(ECDH_RUNNER, "kpg_curve", KPG_NAME, b"P-256 ... 15\r\n", "KPG");
    assert_rejected(ECDH_RUNNER, "kpg_empty", KPG_NAME, b"", "KPG");
}
