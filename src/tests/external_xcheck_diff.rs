//! 무작위 차분(differential) 교차검증 — 우리 구현 vs 외부 신뢰 라이브러리.
//!
//! 기존 `external_xcheck.rs` 는 **고정 벡터** 기반. 본 모듈은 결정적 PRNG 로
//! 무작위 케이스를 생성해 KAT 가 커버하지 못하는 지대(임의 길이, 임의 파라미터,
//! 경계 길이, 스트리밍 청크 분할)를 훑는다. 우리 출력을 JSONL 로 기록 후
//! `scripts/xcheck_diff.py` (Python cryptography / OpenSSL CLI / python-ecdsa)
//! 가 독립 재계산·비교한다.
//!
//! 실행: `cargo test --lib --features external-xcheck external_xcheck_diff`
//! 환경: `XCHECK_SEED` (기본 0x9E3779B97F4A7C15), `XCHECK_ITERS` (기본 6 — 케이스
//! 수 배율). openssl / python3+cryptography 부재 시 graceful skip.
//!
//! 외부 oracle 이 없는 LEA / HIGHT 는 `mode_recomposition_all_families` 가
//! 순진(naive) 모드 재조립 구현과 대조한다 — ECB 코어는 KCAVP 채점 PASS 로 확인되었으므로
//! 모드 배선(wiring) 층을 독립 검증하는 효과.

use std::io::Write as IoWrite;
use std::process::{Command, Stdio};

// ---------------------------------------------------------------------------
// 결정적 PRNG (xorshift64*) — 재현 가능한 무작위 케이스
// ---------------------------------------------------------------------------

struct Xs(u64);

impl Xs {
    fn new() -> Self {
        let seed = std::env::var("XCHECK_SEED")
            .ok()
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0x9E37_79B9_7F4A_7C15);
        Xs(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 32) as u8).collect()
    }
    /// [lo, hi] 범위 정수
    fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + (self.next() as usize) % (hi - lo + 1)
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[(self.next() as usize) % xs.len()]
    }
}

fn iters() -> usize {
    std::env::var("XCHECK_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(6)
}

fn hexstr(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

// ---------------------------------------------------------------------------
// 도구 가용성 + python 검증 실행
// ---------------------------------------------------------------------------

fn have(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn python_crypto_ok() -> bool {
    have("python3", &["-c", "import cryptography"])
}

fn openssl_aria_ok() -> bool {
    let mut child = match Command::new("openssl")
        .args(["enc", "-aria-128-ecb", "-K", &"00".repeat(16), "-nopad", "-nosalt"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    let _ = child.stdin.take().unwrap().write_all(&[0u8; 16]);
    child.wait().map(|s| s.success()).unwrap_or(false)
}

/// JSONL 케이스 파일을 python 검증기로 전달. 실패 시 stdout/stderr 포함 panic.
fn run_verifier(name: &str, lines: &[String]) {
    // 프로세스마다 다른 디렉터리 — 고정 경로를 쓰면 여러 작업 트리가 동시에 이 시험을 돌릴 때
    // 서로의 케이스 파일을 덮어써 거짓 불일치가 난다 (2026-12 실측 2 회).
    let dir = std::env::temp_dir().join(format!("crypto-module-xcheck-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{name}.jsonl"));
    std::fs::write(&path, lines.join("\n")).unwrap();

    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/xcheck_diff.py");
    let out = Command::new("python3")
        .arg(script)
        .arg(&path)
        .output()
        .expect("spawn python3");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "xcheck_diff.py 불일치 검출 ({name}):\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
    );
    eprintln!("[{name}] {}", stdout.trim());
}

// ---------------------------------------------------------------------------
// 패밀리 어댑터 — 가족별 메서드 이름 차이(AES: encrypt_ecb / 나머지: ecb_encrypt)를
// uni-trait 로 통일
// ---------------------------------------------------------------------------

trait UniModes {
    fn ecb_e(&self, d: &[u8]) -> Result<Vec<u8>, &'static str>;
    fn ecb_d(&self, d: &[u8]) -> Result<Vec<u8>, &'static str>;
    fn cbc_e(&self, d: &[u8], iv: &[u8; 16]) -> Vec<u8>;
    fn cbc_d(&self, d: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str>;
    fn cbcn_e(&self, d: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str>;
    fn cbcn_d(&self, d: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str>;
    fn ctr(&self, d: &[u8], iv: &[u8; 16]) -> Vec<u8>;
    fn ofb(&self, d: &[u8], iv: &[u8; 16]) -> Vec<u8>;
    fn cfb_e(&self, d: &[u8], iv: &[u8; 16], sb: usize) -> Result<Vec<u8>, &'static str>;
    fn cfb_d(&self, d: &[u8], iv: &[u8; 16], sb: usize) -> Result<Vec<u8>, &'static str>;
    fn cfb1_e(&self, bits: &[u8], n: usize, iv: &[u8; 16]) -> Result<Vec<u8>, &'static str>;
    fn cfb1_d(&self, bits: &[u8], n: usize, iv: &[u8; 16]) -> Result<Vec<u8>, &'static str>;
    fn block_e(&self, b: &[u8; 16]) -> [u8; 16];
}

macro_rules! impl_uni_aes {
    ($ty:ty) => {
        impl UniModes for $ty {
            fn ecb_e(&self, d: &[u8]) -> Result<Vec<u8>, &'static str> { self.encrypt_ecb(d) }
            fn ecb_d(&self, d: &[u8]) -> Result<Vec<u8>, &'static str> { self.decrypt_ecb(d) }
            fn cbc_e(&self, d: &[u8], iv: &[u8; 16]) -> Vec<u8> { self.cbc_encrypt(d, iv) }
            fn cbc_d(&self, d: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> { self.cbc_decrypt(d, iv) }
            fn cbcn_e(&self, d: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> { self.cbc_encrypt_nopad(d, iv) }
            fn cbcn_d(&self, d: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> { self.cbc_decrypt_nopad(d, iv) }
            fn ctr(&self, d: &[u8], iv: &[u8; 16]) -> Vec<u8> { self.ctr_crypt(d, iv) }
            fn ofb(&self, d: &[u8], iv: &[u8; 16]) -> Vec<u8> { self.ofb_crypt(d, iv) }
            fn cfb_e(&self, d: &[u8], iv: &[u8; 16], sb: usize) -> Result<Vec<u8>, &'static str> { self.cfb_encrypt(d, iv, sb) }
            fn cfb_d(&self, d: &[u8], iv: &[u8; 16], sb: usize) -> Result<Vec<u8>, &'static str> { self.cfb_decrypt(d, iv, sb) }
            fn cfb1_e(&self, bits: &[u8], n: usize, iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> { self.cfb1_encrypt(bits, n, iv) }
            fn cfb1_d(&self, bits: &[u8], n: usize, iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> { self.cfb1_decrypt(bits, n, iv) }
            fn block_e(&self, b: &[u8; 16]) -> [u8; 16] { self.encrypt_block(b) }
        }
    };
}

macro_rules! impl_uni_std {
    ($ty:ty) => {
        impl UniModes for $ty {
            fn ecb_e(&self, d: &[u8]) -> Result<Vec<u8>, &'static str> { self.ecb_encrypt(d) }
            fn ecb_d(&self, d: &[u8]) -> Result<Vec<u8>, &'static str> { self.ecb_decrypt(d) }
            fn cbc_e(&self, d: &[u8], iv: &[u8; 16]) -> Vec<u8> { self.cbc_encrypt(d, iv) }
            fn cbc_d(&self, d: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> { self.cbc_decrypt(d, iv) }
            fn cbcn_e(&self, d: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> { self.cbc_encrypt_nopad(d, iv) }
            fn cbcn_d(&self, d: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> { self.cbc_decrypt_nopad(d, iv) }
            fn ctr(&self, d: &[u8], iv: &[u8; 16]) -> Vec<u8> { self.ctr_crypt(d, iv) }
            fn ofb(&self, d: &[u8], iv: &[u8; 16]) -> Vec<u8> { self.ofb_crypt(d, iv) }
            fn cfb_e(&self, d: &[u8], iv: &[u8; 16], sb: usize) -> Result<Vec<u8>, &'static str> { self.cfb_encrypt(d, iv, sb) }
            fn cfb_d(&self, d: &[u8], iv: &[u8; 16], sb: usize) -> Result<Vec<u8>, &'static str> { self.cfb_decrypt(d, iv, sb) }
            fn cfb1_e(&self, bits: &[u8], n: usize, iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> { self.cfb1_encrypt(bits, n, iv) }
            fn cfb1_d(&self, bits: &[u8], n: usize, iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> { self.cfb1_decrypt(bits, n, iv) }
            fn block_e(&self, b: &[u8; 16]) -> [u8; 16] { self.encrypt_block(b) }
        }
    };
}

use crate::core::aes::{AesKey128, AesKey192, AesKey256};
use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};
use crate::core::seed::SeedKey128;

impl_uni_aes!(AesKey128);
impl_uni_aes!(AesKey192);
impl_uni_aes!(AesKey256);
impl_uni_std!(AriaKey128);
impl_uni_std!(AriaKey192);
impl_uni_std!(AriaKey256);
impl_uni_std!(LeaKey128);
impl_uni_std!(LeaKey192);
impl_uni_std!(LeaKey256);
impl_uni_std!(SeedKey128);

/// (alg, ks, 생성자) — dyn UniModes 박스 반환
fn make_cipher(alg: &str, key: &[u8]) -> Box<dyn UniModes> {
    match (alg, key.len()) {
        ("aes", 16) => Box::new(AesKey128::new(key.try_into().unwrap())),
        ("aes", 24) => Box::new(AesKey192::new(key.try_into().unwrap())),
        ("aes", 32) => Box::new(AesKey256::new(key.try_into().unwrap())),
        ("aria", 16) => Box::new(AriaKey128::new(key.try_into().unwrap())),
        ("aria", 24) => Box::new(AriaKey192::new(key.try_into().unwrap())),
        ("aria", 32) => Box::new(AriaKey256::new(key.try_into().unwrap())),
        ("lea", 16) => Box::new(LeaKey128::new(key.try_into().unwrap())),
        ("lea", 24) => Box::new(LeaKey192::new(key.try_into().unwrap())),
        ("lea", 32) => Box::new(LeaKey256::new(key.try_into().unwrap())),
        ("seed", 16) => Box::new(SeedKey128::new(key.try_into().unwrap())),
        _ => unreachable!(),
    }
}

// ---------------------------------------------------------------------------
// 1) 블록암호 8 모드 × AES/ARIA/SEED — 외부 oracle 차분 비교 + 복호 roundtrip
// ---------------------------------------------------------------------------

#[test]
fn diff_blk_modes_vs_external() {
    if !python_crypto_ok() {
        eprintln!("SKIP — python3 cryptography 없음");
        return;
    }
    let aria_ok = openssl_aria_ok();
    if !aria_ok {
        eprintln!("note: openssl ARIA 미지원 — ARIA 케이스 제외");
    }

    let mut rng = Xs::new();
    let it = iters();
    let mut lines = Vec::new();

    let mut plans: Vec<(&str, usize)> = vec![
        ("aes", 16), ("aes", 24), ("aes", 32), ("seed", 16),
    ];
    if aria_ok {
        plans.extend([("aria", 16), ("aria", 24), ("aria", 32)]);
    }

    for (alg, ks) in plans {
        for mode in ["ecb", "cbc_pkcs7", "cbc", "ctr", "ofb", "cfb8", "cfb128", "cfb1"] {
            for _ in 0..it {
                let key = rng.bytes(ks);
                let iv = rng.bytes(16);
                let c = make_cipher(alg, &key);
                let iv16: [u8; 16] = iv.clone().try_into().unwrap();

                if mode == "cfb1" {
                    let bits = rng.range(1, 200);
                    let pt = rng.bytes(bits.div_ceil(8));
                    let ct = c.cfb1_e(&pt, bits, &iv16).unwrap();
                    // roundtrip
                    let rt = c.cfb1_d(&ct, bits, &iv16).unwrap();
                    // 마지막 바이트 잔여 비트는 구현이 0 패딩 — 비트 단위 비교
                    for i in 0..bits {
                        let a = (pt[i / 8] >> (7 - i % 8)) & 1;
                        let b = (rt[i / 8] >> (7 - i % 8)) & 1;
                        assert_eq!(a, b, "{alg}-{ks} CFB1 roundtrip bit {i}");
                    }
                    lines.push(format!(
                        r#"{{"t":"blk","alg":"{alg}","ks":{ks},"mode":"cfb1","key":"{}","iv":"{}","pt":"{}","bits":{bits},"ct":"{}"}}"#,
                        hexstr(&key), hexstr(&iv), hexstr(&pt), hexstr(&ct)
                    ));
                    continue;
                }

                // 길이: 모드별 제약 준수 + 경계값 선호
                let len = match mode {
                    "ecb" | "cbc" => 16 * rng.range(1, 8),
                    "cbc_pkcs7" => rng.range(0, 100),
                    "cfb8" => rng.range(1, 100),
                    "cfb128" => 16 * rng.range(1, 8),
                    _ => *rng.pick(&[1usize, 15, 16, 17, 31, 32, 33, 100, 255]),
                };
                let pt = rng.bytes(len);

                let (ct, rt): (Vec<u8>, Vec<u8>) = match mode {
                    "ecb" => {
                        let ct = c.ecb_e(&pt).unwrap();
                        (ct.clone(), c.ecb_d(&ct).unwrap())
                    }
                    "cbc" => {
                        let ct = c.cbcn_e(&pt, &iv16).unwrap();
                        (ct.clone(), c.cbcn_d(&ct, &iv16).unwrap())
                    }
                    "cbc_pkcs7" => {
                        let ct = c.cbc_e(&pt, &iv16);
                        (ct.clone(), c.cbc_d(&ct, &iv16).unwrap())
                    }
                    "ctr" => {
                        let ct = c.ctr(&pt, &iv16);
                        (ct.clone(), c.ctr(&ct, &iv16))
                    }
                    "ofb" => {
                        let ct = c.ofb(&pt, &iv16);
                        (ct.clone(), c.ofb(&ct, &iv16))
                    }
                    "cfb8" => {
                        let ct = c.cfb_e(&pt, &iv16, 8).unwrap();
                        (ct.clone(), c.cfb_d(&ct, &iv16, 8).unwrap())
                    }
                    "cfb128" => {
                        let ct = c.cfb_e(&pt, &iv16, 128).unwrap();
                        (ct.clone(), c.cfb_d(&ct, &iv16, 128).unwrap())
                    }
                    _ => unreachable!(),
                };
                assert_eq!(pt, rt, "{alg}-{ks} {mode} 복호 roundtrip");

                lines.push(format!(
                    r#"{{"t":"blk","alg":"{alg}","ks":{ks},"mode":"{mode}","key":"{}","iv":"{}","pt":"{}","ct":"{}"}}"#,
                    hexstr(&key), hexstr(&iv), hexstr(&pt), hexstr(&ct)
                ));
            }
        }
    }
    run_verifier("blk", &lines);
}

// ---------------------------------------------------------------------------
// 2) GCM — 가변 IV 길이 / AAD / 태그 길이 + 변조 거부
// ---------------------------------------------------------------------------

#[test]
fn diff_gcm_vs_external() {
    if !python_crypto_ok() {
        eprintln!("SKIP — python3 cryptography 없음");
        return;
    }
    let aria_ok = openssl_aria_ok();
    let mut rng = Xs::new();
    let it = iters();
    let mut lines = Vec::new();

    let mut plans: Vec<(&str, usize, usize)> = vec![
        ("aes", 16, 3 * it), ("aes", 24, 3 * it), ("aes", 32, 3 * it),
        ("seed", 16, it),
    ];
    if aria_ok {
        plans.extend([("aria", 16, 2), ("aria", 24, 2), ("aria", 32, 2)]);
    }

    for (alg, ks, n) in plans {
        for _ in 0..n {
            let key = rng.bytes(ks);
            let ivlen = *rng.pick(&[12usize, 12, 12, 1, 8, 16, 60]);
            let iv = rng.bytes(ivlen);
            let aad = { let n = rng.range(0, 40); rng.bytes(n) };
            let pt = { let n = rng.range(0, 80); rng.bytes(n) };
            let tag_bits = *rng.pick(&[128usize, 128, 120, 112, 104, 96, 64, 32]);

            let c = make_cipher(alg, &key);
            let (ct, tag) = gcm_enc_via(&*c, alg, &key, &pt, &aad, &iv, tag_bits);

            lines.push(format!(
                r#"{{"t":"gcm","alg":"{alg}","ks":{ks},"key":"{}","iv":"{}","aad":"{}","pt":"{}","ct":"{}","tag":"{}","tag_bits":{tag_bits}}}"#,
                hexstr(&key), hexstr(&iv), hexstr(&aad), hexstr(&pt), hexstr(&ct), hexstr(&tag)
            ));

            // 복호 + 변조 거부 (우리 구현 자체)
            let dec = gcm_dec_via(alg, &key, &ct, &aad, &iv, &tag);
            assert_eq!(dec.as_deref(), Ok(&pt[..]), "{alg} GCM 복호 roundtrip");
            let mut bad_tag = tag.clone();
            bad_tag[0] ^= 1;
            assert!(gcm_dec_via(alg, &key, &ct, &aad, &iv, &bad_tag).is_err(), "{alg} GCM 변조 태그 수락!");
            if !ct.is_empty() {
                let mut bad_ct = ct.clone();
                bad_ct[0] ^= 1;
                assert!(gcm_dec_via(alg, &key, &bad_ct, &aad, &iv, &tag).is_err(), "{alg} GCM 변조 CT 수락!");
            }
            if !aad.is_empty() {
                let mut bad_aad = aad.clone();
                bad_aad[0] ^= 1;
                assert!(gcm_dec_via(alg, &key, &ct, &bad_aad, &iv, &tag).is_err(), "{alg} GCM 변조 AAD 수락!");
            }
        }
    }
    run_verifier("gcm", &lines);
}

fn gcm_enc_via(
    _c: &dyn UniModes,
    alg: &str,
    key: &[u8],
    pt: &[u8],
    aad: &[u8],
    iv: &[u8],
    tag_bits: usize,
) -> (Vec<u8>, Vec<u8>) {
    macro_rules! go {
        ($ty:ty, $k:expr) => {{
            let c = <$ty>::new($k.try_into().unwrap());
            c.gcm_encrypt_with_tag_len(pt, aad, iv, tag_bits).unwrap()
        }};
    }
    match (alg, key.len()) {
        ("aes", 16) => go!(AesKey128, key),
        ("aes", 24) => go!(AesKey192, key),
        ("aes", 32) => go!(AesKey256, key),
        ("aria", 16) => go!(AriaKey128, key),
        ("aria", 24) => go!(AriaKey192, key),
        ("aria", 32) => go!(AriaKey256, key),
        ("seed", 16) => go!(SeedKey128, key),
        _ => unreachable!(),
    }
}

fn gcm_dec_via(
    alg: &str,
    key: &[u8],
    ct: &[u8],
    aad: &[u8],
    iv: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, &'static str> {
    macro_rules! go {
        ($ty:ty, $k:expr) => {{
            let c = <$ty>::new($k.try_into().unwrap());
            c.gcm_decrypt_with_tag_len(ct, aad, iv, tag)
        }};
    }
    match (alg, key.len()) {
        ("aes", 16) => go!(AesKey128, key),
        ("aes", 24) => go!(AesKey192, key),
        ("aes", 32) => go!(AesKey256, key),
        ("aria", 16) => go!(AriaKey128, key),
        ("aria", 24) => go!(AriaKey192, key),
        ("aria", 32) => go!(AriaKey256, key),
        ("seed", 16) => go!(SeedKey128, key),
        _ => unreachable!(),
    }
}

// ---------------------------------------------------------------------------
// 3) SHA-2 / HMAC / KBKDF — 경계 길이 전수 + 무작위 청크 스트리밍
// ---------------------------------------------------------------------------

#[test]
fn diff_hash_hmac_kbkdf_vs_external() {
    if !python_crypto_ok() {
        eprintln!("SKIP — python3 cryptography 없음");
        return;
    }
    use crate::core::hash::{Sha224, Sha256, Sha384, Sha512};
    use crate::core::kbkdf::kbkdf_counter_hmac_sha256;
    use crate::core::mac::{hmac_sha256, hmac_sha512};

    let mut rng = Xs::new();
    let mut lines = Vec::new();

    // SHA-2: 0..=200 전 길이 + 패딩 경계 ± 큰 입력, 무작위 청크 분할로 스트리밍 검증
    macro_rules! sha_case {
        ($name:literal, $ty:ident, $msg:expr, $rng:expr) => {{
            let msg: &[u8] = $msg;
            let mut h = $ty::new();
            let mut off = 0usize;
            while off < msg.len() {
                let chunk = $rng.range(1, (msg.len() - off).min(97));
                h.update(&msg[off..off + chunk]);
                off += chunk;
            }
            let digest = h.finalize();
            lines.push(format!(
                r#"{{"t":"hash","alg":"{}","msg":"{}","digest":"{}"}}"#,
                $name, hexstr(msg), hexstr(&digest)
            ));
        }};
    }

    let mut msgs: Vec<Vec<u8>> = (0..=200).map(|n| rng.bytes(n)).collect();
    for &n in &[239, 240, 241, 255, 256, 1000, 10_000, 1_000_000] {
        msgs.push(rng.bytes(n));
    }
    for msg in &msgs {
        sha_case!("sha224", Sha224, msg, rng);
        sha_case!("sha256", Sha256, msg, rng);
        sha_case!("sha384", Sha384, msg, rng);
        sha_case!("sha512", Sha512, msg, rng);
    }

    // HMAC: 키 길이 14..=200 (블록 경계 63/64/65, 127/128/129 포함)
    let keylens = [14usize, 16, 32, 63, 64, 65, 100, 127, 128, 129, 200];
    for &kl in &keylens {
        for _ in 0..3 {
            let key = rng.bytes(kl);
            let msg = { let n = rng.range(0, 300); rng.bytes(n) };
            let t256 = hmac_sha256(&key, &msg).unwrap();
            let t512 = hmac_sha512(&key, &msg).unwrap();
            lines.push(format!(
                r#"{{"t":"hmac","alg":"sha256","key":"{}","msg":"{}","tag":"{}"}}"#,
                hexstr(&key), hexstr(&msg), hexstr(&t256)
            ));
            lines.push(format!(
                r#"{{"t":"hmac","alg":"sha512","key":"{}","msg":"{}","tag":"{}"}}"#,
                hexstr(&key), hexstr(&msg), hexstr(&t512)
            ));
        }
    }

    // KBKDF: 출력 길이 경계 (1, 31, 32, 33, 64, 96, 100) × label/context 무작위
    //
    // F2 이후 Label 에 0x00 이 있으면 (Label,Context) 경계가 모호해지므로 API 가 거부한다.
    // 무작위 Label 은 0x00 을 포함할 수 있으므로 **0x00 을 다른 값으로 치환**해 계약을
    // 지킨다 (Context 는 0x00 을 포함해도 되므로 그대로 둔다 — 그 자체가 F2 의 경계 확인).
    for &outlen in &[1usize, 16, 31, 32, 33, 64, 96, 100] {
        for _ in 0..3 {
            // KBKDF 최소 KI 는 16 byte (`KBKDF_MIN_KEY_BYTES`) — HMAC 의 14 byte(112-bit)
            // 하한과 다르다. 14 로 두면 특정 seed 에서만 정당한 거부에 걸려 harness 가 죽는다.
            let ki = { let n = rng.range(16, 64); rng.bytes(n) };
            let label: Vec<u8> = {
                let n = rng.range(0, 30);
                rng.bytes(n).into_iter().map(|b| if b == 0 { 0xFF } else { b }).collect()
            };
            let context = { let n = rng.range(0, 30); rng.bytes(n) };
            let mut out = vec![0u8; outlen];
            kbkdf_counter_hmac_sha256(&ki, &label, &context, &mut out).unwrap();
            lines.push(format!(
                r#"{{"t":"kbkdf","ki":"{}","label":"{}","context":"{}","outlen":{outlen},"okm":"{}"}}"#,
                hexstr(&ki), hexstr(&label), hexstr(&context), hexstr(&out)
            ));
        }
    }

    // F2 계약 확인 — 0x00 포함 Label 은 반드시 거부 (도메인 분리 붕괴 방지).
    {
        let mut out = [0u8; 32];
        assert_eq!(
            kbkdf_counter_hmac_sha256(&[0x42u8; 32], b"AA\x00", b"BB", &mut out),
            Err("KBKDF_LABEL_CONTAINS_NUL"),
            "0x00 포함 Label 은 거부되어야 함 (F2)"
        );
        assert!(
            kbkdf_counter_hmac_sha256(&[0x42u8; 32], b"AA", b"\x00BB", &mut out).is_ok(),
            "Context 의 0x00 은 허용 (마지막 가변 필드라 모호성 없음)"
        );
    }

    run_verifier("hash_hmac_kbkdf", &lines);
}

// ---------------------------------------------------------------------------
// 4) ECDSA P-256 — RFC 6979 byte-exact + 상호 검증 (양방향)
// ---------------------------------------------------------------------------

#[test]
fn diff_ecdsa_vs_external() {
    if !python_crypto_ok() {
        eprintln!("SKIP — python3 cryptography 없음");
        return;
    }
    use crate::core::ecdsa::ecdsa::{EcdsaP256, EcdsaP256KeyPair, EcdsaP256PublicKey, EcdsaP256Signature};

    let mut rng = Xs::new();
    let mut lines = Vec::new();

    // 방향 1: 우리 서명 → 외부 검증 + RFC 6979 byte-exact
    let mut kp_for_reverse: Option<(EcdsaP256KeyPair, [u8; 32])> = None;
    for i in 0..(4 * iters()) {
        let (kp, d_be) = loop {
            let d: [u8; 32] = rng.bytes(32).try_into().unwrap();
            if let Ok(kp) = EcdsaP256KeyPair::from_private_be(&d) {
                break (kp, d);
            }
        };
        let msg = { let n = rng.range(0, 200); rng.bytes(n) };
        let sig = kp.sign_deterministic(&msg).unwrap();
        let (qx, qy) = kp.public_key().to_affine_be();
        // 자체 검증도 통과해야 함
        assert!(
            EcdsaP256::verify(&kp.public_key(), &msg, &sig),
            "우리 서명을 우리 verify 가 거부"
        );
        lines.push(format!(
            r#"{{"t":"ecdsa_sign","d":"{}","msg":"{}","r":"{}","s":"{}","qx":"{}","qy":"{}"}}"#,
            hexstr(&d_be), hexstr(&msg), hexstr(&sig.r_be()), hexstr(&sig.s_be()),
            hexstr(&qx), hexstr(&qy)
        ));
        if i == 0 {
            kp_for_reverse = Some((kp, d_be));
        }
    }
    run_verifier("ecdsa", &lines);

    // 방향 2: 외부(cryptography) 무작위-k 서명 → 우리 검증 수락 + 변조 거부
    let (kp, d_be) = kp_for_reverse.unwrap();
    let msg = b"reverse-direction interop message";
    let script = format!(
        r#"
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives import hashes
sk = ec.derive_private_key(0x{}, ec.SECP256R1())
sig = sk.sign(bytes.fromhex('{}'), ec.ECDSA(hashes.SHA256()))
r, s = decode_dss_signature(sig)
print(f'{{r:064x}}{{s:064x}}')
"#,
        hexstr(&d_be), hexstr(msg)
    );
    let out = Command::new("python3").arg("-c").arg(&script).output().unwrap();
    assert!(out.status.success(), "python 서명 실패: {}", String::from_utf8_lossy(&out.stderr));
    let hex = String::from_utf8(out.stdout).unwrap().trim().to_string();
    let rs: Vec<u8> = (0..128).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
    let sig = EcdsaP256Signature::from_be(
        &rs[..32].try_into().unwrap(),
        &rs[32..].try_into().unwrap(),
    )
    .unwrap();
    let pk = kp.public_key();
    assert!(EcdsaP256::verify(&pk, msg, &sig), "외부 서명을 우리 verify 가 거부");
    assert!(!EcdsaP256::verify(&pk, b"tampered message!", &sig), "변조 메시지 서명 수락!");
    // r/s = 0 거부
    assert!(EcdsaP256Signature::from_be(&[0u8; 32], &rs[32..].try_into().unwrap()).is_err(), "r=0 수락!");
    assert!(EcdsaP256Signature::from_be(&rs[..32].try_into().unwrap(), &[0u8; 32]).is_err(), "s=0 수락!");
    // 다른 키의 공개키로는 거부
    let other = loop {
        let d: [u8; 32] = rng.bytes(32).try_into().unwrap();
        if let Ok(kp2) = EcdsaP256KeyPair::from_private_be(&d) {
            break kp2;
        }
    };
    assert!(!EcdsaP256::verify(&other.public_key(), msg, &sig), "무관한 공개키로 검증 통과!");
    // off-curve 공개키 거부
    let (qx, qy) = pk.to_affine_be();
    let mut bad_qy = qy;
    bad_qy[31] ^= 1;
    assert!(
        EcdsaP256PublicKey::from_affine_be(&qx, &bad_qy).is_err(),
        "곡선 밖 공개키 수락!"
    );
}

// ---------------------------------------------------------------------------
// 5) ECDH P-256/P-224 + FFDH — 공유비밀 상호일치 + 불량 공개키 거부
// ---------------------------------------------------------------------------

#[test]
fn diff_ecdh_dh_vs_external() {
    if !python_crypto_ok() {
        eprintln!("SKIP — python3 cryptography 없음");
        return;
    }
    use crate::core::dh::{DhParams, DhPrivateKey, DhPublicKey};
    use crate::core::ecdh::{EcdhP256, EcdhP256PrivateKey, EcdhP256PublicKey};
    use crate::core::ecdh_p224::{EcdhP224, EcdhP224PrivateKey, EcdhP224PublicKey};

    let mut rng = Xs::new();
    let mut lines = Vec::new();

    // --- ECDH P-256 ---
    for _ in 0..(2 * iters()) {
        let ska = loop {
            let d: [u8; 32] = rng.bytes(32).try_into().unwrap();
            if let Ok(k) = EcdhP256PrivateKey::from_be_bytes(&d) { break k; }
        };
        let skb = loop {
            let d: [u8; 32] = rng.bytes(32).try_into().unwrap();
            if let Ok(k) = EcdhP256PrivateKey::from_be_bytes(&d) { break k; }
        };
        let (pa, pb) = (ska.public_key(), skb.public_key());
        let z1 = EcdhP256::key_agreement(&ska, &pb).unwrap();
        let z2 = EcdhP256::key_agreement(&skb, &pa).unwrap();
        assert_eq!(z1.as_bytes(), z2.as_bytes(), "P-256 공유비밀 비대칭!");
        lines.push(format!(
            r#"{{"t":"ecdh","curve":"p256","d_a":"{}","qx_a":"{}","qy_a":"{}","d_b":"{}","z":"{}"}}"#,
            hexstr(ska.as_be_bytes()), hexstr(&pa.x_be()), hexstr(&pa.y_be()),
            hexstr(skb.as_be_bytes()), hexstr(z1.as_bytes())
        ));
    }
    // 불량 공개키 거부 (P-256): off-curve
    {
        let sk = loop {
            let d: [u8; 32] = rng.bytes(32).try_into().unwrap();
            if let Ok(k) = EcdhP256PrivateKey::from_be_bytes(&d) { break k; }
        };
        let pk = sk.public_key();
        let mut bad_y = pk.y_be();
        bad_y[31] ^= 1;
        assert!(EcdhP256PublicKey::from_be_coords(&pk.x_be(), &bad_y).is_err(), "P-256 off-curve 수락!");
        // x = p (필드 범위 밖)
        let p_be: [u8; 32] = [
            0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ];
        assert!(EcdhP256PublicKey::from_be_coords(&p_be, &pk.y_be()).is_err(), "P-256 x=p 수락!");
        assert!(EcdhP256PublicKey::from_be_coords(&[0u8; 32], &[0u8; 32]).is_err(), "P-256 (0,0) 수락!");
    }

    // --- ECDH P-224 ---
    for _ in 0..iters() {
        let ska = loop {
            let d: [u8; 28] = rng.bytes(28).try_into().unwrap();
            if let Ok(k) = EcdhP224PrivateKey::from_be_bytes(&d) { break k; }
        };
        let skb = loop {
            let d: [u8; 28] = rng.bytes(28).try_into().unwrap();
            if let Ok(k) = EcdhP224PrivateKey::from_be_bytes(&d) { break k; }
        };
        let (pa, pb) = (ska.public_key(), skb.public_key());
        let z1 = EcdhP224::key_agreement(&ska, &pb).unwrap();
        let z2 = EcdhP224::key_agreement(&skb, &pa).unwrap();
        assert_eq!(z1.as_bytes(), z2.as_bytes(), "P-224 공유비밀 비대칭!");
        lines.push(format!(
            r#"{{"t":"ecdh","curve":"p224","d_a":"{}","qx_a":"{}","qy_a":"{}","d_b":"{}","z":"{}"}}"#,
            hexstr(ska.as_be_bytes()), hexstr(&pa.x_be()), hexstr(&pa.y_be()),
            hexstr(skb.as_be_bytes()), hexstr(z1.as_bytes())
        ));
    }
    {
        let sk = loop {
            let d: [u8; 28] = rng.bytes(28).try_into().unwrap();
            if let Ok(k) = EcdhP224PrivateKey::from_be_bytes(&d) { break k; }
        };
        let pk = sk.public_key();
        let mut bad_y = pk.y_be();
        bad_y[27] ^= 1;
        assert!(EcdhP224PublicKey::from_be_coords(&pk.x_be(), &bad_y).is_err(), "P-224 off-curve 수락!");
    }

    // --- FFDH P2048-Q224 (NSR KAT 파라미터 재사용) ---
    let (p, q, g) = nsr_p2048_q224_params();
    let params = DhParams::from_components(&p, &q, &g).unwrap();
    for _ in 0..4 {
        // x: 27 무작위 바이트 + 선행 0 패딩 → 항상 < q
        let mut xa = vec![0u8; 1];
        xa.extend(rng.bytes(27));
        let mut xb = vec![0u8; 1];
        xb.extend(rng.bytes(27));
        let ska = DhPrivateKey::from_be_bytes(&xa, params.q_bits()).unwrap();
        let skb = DhPrivateKey::from_be_bytes(&xb, params.q_bits()).unwrap();
        let pa = params.derive_public(&ska).unwrap();
        let pb = params.derive_public(&skb).unwrap();
        let z1 = params.derive_shared(&ska, &pb).unwrap();
        let z2 = params.derive_shared(&skb, &pa).unwrap();
        assert_eq!(z1.as_be_bytes(), z2.as_be_bytes(), "FFDH 공유비밀 비대칭!");
        lines.push(format!(
            r#"{{"t":"dh","p":"{}","g":"{}","x":"{}","y":"{}","peer_y":"{}","z":"{}"}}"#,
            hexstr(&p), hexstr(&g), hexstr(&xa), hexstr(pa.as_be_bytes()),
            hexstr(pb.as_be_bytes()), hexstr(z1.as_be_bytes())
        ));
    }
    // 불량 공개키 거부: y ∈ {0, 1, p-1, p}, 부분군 밖 y=3
    {
        let mut x = vec![0u8; 1];
        x.extend(rng.bytes(27));
        let sk = DhPrivateKey::from_be_bytes(&x, params.q_bits()).unwrap();
        let plen = params.p_byte_len();
        for (name, y) in [
            ("y=0", vec![0u8; plen]),
            ("y=1", { let mut v = vec![0u8; plen]; v[plen - 1] = 1; v }),
            ("y=p-1", { let mut v = p.clone(); v[plen - 1] -= 1; v }),
            ("y=p", p.clone()),
            ("y=3(부분군 밖)", { let mut v = vec![0u8; plen]; v[plen - 1] = 3; v }),
        ] {
            let pk = DhPublicKey::from_be_bytes(&y, params.p_bits()).unwrap();
            assert!(
                params.derive_shared(&sk, &pk).is_err(),
                "FFDH 불량 공개키 {name} 수락!"
            );
        }
    }

    run_verifier("ecdh_dh", &lines);
}

fn nsr_p2048_q224_params() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    let p = unhex("D7C7A46FFA38EBCCDAF540540F0C4A95F3D5F867990724C403C90C8D38C84B7FC39C7CECF1E94F1DDA813B119072ED58AB132ABE5D30A828861AE733C8D9D936E0078200BF1DD7D9D391AC7A74BF5B900688D326BA78BDC9B488440F942F39F6B1D6BEDFA70E5681E3EF555970932DE95004016AF533385B4D23598E7ECDAC624A6F53DA751AD69B06D990BCA06DF909E4EE915F2B54D5823D0A07AB7D8AC0A9AD1B49648925A242820C030F37A1D5F7603D0D94C34F5D901A5586DFCF576F69E442B4C22829DC5FFA85E7B39193D9981C974485C613C6D0DCF826700ED9D9CBCD96553C699E6ACCBD95D8E6DB02D7A616C276FB8FE6F642505F23173C204BB7");
    let q = unhex("D6258E460522542E1CEDAF87114D64DBFAB12211601D776402D597D1");
    let g = unhex("29CD7BF7D86609B0A7D88CDEC859329FD10B233205E88A9F7715FFBCFAEC6A8C03EAE9535CD1AB28A7F5334CE5428224D323BEE6CE28C2DBDEC0524301E21A70F1DB09A2ADFCFD950C5B773EE2E1A8CB4EEB7D7F2C1493F8D22A6A161018F5CD85DFC81971B2B2A059FB09493AEAF94B80E3565A216F0859737ED57C297350AD3EB4549C76F8C5055A3D11C48E733FD588E58605D3468A65F7EDE91FD39CF3DC4048B6835F6E8FBB2A6060A924340F6D3B8573FEBA3DC178ED655AF32B362131AAA9F55000914FE9C5BBEA2A8FF613139024B8B83571967472F75C944144425CB533F9162138F7466A4A80F30D1E9A95D27F0322AA0F69EE06AF388A90F51505");
    (p, q, g)
}

// ---------------------------------------------------------------------------
// 6) CTR_DRBG (AES-256, df / no-df) — SP 800-90A 파이썬 재구현과 차분 비교
// ---------------------------------------------------------------------------

#[test]
fn diff_ctr_drbg_vs_external() {
    if !python_crypto_ok() {
        eprintln!("SKIP — python3 cryptography 없음");
        return;
    }
    use crate::core::aes::AesKey256;
    use crate::rng::drbg::core::Drbg;

    let mut rng = Xs::new();
    let mut lines = Vec::new();

    for df in [true, false] {
        for _ in 0..(3 * iters()) {
            let entropy = if df { { let n = rng.range(32, 64); rng.bytes(n) } } else { rng.bytes(48) };
            let nonce = if df { { let n = rng.range(8, 16); rng.bytes(n) } } else { Vec::new() };
            let pers = if rng.range(0, 1) == 1 { { let n = rng.range(1, 48); rng.bytes(n) } } else { Vec::new() };
            let addl1 = if rng.range(0, 1) == 1 { { let n = rng.range(1, 48); rng.bytes(n) } } else { Vec::new() };
            let addl2 = if rng.range(0, 1) == 1 { { let n = rng.range(1, 48); rng.bytes(n) } } else { Vec::new() };
            let outlen = *rng.pick(&[16usize, 17, 32, 48, 63, 64, 80]);

            let mut drbg = Drbg::<AesKey256>::new_zeroed();
            drbg.instantiate_with_entropy(&entropy, &nonce, &pers, df).unwrap();
            let mut out1 = vec![0u8; outlen];
            drbg.generate(&mut out1, &addl1).unwrap();
            let mut out2 = vec![0u8; outlen];
            drbg.generate(&mut out2, &addl2).unwrap();

            lines.push(format!(
                r#"{{"t":"ctr_drbg","df":{df},"entropy":"{}","nonce":"{}","pers":"{}","addl1":"{}","addl2":"{}","outlen":{outlen},"out1":"{}","out2":"{}"}}"#,
                hexstr(&entropy), hexstr(&nonce), hexstr(&pers),
                hexstr(&addl1), hexstr(&addl2), hexstr(&out1), hexstr(&out2)
            ));
        }
    }
    run_verifier("ctr_drbg", &lines);
}

// ---------------------------------------------------------------------------
// 7) 모드 재조립 (naive recomposition) — LEA/HIGHT 포함 전 가족의 모드 배선 검증
// ---------------------------------------------------------------------------

/// naive 모드 구현 — 블록 암호 클로저 위에서 스펙 그대로 재조립.
mod naive {
    pub fn cbc_enc<const N: usize>(enc: impl Fn(&[u8; N]) -> [u8; N], pt: &[u8], iv: &[u8; N]) -> Vec<u8> {
        let mut prev = *iv;
        let mut out = Vec::new();
        for blk in pt.chunks(N) {
            let mut x = [0u8; N];
            x.copy_from_slice(blk);
            for i in 0..N {
                x[i] ^= prev[i];
            }
            prev = enc(&x);
            out.extend_from_slice(&prev);
        }
        out
    }
    pub fn ctr<const N: usize>(enc: impl Fn(&[u8; N]) -> [u8; N], data: &[u8], ctr0: &[u8; N]) -> Vec<u8> {
        let mut c = *ctr0;
        let mut out = Vec::new();
        for blk in data.chunks(N) {
            let ks = enc(&c);
            out.extend(blk.iter().zip(ks.iter()).map(|(a, b)| a ^ b));
            // big-endian 전체 N 바이트 increment
            for i in (0..N).rev() {
                c[i] = c[i].wrapping_add(1);
                if c[i] != 0 {
                    break;
                }
            }
        }
        out
    }
    pub fn ofb<const N: usize>(enc: impl Fn(&[u8; N]) -> [u8; N], data: &[u8], iv: &[u8; N]) -> Vec<u8> {
        let mut reg = *iv;
        let mut out = Vec::new();
        for blk in data.chunks(N) {
            reg = enc(&reg);
            out.extend(blk.iter().zip(reg.iter()).map(|(a, b)| a ^ b));
        }
        out
    }
    pub fn cfb_enc<const N: usize>(
        enc: impl Fn(&[u8; N]) -> [u8; N],
        pt: &[u8],
        iv: &[u8; N],
        seg_bytes: usize,
    ) -> Vec<u8> {
        let mut reg = *iv;
        let mut out = Vec::new();
        for seg in pt.chunks(seg_bytes) {
            let ks = enc(&reg);
            let ct_seg: Vec<u8> = seg.iter().zip(ks.iter()).map(|(a, b)| a ^ b).collect();
            // 레지스터 왼쪽 시프트 후 암호문 세그먼트 주입
            let mut new_reg = [0u8; N];
            new_reg[..N - seg.len()].copy_from_slice(&reg[seg.len()..]);
            new_reg[N - seg.len()..].copy_from_slice(&ct_seg);
            reg = new_reg;
            out.extend_from_slice(&ct_seg);
        }
        out
    }
    pub fn cfb1<const N: usize>(
        enc: impl Fn(&[u8; N]) -> [u8; N],
        input_bits: &[u8],
        bit_count: usize,
        iv: &[u8; N],
        decrypt: bool,
    ) -> Vec<u8> {
        let mut reg = *iv;
        let mut out = vec![0u8; bit_count.div_ceil(8)];
        for i in 0..bit_count {
            let ks_bit = enc(&reg)[0] >> 7;
            let in_bit = (input_bits[i / 8] >> (7 - i % 8)) & 1;
            let out_bit = in_bit ^ ks_bit;
            let fb = if decrypt { in_bit } else { out_bit };
            for j in 0..N - 1 {
                reg[j] = (reg[j] << 1) | (reg[j + 1] >> 7);
            }
            reg[N - 1] = (reg[N - 1] << 1) | fb;
            out[i / 8] |= out_bit << (7 - i % 8);
        }
        out
    }
    pub fn pkcs7_pad(data: &[u8], n: usize) -> Vec<u8> {
        let pad = n - data.len() % n;
        let mut v = data.to_vec();
        v.extend(std::iter::repeat(pad as u8).take(pad));
        v
    }
}

#[test]
fn mode_recomposition_all_families() {
    let mut rng = Xs::new();
    let it = iters();

    // 16-byte 블록 가족: AES / ARIA / LEA / SEED
    for (alg, ks) in [
        ("aes", 16), ("aes", 24), ("aes", 32),
        ("aria", 16), ("aria", 24), ("aria", 32),
        ("lea", 16), ("lea", 24), ("lea", 32),
        ("seed", 16),
    ] {
        for _ in 0..it {
            let key = rng.bytes(ks);
            let c = make_cipher(alg, &key);
            let enc = |b: &[u8; 16]| c.block_e(b);
            let iv: [u8; 16] = rng.bytes(16).try_into().unwrap();
            let nb = rng.range(1, 6); let pt_blocks = rng.bytes(16 * nb);
            let pt_any = { let n = rng.range(1, 90); rng.bytes(n) };
            let tag = format!("{alg}-{}", ks * 8);

            assert_eq!(c.cbcn_e(&pt_blocks, &iv).unwrap(), naive::cbc_enc(enc, &pt_blocks, &iv), "{tag} CBC");
            assert_eq!(c.cbc_e(&pt_any, &iv), naive::cbc_enc(enc, &naive::pkcs7_pad(&pt_any, 16), &iv), "{tag} CBC-PKCS7");
            assert_eq!(c.ctr(&pt_any, &iv), naive::ctr(enc, &pt_any, &iv), "{tag} CTR");
            assert_eq!(c.ofb(&pt_any, &iv), naive::ofb(enc, &pt_any, &iv), "{tag} OFB");
            assert_eq!(c.cfb_e(&pt_any, &iv, 8).unwrap(), naive::cfb_enc(enc, &pt_any, &iv, 1), "{tag} CFB8");
            assert_eq!(c.cfb_e(&pt_blocks, &iv, 128).unwrap(), naive::cfb_enc(enc, &pt_blocks, &iv, 16), "{tag} CFB128");
            let bits = rng.range(1, 128);
            let bitbuf = rng.bytes(bits.div_ceil(8));
            assert_eq!(
                c.cfb1_e(&bitbuf, bits, &iv).unwrap(),
                naive::cfb1(enc, &bitbuf, bits, &iv, false),
                "{tag} CFB1"
            );
        }
    }

    // 8-byte 블록: HIGHT
    use crate::core::hight::HightKey128;
    for _ in 0..(2 * it) {
        let key: [u8; 16] = rng.bytes(16).try_into().unwrap();
        let c = HightKey128::new(&key);
        let enc = |b: &[u8; 8]| c.encrypt_block(b);
        let iv: [u8; 8] = rng.bytes(8).try_into().unwrap();
        let nb = rng.range(1, 6); let pt_blocks = rng.bytes(8 * nb);
        let pt_any = { let n = rng.range(1, 90); rng.bytes(n) };

        assert_eq!(c.cbc_encrypt_nopad(&pt_blocks, &iv).unwrap(), naive::cbc_enc(enc, &pt_blocks, &iv), "HIGHT CBC");
        assert_eq!(c.cbc_encrypt(&pt_any, &iv), naive::cbc_enc(enc, &naive::pkcs7_pad(&pt_any, 8), &iv), "HIGHT CBC-PKCS7");
        assert_eq!(c.ctr_crypt(&pt_any, &iv), naive::ctr(enc, &pt_any, &iv), "HIGHT CTR");
        assert_eq!(c.ofb_crypt(&pt_any, &iv), naive::ofb(enc, &pt_any, &iv), "HIGHT OFB");
        assert_eq!(c.cfb_encrypt(&pt_any, &iv, 8).unwrap(), naive::cfb_enc(enc, &pt_any, &iv, 1), "HIGHT CFB8");
        assert_eq!(c.cfb_encrypt(&pt_blocks, &iv, 64).unwrap(), naive::cfb_enc(enc, &pt_blocks, &iv, 8), "HIGHT CFB64");
        let bits = rng.range(1, 64);
        let bitbuf = rng.bytes(bits.div_ceil(8));
        assert_eq!(
            c.cfb1_encrypt(&bitbuf, bits, &iv).unwrap(),
            naive::cfb1(enc, &bitbuf, bits, &iv, false),
            "HIGHT CFB1"
        );
    }
}
