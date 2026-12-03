//! ML-DSA-65 / ML-KEM-768·1024 — Python `cryptography` 가 번들한 OpenSSL (≥ 3.5) 과의
//! byte-exact 교차검증. 시스템 `openssl` CLI 가 3.4 미만이어도 동작한다 (Python 휠 번들).
//! 2026-12 실측 oracle: cryptography 50.0.2 / OpenSSL 4.0.3.
//!
//! ML-KEM-512 는 이 oracle 이 지원하지 않아 제외 (liboqs / NIST ACVP 교차검증이 담당).
//!
//! oracle 이 없으면 SKIP 을 stderr 에 남긴다 — 통과로 세지 말 것.
//! `XCHECK_REQUIRE_PQC_ORACLE=1` 이면 부재를 실패로 처리.
//!
//! 실행: `cargo test -p crypto-module-pqc-pending --features python-oracle-interop`
#![cfg(feature = "python-oracle-interop")]

use std::io::Write;
use std::process::{Command, Stdio};

use crypto_module_pqc_pending::ml_dsa::{
    ml_dsa65_keygen_from_seed, ml_dsa65_sign, ml_dsa65_verify, sig_from_bytes, sig_to_bytes,
    vk_to_bytes,
};
use crypto_module_pqc_pending::ml_kem::{mlkem1024, mlkem768};

fn hexstr(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}
/// 결정적 바이트열 (splitmix64).
fn det<const N: usize>(tag: u64, i: u64) -> [u8; N] {
    let mut s = tag ^ i.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut out = [0u8; N];
    for b in out.iter_mut() {
        s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        *b = ((z ^ (z >> 31)) >> 24) as u8;
    }
    out
}

fn oracle_ok(test: &str, probe: &str) -> bool {
    let ok = Command::new("python3")
        .args(["-c", probe])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        let msg = format!("SKIP [{test}] — PQC oracle 없음 (python3 cryptography ≥ 46). 아무것도 검증하지 않았다.");
        if std::env::var("XCHECK_REQUIRE_PQC_ORACLE").map_or(false, |v| v == "1") {
            panic!("{msg}");
        }
        eprintln!("{msg}");
    }
    ok
}

fn run_py(name: &str, script: &str, lines: &[String]) -> Vec<String> {
    let mut child = Command::new("python3")
        .args(["-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3");
    child.stdin.take().unwrap().write_all(lines.join("\n").as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        out.status.success(),
        "{name}: oracle 불일치 또는 오류\n--- stdout ---\n{stdout}\n--- stderr ---\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout.lines().map(str::to_string).collect()
}

const PY_MLDSA: &str = r#"
import sys
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.exceptions import InvalidSignature
n = 0
for line in sys.stdin.read().split("\n"):
    if not line.strip():
        continue
    xi, our_vk, msg, ctx, our_sig = [bytes.fromhex(x) if x != "-" else b"" for x in line.split()]
    sk = mldsa.MLDSA65PrivateKey.from_seed_bytes(xi)
    vk = sk.public_key()
    assert vk.public_bytes_raw() == our_vk, f"case {n}: verifying key differs"
    vk.verify(our_sig, msg, ctx)                       # 우리 서명 → oracle 검증
    bad = bytearray(our_sig); bad[n % len(bad)] ^= 1
    try:
        vk.verify(bytes(bad), msg, ctx); raise SystemExit(f"case {n}: tampered signature accepted")
    except InvalidSignature:
        pass
    try:
        vk.verify(our_sig, msg + b"x", ctx); raise SystemExit(f"case {n}: wrong message accepted")
    except InvalidSignature:
        pass
    print(sk.sign(msg, ctx).hex())                     # oracle 서명 (hedged) → 우리 검증
    n += 1
"#;

#[test]
fn mldsa65_vs_python_openssl() {
    if !oracle_ok(
        "mldsa65_vs_python_openssl",
        "from cryptography.hazmat.primitives.asymmetric import mldsa\nmldsa.MLDSA65PrivateKey.from_seed_bytes(bytes(32))\n",
    ) {
        return;
    }
    let n = 12u64;
    let mut vks = Vec::new();
    let mut cases = Vec::new();
    let mut lines = Vec::new();
    for i in 0..n {
        let xi: [u8; 32] = det(0x4D4C_4453_4136_3500, i);
        let msg: Vec<u8> = det::<96>(0x6D73_6700, i)[..(i as usize * 7) % 96].to_vec();
        // 컨텍스트 길이 0, 짧은 값, 최대 255 를 섞는다.
        let ctx: Vec<u8> = match i % 3 {
            0 => Vec::new(),
            1 => det::<16>(0x6374_7800, i).to_vec(),
            _ => det::<255>(0x6374_7801, i).to_vec(),
        };
        let (sk, vk) = ml_dsa65_keygen_from_seed(&xi).unwrap();
        let sig = ml_dsa65_sign(&sk, &msg, &ctx).unwrap();
        let h = |b: &[u8]| if b.is_empty() { "-".to_string() } else { hexstr(b) };
        lines.push(format!(
            "{} {} {} {} {}",
            hexstr(&xi),
            hexstr(&vk_to_bytes(&vk)),
            h(&msg),
            h(&ctx),
            hexstr(&sig_to_bytes(&sig)),
        ));
        vks.push(vk);
        cases.push((msg, ctx));
    }
    let out = run_py("mldsa65", PY_MLDSA, &lines);
    assert_eq!(out.len(), n as usize);
    for (i, line) in out.iter().enumerate() {
        let sig = sig_from_bytes(&unhex(line.trim())).expect("oracle 서명 파싱");
        let (msg, ctx) = &cases[i];
        assert!(ml_dsa65_verify(&vks[i], msg, ctx, &sig), "case {i}: oracle 서명을 우리가 거부");
        let mut other = msg.clone();
        other.push(0x78);
        assert!(!ml_dsa65_verify(&vks[i], &other, ctx, &sig), "case {i}: 다른 메시지를 수락");
    }
    eprintln!("[python-oracle mldsa65] {n} seeds: vk byte-exact, 서명 양방향 검증, 변조 거부 OK");
}

macro_rules! mlkem_case {
    ($test:ident, $m:ident, $pycls:literal, $tag:expr) => {
        #[test]
        fn $test() {
            let probe = concat!(
                "from cryptography.hazmat.primitives.asymmetric import mlkem\nmlkem.",
                $pycls,
                "PrivateKey.from_seed_bytes(bytes(64))\n"
            );
            if !oracle_ok(stringify!($test), probe) {
                return;
            }
            let script = format!(
                r#"
import sys
from cryptography.hazmat.primitives.asymmetric import mlkem
SK, PK = mlkem.{c}PrivateKey, mlkem.{c}PublicKey
n = 0
for line in sys.stdin.read().split("\n"):
    if not line.strip():
        continue
    seed, our_ek, our_ct, our_ss, bad_ct, our_bad = [bytes.fromhex(x) for x in line.split()]
    sk = SK.from_seed_bytes(seed)
    assert sk.public_key().public_bytes_raw() == our_ek, f"case {{n}}: ek differs"
    assert sk.decapsulate(our_ct) == our_ss, f"case {{n}}: decap(our ct) differs"
    assert sk.decapsulate(bad_ct) == our_bad, f"case {{n}}: implicit rejection differs"
    ss2, ct2 = PK.from_public_bytes(our_ek).encapsulate()
    print(ct2.hex(), ss2.hex())
    n += 1
"#,
                c = $pycls
            );
            let n = 12u64;
            let mut dks = Vec::new();
            let mut lines = Vec::new();
            for i in 0..n {
                let seed: [u8; 64] = det($tag, i);
                let m: [u8; 32] = det($tag ^ 0xFF, i);
                let (dk, ek) = $m::keygen_from_seed(&seed).unwrap();
                let (ct, ss) = $m::encap_from_message(&ek, &m).unwrap();
                let ct_b = $m::ct_to_bytes(&ct);
                let mut bad = ct_b.clone();
                let pos = (i as usize * 197) % bad.len();
                bad[pos] ^= 0x10;
                let bad_ss = $m::decap(&dk, &$m::ct_from_bytes(&bad).unwrap()).unwrap();
                lines.push(format!(
                    "{} {} {} {} {} {}",
                    hexstr(&seed),
                    hexstr(&$m::ek_to_bytes(&ek)),
                    hexstr(&ct_b),
                    hexstr(ss.as_bytes()),
                    hexstr(&bad),
                    hexstr(bad_ss.as_bytes()),
                ));
                dks.push(dk);
            }
            let out = run_py(stringify!($test), &script, &lines);
            assert_eq!(out.len(), n as usize);
            for (i, (line, dk)) in out.iter().zip(&dks).enumerate() {
                let mut it = line.split_whitespace();
                let ct2 = unhex(it.next().unwrap());
                let ss2 = unhex(it.next().unwrap());
                let ours = $m::decap(dk, &$m::ct_from_bytes(&ct2).unwrap()).unwrap();
                assert_eq!(&ours.as_bytes()[..], &ss2[..], "case {i}: decap(oracle ct) differs");
            }
            eprintln!("[python-oracle {}] {n} seeds OK", stringify!($m));
        }
    };
}
mlkem_case!(mlkem768_vs_python_openssl, mlkem768, "MLKEM768", 0x4B45_4D37_3638_0000);
mlkem_case!(mlkem1024_vs_python_openssl, mlkem1024, "MLKEM1024", 0x4B45_4D31_3032_3400);
