//! ML-KEM-768 (경계 안 `pub(crate)` 구성요소) 와 하이브리드 키 설정의 **독립 구현 교차검증**.
//!
//! Oracle: Python `cryptography` (≥ 46) 가 번들한 OpenSSL (≥ 3.5) 의 ML-KEM-768 구현 —
//! 우리가 위임하는 RustCrypto `ml-kem` 과 코드 계보가 다르다. 시스템 `openssl` CLI 가
//! 3.0.x 여도 Python 휠의 번들 OpenSSL 로 동작한다 (2026-12 실측: cryptography 50.0.2 /
//! OpenSSL 4.0.3).
//!
//! 검사 (모두 byte-exact):
//!   1. 같은 seed(d∥z) → 같은 캡슐화 키 ek.
//!   2. 우리 encap(ek_oracle, m) 의 ct 를 oracle 이 decap → 같은 공유 비밀.
//!   3. oracle 이 우리 ek 로 encap 한 ct 를 우리가 decap → 같은 공유 비밀.
//!   4. 변조된 ct 에 대한 implicit rejection 값이 양쪽에서 같다 (FIPS 203 §6.3).
//!   5. 하이브리드: Responder 의 비밀(ECDH d, ML-KEM seed)과 Initiator 의 전송 메시지만으로
//!      Python 이 세션 키를 **처음부터 다시** 계산 (ECDH P-256 + ML-KEM decap + transcript +
//!      SP 800-108 counter KBKDF 를 Python 으로 직접 구성) → 우리 세션 키와 일치.
//!
//! oracle 이 없으면 SKIP 을 stderr 에 크게 남긴다 (통과로 세지 말 것).
//! `XCHECK_REQUIRE_PQC_ORACLE=1` 이면 oracle 부재를 실패로 처리한다 (제출 머신용).
//!
//! 실행: `cargo test --lib --features external-xcheck xcheck_pqc`

use std::io::Write as IoWrite;
use std::process::{Command, Stdio};

use crate::core::ecdh::EcdhP256PrivateKey;
use crate::core::hybrid_kex::{
    self, HybridPublicKey, HybridResponderKeyPair, HYBRID_KEX_LABEL,
};
use crate::core::ml_kem;
use crate::rng::drbg::KcmvpDrbg;

fn hexstr(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// 결정적 바이트열 (xorshift64*) — 시드는 다른 xcheck 시험과 같은 환경변수.
struct Xs(u64);
impl Xs {
    fn new(salt: u64) -> Self {
        let seed = std::env::var("XCHECK_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0x9E37_79B9_7F4A_7C15);
        Xs((seed ^ salt) | 1)
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        for b in out.iter_mut() {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            *b = (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
        }
        out
    }
}

fn iters() -> usize {
    std::env::var("XCHECK_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(6)
}

const PROBE: &str = "from cryptography.hazmat.primitives.asymmetric import mlkem\n\
                     mlkem.MLKEM768PrivateKey.from_seed_bytes(bytes(64))\n";

/// oracle 사용 가능 여부. 없으면 false (또는 REQUIRE 설정 시 panic).
fn oracle_ok(test: &str) -> bool {
    let ok = Command::new("python3")
        .args(["-c", PROBE])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        let msg = format!(
            "SKIP [{test}] — ML-KEM oracle 없음 (python3 cryptography ≥ 46 + OpenSSL ≥ 3.5 필요). \
             이 시험은 아무것도 검증하지 않았다."
        );
        if std::env::var("XCHECK_REQUIRE_PQC_ORACLE").map_or(false, |v| v == "1") {
            panic!("{msg}");
        }
        eprintln!("{msg}");
    }
    ok
}

/// stdin 으로 케이스 줄을 넘기고 stdout 줄들을 돌려받는다. 비정상 종료는 panic.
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

const PY_MLKEM: &str = r#"
import sys
from cryptography.hazmat.primitives.asymmetric import mlkem
n = 0
for line in sys.stdin.read().split("\n"):
    if not line.strip():
        continue
    seed, our_ek, m_ct, our_ss, bad_ct, our_bad_ss = [bytes.fromhex(x) for x in line.split()]
    sk = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)
    ek = sk.public_key().public_bytes_raw()
    assert ek == our_ek, f"case {n}: ek mismatch"
    assert sk.decapsulate(m_ct) == our_ss, f"case {n}: decap(our ct) != our ss"
    assert sk.decapsulate(bad_ct) == our_bad_ss, f"case {n}: implicit rejection differs"
    assert our_bad_ss != our_ss, f"case {n}: corrupted ct gave the genuine secret"
    ss2, ct2 = mlkem.MLKEM768PublicKey.from_public_bytes(our_ek).encapsulate()
    assert len(ss2) == 32 and len(ct2) == 1088
    print(ct2.hex(), ss2.hex())
    n += 1
"#;

#[test]
fn xcheck_pqc_mlkem768_vs_openssl() {
    if !oracle_ok("xcheck_pqc_mlkem768_vs_openssl") {
        return;
    }
    let mut rng = Xs::new(0x4D4C_4B45_4D37_3638); // "MLKEM768"
    let n = 4 * iters();
    let mut dks = Vec::new();
    let mut lines = Vec::new();
    for i in 0..n {
        let seed: [u8; 64] = rng.bytes();
        let m: [u8; 32] = rng.bytes();
        let (dk, ek) = ml_kem::ml_kem768_keygen_from_seed(&seed).unwrap();
        let (ct, ss) = ml_kem::ml_kem768_encap_from_message(&ek, &m).unwrap();
        let ct_bytes = ml_kem::ct_to_bytes(&ct);
        // 변조: 위치를 케이스마다 바꿔 한 비트 뒤집기.
        let mut bad = ct_bytes.clone();
        let pos = (i * 131) % bad.len();
        bad[pos] ^= 1 << (i % 8);
        let bad_ss = ml_kem::ml_kem768_decap(&dk, &ml_kem::ct_from_bytes(&bad).unwrap()).unwrap();
        lines.push(format!(
            "{} {} {} {} {} {}",
            hexstr(&seed),
            hexstr(&ml_kem::ek_to_bytes(&ek)),
            hexstr(&ct_bytes),
            hexstr(ss.as_bytes()),
            hexstr(&bad),
            hexstr(bad_ss.as_bytes()),
        ));
        dks.push(dk);
    }
    // 방향 1·2·4 는 Python 쪽 assert, 방향 3 (oracle encap → 우리 decap) 은 여기서 확인.
    let out = run_py("mlkem768", PY_MLKEM, &lines);
    assert_eq!(out.len(), n, "oracle 응답 수");
    for (i, (line, dk)) in out.iter().zip(&dks).enumerate() {
        let mut it = line.split_whitespace();
        let ct2 = unhex(it.next().unwrap());
        let ss2 = unhex(it.next().unwrap());
        let ours = ml_kem::ml_kem768_decap(dk, &ml_kem::ct_from_bytes(&ct2).unwrap()).unwrap();
        assert_eq!(&ours.as_bytes()[..], &ss2[..], "case {i}: decap(oracle ct) != oracle ss");
    }
    eprintln!("[xcheck_pqc mlkem768] {n} seeds × (ek, decap, encap→decap, implicit rejection) OK");
}

const PY_HYBRID: &str = r#"
import sys, hmac, hashlib
from cryptography.hazmat.primitives.asymmetric import ec, mlkem
P256 = ec.SECP256R1()
def kbkdf(ki, label, context, nbytes):
    # SP 800-108r1 counter mode, PRF = HMAC-SHA-256: [i]32 || Label || 0x00 || Context || [L]32
    out = b""
    i = 1
    while len(out) < nbytes:
        msg = i.to_bytes(4, "big") + label + b"\x00" + context + (nbytes * 8).to_bytes(4, "big")
        out += hmac.new(ki, msg, hashlib.sha256).digest()
        i += 1
    return out[:nbytes]
n = 0
for line in sys.stdin.read().split("\n"):
    if not line.strip():
        continue
    d, seed, transport, label, ctx, our_pub, our_key = [bytes.fromhex(x) for x in line.split()]
    # Responder 공개값을 비밀로부터 독립적으로 다시 만든다.
    sk = ec.derive_private_key(int.from_bytes(d, "big"), P256)
    pn = sk.public_key().public_numbers()
    qb = pn.x.to_bytes(32, "big") + pn.y.to_bytes(32, "big")
    kem_sk = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)
    ek = kem_sk.public_key().public_bytes_raw()
    assert qb + ek == our_pub, f"case {n}: responder public key bytes differ"
    assert len(transport) == 1152
    qeph, ct = transport[:64], transport[64:]
    peer = ec.EllipticCurvePublicNumbers(
        int.from_bytes(qeph[:32], "big"), int.from_bytes(qeph[32:], "big"), P256).public_key()
    z_classic = sk.exchange(ec.ECDH(), peer)
    z_pqc = kem_sk.decapsulate(ct)
    transcript = qb + ek + qeph + ct
    assert len(transcript) == 2400
    key = kbkdf(z_classic + z_pqc, label, transcript + ctx, 32)
    assert key == our_key, f"case {n}: session key differs"
    # 구성 요소 순서가 실제로 검사되는지 — 뒤바꾼 KI 는 다른 키여야 한다.
    assert kbkdf(z_pqc + z_classic, label, transcript + ctx, 32) != our_key
    n += 1
print(n)
"#;

#[test]
fn xcheck_pqc_hybrid_session_key_recomputed_independently() {
    if !oracle_ok("xcheck_pqc_hybrid_session_key_recomputed_independently") {
        return;
    }
    let mut rng = Xs::new(0x4859_4252_4944_4B58); // "HYBRIDKX"
    let n = 2 * iters();
    let mut lines = Vec::new();
    for i in 0..n {
        // Responder 장기 키를 알려진 비밀로 조립 (운영 경로는 DRBG — 여기서는 oracle 에 넘길
        // 비밀이 필요하다). ECDH d 는 범위 밖이면 다시 뽑는다.
        let (d, ecdh_sk) = loop {
            let d: [u8; 32] = rng.bytes();
            if let Ok(sk) = EcdhP256PrivateKey::from_be_bytes(&d) {
                break (d, sk);
            }
        };
        let seed: [u8; 64] = rng.bytes();
        let (mlkem_dk, mlkem_ek) = ml_kem::ml_kem768_keygen_from_seed(&seed).unwrap();
        let ecdh_pk = ecdh_sk.public_key();
        let pub_b = HybridPublicKey { ecdh_pk: ecdh_pk.clone(), mlkem_ek };
        let kp = HybridResponderKeyPair { ecdh_sk, ecdh_pk, mlkem_dk };

        // Initiator: 결정적 DRBG (KAT 와 같은 방식) 로 캡슐화.
        let mut drbg = KcmvpDrbg::new_zeroed();
        let ent: [u8; 48] = rng.bytes();
        drbg.instantiate_with_entropy(&ent, &[], &[], true).unwrap();
        let ctx = format!("xcheck-hybrid-context-{i}").into_bytes();
        let (transport, sess_a) = hybrid_kex::initiator_encapsulate(&mut drbg, &pub_b, &ctx).unwrap();
        let sess_b = hybrid_kex::responder_decapsulate(&kp, &transport, &ctx).unwrap();
        assert!(sess_a == sess_b, "case {i}: 양측 세션 키 불일치");

        lines.push(format!(
            "{} {} {} {} {} {} {}",
            hexstr(&d),
            hexstr(&seed),
            hexstr(&transport.to_bytes()),
            hexstr(HYBRID_KEX_LABEL),
            hexstr(&ctx),
            hexstr(&pub_b.to_bytes()),
            hexstr(sess_a.as_bytes()),
        ));
    }
    let out = run_py("hybrid", PY_HYBRID, &lines);
    assert_eq!(out.last().map(String::as_str), Some(n.to_string().as_str()), "oracle 이 모든 케이스를 확인");
    eprintln!("[xcheck_pqc hybrid] {n} 세션 키를 Python (ECDH + ML-KEM + KBKDF) 으로 재계산 — 일치");
}
