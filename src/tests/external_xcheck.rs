//! 외부 검증 모듈 cross-check — 우리 구현 출력을 OpenSSL CLI / Python `cryptography`
//! 와 byte-exact 비교. `cargo test --lib --features external-xcheck`.
//!
//! 목적: KCAVP 채점 PASS (AESVS/ARIAVS/SEEDVS/SHAVS — ECDH 는 PASS 예상일 뿐 회신 미확인,
//! ECDSA 는 KCAVP 채점 기록 없음) + 임베디드
//! cross-check(ARIA RustCrypto, ECDSA OpenSSL/Python 벡터, ECDH p224) 에 더해,
//! **무작위가 아닌 고정 벡터**로 매 빌드 재현 가능한 live 외부 oracle 비교를 추가한다.
//! 시스템에 openssl / python3+cryptography 가 없으면 graceful skip (panic 없음).
//!
//! 비대상: LEA / HIGHT 는 OpenSSL/Python cryptography 에 없음(한국 고유 암호) →
//! NSR LEAVS/HIGHTVS + 다중 독립 구현 cross-check 로 검증 (본 모듈 범위 외).

use std::io::Write;
use std::process::{Command, Stdio};

// ---------------------------------------------------------------------------
// 공용 헬퍼
// ---------------------------------------------------------------------------

fn hexstr(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// 고정 패턴 바이트 (deterministic, 재현 가능). seed 로 변형.
fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed).wrapping_add(0x5a)).collect()
}

fn have(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn openssl_ok() -> bool {
    have("openssl", &["version"])
}

fn python_crypto_ok() -> bool {
    have("python3", &["-c", "import cryptography"])
}

/// `openssl enc -<cipher> -K <hexkey> [-iv <hexiv>] -nopad -nosalt` — pt 를 stdin 으로,
/// raw ciphertext 를 stdout 으로.
fn openssl_enc(cipher: &str, key: &[u8], iv: Option<&[u8]>, pt: &[u8]) -> Vec<u8> {
    let mut args: Vec<String> = vec![
        "enc".into(),
        format!("-{cipher}"),
        "-K".into(),
        hexstr(key),
        "-nopad".into(),
        "-nosalt".into(),
    ];
    if let Some(iv) = iv {
        args.push("-iv".into());
        args.push(hexstr(iv));
    }
    let mut child = Command::new("openssl")
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl");
    child.stdin.take().unwrap().write_all(pt).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "openssl enc -{cipher} 실패: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// `python3 -c <script>` — stdout(trim) 반환. 실패 시 stderr 와 함께 panic.
fn py(script: &str) -> String {
    let out = Command::new("python3")
        .arg("-c")
        .arg(script)
        .output()
        .expect("spawn python3");
    assert!(
        out.status.success(),
        "python3 실패: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

// ---------------------------------------------------------------------------
// 대칭 블록암호 — OpenSSL CLI (AES / ARIA / SEED)
// ---------------------------------------------------------------------------

#[test]
fn aes_modes_vs_openssl() {
    if !openssl_ok() {
        eprintln!("SKIP aes_modes_vs_openssl — openssl 없음");
        return;
    }
    use crate::core::aes::{AesKey128, AesKey192, AesKey256};
    let iv = pattern(16, 7);
    let pt = pattern(48, 3); // 16 배수 (CBC nopad) + 스트림 모드 공용
    macro_rules! check {
        ($ks:literal, $key:expr, $newk:expr) => {{
            let key = $key;
            let k = $newk;
            // CBC
            let ours = k.cbc_encrypt_nopad(&pt, &iv.clone().try_into().unwrap()).unwrap();
            let ossl = openssl_enc(&format!("aes-{}-cbc", $ks), &key, Some(&iv), &pt);
            assert_eq!(ours, ossl, "AES-{} CBC", $ks);
            // CTR
            let ours = k.ctr_crypt(&pt, &iv.clone().try_into().unwrap());
            let ossl = openssl_enc(&format!("aes-{}-ctr", $ks), &key, Some(&iv), &pt);
            assert_eq!(ours, ossl, "AES-{} CTR", $ks);
            // OFB
            let ours = k.ofb_crypt(&pt, &iv.clone().try_into().unwrap());
            let ossl = openssl_enc(&format!("aes-{}-ofb", $ks), &key, Some(&iv), &pt);
            assert_eq!(ours, ossl, "AES-{} OFB", $ks);
            // CFB128
            let ours = k.cfb_encrypt(&pt, &iv.clone().try_into().unwrap(), 128).unwrap();
            let ossl = openssl_enc(&format!("aes-{}-cfb", $ks), &key, Some(&iv), &pt);
            assert_eq!(ours, ossl, "AES-{} CFB128", $ks);
        }};
    }
    let k128 = pattern(16, 1);
    let k192 = pattern(24, 2);
    let k256 = pattern(32, 4);
    check!(128, k128.clone(), AesKey128::new(&k128.clone().try_into().unwrap()));
    check!(192, k192.clone(), AesKey192::new(&k192.clone().try_into().unwrap()));
    check!(256, k256.clone(), AesKey256::new(&k256.clone().try_into().unwrap()));
}

#[test]
fn aria_modes_vs_openssl() {
    if !openssl_ok() {
        eprintln!("SKIP aria_modes_vs_openssl — openssl 없음");
        return;
    }
    use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
    let iv = pattern(16, 9);
    let pt = pattern(48, 5);
    macro_rules! check {
        ($ks:literal, $key:expr, $k:expr) => {{
            let key = $key;
            let k = $k;
            let ours = k.ecb_encrypt(&pt).unwrap();
            assert_eq!(ours, openssl_enc(&format!("aria-{}-ecb", $ks), &key, None, &pt), "ARIA-{} ECB", $ks);
            let ours = k.cbc_encrypt_nopad(&pt, &iv.clone().try_into().unwrap()).unwrap();
            assert_eq!(ours, openssl_enc(&format!("aria-{}-cbc", $ks), &key, Some(&iv), &pt), "ARIA-{} CBC", $ks);
            let ours = k.ctr_crypt(&pt, &iv.clone().try_into().unwrap());
            assert_eq!(ours, openssl_enc(&format!("aria-{}-ctr", $ks), &key, Some(&iv), &pt), "ARIA-{} CTR", $ks);
            let ours = k.ofb_crypt(&pt, &iv.clone().try_into().unwrap());
            assert_eq!(ours, openssl_enc(&format!("aria-{}-ofb", $ks), &key, Some(&iv), &pt), "ARIA-{} OFB", $ks);
            let ours = k.cfb_encrypt(&pt, &iv.clone().try_into().unwrap(), 128).unwrap();
            assert_eq!(ours, openssl_enc(&format!("aria-{}-cfb", $ks), &key, Some(&iv), &pt), "ARIA-{} CFB128", $ks);
        }};
    }
    let k128 = pattern(16, 1);
    let k192 = pattern(24, 2);
    let k256 = pattern(32, 4);
    check!(128, k128.clone(), AriaKey128::new(&k128.clone().try_into().unwrap()));
    check!(192, k192.clone(), AriaKey192::new(&k192.clone().try_into().unwrap()));
    check!(256, k256.clone(), AriaKey256::new(&k256.clone().try_into().unwrap()));
}

#[test]
fn seed_modes_vs_python() {
    // OpenSSL 3.x 는 SEED 를 legacy provider 로 분리(기본 미로드) → Python cryptography
    // `decrepit.SEED` 를 oracle 로 사용 (RFC 4269).
    if !have("python3", &["-c", "from cryptography.hazmat.decrepit.ciphers.algorithms import SEED"]) {
        eprintln!("SKIP seed_modes_vs_python — python cryptography SEED 없음");
        return;
    }
    use crate::core::seed::SeedKey128;
    let key = pattern(16, 1);
    let iv = pattern(16, 11);
    let pt = pattern(48, 6);
    let k = SeedKey128::new(&key.clone().try_into().unwrap());
    let iv16: [u8; 16] = iv.clone().try_into().unwrap();
    // Python 으로 4 모드 한 번에 계산 (ECB/CBC/OFB/CFB128).
    let out = py(&format!(
        "from cryptography.hazmat.decrepit.ciphers.algorithms import SEED;\
         from cryptography.hazmat.primitives.ciphers import Cipher, modes;\
         k=bytes.fromhex('{key}');iv=bytes.fromhex('{iv}');pt=bytes.fromhex('{pt}');\
         enc=lambda m:(lambda c:(c.update(pt)+c.finalize()).hex())(Cipher(SEED(k),m).encryptor());\
         print(enc(modes.ECB()));print(enc(modes.CBC(iv)));print(enc(modes.OFB(iv)));print(enc(modes.CFB(iv)))",
        key = hexstr(&key), iv = hexstr(&iv), pt = hexstr(&pt)
    ));
    let refs: Vec<&str> = out.lines().collect();
    assert_eq!(hexstr(&k.ecb_encrypt(&pt).unwrap()), refs[0], "SEED ECB");
    assert_eq!(hexstr(&k.cbc_encrypt_nopad(&pt, &iv16).unwrap()), refs[1], "SEED CBC");
    assert_eq!(hexstr(&k.ofb_crypt(&pt, &iv16)), refs[2], "SEED OFB");
    assert_eq!(hexstr(&k.cfb_encrypt(&pt, &iv16, 128).unwrap()), refs[3], "SEED CFB128");
}

// ---------------------------------------------------------------------------
// 해시 / MAC — Python hashlib / hmac
// ---------------------------------------------------------------------------

#[test]
fn sha2_vs_python() {
    if !have("python3", &["-c", "import hashlib"]) {
        eprintln!("SKIP sha2_vs_python — python3 없음");
        return;
    }
    let data = pattern(200, 13);
    let dhex = hexstr(&data);
    for (name, ours) in [
        ("sha224", crate::core::hash::sha224(&data).to_vec()),
        ("sha256", crate::core::hash::sha256(&data).to_vec()),
        ("sha384", crate::core::hash::sha384(&data).to_vec()),
        ("sha512", crate::core::hash::sha512(&data).to_vec()),
    ] {
        let ref_hex = py(&format!(
            "import hashlib;print(hashlib.{name}(bytes.fromhex('{dhex}')).hexdigest())"
        ));
        assert_eq!(hexstr(&ours), ref_hex, "{name}");
    }
}

#[test]
fn hmac_vs_python() {
    if !have("python3", &["-c", "import hmac"]) {
        eprintln!("SKIP hmac_vs_python — python3 없음");
        return;
    }
    let key = pattern(40, 21); // ≥112 bit
    let data = pattern(150, 22);
    let khex = hexstr(&key);
    let dhex = hexstr(&data);
    let ours256 = crate::core::mac::hmac_sha256(&key, &data).unwrap();
    let ref256 = py(&format!(
        "import hmac,hashlib;print(hmac.new(bytes.fromhex('{khex}'),bytes.fromhex('{dhex}'),hashlib.sha256).hexdigest())"
    ));
    assert_eq!(hexstr(&ours256), ref256, "HMAC-SHA-256");
    let ours512 = crate::core::mac::hmac_sha512(&key, &data).unwrap();
    let ref512 = py(&format!(
        "import hmac,hashlib;print(hmac.new(bytes.fromhex('{khex}'),bytes.fromhex('{dhex}'),hashlib.sha512).hexdigest())"
    ));
    assert_eq!(hexstr(&ours512), ref512, "HMAC-SHA-512");
}

// ---------------------------------------------------------------------------
// AES-GCM — Python cryptography (AESGCM AEAD)
// ---------------------------------------------------------------------------

#[test]
fn aes_gcm_vs_python() {
    if !python_crypto_ok() {
        eprintln!("SKIP aes_gcm_vs_python — python cryptography 없음");
        return;
    }
    use crate::core::aes::AesKey256;
    let key = pattern(32, 1);
    let nonce = pattern(12, 8);
    let pt = pattern(40, 2);
    let k = AesKey256::new(&key.clone().try_into().unwrap());
    let (ct, tag) = k.gcm_encrypt(&pt, &[], &nonce).unwrap();
    // Python AESGCM 은 ct||tag 를 반환 — 분리 후 비교.
    let ref_hex = py(&format!(
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM;\
         ct=AESGCM(bytes.fromhex('{}')).encrypt(bytes.fromhex('{}'),bytes.fromhex('{}'),None);\
         print(ct.hex())",
        hexstr(&key), hexstr(&nonce), hexstr(&pt)
    ));
    let ref_bytes = unhex(&ref_hex);
    let (ref_ct, ref_tag) = ref_bytes.split_at(ref_bytes.len() - 16);
    assert_eq!(ct, ref_ct, "AES-256-GCM ciphertext");
    assert_eq!(tag, ref_tag, "AES-256-GCM tag");
}

// ---------------------------------------------------------------------------
// ECDSA P-256 — Python cryptography (양방향 interop)
// ---------------------------------------------------------------------------

#[test]
fn ecdsa_p256_interop_with_python() {
    if !python_crypto_ok() {
        eprintln!("SKIP ecdsa_p256_interop_with_python — python cryptography 없음");
        return;
    }
    use crate::core::ecdsa::ecdsa::{EcdsaP256, EcdsaP256KeyPair, EcdsaP256PublicKey, EcdsaP256Signature};
    use crate::core::ecdsa::p256::field::{fe_from_bytes_be_strict, fe_to_bytes_be};
    use crate::core::ecdsa::p256::scalar::sc_from_bytes_be_strict;

    let msg = b"cross-check message for ECDSA P-256 interop";

    // --- 방향 1: 우리 sign → Python verify ---
    let d = pattern(32, 0x11);
    // d 가 [1,n) 보장: 작은 값이라 OK (pattern 은 0xNN..). from_private_be 가 검증.
    let kp = EcdsaP256KeyPair::from_private_be(&d.clone().try_into().unwrap()).unwrap();
    let pk = kp.public_key();
    let sig = kp.sign_deterministic(msg).unwrap();
    let qx = fe_to_bytes_be(&pk.q_x);
    let qy = fe_to_bytes_be(&pk.q_y);
    let r = sig.r_be();
    let s = sig.s_be();
    let verdict = py(&format!(
        "from cryptography.hazmat.primitives.asymmetric import ec,utils;\
         from cryptography.hazmat.primitives import hashes;\
         pk=ec.EllipticCurvePublicNumbers(int('{qx}',16),int('{qy}',16),ec.SECP256R1()).public_key();\
         sig=utils.encode_dss_signature(int('{r}',16),int('{s}',16));\
         pk.verify(sig,bytes.fromhex('{m}'),ec.ECDSA(hashes.SHA256()));\
         print('OK')",
        qx = hexstr(&qx), qy = hexstr(&qy), r = hexstr(&r), s = hexstr(&s), m = hexstr(msg)
    ));
    assert_eq!(verdict, "OK", "우리 sign → Python verify");

    // --- 방향 2: Python sign → 우리 verify ---
    let out = py(&format!(
        "from cryptography.hazmat.primitives.asymmetric import ec,utils;\
         from cryptography.hazmat.primitives import hashes;\
         k=ec.generate_private_key(ec.SECP256R1());\
         n=k.public_key().public_numbers();\
         sig=k.sign(bytes.fromhex('{m}'),ec.ECDSA(hashes.SHA256()));\
         r,s=utils.decode_dss_signature(sig);\
         print('%064x %064x %064x %064x'%(n.x,n.y,r,s))",
        m = hexstr(msg)
    ));
    let parts: Vec<&str> = out.split_whitespace().collect();
    let qx2 = unhex(parts[0]);
    let qy2 = unhex(parts[1]);
    let r2 = unhex(parts[2]);
    let s2 = unhex(parts[3]);
    let pk2 = EcdsaP256PublicKey {
        q_x: fe_from_bytes_be_strict(&qx2.try_into().unwrap()).unwrap(),
        q_y: fe_from_bytes_be_strict(&qy2.try_into().unwrap()).unwrap(),
    };
    let sig2 = EcdsaP256Signature {
        r: sc_from_bytes_be_strict(&r2.try_into().unwrap()).unwrap(),
        s: sc_from_bytes_be_strict(&s2.try_into().unwrap()).unwrap(),
    };
    assert!(EcdsaP256::verify(&pk2, msg, &sig2), "Python sign → 우리 verify");
}

// ---------------------------------------------------------------------------
// ECDH P-256 — Python cryptography (shared secret interop)
// ---------------------------------------------------------------------------

#[test]
fn ecdh_p256_interop_with_python() {
    if !python_crypto_ok() {
        eprintln!("SKIP ecdh_p256_interop_with_python — python cryptography 없음");
        return;
    }
    use crate::core::ecdh::{EcdhP256, EcdhP256PrivateKey, EcdhP256PublicKey};

    // 우리 키쌍 (고정 d).
    let d = pattern(32, 0x22);
    let our_sk = EcdhP256PrivateKey::from_be_bytes(&d.clone().try_into().unwrap()).unwrap();
    let our_pk = our_sk.public_key();
    let our_x = our_pk.x_be();
    let our_y = our_pk.y_be();

    // Python 키쌍 생성 + Python pubkey 좌표 + Python 이 우리 pubkey 로 계산한 shared secret.
    let out = py(&format!(
        "from cryptography.hazmat.primitives.asymmetric import ec;\
         k=ec.generate_private_key(ec.SECP256R1());\
         n=k.public_key().public_numbers();\
         peer=ec.EllipticCurvePublicNumbers(int('{ourx}',16),int('{oury}',16),ec.SECP256R1()).public_key();\
         z=k.exchange(ec.ECDH(),peer);\
         print('%064x %064x %s'%(n.x,n.y,z.hex()))",
        ourx = hexstr(&our_x), oury = hexstr(&our_y)
    ));
    let parts: Vec<&str> = out.split_whitespace().collect();
    let py_x = unhex(parts[0]);
    let py_y = unhex(parts[1]);
    let py_shared = unhex(parts[2]);

    // 우리가 Python pubkey 로 계산한 shared secret.
    let peer_pk = EcdhP256PublicKey::from_be_coords(
        &py_x.try_into().unwrap(),
        &py_y.try_into().unwrap(),
    )
    .unwrap();
    let our_shared = EcdhP256::key_agreement(&our_sk, &peer_pk).unwrap();

    // 양측이 동일한 shared secret (= 공통점 x 좌표) 도출.
    assert_eq!(our_shared.as_bytes().to_vec(), py_shared, "ECDH P-256 shared secret interop");
}

// ---------------------------------------------------------------------------
// 공유 비밀 KDF — SP 800-56C Rev.2 2단계 (HMAC 추출 → SP 800-108 counter 확장)
// Z 는 Python cryptography 가 계산, 유도는 Python `hmac` 으로 손으로 재계산 +
// cryptography.KBKDFHMAC 로 확장 단계 이중 확인. Engine 공개 서비스와 byte-exact.
// ---------------------------------------------------------------------------

#[test]
fn shared_secret_two_step_kdf_vs_python() {
    if !python_crypto_ok() {
        eprintln!("SKIP shared_secret_two_step_kdf_vs_python — python cryptography 없음");
        return;
    }
    let e = crate::CryptoEngine::new();
    e.power_on().unwrap();

    let d = pattern(32, 0x33);
    let our_sk = e.ecdh_p256_import_private_key(&d.try_into().unwrap()).unwrap();
    let our_pk = our_sk.public_key();
    // Context 는 0x00 과 비 ASCII 바이트를 포함 (Label 은 0x00 금지). 80 byte = PRF 3 블록, 절단.
    let (label, ctx, out_len) = (b"xcheck-kex".as_slice(), b"session-\x01\x00\xff".as_slice(), 80usize);

    // Python: 키쌍 생성 → Z → K_DK = HMAC(0x00×64, Z)
    //         → K(i) = HMAC(K_DK, [i]_32 ‖ Label ‖ 00 ‖ Context ‖ [L]_32), L 은 비트 단위.
    let out = py(&format!(
        "\nimport hmac,hashlib,struct\n\
         from cryptography.hazmat.primitives.asymmetric import ec\n\
         from cryptography.hazmat.primitives import hashes\n\
         from cryptography.hazmat.primitives.kdf.kbkdf import KBKDFHMAC,Mode,CounterLocation\n\
         k=ec.generate_private_key(ec.SECP256R1())\n\
         n=k.public_key().public_numbers()\n\
         peer=ec.EllipticCurvePublicNumbers(int('{ourx}',16),int('{oury}',16),ec.SECP256R1()).public_key()\n\
         z=k.exchange(ec.ECDH(),peer)\n\
         label=bytes.fromhex('{label}'); ctx=bytes.fromhex('{ctx}'); L={len}\n\
         kdk=hmac.new(bytes(64),z,hashlib.sha256).digest()\n\
         okm=b''.join(hmac.new(kdk,struct.pack('>I',i)+label+bytes(1)+ctx+struct.pack('>I',8*L),hashlib.sha256).digest() for i in range(1,(L+31)//32+1))[:L]\n\
         lib=KBKDFHMAC(algorithm=hashes.SHA256(),mode=Mode.CounterMode,length=L,rlen=4,llen=4,location=CounterLocation.BeforeFixed,label=label,context=ctx,fixed=None).derive(kdk)\n\
         assert lib==okm\n\
         print('%064x %064x %s'%(n.x,n.y,okm.hex()))\n",
        ourx = hexstr(&our_pk.x_be()),
        oury = hexstr(&our_pk.y_be()),
        label = hexstr(label),
        ctx = hexstr(ctx),
        len = out_len,
    ));
    let parts: Vec<&str> = out.split_whitespace().collect();
    let peer_pk = crate::core::ecdh::EcdhP256PublicKey::from_be_coords(
        &unhex(parts[0]).try_into().unwrap(),
        &unhex(parts[1]).try_into().unwrap(),
    )
    .unwrap();

    let z = e.ecdh_p256_agree(&our_sk, &peer_pk).unwrap();
    let mut ours = vec![0u8; out_len];
    e.derive_key_from_shared_secret(&z, label, ctx, &mut ours).unwrap();
    assert_eq!(hexstr(&ours), parts[2], "2단계 KDF (56C r2 §5) — Python 과 byte-exact");
}
