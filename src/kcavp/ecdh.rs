//! ECDH KCAVP (NSR `<vendor>_kex_I_0` 디렉터리) `.req` → `.rsp` 러너.
//!
//! ## NSR 형식 (NIST CAVS 와 다름!)
//!
//! ### KAKAT (Key Agreement KAT) — full point output
//! ```text
//! [P-256]
//! j = 1
//! rA   = <hex>      // Alice 의 비밀 (informational, 채점 계산엔 미사용)
//! rB   = <hex>      // Bob (responder, 우리) 의 비밀 — KAB 계산 시 scalar 로 사용
//! KTA1x = <hex>     // KTA1 = rA · G — Alice 의 public key x
//! KTA1y = <hex>     // KTA1 = rA · G — Alice 의 public key y
//! [output] KABx, KABy = ?    // KAB = rB · KTA1 = rA·rB·G (full affine point)
//! ```
//! NIST CDH primitive 와 달리 **공유 점의 (x, y) 둘 다 출력** (NSR 양 좌표 검증).
//! **rA 는 record 에 포함되지만 채점 식에 미사용** (1차 NSR PASS 실패 회귀 함정 — 2026-05-04 수정).
//!
//! ### KPG (Key Pair Generation)
//! ```text
//! [P-256]
//! 시험기관에 N개의 키쌍을 생성하여 제출하시기 바랍니다.   // (cp949 한국어)
//! [output] N 개의 (d, Qx, Qy) 블록
//! ```
//! N = 안내문 줄의 (유일한) ASCII 정수 (default 15) — `parse_kpg_count`.
//!
//! ### PKV (Public Key Validation)
//! ```text
//! [P-256]
//! Qx = <hex>
//! Qy = <hex>
//! [반복, 빈줄 separator]
//! [output 각 record] Result = P or F
//! ```
//!
//! ## 라인 엔딩
//!
//! NSR `.sam` 은 CRLF (`\r\n`). 각 파일 trailing convention:
//! - KAKAT: 마지막 record 의 `KABy = ?` 뒤 trailing newline 없음
//! - KPG  : 마지막 record 뒤 빈 줄 1 (CRLF × 2)
//! - PKV  : 마지막 `Result = P or F` 뒤 trailing newline 없음
//!
//! ## 곡선 지원
//!
//! - **P-256** ✅ (32-byte 좌표) — ECDSA P-256 산술 (`crate::core::ecdsa::p256::*`) 직접 사용
//! - **P-224** ✅ (28-byte 좌표) — RustCrypto `p224` crate
//! - 기타 (P-224 외 P-*, B-*, K-*) 자동 SKIP — 우리 scope 외

use crate::core::ecdh::EcdhP256PublicKey;
use crate::core::ecdh_p224::EcdhP224PublicKey;
use crate::core::ecdsa::p256::{
    field::{fe_from_bytes_be_strict, fe_to_bytes_be},
    point::{AffinePoint, JacPoint},
    scalar::sc_from_bytes_be_strict,
    scalar_mul::scalar_mul,
};
use crate::rng::drbg::KcmvpDrbg;

// ============================================================================
// 파일명 파서 — `ECDH_(P-256)_KAKAT.req` 같은 형식.
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum EcdhCurve {
    P256,
    P224,
    // 미구현 곡선 (자동 SKIP): P-* 다른 변종, B-233/283, K-233/283.
}

impl EcdhCurve {
    pub fn coord_bytes(&self) -> usize {
        match self {
            EcdhCurve::P256 => 32,
            EcdhCurve::P224 => 28,
        }
    }
    pub fn header_label(&self) -> &'static str {
        match self {
            EcdhCurve::P256 => "P-256",
            EcdhCurve::P224 => "P-224",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum EcdhKind { Kakat, Kpg, Pkv }

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct EcdhFileSpec { pub curve: EcdhCurve, pub kind: EcdhKind }

pub fn parse_filename_ecdh(name: &str) -> Result<EcdhFileSpec, String> {
    let stem = name.trim_end_matches(".req");
    if !stem.starts_with("ECDH_") {
        return Err(format!("'ECDH_' 접두 아님: {name}"));
    }
    let after = &stem["ECDH_".len()..];
    let (curve_paren, rest) = after.split_once('_')
        .ok_or_else(|| format!("형식 오류: {name}"))?;
    let curve = match curve_paren {
        "(P-256)" => EcdhCurve::P256,
        "(P-224)" => EcdhCurve::P224,
        "(B-233)" | "(B-283)" | "(K-233)" | "(K-283)" => {
            return Err(format!("scope 외 곡선: {curve_paren}"));
        }
        other => return Err(format!("미지원 곡선: {other}")),
    };
    let kind = match rest {
        "KAKAT" => EcdhKind::Kakat,
        "KPG" => EcdhKind::Kpg,
        "PKV" => EcdhKind::Pkv,
        other => return Err(format!("미지원 카테고리: {other}")),
    };
    Ok(EcdhFileSpec { curve, kind })
}

// ============================================================================
// hex 유틸.
// ============================================================================

fn hex_decode(s: &str, line_no: usize, field: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err(format!("line {line_no} {field}: hex 홀수 길이"));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = nib(bytes[i]).ok_or_else(|| format!("line {line_no} {field}"))?;
        let lo = nib(bytes[i + 1]).ok_or_else(|| format!("line {line_no} {field}"))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn nib(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02X}", b));
    }
    s
}

fn pad_or_extract(bytes: &[u8], n: usize, line_no: usize, field: &str) -> Result<Vec<u8>, String> {
    if bytes.len() == n {
        Ok(bytes.to_vec())
    } else if bytes.len() < n {
        let mut out = vec![0u8; n];
        out[n - bytes.len()..].copy_from_slice(bytes);
        Ok(out)
    } else {
        Err(format!("line {line_no} {field}: hex 길이 {} 초과 ({} byte)", n, bytes.len()))
    }
}

// ============================================================================
// KAKAT — j/rA/rB/KTA1x/KTA1y → KABx/KABy
// ============================================================================

#[derive(Debug, Clone)]
pub struct KakatRecord {
    pub j: u32,
    pub r_a: Vec<u8>,
    pub r_b: Vec<u8>,
    pub kta1_x: Vec<u8>,
    pub kta1_y: Vec<u8>,
}

pub fn parse_records_kakat(text: &str, curve: EcdhCurve) -> Result<Vec<KakatRecord>, String> {
    let n = curve.coord_bytes();
    let mut records = Vec::new();
    let mut cur: Option<(Option<u32>, Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>)> = None;

    let flush = |cur: &mut Option<(Option<u32>, Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>)>,
                 records: &mut Vec<KakatRecord>| -> Result<(), String> {
        if let Some((j, ra, rb, x, y)) = cur.take() {
            records.push(KakatRecord {
                j: j.ok_or("j 부재")?,
                r_a: ra.ok_or("rA 부재")?,
                r_b: rb.ok_or("rB 부재")?,
                kta1_x: x.ok_or("KTA1x 부재")?,
                kta1_y: y.ok_or("KTA1y 부재")?,
            });
        }
        Ok(())
    };

    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let line_no = idx + 1;
        if line.is_empty() || line.starts_with('#') || (line.starts_with('[') && line.ends_with(']')) {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue; };
        let key = key.trim();
        let value = value.trim();
        match key {
            "j" => {
                flush(&mut cur, &mut records)?;
                let v: u32 = value.parse().map_err(|e| format!("line {line_no} j: {e}"))?;
                cur = Some((Some(v), None, None, None, None));
            }
            "rA" => {
                let bytes = hex_decode(value, line_no, "rA")?;
                let bytes = pad_or_extract(&bytes, n, line_no, "rA")?;
                cur.as_mut().ok_or(format!("line {line_no}: j 전 rA"))?.1 = Some(bytes);
            }
            "rB" => {
                let bytes = hex_decode(value, line_no, "rB")?;
                let bytes = pad_or_extract(&bytes, n, line_no, "rB")?;
                cur.as_mut().ok_or(format!("line {line_no}: j 전 rB"))?.2 = Some(bytes);
            }
            "KTA1x" => {
                let bytes = hex_decode(value, line_no, "KTA1x")?;
                let bytes = pad_or_extract(&bytes, n, line_no, "KTA1x")?;
                cur.as_mut().ok_or(format!("line {line_no}: j 전 KTA1x"))?.3 = Some(bytes);
            }
            "KTA1y" => {
                let bytes = hex_decode(value, line_no, "KTA1y")?;
                let bytes = pad_or_extract(&bytes, n, line_no, "KTA1y")?;
                cur.as_mut().ok_or(format!("line {line_no}: j 전 KTA1y"))?.4 = Some(bytes);
            }
            _ => {} // KABx/KABy in .sam 등 무시.
        }
    }
    flush(&mut cur, &mut records)?;
    Ok(records)
}

#[derive(Debug, Clone)]
pub struct KakatOutput {
    pub kab_x: Vec<u8>,
    pub kab_y: Vec<u8>,
}

/// P-256: KAB = rB · KTA1 (full point).
///
/// **NSR KCAVP convention** (확정 2026-05-04):
/// - `KTA1 = rA · G` 는 **A 의 public key** (peer transmitted public).
/// - 채점 대상은 responder B 의 시각: `KAB = rB · KTA1 = rA · rB · G`.
/// - rA 는 record 에 포함되어도 (정보 표시용) **계산에 미사용**.
///
/// OpenSSL 3.6.1 + pure-Python ECC 2-oracle 첫 NSR record byte-exact 검증.
pub fn run_kakat_p256(rec: &KakatRecord) -> Result<KakatOutput, String> {
    let mut r_b = [0u8; 32];
    r_b.copy_from_slice(&rec.r_b);
    let mut x = [0u8; 32];
    x.copy_from_slice(&rec.kta1_x);
    let mut y = [0u8; 32];
    y.copy_from_slice(&rec.kta1_y);

    let sc = sc_from_bytes_be_strict(&r_b).ok_or("rB out of range")?;
    let xf = fe_from_bytes_be_strict(&x).ok_or("KTA1x out of range")?;
    let yf = fe_from_bytes_be_strict(&y).ok_or("KTA1y out of range")?;
    let aff = AffinePoint::from_affine_be_unchecked(xf, yf);
    if !aff.is_on_curve() { return Err("KTA1 not on curve".into()); }

    let result = scalar_mul(&sc, &JacPoint::from_affine(&aff));
    if result.is_identity() { return Err("KAB infinity".into()); }
    let result_aff = result.to_affine();
    Ok(KakatOutput {
        kab_x: fe_to_bytes_be(&result_aff.x()).to_vec(),
        kab_y: fe_to_bytes_be(&result_aff.y()).to_vec(),
    })
}

/// P-224: KAB = rB · KTA1 (full point) using p224 ProjectivePoint.
/// 컨벤션은 P-256 과 동일 — rA 는 informational, 채점은 rB · KTA1.
pub fn run_kakat_p224(rec: &KakatRecord) -> Result<KakatOutput, String> {
    use p224::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
    use p224::{EncodedPoint, NonZeroScalar, ProjectivePoint, PublicKey};
    use p224::elliptic_curve::group::Curve;

    let nz = NonZeroScalar::try_from(&rec.r_b[..]).map_err(|_| "rB out of range")?;
    let mut bytes = vec![0x04u8];
    bytes.extend_from_slice(&rec.kta1_x);
    bytes.extend_from_slice(&rec.kta1_y);
    let enc = EncodedPoint::from_bytes(&bytes).map_err(|_| "KTA1 invalid encoding")?;
    let pk_ct = PublicKey::from_encoded_point(&enc);
    let pk: PublicKey = Option::from(pk_ct).ok_or("KTA1 not on curve")?;

    // ProjectivePoint × NonZeroScalar.
    let proj = ProjectivePoint::from(*pk.as_affine()) * &*nz;
    let aff = proj.to_affine();
    let pt = aff.to_encoded_point(false);
    if pt.is_identity() { return Err("KAB infinity".into()); }
    let kx = pt.x().ok_or("no x")?.as_slice().to_vec();
    let ky = pt.y().ok_or("no y")?.as_slice().to_vec();
    Ok(KakatOutput { kab_x: kx, kab_y: ky })
}

/// .rsp 작성 — CRLF, KABx/KABy 채움. record 사이 빈 줄, 마지막 record 의 KABy 뒤
/// trailing newline 없음 (NSR `.sam` 일치).
pub fn write_rsp_kakat(curve: EcdhCurve, records: &[KakatRecord], outputs: &[KakatOutput]) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let _ = write!(s, "[{}]\r\n", curve.header_label());
    let last = records.len().saturating_sub(1);
    for (i, (rec, out)) in records.iter().zip(outputs).enumerate() {
        let _ = write!(s, "j = {}\r\n", rec.j);
        let _ = write!(s, "rA = {}\r\n", hex_upper(&rec.r_a));
        let _ = write!(s, "rB = {}\r\n", hex_upper(&rec.r_b));
        let _ = write!(s, "KTA1x = {}\r\n", hex_upper(&rec.kta1_x));
        let _ = write!(s, "KTA1y = {}\r\n", hex_upper(&rec.kta1_y));
        let _ = write!(s, "KABx = {}\r\n", hex_upper(&out.kab_x));
        if i == last {
            let _ = write!(s, "KABy = {}", hex_upper(&out.kab_y));
        } else {
            let _ = write!(s, "KABy = {}\r\n\r\n", hex_upper(&out.kab_y));
        }
    }
    s
}

// ============================================================================
// KPG — N 개 keypair 생성 (d, Qx, Qy). N = req 안내문의 ASCII 정수 (default 15).
// ============================================================================

/// 숫자가 없는 안내문에 적용하는 키쌍 개수.
pub const DEFAULT_KPG_KEYPAIRS: usize = 15;

/// req 본문에서 키쌍 개수 추출 — `[...]` header 는 skip, cp949 한국어 안내문
/// ("시험기관에 15개의 키쌍을 …") 의 ASCII 정수. 숫자가 전혀 없으면 default 15.
///
/// 개수는 **숫자가 나오는 첫 줄에 정수가 정확히 하나**이고 그 정수가 식별자의 일부
/// (`P-256`, `P256` 처럼 ASCII 영문자·`-`·`_` 바로 뒤) 가 아닐 때만 받아들인다.
/// 그렇지 않으면 곡선 이름의 256 따위를 개수로 읽지 않고 Err. 빈 본문도 Err.
pub fn parse_kpg_count(text: &str) -> Result<usize, String> {
    let mut any_line = false;
    for (idx, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        any_line = true;
        // `[P-256]` 같은 header skip.
        if line.starts_with('[') || line.starts_with('#') {
            continue;
        }
        // 이 줄의 ASCII 숫자 run 과 각 run 바로 앞 문자를 모은다.
        let mut runs: Vec<(Option<char>, String)> = Vec::new();
        let mut prev: Option<char> = None;
        let mut in_run = false;
        for c in line.chars() {
            if c.is_ascii_digit() {
                if !in_run {
                    runs.push((prev, String::new()));
                    in_run = true;
                }
                if let Some(last) = runs.last_mut() {
                    last.1.push(c);
                }
            } else {
                in_run = false;
            }
            prev = Some(c);
        }
        let (before, digits) = match runs.as_slice() {
            [] => continue,
            [one] => one,
            _ => {
                return Err(format!(
                    "KPG 개수 모호 (line {}): 한 줄에 정수 {} 개",
                    idx + 1,
                    runs.len()
                ))
            }
        };
        if matches!(before, Some(c) if c.is_ascii_alphabetic() || *c == '-' || *c == '_') {
            return Err(format!(
                "KPG 개수 모호 (line {}): '{}' 는 식별자의 일부 (곡선 이름?)",
                idx + 1,
                digits
            ));
        }
        return digits
            .parse::<usize>()
            .map_err(|e| format!("KPG 개수 파싱 실패 (line {}): {}", idx + 1, e));
    }
    if !any_line {
        return Err("KPG 요청이 비어 있음".to_string());
    }
    Ok(DEFAULT_KPG_KEYPAIRS)
}

/// [`parse_kpg_count`] 의 종전 시그니처. 읽을 수 없는 본문은 0 — `run_kpg_*_batch` 가
/// 0 개를 거부하므로 조용히 통과하지 않는다. 새 코드는 `parse_kpg_count` 를 쓸 것.
pub fn count_kpg_keypairs(text: &str) -> usize {
    parse_kpg_count(text).unwrap_or(0)
}

/// KPG 한 파일이 요구할 수 있는 키쌍 개수 상한. 실제 NSR 요청은 15/30 개.
/// `parse_kpg_count` 는 안내문의 ASCII 정수를 그대로 돌려주므로, 손상된 파일의
/// 거대한 값이 `Vec::with_capacity` 패닉(capacity overflow)으로 이어지지 않게 막는다.
pub const MAX_KPG_KEYPAIRS: usize = 1000;

/// 0 개 (헤더뿐인 `.rsp` 가 OK 로 보고됨) 와 상한 초과를 할당 전에 거부.
fn check_kpg_count(count: usize) -> Result<(), String> {
    if count == 0 || count > MAX_KPG_KEYPAIRS {
        return Err(format!(
            "KPG 키쌍 개수 {} 가 허용 범위 1..={} 밖",
            count, MAX_KPG_KEYPAIRS
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct KpgOutput {
    pub d: Vec<u8>,
    pub q_x: Vec<u8>,
    pub q_y: Vec<u8>,
}

pub fn run_kpg_p256_batch(count: usize) -> Result<Vec<KpgOutput>, String> {
    use crate::core::ecdh::EcdhP256PrivateKey;
    check_kpg_count(count)?;
    let mut drbg = KcmvpDrbg::new_zeroed();
    drbg.reseed().map_err(|e| format!("DRBG 시딩: {e}"))?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let sk = EcdhP256PrivateKey::generate_with_drbg(&mut drbg)
            .map_err(|e| format!("keygen: {e}"))?;
        let pk = sk.public_key().map_err(|e| format!("public key: {e}"))?;
        out.push(KpgOutput {
            d: sk.as_be_bytes().to_vec(),
            q_x: pk.x_be().to_vec(),
            q_y: pk.y_be().to_vec(),
        });
    }
    Ok(out)
}

pub fn run_kpg_p224_batch(count: usize) -> Result<Vec<KpgOutput>, String> {
    use crate::core::ecdh_p224::EcdhP224PrivateKey;
    check_kpg_count(count)?;
    let mut drbg = KcmvpDrbg::new_zeroed();
    drbg.reseed().map_err(|e| format!("DRBG 시딩: {e}"))?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let sk = EcdhP224PrivateKey::generate_with_drbg(&mut drbg)
            .map_err(|e| format!("keygen: {e}"))?;
        let pk = sk.public_key().map_err(|e| format!("public key: {e}"))?;
        out.push(KpgOutput {
            d: sk.as_be_bytes().to_vec(),
            q_x: pk.x_be().to_vec(),
            q_y: pk.y_be().to_vec(),
        });
    }
    Ok(out)
}

/// .rsp 작성 — CRLF, 각 record 사이 빈 줄, 마지막 record 뒤에도 빈 줄 1 (NSR `.sam` 일치).
pub fn write_rsp_kpg(curve: EcdhCurve, outputs: &[KpgOutput]) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let _ = write!(s, "[{}]\r\n\r\n", curve.header_label());
    for (i, out) in outputs.iter().enumerate() {
        if i > 0 {
            let _ = write!(s, "\r\n");
        }
        let _ = write!(s, "d = {}\r\n", hex_upper(&out.d));
        let _ = write!(s, "Qx = {}\r\n", hex_upper(&out.q_x));
        let _ = write!(s, "Qy = {}\r\n", hex_upper(&out.q_y));
    }
    let _ = write!(s, "\r\n"); // 마지막 record 뒤 빈 줄.
    s
}

// ============================================================================
// PKV — Qx/Qy 페어 → Result = P/F.
// ============================================================================

#[derive(Debug, Clone)]
pub struct PkvRecord {
    pub q_x: Vec<u8>,
    pub q_y: Vec<u8>,
}

pub fn parse_records_pkv(text: &str, curve: EcdhCurve) -> Result<Vec<PkvRecord>, String> {
    let n = curve.coord_bytes();
    let mut records = Vec::new();
    let mut cur: Option<(Option<Vec<u8>>, Option<Vec<u8>>)> = None;
    let flush = |cur: &mut Option<(Option<Vec<u8>>, Option<Vec<u8>>)>,
                 records: &mut Vec<PkvRecord>| -> Result<(), String> {
        if let Some((x, y)) = cur.take() {
            records.push(PkvRecord {
                q_x: x.ok_or("Qx 부재")?,
                q_y: y.ok_or("Qy 부재")?,
            });
        }
        Ok(())
    };
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let line_no = idx + 1;
        if line.is_empty() {
            // 빈 줄 = record separator.
            flush(&mut cur, &mut records)?;
            continue;
        }
        if line.starts_with('#') || (line.starts_with('[') && line.ends_with(']')) {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue; };
        let key = key.trim();
        let value = value.trim();
        match key {
            "Qx" => {
                let bytes = pad_or_extract(&hex_decode(value, line_no, "Qx")?, n, line_no, "Qx")?;
                // 같은 record 에 Qx 가 다시 나오면 빈 줄(구분자) 유실 — 덮어쓰면 점 하나가 사라진다.
                let slot = &mut cur.get_or_insert((None, None)).0;
                if slot.is_some() {
                    return Err(format!("line {line_no}: record 내 Qx 중복 (빈 줄 구분 누락)"));
                }
                *slot = Some(bytes);
            }
            "Qy" => {
                let bytes = pad_or_extract(&hex_decode(value, line_no, "Qy")?, n, line_no, "Qy")?;
                let slot = &mut cur.get_or_insert((None, None)).1;
                if slot.is_some() {
                    return Err(format!("line {line_no}: record 내 Qy 중복 (빈 줄 구분 누락)"));
                }
                *slot = Some(bytes);
            }
            _ => {}
        }
    }
    flush(&mut cur, &mut records)?;
    Ok(records)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkvResult { Pass, Fail }

pub fn run_pkv_p256(rec: &PkvRecord) -> PkvResult {
    let mut x = [0u8; 32]; x.copy_from_slice(&rec.q_x);
    let mut y = [0u8; 32]; y.copy_from_slice(&rec.q_y);
    match EcdhP256PublicKey::from_be_coords(&x, &y) {
        Ok(_) => PkvResult::Pass,
        Err(_) => PkvResult::Fail,
    }
}

pub fn run_pkv_p224(rec: &PkvRecord) -> PkvResult {
    let mut x = [0u8; 28]; x.copy_from_slice(&rec.q_x);
    let mut y = [0u8; 28]; y.copy_from_slice(&rec.q_y);
    match EcdhP224PublicKey::from_be_coords(&x, &y) {
        Ok(_) => PkvResult::Pass,
        Err(_) => PkvResult::Fail,
    }
}

pub fn write_rsp_pkv(curve: EcdhCurve, records: &[PkvRecord], results: &[PkvResult]) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let _ = write!(s, "[{}]\r\n", curve.header_label());
    let last = records.len().saturating_sub(1);
    for (i, (rec, res)) in records.iter().zip(results).enumerate() {
        let _ = write!(s, "Qx = {}\r\n", hex_upper(&rec.q_x));
        let _ = write!(s, "Qy = {}\r\n", hex_upper(&rec.q_y));
        let res_str = match res { PkvResult::Pass => "P", PkvResult::Fail => "F" };
        if i == last {
            let _ = write!(s, "Result = {}", res_str);
        } else {
            let _ = write!(s, "Result = {}\r\n\r\n", res_str);
        }
    }
    s
}

// ============================================================================
// Tests — 실 NSR 형식 .req 합성 후 round-trip.
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_filename_ok() {
        assert_eq!(
            parse_filename_ecdh("ECDH_(P-256)_KAKAT.req").unwrap(),
            EcdhFileSpec { curve: EcdhCurve::P256, kind: EcdhKind::Kakat }
        );
        assert_eq!(
            parse_filename_ecdh("ECDH_(P-224)_PKV.req").unwrap(),
            EcdhFileSpec { curve: EcdhCurve::P224, kind: EcdhKind::Pkv }
        );
        assert!(parse_filename_ecdh("ECDH_(B-233)_KPG.req").is_err());
        assert!(parse_filename_ecdh("ECDH_(K-283)_KAKAT.req").is_err());
    }

    #[test]
    fn count_kpg_extracts_first_integer() {
        assert_eq!(count_kpg_keypairs("[P-256]\n시험기관에 15개의 키쌍을 생성"), 15);
        assert_eq!(count_kpg_keypairs("[P-256]\n시험기관에 30개의 키쌍을 생성"), 30);
        assert_eq!(count_kpg_keypairs("[P-256]\n키쌍 생성"), 15); // default
    }

    // ----- r5: KPG 개수는 기대한 모양에서만 읽는다 -----

    /// 실 NSR KPG `.req` 본문 (cp949) 을 러너와 같은 방식(lossy)으로 디코딩.
    fn kpg_req_cp949(curve: &str, count: &str) -> String {
        let mut b = Vec::new();
        b.extend_from_slice(format!("[{}]\r\n", curve).as_bytes());
        b.extend_from_slice(b"\xBD\xC3\xC7\xE8\xB1\xE2\xB0\xFC\xBF\xA1 "); // "시험기관에 "
        b.extend_from_slice(count.as_bytes());
        // "개의 키쌍을 생성하여 제출하시기 바랍니다."
        b.extend_from_slice(b"\xB0\xB3\xC0\xC7 \xC5\xB0\xBD\xD6\xC0\xBB \xBB\xFD\xBC\xBA\xC7\xCF\xBF\xA9 ");
        b.extend_from_slice(b"\xC1\xA6\xC3\xE2\xC7\xCF\xBD\xC3\xB1\xE2 \xB9\xD9\xB6\xF8\xB4\xCF\xB4\xD9.\r\n");
        String::from_utf8_lossy(&b).into_owned()
    }

    #[test]
    fn kpg_count_reads_real_request_shape() {
        assert_eq!(parse_kpg_count(&kpg_req_cp949("P-256", "15")), Ok(15));
        assert_eq!(parse_kpg_count(&kpg_req_cp949("P-224", "30")), Ok(30));
        assert_eq!(parse_kpg_count("[P-256]\n시험기관에 15개의 키쌍을 생성"), Ok(15));
        assert_eq!(parse_kpg_count("[P-256]\n시험기관에15개의 키쌍을 생성"), Ok(15));
        // 숫자가 전혀 없는 본문은 종전대로 default 15.
        assert_eq!(parse_kpg_count("[P-256]\n키쌍 생성"), Ok(15));
        // 종전 함수도 같은 값.
        assert_eq!(count_kpg_keypairs(&kpg_req_cp949("P-256", "15")), 15);
    }

    #[test]
    fn kpg_count_rejects_curve_name_and_ambiguous_integers() {
        // 괄호 없는 곡선 이름이 개수 앞에 오면 예전에는 256 을 개수로 읽었다.
        for bad in [
            "P-256 키쌍 15개",
            "[P-256]\nP-256 ... 15",
            "P-256",
            "[P-256]\ncurve P256\n15개",
            "[P-256]\n15개 또는 30개",
        ] {
            let e = parse_kpg_count(bad).expect_err(bad);
            assert!(e.contains("KPG"), "{:?}: {}", bad, e);
            // 종전 함수는 0 (→ batch 가 거부) 으로 떨어진다.
            assert_eq!(count_kpg_keypairs(bad), 0, "{:?}", bad);
        }
    }

    #[test]
    fn kpg_count_rejects_empty_request() {
        for bad in ["", "\r\n\r\n", "  \n"] {
            assert!(parse_kpg_count(bad).is_err(), "{:?}", bad);
        }
    }

    /// NSR `<vendor>_kex_I_0/ECDH_(P-256)_KAKAT.req` 첫 record (j=1).
    /// **KTA1 = rA · G** (A 의 public key) — KAB = rB · KTA1 = rA·rB·G.
    /// Expected KAB 는 OpenSSL 3.6.1 `pkeyutl -derive` + Python pure-ECC 두 oracle byte-exact 검증.
    /// 1차 NSR PASS 실패 (rA · KTA1 = rA²·G 출력) 의 회귀 잠금.
    #[test]
    fn kakat_p256_first_nsr_record_byte_exact() {
        let r_a = hex_to_vec("A9417DB6607514144064C2C965B3033D89BC6F6CD9AA266013A16954C78ABE5E");
        let r_b = hex_to_vec("EE6BCE3A608A94F12E7C3E28DD2D088D43E99D3693108B5C6286F65F04CF0D9C");
        let kta1_x = hex_to_vec("D3D95C2DFD8CD351BDB565431D36A99E786C1451B9FA8E081DD24E51562CF2CA");
        let kta1_y = hex_to_vec("B04D63FE63F132D038A85068D746B5EA53841FA700FB42F058201A2466A09496");
        let rec = KakatRecord { j: 1, r_a, r_b, kta1_x, kta1_y };
        let out = run_kakat_p256(&rec).unwrap();
        assert_eq!(
            hex_upper(&out.kab_x),
            "A6261D70F5D03A3F0BCE91DD89E6C7EACB1EFA3CC91B563608D725C4C9B603CB",
            "P-256 KAB x = rB · KTA1 (OpenSSL/Python 2-oracle expected)"
        );
        assert_eq!(
            hex_upper(&out.kab_y),
            "15BFCB2A0637B732954B9FF7E8419C7C500DCD7CBCE97B0BBEB5D08E92639014",
            "P-256 KAB y = rB · KTA1 (Python pure-ECC expected)"
        );
    }

    /// NSR `<vendor>_kex_I_0/ECDH_(P-224)_KAKAT.req` 첫 record (j=1).
    /// Expected KAB.x = OpenSSL 3.6.1 derive + Python pure-ECC byte-exact.
    #[test]
    fn kakat_p224_first_nsr_record_byte_exact() {
        let r_a = hex_to_vec("46738B36AE64042D8394A2A96BEB7530D95805C49DA0C4A932AFF55C");
        let r_b = hex_to_vec("4B9A79C964C1F869C7A43469C107457789BA22AECCBA24DC2B64EDDE");
        let kta1_x = hex_to_vec("E9BFFEBCEB64FCAA0B83EC157BA2F4C7AB5AA6425C0E7B46B447E0B5");
        let kta1_y = hex_to_vec("8AD4E5DB4637BE5DF847B8E72813305EE95369B0F72D99C5133AE344");
        let rec = KakatRecord { j: 1, r_a, r_b, kta1_x, kta1_y };
        let out = run_kakat_p224(&rec).unwrap();
        assert_eq!(
            hex_upper(&out.kab_x),
            "AC2639338CB90B65E0EFDB9DD82A5493EE4BB5E23CE1A06EE3B29D2F",
            "P-224 KAB x = rB · KTA1 (OpenSSL/Python 2-oracle expected)"
        );
        assert_eq!(
            hex_upper(&out.kab_y),
            "921F955655DF6B2F43259A8205EE6012221566E900BFD49497E87326",
            "P-224 KAB y = rB · KTA1 (Python pure-ECC expected)"
        );
    }

    /// 합성 round-trip 회귀 — KTA1 = rA · G 가정 하에 KAB = rB · KTA1 = rA · KTB1.
    /// (이전 버전은 KTA1 = rB · G 가정으로 수식이 자기일치였지만 NSR 형식과 어긋났음.)
    #[test]
    fn kakat_p256_round_trip_with_correct_assumption() {
        use crate::core::ecdh::EcdhP256PrivateKey;
        let r_a = hex_to_vec("4544B5D1B187E9B0B5F44FE098A5F4D8CC0CD4254915C33E1B6C712F1B67F54C");
        let r_b = hex_to_vec("BE991213E6ACF68E159B4628A4FF95E45B403F51FEA0663F7816056020E748CA");
        // 정답: KTA1 = rA · G (A 의 public key).
        let mut r_a_arr = [0u8; 32]; r_a_arr.copy_from_slice(&r_a);
        let sk_a = EcdhP256PrivateKey::from_be_bytes(&r_a_arr).unwrap();
        let pk_a = sk_a.public_key().unwrap();
        let rec = KakatRecord {
            j: 1, r_a: r_a.clone(), r_b: r_b.clone(),
            kta1_x: pk_a.x_be().to_vec(),
            kta1_y: pk_a.y_be().to_vec(),
        };
        let out = run_kakat_p256(&rec).unwrap();

        // Mirror: KTB1 = rB · G; A 의 입장에서 KBA = rA · KTB1 = rA·rB·G — 같아야 함.
        let mut r_b_arr = [0u8; 32]; r_b_arr.copy_from_slice(&r_b);
        let sk_b = EcdhP256PrivateKey::from_be_bytes(&r_b_arr).unwrap();
        let pk_b = sk_b.public_key().unwrap();
        let rec_mirror = KakatRecord {
            j: 1, r_a: r_b.clone(), r_b: r_a.clone(),
            kta1_x: pk_b.x_be().to_vec(),
            kta1_y: pk_b.y_be().to_vec(),
        };
        let out_mirror = run_kakat_p256(&rec_mirror).unwrap();
        assert_eq!(out.kab_x, out_mirror.kab_x);
        assert_eq!(out.kab_y, out_mirror.kab_y);
        assert_eq!(out.kab_x.len(), 32);
        assert_eq!(out.kab_y.len(), 32);
    }

    #[test]
    fn kakat_p224_round_trip_with_correct_assumption() {
        use crate::core::ecdh_p224::EcdhP224PrivateKey;
        let r_a = hex_to_vec("01010101010101010101010101010101010101010101010101010101");
        let r_b = hex_to_vec("02020202020202020202020202020202020202020202020202020202");
        let mut r_a_arr = [0u8; 28]; r_a_arr.copy_from_slice(&r_a);
        let sk_a = EcdhP224PrivateKey::from_be_bytes(&r_a_arr).unwrap();
        let pk_a = sk_a.public_key().unwrap();
        let rec = KakatRecord {
            j: 1, r_a: r_a.clone(), r_b: r_b.clone(),
            kta1_x: pk_a.x_be().to_vec(),
            kta1_y: pk_a.y_be().to_vec(),
        };
        let out = run_kakat_p224(&rec).unwrap();

        let mut r_b_arr = [0u8; 28]; r_b_arr.copy_from_slice(&r_b);
        let sk_b = EcdhP224PrivateKey::from_be_bytes(&r_b_arr).unwrap();
        let pk_b = sk_b.public_key().unwrap();
        let rec_mirror = KakatRecord {
            j: 1, r_a: r_b.clone(), r_b: r_a.clone(),
            kta1_x: pk_b.x_be().to_vec(),
            kta1_y: pk_b.y_be().to_vec(),
        };
        let out_mirror = run_kakat_p224(&rec_mirror).unwrap();
        assert_eq!(out.kab_x, out_mirror.kab_x);
        assert_eq!(out.kab_y, out_mirror.kab_y);
        assert_eq!(out.kab_x.len(), 28);
        assert_eq!(out.kab_y.len(), 28);
    }

    #[test]
    fn parse_kakat_p256_real_format() {
        let req = "[P-256]\nj = 1\nrA = A9417DB6607514144064C2C965B3033D89BC6F6CD9AA266013A16954C78ABE5E\nrB = EE6BCE3A608A94F12E7C3E28DD2D088D43E99D3693108B5C6286F65F04CF0D9C\nKTA1x = D3D95C2DFD8CD351BDB565431D36A99E786C1451B9FA8E081DD24E51562CF2CA\nKTA1y = B04D63FE63F132D038A85068D746B5EA53841FA700FB42F058201A2466A09496\n\nj = 1\nrA = 01E3384C3281E0419E48AC59FADFF81E381DC1772FE2B28795BC511D6ACEEC42\nrB = D54BB48A8DD260A4D0BAE56451FB04C1344B0E56226AD026D2B3F72B8FFFAFBA\nKTA1x = 371CFF8803391DF75C76E1866DAE9C236D39178F5F585EC2EE521B5C88DFAB57\nKTA1y = 0EACC21706012B0F879BBB53B19A4343BE8D68A525F252AC10A505F1002A0438\n";
        let recs = parse_records_kakat(req, EcdhCurve::P256).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].r_a.len(), 32);

        let outs: Vec<_> = recs.iter().map(|r| run_kakat_p256(r).unwrap()).collect();
        let rsp = write_rsp_kakat(EcdhCurve::P256, &recs, &outs);
        assert!(rsp.contains("KABx = "));
        assert!(rsp.contains("KABy = "));
        assert!(rsp.starts_with("[P-256]\r\n"));
    }

    #[test]
    fn pkv_p256_real_format_round_trip() {
        let req = "[P-256]\nQx = B72062961B3F79CEC4E1B44893CDED0B6AF15CCA6454E3B7F4D6DDB3C522E90A\nQy = 6024068D2528F54D65570CE7280C2A80A30965AA7E1F66522CFC8D3C7EC52933\n\nQx = 0000000000000000000000000000000000000000000000000000000000000001\nQy = 0000000000000000000000000000000000000000000000000000000000000001\n";
        let recs = parse_records_pkv(req, EcdhCurve::P256).unwrap();
        assert_eq!(recs.len(), 2);
        let results: Vec<_> = recs.iter().map(run_pkv_p256).collect();
        // 첫 record 가 valid 인지는 NSR 가 의도에 따라 다름 (test data 에 valid 일 가능성).
        // (1, 1) 은 확실히 invalid.
        assert_eq!(results[1], PkvResult::Fail);
        let rsp = write_rsp_pkv(EcdhCurve::P256, &recs, &results);
        assert!(rsp.contains("Result = "));
    }

    /// KT-04: 빈 줄 없이 이어진 두 점 — 예전에는 뒤 점이 앞 점을 덮어써 1건이 됐다.
    #[test]
    fn pkv_parser_rejects_two_points_without_separator() {
        let one = "0000000000000000000000000000000000000000000000000000000000000001";
        let two = "0000000000000000000000000000000000000000000000000000000000000002";
        let text = format!("[P-256]\nQx = {one}\nQy = {one}\nQx = {two}\nQy = {two}\n");
        let err = parse_records_pkv(&text, EcdhCurve::P256).expect_err("구분 없는 두 점은 Err");
        assert!(err.contains("line 4") && err.contains("Qx 중복"), "{}", err);

        let text = format!("[P-256]\nQx = {one}\nQy = {one}\nQy = {two}\n");
        let err = parse_records_pkv(&text, EcdhCurve::P256).expect_err("Qy 중복은 Err");
        assert!(err.contains("Qy 중복"), "{}", err);

        // `.sam` 처럼 Result 줄이 끼어 있어도 빈 줄로 구분되면 정상 (핀).
        let ok = format!("[P-256]\nQx = {one}\nQy = {one}\nResult = ?\n\nQx = {two}\nQy = {two}\n");
        assert_eq!(parse_records_pkv(&ok, EcdhCurve::P256).unwrap().len(), 2);
    }

    /// KT-05: 키쌍 개수 0 (헤더뿐인 .rsp) 과 상한 초과 (할당 전 거부) 는 Err.
    #[test]
    fn kpg_batch_rejects_zero_and_oversized_count() {
        for count in [0usize, MAX_KPG_KEYPAIRS + 1] {
            let e = run_kpg_p256_batch(count).expect_err("P-256");
            assert!(e.contains("키쌍 개수"), "{}", e);
            let e = run_kpg_p224_batch(count).expect_err("P-224");
            assert!(e.contains("키쌍 개수"), "{}", e);
        }
        // usize::MAX 는 `Vec::with_capacity` 에서 capacity overflow 패닉이었다.
        assert!(run_kpg_p256_batch(usize::MAX).is_err());
        assert!(run_kpg_p224_batch(usize::MAX).is_err());
        // 실제 NSR 개수(15/30)는 상한보다 훨씬 작다 (핀).
        assert_eq!(run_kpg_p256_batch(15).unwrap().len(), 15);
        assert_eq!(run_kpg_p224_batch(15).unwrap().len(), 15);
    }

    #[test]
    fn kpg_p256_generates_valid() {
        let outs = run_kpg_p256_batch(3).unwrap();
        assert_eq!(outs.len(), 3);
        for o in &outs {
            assert_eq!(o.d.len(), 32);
            assert_eq!(o.q_x.len(), 32);
            assert_eq!(o.q_y.len(), 32);
        }
    }

    #[test]
    fn kpg_p224_generates_valid() {
        let outs = run_kpg_p224_batch(2).unwrap();
        for o in &outs {
            assert_eq!(o.d.len(), 28);
            assert_eq!(o.q_x.len(), 28);
            assert_eq!(o.q_y.len(), 28);
        }
    }

    fn hex_to_vec(s: &str) -> Vec<u8> {
        super::hex_decode(s, 0, "test").unwrap()
    }
}
