//! FFDH KCAVP `.req` → `.rsp` 러너 (NSR `<vendor>_kex_I_0` 형식, P2048/P3072).
//!
//! ## NSR 형식
//!
//! ### KAT (Key Agreement KAT)
//! ```text
//! PLen = 2048
//! QLen = 224
//!
//! P  = <hex, P_bytes>
//! Q  = <hex, Q_bytes>
//! G  = <hex, P_bytes>
//! rB = <hex, Q_bytes>      // 우리 (responder) 비밀
//! KTA1 = <hex, P_bytes>    // peer (initiator) 의 transmitted public
//! KTB1 = ?                 // 우리가 전송할 public = G^rB mod P
//! KAB  = ?                 // 공유비밀 = KTA1^rB mod P
//! ```
//!
//! ### PGT (Parameter Generation Test)
//! ```text
//! |P| = 2048
//! |Q| = 224
//!
//! Seed  = ?
//! J     = ?      // TTAK.KO-12.0001 cofactor (P-1)/(2Q) — hexInt(J, α-β)
//! Count = ?      // Q 탐색 counter (10진)
//! h     = ?      // TTAK 의 큰 무작위 H (G = H^(2J) mod P) — hexInt(H, α), `2` 가 아님
//! P     = ?
//! Q     = ?
//! G     = ?
//! ```
//! N 개 record 반복 (입력 .req 의 record 개수만큼).
//!
//! ### PVT (Parameter Validation Test)
//! ```text
//! |P| = 2048
//! |Q| = 224
//!
//! P = <hex>
//! Q = <hex>
//! G = <hex>
//! IsPrime(P) = PRIME or COMPOSITE
//! IsPrime(Q) = PRIME or COMPOSITE
//! IsValid(G) = SUCCESS or FAILED
//! ```
//!
//! ## 라인 엔딩
//! NSR `.sam` 은 CRLF (`\r\n`). KAT/PGT/PVT 모두 record 사이 빈 줄 1, 마지막 record 뒤
//! trailing newline 없음 (KAKAT 와 동일 컨벤션).

use crate::core::dh::{DhParams, DhPrivateKey, DhPublicKey};
use crate::core::dh_params::{
    generate_probable_primes, is_prime_pvt, is_prime_pvt_q, is_valid_g,
};

// ============================================================================
// 파일명 파서.
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum DhVariant {
    P2048Q224,
    P2048Q256,
    P3072Q256,
}

impl DhVariant {
    pub fn p_bits(&self) -> u32 {
        match self {
            DhVariant::P2048Q224 | DhVariant::P2048Q256 => 2048,
            DhVariant::P3072Q256 => 3072,
        }
    }
    pub fn q_bits(&self) -> u32 {
        match self {
            DhVariant::P2048Q224 => 224,
            DhVariant::P2048Q256 | DhVariant::P3072Q256 => 256,
        }
    }
    pub fn p_byte_len(&self) -> usize { (self.p_bits() / 8) as usize }
    pub fn q_byte_len(&self) -> usize { (self.q_bits() / 8) as usize }
    pub fn header_p(&self) -> u32 { self.p_bits() }
    pub fn header_q(&self) -> u32 { self.q_bits() }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum DhKind { Kat, Pgt, Pvt }

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct DhFileSpec { pub variant: DhVariant, pub kind: DhKind }

pub fn parse_filename_dh(name: &str) -> Result<DhFileSpec, String> {
    let stem = name.trim_end_matches(".req");
    if !stem.starts_with("DH_") {
        return Err(format!("'DH_' 접두 아님: {name}"));
    }
    // "DH_(P2048)(Q224)_KAT" — split into ["DH", "(P2048)(Q224)_KAT"]
    let after = &stem["DH_".len()..];
    // (P2048)(Q224)_KAT — find matched parens
    let p_start = after.find("(P").ok_or_else(|| format!("(P… 없음: {name}"))?;
    let p_end = after[p_start..].find(')').map(|i| p_start + i)
        .ok_or_else(|| format!("(P…) 닫는 괄호 없음: {name}"))?;
    let q_start = after[p_end..].find("(Q").map(|i| p_end + i)
        .ok_or_else(|| format!("(Q… 없음: {name}"))?;
    let q_end = after[q_start..].find(')').map(|i| q_start + i)
        .ok_or_else(|| format!("(Q…) 닫는 괄호 없음: {name}"))?;
    let p_str = &after[p_start + 2 .. p_end];   // "2048"
    let q_str = &after[q_start + 2 .. q_end];   // "224"
    let kind_str = after[q_end + 1 ..].trim_start_matches('_');

    let variant = match (p_str, q_str) {
        ("2048", "224") => DhVariant::P2048Q224,
        ("2048", "256") => DhVariant::P2048Q256,
        ("3072", "256") => DhVariant::P3072Q256,
        _ => return Err(format!("미지원 변종: P{p_str}-Q{q_str}")),
    };
    let kind = match kind_str {
        "KAT" => DhKind::Kat,
        "PGT" => DhKind::Pgt,
        "PVT" => DhKind::Pvt,
        other => return Err(format!("미지원 카테고리: {other}")),
    };
    Ok(DhFileSpec { variant, kind })
}

// ============================================================================
// hex 유틸.
// ============================================================================

fn hex_decode(s: &str, line_no: usize, field: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err(format!("line {line_no}: {field} hex length odd: {}", s.len()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = nibble(bytes[i]).ok_or_else(|| format!("line {line_no}: {field} bad hex"))?;
        let lo = nibble(bytes[i + 1]).ok_or_else(|| format!("line {line_no}: {field} bad hex"))?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}
fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
fn hex_encode_upper(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX_UPPER[(b >> 4) as usize] as char);
        s.push(HEX_UPPER[(b & 0x0f) as usize] as char);
    }
    s
}
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

// ============================================================================
// KAT — parse + run + write.
// ============================================================================

#[derive(Debug, Clone)]
pub struct KatRecord {
    pub p: Vec<u8>,
    pub q: Vec<u8>,
    pub g: Vec<u8>,
    pub r_b: Vec<u8>,
    pub kta1: Vec<u8>,
}

pub fn parse_records_kat(content: &str, variant: DhVariant) -> Result<Vec<KatRecord>, String> {
    let mut records = Vec::new();
    let mut cur_p: Option<Vec<u8>> = None;
    let mut cur_q: Option<Vec<u8>> = None;
    let mut cur_g: Option<Vec<u8>> = None;
    let mut cur_rb: Option<Vec<u8>> = None;
    let mut cur_kta1: Option<Vec<u8>> = None;
    // 마지막 flush 이후 입력 필드가 나왔는가 — 파일 끝에서 잘린 record 검출용.
    let mut pending = false;
    // P/Q/G seen since the last flush — a repeat inside one record is rejected
    // (they may still carry over from an earlier record when given only once).
    let mut seen_p = false;
    let mut seen_q = false;
    let mut seen_g = false;
    let dup = |line_no: usize, name: &str| format!("line {line_no}: {name} 중복");

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() { continue; }
        if trimmed.starts_with("PLen") || trimmed.starts_with("QLen") || trimmed.starts_with('|') {
            continue;
        }
        // A line without '=' is malformed, not ignorable: skipping the line that closes a
        // record would merge it into the next one and silently drop a test case.
        let (k, v) = match trimmed.split_once('=') {
            Some(kv) => kv,
            None => return Err(format!("line {line_no}: '=' 없음")),
        };
        let k = k.trim();
        match k {
            "P" => {
                if seen_p { return Err(dup(line_no, "P")); }
                cur_p = Some(hex_decode(v, line_no, "P")?); seen_p = true; pending = true;
            }
            "Q" => {
                if seen_q { return Err(dup(line_no, "Q")); }
                cur_q = Some(hex_decode(v, line_no, "Q")?); seen_q = true; pending = true;
            }
            "G" => {
                if seen_g { return Err(dup(line_no, "G")); }
                cur_g = Some(hex_decode(v, line_no, "G")?); seen_g = true; pending = true;
            }
            "rB" => {
                if cur_rb.is_some() { return Err(dup(line_no, "rB")); }
                cur_rb = Some(hex_decode(v, line_no, "rB")?); pending = true;
            }
            "KTA1" => {
                cur_kta1 = Some(hex_decode(v, line_no, "KTA1")?);
                // KTA1 always last per record → flush
                let p = cur_p.clone().ok_or_else(|| format!("line {line_no}: P 없음"))?;
                let q = cur_q.clone().ok_or_else(|| format!("line {line_no}: Q 없음"))?;
                let g = cur_g.clone().ok_or_else(|| format!("line {line_no}: G 없음"))?;
                // rB 는 record 마다 고유한 비밀 — `take()` 로 소비해, 다음 record 에 rB 줄이
                // 없으면 이전 값으로 조용히 계산하지 않고 `rB 없음` 으로 실패하게 한다.
                // (P/Q/G 는 도메인 파라미터라 한 번만 기재될 수 있어 `clone()` 유지.)
                let r_b = cur_rb.take().ok_or_else(|| format!("line {line_no}: rB 없음"))?;
                let kta1 = cur_kta1.take().unwrap();
                if p.len() != variant.p_byte_len() {
                    return Err(format!("line {line_no}: P len {} ≠ {}", p.len(), variant.p_byte_len()));
                }
                if q.len() != variant.q_byte_len() {
                    return Err(format!("line {line_no}: Q len {} ≠ {}", q.len(), variant.q_byte_len()));
                }
                if g.len() != variant.p_byte_len() {
                    return Err(format!("line {line_no}: G len {} ≠ {}", g.len(), variant.p_byte_len()));
                }
                if r_b.len() != variant.q_byte_len() {
                    return Err(format!("line {line_no}: rB len {} ≠ {}", r_b.len(), variant.q_byte_len()));
                }
                if kta1.len() != variant.p_byte_len() {
                    return Err(format!("line {line_no}: KTA1 len {} ≠ {}", kta1.len(), variant.p_byte_len()));
                }
                records.push(KatRecord { p, q, g, r_b, kta1 });
                pending = false;
                seen_p = false;
                seen_q = false;
                seen_g = false;
            }
            // 출력 필드 (`.sam`/`.req` 의 `KTB1 = ?`, `KAB = ?`) 는 읽지 않는다.
            "KTB1" | "KAB" => continue,
            // 그 밖의 이름은 오타로 본다 — 무시하면 record 가 조용히 빠진다.
            other => return Err(format!("line {line_no}: KAT 알 수 없는 필드 '{other}'")),
        }
    }
    if pending {
        return Err("파일 끝: 마지막 KAT record 가 잘림 (KTA1 없음)".to_string());
    }
    Ok(records)
}

#[derive(Debug, Clone)]
pub struct KatOutput {
    pub p: Vec<u8>,
    pub q: Vec<u8>,
    pub g: Vec<u8>,
    pub r_b: Vec<u8>,
    pub kta1: Vec<u8>,
    pub ktb1: Vec<u8>,
    pub kab: Vec<u8>,
}

pub fn run_kat_record(rec: &KatRecord, variant: DhVariant) -> Result<KatOutput, String> {
    let params = DhParams::from_components(&rec.p, &rec.q, &rec.g)
        .map_err(|e| format!("DhParams::from_components: {e}"))?;
    let sk = DhPrivateKey::from_be_bytes(&rec.r_b, variant.q_bits())
        .map_err(|e| format!("DhPrivateKey: {e}"))?;
    let our_pub = params.derive_public(&sk)
        .map_err(|e| format!("derive_public: {e}"))?;
    let peer_pub = DhPublicKey::from_be_bytes(&rec.kta1, variant.p_bits())
        .map_err(|e| format!("DhPublicKey: {e}"))?;
    let shared = params.derive_shared(&sk, &peer_pub)
        .map_err(|e| format!("derive_shared: {e}"))?;
    Ok(KatOutput {
        p: rec.p.clone(),
        q: rec.q.clone(),
        g: rec.g.clone(),
        r_b: rec.r_b.clone(),
        kta1: rec.kta1.clone(),
        ktb1: our_pub.as_be_bytes().to_vec(),
        kab: shared.as_be_bytes().to_vec(),
    })
}

pub fn write_rsp_kat(outputs: &[KatOutput], variant: DhVariant) -> String {
    let mut s = String::new();
    s.push_str(&format!("PLen = {}\r\n", variant.header_p()));
    s.push_str(&format!("QLen = {}\r\n", variant.header_q()));
    s.push_str("\r\n");
    let last = outputs.len().saturating_sub(1);
    for (i, out) in outputs.iter().enumerate() {
        s.push_str(&format!("P = {}\r\n", hex_encode_upper(&out.p)));
        s.push_str(&format!("Q = {}\r\n", hex_encode_upper(&out.q)));
        s.push_str(&format!("G = {}\r\n", hex_encode_upper(&out.g)));
        s.push_str(&format!("rB = {}\r\n", hex_encode_upper(&out.r_b)));
        s.push_str(&format!("KTA1 = {}\r\n", hex_encode_upper(&out.kta1)));
        s.push_str(&format!("KTB1 = {}\r\n", hex_encode_upper(&out.ktb1)));
        if i == last {
            s.push_str(&format!("KAB = {}", hex_encode_upper(&out.kab)));
        } else {
            s.push_str(&format!("KAB = {}\r\n", hex_encode_upper(&out.kab)));
            s.push_str("\r\n");
        }
    }
    s
}

// ============================================================================
// PVT — parse + run + write.
// ============================================================================

#[derive(Debug, Clone)]
pub struct PvtRecord {
    pub p: Vec<u8>,
    pub q: Vec<u8>,
    pub g: Vec<u8>,
}

pub fn parse_records_pvt(content: &str, variant: DhVariant) -> Result<Vec<PvtRecord>, String> {
    let mut records = Vec::new();
    let mut cur_p: Option<Vec<u8>> = None;
    let mut cur_q: Option<Vec<u8>> = None;
    let mut cur_g: Option<Vec<u8>> = None;
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() { continue; }
        if trimmed.starts_with('|') { continue; }
        // A line without '=' is malformed, not ignorable: skipping the line that closes a
        // record would merge it into the next one and silently drop a test case.
        let (k, v) = match trimmed.split_once('=') {
            Some(kv) => kv,
            None => return Err(format!("line {line_no}: '=' 없음")),
        };
        let k = k.trim();
        match k {
            "P" => {
                if cur_p.is_some() { return Err(format!("line {line_no}: P 중복")); }
                cur_p = Some(hex_decode(v, line_no, "P")?);
            }
            "Q" => {
                if cur_q.is_some() { return Err(format!("line {line_no}: Q 중복")); }
                cur_q = Some(hex_decode(v, line_no, "Q")?);
            }
            "G" => {
                cur_g = Some(hex_decode(v, line_no, "G")?);
                // PVT 는 record 마다 자신의 (P, Q, G) 를 시험한다 — `take()` 로 소비해
                // 줄이 빠진 record 가 이전 record 의 P/Q 로 판정되지 않게 한다.
                let p = cur_p.take().ok_or_else(|| format!("line {line_no}: P 없음"))?;
                let q = cur_q.take().ok_or_else(|| format!("line {line_no}: Q 없음"))?;
                let g = cur_g.take().unwrap();
                if p.len() != variant.p_byte_len() {
                    return Err(format!("line {line_no}: P len {} ≠ {}", p.len(), variant.p_byte_len()));
                }
                if q.len() != variant.q_byte_len() {
                    return Err(format!("line {line_no}: Q len {} ≠ {}", q.len(), variant.q_byte_len()));
                }
                if g.len() != variant.p_byte_len() {
                    return Err(format!("line {line_no}: G len {} ≠ {}", g.len(), variant.p_byte_len()));
                }
                records.push(PvtRecord { p, q, g });
            }
            // 출력 필드와 길이 헤더 (`PLen`/`QLen` 표기) 는 읽지 않는다.
            "IsPrime(P)" | "IsPrime(Q)" | "IsValid(G)" | "PLen" | "QLen" => continue,
            // 그 밖의 이름은 오타로 본다 — 무시하면 record 가 조용히 빠진다.
            other => return Err(format!("line {line_no}: PVT 알 수 없는 필드 '{other}'")),
        }
    }
    if cur_p.is_some() || cur_q.is_some() {
        return Err("파일 끝: 마지막 PVT record 가 잘림 (G 없음)".to_string());
    }
    Ok(records)
}

#[derive(Debug, Clone)]
pub struct PvtOutput {
    pub p: Vec<u8>,
    pub q: Vec<u8>,
    pub g: Vec<u8>,
    pub p_is_prime: bool,
    pub q_is_prime: bool,
    pub g_is_valid: bool,
}

pub fn run_pvt_record(rec: &PvtRecord) -> PvtOutput {
    let p_is_prime = is_prime_pvt(&rec.p);
    let q_is_prime = is_prime_pvt_q(&rec.q);
    // G valid 는 P, Q 가 모두 prime 일 때만 의미 있지만, KCAVP 채점은 독립 처리
    let g_is_valid = is_valid_g(&rec.p, &rec.q, &rec.g);
    PvtOutput {
        p: rec.p.clone(),
        q: rec.q.clone(),
        g: rec.g.clone(),
        p_is_prime,
        q_is_prime,
        g_is_valid,
    }
}

pub fn write_rsp_pvt(outputs: &[PvtOutput], variant: DhVariant) -> String {
    let mut s = String::new();
    s.push_str(&format!("|P| = {}\r\n", variant.header_p()));
    s.push_str(&format!("|Q| = {}\r\n", variant.header_q()));
    s.push_str("\r\n");
    let last = outputs.len().saturating_sub(1);
    for (i, out) in outputs.iter().enumerate() {
        s.push_str(&format!("P = {}\r\n", hex_encode_upper(&out.p)));
        s.push_str(&format!("Q = {}\r\n", hex_encode_upper(&out.q)));
        s.push_str(&format!("G = {}\r\n", hex_encode_upper(&out.g)));
        s.push_str(&format!("IsPrime(P) = {}\r\n",
            if out.p_is_prime { "PRIME" } else { "COMPOSITE" }));
        s.push_str(&format!("IsPrime(Q) = {}\r\n",
            if out.q_is_prime { "PRIME" } else { "COMPOSITE" }));
        if i == last {
            s.push_str(&format!("IsValid(G) = {}",
                if out.g_is_valid { "SUCCESS" } else { "FAILED" }));
        } else {
            s.push_str(&format!("IsValid(G) = {}\r\n",
                if out.g_is_valid { "SUCCESS" } else { "FAILED" }));
            s.push_str("\r\n");
        }
    }
    s
}

// ============================================================================
// PGT — parse (count records) + run (generate) + write.
// ============================================================================

/// 헤더뿐인 PGT `.req` 가 요구하는 record 수 (KCAVP 컨벤션).
pub const DEFAULT_PGT_RECORDS: usize = 10;

/// PGT 한 파일의 record 수 상한. 실제 NSR 요청은 10 개 — record 하나가 파라미터 생성
/// (수 초 ~ 수십 초) 이므로 손상된 파일이 러너를 사실상 멈추게 두지 않는다.
pub const MAX_PGT_RECORDS: usize = 100;

/// 0 개 (헤더뿐인 `.rsp` 가 OK 로 보고됨) 와 상한 초과를 생성·할당 전에 거부.
fn check_pgt_count(count: usize) -> Result<(), String> {
    if count == 0 || count > MAX_PGT_RECORDS {
        return Err(format!(
            "PGT record 개수 {} 가 허용 범위 1..={} 밖",
            count, MAX_PGT_RECORDS
        ));
    }
    Ok(())
}

/// 길이 헤더 줄이면 `(P 인가, 값)` — `|P| = 2048` / `PLen = 2048` 두 표기 (Q 도 같음).
fn pgt_length_header(line: &str) -> Option<(bool, &str)> {
    let (k, v) = line.split_once('=')?;
    match k.trim() {
        "|P|" | "PLen" => Some((true, v.trim())),
        "|Q|" | "QLen" => Some((false, v.trim())),
        _ => None,
    }
}

/// PGT .req 의 record 개수 — `Seed = ?` 등 한 record 가 7 줄 (Seed/J/Count/h/P/Q/G).
/// 각 record 는 빈 줄로 분리.
/// 실 NSR .req 는 헤더만 있고 record 없음 → KCAVP 컨벤션 default 10.
///
/// Seed 줄이 없을 때는 **길이 헤더가 하나 이상 있어야** default 를 적용한다 — 빈 파일이나
/// 손상된 파일이 10-record `.rsp` 로 둔갑하지 않게. 헤더 값은 파일명의 변종과 같아야 한다.
pub fn count_pgt_records(content: &str, variant: DhVariant) -> Result<usize, String> {
    let mut seeds = 0usize;
    let mut headers = 0usize;
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with("Seed") {
            seeds += 1;
        } else if let Some((is_p, val)) = pgt_length_header(trimmed) {
            let (name, want) = if is_p {
                ("P", variant.header_p())
            } else {
                ("Q", variant.header_q())
            };
            if val.parse::<u32>().ok() != Some(want) {
                return Err(format!(
                    "line {line_no}: PGT 헤더 {name} 길이 '{val}' ≠ 파일명의 {want}"
                ));
            }
            headers += 1;
        }
    }
    let count = if seeds > 0 {
        seeds
    } else if headers > 0 {
        DEFAULT_PGT_RECORDS
    } else {
        return Err(
            "PGT 요청으로 인식 불가 — 길이 헤더 (|P|/|Q| 또는 PLen/QLen) 도 Seed 줄도 없음"
                .to_string(),
        );
    };
    check_pgt_count(count)?;
    Ok(count)
}

#[derive(Debug, Clone)]
pub struct PgtOutputRecord {
    pub seed: Vec<u8>,
    pub j: Vec<u8>,    // TTAK cofactor (P-1)/(2Q), hexInt(J, α-β) → (p_bits-q_bits)/8 byte
    pub count: u32,
    pub h: Vec<u8>,    // TTAK H (큰 무작위, g=H^2J mod p), hexInt(H, α) → p_bits/8 byte
    pub p: Vec<u8>,
    pub q: Vec<u8>,
    pub g: Vec<u8>,
}

pub fn run_pgt_records(count: usize, variant: DhVariant) -> Result<Vec<PgtOutputRecord>, String> {
    check_pgt_count(count)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let r = generate_probable_primes(variant.p_bits(), variant.q_bits())
            .map_err(|e| format!("generate_probable_primes: {e}"))?;
        out.push(PgtOutputRecord {
            seed: r.seed_be,
            j: r.j_be,
            count: r.counter,
            h: r.h_be,
            p: r.p_be,
            q: r.q_be,
            g: r.g_be,
        });
    }
    Ok(out)
}

pub fn write_rsp_pgt(outputs: &[PgtOutputRecord], variant: DhVariant) -> String {
    let mut s = String::new();
    s.push_str(&format!("|P| = {}\r\n", variant.header_p()));
    s.push_str(&format!("|Q| = {}\r\n", variant.header_q()));
    s.push_str("\r\n");
    // PGT 는 매 record 뒤에 빈 줄 1개 — 마지막 record 도 포함 (`\r\n\r\n` 종결).
    // `.sam` byte 비교: PGT 만 `... G = ?\r\n\r\n` 종결, KAT/PVT 는 마지막 라인 CRLF 없음.
    // 4차 NSR 시도 (1차 J=0, 2차 W bug, 3차 h decimal, 4차 trailing CRLF).
    for out in outputs.iter() {
        s.push_str(&format!("Seed = {}\r\n", hex_encode_upper(&out.seed)));
        s.push_str(&format!("J = {}\r\n", hex_encode_upper(&out.j)));
        s.push_str(&format!("Count = {}\r\n", out.count));
        s.push_str(&format!("h = {}\r\n", hex_encode_upper(&out.h)));
        s.push_str(&format!("P = {}\r\n", hex_encode_upper(&out.p)));
        s.push_str(&format!("Q = {}\r\n", hex_encode_upper(&out.q)));
        s.push_str(&format!("G = {}\r\n", hex_encode_upper(&out.g)));
        s.push_str("\r\n");
    }
    s
}

// ============================================================================
// 테스트.
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_filename_dh_p2048q224_kat() {
        let s = parse_filename_dh("DH_(P2048)(Q224)_KAT.req").unwrap();
        assert_eq!(s.variant, DhVariant::P2048Q224);
        assert_eq!(s.kind, DhKind::Kat);
    }
    #[test]
    fn parse_filename_dh_p3072q256_pgt() {
        let s = parse_filename_dh("DH_(P3072)(Q256)_PGT.req").unwrap();
        assert_eq!(s.variant, DhVariant::P3072Q256);
        assert_eq!(s.kind, DhKind::Pgt);
    }
    #[test]
    fn parse_filename_dh_p2048q256_pvt() {
        let s = parse_filename_dh("DH_(P2048)(Q256)_PVT.req").unwrap();
        assert_eq!(s.variant, DhVariant::P2048Q256);
        assert_eq!(s.kind, DhKind::Pvt);
    }

    #[test]
    fn parse_filename_rejects_non_dh() {
        assert!(parse_filename_dh("ECDH_(P-256)_KAKAT.req").is_err());
        assert!(parse_filename_dh("DH_(P1024)(Q160)_KAT.req").is_err());
        assert!(parse_filename_dh("DH_(P2048)(Q224)_XYZ.req").is_err());
    }

    /// PGT 출력 J 가 TTAK cofactor `(P-1)/(2Q)` 여야 함 (`P = 2·J·Q + 1`).
    /// `#[ignore]` — 실 TTAK 생성 (~1-5분, Count 탐색 가변). 알고리즘 정확성은
    /// 빠른 `core::dh_params::tests::ttak_pgt_vectors_byte_exact` (공식 표준 벡터)가 잠금.
    /// 본 테스트는 runner→PgtResult.j 배선 (J = (P-1)/2Q 출력)의 end-to-end 확인.
    #[test]
    #[ignore]
    fn pgt_record_outputs_cofactor_j_not_zero() {
        let recs = run_pgt_records(1, DhVariant::P2048Q256)
            .expect("PGT 1-record 생성");
        assert_eq!(recs.len(), 1);
        let r = &recs[0];

        // 1) J 가 모두-zero 아닐 것.
        assert!(
            r.j.iter().any(|&b| b != 0),
            "J 가 모두 zero — (P-1)/2Q 미계산"
        );

        // 2) P == 2·J·Q + 1 검증 (TTAK p = 2Jq+1 정의).
        use crypto_bigint::BoxedUint;
        use core::cmp::Ordering;
        let p_bits = 2048u32;
        let p = BoxedUint::from_be_slice(&r.p, p_bits).unwrap();
        let q = BoxedUint::from_be_slice(&r.q, p_bits).unwrap();
        let j = BoxedUint::from_be_slice(&r.j, p_bits).unwrap();
        let jq = j.wrapping_mul(&q);
        let recomputed_p = jq.wrapping_add(&jq).wrapping_add(&BoxedUint::one_with_precision(p_bits));
        assert_eq!(
            p.cmp_vartime(&recomputed_p), Ordering::Equal,
            "P ≠ 2·J·Q + 1 (TTAK cofactor 위반)"
        );
    }

    /// Writer 포맷 테스트용 합성 record — 실 TTAK 생성 (느림/가변) 회피.
    /// 값은 더미 (writer 는 hex/decimal 인코딩만 검증; 수학적 유효성 불요).
    fn fake_pgt_records(n: usize) -> Vec<PgtOutputRecord> {
        (0..n)
            .map(|i| PgtOutputRecord {
                seed: vec![0xAB; 28],
                j: vec![0x45; 228],
                count: 100 + i as u32,
                h: vec![0x05; 256],
                p: vec![0x80; 256],
                q: vec![0x81; 32],
                g: vec![0x07; 256],
            })
            .collect()
    }

    /// Writer 가 J 를 hex 로 (decimal "0" 아님) 출력해야 함.
    #[test]
    fn pgt_writer_emits_hex_j() {
        let recs = fake_pgt_records(1);
        let rsp = write_rsp_pgt(&recs, DhVariant::P2048Q256);
        // "J = 0\r\n" 정확 출현 금지 (1차 NSR fail 형태).
        assert!(
            !rsp.contains("J = 0\r\n"),
            "J = 0 (decimal) 출력 — cofactor hex 출력해야 함"
        );
        // J 필드 줄이 hex 패턴이어야 함.
        let j_line = rsp.lines().find(|l| l.starts_with("J = ")).expect("J 라인");
        let j_hex = &j_line[4..];
        assert!(j_hex.len() >= 2, "J hex 너무 짧음: {j_hex}");
        assert!(
            j_hex.chars().all(|c| c.is_ascii_hexdigit()),
            "J 라인이 hex 아님: {j_hex}"
        );
    }

    /// Writer 가 h 를 **hexInt(H, α)** 로 출력해야 함 — KCAVP 규약 (go-krypto `cmd/cavp/cavp_kcdsa.go`
    /// `h = hexInt(generated.H, bitsH=α)` 로 ground-truth 검증). h 는 큰 무작위 H (g=H^2J mod p),
    /// p_bits/8 byte uppercase hex (2048 → 512 chars). **5차 NSR FAIL 회귀 잠금** — 이전엔
    /// `h = 2` (decimal) 출력 → NSR 가 모든 PGT record reject (P/Q TTAK 일치 후에도).
    #[test]
    fn pgt_writer_emits_large_hex_h() {
        let recs = fake_pgt_records(1);
        let rsp = write_rsp_pgt(&recs, DhVariant::P2048Q256);
        let h_line = rsp.lines().find(|l| l.starts_with("h = ")).expect("h 라인");
        let h_val = h_line[4..].trim_end();
        // hexInt(H, 2048) = 512 uppercase hex chars (256 bytes). 'h = 2' decimal 면 fail.
        assert_eq!(
            h_val.len(), 512,
            "h 는 p_bits/8 byte hex (2048 → 512 chars) 여야 함 — decimal/small 아님 (len={})",
            h_val.len()
        );
        assert!(
            h_val.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()),
            "h 는 uppercase hex 여야 함: {}…", &h_val[..20]
        );
    }

    /// Writer 가 PGT 마지막 record 뒤에 빈 줄 1개 (`G = ...\r\n\r\n`) 추가해야 함.
    /// `.sam` byte 비교 결과: PGT 만 `\r\n\r\n` 종결, KAT/PVT 는 마지막 라인 CRLF 없음.
    /// 4차 NSR 시도 회귀 잠금 — 옵션 1 (trailing CRLF blank line).
    #[test]
    fn pgt_writer_ends_with_double_crlf_after_last_g() {
        let recs = fake_pgt_records(2);
        let rsp = write_rsp_pgt(&recs, DhVariant::P2048Q256);
        // 정확히 `\r\n\r\n` 으로 종결.
        assert!(
            rsp.ends_with("\r\n\r\n"),
            "PGT .rsp 는 trailing \\r\\n\\r\\n 필요 (`.sam` byte 비교, 옵션 1) — 종결 8 byte: {:?}",
            &rsp[rsp.len().saturating_sub(8)..].as_bytes()
        );
        // 마지막 G 라인 직후 CRLF + 빈 줄 — `G = HEX\r\n\r\n`.
        // 즉 마지막 의미 라인 직전에 `\r\n` 1번, 라인 끝 `\r\n` 1번, 빈 줄 `\r\n` 1번.
        // 음의 형태로 잠금: trailing `\r\n` 만 1개 (단일 CRLF) 면 fail.
        let trailing = &rsp[rsp.len().saturating_sub(4)..];
        assert_eq!(trailing.as_bytes(), b"\r\n\r\n", "trailing 정확히 `\\r\\n\\r\\n`");
    }

    /// 단일 record PGT 도 trailing `\r\n\r\n` 종결 (옵션 1).
    #[test]
    fn pgt_writer_single_record_still_double_crlf_terminated() {
        let recs = fake_pgt_records(1);
        let rsp = write_rsp_pgt(&recs, DhVariant::P2048Q256);
        assert!(rsp.ends_with("\r\n\r\n"), "단일 record 도 trailing 필요");
    }

    /// PGT record 사이 separator 는 빈 줄 1개 — 마지막 record 뒤도 동일.
    /// `.sam` 형식: `...G = ?\r\n\r\nSeed = ?...` (record 사이), 그리고 EOF 전 `...G = ?\r\n\r\n`.
    #[test]
    fn pgt_writer_records_separated_by_blank_line_uniformly() {
        let recs = fake_pgt_records(3);
        let rsp = write_rsp_pgt(&recs, DhVariant::P2048Q256);
        // record 시작 위치 ("Seed = ") 가 3번 나와야 함.
        let seed_count = rsp.matches("\r\nSeed = ").count() + rsp.matches("\n\nSeed = ").count();
        // header → `\r\n\r\nSeed = ...` (첫 record) → 매 record 뒤 `\r\n\r\n` → 다음 Seed.
        // 헤더 뒤 첫 Seed 는 `\r\n\r\nSeed = ` 패턴, 이후 2개도 `\r\n\r\nSeed = `.
        assert_eq!(rsp.matches("\r\n\r\nSeed = ").count(), 3, "3 records 모두 \\r\\n\\r\\nSeed = 패턴");
        let _ = seed_count;
    }

    /// Use NSR KAT first record params (known PRIME P, Q, valid G) as smoke test.
    /// PVT .req 의 첫 record P 는 의도적으로 composite — KCAVP 의 negative case.
    #[test]
    fn pvt_recognizes_nsr_kat_first_record_as_prime() {
        let p_hex = "D7C7A46FFA38EBCCDAF540540F0C4A95F3D5F867990724C403C90C8D38C84B7FC39C7CECF1E94F1DDA813B119072ED58AB132ABE5D30A828861AE733C8D9D936E0078200BF1DD7D9D391AC7A74BF5B900688D326BA78BDC9B488440F942F39F6B1D6BEDFA70E5681E3EF555970932DE95004016AF533385B4D23598E7ECDAC624A6F53DA751AD69B06D990BCA06DF909E4EE915F2B54D5823D0A07AB7D8AC0A9AD1B49648925A242820C030F37A1D5F7603D0D94C34F5D901A5586DFCF576F69E442B4C22829DC5FFA85E7B39193D9981C974485C613C6D0DCF826700ED9D9CBCD96553C699E6ACCBD95D8E6DB02D7A616C276FB8FE6F642505F23173C204BB7";
        let q_hex = "D6258E460522542E1CEDAF87114D64DBFAB12211601D776402D597D1";
        let g_hex = "29CD7BF7D86609B0A7D88CDEC859329FD10B233205E88A9F7715FFBCFAEC6A8C03EAE9535CD1AB28A7F5334CE5428224D323BEE6CE28C2DBDEC0524301E21A70F1DB09A2ADFCFD950C5B773EE2E1A8CB4EEB7D7F2C1493F8D22A6A161018F5CD85DFC81971B2B2A059FB09493AEAF94B80E3565A216F0859737ED57C297350AD3EB4549C76F8C5055A3D11C48E733FD588E58605D3468A65F7EDE91FD39CF3DC4048B6835F6E8FBB2A6060A924340F6D3B8573FEBA3DC178ED655AF32B362131AAA9F55000914FE9C5BBEA2A8FF613139024B8B83571967472F75C944144425CB533F9162138F7466A4A80F30D1E9A95D27F0322AA0F69EE06AF388A90F51505";
        let p = decode_hex(p_hex);
        let q = decode_hex(q_hex);
        let g = decode_hex(g_hex);
        let rec = PvtRecord { p, q, g };
        let out = run_pvt_record(&rec);
        assert!(out.p_is_prime, "P PRIME");
        assert!(out.q_is_prime, "Q PRIME");
        assert!(out.g_is_valid, "G valid");
    }

    fn decode_hex(s: &str) -> Vec<u8> {
        hex_decode(s, 0, "test").expect("hex")
    }

    // ----- KT-04: 이전 record 의 필드가 다음 record 로 넘어가면 안 된다 -----

    /// 파서 전용 합성 KAT record (P2048-Q224 길이만 맞춘 더미 값).
    fn kat_record_text(tag: &str, with_rb: bool) -> String {
        let mut s = String::new();
        s.push_str(&format!("P = {}\r\n", tag.repeat(256)));
        s.push_str(&format!("Q = {}\r\n", tag.repeat(28)));
        s.push_str(&format!("G = {}\r\n", tag.repeat(256)));
        if with_rb {
            s.push_str(&format!("rB = {}\r\n", tag.repeat(28)));
        }
        s.push_str(&format!("KTA1 = {}\r\nKTB1 = ?\r\nKAB = ?\r\n", tag.repeat(256)));
        s
    }

    #[test]
    fn kat_parser_rejects_record_without_rb() {
        let v = DhVariant::P2048Q224;
        // 둘째 record 의 rB 줄 유실 — 예전에는 첫 record 의 rB(0x11…)로 계산하고 OK.
        let text = format!(
            "PLen = 2048\r\nQLen = 224\r\n\r\n{}\r\n{}",
            kat_record_text("11", true),
            kat_record_text("22", false)
        );
        let err = parse_records_kat(&text, v).expect_err("rB 없는 record 는 Err");
        assert!(err.contains("rB 없음"), "{}", err);

        // 정상 2 record 는 그대로 (핀).
        let ok = format!(
            "PLen = 2048\r\nQLen = 224\r\n\r\n{}\r\n{}",
            kat_record_text("11", true),
            kat_record_text("22", true)
        );
        let recs = parse_records_kat(&ok, v).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].r_b[0], 0x11);
        assert_eq!(recs[1].r_b[0], 0x22);
        assert_eq!(recs[1].p[0], 0x22);
    }

    fn pvt_record_text(tag: &str, with_p: bool, with_q: bool) -> String {
        let mut s = String::new();
        if with_p {
            s.push_str(&format!("P = {}\r\n", tag.repeat(256)));
        }
        if with_q {
            s.push_str(&format!("Q = {}\r\n", tag.repeat(28)));
        }
        s.push_str(&format!("G = {}\r\n", tag.repeat(256)));
        s
    }

    #[test]
    fn pvt_parser_rejects_record_without_q() {
        let v = DhVariant::P2048Q224;
        let hdr = "|P| = 2048\r\n|Q| = 224\r\n\r\n";
        let text = format!(
            "{}{}\r\n{}",
            hdr,
            pvt_record_text("11", true, true),
            pvt_record_text("22", true, false)
        );
        let err = parse_records_pvt(&text, v).expect_err("Q 없는 record 는 Err");
        assert!(err.contains("Q 없음"), "{}", err);

        let text = format!(
            "{}{}\r\n{}",
            hdr,
            pvt_record_text("11", true, true),
            pvt_record_text("22", false, true)
        );
        let err = parse_records_pvt(&text, v).expect_err("P 없는 record 는 Err");
        assert!(err.contains("P 없음"), "{}", err);

        // 정상 2 record 는 그대로 (핀).
        let ok = format!(
            "{}{}\r\n{}",
            hdr,
            pvt_record_text("11", true, true),
            pvt_record_text("22", true, true)
        );
        let recs = parse_records_pvt(&ok, v).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[1].q[0], 0x22);
    }

    // ----- r5: PGT 요청 개수 — 빈/손상 파일과 과대 개수 거부 -----

    #[test]
    fn pgt_count_header_only_request_defaults_to_ten() {
        // 실 NSR PGT `.req` 는 헤더뿐 (record 없음) → 10 개. 두 헤더 표기 모두 수용.
        let v = DhVariant::P2048Q224;
        assert_eq!(count_pgt_records("|P| = 2048\r\n|Q| = 224\r\n\r\n", v), Ok(10));
        assert_eq!(count_pgt_records("|P| = 2048\r\n|Q| = 224", v), Ok(10));
        assert_eq!(count_pgt_records("PLen = 2048\r\nQLen = 224\r\n\r\n", v), Ok(10));
        assert_eq!(
            count_pgt_records("|P| = 3072\n|Q| = 256\n", DhVariant::P3072Q256),
            Ok(10)
        );
    }

    #[test]
    fn pgt_count_follows_seed_lines() {
        // `.sam` 형태 (`Seed = ?` record) 는 Seed 줄 수 그대로.
        let v = DhVariant::P2048Q256;
        let rec = "Seed = ?\r\nJ = ?\r\nCount = ?\r\nh = ?\r\nP = ?\r\nQ = ?\r\nG = ?\r\n\r\n";
        let text = format!("|P| = 2048\r\n|Q| = 256\r\n\r\n{}", rec.repeat(3));
        assert_eq!(count_pgt_records(&text, v), Ok(3));
        // 헤더 없이 Seed 줄만 있어도 종전대로 센다.
        assert_eq!(count_pgt_records(&rec.repeat(2), v), Ok(2));
        let text = format!("|P| = 2048\r\n|Q| = 256\r\n\r\n{}", rec.repeat(MAX_PGT_RECORDS));
        assert_eq!(count_pgt_records(&text, v), Ok(MAX_PGT_RECORDS));
    }

    #[test]
    fn pgt_count_rejects_empty_or_unrecognisable_request() {
        let v = DhVariant::P2048Q224;
        for bad in ["", "\r\n\r\n", "   \n", "garbage", "\u{FFFD}\u{FFFD}\r\n1234\r\n", "P = AB\r\nQ = CD\r\n"] {
            let e = count_pgt_records(bad, v).expect_err(bad);
            assert!(e.contains("PGT"), "{:?}: {}", bad, e);
        }
    }

    #[test]
    fn pgt_count_rejects_header_that_contradicts_filename() {
        let v = DhVariant::P2048Q224;
        assert!(count_pgt_records("|P| = 3072\r\n|Q| = 224\r\n", v).is_err());
        assert!(count_pgt_records("|P| = 2048\r\n|Q| = 256\r\n", v).is_err());
        assert!(count_pgt_records("PLen = 2048\r\nQLen = x\r\n", v).is_err());
        assert!(count_pgt_records("|P| = 3072\r\n|Q| = 224\r\n\r\nSeed = ?\r\n", v).is_err());
    }

    #[test]
    fn pgt_count_rejects_more_than_the_cap() {
        let v = DhVariant::P2048Q224;
        let text = format!(
            "|P| = 2048\r\n|Q| = 224\r\n\r\n{}",
            "Seed = ?\r\n\r\n".repeat(MAX_PGT_RECORDS + 1)
        );
        let e = count_pgt_records(&text, v).expect_err("상한 초과");
        assert!(e.contains("허용 범위"), "{}", e);
    }

    #[test]
    fn pgt_run_rejects_zero_and_oversized_count_before_generating() {
        // 생성 전에 거부되므로 즉시 반환 (usize::MAX 도 capacity overflow 패닉 없음).
        for count in [0usize, MAX_PGT_RECORDS + 1, usize::MAX] {
            let e = run_pgt_records(count, DhVariant::P2048Q224).expect_err("범위 밖");
            assert!(e.contains("허용 범위"), "{}", e);
        }
    }

    // ----- r5: KAT/PVT 파서 — 모르는 필드 이름 거부 -----

    #[test]
    fn kat_parser_rejects_unknown_field_name() {
        let v = DhVariant::P2048Q224;
        // `rB` 오타 → 예전에는 줄을 무시.
        let text = format!(
            "PLen = 2048\r\nQLen = 224\r\n\r\n{}",
            kat_record_text("11", true).replace("rB = ", "rBB = ")
        );
        let err = parse_records_kat(&text, v).expect_err("모르는 필드");
        assert!(err.contains("알 수 없는 필드") && err.contains("rBB"), "{}", err);

        // 마지막 필드 `KTA1` 오타 → 예전에는 record 가 통째로 사라지고 OK.
        let text = format!(
            "PLen = 2048\r\nQLen = 224\r\n\r\n{}\r\n{}",
            kat_record_text("11", true),
            kat_record_text("22", true).replace("KTA1 = ", "KTA = ")
        );
        let err = parse_records_kat(&text, v).expect_err("모르는 필드");
        assert!(err.contains("알 수 없는 필드") && err.contains("KTA"), "{}", err);
    }

    #[test]
    fn kat_parser_rejects_truncated_last_record() {
        let v = DhVariant::P2048Q224;
        // 마지막 record 가 rB 뒤에서 잘림 (KTA1 없음) → 예전에는 1 record 로 OK.
        let full = kat_record_text("22", true);
        let cut = &full[..full.find("KTA1").unwrap()];
        let text = format!(
            "PLen = 2048\r\nQLen = 224\r\n\r\n{}\r\n{}",
            kat_record_text("11", true),
            cut
        );
        let err = parse_records_kat(&text, v).expect_err("잘린 record");
        assert!(err.contains("KTA1 없음"), "{}", err);
    }

    #[test]
    fn kat_parser_accepts_real_file_shapes_unchanged() {
        let v = DhVariant::P2048Q224;
        let body = format!("{}\r\n{}", kat_record_text("11", true), kat_record_text("22", true));
        // 헤더 표기 두 가지 + 헤더 없음 + 출력 필드 (`KTB1`/`KAB`) 유무 + LF — 모두 같은 결과.
        let no_outputs = body.replace("KTB1 = ?\r\nKAB = ?\r\n", "");
        let variants = [
            format!("PLen = 2048\r\nQLen = 224\r\n\r\n{}", body),
            format!("|P| = 2048\r\n|Q| = 224\r\n\r\n{}", body),
            body.clone(),
            format!("PLen = 2048\r\nQLen = 224\r\n\r\n{}", no_outputs),
            format!("PLen = 2048\r\nQLen = 224\r\n\r\n{}", body).replace("\r\n", "\n"),
            format!("PLen = 2048\r\nQLen = 224\r\n\r\n{}", body.trim_end()),
        ];
        for text in &variants {
            let recs = parse_records_kat(text, v).unwrap();
            assert_eq!(recs.len(), 2);
            for (r, tag) in recs.iter().zip([0x11u8, 0x22]) {
                assert_eq!(r.p, vec![tag; 256]);
                assert_eq!(r.q, vec![tag; 28]);
                assert_eq!(r.g, vec![tag; 256]);
                assert_eq!(r.r_b, vec![tag; 28]);
                assert_eq!(r.kta1, vec![tag; 256]);
            }
        }
    }

    #[test]
    fn pvt_parser_rejects_unknown_field_name() {
        let v = DhVariant::P2048Q224;
        let hdr = "|P| = 2048\r\n|Q| = 224\r\n\r\n";
        // 마지막 필드 `G` 오타 → 예전에는 record 가 통째로 사라지고 OK.
        let text = format!(
            "{}{}\r\n{}",
            hdr,
            pvt_record_text("11", true, true),
            pvt_record_text("22", true, true).replace("G = ", "GG = ")
        );
        let err = parse_records_pvt(&text, v).expect_err("모르는 필드");
        assert!(err.contains("알 수 없는 필드") && err.contains("GG"), "{}", err);
    }

    #[test]
    fn pvt_parser_rejects_truncated_last_record() {
        let v = DhVariant::P2048Q224;
        let hdr = "|P| = 2048\r\n|Q| = 224\r\n\r\n";
        let full = pvt_record_text("22", true, true);
        let cut = &full[..full.find("G = ").unwrap()];
        let text = format!("{}{}\r\n{}", hdr, pvt_record_text("11", true, true), cut);
        let err = parse_records_pvt(&text, v).expect_err("잘린 record");
        assert!(err.contains("G 없음"), "{}", err);
    }

    #[test]
    fn pvt_parser_accepts_real_file_shapes_unchanged() {
        let v = DhVariant::P2048Q224;
        let outputs = "IsPrime(P) = ?\r\nIsPrime(Q) = ?\r\nIsValid(G) = ?\r\n";
        let body = format!(
            "{}\r\n{}",
            pvt_record_text("11", true, true),
            pvt_record_text("22", true, true)
        );
        let with_outputs = format!(
            "{}{}\r\n{}{}",
            pvt_record_text("11", true, true),
            outputs,
            pvt_record_text("22", true, true),
            outputs.trim_end()
        );
        let variants = [
            format!("|P| = 2048\r\n|Q| = 224\r\n\r\n{}", body),
            format!("PLen = 2048\r\nQLen = 224\r\n\r\n{}", body),
            body.clone(),
            format!("|P| = 2048\r\n|Q| = 224\r\n\r\n{}", with_outputs),
            format!("|P| = 2048\r\n|Q| = 224\r\n\r\n{}", body).replace("\r\n", "\n"),
        ];
        for text in &variants {
            let recs = parse_records_pvt(text, v).unwrap();
            assert_eq!(recs.len(), 2);
            for (r, tag) in recs.iter().zip([0x11u8, 0x22]) {
                assert_eq!(r.p, vec![tag; 256]);
                assert_eq!(r.q, vec![tag; 28]);
                assert_eq!(r.g, vec![tag; 256]);
            }
        }
    }

    // A record line without '=' used to be skipped. When it was the line that closes a
    // record (KTA1 in KAT, G in PVT) the record was never flushed and the next record
    // overwrote its fields: the file parsed "successfully" with one test case fewer.
    #[test]
    fn kat_parser_rejects_line_without_equals_instead_of_merging_records() {
        let v = DhVariant::P2048Q224;
        let broken = kat_record_text("11", true).replace("KTA1 = ", "KTA1 ");
        let text = format!(
            "PLen = 2048\r\nQLen = 224\r\n\r\n{}\r\n{}",
            broken,
            kat_record_text("22", true)
        );
        let err = parse_records_kat(&text, v).expect_err("malformed KTA1 line");
        assert!(err.contains("line 8"), "{}", err);
    }

    #[test]
    fn pvt_parser_rejects_line_without_equals_instead_of_merging_records() {
        let v = DhVariant::P2048Q224;
        let broken = pvt_record_text("11", true, true).replace("G = ", "G ");
        let text = format!(
            "|P| = 2048\r\n|Q| = 224\r\n\r\n{}\r\n{}",
            broken,
            pvt_record_text("22", true, true)
        );
        let err = parse_records_pvt(&text, v).expect_err("malformed G line");
        assert!(err.contains("line 6"), "{}", err);
    }

    // A field given twice inside one record is a merged or corrupted record, not a
    // value to overwrite silently.
    #[test]
    fn parsers_reject_a_field_repeated_within_one_record() {
        let v = DhVariant::P2048Q224;
        for field in ["P", "Q", "G", "rB"] {
            let rec = kat_record_text("11", true);
            let line = rec.lines().find(|l| l.starts_with(&format!("{field} = "))).unwrap();
            let dup = rec.replacen(line, &format!("{line}\r\n{line}"), 1);
            let err = parse_records_kat(&dup, v).expect_err(field);
            assert!(err.contains("중복"), "{field}: {err}");
        }
        for field in ["P", "Q"] {
            let rec = pvt_record_text("11", true, true);
            let line = rec.lines().find(|l| l.starts_with(&format!("{field} = "))).unwrap();
            let dup = rec.replacen(line, &format!("{line}\r\n{line}"), 1);
            let err = parse_records_pvt(&dup, v).expect_err(field);
            assert!(err.contains("중복"), "{field}: {err}");
        }
        // Domain parameters given once and reused by later KAT records stay accepted.
        let second = format!("rB = {}\r\nKTA1 = {}\r\n", "22".repeat(28), "22".repeat(256));
        let text = format!("{}\r\n{}", kat_record_text("11", true), second);
        assert_eq!(parse_records_kat(&text, v).unwrap().len(), 2);
    }
}
