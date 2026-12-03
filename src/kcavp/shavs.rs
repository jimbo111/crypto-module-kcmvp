//! SHAVS (`SHA2-{224|256|384|512}_(Byte)_{SMT|LMT|MCT}.req` → `.rsp`) 러너 모듈.
//!
//! 국가보안연구소 KCAVP SHAVS 는 NIST CAVS SHAVS 와 같은 구조:
//!
//! - **SMT** (Short Message Test) / **LMT** (Long Message Test) — 동일 포맷
//!   - 헤더: `L = <digest_bytes>`
//!   - 레코드: `Len = <bits>` + `Msg = <hex>`
//!   - `Len = 0` 은 빈 메시지. 이때 `Msg = 00` 은 placeholder (무시).
//!   - `.rsp` 는 입력 레코드 뒤에 `MD = <hex>` 추가.
//!
//! - **MCT** (Monte Carlo Test) — FIPS CAVS SHAVS spec:
//!   ```text
//!   MD_0 = MD_1 = MD_2 = Seed
//!   for j in 0..100:
//!     for i in 3..1003:
//!       M_i = MD_{i-3} || MD_{i-2} || MD_{i-1}
//!       MD_i = SHA(M_i)
//!     COUNT = j, output MD = MD_1002
//!     Seed = MD_1002   (다음 COUNT 진입)
//!   ```
//!
//! SHA-224 / SHA-256 / SHA-384 / SHA-512 전 4 변종 지원 — KCAVP SHAVS 12 카테고리 커버.

use crate::core::hash::{sha224, sha256, sha384, sha512};

// ============================================================================
// 파일 스펙 (filename → variant + test kind)
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ShaVariant {
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl ShaVariant {
    pub fn digest_bytes(self) -> usize {
        match self {
            ShaVariant::Sha224 => 28,
            ShaVariant::Sha256 => 32,
            ShaVariant::Sha384 => 48,
            ShaVariant::Sha512 => 64,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ShavsKind {
    /// Short Message Test — SMT/LMT 는 동일 포맷, 파일명만 다름.
    Smt,
    /// Long Message Test
    Lmt,
    /// Monte Carlo Test
    Mct,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ShavsFileSpec {
    pub variant: ShaVariant,
    pub kind: ShavsKind,
}

/// `SHA2-{224|256|384|512}_(Byte)_{SMT|LMT|MCT}.req` 파일명 파싱.
pub fn parse_filename_shavs(name: &str) -> Result<ShavsFileSpec, String> {
    let stem = name.rsplit_once('.').map(|(s, _)| s).unwrap_or(name);
    let rest = stem
        .strip_prefix("SHA2-")
        .ok_or_else(|| format!("SHAVS 파일명: 'SHA2-' 접두 없음: {}", name))?;
    // rest = "{N}_(Byte)_{KIND}"
    let (variant_str, tail) = rest
        .split_once('_')
        .ok_or_else(|| format!("SHAVS 파일명: '_' 구분자 없음: {}", name))?;
    let variant = match variant_str {
        "224" => ShaVariant::Sha224,
        "256" => ShaVariant::Sha256,
        "384" => ShaVariant::Sha384,
        "512" => ShaVariant::Sha512,
        other => return Err(format!("SHAVS 파일명: 알 수 없는 변종 '{}'", other)),
    };
    let kind_str = tail
        .strip_prefix("(Byte)_")
        .ok_or_else(|| format!("SHAVS 파일명: '(Byte)_' 토큰 없음: {}", name))?;
    let kind = match kind_str {
        "SMT" => ShavsKind::Smt,
        "LMT" => ShavsKind::Lmt,
        "MCT" => ShavsKind::Mct,
        other => return Err(format!("SHAVS 파일명: 알 수 없는 테스트 '{}'", other)),
    };
    Ok(ShavsFileSpec { variant, kind })
}

// ============================================================================
// SMT / LMT — 레코드 파싱 + 처리 + 출력
// ============================================================================

/// SMT/LMT 의 `Len / Msg` 한 쌍.
#[derive(Debug, Clone)]
pub struct ShavsMsgRecord {
    pub len_bits: usize,
    pub msg: Vec<u8>,
}

fn hex_decode(s: &str, line_no: usize, field: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(Vec::new());
    }
    if !s.len().is_multiple_of(2) {
        return Err(format!("SHAVS line {}: {} hex 길이 홀수", line_no, field));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..s.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])
            .ok_or_else(|| format!("SHAVS line {}: {} 잘못된 hex 문자", line_no, field))?;
        let lo = hex_nibble(bytes[i + 1])
            .ok_or_else(|| format!("SHAVS line {}: {} 잘못된 hex 문자", line_no, field))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn hex_encode_upper(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02X}", b));
    }
    s
}

/// SMT/LMT `.req` 본문 파싱. 헤더의 `L = <n>` 은 파일명의 digest_bytes 와 교차확인.
pub fn parse_records_shavs_msg(text: &str, spec: ShavsFileSpec) -> Result<Vec<ShavsMsgRecord>, String> {
    if !matches!(spec.kind, ShavsKind::Smt | ShavsKind::Lmt) {
        return Err("parse_records_shavs_msg: SMT/LMT 전용".to_string());
    }

    let mut records = Vec::new();
    let mut cur_len: Option<usize> = None;
    let mut header_l_seen = false;

    for (idx, line_raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // `Key = Value` 패턴 — 정확한 키워드 매칭 (L 이 Len 의 접두라서 prefix 매칭 위험)
        let (key, val) = match line.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => continue, // 구분자 없는 라인은 무시
        };

        if key.eq_ignore_ascii_case("L") {
            let l: usize = val.parse()
                .map_err(|_| format!("SHAVS line {}: L 파싱 실패 '{}'", line_no, val))?;
            if l != spec.variant.digest_bytes() {
                return Err(format!(
                    "SHAVS line {}: L={} 이 파일명 변종(digest {})과 불일치",
                    line_no, l, spec.variant.digest_bytes()
                ));
            }
            header_l_seen = true;
            continue;
        }

        if key.eq_ignore_ascii_case("Len") {
            let len_bits: usize = val.parse()
                .map_err(|_| format!("SHAVS line {}: Len 파싱 실패 '{}'", line_no, val))?;
            if !len_bits.is_multiple_of(8) {
                return Err(format!(
                    "SHAVS line {}: Len={} bits 가 8의 배수가 아님 (Byte 테스트)",
                    line_no, len_bits
                ));
            }
            // 직전 Len 에 대응하는 Msg 가 아직 없으면 그 케이스가 조용히 사라진다 → Err.
            if cur_len.is_some() {
                return Err(format!(
                    "SHAVS line {}: 직전 Len 에 대응하는 Msg 없이 새 Len",
                    line_no
                ));
            }
            cur_len = Some(len_bits);
            continue;
        }

        if key.eq_ignore_ascii_case("Msg") {
            let len_bits = cur_len.take()
                .ok_or_else(|| format!("SHAVS line {}: Msg 직전에 Len 없음", line_no))?;
            let bytes_expected = len_bits / 8;
            let msg = if len_bits == 0 {
                // NIST CAVS 관례: Len=0 일 때 Msg=00 은 placeholder. 실 입력은 빈 문자열.
                Vec::new()
            } else {
                let decoded = hex_decode(val, line_no, "Msg")?;
                if decoded.len() != bytes_expected {
                    return Err(format!(
                        "SHAVS line {}: Msg 바이트 수 {} 이 Len/8 = {} 와 불일치",
                        line_no, decoded.len(), bytes_expected
                    ));
                }
                decoded
            };
            records.push(ShavsMsgRecord { len_bits, msg });
            continue;
        }
        // 기타 알려지지 않은 라인은 무시 (KCAVP 파일에 주석/메타데이터가 올 수 있음)
    }

    if !header_l_seen {
        return Err("SHAVS: 헤더 'L = <n>' 누락".to_string());
    }
    if cur_len.is_some() {
        return Err("SHAVS: 마지막 Len 에 대응하는 Msg 없음".to_string());
    }

    Ok(records)
}

/// MCT `.req` 파싱 — 헤더 `L = <n>` + `Seed = <hex>` 하나.
pub fn parse_records_shavs_mct(text: &str, spec: ShavsFileSpec) -> Result<Vec<u8>, String> {
    if spec.kind != ShavsKind::Mct {
        return Err("parse_records_shavs_mct: MCT 전용".to_string());
    }

    let mut header_l_seen = false;
    let mut seed: Option<Vec<u8>> = None;
    for (idx, line_raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, val) = match line.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => continue,
        };
        if key.eq_ignore_ascii_case("L") {
            let l: usize = val.parse()
                .map_err(|_| format!("SHAVS line {}: L 파싱 실패 '{}'", line_no, val))?;
            if l != spec.variant.digest_bytes() {
                return Err(format!(
                    "SHAVS line {}: L={} 이 파일명 변종(digest {})과 불일치",
                    line_no, l, spec.variant.digest_bytes()
                ));
            }
            header_l_seen = true;
        } else if key.eq_ignore_ascii_case("Seed") {
            let s = hex_decode(val, line_no, "Seed")?;
            if s.len() != spec.variant.digest_bytes() {
                return Err(format!(
                    "SHAVS line {}: Seed 바이트 {} 이 digest 길이 {} 와 불일치",
                    line_no, s.len(), spec.variant.digest_bytes()
                ));
            }
            if seed.is_some() {
                return Err(format!("SHAVS line {}: Seed 중복", line_no));
            }
            seed = Some(s);
        }
    }
    if !header_l_seen {
        return Err("SHAVS MCT: 'L = <n>' 누락".to_string());
    }
    seed.ok_or_else(|| "SHAVS MCT: Seed 누락".to_string())
}

// ============================================================================
// 해시 디스패치
// ============================================================================

/// 변종별 해시. 현재 4종 모두 지원하므로 항상 `Some`. (인터페이스는 향후 미지원 변종 확장 대비 유지)
pub fn hash_variant(variant: ShaVariant, data: &[u8]) -> Option<Vec<u8>> {
    match variant {
        ShaVariant::Sha224 => Some(sha224(data).to_vec()),
        ShaVariant::Sha256 => Some(sha256(data).to_vec()),
        ShaVariant::Sha384 => Some(sha384(data).to_vec()),
        ShaVariant::Sha512 => Some(sha512(data).to_vec()),
    }
}

// ============================================================================
// MCT 실행
// ============================================================================

/// FIPS CAVS SHAVS Monte Carlo Test — 100 COUNT × 1000 반복.
/// 반환: 100개의 다이제스트 (COUNT=0..99 순). 4 변종 모두 지원하므로 항상 `Some`
/// (`hash_variant` 와 같은 이유로 `Option` 시그니처만 유지).
pub fn run_mct(variant: ShaVariant, seed: &[u8]) -> Option<Vec<Vec<u8>>> {
    let d = variant.digest_bytes();
    debug_assert_eq!(seed.len(), d);

    let mut out = Vec::with_capacity(100);
    // MD_{-3}, MD_{-2}, MD_{-1}  역할을 하는 세 버퍼로 시작
    let mut md_m3 = seed.to_vec();
    let mut md_m2 = seed.to_vec();
    let mut md_m1 = seed.to_vec();

    // 메시지 버퍼 재사용 (3*digest bytes)
    let mut msg = vec![0u8; 3 * d];

    for _j in 0..100 {
        // inner loop: i = 3..1003 (1000 반복)
        for _i in 3..1003 {
            msg[..d].copy_from_slice(&md_m3);
            msg[d..2 * d].copy_from_slice(&md_m2);
            msg[2 * d..].copy_from_slice(&md_m1);
            let md_i = hash_variant(variant, &msg).expect("supported variant");
            // 슬라이딩 윈도우 전진
            md_m3 = md_m2;
            md_m2 = md_m1;
            md_m1 = md_i;
        }
        // COUNT=j 의 출력은 MD_1002 = 현재 md_m1
        out.push(md_m1.clone());
        // 다음 COUNT 의 Seed 는 이 COUNT 의 출력 → MD_{-3}=MD_{-2}=MD_{-1}=Seed
        md_m3.clone_from(&md_m1);
        md_m2.clone_from(&md_m1);
    }
    Some(out)
}

// ============================================================================
// .rsp 작성
// ============================================================================

/// SMT/LMT `.rsp` 작성. `digests[i]` 는 `records[i]` 에 대응.
pub fn write_rsp_msg(
    records: &[ShavsMsgRecord],
    digests: &[Vec<u8>],
    spec: ShavsFileSpec,
) -> String {
    debug_assert_eq!(records.len(), digests.len());
    let mut out = String::new();
    out.push_str(&format!("L = {}\r\n", spec.variant.digest_bytes()));
    out.push_str("\r\n");
    for (r, md) in records.iter().zip(digests.iter()) {
        out.push_str(&format!("Len = {}\r\n", r.len_bits));
        // Len=0 일 때 NIST 관례상 Msg = 00 placeholder 유지 (.sam 과 동일).
        let msg_hex = if r.len_bits == 0 {
            "00".to_string()
        } else {
            hex_encode_upper(&r.msg)
        };
        out.push_str(&format!("Msg = {}\r\n", msg_hex));
        out.push_str(&format!("MD = {}\r\n", hex_encode_upper(md)));
        out.push_str("\r\n");
    }
    out
}

/// MCT `.rsp` 작성.
pub fn write_rsp_mct(seed: &[u8], digests: &[Vec<u8>], spec: ShavsFileSpec) -> String {
    let mut out = String::new();
    out.push_str(&format!("L = {}\r\n", spec.variant.digest_bytes()));
    out.push_str("\r\n");
    out.push_str(&format!("Seed = {}\r\n", hex_encode_upper(seed)));
    out.push_str("\r\n");
    for (j, md) in digests.iter().enumerate() {
        out.push_str(&format!("COUNT = {}\r\n", j));
        out.push_str(&format!("MD = {}\r\n", hex_encode_upper(md)));
        out.push_str("\r\n");
    }
    out
}

// ============================================================================
// 테스트
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // ---- KT-03: 손상된 구분/필드로 케이스가 조용히 줄어드는 것 금지 ----

    #[test]
    fn msg_parser_rejects_len_without_msg_before_next_len() {
        let spec = ShavsFileSpec { variant: ShaVariant::Sha256, kind: ShavsKind::Smt };
        // 첫 레코드의 Msg 줄이 손상(`MsgX`) → 예전에는 무시되고 Len 2개에 레코드 1건.
        let text = "L = 32\n\nLen = 8\nMsgX = AA\n\nLen = 8\nMsg = BB\n";
        let err = parse_records_shavs_msg(text, spec).expect_err("Msg 없는 Len 은 Err");
        assert!(err.contains("line 6") && err.contains("Len"), "{}", err);
        // 정상 입력은 그대로 (핀).
        let ok = "L = 32\n\nLen = 8\nMsg = AA\n\nLen = 8\nMsg = BB\n";
        assert_eq!(parse_records_shavs_msg(ok, spec).unwrap().len(), 2);
    }

    #[test]
    fn mct_parser_rejects_duplicate_seed() {
        let spec = ShavsFileSpec { variant: ShaVariant::Sha224, kind: ShavsKind::Mct };
        let seed = "AB".repeat(28);
        let text = format!("L = 28\n\nSeed = {}\nSeed = {}\n", seed, seed);
        let err = parse_records_shavs_mct(&text, spec).expect_err("Seed 중복은 Err");
        assert!(err.contains("line 4") && err.contains("Seed 중복"), "{}", err);
        let ok = format!("L = 28\n\nSeed = {}\n", seed);
        assert_eq!(parse_records_shavs_mct(&ok, spec).unwrap().len(), 28);
    }

    /// KT-12 핀: 4 변종의 MCT `.rsp` 전체 텍스트(SHA-256 다이제스트)를 현재 구현 값으로 고정.
    /// 죽은 코드 정리 전후로 1 byte 도 바뀌지 않아야 한다.
    #[test]
    fn mct_rsp_bytes_are_pinned_for_all_variants() {
        let cases = [
            (ShaVariant::Sha224, "12dcbdef1f8b1ec45e627084ba059a7505354d6c399fb6c5abc17f0641730570"),
            (ShaVariant::Sha256, "3900c72763a6c4736ae94ddae488dfeca2f8c1e2c008c7f4278b0bf1b56dfeed"),
            (ShaVariant::Sha384, "bdfe84bda40848ebd9038085acb386c07c171e82bf682ce1c1d05e3b52b822e0"),
            (ShaVariant::Sha512, "08e75e3dd067c7ec0377e7b50ac7e2d198cc37a64aa949105c8318f2db700949"),
        ];
        let mut bad = Vec::new();
        for (variant, want) in cases {
            let spec = ShavsFileSpec { variant, kind: ShavsKind::Mct };
            let seed: Vec<u8> = (0..variant.digest_bytes()).map(|i| (i as u8).wrapping_mul(11)).collect();
            let digests = run_mct(variant, &seed).expect("지원 변종");
            assert_eq!(digests.len(), 100);
            let text = write_rsp_mct(&seed, &digests, spec);
            let got: String = sha256(text.as_bytes()).iter().map(|b| format!("{:02x}", b)).collect();
            if got != want {
                bad.push(format!("{:?}: got \"{}\"", variant, got));
            }
        }
        assert!(bad.is_empty(), "SHAVS MCT 출력 변경 감지:\n{}", bad.join("\n"));
    }

    // ---- filename parser ----

    #[test]
    fn filename_parser_sha256_smt() {
        let s = parse_filename_shavs("SHA2-256_(Byte)_SMT.req").unwrap();
        assert_eq!(s, ShavsFileSpec { variant: ShaVariant::Sha256, kind: ShavsKind::Smt });
    }

    #[test]
    fn filename_parser_sha512_mct() {
        let s = parse_filename_shavs("SHA2-512_(Byte)_MCT.req").unwrap();
        assert_eq!(s, ShavsFileSpec { variant: ShaVariant::Sha512, kind: ShavsKind::Mct });
    }

    #[test]
    fn filename_parser_sha224_lmt() {
        let s = parse_filename_shavs("SHA2-224_(Byte)_LMT.req").unwrap();
        assert_eq!(s.variant, ShaVariant::Sha224);
        assert_eq!(s.kind, ShavsKind::Lmt);
    }

    #[test]
    fn filename_parser_sha384_smt() {
        let s = parse_filename_shavs("SHA2-384_(Byte)_SMT.req").unwrap();
        assert_eq!(s.variant, ShaVariant::Sha384);
    }

    #[test]
    fn filename_parser_rejects_non_shavs() {
        assert!(parse_filename_shavs("AES-128_ECB_KAT.req").is_err());
        assert!(parse_filename_shavs("GCM_AES-128_AE.req").is_err());
    }

    #[test]
    fn filename_parser_rejects_bad_variant() {
        assert!(parse_filename_shavs("SHA2-999_(Byte)_SMT.req").is_err());
        assert!(parse_filename_shavs("SHA2-256_(Byte)_XXX.req").is_err());
    }

    // ---- SMT/LMT 파서 ----

    #[test]
    fn smt_parser_handles_len_zero_placeholder() {
        let txt = "L = 32\r\n\r\nLen = 0\r\nMsg = 00\r\n\r\nLen = 8\r\nMsg = 15\r\n";
        let spec = ShavsFileSpec { variant: ShaVariant::Sha256, kind: ShavsKind::Smt };
        let recs = parse_records_shavs_msg(txt, spec).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].len_bits, 0);
        assert!(recs[0].msg.is_empty(), "Len=0 은 placeholder '00' 무시하고 빈 메시지");
        assert_eq!(recs[1].len_bits, 8);
        assert_eq!(recs[1].msg, vec![0x15]);
    }

    #[test]
    fn smt_parser_rejects_non_byte_len() {
        let txt = "L = 32\r\n\r\nLen = 7\r\nMsg = 00\r\n";
        let spec = ShavsFileSpec { variant: ShaVariant::Sha256, kind: ShavsKind::Smt };
        let err = parse_records_shavs_msg(txt, spec).unwrap_err();
        assert!(err.contains("8의 배수"), "got: {}", err);
    }

    #[test]
    fn smt_parser_rejects_length_mismatch() {
        let txt = "L = 32\r\n\r\nLen = 16\r\nMsg = AB\r\n"; // 2 hex chars = 1 byte, but Len=16 → expect 2 bytes
        let spec = ShavsFileSpec { variant: ShaVariant::Sha256, kind: ShavsKind::Smt };
        assert!(parse_records_shavs_msg(txt, spec).is_err());
    }

    #[test]
    fn smt_parser_rejects_l_mismatch_with_variant() {
        let txt = "L = 64\r\n\r\nLen = 0\r\nMsg = 00\r\n";
        let spec = ShavsFileSpec { variant: ShaVariant::Sha256, kind: ShavsKind::Smt };
        assert!(parse_records_shavs_msg(txt, spec).is_err());
    }

    #[test]
    fn mct_parser_reads_seed() {
        let txt = "L = 32\r\n\r\nSeed = 181DD35225275EF3B4671C80FB0525FB04B7E671BB88D0DA46D9514194A50425\r\n";
        let spec = ShavsFileSpec { variant: ShaVariant::Sha256, kind: ShavsKind::Mct };
        let seed = parse_records_shavs_mct(txt, spec).unwrap();
        assert_eq!(seed.len(), 32);
        assert_eq!(&seed[..4], &[0x18, 0x1D, 0xD3, 0x52]);
    }

    #[test]
    fn mct_parser_rejects_wrong_seed_length() {
        let txt = "L = 32\r\n\r\nSeed = 1234\r\n";
        let spec = ShavsFileSpec { variant: ShaVariant::Sha256, kind: ShavsKind::Mct };
        assert!(parse_records_shavs_mct(txt, spec).is_err());
    }

    // ---- 해시 디스패치 ----

    #[test]
    fn hash_dispatch_sha256_empty() {
        let md = hash_variant(ShaVariant::Sha256, b"").unwrap();
        assert_eq!(
            hex_encode_upper(&md).to_lowercase(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn hash_dispatch_sha512_empty() {
        let md = hash_variant(ShaVariant::Sha512, b"").unwrap();
        assert_eq!(md.len(), 64);
    }

    #[test]
    fn hash_dispatch_sha224_matches_fips_abc() {
        let md = hash_variant(ShaVariant::Sha224, b"abc").unwrap();
        // FIPS 180-4 §A.1
        assert_eq!(
            hex_encode_upper(&md).to_lowercase(),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
    }

    #[test]
    fn hash_dispatch_sha384_matches_fips_abc() {
        let md = hash_variant(ShaVariant::Sha384, b"abc").unwrap();
        // FIPS 180-4 §D.1
        assert_eq!(
            hex_encode_upper(&md).to_lowercase(),
            concat!(
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a",
                "43ff5bed8086072ba1e7cc2358baeca134c825a7"
            )
        );
    }

    // ---- SMT: 실 KCAVP 입력 몇 건 과 Python reference 일치 ----

    #[test]
    fn sha256_smt_first_records_match_python() {
        // KCAVP <vendor>_sha2_I_0/SHA2-256_(Byte)_SMT.req 의 처음 4 레코드
        // 파이썬 hashlib.sha256 으로 사전 계산한 기댓값
        let cases: &[(usize, &[u8], &str)] = &[
            (0,  b"",                    "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"),
            (8,  &[0x15],                "2F0FD1E89B8DE1D57292742EC380EA47066E307AD645F5BC3ADAD8A06FF58608"),
            (16, &[0x21, 0x0A],          "7DDCFDA184B55EE06B0C81E0AD136B1AA4A86DAEB1078BCAECCC246EB2C8693B"),
            (24, &[0x53, 0xDB, 0xD0],    "EB2535A6FFCE1F8E618A204EEF876F40EF0D69B25CBB8ABD1B17942BB729CBF2"),
        ];
        for (len_bits, msg, expected) in cases {
            let md = hash_variant(ShaVariant::Sha256, msg).unwrap();
            assert_eq!(hex_encode_upper(&md), *expected, "Len={}", len_bits);
        }
    }

    #[test]
    fn sha512_smt_first_records_match_python() {
        // KCAVP <vendor>_sha2_I_0/SHA2-512_(Byte)_SMT.req 의 처음 3 레코드
        let cases: &[(usize, &[u8], &str)] = &[
            (0,  b"",        concat!(
                "CF83E1357EEFB8BDF1542850D66D8007D620E4050B5715DC83F4A921D36CE9CE",
                "47D0D13C5D85F2B0FF8318D2877EEC2F63B931BD47417A81A538327AF927DA3E"
            )),
            (8,  &[0x32],    concat!(
                "40B244112641DD78DD4F93B6C9190DD46E0099194D5A44257B7EFAD6EF9FF468",
                "3DA1EDA0244448CB343AA688F5D3EFD7314DAFE580AC0BCBF115AECA9E8DC114"
            )),
            (16, &[0x00, 0x14], concat!(
                "1F2CBCCC79CCA44E809D49BB8C7C6E7279B4A79CD668C2E20E6760D87F13B287",
                "A1FD344117DB381F4549BF35D0A1BEADB0A0E2F2E6C8EAEFCD2D9E90A71BE1F3"
            )),
        ];
        for (len_bits, msg, expected) in cases {
            let md = hash_variant(ShaVariant::Sha512, msg).unwrap();
            assert_eq!(hex_encode_upper(&md), *expected, "Len={}", len_bits);
        }
    }

    // ---- MCT: Python reference 일치 ----

    #[test]
    fn sha256_mct_matches_python_reference() {
        // KCAVP <vendor>_sha2_I_0/SHA2-256_(Byte)_MCT.req Seed 로 실행
        let seed = hex::from_str("181DD35225275EF3B4671C80FB0525FB04B7E671BB88D0DA46D9514194A50425");
        let out = run_mct(ShaVariant::Sha256, &seed).unwrap();
        assert_eq!(out.len(), 100);
        // Python hashlib 기준 사전 계산값 (COUNT=0, 1, 2, 99)
        assert_eq!(
            hex_encode_upper(&out[0]).to_lowercase(),
            "292e0b29c0561eccd6b976f4122a8e0d1c38d5a4c0a0ecaf6c392cc92313cc1f",
            "COUNT=0"
        );
        assert_eq!(
            hex_encode_upper(&out[1]).to_lowercase(),
            "57e092744e26e0296f1817165723ad4ac1780fd44bea38424894b408702dabfb",
            "COUNT=1"
        );
        assert_eq!(
            hex_encode_upper(&out[2]).to_lowercase(),
            "dc6e6031fc28090e33b16ee6302b68536f0c76b78966240d9fd37bcf469aebde",
            "COUNT=2"
        );
        assert_eq!(
            hex_encode_upper(&out[99]).to_lowercase(),
            "f15d4a5950077a0206a8e3f5c726d9fd5c4b5f664b1a43d351878e489f484ade",
            "COUNT=99"
        );
    }

    #[test]
    fn sha512_mct_matches_python_reference() {
        let seed = hex::from_str(concat!(
            "38F9A44B0F8AF39AB03E5538C85C074098746960A64255DCB3D4AFD6EEEF3DCC",
            "67B0B962C66F25623DE85F01BB9DF56463763A623CAB9A8C2AE32A6A1D9E8308"
        ));
        let out = run_mct(ShaVariant::Sha512, &seed).unwrap();
        assert_eq!(out.len(), 100);
        assert_eq!(
            hex_encode_upper(&out[0]).to_lowercase(),
            concat!(
                "de08fdfa3343c25f1248d98c37603289f8b32c66380cb6525f6c6d8bdf6e5dcc",
                "c2c15d432abc6d3fc8735e5cf37ddab7fb7b48db2855b21012b187163563db5f"
            ),
            "COUNT=0"
        );
        assert_eq!(
            hex_encode_upper(&out[99]).to_lowercase(),
            concat!(
                "79bb2d4198cc467fe04e08fe2c68ef4483c533e4e838d5a5b5c1fcc4f1b1fa36",
                "f782f0793edfbb4b5e0899b5932a669982f20043171a8bc831cfa405eb5e3b94"
            ),
            "COUNT=99"
        );
    }

    #[test]
    fn sha224_mct_matches_python_reference() {
        // KCAVP <vendor>_sha2_I_0/SHA2-224_(Byte)_MCT.req Seed
        let seed = hex::from_str("0b2cb255fbccbdb0b5776cd0107c6413fcd34bdf5da535401a0d5fd2");
        let out = run_mct(ShaVariant::Sha224, &seed).unwrap();
        assert_eq!(out.len(), 100);
        // Python hashlib.sha224 SHAVS MCT — COUNT=0/1/2/99
        assert_eq!(
            hex_encode_upper(&out[0]).to_lowercase(),
            "cf580f7c524f1aff37c270062c8a672f82d6b743b40da11819d86365"
        );
        assert_eq!(
            hex_encode_upper(&out[1]).to_lowercase(),
            "f1caf9c1a0c8c385c7c623046b754418cdc489b7c020dd2b86028de2"
        );
        assert_eq!(
            hex_encode_upper(&out[99]).to_lowercase(),
            "8223bb19cfa1a8d95a5d96ef0c1b993c4a7af6d20f8afaf972f879f0"
        );
    }

    #[test]
    fn sha384_mct_matches_python_reference() {
        let seed = hex::from_str(concat!(
            "280bbb4e9ad829c73253395c6231969ece96a7e9b1e513db7cd7800b",
            "c1caa1f8505c6f40a039b6137031d4e6ad8ebd6c"
        ));
        let out = run_mct(ShaVariant::Sha384, &seed).unwrap();
        assert_eq!(out.len(), 100);
        assert_eq!(
            hex_encode_upper(&out[0]).to_lowercase(),
            concat!(
                "70c8a7d8feda449ee52ebe5061eda18197104c32f5431440ae215436",
                "859e12fa35a6a122c1ad1935f8c54b758750167d"
            )
        );
        assert_eq!(
            hex_encode_upper(&out[99]).to_lowercase(),
            concat!(
                "0e52443ff8cd3d0a4fbc94f14b74a651d18eab3280bdb752f60175da",
                "97ad0432391ec2789509674769bebed0c51a45f0"
            )
        );
    }

    // ---- writer roundtrip ----

    #[test]
    fn write_rsp_msg_has_crlf_and_preserves_len_zero_placeholder() {
        let spec = ShavsFileSpec { variant: ShaVariant::Sha256, kind: ShavsKind::Smt };
        let recs = vec![
            ShavsMsgRecord { len_bits: 0, msg: Vec::new() },
            ShavsMsgRecord { len_bits: 8, msg: vec![0x15] },
        ];
        let mds = vec![
            hash_variant(ShaVariant::Sha256, b"").unwrap(),
            hash_variant(ShaVariant::Sha256, &[0x15]).unwrap(),
        ];
        let rsp = write_rsp_msg(&recs, &mds, spec);

        // 헤더
        assert!(rsp.starts_with("L = 32\r\n\r\n"));
        // Len=0 placeholder 유지
        assert!(rsp.contains("Len = 0\r\nMsg = 00\r\nMD = E3B0C44298"));
        // Len=8 레코드
        assert!(rsp.contains("Len = 8\r\nMsg = 15\r\nMD = 2F0FD1E8"));
        // CRLF
        assert!(rsp.contains("\r\n"));
    }

    #[test]
    fn write_rsp_mct_format() {
        let spec = ShavsFileSpec { variant: ShaVariant::Sha256, kind: ShavsKind::Mct };
        let seed = vec![0xAB; 32];
        let digests: Vec<Vec<u8>> = (0..3).map(|i| vec![i as u8; 32]).collect();
        let rsp = write_rsp_mct(&seed, &digests, spec);
        assert!(rsp.starts_with("L = 32\r\n\r\nSeed = "));
        assert!(rsp.contains("COUNT = 0\r\nMD = 000000"));
        assert!(rsp.contains("COUNT = 1\r\nMD = 010101"));
        assert!(rsp.contains("COUNT = 2\r\nMD = 020202"));
    }

    // 간단한 hex 디코더 — 테스트에서만 사용.
    mod hex {
        pub fn from_str(s: &str) -> Vec<u8> {
            assert!(s.len() % 2 == 0);
            let bytes = s.as_bytes();
            let mut out = Vec::with_capacity(s.len() / 2);
            for i in (0..s.len()).step_by(2) {
                let hi = nib(bytes[i]);
                let lo = nib(bytes[i + 1]);
                out.push((hi << 4) | lo);
            }
            out
        }
        fn nib(c: u8) -> u8 {
            match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => panic!("bad hex"),
            }
        }
    }
}
