//! CTR_DRBG (`CTR_DRBG_(<DF>)(<PR>)_<CIPHER>_KAT.{req,sam}`) 러너 모듈.
//!
//! KCAVP 4 변종 × 11 cipher 토큰 = 44 카테고리. 본 러너는 `BlockCipherKind`
//! 디스패치로 5 패밀리 11 토큰 (AES/LEA/ARIA × 128/192/256 + SEED + HIGHT) 을 모두 처리한다.
//!
//! ## 포맷 (`.sam` = format truth)
//!
//! 헤더 (CRLF 종단):
//! ```text
//! [<CIPHER> <use DF|no DF>]
//! [PredictionResistance = True|False]
//! [EntropyInputLen = N]
//! [NonceLen = N]
//! [PersonalizationStringLen = N]
//! [AdditionalInputLen = N]
//! [ReturnedBitsLen = N]
//!                                    <- 빈 줄 (헤더와 본문 구분)
//! ```
//!
//! 본문 (no PR):
//! ```text
//! COUNT = i
//! EntropyInput = <hex>
//! Nonce = <hex>
//! PersonalizationString = <hex or empty>
//! EntropyInputReseed = <hex>
//! AdditionalInputReseed = <hex or empty>
//! AdditionalInput = <hex or empty>      <- generate #1
//! AdditionalInput = <hex or empty>      <- generate #2
//! ```
//!
//! 본문 (use PR):
//! ```text
//! COUNT = i
//! EntropyInput = <hex>
//! Nonce = <hex>
//! PersonalizationString = <hex or empty>
//! EntropyInputPR = <hex>                <- generate #1 직전
//! AdditionalInput = <hex or empty>      <- generate #1
//! EntropyInputPR = <hex>                <- generate #2 직전
//! AdditionalInput = <hex or empty>      <- generate #2
//! ```
//!
//! 케이스 사이는 빈 CRLF 줄. `.sam` 은 각 케이스의 마지막 `AdditionalInput` 다음
//! `ReturnedBits = ?` (literal `?` placeholder — `.sam` 은 정답 키가 아니라 포맷 템플릿).
//! 마지막 케이스 뒤 `.sam` 은 trailing CRLF 없음 (확인: `wc -c` + `xxd`).
//!
//! ## `.sam` 의미
//!
//! 본 프로젝트의 `.sam` 은 *answer key 가 아니라 placeholder template* 이다.
//! 따라서 `.rsp` 검증은 **구조 동일성** (ReturnedBits 줄 제외 모든 라인 동일) 으로
//! 한다. 실제 바이트 정합성은 KCAVP 채점 도구 업로드로 검증.

use crate::rng::drbg::trait_def::BlockCipherKind;

// ============================================================================
// 자료구조
// ============================================================================

/// 한 `.req` 파일은 *같은 cipher / use_df / PR* 의 여러 sub-section 으로 구성됨.
/// 각 section 은 독립 헤더(예: `AdditionalInputLen` 다름) + 자체 COUNT=0..N.
#[derive(Debug, Clone)]
pub struct DrbgReq {
    pub kind: BlockCipherKind,
    pub use_df: bool,
    pub prediction_resistance: bool,
    /// `.req` 헤더의 원본 PR 토큰 ("True"/"False" 또는 "TRUE"/"FALSE").
    /// LEA 벡터는 대문자, AES 벡터는 PascalCase로 채점기가 케이싱을 비교하므로
    /// `.rsp` 출력 시 원본을 그대로 미러링한다.
    pub pr_token: String,
    pub sections: Vec<DrbgSection>,
}

#[derive(Debug, Clone)]
pub struct DrbgSection {
    pub entropy_input_len_bits: usize,
    pub nonce_len_bits: usize,
    pub personalization_len_bits: usize,
    pub additional_input_len_bits: usize,
    pub returned_bits_len: usize,
    pub cases: Vec<DrbgCase>,
}

#[derive(Debug, Clone)]
pub struct DrbgCase {
    pub count: u32,
    pub entropy_input: Vec<u8>,
    pub nonce: Vec<u8>,
    /// .req 가 명시적으로 `Nonce = …` 라인을 포함했는지 여부.
    /// AES no-DF .req: NonceLen=0 임에도 빈 Nonce 라인 포함 → true.
    /// ARIA no-DF .req: NonceLen=0 + Nonce 라인 자체 없음 → false.
    /// writer 가 .sam 구조를 byte-exact 미러링하기 위한 신호.
    pub nonce_present: bool,
    pub personalization: Vec<u8>,
    /// no-PR 모드에서만 Some.
    pub entropy_input_reseed: Option<Vec<u8>>,
    /// no-PR 모드에서만 Some (빈 hex 도 Some(empty)).
    pub additional_input_reseed: Option<Vec<u8>>,
    /// use-PR 모드에서 정확히 2 entries (generate 호출 직전 주입).
    pub entropy_input_pr: Vec<Vec<u8>>,
    /// 항상 정확히 2 entries — 두 generate 호출의 addl.
    pub additional_input: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct DrbgRsp {
    pub count: u32,
    pub returned_bits: Vec<u8>,
}

// ============================================================================
// hex 유틸 (다른 KCAVP 모듈과 동일 패턴)
// ============================================================================

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn hex_decode(s: &str, line_no: usize, field: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(Vec::new());
    }
    if s.len() % 2 != 0 {
        return Err(format!("DRBG line {}: {} hex 길이 홀수", line_no, field));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..s.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])
            .ok_or_else(|| format!("DRBG line {}: {} 잘못된 hex 문자", line_no, field))?;
        let lo = hex_nibble(bytes[i + 1])
            .ok_or_else(|| format!("DRBG line {}: {} 잘못된 hex 문자", line_no, field))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_encode_upper(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02X}", b));
    }
    s
}

// ============================================================================
// 파서
// ============================================================================

/// `[AES-256 use DF]` → (Aes256, true). 헤더 첫 줄.
fn parse_algo_header(line: &str) -> Result<(BlockCipherKind, bool), String> {
    let inner = line
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| format!("헤더 첫 줄 형식 오류: {:?}", line))?;
    // `<token> <use DF|no DF>` — token 자체에 공백 없음, 마지막 두 단어가 모드.
    // 예: "AES-256 use DF" / "HIGHT no DF"
    let trimmed = inner.trim();
    let (cipher_part, mode_part) = if let Some(idx) = trimmed.rfind("use DF") {
        (trimmed[..idx].trim(), "use DF")
    } else if let Some(idx) = trimmed.rfind("no DF") {
        (trimmed[..idx].trim(), "no DF")
    } else {
        return Err(format!("헤더에 use DF / no DF 없음: {:?}", line));
    };
    let kind = BlockCipherKind::parse_header_token(cipher_part)
        .ok_or_else(|| format!("알 수 없는 cipher 토큰: {:?}", cipher_part))?;
    Ok((kind, mode_part == "use DF"))
}

/// `[Key = value]` 형태에서 (key, value) 추출. 공백 trim.
fn parse_bracket_kv(line: &str) -> Option<(&str, &str)> {
    let inner = line.trim().strip_prefix('[')?.strip_suffix(']')?;
    let (k, v) = inner.split_once('=')?;
    Some((k.trim(), v.trim()))
}

/// 헤더 메타필드 일시 보유 (section build 용).
#[derive(Default, Clone)]
struct PendingHeader {
    entropy_input_len_bits: Option<usize>,
    nonce_len_bits: Option<usize>,
    personalization_len_bits: Option<usize>,
    additional_input_len_bits: Option<usize>,
    returned_bits_len: Option<usize>,
}

pub fn parse_drbg_req(text: &str) -> Result<DrbgReq, String> {
    // .req / .sam 모두 CRLF — `.lines()` 가 CR 자동 제거.
    let lines: Vec<(usize, &str)> = text.lines().enumerate().map(|(i, l)| (i + 1, l)).collect();
    let mut idx = 0;

    // skip leading blank
    while idx < lines.len() && lines[idx].1.trim().is_empty() {
        idx += 1;
    }
    if idx >= lines.len() {
        return Err("빈 .req".to_string());
    }

    // 첫 section 헤더 (algo + PR + 메타) 파싱.
    let (kind, use_df) = parse_algo_header(lines[idx].1)?;
    idx += 1;

    let mut prediction_resistance: Option<bool> = None;
    let mut pr_token: Option<String> = None;
    let mut sections: Vec<DrbgSection> = Vec::new();
    let mut pending = PendingHeader::default();
    let mut cur_cases: Vec<DrbgCase> = Vec::new();
    let mut cur_case: Option<DrbgCase> = None;
    // 첫 알고헤더 직후 → 메타 헤더 모드.
    let mut in_header_mode = true;

    fn finalize_section(
        sections: &mut Vec<DrbgSection>,
        pending: &mut PendingHeader,
        cases: &mut Vec<DrbgCase>,
    ) -> Result<(), String> {
        if cases.is_empty() {
            return Ok(()); // section 본문 없이 끝나면 skip
        }
        sections.push(DrbgSection {
            entropy_input_len_bits: pending
                .entropy_input_len_bits
                .ok_or_else(|| "section: EntropyInputLen 누락".to_string())?,
            nonce_len_bits: pending.nonce_len_bits.unwrap_or(0),
            personalization_len_bits: pending.personalization_len_bits.unwrap_or(0),
            additional_input_len_bits: pending.additional_input_len_bits.unwrap_or(0),
            returned_bits_len: pending
                .returned_bits_len
                .ok_or_else(|| "section: ReturnedBitsLen 누락".to_string())?,
            cases: std::mem::take(cases),
        });
        *pending = PendingHeader::default();
        Ok(())
    }

    fn push_case(
        cases: &mut Vec<DrbgCase>,
        cur: &mut Option<DrbgCase>,
    ) -> Result<(), String> {
        if let Some(case) = cur.take() {
            if case.additional_input.len() != 2 {
                return Err(format!(
                    "COUNT {}: AdditionalInput 항목 수 {} (기대 2)",
                    case.count,
                    case.additional_input.len()
                ));
            }
            cases.push(case);
        }
        Ok(())
    }

    while idx < lines.len() {
        let (line_no, raw) = lines[idx];
        idx += 1;
        let trimmed = raw.trim_end();
        let trimmed_full = trimmed.trim();

        // 새 section 헤더(`[<CIPHER> use DF|no DF]`) 감지 → 이전 section 마감.
        if trimmed_full.starts_with('[')
            && (trimmed_full.contains("use DF") || trimmed_full.contains("no DF"))
            && trimmed_full.ends_with(']')
        {
            // 이전 section 마감
            push_case(&mut cur_cases, &mut cur_case)?;
            finalize_section(&mut sections, &mut pending, &mut cur_cases)?;
            // algo header 검증 — 같은 cipher / use_df 여야 함.
            let (k2, u2) = parse_algo_header(trimmed_full)?;
            if k2 != kind || u2 != use_df {
                return Err(format!(
                    "DRBG line {}: section algo/use_df 불일치 ({:?},{}) vs ({:?},{})",
                    line_no, k2, u2, kind, use_df
                ));
            }
            in_header_mode = true;
            continue;
        }

        if trimmed_full.is_empty() {
            if in_header_mode {
                in_header_mode = false; // 헤더 종료
            } else {
                // 본문 빈 줄 → 케이스 분리
                push_case(&mut cur_cases, &mut cur_case)?;
            }
            continue;
        }

        if in_header_mode {
            // `[Key = value]`
            let (k, v) = parse_bracket_kv(trimmed_full).ok_or_else(|| {
                format!("DRBG line {}: 헤더 bracket 파싱 실패: {:?}", line_no, trimmed_full)
            })?;
            match k {
                "PredictionResistance" => {
                    let val_lower = v.to_ascii_lowercase();
                    let pr = match val_lower.as_str() {
                        "true" => true,
                        "false" => false,
                        _ => return Err(format!("DRBG line {}: PR 값 {:?}", line_no, v)),
                    };
                    if let Some(prev) = prediction_resistance {
                        if prev != pr {
                            return Err(format!(
                                "DRBG line {}: section PR 불일치 (이전 {} 현재 {})",
                                line_no, prev, pr
                            ));
                        }
                    } else {
                        prediction_resistance = Some(pr);
                    }
                    // 원본 케이싱 보존 (첫 등장 토큰).
                    if pr_token.is_none() {
                        pr_token = Some(v.to_string());
                    }
                }
                "EntropyInputLen" => {
                    pending.entropy_input_len_bits = Some(
                        v.parse().map_err(|_| format!("DRBG line {}: 숫자 파싱", line_no))?,
                    );
                }
                "NonceLen" => {
                    pending.nonce_len_bits = Some(
                        v.parse().map_err(|_| format!("DRBG line {}: 숫자 파싱", line_no))?,
                    );
                }
                "PersonalizationStringLen" => {
                    pending.personalization_len_bits = Some(
                        v.parse().map_err(|_| format!("DRBG line {}: 숫자 파싱", line_no))?,
                    );
                }
                "AdditionalInputLen" => {
                    pending.additional_input_len_bits = Some(
                        v.parse().map_err(|_| format!("DRBG line {}: 숫자 파싱", line_no))?,
                    );
                }
                "ReturnedBitsLen" => {
                    pending.returned_bits_len = Some(
                        v.parse().map_err(|_| format!("DRBG line {}: 숫자 파싱", line_no))?,
                    );
                }
                _ => { /* unknown — forward-compat */ }
            }
            continue;
        }

        // 본문: `Field = value`
        let (key, val) = trimmed
            .split_once('=')
            .map(|(k, v)| (k.trim(), v.trim_start()))
            .ok_or_else(|| format!("DRBG line {}: '=' 없음: {:?}", line_no, trimmed))?;

        match key {
            "COUNT" => {
                push_case(&mut cur_cases, &mut cur_case)?;
                let count: u32 = val
                    .trim()
                    .parse()
                    .map_err(|_| format!("DRBG line {}: COUNT 파싱", line_no))?;
                cur_case = Some(DrbgCase {
                    count,
                    entropy_input: Vec::new(),
                    nonce: Vec::new(),
                    nonce_present: false,
                    personalization: Vec::new(),
                    entropy_input_reseed: None,
                    additional_input_reseed: None,
                    entropy_input_pr: Vec::new(),
                    additional_input: Vec::new(),
                });
            }
            "EntropyInput" => {
                let c = cur_case
                    .as_mut()
                    .ok_or_else(|| format!("DRBG line {}: case 없이 EntropyInput", line_no))?;
                c.entropy_input = hex_decode(val, line_no, "EntropyInput")?;
            }
            "Nonce" => {
                let c = cur_case
                    .as_mut()
                    .ok_or_else(|| format!("DRBG line {}: case 없이 Nonce", line_no))?;
                c.nonce = hex_decode(val, line_no, "Nonce")?;
                c.nonce_present = true;
            }
            "PersonalizationString" => {
                let c = cur_case.as_mut().ok_or_else(|| {
                    format!("DRBG line {}: case 없이 PersonalizationString", line_no)
                })?;
                c.personalization = hex_decode(val, line_no, "PersonalizationString")?;
            }
            "EntropyInputReseed" => {
                let c = cur_case
                    .as_mut()
                    .ok_or_else(|| format!("DRBG line {}: case 없이 Reseed", line_no))?;
                c.entropy_input_reseed = Some(hex_decode(val, line_no, "EntropyInputReseed")?);
            }
            "AdditionalInputReseed" => {
                let c = cur_case.as_mut().ok_or_else(|| {
                    format!("DRBG line {}: case 없이 AdditionalInputReseed", line_no)
                })?;
                c.additional_input_reseed =
                    Some(hex_decode(val, line_no, "AdditionalInputReseed")?);
            }
            "EntropyInputPR" => {
                let c = cur_case
                    .as_mut()
                    .ok_or_else(|| format!("DRBG line {}: case 없이 EntropyInputPR", line_no))?;
                c.entropy_input_pr
                    .push(hex_decode(val, line_no, "EntropyInputPR")?);
            }
            "AdditionalInput" => {
                let c = cur_case
                    .as_mut()
                    .ok_or_else(|| format!("DRBG line {}: case 없이 AdditionalInput", line_no))?;
                c.additional_input
                    .push(hex_decode(val, line_no, "AdditionalInput")?);
            }
            "ReturnedBits" => { /* `.sam` placeholder, ignore */ }
            _ => return Err(format!("DRBG line {}: 알 수 없는 필드 {:?}", line_no, key)),
        }
    }

    // EOF — 마지막 case + section flush.
    push_case(&mut cur_cases, &mut cur_case)?;
    finalize_section(&mut sections, &mut pending, &mut cur_cases)?;

    let prediction_resistance = prediction_resistance
        .ok_or_else(|| "헤더에 PredictionResistance 없음".to_string())?;

    if sections.is_empty() {
        return Err("section 0 — 본문 없음".to_string());
    }

    let pr_token = pr_token.unwrap_or_else(|| {
        if prediction_resistance { "True".to_string() } else { "False".to_string() }
    });

    Ok(DrbgReq {
        kind,
        use_df,
        prediction_resistance,
        pr_token,
        sections,
    })
}

// ============================================================================
// 러너
// ============================================================================

/// section 단위 응답 — `.sam` 미러 출력용.
#[derive(Debug, Clone)]
pub struct DrbgSectionRsp {
    pub responses: Vec<DrbgRsp>,
}

/// `BlockCipherKind` 디스패치 — 5 패밀리 (AES/LEA/ARIA/SEED/HIGHT) 모두 지원.
pub fn run_drbg_req(req: &DrbgReq) -> Result<Vec<DrbgSectionRsp>, String> {
    use crate::rng::drbg::trait_def::BlockCipherKind::*;
    match req.kind {
        Aes128 => run_typed::<crate::core::aes::AesKey128>(req),
        Aes192 => run_typed::<crate::core::aes::AesKey192>(req),
        Aes256 => run_typed::<crate::core::aes::AesKey256>(req),
        Lea128 => run_typed::<crate::core::lea::LeaKey128>(req),
        Lea192 => run_typed::<crate::core::lea::LeaKey192>(req),
        Lea256 => run_typed::<crate::core::lea::LeaKey256>(req),
        Aria128 => run_typed::<crate::core::aria::AriaKey128>(req),
        Aria192 => run_typed::<crate::core::aria::AriaKey192>(req),
        Aria256 => run_typed::<crate::core::aria::AriaKey256>(req),
        Seed128 => run_typed::<crate::core::seed::SeedKey128>(req),
        Hight128 => run_typed::<crate::core::hight::HightKey128>(req),
    }
}

/// section 헤더가 선언한 길이와 실제 데이터 길이를 대조한다.
///
/// - `ReturnedBitsLen` 은 8 의 배수이고 generate 상한(`max_bytes`) 이하여야 한다
///   (버퍼 할당 *전* 에 거부 — 거대한 값으로 배치 전체가 abort 되는 것 방지).
/// - `EntropyInput` / `EntropyInputReseed` / `EntropyInputPR` 은 `EntropyInputLen` 과
///   정확히 같아야 한다. 줄이 통째로 빠지면 빈 Vec 이 되어 DF 경로가 엔트로피 0 으로
///   "정상처럼 보이는" 출력을 내기 때문.
///
/// NonceLen / PersonalizationStringLen / AdditionalInputLen 은 대조하지 않는다
/// (ARIA no-DF 파일은 Nonce 줄 자체가 없음 — `DrbgCase::nonce_present` 참고).
fn validate_section(
    section: &DrbgSection,
    prediction_resistance: bool,
    max_bytes: usize,
) -> Result<(), String> {
    let bits = section.returned_bits_len;
    if bits % 8 != 0 {
        return Err(format!("ReturnedBitsLen {} 이 8 의 배수가 아님", bits));
    }
    if bits / 8 > max_bytes {
        return Err(format!(
            "ReturnedBitsLen {} 이 요청당 상한 {} bit 초과",
            bits,
            max_bytes * 8
        ));
    }
    let want_bits = section.entropy_input_len_bits;
    // bit 단위 비교 — `len * 8` 은 실제 할당된 Vec 길이라 overflow 불가.
    let mismatch = |len: usize| len * 8 != want_bits;
    for case in &section.cases {
        if mismatch(case.entropy_input.len()) {
            return Err(format!(
                "COUNT {}: EntropyInput 길이 {} bit (헤더 EntropyInputLen = {})",
                case.count,
                case.entropy_input.len() * 8,
                want_bits
            ));
        }
        if prediction_resistance {
            if case.entropy_input_pr.len() != 2 {
                return Err(format!(
                    "COUNT {}: PR 모드에 EntropyInputPR 항목 수 {} (기대 2)",
                    case.count,
                    case.entropy_input_pr.len()
                ));
            }
            for (i, e) in case.entropy_input_pr.iter().enumerate() {
                if mismatch(e.len()) {
                    return Err(format!(
                        "COUNT {}: EntropyInputPR[{}] 길이 {} bit (헤더 EntropyInputLen = {})",
                        case.count,
                        i,
                        e.len() * 8,
                        want_bits
                    ));
                }
            }
        } else {
            let reseed = case
                .entropy_input_reseed
                .as_ref()
                .ok_or_else(|| format!("COUNT {}: EntropyInputReseed 누락", case.count))?;
            if mismatch(reseed.len()) {
                return Err(format!(
                    "COUNT {}: EntropyInputReseed 길이 {} bit (헤더 EntropyInputLen = {})",
                    case.count,
                    reseed.len() * 8,
                    want_bits
                ));
            }
        }
    }
    Ok(())
}

fn run_typed<B: crate::rng::drbg::DrbgBlockCipher>(
    req: &DrbgReq,
) -> Result<Vec<DrbgSectionRsp>, String> {
    use crate::rng::drbg::Drbg;
    // 어떤 DRBG 도 만들기 전에 모든 section 의 헤더 ↔ 데이터 정합성을 먼저 확인한다.
    for section in &req.sections {
        validate_section(
            section,
            req.prediction_resistance,
            Drbg::<B>::MAX_BYTES_PER_REQUEST,
        )?;
    }
    let mut out_sections = Vec::with_capacity(req.sections.len());
    for section in &req.sections {
        let mut out = Vec::with_capacity(section.cases.len());
        for case in &section.cases {
            let mut d: Drbg<B> = Drbg::new_zeroed();
            d.instantiate_with_entropy(
                &case.entropy_input,
                &case.nonce,
                &case.personalization,
                req.use_df,
            )
            .map_err(|e| format!("COUNT {}: instantiate {}", case.count, e))?;

            let bytes = section.returned_bits_len / 8;
            let mut returned = vec![0u8; bytes];

            if req.prediction_resistance {
                if case.entropy_input_pr.len() != 2 {
                    return Err(format!(
                        "COUNT {}: PR 모드에 EntropyInputPR 항목 수 {} (기대 2)",
                        case.count,
                        case.entropy_input_pr.len()
                    ));
                }
                d.generate_with_pr(
                    &mut returned,
                    &case.entropy_input_pr[0],
                    &case.additional_input[0],
                )
                .map_err(|e| format!("COUNT {}: gen-pr-1 {}", case.count, e))?;
                d.generate_with_pr(
                    &mut returned,
                    &case.entropy_input_pr[1],
                    &case.additional_input[1],
                )
                .map_err(|e| format!("COUNT {}: gen-pr-2 {}", case.count, e))?;
            } else {
                d.generate(&mut returned, &case.additional_input[0])
                    .map_err(|e| format!("COUNT {}: gen-1 {}", case.count, e))?;
                let reseed_entropy = case.entropy_input_reseed.as_ref().ok_or_else(|| {
                    format!("COUNT {}: EntropyInputReseed 누락", case.count)
                })?;
                let reseed_addl = case.additional_input_reseed.as_deref().unwrap_or(&[]);
                d.reseed_with_entropy(reseed_entropy, reseed_addl)
                    .map_err(|e| format!("COUNT {}: reseed {}", case.count, e))?;
                d.generate(&mut returned, &case.additional_input[1])
                    .map_err(|e| format!("COUNT {}: gen-2 {}", case.count, e))?;
            }

            out.push(DrbgRsp {
                count: case.count,
                returned_bits: returned,
            });
        }
        out_sections.push(DrbgSectionRsp { responses: out });
    }
    Ok(out_sections)
}

// ============================================================================
// `.rsp` writer — `.sam` 포맷과 byte-for-byte 동일 (ReturnedBits 값만 hex 치환)
// ============================================================================

/// `.sam` 미러: CRLF 줄바꿈, 케이스간 빈 줄 CRLF, section간 빈 줄 CRLF, trailing CRLF 없음.
pub fn write_drbg_rsp(req: &DrbgReq, rsp: &[DrbgSectionRsp]) -> String {
    let mut out = String::new();
    let crlf = "\r\n";

    let cipher_token = match req.kind {
        BlockCipherKind::Aes128 => "AES-128",
        BlockCipherKind::Aes192 => "AES-192",
        BlockCipherKind::Aes256 => "AES-256",
        BlockCipherKind::Lea128 => "LEA-128",
        BlockCipherKind::Lea192 => "LEA-192",
        BlockCipherKind::Lea256 => "LEA-256",
        BlockCipherKind::Aria128 => "ARIA-128",
        BlockCipherKind::Aria192 => "ARIA-192",
        BlockCipherKind::Aria256 => "ARIA-256",
        // SEED/HIGHT 는 단일 키 사이즈라 KCAVP `.req`/`.sam` 헤더에 `-128` 접미 없이 `[SEED ...]`/`[HIGHT ...]` 사용.
        BlockCipherKind::Seed128 => "SEED",
        BlockCipherKind::Hight128 => "HIGHT",
    };
    let df_token = if req.use_df { "use DF" } else { "no DF" };
    // 원본 .req 헤더 케이싱 그대로 미러링 (AES=PascalCase, LEA=UPPERCASE 등 벤더별 차이 보존).
    let pr_token = req.pr_token.as_str();

    debug_assert_eq!(req.sections.len(), rsp.len());

    for (s_idx, (section, sec_rsp)) in req.sections.iter().zip(rsp.iter()).enumerate() {
        // section 헤더
        out.push_str(&format!("[{} {}]{}", cipher_token, df_token, crlf));
        out.push_str(&format!("[PredictionResistance = {}]{}", pr_token, crlf));
        out.push_str(&format!(
            "[EntropyInputLen = {}]{}",
            section.entropy_input_len_bits, crlf
        ));
        out.push_str(&format!("[NonceLen = {}]{}", section.nonce_len_bits, crlf));
        out.push_str(&format!(
            "[PersonalizationStringLen = {}]{}",
            section.personalization_len_bits, crlf
        ));
        out.push_str(&format!(
            "[AdditionalInputLen = {}]{}",
            section.additional_input_len_bits, crlf
        ));
        out.push_str(&format!(
            "[ReturnedBitsLen = {}]{}",
            section.returned_bits_len, crlf
        ));
        out.push_str(crlf); // 헤더와 본문 구분 빈 줄

        for (i, (case, r)) in section.cases.iter().zip(sec_rsp.responses.iter()).enumerate() {
            out.push_str(&format!("COUNT = {}{}", case.count, crlf));
            out.push_str(&format!(
                "EntropyInput = {}{}",
                hex_encode_upper(&case.entropy_input),
                crlf
            ));
            // .req 가 명시적으로 Nonce 라인을 포함했을 때만 미러링.
            // AES no-DF: 빈 Nonce 라인 포함 → emit. ARIA no-DF: 라인 없음 → skip.
            if case.nonce_present {
                out.push_str(&format!("Nonce = {}{}", hex_encode_upper(&case.nonce), crlf));
            }
            out.push_str(&format!(
                "PersonalizationString = {}{}",
                hex_encode_upper(&case.personalization),
                crlf
            ));
            if req.prediction_resistance {
                out.push_str(&format!(
                    "EntropyInputPR = {}{}",
                    hex_encode_upper(&case.entropy_input_pr[0]),
                    crlf
                ));
                out.push_str(&format!(
                    "AdditionalInput = {}{}",
                    hex_encode_upper(&case.additional_input[0]),
                    crlf
                ));
                out.push_str(&format!(
                    "EntropyInputPR = {}{}",
                    hex_encode_upper(&case.entropy_input_pr[1]),
                    crlf
                ));
                out.push_str(&format!(
                    "AdditionalInput = {}{}",
                    hex_encode_upper(&case.additional_input[1]),
                    crlf
                ));
            } else {
                out.push_str(&format!(
                    "EntropyInputReseed = {}{}",
                    hex_encode_upper(case.entropy_input_reseed.as_deref().unwrap_or(&[])),
                    crlf
                ));
                out.push_str(&format!(
                    "AdditionalInputReseed = {}{}",
                    hex_encode_upper(case.additional_input_reseed.as_deref().unwrap_or(&[])),
                    crlf
                ));
                out.push_str(&format!(
                    "AdditionalInput = {}{}",
                    hex_encode_upper(&case.additional_input[0]),
                    crlf
                ));
                out.push_str(&format!(
                    "AdditionalInput = {}{}",
                    hex_encode_upper(&case.additional_input[1]),
                    crlf
                ));
            }
            out.push_str(&format!(
                "ReturnedBits = {}",
                hex_encode_upper(&r.returned_bits)
            ));
            // 마지막 case 가 아니면 CRLF + 빈 CRLF 로 case 구분.
            if i + 1 < section.cases.len() {
                out.push_str(crlf);
                out.push_str(crlf);
            }
        }
        // 마지막 section 이 아니면 CRLF + 빈 CRLF 로 section 구분 (다음 [<CIPHER> ...] 헤더 직전).
        if s_idx + 1 < req.sections.len() {
            out.push_str(crlf);
            out.push_str(crlf);
        }
    }
    out
}

// ============================================================================
// 테스트
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // KCAVP 요청 파일(`kcavp_requests/`)은 저장소에 포함되지 않는 로컬 전용 자료다.
    // `include_str!` 로 묶으면 파일이 없는 체크아웃에서 `cargo test --features kcavp --lib`
    // 전체가 컴파일 불가가 되므로 실행 시점에 읽는다. 파일이 없으면 해당 테스트만 SKIP.
    //
    // 제출 장비에서는 `KCAVP_REQUIRE_FIXTURES=1` 을 설정할 것 — 파일 부재 시 SKIP 대신
    // 패닉하여 "조용히 통과" 를 막는다.
    const FIXTURE_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/kcavp_requests");
    const FIXTURE_SUFFIX: &str = "_ctr_drbg_I_0";

    /// `kcavp_requests/<vendor>_ctr_drbg_I_0` — 벤더 이름은 도구가 붙이므로 접미사로 찾는다.
    fn locate_fixture_dir() -> Option<std::path::PathBuf> {
        let mut found: Vec<std::path::PathBuf> = std::fs::read_dir(FIXTURE_ROOT)
            .ok()?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .map_or(false, |n| n.ends_with(FIXTURE_SUFFIX))
            })
            .collect();
        found.sort();
        found.into_iter().next()
    }

    const REQ_USE_DF_NO_PR_AES256: &str = "CTR_DRBG_(use DF)(no PR)_AES-256_KAT.req";
    const SAM_USE_DF_NO_PR_AES256: &str = "CTR_DRBG_(use DF)(no PR)_AES-256_KAT.sam";
    const REQ_USE_DF_USE_PR_AES256: &str = "CTR_DRBG_(use DF)(use PR)_AES-256_KAT.req";
    const REQ_NO_DF_NO_PR_AES256: &str = "CTR_DRBG_(no DF)(no PR)_AES-256_KAT.req";
    const REQ_USE_DF_NO_PR_LEA256: &str = "CTR_DRBG_(use DF)(no PR)_LEA-256_KAT.req";

    fn fixtures_required() -> bool {
        std::env::var("KCAVP_REQUIRE_FIXTURES").map_or(false, |v| v == "1")
    }

    /// 요청 파일 1개를 읽는다. 없으면 `None` (필수 모드에서는 패닉).
    fn fixture(name: &str) -> Option<String> {
        let path = locate_fixture_dir()
            .unwrap_or_else(|| std::path::Path::new(FIXTURE_ROOT).join(format!("*{FIXTURE_SUFFIX}")))
            .join(name);
        match std::fs::read_to_string(&path) {
            Ok(s) => Some(s),
            Err(e) => {
                if fixtures_required() {
                    panic!("KCAVP_REQUIRE_FIXTURES=1 인데 {} 읽기 실패: {}", path.display(), e);
                }
                eprintln!("SKIP: kcavp_requests 없음 ({})", path.display());
                None
            }
        }
    }

    /// 요청 디렉터리 경로. 없으면 `None` (필수 모드에서는 패닉).
    fn fixture_dir() -> Option<std::path::PathBuf> {
        if let Some(dir) = locate_fixture_dir() {
            return Some(dir);
        }
        let dir = std::path::Path::new(FIXTURE_ROOT).join(format!("*{FIXTURE_SUFFIX}"));
        if fixtures_required() {
            panic!("KCAVP_REQUIRE_FIXTURES=1 인데 {} 디렉터리 없음", dir.display());
        }
        eprintln!("SKIP: kcavp_requests 없음 ({})", dir.display());
        None
    }

    fn total_cases(req: &DrbgReq) -> usize {
        req.sections.iter().map(|s| s.cases.len()).sum()
    }

    #[test]
    fn parse_aes256_use_df_no_pr_sample() {
        let Some(txt) = fixture(REQ_USE_DF_NO_PR_AES256) else { return; };
        let req = parse_drbg_req(&txt).expect("parse");
        assert_eq!(req.kind, BlockCipherKind::Aes256);
        assert!(req.use_df);
        assert!(!req.prediction_resistance);
        // 4 sub-section × 15 cases = 60.
        assert_eq!(req.sections.len(), 4);
        assert_eq!(total_cases(&req), 60);
        let s0 = &req.sections[0];
        assert_eq!(s0.entropy_input_len_bits, 256);
        assert_eq!(s0.nonce_len_bits, 128);
        assert_eq!(s0.returned_bits_len, 256);
        let c0 = &s0.cases[0];
        assert_eq!(c0.count, 0);
        assert_eq!(c0.entropy_input.len(), 32);
        assert_eq!(c0.entropy_input_reseed.as_ref().unwrap().len(), 32);
        assert_eq!(c0.additional_input.len(), 2);
        assert!(c0.entropy_input_pr.is_empty());
    }

    #[test]
    fn parse_aes256_use_df_use_pr_sample() {
        let Some(txt) = fixture(REQ_USE_DF_USE_PR_AES256) else { return; };
        let req = parse_drbg_req(&txt).expect("parse");
        assert_eq!(req.kind, BlockCipherKind::Aes256);
        assert!(req.use_df);
        assert!(req.prediction_resistance);
        let c0 = &req.sections[0].cases[0];
        assert_eq!(c0.entropy_input_pr.len(), 2);
        assert!(c0.entropy_input_reseed.is_none());
        assert_eq!(c0.additional_input.len(), 2);
    }

    #[test]
    fn parse_no_df_aes256_sample() {
        let Some(txt) = fixture(REQ_NO_DF_NO_PR_AES256) else { return; };
        let req = parse_drbg_req(&txt).expect("parse");
        assert_eq!(req.kind, BlockCipherKind::Aes256);
        assert!(!req.use_df);
        let s0 = &req.sections[0];
        // no DF: entropy = seedlen = keylen + blocklen = 256 + 128 = 384 bits.
        assert_eq!(s0.entropy_input_len_bits, 384);
        assert_eq!(s0.cases[0].entropy_input.len(), 48);
    }

    #[test]
    fn parse_lea256_sample() {
        let Some(txt) = fixture(REQ_USE_DF_NO_PR_LEA256) else { return; };
        let req = parse_drbg_req(&txt).expect("parse");
        assert_eq!(req.kind, BlockCipherKind::Lea256);
        assert!(req.use_df);
        assert!(total_cases(&req) > 0);
    }

    // ----- Task 10: 러너 + writer -----

    /// `.sam` 의 ReturnedBits 줄을 무시하고 (placeholder `?`), 우리 출력의
    /// ReturnedBits 줄도 무시하여 *구조* 만 비교한다. 실제 바이트 정합성은
    /// KCAVP 채점 도구로 검증 (`.sam` = format truth, not answer key).
    fn strip_returned_bits_lines(s: &str) -> Vec<&str> {
        s.lines()
            .filter(|l| !l.trim_start().starts_with("ReturnedBits"))
            .collect()
    }

    #[test]
    fn run_aes256_use_df_no_pr_count0_structure_matches_sam() {
        let Some(txt) = fixture(REQ_USE_DF_NO_PR_AES256) else { return; };
        let req = parse_drbg_req(&txt).expect("parse");
        let rsp = run_drbg_req(&req).expect("run");
        assert_eq!(rsp.len(), req.sections.len());
        for (sec, sr) in req.sections.iter().zip(rsp.iter()) {
            assert_eq!(sr.responses.len(), sec.cases.len());
            // 256 bits = 32 bytes.
            assert_eq!(sr.responses[0].returned_bits.len(), 32);
        }

        let written = write_drbg_rsp(&req, &rsp);
        let our_lines = strip_returned_bits_lines(&written);
        let Some(sam) = fixture(SAM_USE_DF_NO_PR_AES256) else { return; };
        let sam_lines = strip_returned_bits_lines(&sam);
        assert_eq!(our_lines.len(), sam_lines.len(), "라인 개수 불일치");
        for (i, (a, b)) in our_lines.iter().zip(sam_lines.iter()).enumerate() {
            assert_eq!(a, b, "line {} 불일치:\n  ours: {:?}\n  sam:  {:?}", i, a, b);
        }
    }

    #[test]
    fn run_aes256_use_df_use_pr_structure_matches_format() {
        let Some(txt) = fixture(REQ_USE_DF_USE_PR_AES256) else { return; };
        let req = parse_drbg_req(&txt).expect("parse");
        let rsp = run_drbg_req(&req).expect("run");
        let written = write_drbg_rsp(&req, &rsp);
        let returned_lines: Vec<_> = written
            .lines()
            .filter(|l| l.starts_with("ReturnedBits = "))
            .collect();
        assert_eq!(returned_lines.len(), total_cases(&req));
        for l in &returned_lines {
            let val = l.trim_start_matches("ReturnedBits = ");
            assert_eq!(val.len(), 64);
            assert!(val
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
        }
    }

    #[test]
    fn run_no_df_aes256_smoke() {
        let Some(txt) = fixture(REQ_NO_DF_NO_PR_AES256) else { return; };
        let req = parse_drbg_req(&txt).expect("parse");
        let rsp = run_drbg_req(&req).expect("run");
        assert_eq!(rsp.len(), req.sections.len());
        assert_eq!(rsp[0].responses[0].returned_bits.len(), 32);
    }

    #[test]
    fn run_lea256_smoke() {
        let Some(txt) = fixture(REQ_USE_DF_NO_PR_LEA256) else { return; };
        let req = parse_drbg_req(&txt).expect("parse");
        let rsp = run_drbg_req(&req).expect("run");
        assert_eq!(rsp.len(), req.sections.len());
    }

    // ----- Task 13 (2b) + 우선순위 6b/6c/6d: 카테고리 구조 카나리 -----
    //
    // 우선순위 2b: 24 카테고리 (AES + LEA × 4 mode × 3 keylen)
    // 우선순위 6b: 36 카테고리 (+ ARIA × 4 mode × 3 keylen)
    // 우선순위 6c: 40 카테고리 (+ SEED 4 mode × 1 keylen)
    // 우선순위 6d: **44 카테고리** (+ HIGHT 4 mode × 1 keylen) ← 5 백엔드 가족 완성

    /// 디렉터리에서 지원되는 .req 모두를 파싱·실행하고 writer 출력의 *구조* 가
    /// .sam 템플릿과 일치하는지 (ReturnedBits 줄 제외) 검증. 실제 ReturnedBits
    /// 바이트 정합성은 KCAVP 채점 도구가 별도로 수행.
    #[test]
    fn canary_44_categories_structure_matches_sam() {
        let Some(in_dir) = fixture_dir() else { return; };
        let mut produced = 0usize;
        let mut struct_mismatches: Vec<String> = Vec::new();

        for entry in std::fs::read_dir(&in_dir).expect("read_dir") {
            let p = entry.expect("entry").path();
            if p.extension().map_or(true, |e| e != "req") {
                continue;
            }
            let txt = std::fs::read_to_string(&p).expect("read req");
            // 미지원(ARIA/SEED/HIGHT 등)은 SKIP — Err 처리.
            let req = match parse_drbg_req(&txt) {
                Ok(r) => r,
                Err(_) => continue,
            };
            let rsp = match run_drbg_req(&req) {
                Ok(r) => r,
                Err(_) => continue, // 미지원 백엔드(ARIA/SEED/HIGHT) SKIP
            };
            let written = write_drbg_rsp(&req, &rsp);

            // 대응 .sam 로드.
            let sam_path = p.with_extension("sam");
            let sam = std::fs::read_to_string(&sam_path).expect("read sam");

            // ReturnedBits 줄을 제외한 구조 비교 (CRLF 정규화).
            let our_lines = strip_returned_bits_lines(&written);
            let sam_lines = strip_returned_bits_lines(&sam);
            let base = p.file_stem().unwrap().to_string_lossy().to_string();

            if our_lines.len() != sam_lines.len() {
                struct_mismatches
                    .push(format!("{}: line count {}/{}", base, our_lines.len(), sam_lines.len()));
                continue;
            }
            for (i, (a, b)) in our_lines.iter().zip(sam_lines.iter()).enumerate() {
                if a.trim_end_matches('\r') != b.trim_end_matches('\r') {
                    struct_mismatches.push(format!(
                        "{} line {}: ours={:?} sam={:?}",
                        base, i, a, b
                    ));
                    break;
                }
            }
            produced += 1;
        }

        assert!(
            struct_mismatches.is_empty(),
            "구조 불일치 {} 건:\n{}",
            struct_mismatches.len(),
            struct_mismatches.join("\n")
        );
        assert_eq!(produced, 44, "AES + LEA + ARIA + SEED + HIGHT 카테고리 44개를 파싱·실행해야 함, got {}", produced);
    }

    /// 모든 ReturnedBits = HEX 줄의 길이가 해당 section 의 ReturnedBitsLen 과 일치하는지
    /// 끝까지 추적. writer 출력의 내부 일관성 검사 (바이트 진실성과 무관).
    #[test]
    fn canary_all_rsp_returnedbits_lengths_match_section_header() {
        let Some(in_dir) = fixture_dir() else { return; };
        let mut checked = 0usize;

        for entry in std::fs::read_dir(&in_dir).expect("read_dir") {
            let p = entry.expect("entry").path();
            if p.extension().map_or(true, |e| e != "req") {
                continue;
            }
            let txt = std::fs::read_to_string(&p).expect("read req");
            let req = match parse_drbg_req(&txt) {
                Ok(r) => r,
                Err(_) => continue,
            };
            let rsp = match run_drbg_req(&req) {
                Ok(r) => r,
                Err(_) => continue, // 미지원 백엔드(ARIA/SEED/HIGHT) SKIP
            };
            let written = write_drbg_rsp(&req, &rsp);

            // 라인 순회: section 경계는 [<CIPHER> ...] 라인 마주칠 때마다 다음
            // ReturnedBitsLen 헤더 값을 채택.
            let mut current_len_bits: Option<usize> = None;
            let mut returned_bits_seen = 0usize;
            for raw in written.lines() {
                let line = raw.trim_end_matches('\r');
                if let Some(rest) = line.strip_prefix("[ReturnedBitsLen = ") {
                    if let Some(num) = rest.strip_suffix(']') {
                        current_len_bits = Some(num.parse().expect("ReturnedBitsLen 숫자"));
                    }
                } else if let Some(hex) = line.strip_prefix("ReturnedBits = ") {
                    let bits = current_len_bits.expect("ReturnedBitsLen 미수신");
                    assert_eq!(
                        hex.len() * 4,
                        bits,
                        "{}: hex len {} bits {} 불일치",
                        p.display(),
                        hex.len(),
                        bits
                    );
                    returned_bits_seen += 1;
                }
            }
            assert!(returned_bits_seen > 0, "{} ReturnedBits 0개", p.display());
            checked += 1;
        }

        assert!(checked >= 24, "≥24 카테고리 검증 기대, got {}", checked);
    }

    #[test]
    fn run_is_deterministic() {
        // 같은 .req 두 번 실행 → 바이트 동일 (DRBG 결정성 확인).
        let Some(txt) = fixture(REQ_USE_DF_NO_PR_AES256) else { return; };
        let req = parse_drbg_req(&txt).expect("parse");
        let r1 = run_drbg_req(&req).expect("run1");
        let r2 = run_drbg_req(&req).expect("run2");
        assert_eq!(r1.len(), r2.len());
        for (sa, sb) in r1.iter().zip(r2.iter()) {
            assert_eq!(sa.responses.len(), sb.responses.len());
            for (a, b) in sa.responses.iter().zip(sb.responses.iter()) {
                assert_eq!(a.count, b.count);
                assert_eq!(a.returned_bits, b.returned_bits);
            }
        }
    }

    // ----- KT-01: 헤더 선언 길이 ↔ 데이터 길이 대조 -----

    /// 인라인 AES-128 use DF / no PR 요청 (COUNT 0 한 건).
    /// `entropy_line` 이 빈 문자열이면 EntropyInput 줄 자체를 생략한다.
    fn inline_aes128_df(returned_bits_len: &str, entropy_line: &str, reseed_hex: &str) -> String {
        format!(
            "[AES-128 use DF]\r\n[PredictionResistance = False]\r\n[EntropyInputLen = 128]\r\n\
             [NonceLen = 64]\r\n[PersonalizationStringLen = 0]\r\n[AdditionalInputLen = 0]\r\n\
             [ReturnedBitsLen = {}]\r\n\r\nCOUNT = 0\r\n{}Nonce = 0011223344556677\r\n\
             PersonalizationString = \r\nEntropyInputReseed = {}\r\n\
             AdditionalInputReseed = \r\nAdditionalInput = \r\nAdditionalInput = \r\n",
            returned_bits_len, entropy_line, reseed_hex
        )
    }

    const INLINE_ENTROPY: &str = "EntropyInput = 000102030405060708090A0B0C0D0E0F\r\n";
    const INLINE_RESEED: &str = "101112131415161718191A1B1C1D1E1F";

    fn run_inline(text: &str) -> Result<Vec<DrbgSectionRsp>, String> {
        let req = parse_drbg_req(text).expect("parse");
        run_drbg_req(&req)
    }

    /// 정상 입력의 출력은 검증 추가 전후로 바이트 동일해야 한다 (핀).
    #[test]
    fn run_inline_aes128_df_pins_returned_bits() {
        let text = inline_aes128_df("128", INLINE_ENTROPY, INLINE_RESEED);
        let req = parse_drbg_req(&text).expect("parse");
        let rsp = run_drbg_req(&req).expect("run");
        assert_eq!(
            hex_encode_upper(&rsp[0].responses[0].returned_bits),
            "125F1DCF32882336EFF6B18140708D86"
        );
        let written = write_drbg_rsp(&req, &rsp);
        assert!(written.ends_with("ReturnedBits = 125F1DCF32882336EFF6B18140708D86"));
    }

    #[test]
    fn run_rejects_missing_entropy_input() {
        let text = inline_aes128_df("128", "", INLINE_RESEED);
        let err = run_inline(&text).expect_err("EntropyInput 줄 없음은 Err 여야 함");
        assert!(err.contains("COUNT 0") && err.contains("EntropyInput"), "{}", err);
    }

    #[test]
    fn run_rejects_short_entropy_input_reseed() {
        let text = inline_aes128_df("128", INLINE_ENTROPY, "1011");
        let err = run_inline(&text).expect_err("짧은 EntropyInputReseed 는 Err 여야 함");
        assert!(err.contains("EntropyInputReseed"), "{}", err);
    }

    #[test]
    fn run_rejects_short_entropy_input_pr() {
        let text = "[AES-128 use DF]\r\n[PredictionResistance = True]\r\n[EntropyInputLen = 128]\r\n\
                    [NonceLen = 64]\r\n[PersonalizationStringLen = 0]\r\n[AdditionalInputLen = 0]\r\n\
                    [ReturnedBitsLen = 128]\r\n\r\nCOUNT = 0\r\n\
                    EntropyInput = 000102030405060708090A0B0C0D0E0F\r\nNonce = 0011223344556677\r\n\
                    PersonalizationString = \r\n\
                    EntropyInputPR = 101112131415161718191A1B1C1D1E1F\r\nAdditionalInput = \r\n\
                    EntropyInputPR = \r\nAdditionalInput = \r\n";
        let err = run_inline(text).expect_err("빈 EntropyInputPR 는 Err 여야 함");
        assert!(err.contains("EntropyInputPR"), "{}", err);
    }

    #[test]
    fn run_rejects_returned_bits_len_not_byte_multiple() {
        let text = inline_aes128_df("67", INLINE_ENTROPY, INLINE_RESEED);
        let err = run_inline(&text).expect_err("67 bit 는 Err 여야 함");
        assert!(err.contains("ReturnedBitsLen"), "{}", err);
    }

    /// 65537 바이트 요청 — 수정 전에도 generate 가 Err 를 내지만 (버퍼 할당 후),
    /// 수정 후에는 할당 전에 `ReturnedBitsLen` 오류로 거부되어야 한다.
    #[test]
    fn run_rejects_oversized_returned_bits_len() {
        let text = inline_aes128_df("524296", INLINE_ENTROPY, INLINE_RESEED);
        let err = run_inline(&text).expect_err("상한 초과는 Err 여야 함");
        assert!(err.contains("ReturnedBitsLen"), "{}", err);
    }

    /// 뒤 케이스가 잘못됐으면 앞 케이스도 계산하지 않고 section 전체를 거부한다.
    #[test]
    fn run_validates_all_cases_before_generating() {
        let mut text = inline_aes128_df("128", INLINE_ENTROPY, INLINE_RESEED);
        text.push_str(
            "\r\nCOUNT = 1\r\nNonce = 0011223344556677\r\nPersonalizationString = \r\n\
             EntropyInputReseed = 101112131415161718191A1B1C1D1E1F\r\n\
             AdditionalInputReseed = \r\nAdditionalInput = \r\nAdditionalInput = \r\n",
        );
        let err = run_inline(&text).expect_err("COUNT 1 의 EntropyInput 누락");
        assert!(err.contains("COUNT 1") && err.contains("EntropyInput"), "{}", err);
    }
}
