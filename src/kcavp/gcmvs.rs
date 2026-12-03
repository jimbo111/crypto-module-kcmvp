//! GCMVS (`GCM_AES-{128|192|256}_{AE|AD}.req` → `.rsp`) 러너 모듈.
//!
//! GCMVS 는 AESVS 와 다음이 다르다:
//! - 파일명: `GCM_AES-{KEY}_{AE|AD}.req` (AESVS 는 `AES-{KEY}_({MODE})_(KAT|MMT|MCT)`).
//! - 블록 헤더: `[KeyLen] [IVLen] [PTLen] [AADLen] [TagLen]` 5줄. 한 파일 안에서 여러 번 등장 (파라미터 조합당 1 블록).
//! - 방향: **AE** (encrypt, 입력 Key/IV/PT/Adata → 출력 C/T) / **AD** (decrypt, 입력 Key/IV/Adata/C/T → 출력 PT or `Invalid`).
//! - 케이스 변형: AD 파일은 `[IVlen=...]` (소문자 l), AE 파일은 `[IVLen=...]`. 파서는 case-insensitive.
//!
//! 내부적으로 `crate::core::aes::AesKey{128,192,256}::gcm_{encrypt,decrypt}_with_tag_len`을 호출.

use crate::core::aes::{AesKey128, AesKey192, AesKey256};

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum GcmDirection {
    Ae,
    Ad,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum GcmKeyLen {
    Aes128,
    Aes192,
    Aes256,
}

impl GcmKeyLen {
    pub fn bits(self) -> usize {
        match self {
            GcmKeyLen::Aes128 => 128,
            GcmKeyLen::Aes192 => 192,
            GcmKeyLen::Aes256 => 256,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GcmFileSpec {
    pub key_len: GcmKeyLen,
    pub direction: GcmDirection,
}

/// `GCM_AES-{128|192|256}_{AE|AD}.req` 파일명 파싱.
pub fn parse_filename_gcmvs(name: &str) -> Result<GcmFileSpec, String> {
    let stem = name.rsplit_once('.').map(|(s, _)| s).unwrap_or(name);
    let rest = stem
        .strip_prefix("GCM_AES-")
        .ok_or_else(|| format!("GCMVS 파일명: 'GCM_AES-' 접두 없음: {}", name))?;
    let (key_str, dir_str) = rest
        .split_once('_')
        .ok_or_else(|| format!("GCMVS 파일명: '_' 구분자 없음: {}", name))?;
    let key_len = match key_str {
        "128" => GcmKeyLen::Aes128,
        "192" => GcmKeyLen::Aes192,
        "256" => GcmKeyLen::Aes256,
        other => return Err(format!("GCMVS 파일명: 알 수 없는 키 길이 '{}'", other)),
    };
    let direction = match dir_str {
        "AE" => GcmDirection::Ae,
        "AD" => GcmDirection::Ad,
        other => return Err(format!("GCMVS 파일명: 알 수 없는 방향 '{}'", other)),
    };
    Ok(GcmFileSpec { key_len, direction })
}

/// COUNT 1건. 현재 블록 헤더의 파라미터를 함께 보관 (기록 단위로 독립).
#[derive(Debug, Clone)]
pub struct GcmRecord {
    pub count: usize,
    pub key_bits: usize,
    pub iv_bits: usize,
    pub pt_bits: usize,
    pub aad_bits: usize,
    pub tag_bits: usize,
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
    pub aad: Vec<u8>,
    /// AE 방향에서 요청 PT.
    pub pt: Option<Vec<u8>>,
    /// AD 방향에서 주어진 암호문.
    pub ct: Option<Vec<u8>>,
    /// AD 방향에서 주어진 태그.
    pub tag: Option<Vec<u8>>,
}

/// 처리 결과 — AE 는 (CT, T), AD 는 AEAD 태그 검증 결과.
/// - `DecryptedValid(pt)` : 태그 유효 → PT hex 출력
/// - `DecryptedInvalid`   : 태그 무효 → `PT = ` 접두 없이 단독 `Invalid` 한 줄 출력
///   (KCAVP `.sam` 템플릿은 `PT = ? or Invalid` 로 표기 — writer 주석의 시도 이력 참고)
#[derive(Debug, Clone)]
pub enum GcmOutput {
    Encrypted { ct: Vec<u8>, tag: Vec<u8> },
    DecryptedValid(Vec<u8>),
    DecryptedInvalid,
}

fn hex_decode(s: &str, field: &str, line_no: usize) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(Vec::new());
    }
    // 비ASCII 거부 — 멀티바이트 char 가 있으면 아래 &s[i..i+2] 가 char 경계를 벗어나 패닉.
    // 손상된 .req 한 줄이 KCAVP 일괄 실행 전체를 abort 시키지 않도록 Err 로 처리.
    if !s.is_ascii() {
        return Err(format!("GCMVS 파서 line {}: {} 비ASCII 문자 포함", line_no, field));
    }
    if !s.len().is_multiple_of(2) {
        return Err(format!("GCMVS 파서 line {}: {} hex 홀수 길이 '{}'", line_no, field, s));
    }
    // nibble 표 방식 — `u8::from_str_radix` 는 선행 `+` 를 허용해 "+A" 를 0x0A 로 읽는다.
    // 다른 KCAVP 디코더(parser/shavs/drbg/dh/ecdh)와 동일하게 [0-9a-fA-F] 만 허용.
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        match (hex_nibble(bytes[i]), hex_nibble(bytes[i + 1])) {
            (Some(hi), Some(lo)) => out.push((hi << 4) | lo),
            // 위에서 ASCII 임을 확인했으므로 &s[i..i+2] 는 char 경계 안.
            _ => {
                return Err(format!(
                    "GCMVS 파서 line {}: {} hex 파싱 실패 '{}'",
                    line_no, field, &s[i..i + 2]
                ))
            }
        }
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

/// 헤더 선언 길이(bit)와 실제 데이터 길이를 대조한다. 불일치 시 COUNT 포함 Err.
fn check_len(count: usize, field: &str, data_len: usize, header: &str, bits: usize) -> Result<(), String> {
    // `data_len * 8` 은 실제 할당된 버퍼 길이라 overflow 불가.
    if data_len * 8 != bits {
        return Err(format!(
            "COUNT {}: {} 길이 {} bit (헤더 {} = {})",
            count, field, data_len * 8, header, bits
        ));
    }
    Ok(())
}

/// 한 레코드의 Key/IV/Adata/PT(AE)/C·T(AD) 길이를 블록 헤더와 대조.
///
/// 헤더는 그대로 `.rsp` 에 미러링되므로, 잘린 줄이나 빠진 줄을 조용히 계산하면
/// "헤더는 128 bit 인데 답은 다른 길이" 인 응답이 OK 로 보고된다.
/// 길이 0 필드는 줄이 없어도 (None) 빈 값으로 취급한다.
fn check_record_lengths(rec: &GcmRecord, direction: GcmDirection) -> Result<(), String> {
    let n = rec.count;
    check_len(n, "Key", rec.key.len(), "KeyLen", rec.key_bits)?;
    check_len(n, "IV", rec.iv.len(), "IVLen", rec.iv_bits)?;
    check_len(n, "Adata", rec.aad.len(), "AADLen", rec.aad_bits)?;
    match direction {
        GcmDirection::Ae => {
            let pt_len = rec.pt.as_ref().map_or(0, |v| v.len());
            if rec.pt.is_none() && rec.pt_bits > 0 {
                return Err(format!("COUNT {}: PT 누락 (헤더 PTLen = {})", n, rec.pt_bits));
            }
            check_len(n, "PT", pt_len, "PTLen", rec.pt_bits)?;
        }
        GcmDirection::Ad => {
            let ct_len = rec.ct.as_ref().map_or(0, |v| v.len());
            if rec.ct.is_none() && rec.pt_bits > 0 {
                return Err(format!("COUNT {}: C 누락 (헤더 PTLen = {})", n, rec.pt_bits));
            }
            check_len(n, "C", ct_len, "PTLen", rec.pt_bits)?;
            let tag = rec.tag.as_deref().ok_or_else(|| format!("COUNT {}: T 누락", n))?;
            check_len(n, "T", tag.len(), "TagLen", rec.tag_bits)?;
        }
    }
    Ok(())
}

/// `.req` 파서. 여러 파라미터 블록을 순차 처리 — 각 COUNT 는 직전 블록 헤더를 상속.
pub fn parse_records_gcmvs(text: &str, direction: GcmDirection) -> Result<Vec<GcmRecord>, String> {
    // 현재 블록 헤더 상태. 첫 COUNT 전에 5개 헤더가 모두 설정돼야 함.
    let mut cur_key_bits: Option<usize> = None;
    let mut cur_iv_bits: Option<usize> = None;
    let mut cur_pt_bits: Option<usize> = None;
    let mut cur_aad_bits: Option<usize> = None;
    let mut cur_tag_bits: Option<usize> = None;

    // 현재 COUNT 누적 필드
    let mut cur_count: Option<usize> = None;
    let mut cur_key: Option<Vec<u8>> = None;
    let mut cur_iv: Option<Vec<u8>> = None;
    let mut cur_pt: Option<Vec<u8>> = None;
    let mut cur_aad: Option<Vec<u8>> = None;
    let mut cur_ct: Option<Vec<u8>> = None;
    let mut cur_tag: Option<Vec<u8>> = None;

    let mut out: Vec<GcmRecord> = Vec::new();

    let flush = |out: &mut Vec<GcmRecord>,
                 cur_count: &mut Option<usize>,
                 cur_key: &mut Option<Vec<u8>>,
                 cur_iv: &mut Option<Vec<u8>>,
                 cur_pt: &mut Option<Vec<u8>>,
                 cur_aad: &mut Option<Vec<u8>>,
                 cur_ct: &mut Option<Vec<u8>>,
                 cur_tag: &mut Option<Vec<u8>>,
                 key_bits: usize,
                 iv_bits: usize,
                 pt_bits: usize,
                 aad_bits: usize,
                 tag_bits: usize|
     -> Result<(), String> {
        if let Some(n) = cur_count.take() {
            let key = cur_key.take().ok_or_else(|| format!("COUNT {}: Key 누락", n))?;
            let iv = cur_iv.take().ok_or_else(|| format!("COUNT {}: IV 누락", n))?;
            let aad = cur_aad.take().unwrap_or_default();
            let pt = cur_pt.take();
            let ct = cur_ct.take();
            let tag = cur_tag.take();
            out.push(GcmRecord {
                count: n,
                key_bits, iv_bits, pt_bits, aad_bits, tag_bits,
                key, iv, aad, pt, ct, tag,
            });
        }
        Ok(())
    };

    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // 블록 헤더 `[Name = value]`
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            // 헤더 변경 전에 진행 중이던 COUNT 가 있으면 flush
            if cur_count.is_some() {
                let k = cur_key_bits.unwrap_or(0);
                let i = cur_iv_bits.unwrap_or(0);
                let p = cur_pt_bits.unwrap_or(0);
                let a = cur_aad_bits.unwrap_or(0);
                let t = cur_tag_bits.unwrap_or(0);
                flush(&mut out, &mut cur_count, &mut cur_key, &mut cur_iv, &mut cur_pt,
                      &mut cur_aad, &mut cur_ct, &mut cur_tag, k, i, p, a, t)?;
            }
            let (name, value) = inner
                .split_once('=')
                .ok_or_else(|| format!("GCMVS 파서 line {}: 헤더에 '=' 없음 '{}'", line_no, line))?;
            let name = name.trim();
            let value_num: usize = value.trim().parse().map_err(|_| {
                format!("GCMVS 파서 line {}: 헤더 숫자 파싱 실패 '{}'", line_no, value)
            })?;
            // 이름 case-insensitive 비교 (AD 파일은 IVlen 소문자)
            let lname = name.to_ascii_lowercase();
            match lname.as_str() {
                "keylen" => cur_key_bits = Some(value_num),
                "ivlen" => cur_iv_bits = Some(value_num),
                "ptlen" => cur_pt_bits = Some(value_num),
                "aadlen" => cur_aad_bits = Some(value_num),
                "taglen" => cur_tag_bits = Some(value_num),
                other => return Err(format!("GCMVS 파서 line {}: 알 수 없는 헤더 '{}'", line_no, other)),
            }
            continue;
        }
        // `Name = value` 필드
        let (name, value) = line
            .split_once('=')
            .ok_or_else(|| format!("GCMVS 파서 line {}: '=' 구분자 없음 '{}'", line_no, line))?;
        let name = name.trim();
        let value = value.trim();
        match name {
            "COUNT" => {
                // 이전 COUNT flush
                let k = cur_key_bits.ok_or_else(|| format!("COUNT 이전 KeyLen 미설정 (line {})", line_no))?;
                let i = cur_iv_bits.ok_or_else(|| format!("COUNT 이전 IVLen 미설정 (line {})", line_no))?;
                let p = cur_pt_bits.ok_or_else(|| format!("COUNT 이전 PTLen 미설정 (line {})", line_no))?;
                let a = cur_aad_bits.ok_or_else(|| format!("COUNT 이전 AADLen 미설정 (line {})", line_no))?;
                let t = cur_tag_bits.ok_or_else(|| format!("COUNT 이전 TagLen 미설정 (line {})", line_no))?;
                if cur_count.is_some() {
                    flush(&mut out, &mut cur_count, &mut cur_key, &mut cur_iv, &mut cur_pt,
                          &mut cur_aad, &mut cur_ct, &mut cur_tag, k, i, p, a, t)?;
                }
                cur_count = Some(
                    value.parse().map_err(|_| format!("GCMVS 파서 line {}: COUNT 숫자 파싱 실패", line_no))?,
                );
            }
            "Key" => cur_key = Some(hex_decode(value, "Key", line_no)?),
            "IV" => cur_iv = Some(hex_decode(value, "IV", line_no)?),
            "PT" => {
                // AE 입력, AD 출력 자리표시자(무시)
                if direction == GcmDirection::Ae {
                    cur_pt = Some(hex_decode(value, "PT", line_no)?);
                }
            }
            "Adata" | "AAD" => cur_aad = Some(hex_decode(value, "Adata", line_no)?),
            "C" => {
                if direction == GcmDirection::Ad {
                    cur_ct = Some(hex_decode(value, "C", line_no)?);
                }
            }
            "T" => {
                if direction == GcmDirection::Ad {
                    cur_tag = Some(hex_decode(value, "T", line_no)?);
                }
            }
            other => {
                return Err(format!("GCMVS 파서 line {}: 알 수 없는 필드 '{}'", line_no, other));
            }
        }
    }

    // 파일 끝: 마지막 COUNT flush
    if cur_count.is_some() {
        let k = cur_key_bits.unwrap_or(0);
        let i = cur_iv_bits.unwrap_or(0);
        let p = cur_pt_bits.unwrap_or(0);
        let a = cur_aad_bits.unwrap_or(0);
        let t = cur_tag_bits.unwrap_or(0);
        flush(&mut out, &mut cur_count, &mut cur_key, &mut cur_iv, &mut cur_pt,
              &mut cur_aad, &mut cur_ct, &mut cur_tag, k, i, p, a, t)?;
    }

    Ok(out)
}

/// 키 길이 바이트 수 검증 + AesKey 생성 후 `gcm_encrypt_with_tag_len` 호출.
fn encrypt_dispatch(rec: &GcmRecord, spec: GcmFileSpec) -> Result<(Vec<u8>, Vec<u8>), String> {
    let pt = rec.pt.as_deref().unwrap_or(&[]);
    let expected_key_len = spec.key_len.bits() / 8;
    if rec.key.len() != expected_key_len {
        return Err(format!(
            "COUNT {}: Key 길이 {}바이트, 기대 {}바이트",
            rec.count, rec.key.len(), expected_key_len
        ));
    }
    match spec.key_len {
        GcmKeyLen::Aes128 => {
            let mut k = [0u8; 16]; k.copy_from_slice(&rec.key);
            let aes = AesKey128::new(&k);
            aes.gcm_encrypt_with_tag_len(pt, &rec.aad, &rec.iv, rec.tag_bits)
                .map_err(|e| format!("COUNT {}: {}", rec.count, e))
        }
        GcmKeyLen::Aes192 => {
            let mut k = [0u8; 24]; k.copy_from_slice(&rec.key);
            let aes = AesKey192::new(&k);
            aes.gcm_encrypt_with_tag_len(pt, &rec.aad, &rec.iv, rec.tag_bits)
                .map_err(|e| format!("COUNT {}: {}", rec.count, e))
        }
        GcmKeyLen::Aes256 => {
            let mut k = [0u8; 32]; k.copy_from_slice(&rec.key);
            let aes = AesKey256::new(&k);
            aes.gcm_encrypt_with_tag_len(pt, &rec.aad, &rec.iv, rec.tag_bits)
                .map_err(|e| format!("COUNT {}: {}", rec.count, e))
        }
    }
}

/// AEAD 복호 — 태그 검증 포함. 반환값:
/// - `Ok(Some(pt))` : 태그 유효, pt 가 복호 결과 (빈 바이트 가능)
/// - `Ok(None)`     : 태그 무효 → 단독 `Invalid` 줄로 직렬화됨 (`PT = ` 접두 없음)
/// - `Err`          : 파라미터/키 길이 등 구조적 오류 (실제 crypto 결과와 무관)
///
/// KCAVP `.sam` 템플릿이 각 AD COUNT 에 `PT = ? or Invalid` 를 명시 — 즉 채점기는
/// 표준 AEAD 의미론을 요구. 과거 4차 제출에서 GCTR-only 로 내보냈다가 태그가 변조된
/// 벡터군 전량 실패 → `Invalid` 토큰 필요성 재확인.
fn decrypt_dispatch(rec: &GcmRecord, spec: GcmFileSpec) -> Result<Option<Vec<u8>>, String> {
    let ct = rec.ct.as_deref().unwrap_or(&[]);
    let tag = rec.tag.as_deref().ok_or_else(|| format!("COUNT {}: T 누락", rec.count))?;
    let expected_key_len = spec.key_len.bits() / 8;
    if rec.key.len() != expected_key_len {
        return Err(format!(
            "COUNT {}: Key 길이 {}바이트, 기대 {}바이트",
            rec.count, rec.key.len(), expected_key_len
        ));
    }
    let result = match spec.key_len {
        GcmKeyLen::Aes128 => {
            let mut k = [0u8; 16]; k.copy_from_slice(&rec.key);
            let aes = AesKey128::new(&k);
            aes.gcm_decrypt_with_tag_len(ct, &rec.aad, &rec.iv, tag)
        }
        GcmKeyLen::Aes192 => {
            let mut k = [0u8; 24]; k.copy_from_slice(&rec.key);
            let aes = AesKey192::new(&k);
            aes.gcm_decrypt_with_tag_len(ct, &rec.aad, &rec.iv, tag)
        }
        GcmKeyLen::Aes256 => {
            let mut k = [0u8; 32]; k.copy_from_slice(&rec.key);
            let aes = AesKey256::new(&k);
            aes.gcm_decrypt_with_tag_len(ct, &rec.aad, &rec.iv, tag)
        }
    };
    // gcm_decrypt_with_tag_len 의 내부 오류 종류:
    //   "AES-GCM: 인증 태그 불일치"       → 태그 무효 (Invalid 출력)
    //   그 외 ("태그 길이 오버플로우", IV 0바이트 등) → 구조적 오류 → 상위로 에러 전파
    // 구조적 오류를 Invalid 로 묻어버리면 디버깅이 어려워지므로 명시 매칭.
    match result {
        Ok(pt) => Ok(Some(pt)),
        Err(msg) if msg.contains("인증 태그 불일치") => Ok(None),
        Err(msg) => Err(format!("COUNT {}: {}", rec.count, msg)),
    }
}

pub fn process_record_gcmvs(rec: &GcmRecord, spec: GcmFileSpec) -> Result<GcmOutput, String> {
    check_record_lengths(rec, spec.direction)?;
    match spec.direction {
        GcmDirection::Ae => {
            let (ct, tag) = encrypt_dispatch(rec, spec)?;
            Ok(GcmOutput::Encrypted { ct, tag })
        }
        GcmDirection::Ad => match decrypt_dispatch(rec, spec)? {
            Some(pt) => Ok(GcmOutput::DecryptedValid(pt)),
            None => Ok(GcmOutput::DecryptedInvalid),
        },
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02X}", b));
    }
    s
}

/// `.rsp` 직렬화. 입력 파일의 블록 헤더 구조를 **그대로 미러링**.
/// AD 파일의 `[IVlen = ...]` 소문자 l 도 보존 (받은 파일 스타일 유지).
///
/// **줄 바꿈**: CRLF (`\r\n`) — KCAVP `.req`/`.sam` 컨벤션과 일치. LF 는 채점 도구가 거부.
/// **EOF**: 마지막 값 라인 뒤 trailing terminator 없음 (`.sam` 템플릿 규칙).
pub fn write_records_gcmvs(
    records: &[(GcmRecord, GcmOutput)],
    direction: GcmDirection,
) -> String {
    // 라인 단위로 누적 후 "\r\n" 으로 join. 마지막 라인 뒤에는 terminator 없음.
    let mut lines: Vec<String> = Vec::new();
    let iv_header = match direction {
        GcmDirection::Ae => "IVLen",
        GcmDirection::Ad => "IVlen",
    };
    let mut last: Option<(usize, usize, usize, usize, usize)> = None;

    for (rec, output) in records {
        let cur = (rec.key_bits, rec.iv_bits, rec.pt_bits, rec.aad_bits, rec.tag_bits);
        if last.map(|l| l != cur).unwrap_or(true) {
            if last.is_some() {
                lines.push(String::new()); // 블록 사이 빈 줄
            }
            lines.push(format!("[KeyLen = {}]", rec.key_bits));
            lines.push(format!("[{} = {}]", iv_header, rec.iv_bits));
            lines.push(format!("[PTLen = {}]", rec.pt_bits));
            lines.push(format!("[AADLen = {}]", rec.aad_bits));
            lines.push(format!("[TagLen = {}]", rec.tag_bits));
            lines.push(String::new()); // 블록 헤더와 첫 COUNT 사이 빈 줄
            last = Some(cur);
        } else {
            lines.push(String::new()); // 같은 블록 내 record 사이 빈 줄
        }
        lines.push(format!("COUNT = {}", rec.count));
        lines.push(format!("Key = {}", hex_upper(&rec.key)));
        lines.push(format!("IV = {}", hex_upper(&rec.iv)));
        match (direction, output) {
            (GcmDirection::Ae, GcmOutput::Encrypted { ct, tag }) => {
                let pt = rec.pt.as_deref().unwrap_or(&[]);
                lines.push(format!("PT = {}", hex_upper(pt)));
                lines.push(format!("Adata = {}", hex_upper(&rec.aad)));
                lines.push(format!("C = {}", hex_upper(ct)));
                lines.push(format!("T = {}", hex_upper(tag)));
            }
            (GcmDirection::Ad, GcmOutput::DecryptedValid(pt)) => {
                lines.push(format!("Adata = {}", hex_upper(&rec.aad)));
                lines.push(format!("C = {}", hex_upper(rec.ct.as_deref().unwrap_or(&[]))));
                lines.push(format!("T = {}", hex_upper(rec.tag.as_deref().unwrap_or(&[]))));
                lines.push(format!("PT = {}", hex_upper(pt)));
            }
            (GcmDirection::Ad, GcmOutput::DecryptedInvalid) => {
                lines.push(format!("Adata = {}", hex_upper(&rec.aad)));
                lines.push(format!("C = {}", hex_upper(rec.ct.as_deref().unwrap_or(&[]))));
                lines.push(format!("T = {}", hex_upper(rec.tag.as_deref().unwrap_or(&[]))));
                // 7차 시도: standalone `Invalid` (no `PT = ` prefix) — NIST CAVS 스타일.
                // 지금까지 실패한 변종:
                // 3차 `PT = FAIL`, 4차 empty `PT = `, 5차 `PT = Invalid`, 6차 `PT = ? or Invalid`.
                lines.push(String::from("Invalid"));
            }
            _ => {
                lines.push(String::from("ERROR = direction/output mismatch"));
            }
        }
    }
    lines.join("\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_decode_rejects_non_ascii_without_panic() {
        // 비ASCII UTF-8 (멀티바이트) hex 필드 → &str 슬라이스가 char 경계 밖이라 패닉했음.
        // 정상 처리 = Err 반환 (KCAVP 일괄 실행이 손상 .req 한 줄에 abort 되면 안 됨).
        // '€' = U+20AC = 3 bytes (0xE2 0x82 0xAC). "A€" → len 4 (짝수, 길이 검사 통과)
        // → s[0..2] 가 '€' 중간(byte 2, char 경계 아님)을 잘라 패닉.
        let input = "A\u{20AC}";
        let r = hex_decode(input, "PT", 1);
        assert!(r.is_err(), "비ASCII hex 는 패닉 없이 Err 이어야");
    }

    // ----- KT-02: hex 디코더 엄격화 + 헤더 길이 ↔ 데이터 길이 대조 -----

    #[test]
    fn hex_decode_rejects_plus_sign() {
        // `u8::from_str_radix("+A", 16)` 은 Ok(10) — 부호 문자가 hex 로 통과하면 안 된다.
        assert!(hex_decode("+A", "Key", 1).is_err());
        assert!(hex_decode("-1", "Key", 1).is_err());
        // 정상 입력은 그대로 (대소문자 모두).
        assert_eq!(hex_decode("0aFf", "Key", 1).unwrap(), vec![0x0A, 0xFF]);
        assert_eq!(hex_decode("  ", "Key", 1).unwrap(), Vec::<u8>::new());
    }

    const AE_SPEC: GcmFileSpec =
        GcmFileSpec { key_len: GcmKeyLen::Aes128, direction: GcmDirection::Ae };
    const AD_SPEC: GcmFileSpec =
        GcmFileSpec { key_len: GcmKeyLen::Aes128, direction: GcmDirection::Ad };

    /// PTLen 128 / AADLen 0 / TagLen 128 의 정상 AE 레코드.
    fn ae_record_128() -> GcmRecord {
        GcmRecord {
            count: 7,
            key_bits: 128, iv_bits: 96, pt_bits: 128, aad_bits: 0, tag_bits: 128,
            key: vec![0x11u8; 16], iv: vec![0x22u8; 12],
            aad: Vec::new(),
            pt: Some(vec![0x33u8; 16]),
            ct: None, tag: None,
        }
    }

    /// 위 레코드를 암호화해 만든 정상 AD 레코드.
    fn ad_record_128() -> GcmRecord {
        let ae = ae_record_128();
        let (ct, tag) = match process_record_gcmvs(&ae, AE_SPEC).unwrap() {
            GcmOutput::Encrypted { ct, tag } => (ct, tag),
            other => panic!("{:?}", other),
        };
        GcmRecord { pt: None, ct: Some(ct), tag: Some(tag), ..ae }
    }

    #[test]
    fn ae_missing_pt_with_nonzero_ptlen_is_error() {
        let mut rec = ae_record_128();
        rec.pt = None;
        let err = process_record_gcmvs(&rec, AE_SPEC).expect_err("PT 누락은 Err");
        assert!(err.contains("COUNT 7") && err.contains("PT"), "{}", err);
        // 길이가 다른 PT 도 거부.
        let mut rec = ae_record_128();
        rec.pt = Some(vec![0x33u8; 15]);
        assert!(process_record_gcmvs(&rec, AE_SPEC).is_err());
    }

    #[test]
    fn ad_tag_shorter_than_taglen_is_error() {
        let mut rec = ad_record_128();
        rec.tag.as_mut().unwrap().truncate(12);
        let err = process_record_gcmvs(&rec, AD_SPEC).expect_err("짧은 T 는 Err");
        assert!(err.contains("COUNT 7") && err.contains("T "), "{}", err);
    }

    #[test]
    fn ad_missing_c_with_nonzero_ptlen_is_error() {
        let mut rec = ad_record_128();
        rec.ct = None;
        let err = process_record_gcmvs(&rec, AD_SPEC).expect_err("C 누락은 Err");
        assert!(err.contains("COUNT 7") && err.contains("C "), "{}", err);
    }

    #[test]
    fn iv_length_mismatch_with_header_is_error() {
        let mut rec = ae_record_128();
        rec.iv.truncate(11);
        let err = process_record_gcmvs(&rec, AE_SPEC).expect_err("IV 길이 불일치는 Err");
        assert!(err.contains("COUNT 7") && err.contains("IV"), "{}", err);
        let mut rec = ad_record_128();
        rec.iv.push(0);
        assert!(process_record_gcmvs(&rec, AD_SPEC).is_err());
    }

    #[test]
    fn aad_and_key_length_mismatch_with_header_is_error() {
        let mut rec = ae_record_128();
        rec.aad = vec![0u8; 1];
        let err = process_record_gcmvs(&rec, AE_SPEC).expect_err("AAD 길이 불일치는 Err");
        assert!(err.contains("Adata"), "{}", err);
        // 파일명 키 길이와는 맞지만 헤더 KeyLen 과 다른 경우.
        let mut rec = ae_record_128();
        rec.key_bits = 256;
        let err = process_record_gcmvs(&rec, AE_SPEC).expect_err("KeyLen 불일치는 Err");
        assert!(err.contains("Key"), "{}", err);
    }

    /// 길이 0 필드는 줄이 없어도 (None) 빈 값으로 허용 — 기존 동작 유지.
    #[test]
    fn zero_length_fields_may_be_absent() {
        let mut ae = ae_record_128();
        ae.pt_bits = 0;
        ae.pt = None;
        let (ct, tag) = match process_record_gcmvs(&ae, AE_SPEC).unwrap() {
            GcmOutput::Encrypted { ct, tag } => (ct, tag),
            other => panic!("{:?}", other),
        };
        assert!(ct.is_empty());
        let ad = GcmRecord { ct: None, tag: Some(tag), ..ae };
        match process_record_gcmvs(&ad, AD_SPEC).unwrap() {
            GcmOutput::DecryptedValid(pt) => assert!(pt.is_empty()),
            other => panic!("{:?}", other),
        }
    }

    #[test]
    fn parse_filename_ae_ad() {
        assert_eq!(
            parse_filename_gcmvs("GCM_AES-128_AE.req").unwrap(),
            GcmFileSpec { key_len: GcmKeyLen::Aes128, direction: GcmDirection::Ae }
        );
        assert_eq!(
            parse_filename_gcmvs("GCM_AES-256_AD.req").unwrap(),
            GcmFileSpec { key_len: GcmKeyLen::Aes256, direction: GcmDirection::Ad }
        );
        assert!(parse_filename_gcmvs("AES-128_(GCM)_KAT.req").is_err());
        assert!(parse_filename_gcmvs("GCM_AES-512_AE.req").is_err());
    }

    #[test]
    fn parse_records_ae_basic() {
        let text = "\
[KeyLen = 128]
[IVLen = 96]
[PTLen = 0]
[AADLen = 0]
[TagLen = 128]

COUNT = 0
Key = E193AA10490F5AD6BAB6B8FCC369777E
IV = 4024ED69DD78B9EED53BA8B5
PT =\x20
Adata =\x20

COUNT = 1
Key = 007EDA740CBF20BF0A60A9222D58DE6D
IV = CF298A4FB5123E269485F416
PT =\x20
Adata =\x20
";
        let recs = parse_records_gcmvs(text, GcmDirection::Ae).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].count, 0);
        assert_eq!(recs[0].key_bits, 128);
        assert_eq!(recs[0].iv_bits, 96);
        assert_eq!(recs[0].tag_bits, 128);
        assert_eq!(recs[0].key.len(), 16);
        assert_eq!(recs[0].iv.len(), 12);
        assert_eq!(recs[0].pt, Some(Vec::new()));
        assert_eq!(recs[1].count, 1);
    }

    #[test]
    fn parse_records_ad_lowercase_ivlen() {
        // AD 파일은 IVlen (소문자 l). 파서는 case-insensitive.
        let text = "\
[KeyLen = 128]
[IVlen = 96]
[PTLen = 0]
[AADLen = 0]
[TagLen = 128]

COUNT = 0
Key = E58F730F9466826739B225283E0B2738
IV = 021D134E74F16055E06EE511
Adata =\x20
C =\x20
T = 85CA926851A1A18EBAA8AA5FAAAA82F0
";
        let recs = parse_records_gcmvs(text, GcmDirection::Ad).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].iv_bits, 96);
        assert_eq!(recs[0].ct, Some(Vec::new()));
        assert_eq!(recs[0].tag.as_ref().unwrap().len(), 16);
    }

    #[test]
    fn parse_records_block_change_mid_file() {
        let text = "\
[KeyLen = 128]
[IVLen = 96]
[PTLen = 0]
[AADLen = 0]
[TagLen = 128]

COUNT = 0
Key = 00000000000000000000000000000000
IV = 000000000000000000000000
PT =\x20
Adata =\x20

[KeyLen = 128]
[IVLen = 112]
[PTLen = 0]
[AADLen = 0]
[TagLen = 128]

COUNT = 0
Key = 00000000000000000000000000000000
IV = 0000000000000000000000000000
PT =\x20
Adata =\x20
";
        let recs = parse_records_gcmvs(text, GcmDirection::Ae).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].iv_bits, 96);
        assert_eq!(recs[1].iv_bits, 112);
        assert_eq!(recs[0].iv.len(), 12);
        assert_eq!(recs[1].iv.len(), 14);
    }

    #[test]
    fn end_to_end_ae_128_roundtrip_via_ad() {
        // AE 로 암호화한 뒤 같은 설정으로 AD 수행 → 원문 복구 + 태그 유효.
        let text = "\
[KeyLen = 128]
[IVLen = 96]
[PTLen = 128]
[AADLen = 128]
[TagLen = 128]

COUNT = 0
Key = 00112233445566778899AABBCCDDEEFF
IV = 000102030405060708090A0B
PT = 00010203040506070809101112131415
Adata = A1A2A3A4A5A6A7A8A9AAABACADAEAFB0
";
        let recs = parse_records_gcmvs(text, GcmDirection::Ae).unwrap();
        let spec = GcmFileSpec { key_len: GcmKeyLen::Aes128, direction: GcmDirection::Ae };
        let out = process_record_gcmvs(&recs[0], spec).unwrap();
        if let GcmOutput::Encrypted { ct, tag } = out {
            assert_eq!(ct.len(), 16);
            assert_eq!(tag.len(), 16);
            // 재검증: AD 방향으로 태그 검증
            let mut ad = recs[0].clone();
            ad.ct = Some(ct);
            ad.tag = Some(tag);
            ad.pt = None;
            let spec_ad = GcmFileSpec { key_len: GcmKeyLen::Aes128, direction: GcmDirection::Ad };
            let ad_out = process_record_gcmvs(&ad, spec_ad).unwrap();
            if let GcmOutput::DecryptedValid(pt) = ad_out {
                assert_eq!(pt, recs[0].pt.clone().unwrap());
            } else {
                panic!("AD 라운드트립 실패 (Valid 기대): {:?}", ad_out);
            }
        } else {
            panic!("AE 결과가 Encrypted 아님: {:?}", out);
        }
    }

    #[test]
    fn ad_tampered_tag_yields_decrypted_invalid() {
        // AEAD 의미론: 태그 변조 시 DecryptedInvalid 반환 → writer 에서 단독 `Invalid` 줄.
        // KCAVP `.sam` 템플릿 `PT = ? or Invalid` 준수.
        let ae_text = "\
[KeyLen = 128]
[IVLen = 96]
[PTLen = 128]
[AADLen = 0]
[TagLen = 128]

COUNT = 0
Key = 00112233445566778899AABBCCDDEEFF
IV = 000102030405060708090A0B
PT = 00010203040506070809101112131415
Adata =\x20
";
        let recs = parse_records_gcmvs(ae_text, GcmDirection::Ae).unwrap();
        let spec = GcmFileSpec { key_len: GcmKeyLen::Aes128, direction: GcmDirection::Ae };
        let out = process_record_gcmvs(&recs[0], spec).unwrap();
        let (ct, mut tag) = match out {
            GcmOutput::Encrypted { ct, tag } => (ct, tag),
            _ => panic!(),
        };
        // 태그 byte 0 변조.
        tag[0] ^= 0x01;
        let mut ad = recs[0].clone();
        ad.ct = Some(ct);
        ad.tag = Some(tag);
        ad.pt = None;
        let spec_ad = GcmFileSpec { key_len: GcmKeyLen::Aes128, direction: GcmDirection::Ad };
        match process_record_gcmvs(&ad, spec_ad).unwrap() {
            GcmOutput::DecryptedInvalid => {}
            other => panic!("태그 변조 → DecryptedInvalid 기대, 실제: {:?}", other),
        }
    }

    #[test]
    fn ad_valid_tag_yields_decrypted_valid() {
        // AE 로 생성한 (CT, T) 를 그대로 AD 입력 → DecryptedValid(원본 PT).
        let ae_text = "\
[KeyLen = 128]
[IVLen = 96]
[PTLen = 128]
[AADLen = 0]
[TagLen = 128]

COUNT = 0
Key = 00112233445566778899AABBCCDDEEFF
IV = 000102030405060708090A0B
PT = 00010203040506070809101112131415
Adata =\x20
";
        let recs = parse_records_gcmvs(ae_text, GcmDirection::Ae).unwrap();
        let spec = GcmFileSpec { key_len: GcmKeyLen::Aes128, direction: GcmDirection::Ae };
        let out = process_record_gcmvs(&recs[0], spec).unwrap();
        let (ct, tag) = match out {
            GcmOutput::Encrypted { ct, tag } => (ct, tag),
            _ => panic!(),
        };
        let mut ad = recs[0].clone();
        ad.ct = Some(ct);
        ad.tag = Some(tag);
        ad.pt = None;
        let spec_ad = GcmFileSpec { key_len: GcmKeyLen::Aes128, direction: GcmDirection::Ad };
        match process_record_gcmvs(&ad, spec_ad).unwrap() {
            GcmOutput::DecryptedValid(pt) => {
                assert_eq!(pt, recs[0].pt.clone().unwrap());
            }
            other => panic!("유효 태그 → DecryptedValid 기대: {:?}", other),
        }
    }

    #[test]
    fn writer_ae_emits_c_and_t_hex() {
        let rec = GcmRecord {
            count: 0,
            key_bits: 128, iv_bits: 96, pt_bits: 0, aad_bits: 0, tag_bits: 128,
            key: vec![0xABu8; 16], iv: vec![0xCDu8; 12],
            aad: Vec::new(),
            pt: Some(Vec::new()),
            ct: None, tag: None,
        };
        let output = GcmOutput::Encrypted { ct: Vec::new(), tag: vec![0x12, 0x34] };
        let s = write_records_gcmvs(&[(rec, output)], GcmDirection::Ae);
        assert!(s.contains("[KeyLen = 128]\r\n"));
        assert!(s.contains("[IVLen = 96]\r\n"));
        assert!(s.contains("COUNT = 0\r\n"));
        assert!(s.contains("Key = ABABABABABABABABABABABABABABABAB\r\n"));
        assert!(s.contains("IV = CDCDCDCDCDCDCDCDCDCDCDCD\r\n"));
        assert!(s.contains("C = \r\n"));
        assert!(s.ends_with("T = 1234"), "마지막 라인 뒤 trailing terminator 없어야: {:?}", &s[s.len().saturating_sub(20)..]);
    }

    #[test]
    fn writer_ad_uses_lowercase_ivlen_and_emits_pt_hex() {
        let rec = GcmRecord {
            count: 0,
            key_bits: 128, iv_bits: 96, pt_bits: 0, aad_bits: 0, tag_bits: 128,
            key: vec![0u8; 16], iv: vec![0u8; 12],
            aad: Vec::new(),
            pt: None,
            ct: Some(Vec::new()),
            tag: Some(vec![0xFFu8; 16]),
        };
        let output = GcmOutput::DecryptedValid(vec![0xAA, 0xBB]);
        let s = write_records_gcmvs(&[(rec.clone(), output)], GcmDirection::Ad);
        assert!(s.contains("[IVlen = 96]\r\n"), "AD 는 소문자 l + CRLF: {}", s);
        assert!(s.ends_with("PT = AABB"), "Valid → PT hex 로 끝나야: {:?}", &s[s.len().saturating_sub(20)..]);

        // Invalid 분기
        let out_inv = GcmOutput::DecryptedInvalid;
        let s2 = write_records_gcmvs(&[(rec, out_inv)], GcmDirection::Ad);
        assert!(s2.ends_with("Invalid"), "Invalid → standalone `Invalid` keyword: {:?}", &s2[s2.len().saturating_sub(20)..]);
        assert!(!s2.contains("PT = Invalid"), "standalone `Invalid` 은 `PT = ` prefix 없어야");
    }
}
