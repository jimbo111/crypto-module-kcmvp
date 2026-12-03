//! KCAVP `.req` / `.sam` 파일 파서.
//!
//! 라인 형식:
//! - `KEY = <hex>` — AES 키 (16/24/32 바이트)
//! - `IV  = <hex>` — 초기화 벡터 (16 바이트)
//! - `CTR = <hex>` — CTR 모드 카운터 (16 바이트). IV와 의미 동일.
//! - `PT  = <hex>` 또는 `PT = <bit-string>` (CFB1 한정)
//! - `CT  = <hex>` 또는 `?` (`.sam` 빈 슬롯)
//! - `COUNT = <n>` — MCT 케이스 인덱스
//! - 빈 줄로 레코드 구분
//!
//! CFB1: PT/CT가 비트 시퀀스 ("0", "1", "01101"…). 길이 = 비트 수.
//!
//! 파일명 패턴:
//! - `{AES|LEA|ARIA}-{128|192|256}_({mode})_(KAT|MMT|MCT).(req|sam)`
//! - `SEED-128_({mode})_(KAT|MMT|MCT)` — SEED 는 128 만 (192/256 은 파일명 단계에서 거부)
//! - `HIGHT_({mode})_(KAT|MMT|MCT)` — 키 길이 접미 없음 (단일 128), 8-byte 블록, CFB32 포함

use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Ecb,
    Cbc,
    Cfb1,
    Cfb8,
    Cfb32, // HIGHT 전용 (8-byte block 의 segment ≤ 64bit 한계)
    Cfb64,
    Cfb128,
    Ofb,
    Ctr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TestType {
    Kat,
    Mmt,
    Mct,
}

/// 알고리즘 패밀리. HIGHT 만 8-byte block, 나머지는 16-byte block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cipher {
    Aes,
    Lea,
    Aria,
    Seed,
    Hight,
}

impl Cipher {
    pub fn prefix(self) -> &'static str {
        match self {
            Cipher::Aes => "AES-",
            Cipher::Lea => "LEA-",
            Cipher::Aria => "ARIA-",
            Cipher::Seed => "SEED-",
            Cipher::Hight => "HIGHT_", // dash 아닌 underscore (단일 키 사이즈)
        }
    }

    /// 블록 크기 (바이트). HIGHT 만 8, 나머지는 16.
    pub fn block_bytes(self) -> usize {
        if matches!(self, Cipher::Hight) { 8 } else { 16 }
    }
}

/// 키 길이 — 모든 패밀리 공통(16/24/32). `Cipher`와 직교.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyLen {
    Bits128,
    Bits192,
    Bits256,
}

// 기존 AES-* 호출자 호환을 위한 별칭. 새 코드는 `KeyLen::Bits*` 사용 권장.
#[allow(non_upper_case_globals)]
impl KeyLen {
    pub const Aes128: KeyLen = KeyLen::Bits128;
    #[allow(dead_code)]
    pub const Aes192: KeyLen = KeyLen::Bits192;
    #[allow(dead_code)]
    pub const Aes256: KeyLen = KeyLen::Bits256;
}

impl KeyLen {
    pub fn bytes(self) -> usize {
        match self {
            KeyLen::Bits128 => 16,
            KeyLen::Bits192 => 24,
            KeyLen::Bits256 => 32,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSpec {
    pub cipher: Cipher,
    pub key_len: KeyLen,
    pub mode: Mode,
    pub test: TestType,
}

/// 파일명에서 (cipher, key_len, mode, test) 추출.
/// 예: `AES-128_(CBC)_KAT.req` → (Aes, Bits128, Cbc, Kat)
///     `LEA-256_(OFB)_MMT.req` → (Lea, Bits256, Ofb, Mmt)
///     `ARIA-192_(CFB1)_MCT.req` → (Aria, Bits192, Cfb1, Mct)
pub fn parse_filename(name: &str) -> Result<FileSpec, String> {
    // 확장자 제거
    let stem = name
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(name);

    // HIGHT 는 다른 패밀리와 형식 다름 — 별도 분기.
    // `HIGHT_(MODE)_(TEST)` (키 길이 suffix 없음, 단일 keylen=128).
    if let Some(rest) = stem.strip_prefix("HIGHT_") {
        return parse_hight_remainder(rest, name);
    }

    // 알고리즘 접두 분기 — 더 긴 접두를 먼저 시도 (ARIA-가 'A...'로 시작해 AES-와 혼동 없음).
    let (cipher, rest) = if let Some(r) = stem.strip_prefix("AES-") {
        (Cipher::Aes, r)
    } else if let Some(r) = stem.strip_prefix("ARIA-") {
        (Cipher::Aria, r)
    } else if let Some(r) = stem.strip_prefix("SEED-") {
        (Cipher::Seed, r)
    } else if let Some(r) = stem.strip_prefix("LEA-") {
        (Cipher::Lea, r)
    } else {
        return Err(format!(
            "KCAVP 파일명: 'AES-/LEA-/ARIA-/SEED-/HIGHT_' 중 어떤 접두도 없음: {}",
            name
        ));
    };

    let (key_str, after_key) = rest
        .split_once('_')
        .ok_or_else(|| format!("KCAVP 파일명: 키 길이 다음 '_' 없음: {}", name))?;

    let key_len = match key_str {
        "128" => KeyLen::Bits128,
        "192" => KeyLen::Bits192,
        "256" => KeyLen::Bits256,
        other => return Err(format!("KCAVP 파일명: 알 수 없는 키 길이 '{}'", other)),
    };
    // SEED 는 128 bit 키뿐이다. 192/256 을 통과시키면 `runner::make_cipher` /
    // `mct::encrypt_block_with` 의 panic 분기에 도달해 배치 전체가 죽는다.
    if cipher == Cipher::Seed && key_len != KeyLen::Bits128 {
        return Err(format!("KCAVP 파일명: SEED 는 128 만 지원: {}", name));
    }

    let after_paren = after_key
        .strip_prefix('(')
        .ok_or_else(|| format!("KCAVP 파일명: '(' 누락: {}", name))?;
    let (mode_str, tail) = after_paren
        .split_once(')')
        .ok_or_else(|| format!("KCAVP 파일명: ')' 누락: {}", name))?;
    let mode = parse_mode(mode_str)?;

    let test_str = tail
        .strip_prefix('_')
        .ok_or_else(|| format!("KCAVP 파일명: 모드 다음 '_' 누락: {}", name))?;
    let test = match test_str {
        "KAT" => TestType::Kat,
        "MMT" => TestType::Mmt,
        "MCT" => TestType::Mct,
        other => return Err(format!("KCAVP 파일명: 알 수 없는 테스트 타입 '{}'", other)),
    };

    Ok(FileSpec { cipher, key_len, mode, test })
}

/// HIGHT-only 파일명 파싱: `(MODE)_(TEST)` (HIGHT_ 접두 제거 후).
/// 단일 키 사이즈(128) 라 KeyLen::Bits128 고정.
fn parse_hight_remainder(rest: &str, name: &str) -> Result<FileSpec, String> {
    let after_paren = rest
        .strip_prefix('(')
        .ok_or_else(|| format!("KCAVP 파일명: '(' 누락: {}", name))?;
    let (mode_str, tail) = after_paren
        .split_once(')')
        .ok_or_else(|| format!("KCAVP 파일명: ')' 누락: {}", name))?;
    let mode = parse_mode(mode_str)?;

    let test_str = tail
        .strip_prefix('_')
        .ok_or_else(|| format!("KCAVP 파일명: 모드 다음 '_' 누락: {}", name))?;
    let test = match test_str {
        "KAT" => TestType::Kat,
        "MMT" => TestType::Mmt,
        "MCT" => TestType::Mct,
        other => return Err(format!("KCAVP 파일명: 알 수 없는 테스트 타입 '{}'", other)),
    };

    Ok(FileSpec {
        cipher: Cipher::Hight,
        key_len: KeyLen::Bits128,
        mode,
        test,
    })
}

fn parse_mode(mode_str: &str) -> Result<Mode, String> {
    Ok(match mode_str {
        "ECB" => Mode::Ecb,
        "CBC" => Mode::Cbc,
        "CFB1" => Mode::Cfb1,
        "CFB8" => Mode::Cfb8,
        "CFB32" => Mode::Cfb32,
        "CFB64" => Mode::Cfb64,
        "CFB128" => Mode::Cfb128,
        "OFB" => Mode::Ofb,
        "CTR" => Mode::Ctr,
        other => return Err(format!("KCAVP 파일명: 알 수 없는 모드 '{}'", other)),
    })
}

pub fn parse_filename_path(p: &Path) -> Result<FileSpec, String> {
    let name = p
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "KCAVP 파일명을 UTF-8로 변환 실패".to_string())?;
    parse_filename(name)
}

/// PT/CT 인코딩.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataField {
    /// 일반 모드: 바이트 시퀀스
    Bytes(Vec<u8>),
    /// CFB1: 비트 시퀀스 (각 u8 ∈ {0, 1})
    Bits(Vec<u8>),
    /// `.sam`의 빈 슬롯 (`?`)
    Empty,
}

impl DataField {
    pub fn unwrap_bytes(&self) -> &[u8] {
        match self {
            DataField::Bytes(b) => b,
            _ => panic!("DataField가 Bytes 아님"),
        }
    }
    pub fn unwrap_bits(&self) -> &[u8] {
        match self {
            DataField::Bits(b) => b,
            _ => panic!("DataField가 Bits 아님"),
        }
    }
}

/// 한 레코드 (한 테스트 케이스).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub count: Option<u32>,
    pub key: Vec<u8>,
    pub iv: Option<Vec<u8>>,
    /// `IV =` 또는 `CTR =` 중 어느 키워드로 들어왔는지 (출력 시 보존).
    pub iv_keyword: IvKeyword,
    pub pt: DataField,
    pub ct: DataField,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IvKeyword {
    None,
    Iv,
    Ctr,
}

/// 텍스트를 레코드 시퀀스로 파싱. 비어있으면 `Ok(vec![])`.
pub fn parse_records(text: &str, mode: Mode) -> Result<Vec<Record>, String> {
    let mut out = Vec::new();
    let mut cur = RecordBuilder::default();

    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            if cur.has_any() {
                out.push(cur.finish(mode, lineno)?);
                cur = RecordBuilder::default();
            }
            continue;
        }

        let (key, val) = line
            .split_once('=')
            .ok_or_else(|| format!("KCAVP 파서 (line {}): '=' 없음: {}", lineno + 1, raw))?;
        let key = key.trim();
        let val = val.trim();

        // 한 레코드 안에서 같은 필드가 다시 나오면 두 레코드 사이 빈 줄이 유실된 것이다.
        // 덮어쓰면 케이스 수가 조용히 줄어든 `.rsp` 가 OK 로 보고되므로 Err.
        let dup = |already: bool, name: &str| -> Result<(), String> {
            if already {
                return Err(format!(
                    "KCAVP 파서 (line {}): 레코드 내 {} 중복",
                    lineno + 1,
                    name
                ));
            }
            Ok(())
        };

        match key {
            "COUNT" => {
                dup(cur.count.is_some(), "COUNT")?;
                cur.count = Some(
                    val.parse::<u32>()
                        .map_err(|e| format!("KCAVP 파서 (line {}): COUNT 정수 파싱 실패: {}", lineno + 1, e))?,
                );
            }
            "KEY" => {
                dup(cur.key.is_some(), "KEY")?;
                cur.key = Some(decode_hex(val).map_err(|e| {
                    format!("KCAVP 파서 (line {}): KEY hex 디코딩 실패: {}", lineno + 1, e)
                })?);
            }
            "IV" => {
                // IV 와 CTR 은 같은 슬롯(`cur.iv`)을 공유.
                dup(cur.iv.is_some(), "IV")?;
                cur.iv = Some(decode_hex(val).map_err(|e| {
                    format!("KCAVP 파서 (line {}): IV hex 디코딩 실패: {}", lineno + 1, e)
                })?);
                cur.iv_keyword = IvKeyword::Iv;
            }
            "CTR" => {
                dup(cur.iv.is_some(), "CTR")?;
                cur.iv = Some(decode_hex(val).map_err(|e| {
                    format!("KCAVP 파서 (line {}): CTR hex 디코딩 실패: {}", lineno + 1, e)
                })?);
                cur.iv_keyword = IvKeyword::Ctr;
            }
            "PT" => {
                dup(cur.pt.is_some(), "PT")?;
                cur.pt = Some(parse_data(val, mode).map_err(|e| {
                    format!("KCAVP 파서 (line {}): PT 파싱 실패: {}", lineno + 1, e)
                })?);
            }
            "CT" => {
                dup(cur.ct.is_some(), "CT")?;
                cur.ct = Some(parse_data(val, mode).map_err(|e| {
                    format!("KCAVP 파서 (line {}): CT 파싱 실패: {}", lineno + 1, e)
                })?);
            }
            other => {
                return Err(format!(
                    "KCAVP 파서 (line {}): 알 수 없는 필드 '{}'",
                    lineno + 1,
                    other
                ));
            }
        }
    }

    if cur.has_any() {
        out.push(cur.finish(mode, text.lines().count())?);
    }

    Ok(out)
}

#[derive(Default)]
struct RecordBuilder {
    count: Option<u32>,
    key: Option<Vec<u8>>,
    iv: Option<Vec<u8>>,
    iv_keyword: IvKeyword,
    pt: Option<DataField>,
    ct: Option<DataField>,
}

impl Default for IvKeyword {
    fn default() -> Self {
        IvKeyword::None
    }
}

impl RecordBuilder {
    fn has_any(&self) -> bool {
        self.count.is_some()
            || self.key.is_some()
            || self.iv.is_some()
            || self.pt.is_some()
            || self.ct.is_some()
    }

    fn finish(self, _mode: Mode, lineno: usize) -> Result<Record, String> {
        let key = self
            .key
            .ok_or_else(|| format!("KCAVP 파서 (record near line {}): KEY 누락", lineno))?;
        Ok(Record {
            count: self.count,
            key,
            iv: self.iv,
            iv_keyword: self.iv_keyword,
            pt: self.pt.unwrap_or(DataField::Empty),
            ct: self.ct.unwrap_or(DataField::Empty),
        })
    }
}

fn parse_data(val: &str, mode: Mode) -> Result<DataField, String> {
    if val == "?" {
        return Ok(DataField::Empty);
    }
    if mode == Mode::Cfb1 {
        let mut bits = Vec::with_capacity(val.len());
        for c in val.chars() {
            match c {
                '0' => bits.push(0),
                '1' => bits.push(1),
                _ => return Err(format!("CFB1 비트 시퀀스에 잘못된 문자: '{}'", c)),
            }
        }
        Ok(DataField::Bits(bits))
    } else {
        Ok(DataField::Bytes(decode_hex(val)?))
    }
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err(format!("hex 길이 홀수: '{}'", s));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("hex 문자 아님: 0x{:02x}", b)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ----- KT-03: 레코드 내 필드 중복 = 빈 줄 유실 → 조용한 레코드 병합 금지 -----

    const K0: &str = "KEY = 00000000000000000000000000000000";
    const K1: &str = "KEY = 11111111111111111111111111111111";
    const B0: &str = "80000000000000000000000000000000";
    const B1: &str = "22222222222222222222222222222222";

    #[test]
    fn parse_rejects_duplicate_key_in_record() {
        // 두 레코드 사이 빈 줄이 사라진 입력 — 예전에는 뒤 레코드가 앞을 덮어써 1건이 됐다.
        let text = format!("{}\nPT = {}\n{}\nPT = {}\n", K0, B0, K1, B1);
        let err = parse_records(&text, Mode::Ecb).expect_err("KEY 중복은 Err");
        assert!(err.contains("line 3") && err.contains("KEY 중복"), "{}", err);
    }

    #[test]
    fn parse_rejects_duplicate_pt_ct_count_in_record() {
        let text = format!("{}\nPT = {}\nPT = {}\n", K0, B0, B1);
        let err = parse_records(&text, Mode::Ecb).expect_err("PT 중복은 Err");
        assert!(err.contains("PT 중복"), "{}", err);

        let text = format!("{}\nCT = ?\nCT = ?\n", K0);
        let err = parse_records(&text, Mode::Ecb).expect_err("CT 중복은 Err");
        assert!(err.contains("CT 중복"), "{}", err);

        let text = format!("COUNT = 0\nCOUNT = 1\n{}\nPT = {}\n", K0, B0);
        let err = parse_records(&text, Mode::Ecb).expect_err("COUNT 중복은 Err");
        assert!(err.contains("COUNT 중복"), "{}", err);
    }

    #[test]
    fn parse_rejects_duplicate_iv_or_ctr_in_record() {
        // IV 와 CTR 은 같은 슬롯을 공유한다.
        let text = format!("{}\nIV = {}\nIV = {}\nPT = {}\n", K0, B0, B1, B0);
        let err = parse_records(&text, Mode::Cbc).expect_err("IV 중복은 Err");
        assert!(err.contains("IV 중복"), "{}", err);

        let text = format!("{}\nIV = {}\nCTR = {}\nPT = {}\n", K0, B0, B1, B0);
        let err = parse_records(&text, Mode::Ctr).expect_err("IV 뒤 CTR 은 Err");
        assert!(err.contains("CTR 중복"), "{}", err);
    }

    /// 빈 줄로 구분된 정상 입력은 그대로 2건 (핀).
    #[test]
    fn parse_accepts_same_fields_in_separate_records() {
        let text = format!("{}\nPT = {}\n\n{}\nPT = {}\n", K0, B0, K1, B1);
        let recs = parse_records(&text, Mode::Ecb).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].key[0], 0x00);
        assert_eq!(recs[1].key[0], 0x11);
    }

    #[test]
    fn parse_filename_aes128_cbc_kat() {
        let s = parse_filename("AES-128_(CBC)_KAT.req").unwrap();
        assert_eq!(s.cipher, Cipher::Aes);
        assert_eq!(s.key_len, KeyLen::Bits128);
        assert_eq!(s.mode, Mode::Cbc);
        assert_eq!(s.test, TestType::Kat);
    }

    #[test]
    fn parse_filename_aes256_cfb1_mct() {
        let s = parse_filename("AES-256_(CFB1)_MCT.req").unwrap();
        assert_eq!(s.cipher, Cipher::Aes);
        assert_eq!(s.key_len, KeyLen::Bits256);
        assert_eq!(s.mode, Mode::Cfb1);
        assert_eq!(s.test, TestType::Mct);
    }

    #[test]
    fn parse_filename_aes192_ctr_mmt() {
        let s = parse_filename("AES-192_(CTR)_MMT.sam").unwrap();
        assert_eq!(s.cipher, Cipher::Aes);
        assert_eq!(s.key_len, KeyLen::Bits192);
        assert_eq!(s.mode, Mode::Ctr);
        assert_eq!(s.test, TestType::Mmt);
    }

    #[test]
    fn parse_filename_lea_all_keys_all_modes_all_tests() {
        for kl in &["128", "192", "256"] {
            for m in &["ECB", "CBC", "CFB1", "CFB8", "CFB64", "CFB128", "OFB", "CTR"] {
                for t in &["KAT", "MMT", "MCT"] {
                    let n = format!("LEA-{}_({})_{}.req", kl, m, t);
                    let s = parse_filename(&n).unwrap_or_else(|e| panic!("{}: {}", n, e));
                    assert_eq!(s.cipher, Cipher::Lea);
                }
            }
        }
    }

    #[test]
    fn parse_filename_aria_all_keys_all_modes_all_tests() {
        for kl in &["128", "192", "256"] {
            for m in &["ECB", "CBC", "CFB1", "CFB8", "CFB64", "CFB128", "OFB", "CTR"] {
                for t in &["KAT", "MMT", "MCT"] {
                    let n = format!("ARIA-{}_({})_{}.req", kl, m, t);
                    let s = parse_filename(&n).unwrap_or_else(|e| panic!("{}: {}", n, e));
                    assert_eq!(s.cipher, Cipher::Aria);
                }
            }
        }
    }

    #[test]
    fn parse_filename_lea256_ofb_kat_specific() {
        let s = parse_filename("LEA-256_(OFB)_KAT.req").unwrap();
        assert_eq!(s.cipher, Cipher::Lea);
        assert_eq!(s.key_len, KeyLen::Bits256);
        assert_eq!(s.mode, Mode::Ofb);
        assert_eq!(s.test, TestType::Kat);
    }

    #[test]
    fn parse_filename_aria192_cfb64_mmt_specific() {
        let s = parse_filename("ARIA-192_(CFB64)_MMT.sam").unwrap();
        assert_eq!(s.cipher, Cipher::Aria);
        assert_eq!(s.key_len, KeyLen::Bits192);
        assert_eq!(s.mode, Mode::Cfb64);
        assert_eq!(s.test, TestType::Mmt);
    }

    #[test]
    fn parse_filename_rejects_garbage() {
        assert!(parse_filename("AES-128_(WTF)_KAT.req").is_err());
        assert!(parse_filename("AES-127_(CBC)_KAT.req").is_err());
        assert!(parse_filename("foo.txt").is_err());
    }

    #[test]
    fn parse_filename_hight() {
        let s = parse_filename("HIGHT_(CBC)_KAT.req").unwrap();
        assert_eq!(s.cipher, Cipher::Hight);
        assert_eq!(s.key_len, KeyLen::Bits128);
        assert_eq!(s.mode, Mode::Cbc);
        assert_eq!(s.test, TestType::Kat);

        let s = parse_filename("HIGHT_(CFB32)_MMT.req").unwrap();
        assert_eq!(s.cipher, Cipher::Hight);
        assert_eq!(s.mode, Mode::Cfb32);
        assert_eq!(s.test, TestType::Mmt);
    }

    /// KT-05: SEED 는 128 bit 키뿐 — 192/256 파일명은 러너 깊숙한 곳의 panic 이 아니라
    /// 파일명 단계에서 Err 여야 한다.
    #[test]
    fn parse_filename_rejects_seed_192_and_256() {
        for name in [
            "SEED-192_(ECB)_KAT.req",
            "SEED-256_(ECB)_MCT.req",
            "SEED-256_(CFB1)_MMT.req",
        ] {
            let err = parse_filename(name).expect_err(name);
            assert!(err.contains("SEED"), "{}", err);
        }
        // 다른 패밀리의 192/256 은 그대로 허용 (핀).
        assert!(parse_filename("AES-192_(ECB)_KAT.req").is_ok());
        assert!(parse_filename("LEA-256_(CBC)_MCT.req").is_ok());
        assert!(parse_filename("ARIA-256_(CTR)_MMT.req").is_ok());
    }

    #[test]
    fn parse_filename_seed_128() {
        let s = parse_filename("SEED-128_(CBC)_KAT.req").unwrap();
        assert_eq!(s.cipher, Cipher::Seed);
        assert_eq!(s.key_len, KeyLen::Bits128);
        assert_eq!(s.mode, Mode::Cbc);
        assert_eq!(s.test, TestType::Kat);

        let s = parse_filename("SEED-128_(CFB1)_MMT.req").unwrap();
        assert_eq!(s.cipher, Cipher::Seed);
        assert_eq!(s.mode, Mode::Cfb1);
        assert_eq!(s.test, TestType::Mmt);
    }

    #[test]
    fn parse_ecb_kat_three_records() {
        let text = "\
KEY = 00000000000000000000000000000000
PT = 80000000000000000000000000000000

KEY = 00000000000000000000000000000000
PT = C0000000000000000000000000000000

KEY = 11111111111111111111111111111111
PT = 22222222222222222222222222222222
";
        let recs = parse_records(text, Mode::Ecb).unwrap();
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[0].key, vec![0u8; 16]);
        assert_eq!(recs[0].iv, None);
        assert_eq!(recs[0].iv_keyword, IvKeyword::None);
        assert_eq!(
            recs[0].pt,
            DataField::Bytes(vec![
                0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ])
        );
        assert_eq!(recs[2].key, vec![0x11u8; 16]);
        assert_eq!(recs[2].pt, DataField::Bytes(vec![0x22u8; 16]));
    }

    #[test]
    fn parse_cbc_with_iv() {
        let text = "\
KEY = 0102030405060708090A0B0C0D0E0F10
IV = 1112131415161718191A1B1C1D1E1F20
PT = 21222324252627282930313233343536
";
        let recs = parse_records(text, Mode::Cbc).unwrap();
        assert_eq!(recs.len(), 1);
        let r = &recs[0];
        assert_eq!(r.iv_keyword, IvKeyword::Iv);
        assert_eq!(r.iv.as_ref().unwrap().len(), 16);
        assert_eq!(r.iv.as_ref().unwrap()[0], 0x11);
    }

    #[test]
    fn parse_ctr_keyword_distinct_from_iv() {
        let text = "\
KEY = 35FDDC4CC433CB093042E90C4DBA5786
CTR = D67A427B0FC9AE76A8A2727AE54E843B
PT = FC39778EBFFE421F7AC443621FCD84CC
";
        let recs = parse_records(text, Mode::Ctr).unwrap();
        assert_eq!(recs[0].iv_keyword, IvKeyword::Ctr);
        assert_eq!(recs[0].iv.as_ref().unwrap()[0], 0xD6);
    }

    #[test]
    fn parse_cfb1_pt_as_bits() {
        let text = "\
KEY = 15210A53DBD03662346BB05480637541
IV = 42BEBF8D240F2A743BA615E58B044B94
PT = 1

KEY = 92E34B71926480E0552D2D03AE14DC08
IV = A84E0164748F8D14A571C029A01A3F83
PT = 01

KEY = 66DD1392DF0A049B747D54E5210F109F
IV = 6EFD0C97FC301EA35DC2893F28BDBC77
PT = 11001
";
        let recs = parse_records(text, Mode::Cfb1).unwrap();
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[0].pt, DataField::Bits(vec![1]));
        assert_eq!(recs[1].pt, DataField::Bits(vec![0, 1]));
        assert_eq!(recs[2].pt, DataField::Bits(vec![1, 1, 0, 0, 1]));
    }

    #[test]
    fn parse_sam_question_mark_to_empty() {
        let text = "\
KEY = 00000000000000000000000000000000
PT = 80000000000000000000000000000000
CT = ?
";
        let recs = parse_records(text, Mode::Ecb).unwrap();
        assert_eq!(recs[0].ct, DataField::Empty);
        assert!(matches!(recs[0].pt, DataField::Bytes(_)));
    }

    #[test]
    fn parse_mct_count_field() {
        let text = "\
COUNT = 0
KEY = 04332256661E6C8FB67F93781A37049F
PT = 78E0FD152EB3E77304A8E61B5EDEAEC0
CT = ?
";
        let recs = parse_records(text, Mode::Ecb).unwrap();
        assert_eq!(recs[0].count, Some(0));
    }

    #[test]
    fn parse_rejects_missing_key() {
        let text = "\
PT = 80000000000000000000000000000000
";
        assert!(parse_records(text, Mode::Ecb).is_err());
    }

    #[test]
    fn parse_rejects_bad_hex() {
        let text = "\
KEY = ZZ00000000000000000000000000000000
PT = 80000000000000000000000000000000
";
        assert!(parse_records(text, Mode::Ecb).is_err());
    }

    #[test]
    fn parse_rejects_unknown_field() {
        let text = "\
KEY = 00000000000000000000000000000000
FOO = bar
";
        assert!(parse_records(text, Mode::Ecb).is_err());
    }

    #[test]
    fn parse_handles_trailing_whitespace_and_blank_lines() {
        let text = "\n\nKEY = 00000000000000000000000000000000\nPT = 80000000000000000000000000000000\n\n\n";
        let recs = parse_records(text, Mode::Ecb).unwrap();
        assert_eq!(recs.len(), 1);
    }

    #[test]
    fn parse_aes192_aes256_keys_correct_length() {
        let text192 = "\
KEY = 000102030405060708090A0B0C0D0E0F1011121314151617
PT = 80000000000000000000000000000000
";
        let recs = parse_records(text192, Mode::Ecb).unwrap();
        assert_eq!(recs[0].key.len(), 24);

        let text256 = "\
KEY = 000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F
PT = 80000000000000000000000000000000
";
        let recs = parse_records(text256, Mode::Ecb).unwrap();
        assert_eq!(recs[0].key.len(), 32);
    }

    #[test]
    fn parse_cfb1_rejects_non_bit_chars() {
        let text = "\
KEY = 15210A53DBD03662346BB05480637541
IV = 42BEBF8D240F2A743BA615E58B044B94
PT = 1023
";
        assert!(parse_records(text, Mode::Cfb1).is_err());
    }
}
