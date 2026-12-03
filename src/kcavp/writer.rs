//! KCAVP `.rsp` 라이터.
//!
//! 출력은 KCAVP 채점 도구가 기대하는 형식 그대로:
//! - 한 레코드당 `KEY=`, (있으면 `IV=`/`CTR=`), `PT=`, `CT=` 순
//! - MCT는 `COUNT=`도 포함
//! - 레코드 사이 빈 줄 1개

use super::parser::{Cipher, DataField, FileSpec, IvKeyword, Mode, Record, TestType};

/// 레코드 시퀀스를 `.rsp` 텍스트로 직렬화. KCAVP `.sam` 형식과 일치하도록 **CRLF 라인 엔딩**.
/// (NSR 채점 도구는 관대하게 LF도 허용하지만 `.sam` 원형 그대로 미러링해
/// byte-exact 회귀 검증을 가능케 함 — `kcavp_sam_files_are_format_truth.md` 메모 참조.)
///
/// **Trailing format은 (cipher, mode, test) 조합에 따라 다름** — `.sam` 파일들이 일관되지 않은
/// 형식으로 종료되며 NSR 채점기가 일부 케이스에서 strict하게 trailing 패턴을 요구함:
/// - **ARIA CFB1 MMT (3 파일)**: trailing `\r\n\r\n` (CT 라인 종료 + 빈 줄). 누락 시 NSR FAIL 회신
///   (2026-04-25 사용자 NSR 업로드 결과).
/// - **그 외 모든 파일**: trailing 없음 (CT 라인의 마지막 CRLF도 제거 → `... CT = X` 로 종료).
///   `.sam` 원본도 동일하게 종료. 트림하지 않으면 byte-exact canary 깨짐.
pub fn write_records(records: &[Record], mode: Mode) -> String {
    write_records_for(records, FileSpec {
        cipher: Cipher::Aes,
        key_len: super::parser::KeyLen::Bits128,
        mode,
        test: TestType::Kat,
    })
}

/// `FileSpec`을 받아 cipher/mode/test 조합별 정확한 trailing 형식 적용.
pub fn write_records_for(records: &[Record], spec: FileSpec) -> String {
    let mut out = String::new();
    for (i, r) in records.iter().enumerate() {
        if i > 0 {
            out.push_str("\r\n");
        }
        write_record(&mut out, r, spec.mode);
    }
    apply_trailing(&mut out, spec);
    out
}

/// `(cipher, mode, test)` 조합별 trailing 형식 결정.
/// 알려진 케이스만 strict matching — 나머지는 기존 동작 (trailing CRLF 제거).
fn apply_trailing(out: &mut String, spec: FileSpec) {
    // ARIA CFB1 MMT 와 SEED CFB1 MMT 의 .sam 만 `\r\n\r\n` 종료 (NSR 채점기 strict).
    // 다른 모든 파일은 trailing newline 없이 `... CT = ?` 종료.
    let needs_trailing_blank = matches!(
        (spec.cipher, spec.mode, spec.test),
        (Cipher::Aria, Mode::Cfb1, TestType::Mmt) | (Cipher::Seed, Mode::Cfb1, TestType::Mmt)
    );
    if needs_trailing_blank {
        // `.sam` 형식 정확 미러: 마지막 CT 라인의 CRLF는 유지 + 빈 줄 1개 추가.
        // write_record가 이미 `\r\n`로 끝내므로 `\r\n` 한 번만 더 추가.
        if !out.ends_with("\r\n\r\n") {
            out.push_str("\r\n");
        }
    } else {
        // 나머지 파일: 마지막 레코드 뒤 trailing CRLF 제거 (대부분 `.sam` 파일이 이렇게 종료).
        if out.ends_with("\r\n") {
            out.truncate(out.len() - 2);
        }
    }
}

fn write_record(out: &mut String, r: &Record, mode: Mode) {
    if let Some(c) = r.count {
        out.push_str(&format!("COUNT = {}\r\n", c));
    }
    out.push_str(&format!("KEY = {}\r\n", encode_hex(&r.key)));
    match (r.iv_keyword, &r.iv) {
        (IvKeyword::Iv, Some(iv)) => out.push_str(&format!("IV = {}\r\n", encode_hex(iv))),
        (IvKeyword::Ctr, Some(iv)) => out.push_str(&format!("CTR = {}\r\n", encode_hex(iv))),
        _ => {}
    }
    out.push_str(&format!("PT = {}\r\n", encode_data(&r.pt, mode)));
    out.push_str(&format!("CT = {}\r\n", encode_data(&r.ct, mode)));
}

fn encode_data(d: &DataField, _mode: Mode) -> String {
    match d {
        DataField::Bytes(b) => encode_hex(b),
        DataField::Bits(bits) => bits.iter().map(|&b| if b == 1 { '1' } else { '0' }).collect(),
        DataField::Empty => "?".to_string(),
    }
}

fn encode_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        s.push(nibble_to_hex(byte >> 4));
        s.push(nibble_to_hex(byte & 0x0f));
    }
    s
}

fn nibble_to_hex(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'A' + n - 10) as char,
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::parser::{parse_records, IvKeyword, Mode};
    use super::*;

    #[test]
    fn write_ecb_record_matches_format() {
        let r = Record {
            count: None,
            key: vec![0u8; 16],
            iv: None,
            iv_keyword: IvKeyword::None,
            pt: DataField::Bytes(vec![0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            ct: DataField::Bytes(vec![0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60, 0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66, 0xef, 0x97]),
        };
        let s = write_records(&[r], Mode::Ecb);
        assert_eq!(
            s,
            "KEY = 00000000000000000000000000000000\r\nPT = 80000000000000000000000000000000\r\nCT = 3AD77BB40D7A3660A89ECAF32466EF97"
        );
    }

    #[test]
    fn write_cbc_record_with_iv() {
        let r = Record {
            count: None,
            key: vec![0x11; 16],
            iv: Some(vec![0x22; 16]),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bytes(vec![0x33; 16]),
            ct: DataField::Bytes(vec![0x44; 16]),
        };
        let s = write_records(&[r], Mode::Cbc);
        assert!(s.contains("IV = 22222222222222222222222222222222\r\n"));
        assert!(s.contains("PT = 33333333333333333333333333333333\r\n"));
        assert!(s.contains("CT = 44444444444444444444444444444444"));
        assert!(!s.contains("CTR ="));
    }

    #[test]
    fn write_ctr_uses_ctr_keyword() {
        let r = Record {
            count: None,
            key: vec![0x55; 16],
            iv: Some(vec![0x66; 16]),
            iv_keyword: IvKeyword::Ctr,
            pt: DataField::Bytes(vec![0x77; 16]),
            ct: DataField::Bytes(vec![0x88; 16]),
        };
        let s = write_records(&[r], Mode::Ctr);
        assert!(s.contains("CTR = 66666666666666666666666666666666\r\n"));
        assert!(!s.contains("\r\nIV ="));
    }

    #[test]
    fn write_cfb1_pt_and_ct_as_bit_string() {
        let r = Record {
            count: None,
            key: vec![0x15; 16],
            iv: Some(vec![0x42; 16]),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bits(vec![1, 1, 0, 0, 1]),
            ct: DataField::Bits(vec![0, 1, 1, 1, 0]),
        };
        let s = write_records(&[r], Mode::Cfb1);
        assert!(s.contains("PT = 11001\r\n"));
        // 기본 (AES Kat) — trailing 없음 (대부분 .sam 파일과 동일 종료).
        assert!(s.ends_with("CT = 01110"));
    }

    #[test]
    fn write_mct_with_count_field() {
        let r = Record {
            count: Some(7),
            key: vec![0xAA; 16],
            iv: None,
            iv_keyword: IvKeyword::None,
            pt: DataField::Bytes(vec![0xBB; 16]),
            ct: DataField::Bytes(vec![0xCC; 16]),
        };
        let s = write_records(&[r], Mode::Ecb);
        assert!(s.starts_with("COUNT = 7\r\n"));
    }

    #[test]
    fn write_records_separated_by_blank_line() {
        let r1 = Record {
            count: None, key: vec![0; 16], iv: None, iv_keyword: IvKeyword::None,
            pt: DataField::Bytes(vec![1; 16]), ct: DataField::Bytes(vec![2; 16]),
        };
        let r2 = Record {
            count: None, key: vec![3; 16], iv: None, iv_keyword: IvKeyword::None,
            pt: DataField::Bytes(vec![4; 16]), ct: DataField::Bytes(vec![5; 16]),
        };
        let s = write_records(&[r1, r2], Mode::Ecb);
        // Two records: each ends with \n on CT line, blank line between
        assert_eq!(s.matches("KEY =").count(), 2);
        assert!(s.contains("\r\n\r\nKEY = 03030303"));
    }

    #[test]
    fn write_empty_data_renders_question_mark() {
        let r = Record {
            count: None, key: vec![0; 16], iv: None, iv_keyword: IvKeyword::None,
            pt: DataField::Bytes(vec![0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            ct: DataField::Empty,
        };
        let s = write_records(&[r], Mode::Ecb);
        // 기본 (AES Kat) — trailing 없음.
        assert!(s.ends_with("CT = ?"));
    }

    #[test]
    fn round_trip_parse_then_write_then_parse() {
        let original = "\
KEY = 0102030405060708090A0B0C0D0E0F10
IV = 1112131415161718191A1B1C1D1E1F20
PT = 21222324252627282930313233343536
CT = AABBCCDDEEFF00112233445566778899
";
        let recs = parse_records(original, Mode::Cbc).unwrap();
        let written = write_records(&recs, Mode::Cbc);
        let recs2 = parse_records(&written, Mode::Cbc).unwrap();
        assert_eq!(recs, recs2);
    }

    /// NSR 회신 기반 회귀 — ARIA CFB1 MMT는 trailing `\r\n\r\n` 필수.
    #[test]
    fn aria_cfb1_mmt_trailing_blank_line_required_for_nsr() {
        use crate::kcavp::parser::{Cipher, FileSpec, KeyLen, TestType};
        let r = Record {
            count: None,
            key: vec![0xAAu8; 16],
            iv: Some(vec![0xBBu8; 16]),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bits(vec![1, 0, 1]),
            ct: DataField::Bits(vec![0, 1, 1]),
        };
        let spec = FileSpec {
            cipher: Cipher::Aria,
            key_len: KeyLen::Bits128,
            mode: Mode::Cfb1,
            test: TestType::Mmt,
        };
        let s = write_records_for(&[r], spec);
        assert!(s.ends_with("CT = 011\r\n\r\n"), "ARIA CFB1 MMT must end with CRLF + blank line");
    }

    /// 회귀 — 다른 (cipher, mode, test) 조합은 trailing 없이 종료해야 함 (대부분 .sam 형식).
    #[test]
    fn aes_cbc_kat_no_trailing_newline() {
        use crate::kcavp::parser::{Cipher, FileSpec, KeyLen, TestType};
        let r = Record {
            count: None,
            key: vec![0u8; 16],
            iv: Some(vec![0u8; 16]),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bytes(vec![0x80; 16]),
            ct: DataField::Bytes(vec![0xAB; 16]),
        };
        let spec = FileSpec {
            cipher: Cipher::Aes,
            key_len: KeyLen::Bits128,
            mode: Mode::Cbc,
            test: TestType::Kat,
        };
        let s = write_records_for(&[r], spec);
        assert!(s.ends_with("CT = ABABABABABABABABABABABABABABABAB"), "non-ARIA-CFB1-MMT must NOT have trailing newline");
        assert!(!s.ends_with("\r\n"));
    }

    /// 회귀 — ARIA의 다른 모드 MMT는 trailing 없음 (CFB1만 strict).
    #[test]
    fn aria_cbc_mmt_no_trailing_newline() {
        use crate::kcavp::parser::{Cipher, FileSpec, KeyLen, TestType};
        let r = Record {
            count: None,
            key: vec![0u8; 16],
            iv: Some(vec![0u8; 16]),
            iv_keyword: IvKeyword::Iv,
            pt: DataField::Bytes(vec![0x80; 16]),
            ct: DataField::Bytes(vec![0xCD; 16]),
        };
        let spec = FileSpec {
            cipher: Cipher::Aria,
            key_len: KeyLen::Bits128,
            mode: Mode::Cbc,
            test: TestType::Mmt,
        };
        let s = write_records_for(&[r], spec);
        assert!(!s.ends_with("\r\n"));
    }

    #[test]
    fn round_trip_cfb1_bit_strings() {
        let original = "\
KEY = 15210A53DBD03662346BB05480637541
IV = 42BEBF8D240F2A743BA615E58B044B94
PT = 110011001
CT = 010110100
";
        let recs = parse_records(original, Mode::Cfb1).unwrap();
        let written = write_records(&recs, Mode::Cfb1);
        let recs2 = parse_records(&written, Mode::Cfb1).unwrap();
        assert_eq!(recs, recs2);
    }
}
