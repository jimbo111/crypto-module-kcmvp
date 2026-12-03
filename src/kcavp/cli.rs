//! KCAVP `.req` → `.rsp` 일괄 처리 CLI 공유 코어.
//!
//! `kcavp_runner` (통합) / `lea_runner` / `aria_runner` / `seed_runner` / `hight_runner`
//! 다섯 binary가 공유.
//! `cipher_filter`로 단일 패밀리만 처리하도록 제한 가능.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::mct::run_mct;
use super::parser::{parse_filename, parse_records, Cipher, FileSpec, Record, TestType};
use super::runner::process_record;
use super::writer::write_records_for;

/// 진입점 — 입력 디렉터리 재귀 순회 → cipher_filter에 부합하는 .req만 처리.
/// `cipher_filter == None` 이면 5 패밀리 (AES/LEA/ARIA/SEED/HIGHT) 모두 처리.
pub fn run(
    input_dir: &Path,
    output_dir: &Path,
    cipher_filter: Option<Cipher>,
    label: &str,
) -> ExitCode {
    if !input_dir.is_dir() {
        eprintln!("오류: 입력 디렉터리가 존재하지 않거나 디렉터리가 아님: {}", input_dir.display());
        return ExitCode::from(2);
    }
    if let Err(e) = fs::create_dir_all(output_dir) {
        eprintln!("오류: 출력 디렉터리 생성 실패: {}", e);
        return ExitCode::from(2);
    }

    let mut req_files: Vec<PathBuf> = Vec::new();
    if let Err(e) = collect_req_files(input_dir, &mut req_files) {
        eprintln!("오류: 입력 디렉터리 순회 실패: {}", e);
        return ExitCode::from(2);
    }
    req_files.sort();

    if req_files.is_empty() {
        eprintln!("경고: 입력 디렉터리에 .req 파일 없음");
        return ExitCode::from(1);
    }

    let mut summary: HashMap<(Cipher, TestType), (usize, usize)> = HashMap::new();
    let mut total_ok = 0usize;
    let mut total_err = 0usize;
    let mut total_skip = 0usize;

    for req_path in &req_files {
        let name = req_path.file_name().and_then(|n| n.to_str()).unwrap_or("?");
        let rel = req_path.strip_prefix(input_dir).unwrap_or(req_path);

        let detected_cipher = detect_cipher(name);
        let in_scope = match (cipher_filter, detected_cipher) {
            (None, Some(_)) => true,
            (Some(want), Some(c)) => want == c,
            _ => false,
        };
        if !in_scope {
            total_skip += 1;
            println!("SKIP {} (대상 패밀리 아님)", rel.display());
            continue;
        }

        match process_file(req_path, rel, output_dir) {
            Ok(spec) => {
                total_ok += 1;
                let entry = summary.entry((spec.cipher, spec.test)).or_insert((0, 0));
                entry.0 += 1;
                println!("OK  {}", rel.display());
            }
            Err(e) => {
                total_err += 1;
                eprintln!("ERR {}: {}", rel.display(), e);
                if let Ok(spec) = parse_filename(name) {
                    let entry = summary.entry((spec.cipher, spec.test)).or_insert((0, 0));
                    entry.1 += 1;
                }
            }
        }
    }

    let processed = total_ok + total_err;
    println!();
    println!("=== {} 결과 ===", label);
    let mut keys: Vec<(Cipher, TestType)> = summary.keys().copied().collect();
    keys.sort_by_key(|(c, t)| (cipher_order(*c), test_order(*t)));
    for k in &keys {
        let (ok, err) = summary[k];
        println!("  {:?} / {:?}: 성공 {}  실패 {}", k.0, k.1, ok, err);
    }
    println!(
        "  합계: 성공 {} / 실패 {} / 건너뜀 {} / 처리 대상 {}",
        total_ok, total_err, total_skip, processed
    );

    exit_code_for(total_ok, total_err)
}

/// 러너 공통 종료 코드 규칙.
///
/// - 실패가 하나라도 있으면 1.
/// - **처리 대상이 0 건이어도 1** — 입력 경로를 잘못 줬거나 해당 카테고리 파일이 없는데
///   "합계 0, 종료 0" 으로 끝나면 `.rsp` 가 만들어졌다고 오해하기 쉽다.
/// - 그 외 0.
pub fn exit_code_for(ok: usize, err: usize) -> ExitCode {
    if err > 0 {
        return ExitCode::from(1);
    }
    if ok == 0 {
        eprintln!("오류: 이 러너의 처리 대상 .req 가 하나도 없음 (입력 경로 확인)");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn detect_cipher(name: &str) -> Option<Cipher> {
    if name.starts_with("AES-") {
        Some(Cipher::Aes)
    } else if name.starts_with("ARIA-") {
        Some(Cipher::Aria)
    } else if name.starts_with("SEED-") {
        Some(Cipher::Seed)
    } else if name.starts_with("LEA-") {
        Some(Cipher::Lea)
    } else if name.starts_with("HIGHT_") {
        Some(Cipher::Hight)
    } else {
        None
    }
}

fn cipher_order(c: Cipher) -> u8 {
    match c {
        Cipher::Aes => 0,
        Cipher::Lea => 1,
        Cipher::Aria => 2,
        Cipher::Seed => 3,
        Cipher::Hight => 4,
    }
}

fn test_order(t: TestType) -> u8 {
    match t {
        TestType::Kat => 0,
        TestType::Mmt => 1,
        TestType::Mct => 2,
    }
}

/// `dir` 아래(재귀)의 `.req` 일반 파일 경로를 `out` 에 모은다. 모든 KCAVP 러너가 공유.
///
/// **심볼릭 링크는 따라가지 않는다** — `DirEntry::file_type()` 은 링크 자체의 종류를
/// 돌려주므로 디렉터리 링크(루프 포함)로 내려가지 않고, 파일 링크도 수집하지 않는다.
/// 반환 순서는 OS 의존이므로 호출자가 `sort()` 할 것.
pub fn collect_req_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            collect_req_files(&p, out)?;
        } else if ft.is_file() && p.extension().and_then(|e| e.to_str()) == Some("req") {
            out.push(p);
        }
    }
    Ok(())
}

fn process_file(
    req_path: &Path,
    rel_path: &Path,
    output_dir: &Path,
) -> Result<FileSpec, String> {
    let name = req_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "파일명을 UTF-8로 변환 실패".to_string())?;
    let spec = parse_filename(name)?;

    let text = fs::read_to_string(req_path).map_err(|e| format!("파일 읽기 실패: {}", e))?;
    let records = parse_records(&text, spec.mode)?;

    if records.is_empty() {
        return Err(".req 비어있음".to_string());
    }

    let processed: Vec<_> = match spec.test {
        TestType::Kat | TestType::Mmt => {
            let mut out = Vec::with_capacity(records.len());
            for r in &records {
                out.push(process_record(r, spec)?);
            }
            out
        }
        TestType::Mct => run_mct(mct_seed(&records)?, spec)?,
    };

    let out_text = write_records_for(&processed, spec);
    let out_rel = rel_path.with_file_name(name.replace(".req", ".rsp"));
    let out_path = output_dir.join(&out_rel);
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("출력 서브디렉터리 생성 실패: {}", e))?;
    }
    fs::write(&out_path, out_text).map_err(|e| format!("출력 쓰기 실패: {}", e))?;

    Ok(spec)
}

/// MCT `.req` 의 seed record — 정확히 1 개여야 한다 (실 NSR 파일은 `COUNT = 0` 하나).
/// 둘 이상이면 나머지를 조용히 버리지 않고 Err.
fn mct_seed(records: &[Record]) -> Result<&Record, String> {
    match records {
        [seed] => Ok(seed),
        _ => Err(format!(
            "MCT .req 는 seed record 1 개여야 하는데 {} 개",
            records.len()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_cipher_recognizes_all_five_prefixes() {
        assert_eq!(detect_cipher("AES-128_(CBC)_KAT.req"), Some(Cipher::Aes));
        assert_eq!(detect_cipher("LEA-256_(OFB)_MMT.req"), Some(Cipher::Lea));
        assert_eq!(detect_cipher("ARIA-192_(CFB1)_MCT.req"), Some(Cipher::Aria));
        assert_eq!(detect_cipher("SEED-128_(CFB1)_MMT.req"), Some(Cipher::Seed));
        assert_eq!(detect_cipher("HIGHT_(CFB32)_KAT.req"), Some(Cipher::Hight));
    }

    #[test]
    fn detect_cipher_rejects_unrelated_prefixes() {
        assert_eq!(detect_cipher("GCM_128_KAT.req"), None);
        assert_eq!(detect_cipher("SHA2-256_(Byte)_SMT.req"), None);
        assert_eq!(detect_cipher("CTR_DRBG_AES-128.req"), None);
    }

    // ----- r5: MCT `.req` 는 seed record 정확히 1 개 -----

    fn mct_records(n: usize) -> Vec<Record> {
        let rec = "COUNT = 0\r\nKEY = 000102030405060708090A0B0C0D0E0F\r\n\
                   PT = 00112233445566778899AABBCCDDEEFF\r\nCT = ?";
        let text = vec![rec; n].join("\r\n\r\n");
        parse_records(&text, super::super::parser::Mode::Ecb).unwrap()
    }

    #[test]
    fn mct_seed_requires_exactly_one_record() {
        let one = mct_records(1);
        assert_eq!(mct_seed(&one).unwrap().key[1], 0x01);

        // 예전에는 둘째 record 이후를 조용히 버렸다.
        let two = mct_records(2);
        assert_eq!(two.len(), 2);
        let e = mct_seed(&two).expect_err("record 2 개");
        assert!(e.contains("MCT") && e.contains('2'), "{}", e);
        assert!(mct_seed(&[]).is_err());
    }
}
