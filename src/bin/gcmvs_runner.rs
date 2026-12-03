//! GCMVS `.req` → `.rsp` 일괄 러너 (`--features kcavp`).
//!
//! 사용법:
//!   cargo run --release --features kcavp --bin gcmvs_runner -- <input_dir> <output_dir>
//!
//! 입력 디렉터리(하위 디렉터리 포함)에서 `GCM_AES-*.req`을 찾아 같은 파일명으로
//! `<output_dir>`에 `.rsp`을 생성. 입력의 서브디렉터리 구조를 출력에 미러링.
//! AESVS 파일(`AES-*.req`)은 자동 SKIP — 별도 `kcavp_runner` 담당.
//!
//! 종료 코드: 0 = 대상 파일을 1개 이상 처리했고 실패 없음 / 1 = 실패가 있거나 처리 대상이
//! 0 건 (경로 오류 방지) / 2 = 인자·입출력 디렉터리 오류.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crypto_module::kcavp::cli::{collect_req_files, exit_code_for};
use crypto_module::kcavp::gcmvs::{
    parse_filename_gcmvs, parse_records_gcmvs, process_record_gcmvs, write_records_gcmvs,
    GcmDirection, GcmFileSpec,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("사용법: {} <input_dir> <output_dir>", args[0]);
        eprintln!("입력 디렉터리(재귀)에서 GCM_AES-*.req을 찾아 .rsp을 생성합니다.");
        return ExitCode::from(2);
    }
    let input_dir = PathBuf::from(&args[1]);
    let output_dir = PathBuf::from(&args[2]);

    if !input_dir.is_dir() {
        eprintln!("오류: 입력 디렉터리가 존재하지 않거나 디렉터리가 아님: {}", input_dir.display());
        return ExitCode::from(2);
    }
    if let Err(e) = fs::create_dir_all(&output_dir) {
        eprintln!("오류: 출력 디렉터리 생성 실패: {}", e);
        return ExitCode::from(2);
    }

    let mut req_files: Vec<PathBuf> = Vec::new();
    if let Err(e) = collect_req_files(&input_dir, &mut req_files) {
        eprintln!("오류: 입력 디렉터리 순회 실패: {}", e);
        return ExitCode::from(2);
    }
    req_files.sort();

    if req_files.is_empty() {
        eprintln!("경고: 입력 디렉터리에 .req 파일 없음");
        return ExitCode::from(1);
    }

    let mut summary: HashMap<GcmDirection, (usize, usize)> = HashMap::new();
    let mut total_ok = 0usize;
    let mut total_err = 0usize;
    let mut total_skip = 0usize;

    for req_path in &req_files {
        let name = req_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("?");
        let rel = req_path.strip_prefix(&input_dir).unwrap_or(req_path);

        if !name.starts_with("GCM_AES-") {
            total_skip += 1;
            println!("SKIP {} (GCMVS 아님)", rel.display());
            continue;
        }

        match process_file(req_path, rel, &output_dir) {
            Ok(spec) => {
                total_ok += 1;
                let entry = summary.entry(spec.direction).or_insert((0, 0));
                entry.0 += 1;
                println!("OK  {}", rel.display());
            }
            Err(e) => {
                total_err += 1;
                eprintln!("ERR {}: {}", rel.display(), e);
                if let Ok(spec) = parse_filename_gcmvs(name) {
                    let entry = summary.entry(spec.direction).or_insert((0, 0));
                    entry.1 += 1;
                }
            }
        }
    }

    let processed = total_ok + total_err;
    println!();
    println!("=== GCMVS 러너 결과 ===");
    for d in [GcmDirection::Ae, GcmDirection::Ad] {
        let (ok, err) = summary.get(&d).copied().unwrap_or((0, 0));
        println!("  {:?}: 성공 {}  실패 {}", d, ok, err);
    }
    println!(
        "  합계: 성공 {} / 실패 {} / 건너뜀 {} / 처리 대상 {}",
        total_ok, total_err, total_skip, processed
    );

    exit_code_for(total_ok, total_err)
}


fn process_file(
    req_path: &Path,
    rel_path: &Path,
    output_dir: &Path,
) -> Result<GcmFileSpec, String> {
    let name = req_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "파일명을 UTF-8로 변환 실패".to_string())?;
    let spec = parse_filename_gcmvs(name)?;

    let text = fs::read_to_string(req_path)
        .map_err(|e| format!("파일 읽기 실패: {}", e))?;
    let records = parse_records_gcmvs(&text, spec.direction)?;

    if records.is_empty() {
        return Err(".req 비어있음".to_string());
    }

    let mut processed: Vec<_> = Vec::with_capacity(records.len());
    for r in &records {
        let out = process_record_gcmvs(r, spec)?;
        processed.push((r.clone(), out));
    }

    let out_text = write_records_gcmvs(&processed, spec.direction);
    let out_rel = rel_path.with_file_name(name.replace(".req", ".rsp"));
    let out_path = output_dir.join(&out_rel);
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("출력 서브디렉터리 생성 실패: {}", e))?;
    }
    fs::write(&out_path, out_text).map_err(|e| format!("출력 쓰기 실패: {}", e))?;

    Ok(spec)
}
