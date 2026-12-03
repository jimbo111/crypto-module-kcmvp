//! KCAVP CTR_DRBG `.req` → `.rsp` 일괄 러너 (`--features kcavp`).
//!
//! 사용법:
//!   cargo run --release --features kcavp --bin drbg_runner -- <input_dir> <output_dir>
//!
//! 입력 디렉터리(재귀)에서 `CTR_DRBG_*.req` 를 찾아 동일 상대경로로 `.rsp` 생성.
//! - 5 패밀리 11 cipher 토큰 (AES/LEA/ARIA × 3 키 길이 + SEED + HIGHT) 모두 처리.
//! - `CTR_DRBG_*` 파일의 헤더 cipher 토큰을 모르면 **ERR** (종료 코드 2). 지원 토큰이
//!   전부 매핑된 지금, 모르는 토큰은 손상되었거나 잘못 적힌 헤더뿐이다 — SKIP 으로
//!   넘기면 `.rsp` 가 조용히 빠진 채 종료 코드 0 이 된다.
//! - 다른 카테고리(.req 이지만 CTR_DRBG_ 접두 아님)는 SKIP.
//!
//! 종료 코드: 0 = 대상 파일을 1개 이상 처리했고 실패 없음 / 1 = 처리 대상이 0 건
//! (경로 오류 방지) / 2 = 실패가 있거나 인자·입출력 디렉터리 오류.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use crypto_module::kcavp::cli::collect_req_files;
use crypto_module::kcavp::drbg::{parse_drbg_req, run_drbg_req, write_drbg_rsp};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("사용법: {} <input_dir> <output_dir>", args[0]);
        eprintln!("입력 디렉터리(재귀)에서 CTR_DRBG_*.req 을 찾아 .rsp 을 생성합니다.");
        return ExitCode::from(2);
    }
    let input_dir = PathBuf::from(&args[1]);
    let output_dir = PathBuf::from(&args[2]);

    if !input_dir.is_dir() {
        eprintln!(
            "오류: 입력 디렉터리가 존재하지 않거나 디렉터리가 아님: {}",
            input_dir.display()
        );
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

    let mut total = 0usize;
    let mut ok = 0usize;
    let mut skip_other = 0usize;
    let mut err = 0usize;

    for req_path in &req_files {
        let name = req_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("?");
        let rel = req_path.strip_prefix(&input_dir).unwrap_or(req_path);

        if !name.starts_with("CTR_DRBG_") {
            skip_other += 1;
            println!("SKIP {} (CTR_DRBG 아님)", rel.display());
            continue;
        }
        total += 1;

        let text = match fs::read_to_string(req_path) {
            Ok(t) => t,
            Err(e) => {
                err += 1;
                eprintln!("ERR  {}: 파일 읽기 실패 — {}", rel.display(), e);
                continue;
            }
        };

        let req = match parse_drbg_req(&text) {
            Ok(r) => r,
            Err(e) => {
                err += 1;
                eprintln!("ERR  {}: 파싱 실패 — {}", rel.display(), e);
                continue;
            }
        };

        match run_drbg_req(&req) {
            Ok(rsp) => {
                let out_rel = rel.with_file_name(name.replace(".req", ".rsp"));
                let out_path = output_dir.join(&out_rel);
                if let Some(parent) = out_path.parent() {
                    if let Err(e) = fs::create_dir_all(parent) {
                        err += 1;
                        eprintln!("ERR  {}: 출력 디렉터리 생성 실패 — {}", rel.display(), e);
                        continue;
                    }
                }
                let rsp_text = write_drbg_rsp(&req, &rsp);
                if let Err(e) = fs::write(&out_path, rsp_text) {
                    err += 1;
                    eprintln!("ERR  {}: 출력 쓰기 실패 — {}", rel.display(), e);
                    continue;
                }
                ok += 1;
                println!("OK   {}", rel.display());
            }
            Err(e) => {
                err += 1;
                eprintln!("ERR  {}: {}", rel.display(), e);
            }
        }
    }

    println!();
    println!("=== CTR_DRBG 러너 결과 ===");
    println!(
        "  합계: total {} | ok {} | skip-other {} | err {}",
        total, ok, skip_other, err
    );

    if err > 0 {
        ExitCode::from(2)
    } else if ok == 0 {
        // 대상 0 건 — 경로를 잘못 준 경우 "합계 0, 종료 0" 으로 끝나지 않게 한다.
        eprintln!("오류: CTR_DRBG_*.req 가 하나도 없음 (입력 경로 확인)");
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

