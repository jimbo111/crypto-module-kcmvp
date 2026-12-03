//! FFDH KCAVP `.req` → `.rsp` 일괄 러너 (NSR `<vendor>_kex_I_0` 형식, P2048/P3072).
//!
//! 사용법:
//!   cargo run --release --features kcavp --bin dh_runner -- <input_dir> <output_dir>
//!
//! 입력 디렉터리 (재귀) 에서 `DH_(P{2048,3072})(Q{224,256})_{KAT|PGT|PVT}.req` 처리.
//! 다른 알고리즘 (ECDH, AES, ...) 자동 SKIP. 심볼릭 링크는 따라가지 않는다.
//!
//! 종료 코드: 0 = 대상 파일을 1개 이상 처리했고 실패 없음 / 1 = 실패가 있거나 처리 대상이
//! 0 건 (경로 오류 방지) / 2 = 인자·입출력 디렉터리 오류.
//!
//! 출력 형식: NSR `.sam` 과 byte-exact 매치 (CRLF, trailing convention 포함).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crypto_module::kcavp::cli::{collect_req_files, exit_code_for};
use crypto_module::kcavp::dh::{
    count_pgt_records, parse_filename_dh, parse_records_kat, parse_records_pvt,
    run_kat_record, run_pgt_records, run_pvt_record,
    write_rsp_kat, write_rsp_pgt, write_rsp_pvt,
    DhFileSpec, DhKind, DhVariant,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("사용법: {} <input_dir> <output_dir>", args[0]);
        eprintln!("입력 디렉터리(재귀)에서 DH_(P{{2048,3072}})(Q{{224,256}})_{{KAT|PGT|PVT}}.req 을 찾아 .rsp 생성.");
        return ExitCode::from(2);
    }
    let input_dir = PathBuf::from(&args[1]);
    let output_dir = PathBuf::from(&args[2]);

    if !input_dir.is_dir() {
        eprintln!("입력 디렉터리 아님: {}", input_dir.display());
        return ExitCode::from(2);
    }
    // 다른 러너(cli.rs)와 동일하게 패닉 대신 종료 코드 2.
    if let Err(e) = fs::create_dir_all(&output_dir) {
        eprintln!("오류: 출력 디렉터리 생성 실패: {}", e);
        return ExitCode::from(2);
    }

    let mut req_files = Vec::new();
    if let Err(e) = collect_req_files(&input_dir, &mut req_files) {
        eprintln!(".req 파일 수집 실패: {e}");
        return ExitCode::from(2);
    }
    req_files.sort(); // 처리·로그 순서를 OS 와 무관하게 고정

    let mut summary: HashMap<(DhVariant, DhKind), (usize, usize)> = HashMap::new();
    let mut total_skip_other = 0;
    let mut total_skip_unsupported = 0;
    let mut total_ok = 0;
    let mut total_err = 0;

    for req_path in &req_files {
        let name = req_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let rel_path = req_path.strip_prefix(&input_dir).unwrap_or(req_path);

        let spec = match parse_filename_dh(name) {
            Ok(s) => s,
            Err(e) => {
                if name.starts_with("DH_") {
                    eprintln!("SKIP (scope 외): {} — {e}", rel_path.display());
                    total_skip_unsupported += 1;
                } else {
                    total_skip_other += 1;
                }
                continue;
            }
        };

        match process_file(req_path, rel_path, &output_dir, spec) {
            Ok(_) => {
                let entry = summary.entry((spec.variant, spec.kind)).or_insert((0, 0));
                entry.0 += 1;
                total_ok += 1;
                eprintln!("OK: {}", rel_path.display());
            }
            Err(e) => {
                let entry = summary.entry((spec.variant, spec.kind)).or_insert((0, 0));
                entry.1 += 1;
                total_err += 1;
                eprintln!("FAIL: {} — {e}", rel_path.display());
            }
        }
    }

    eprintln!();
    eprintln!("=== Summary ===");
    let mut keys: Vec<_> = summary.keys().copied().collect();
    keys.sort_by_key(|(v, k)| (format!("{:?}", v), format!("{:?}", k)));
    for k in &keys {
        let (ok, err) = summary[k];
        eprintln!("  {:?} {:?}: OK {}, FAIL {}", k.0, k.1, ok, err);
    }
    eprintln!();
    eprintln!("Total OK={}, FAIL={}, SKIP(scope外)={}, SKIP(other algos)={}",
        total_ok, total_err, total_skip_unsupported, total_skip_other);
    exit_code_for(total_ok, total_err)
}

fn process_file(
    req_path: &Path,
    rel_path: &Path,
    output_dir: &Path,
    spec: DhFileSpec,
) -> Result<(), String> {
    // NSR kex .req 는 cp949 한국어 헤더를 포함할 수 있으므로 strict UTF-8 대신 lossy 수용
    // (ecdh_runner 와 동일 — 파싱은 ASCII hex/정수만 사용). strict read_to_string 은 cp949 에 실패.
    let bytes = fs::read(req_path).map_err(|e| format!("read failed: {e}"))?;
    let content = String::from_utf8_lossy(&bytes).into_owned();
    let rsp_text = match spec.kind {
        DhKind::Kat => {
            let records = parse_records_kat(&content, spec.variant)?;
            if records.is_empty() {
                return Err(format!("{}: KAT record 0개 — 빈 .rsp 생성 거부", rel_path.display()));
            }
            let mut outputs = Vec::with_capacity(records.len());
            for r in &records {
                outputs.push(run_kat_record(r, spec.variant)?);
            }
            write_rsp_kat(&outputs, spec.variant)
        }
        DhKind::Pvt => {
            let records = parse_records_pvt(&content, spec.variant)?;
            if records.is_empty() {
                return Err(format!("{}: PVT record 0개 — 빈 .rsp 생성 거부", rel_path.display()));
            }
            let mut outputs = Vec::with_capacity(records.len());
            for r in &records {
                outputs.push(run_pvt_record(r));
            }
            write_rsp_pvt(&outputs, spec.variant)
        }
        DhKind::Pgt => {
            // 헤더만 있고 record 없는 경우 default 10; 빈/손상 파일과 과대 개수는 Err.
            let count = count_pgt_records(&content, spec.variant)
                .map_err(|e| format!("{}: {e}", rel_path.display()))?;
            let outputs = run_pgt_records(count, spec.variant)?;
            write_rsp_pgt(&outputs, spec.variant)
        }
    };

    let out_rel = rel_path.with_extension("rsp");
    let out_path = output_dir.join(&out_rel);
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
    }
    fs::write(&out_path, rsp_text)
        .map_err(|e| format!("write: {e}"))?;
    Ok(())
}
