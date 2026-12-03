//! ECDH KCAVP `.req` → `.rsp` 일괄 러너 (NSR `<vendor>_kex_I_0` 형식, `--features kcavp`).
//!
//! 사용법:
//!   cargo run --release --features kcavp --bin ecdh_runner -- <input_dir> <output_dir>
//!
//! 입력 디렉터리 (재귀) 에서 `ECDH_(P-{224,256})_{KAKAT|KPG|PKV}.req` 처리. 다른 곡선
//! (B-233/283, K-233/283) 자동 SKIP — 우리 scope 외. 다른 알고리즘 (DH, AES, ...) 도 SKIP.
//! 심볼릭 링크는 따라가지 않는다.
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
use crypto_module::kcavp::ecdh::{
    parse_filename_ecdh, parse_kpg_count, parse_records_kakat, parse_records_pkv,
    run_kakat_p224, run_kakat_p256, run_kpg_p224_batch, run_kpg_p256_batch,
    run_pkv_p224, run_pkv_p256, write_rsp_kakat, write_rsp_kpg, write_rsp_pkv,
    EcdhCurve, EcdhFileSpec, EcdhKind,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("사용법: {} <input_dir> <output_dir>", args[0]);
        eprintln!("입력 디렉터리(재귀)에서 ECDH_(P-{{224,256}})_{{KAKAT|KPG|PKV}}.req 을 찾아 .rsp 생성.");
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

    let mut summary: HashMap<(EcdhCurve, EcdhKind), (usize, usize)> = HashMap::new();
    let mut total_skip_unsupported = 0;
    let mut total_skip_other = 0;
    let mut total_ok = 0;
    let mut total_err = 0;

    for req_path in &req_files {
        let name = req_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let rel_path = req_path.strip_prefix(&input_dir).unwrap_or(req_path);

        let spec = match parse_filename_ecdh(name) {
            Ok(s) => s,
            Err(e) => {
                if name.starts_with("ECDH_") {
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
                let entry = summary.entry((spec.curve, spec.kind)).or_insert((0, 0));
                entry.0 += 1;
                total_ok += 1;
                eprintln!("OK: {}", rel_path.display());
            }
            Err(e) => {
                let entry = summary.entry((spec.curve, spec.kind)).or_insert((0, 0));
                entry.1 += 1;
                total_err += 1;
                eprintln!("FAIL: {} — {e}", rel_path.display());
            }
        }
    }

    println!();
    println!("=== ECDH KCAVP 러너 결과 (NSR <vendor>_kex_I_0 형식) ===");
    let mut keys: Vec<_> = summary.keys().copied().collect();
    keys.sort_by_key(|(c, k)| (format!("{:?}", c), format!("{:?}", k)));
    for key in keys {
        let (ok, err) = summary[&key];
        println!("  {:?} / {:?}: 성공 {}  실패 {}", key.0, key.1, ok, err);
    }
    println!(
        "  합계: 성공 {} / 실패 {} / 미지원 SKIP {} / 다른카테고리 SKIP {}",
        total_ok, total_err, total_skip_unsupported, total_skip_other
    );

    exit_code_for(total_ok, total_err)
}


fn process_file(
    req_path: &Path,
    rel_path: &Path,
    output_dir: &Path,
    spec: EcdhFileSpec,
) -> Result<(), String> {
    let name = req_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "파일명을 UTF-8로 변환 실패".to_string())?;

    // KPG 의 .req 는 cp949 한국어 — UTF-8 strict 가 아닌 lossy 수용 (parse_kpg_count 가 ASCII 정수만 사용).
    let bytes = fs::read(req_path).map_err(|e| format!("파일 읽기 실패: {}", e))?;
    let text = String::from_utf8_lossy(&bytes).into_owned();

    let out_text = match spec.kind {
        EcdhKind::Kakat => {
            let records = parse_records_kakat(&text, spec.curve)?;
            if records.is_empty() {
                return Err(".req 에 KAKAT 레코드 없음".into());
            }
            let mut outputs = Vec::with_capacity(records.len());
            for r in &records {
                let out = match spec.curve {
                    EcdhCurve::P256 => run_kakat_p256(r)?,
                    EcdhCurve::P224 => run_kakat_p224(r)?,
                };
                outputs.push(out);
            }
            write_rsp_kakat(spec.curve, &records, &outputs)
        }
        EcdhKind::Kpg => {
            let n = parse_kpg_count(&text)?;
            let outputs = match spec.curve {
                EcdhCurve::P256 => run_kpg_p256_batch(n)?,
                EcdhCurve::P224 => run_kpg_p224_batch(n)?,
            };
            write_rsp_kpg(spec.curve, &outputs)
        }
        EcdhKind::Pkv => {
            let records = parse_records_pkv(&text, spec.curve)?;
            if records.is_empty() {
                return Err(".req 에 PKV 레코드 없음".into());
            }
            let results: Vec<_> = records.iter().map(|r| match spec.curve {
                EcdhCurve::P256 => run_pkv_p256(r),
                EcdhCurve::P224 => run_pkv_p224(r),
            }).collect();
            write_rsp_pkv(spec.curve, &records, &results)
        }
    };

    let out_rel = rel_path.with_file_name(name.replace(".req", ".rsp"));
    let out_path = output_dir.join(&out_rel);
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("출력 서브디렉터리 생성 실패: {}", e))?;
    }
    fs::write(&out_path, out_text).map_err(|e| format!("출력 쓰기 실패: {}", e))?;
    Ok(())
}
