//! KCAVP SEED `.req` → `.rsp` 러너 (SEEDVS).
//!
//! 사용법:
//!   cargo run --release --features kcavp --bin seed_runner -- <input_dir> <output_dir>
//!
//! `SEED-*.req`만 처리. AES/LEA/ARIA/HIGHT/GCM/SHA/DRBG는 SKIP.
//! 채점 매트릭스: 1 키 사이즈(128) × 8 모드(ECB/CBC/CFB1/8/64/128/OFB/CTR)
//! × 3 테스트(KAT/MMT/MCT) = **24 카테고리**.

use std::path::PathBuf;
use std::process::ExitCode;

use crypto_module::kcavp::cli::run;
use crypto_module::kcavp::parser::Cipher;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("사용법: {} <input_dir> <output_dir>", args[0]);
        eprintln!("입력 디렉터리(재귀)에서 SEED-*.req만 찾아 .rsp 생성.");
        return ExitCode::from(2);
    }
    run(
        &PathBuf::from(&args[1]),
        &PathBuf::from(&args[2]),
        Some(Cipher::Seed),
        "SEEDVS 러너 (SEED-128)",
    )
}
