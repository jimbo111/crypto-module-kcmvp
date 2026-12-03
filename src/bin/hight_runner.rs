//! KCAVP HIGHT `.req` → `.rsp` 러너 (HIGHTVS).
//!
//! 사용법:
//!   cargo run --release --features kcavp --bin hight_runner -- <input_dir> <output_dir>
//!
//! `HIGHT_*.req`만 처리. AES/LEA/ARIA/SEED/GCM/SHA/DRBG는 SKIP.
//! 채점 매트릭스: 1 키 사이즈(128) × 8 모드(ECB/CBC/CFB1/8/32/64/OFB/CTR)
//! × 3 테스트(KAT/MMT/MCT) = **24 카테고리**.
//!
//! KAT/MMT 16 + MCT 8 = 24 카테고리 모두 처리 (MCT 는 `kcavp::hight_mct`,
//! `cli::run` → `mct::run_mct` 경유). 24/24 NSR PASS (2026-05-03).
//!
//! ⚠️ **GCM 카테고리 부재** — 8-byte 블록은 SP 800-38D §5.2.1.1 위반.
//! ⚠️ **CFB128 카테고리 부재** — segment ≤ 64bit 한계.

use std::path::PathBuf;
use std::process::ExitCode;

use crypto_module::kcavp::cli::run;
use crypto_module::kcavp::parser::Cipher;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("사용법: {} <input_dir> <output_dir>", args[0]);
        eprintln!("입력 디렉터리(재귀)에서 HIGHT_*.req만 찾아 .rsp 생성.");
        return ExitCode::from(2);
    }
    run(
        &PathBuf::from(&args[1]),
        &PathBuf::from(&args[2]),
        Some(Cipher::Hight),
        "HIGHTVS 러너 (HIGHT-128, KAT/MMT/MCT 24)",
    )
}
