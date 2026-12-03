//! KCAVP `.req` → `.rsp` 일괄 러너 (블록암호 5 패밀리 통합: AES + LEA + ARIA + SEED + HIGHT).
//!
//! 사용법:
//!   cargo run --release --features kcavp --bin kcavp_runner -- <input_dir> <output_dir>
//!
//! 입력 디렉터리(하위 디렉터리 포함)에서 `AES-*.req` / `LEA-*.req` / `ARIA-*.req` /
//! `SEED-*.req` / `HIGHT_*.req` 을 모두 찾아 같은 파일명으로 `<output_dir>`에 `.rsp`을 생성
//! (`cipher_filter = None` 은 5 패밀리 전부를 뜻한다). 입력의 서브디렉터리
//! 구조를 출력에 그대로 미러링. 그 외 파일(`GCM_*.req`, `SHA2-*.req`, `CTR_DRBG*.req`
//! 등)은 자동 SKIP — 각각 전용 러너 사용 (`gcmvs_runner` / `shavs_runner` / `drbg_runner`).
//!
//! 패밀리별로 분리된 binary가 필요하면 `lea_runner` / `aria_runner` / `seed_runner` /
//! `hight_runner` 사용.

use std::path::PathBuf;
use std::process::ExitCode;

use crypto_module::kcavp::cli::run;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("사용법: {} <input_dir> <output_dir>", args[0]);
        eprintln!("입력 디렉터리(재귀)에서 AES-/LEA-/ARIA-/SEED-/HIGHT_*.req을 찾아 .rsp 생성.");
        return ExitCode::from(2);
    }
    run(
        &PathBuf::from(&args[1]),
        &PathBuf::from(&args[2]),
        None, // 모든 패밀리 처리
        "KCAVP 통합 러너 (AES+LEA+ARIA+SEED+HIGHT)",
    )
}
