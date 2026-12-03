//! KCMVP §10.6 — 모듈 이미지 integrity sidecar 스탬핑 도구.
//!
//! 빌드 후 실행: 배포할 모듈 공유객체(`libcrypto_module.so`/`.dylib`)를 HMAC-SHA-256
//! (임베드 integrity key) 로 계산해 `<image>.hmac` sidecar 를 생성한다.
//! 런타임 `power_on()` 이 같은 파일을 재계산해 대조 (`verify_located_image`).
//! 모듈 공유객체가 실행 이미지일 때 sidecar 가 없으면 power_on 은 실패한다
//! (`INTEGRITY_SIDECAR_REQUIRED`) — 납품 전에 반드시 스탬프하고, 파일 이름을 바꾸지 말 것.
//!
//! 스탬프 대상은 **`--features capi` 로 빌드한 공유객체**다 (기본 빌드의 cdylib 은 심볼을
//! export 하지 않아 공유 모듈로 쓸 수 없다). 이 도구는 `--features kcavp` 빌드에만 있고,
//! 그 빌드가 같은 target 디렉터리의 lib 을 다시 만들어 덮어쓰므로 **capi 산출물을 먼저 다른
//! 곳으로 복사한 뒤** 스탬프한다 (`scripts/check_capi.sh` 가 같은 순서로 한다).
//!
//! ```text
//! cargo build --release --locked --features capi     # libcrypto_module.so (C ABI 포함)
//! cp target/release/libcrypto_module.so /opt/module/
//! cargo run --release --features kcavp --bin integrity_stamp -- /opt/module/libcrypto_module.so
//! #  → /opt/module/libcrypto_module.so.hmac 기록 (로더가 쓰는 경로 옆에 둘 것)
//! ```

use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: {} <module-image-file>", args.first().map(String::as_str).unwrap_or("integrity_stamp"));
        return ExitCode::from(2);
    }
    match crypto_module::core::integrity::stamp_file_sidecar(Path::new(&args[1])) {
        Ok(sidecar) => {
            println!("integrity sidecar written: {}", sidecar.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("integrity_stamp failed: {e}");
            ExitCode::FAILURE
        }
    }
}
