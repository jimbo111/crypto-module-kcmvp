//! build.rs (무결성 측정 범위 수집 로직) 의 단위 시험 진입점.
//!
//! build script 는 cargo 가 테스트 대상으로 컴파일하지 않으므로, `#[path]` 로 모듈로 끌어와
//! build.rs 안의 `#[cfg(test)] mod tests` 를 `cargo test --test build_script` 로 실행한다.
//! (`include!` 는 build.rs 가 `//!` inner doc 으로 시작해 사용할 수 없다.)
#![allow(dead_code)]

#[path = "../build.rs"]
mod build_script;
