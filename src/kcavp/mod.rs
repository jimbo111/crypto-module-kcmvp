//! KCAVP (.req → .rsp) 검증 도구. KCMVP 제출용 production 빌드에서는 비활성.
//!
//! 모듈 경계: 이 디렉터리의 어떤 코드도 `crypto_module` 라이브러리 API에 추가되지 않음.
//! 오직 `--features kcavp` 빌드에서만 컴파일되며, 외부 도구(국가보안연구소 채점기)와의
//! 인터페이스 어댑터일 뿐 암호 로직 자체는 `crate::core::*` (AES/LEA/ARIA/SEED/HIGHT,
//! SHA-2, ECDH, FFDH) 와 `crate::rng::drbg` 의 것을 그대로 호출한다.
//!
//! 러너 binary (`src/bin/`): `kcavp_runner` (블록암호 5 패밀리 통합) + 패밀리별
//! `lea_runner` / `aria_runner` / `seed_runner` / `hight_runner`, 그리고 `gcmvs_runner` /
//! `shavs_runner` / `drbg_runner` / `ecdh_runner` / `dh_runner`.

pub mod cli;
pub mod dh;
pub mod drbg;
pub mod ecdh;
pub mod gcmvs;
pub mod hight_mct;
pub mod mct;
pub mod parser;
pub mod runner;
pub mod shavs;
pub mod writer;
