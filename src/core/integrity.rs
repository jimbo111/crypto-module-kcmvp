//! KCMVP §10.6 — Module integrity self-test.
//!
//! HMAC-SHA-256 (fixed embedded key) over canonical source bytes.
//! `power_on()` 의 첫 단계에서 호출 — 실패 시 `ErrorCritical` 영구 잠금.
//!
//! ## 빌드-시점 통합
//! `build.rs` 가 `src/**/*.rs` + `Cargo.toml` + `build.rs` + `Cargo.lock` 의 canonical
//! bytes 를 HMAC-SHA-256 으로 hash → `OUT_DIR/{canonical.bin, integrity.rs}`.
//! 이 모듈은 `include!` 매크로로 generated const 를 불러와 런타임 재계산.
//!
//! ## 보안 모델
//! - Key 는 **비밀이 아님** — embedded constant, 누구나 추출 가능.
//! - §10.6 의도: algorithm correctness + 우연한 corruption 감지.
//!   변조 방어가 아니라 storage flip / build 손상 / deploy 실수 detection.
//! - 동시에 KCMVP §10.2 의 KAT 일부 (HMAC + SHA-256 의 known-answer test) 도 충족.
//!
//! ## 분리된 ct_eq
//! `mac.rs` 의 ct_eq 는 module-private. integrity 도 constant-time 필요 하므로
//! 자체 helper 보유 (32-byte fixed length 전용 — 더 단순).

use std::path::{Path, PathBuf};

use crate::core::mac::{hmac_sha256, HmacSha256};

// 빌드-시점 생성물 — `MODULE_INTEGRITY_HMAC: [u8; 32]` + `MODULE_SOURCE_CANONICAL: &[u8]`
// + `INTEGRITY_HMAC_KEY: [u8; 32]`.
//
// KCMVP §10.6 무결성 키 `INTEGRITY_HMAC_KEY` 는 **build.rs 가 유일한 정의처**다 — 예전에는
// 같은 리터럴을 여기와 build.rs 두 곳에 적고 주석으로만 동기화해, 한쪽만 바뀌면 모든
// power_on 이 INTEGRITY_FAILURE 로 잠길 수 있었다. 이제 build.rs 가 HMAC 계산에 쓴 바로 그
// 바이트를 생성 파일로 내보낸다 (비공개 const — 모듈 밖으로 노출되지 않음).
// 비밀 아님 — algorithm correctness 검증 목적.
include!(concat!(env!("OUT_DIR"), "/integrity.rs"));

/// 모듈 무결성 검증 — `power_on()` 의 첫 자가시험.
/// 성공 → `Ok(())`. 실패 → `Err("INTEGRITY_FAILURE")` → 호출자가 ErrorCritical 전이.
pub fn verify_module_integrity() -> Result<(), &'static str> {
    let computed = hmac_sha256(&INTEGRITY_HMAC_KEY, MODULE_SOURCE_CANONICAL)
        .map_err(|_| "INTEGRITY_HMAC_INIT_FAIL")?;
    if ct_eq_32(&computed, &MODULE_INTEGRITY_HMAC) {
        Ok(())
    } else {
        Err("INTEGRITY_FAILURE")
    }
}

/// Constant-time equality for 32-byte arrays.
/// branch / early-exit 없음 — timing side-channel 방어.
#[inline]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}

// =============================================================================
// KCMVP §10.6 — 컴파일된 모듈 이미지(.so/.dylib) 무결성 (binary image integrity)
// =============================================================================
//
// `verify_module_integrity()` (위) 는 빌드 시 임베드된 **소스 canonical 바이트**를 HMAC —
// 소스 손상/누락 감지 + HMAC/SHA-256 algorithm KAT 겸용이나, 컴파일된 `.text` 의 바이너리
// 패치는 감지 못한다. 아래 계층은 배포된 **모듈 공유객체 파일 자체**를 HMAC 해 실제 이미지
// 변조를 감지한다.
//
// 순환성 회피: 파일의 HMAC 을 같은 파일 안에 임베드할 수 없으므로 기대 HMAC 은 **sidecar
// 파일**(`<image>.hmac`)로 관리한다 — 빌드 후 `integrity_stamp` 도구가 생성.
//
// 자기 위치 파악: `dladdr()` 로 이 모듈 코드를 담은 공유객체 경로를 얻는다. 정적 rlib 링크
// (테스트/단일 바이너리)에선 호스트 실행파일 경로가 나오므로, 이 계층은 모듈을 **cdylib** 로
// 배포할 때 의미가 있다. 자기위치 실패는 fallback (소스 canonical 검사가 커버).
// sidecar 부재의 의미는 빌드에 따라 다르다 (`verify_located_image` 참고):
// - 기본 빌드: 실행 중인 이미지의 **이름**이 모듈 공유객체일 때만 실패 (`is_module_shared_object`).
// - `--features capi` 빌드 (공유 모듈로 납품되는 빌드): 실행 중인 이미지가 **프로세스의 주
//   실행파일이 아니면** 이름과 무관하게 실패 (`is_main_executable`).

const SIDECAR_SUFFIX: &str = ".hmac";

/// 파일 내용을 스트리밍하며 HMAC-SHA-256(integrity key) 계산.
pub fn hmac_file(path: &Path) -> Result<[u8; 32], &'static str> {
    let mut f = std::fs::File::open(path).map_err(|_| "INTEGRITY_FILE_OPEN")?;
    hmac_reader(&mut f)
}

/// reader 를 끝까지 스트리밍하며 HMAC-SHA-256(integrity key) 계산.
fn hmac_reader<R: std::io::Read>(r: &mut R) -> Result<[u8; 32], &'static str> {
    // 제자리 초기화/종료 — by-value `new()` / `finalize(self)` 는 키 패드 사본을 호출자
    // 프레임에 남긴다 (HMK-2 와 같은 종류).
    let mut mac = HmacSha256::blank();
    mac.init_in_place(&INTEGRITY_HMAC_KEY).map_err(|_| "INTEGRITY_HMAC_INIT_FAIL")?;
    let mut buf = [0u8; 8192];
    loop {
        let n = match r.read(&mut buf) {
            Ok(n) => n,
            // EINTR 은 일시적 조건 (시그널 전달) — `File::read` 는 자동 재시도하지 않는다.
            // 여기서 실패로 처리하면 power_on 이 영구 ErrorCritical 로 떨어지므로 재시도.
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("INTEGRITY_FILE_READ"),
        };
        if n == 0 {
            break;
        }
        mac.update(&buf[..n]);
    }
    Ok(mac.finalize_in_place())
}

/// `<path>` 옆의 sidecar 경로(`<path>.hmac`).
fn sidecar_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(SIDECAR_SUFFIX);
    PathBuf::from(s)
}

/// sidecar 를 **최대 33 byte** 만 읽는다 (정상 32 byte + 초과 여부 판별용 1 byte).
///
/// 과거의 `std::fs::read` 는 상한이 없어, sidecar 자리에 거대한 파일·장치·FIFO 가 놓이면
/// power_on 이 상태 쓰기 락을 쥔 채 멈추거나 메모리를 소진했다. 일반 파일이 아니면 읽지 않고
/// 거부한다 (열기 전과 연 뒤에 각각 확인).
/// NotFound 만 부재(`INTEGRITY_SIDECAR_MISSING`), 그 밖은 모두 읽기 실패 (fail-closed).
fn read_sidecar_bounded(sidecar: &Path) -> Result<Vec<u8>, &'static str> {
    use std::io::Read;
    fn classify(e: std::io::Error) -> &'static str {
        if e.kind() == std::io::ErrorKind::NotFound {
            "INTEGRITY_SIDECAR_MISSING"
        } else {
            "INTEGRITY_SIDECAR_READ"
        }
    }
    if !std::fs::metadata(sidecar).map_err(classify)?.is_file() {
        return Err("INTEGRITY_SIDECAR_READ");
    }
    let f = std::fs::File::open(sidecar).map_err(classify)?;
    if !f.metadata().map_err(|_| "INTEGRITY_SIDECAR_READ")?.is_file() {
        return Err("INTEGRITY_SIDECAR_READ");
    }
    let mut buf = Vec::with_capacity(33);
    f.take(33).read_to_end(&mut buf).map_err(|_| "INTEGRITY_SIDECAR_READ")?;
    Ok(buf)
}

/// 지정 이미지 파일을 그 sidecar(`<path>.hmac`)와 대조. 상수시간 비교.
/// 이미지 못 읽음/ sidecar 부재·형식오류 → 특정 Err; HMAC 불일치 → `INTEGRITY_BINARY_FAILURE`.
pub fn verify_image_at(path: &Path) -> Result<(), &'static str> {
    let sidecar = sidecar_path(path);
    // `Path::exists()` 는 모든 metadata 오류(ELOOP, EACCES, I/O 오류 …)를 false 로 뭉개므로
    // "있지만 읽을 수 없는" sidecar 가 부재로 분류되어 이미지 검사가 생략됐다 (fail-open).
    // 한 번만 읽고 오류 종류로 분류한다 — NotFound 만 부재, 나머지는 읽기 실패 (fail-closed).
    // 검사-후-사용(exists → read) 경합도 함께 사라진다.
    let expected = read_sidecar_bounded(&sidecar)?;
    if expected.len() != 32 {
        return Err("INTEGRITY_SIDECAR_LEN");
    }
    let computed = hmac_file(path)?;
    let mut exp = [0u8; 32];
    exp.copy_from_slice(&expected);
    if ct_eq_32(&computed, &exp) {
        Ok(())
    } else {
        Err("INTEGRITY_BINARY_FAILURE")
    }
}

/// 이미지 파일의 HMAC 을 계산해 `<path>.hmac` sidecar 로 기록. 빌드 후 stamping 도구용.
/// 운영 모듈은 검증만 수행 — 스탬핑은 `kcavp` 빌드의 `integrity_stamp` 도구 전용.
#[cfg(any(test, feature = "kcavp"))]
pub fn stamp_file_sidecar(path: &Path) -> Result<PathBuf, &'static str> {
    let hmac = hmac_file(path)?;
    let sidecar = sidecar_path(path);
    std::fs::write(&sidecar, hmac).map_err(|_| "INTEGRITY_SIDECAR_WRITE")?;
    Ok(sidecar)
}

/// 이 모듈 코드를 담은 공유객체(.so/.dylib) 경로를 `dladdr` 로 조회 (Unix).
/// 정적 링크 시 호스트 실행파일 경로. 조회 실패 시 `None`.
#[cfg(unix)]
pub fn locate_self() -> Option<PathBuf> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;

    #[repr(C)]
    struct DlInfo {
        dli_fname: *const core::ffi::c_char,
        dli_fbase: *mut core::ffi::c_void,
        dli_sname: *const core::ffi::c_char,
        dli_saddr: *mut core::ffi::c_void,
    }
    extern "C" {
        fn dladdr(addr: *const core::ffi::c_void, info: *mut DlInfo) -> core::ffi::c_int;
    }

    let anchor = locate_self as *const core::ffi::c_void;
    let mut info = DlInfo {
        dli_fname: core::ptr::null(),
        dli_fbase: core::ptr::null_mut(),
        dli_sname: core::ptr::null(),
        dli_saddr: core::ptr::null_mut(),
    };
    // SAFETY: 유효 함수 포인터 + out-param 전달. 실패 시 0 반환, dli_fname 널 가능.
    let rc = unsafe { dladdr(anchor, &mut info) };
    if rc == 0 || info.dli_fname.is_null() {
        return None;
    }
    // SAFETY: 성공 시 dli_fname 은 유효 NUL-종단 C 문자열 (dladdr 계약).
    let cstr = unsafe { CStr::from_ptr(info.dli_fname) };
    let path = PathBuf::from(std::ffi::OsStr::from_bytes(cstr.to_bytes()));

    // ⚠️ **절대경로 강제 (S-5, 2026-08-26)**
    //
    // glibc `_dl_addr` 는 **주 실행파일**에 대해 `dli_fname` 을 `argv[0]` 그대로 돌려준다.
    // PATH 로 실행된 프로그램(`myapp`)이면 이 값은 **cwd 상대경로**이며, 그 경우
    // `File::open` 이 프로세스 cwd 기준으로 열리므로:
    //   - cwd 에 쓰기 가능한 공격자가 `./myapp` + `./myapp.hmac` 를 심어 **실제 로드된
    //     모듈이 아닌 다른 파일**을 측정하게 만들 수 있고(무결성 시험 무력화),
    //   - 또는 위조 sidecar 로 정상 기동을 영구 ErrorCritical 로 떨어뜨릴 수 있다(DoS).
    //
    // 상대경로는 신뢰할 수 없으므로 `None` 을 반환한다 → 호출자가 소스 canonical
    // 검사로 fallback (측정 대상을 못 찾은 것과 동일 취급, 잘못된 대상 측정 금지).
    // 단, 모듈 자신의 공유객체가 상대경로로 로드된 경우는 예외 — `classify_self_path_with` 참조.
    classify_self_path_with(path, cfg!(feature = "capi"))
}

/// `dladdr` 가 돌려준 경로의 분류.
/// - 절대경로: 그대로 (측정 대상).
/// - 상대경로 **호스트 실행파일**: `None` (종전 동작 — 소스 검사로 fallback).
/// - 상대경로 **모듈 공유객체** (`dlopen("./libcrypto_module.so")`, 상대 rpath 등): 버리지
///   않고 넘긴다. 버리면 "자기 위치 실패" 로 분류되어 sidecar 필수 정책을 우회한다
///   (미검증·패치된 납품 이미지가 소스 검사만으로 통과). `verify_located_image` 가
///   이 경로를 **읽지 않고** `INTEGRITY_MODULE_PATH_RELATIVE` 로 거부한다.
/// - `capi_build`: 어떤 상대경로도 버리지 않는다. 이름을 바꾼 공유객체가 상대경로로 로드되면
///   이름으로는 호스트와 구분할 수 없다 — 버리면 fallback 으로 빠져나간다. 주 실행파일인지는
///   `verify_located_image_with` 가 장치+inode 로 판정한다.
fn classify_self_path_with(path: PathBuf, capi_build: bool) -> Option<PathBuf> {
    if capi_build || path.is_absolute() || is_module_shared_object(&path) {
        Some(path)
    } else {
        None
    }
}

/// 파일의 (장치, inode). 알 수 없으면 (metadata 오류, 비-Unix) `None`.
#[cfg(unix)]
fn file_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}
#[cfg(not(unix))]
fn file_identity(_: &Path) -> Option<(u64, u64)> {
    None
}

/// 찾아낸 이미지가 **프로세스의 주 실행파일**인가 — 순수 판정.
///
/// 인자는 각각 찾아낸 이미지 (`locate_self()`) 와 `std::env::current_exe()` 의 (장치, inode),
/// metadata 를 얻지 못했으면 `None`. 둘 다 알려져 있고 같을 때만 참 — **어느 한쪽이라도
/// 알 수 없으면 주 실행파일이 아닌 것으로 본다** (fail-closed: sidecar 필수 쪽으로 기운다).
pub(crate) fn is_main_executable(located: Option<(u64, u64)>, current_exe: Option<(u64, u64)>) -> bool {
    matches!((located, current_exe), (Some(a), Some(b)) if a == b)
}

/// `[lib] name` (Cargo.toml) 에서 나오는 모듈 공유객체의 이름 줄기.
const MODULE_SO_PREFIX: &str = "libcrypto_module";
const MODULE_DLL_NAME: &str = "crypto_module.dll";

/// `s` 가 비었거나 `.<숫자>` 의 반복(`.1`, `.1.2.3`)인가 — 공유객체 버전 접미사.
fn is_version_suffix(s: &str) -> bool {
    s.is_empty()
        || s.strip_prefix('.').map_or(false, |v| {
            v.split('.').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        })
}

/// cargo 가 `deps/` 산출물에 붙이는 `-<소문자 16진 16 자리>` 가 맨 앞에 있으면 떼어 낸다.
fn strip_cargo_hash(s: &str) -> &str {
    match (s.strip_prefix('-'), s.get(1..17), s.get(17..)) {
        (Some(_), Some(hash), Some(rest))
            if hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) => rest,
        _ => s,
    }
}

/// 이 경로의 **파일 이름**이 모듈 자신의 공유객체(cdylib)인가. 순수 함수 — 파일을 보지 않는다.
///
/// 맞는 이름: `libcrypto_module.so[.N…]`, `libcrypto_module[.N…].dylib`, `crypto_module.dll`
/// (dll 만 대소문자 무시), 그리고 `lib` 접두 + cargo 해시 (`libcrypto_module-<16 hex>.so`).
///
/// 판정 기준 — 틀렸을 때의 비용이 방향마다 다르다:
/// - 모듈 공유객체를 호스트로 오판 → 검증 안 된 납품 이미지가 통과 (fail-open).
/// - 호스트를 모듈 공유객체로 오판 → sidecar 를 둘 수 없는 정상 호스트가 영구 잠김.
/// `lib….so`/`.dylib` 꼴은 실행파일일 수 없으므로 버전 접미사·cargo 해시가 붙은 것까지
/// 모듈로 본다 (해시가 붙어도 같은 빌드 산출물 — 통과시키면 fail-open). 반대로
/// `libcrypto_module_ffi.so`, `libcrypto_module-ffi.so` 처럼 **다른 이름**은 모듈을 정적으로
/// 품은 래퍼(호스트)일 수 있으므로 모듈로 보지 않는다 — 해시는 정확히 소문자 16진 16 자리만.
/// `lib` 접두가 없는 `crypto_module-<hash>` 는 cargo 시험 바이너리(정적 링크 호스트)다.
/// **이름 기반 판정의 한계**: 다른 이름 (`libcmx.so` 등) 의 공유객체는 호스트로 분류된다.
/// 그래서 공유 모듈로 납품되는 `--features capi` 빌드는 이 함수로 sidecar 필수 여부를
/// 정하지 않는다 — "주 실행파일이 아니면 필수" (`is_main_executable`, 이름 무관). 이름
/// 규칙은 **기본 빌드에만** 남아 있고, 기본 빌드의 cdylib 은 export 가 없어 로드되지 않는다.
pub fn is_module_shared_object(path: &Path) -> bool {
    let name = match path.file_name().and_then(|n| n.to_str()) {
        Some(n) => n,
        None => return false, // 이름 없음 / UTF-8 아님 — 모듈 이름(ASCII)일 수 없다.
    };
    if name.eq_ignore_ascii_case(MODULE_DLL_NAME) {
        return true;
    }
    let rest = match name.strip_prefix(MODULE_SO_PREFIX) {
        Some(r) => strip_cargo_hash(r),
        None => return false,
    };
    if let Some(ver) = rest.strip_prefix(".so") {
        return is_version_suffix(ver); // ELF: libcrypto_module.so[.1[.2…]]
    }
    if let Some(ver) = rest.strip_suffix(".dylib") {
        return is_version_suffix(ver); // Mach-O: libcrypto_module[.1].dylib
    }
    false
}

/// 찾아낸 실행 이미지(`locate_self()` 결과)를 sidecar 와 대조하고, sidecar 부재의 의미를 정한다.
///
/// 공통:
/// - `None` → `INTEGRITY_SELF_LOCATE_FAIL` (호출자가 소스 측정으로 fallback).
/// - sidecar 가 있으면 항상 측정한다 → `Ok` / `INTEGRITY_BINARY_FAILURE` / sidecar 형식 오류.
///
/// **sidecar 부재** 의 판정은 빌드마다 다르다:
///
/// | 빌드 | 부재가 허용되는 경우 (`INTEGRITY_SIDECAR_MISSING` → fallback) | 그 밖 |
/// |---|---|---|
/// | 기본 | 파일 **이름**이 모듈 공유객체가 아님 (`is_module_shared_object`) | `INTEGRITY_SIDECAR_REQUIRED` |
/// | `--features capi` | 찾아낸 이미지가 **프로세스의 주 실행파일** (장치+inode 가 `current_exe()` 와 같음) | `INTEGRITY_SIDECAR_REQUIRED` |
///
/// capi 빌드는 공유 모듈로 납품될 수 있는 빌드다. 모듈 코드가 주 실행파일 안에 있다면
/// 정적으로 링크된 것이고 (Rust 호스트, `tests/capi.rs`), 임의의 호스트 실행파일에는
/// sidecar 가 있을 수 없으므로 fallback 한다. 그 밖의 모든 경우 — 모듈 코드가 로드된
/// 공유객체 안에 있다 — 는 **파일 이름과 무관하게** sidecar 가 있어야 한다. 이름을 바꾼
/// 이미지 (`libcmx.so`) 가 sidecar 없이 통과하던 fail-open 이 이것으로 닫힌다.
/// `current_exe()` 나 metadata 를 얻지 못하면 주 실행파일이 아닌 것으로 본다 (fail-closed).
///
/// 상대경로: 기본 빌드는 이름이 모듈 공유객체일 때, capi 빌드는 주 실행파일이 아닐 때
/// 읽지 않고 `INTEGRITY_MODULE_PATH_RELATIVE` (cwd 기준으로 열면 실제 로드된 이미지가 아닌
/// 파일을 측정할 수 있다). capi 빌드에서 상대경로가 주 실행파일이면 종전처럼 측정하지 않고
/// `INTEGRITY_SELF_LOCATE_FAIL` (fallback).
///
/// 운영 주의:
/// - sidecar 는 `<located>.hmac` — **로더가 쓴 경로 옆**에서 찾는다. 심볼릭 링크
///   (`libcrypto_module.so → libcrypto_module.so.1.0.0`) 로 설치했다면 링크 경로 옆에
///   sidecar 가 있어야 한다. 없으면 `INTEGRITY_SIDECAR_REQUIRED` (fail-closed).
/// - 남아 있는 fail-open (이 함수 밖): `locate_self()` 가 `None` 을 돌려주는 경우 (dladdr
///   실패) 와 비-Unix 빌드 (자기 위치 조회 없음) 는 이미지 측정 없이 소스 검사만 한다.
/// - capi 빌드의 정적 링크 호스트는 실행 중 자기 실행파일이 지워지거나 교체되면
///   (`current_exe()` 가 다른 inode) power_on 이 `INTEGRITY_SIDECAR_REQUIRED` 로 실패한다.
pub fn verify_located_image(located: Option<&Path>) -> Result<(), &'static str> {
    let capi_build = cfg!(feature = "capi");
    // 주 실행파일의 (장치, inode) — capi 규칙에서만 쓴다. 실패는 None (fail-closed).
    let main_exe = if capi_build {
        std::env::current_exe().ok().and_then(|exe| file_identity(&exe))
    } else {
        None
    };
    verify_located_image_with(located, capi_build, main_exe)
}

/// `verify_located_image` 본체 — 빌드 종류와 주 실행파일의 (장치, inode) 를 인자로 받아
/// 두 규칙을 어느 빌드에서나 시험할 수 있다.
fn verify_located_image_with(
    located: Option<&Path>,
    capi_build: bool,
    main_exe: Option<(u64, u64)>,
) -> Result<(), &'static str> {
    let path = located.ok_or("INTEGRITY_SELF_LOCATE_FAIL")?;
    if capi_build {
        let is_main = is_main_executable(file_identity(path), main_exe);
        if !path.is_absolute() {
            // 상대경로는 측정하지 않는다. 주 실행파일이면 종전대로 fallback, 아니면 거부.
            return Err(if is_main { "INTEGRITY_SELF_LOCATE_FAIL" } else { "INTEGRITY_MODULE_PATH_RELATIVE" });
        }
        return match verify_image_at(path) {
            Err("INTEGRITY_SIDECAR_MISSING") if !is_main => Err("INTEGRITY_SIDECAR_REQUIRED"),
            other => other,
        };
    }
    // 기본 빌드 — 이름 기반 규칙 (종전 동작 그대로).
    // 상대경로 모듈 공유객체: cwd 기준으로 열면 실제 로드된 이미지가 아닌 파일을 측정할 수
    // 있으므로 열지 않는다. fallback 도 하지 않는다 (fail-closed).
    if !path.is_absolute() && is_module_shared_object(path) {
        return Err("INTEGRITY_MODULE_PATH_RELATIVE");
    }
    match verify_image_at(path) {
        Err("INTEGRITY_SIDECAR_MISSING") if is_module_shared_object(path) => {
            Err("INTEGRITY_SIDECAR_REQUIRED")
        }
        other => other,
    }
}

/// KCMVP §10.6 — 배포된 모듈 이미지 무결성. `locate_self()` 로 자기 공유객체를 찾아
/// sidecar 와 대조 (`verify_located_image`). 위치 실패 / 정적 링크 호스트의 sidecar 부재는
/// 그대로 반환 → 호출자가 소스 canonical 검사로 fallback. 나머지 오류는 ErrorCritical.
#[cfg(all(unix, any(test, feature = "kcavp")))] // power_on 은 verify_located_image 를 직접 쓴다
pub fn verify_self_binary_integrity() -> Result<(), &'static str> {
    verify_located_image(locate_self().as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 정상 경로: 우리 build.rs 가 계산한 expected HMAC 과 런타임 재계산 일치.
    /// 이 테스트가 실패 = build.rs 와 mac.rs hmac_sha256 의 구현이 발산.
    #[test]
    fn verify_succeeds_on_unmodified_module() {
        assert!(verify_module_integrity().is_ok(),
            "build.rs HMAC 과 runtime HMAC 발산 — 알고리즘 불일치");
    }

    /// ST-11: 무결성 키 값 고정 (v1). 키의 정의 위치가 바뀌어도 값은 같아야 한다 —
    /// 값이 달라지면 이미 배포된 sidecar 가 전부 무효가 된다.
    #[test]
    fn integrity_key_value_is_v1() {
        assert_eq!(&INTEGRITY_HMAC_KEY[..], &b"kcmvp-crypto-module-integrity-v1"[..]);
    }

    /// embedded constants 메타데이터 sanity.
    #[test]
    fn embedded_constants_well_formed() {
        assert_eq!(MODULE_INTEGRITY_HMAC.len(), 32, "HMAC must be 32 bytes (SHA-256 output)");
        assert!(MODULE_SOURCE_CANONICAL.len() > 1_000,
            "canonical bytes 너무 작음 ({} bytes) — build.rs 가 source 수집 실패 의심", MODULE_SOURCE_CANONICAL.len());
        assert!(MODULE_SOURCE_CANONICAL.len() < 100_000_000,
            "canonical bytes 너무 큼 ({} bytes) — 사고", MODULE_SOURCE_CANONICAL.len());
    }

    /// 임베드된 측정 대상의 끝이 workspace Cargo.lock 항목이다 — 해소된 의존성 버전이
    /// power_on 이 검증하는 바이트에 실제로 들어 있다 (build.rs 와 런타임의 일치 확인).
    #[test]
    fn embedded_canonical_ends_with_cargo_lock() {
        let lock: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock"));
        let mut tail = b"\nCargo.lock\n".to_vec();
        tail.extend_from_slice(lock);
        tail.push(b'\n');
        assert!(MODULE_SOURCE_CANONICAL.ends_with(&tail));
    }

    /// HMAC 알고리즘이 key 변경에 sensitive — 변조 detect.
    #[test]
    fn wrong_key_produces_different_hmac() {
        let wrong_key = b"WRONG-key-different-from-real!!!"; // 32 bytes, ≠ real
        let wrong = hmac_sha256(wrong_key, MODULE_SOURCE_CANONICAL)
            .expect("hmac_sha256 with 32-byte key");
        assert!(!ct_eq_32(&wrong, &MODULE_INTEGRITY_HMAC),
            "다른 키로 동일 결과 — HMAC algorithm 결함");
    }

    /// HMAC 알고리즘이 data 변경에 sensitive — corruption detect.
    #[test]
    fn tampered_canonical_produces_different_hmac() {
        let mut tampered = MODULE_SOURCE_CANONICAL.to_vec();
        tampered[0] ^= 0xFF;
        let mac = hmac_sha256(&INTEGRITY_HMAC_KEY, &tampered)
            .expect("hmac_sha256 ok");
        assert!(!ct_eq_32(&mac, &MODULE_INTEGRITY_HMAC),
            "byte 변조 미감지 — HMAC algorithm 결함");
    }

    /// ct_eq_32 동작 검증 — equal/diff 양방향.
    #[test]
    fn ct_eq_32_correctness() {
        let a = [0u8; 32];
        let b = [0u8; 32];
        assert!(ct_eq_32(&a, &b), "equal arrays must compare equal");
        let mut c = [0u8; 32];
        c[31] = 1;
        assert!(!ct_eq_32(&a, &c), "different arrays must compare not-equal");
        c[0] = 1;
        c[31] = 0;
        assert!(!ct_eq_32(&a, &c), "front-byte difference must be detected");
    }

    // --- 바이너리 이미지 무결성 (§10.6) ---

    // 프로세스·테스트별 고유 임시 파일 경로 (병렬 실행 충돌 방지).
    fn tmp_path(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("kcmvp_integrity_{}_{}", std::process::id(), tag));
        p
    }

    #[test]
    fn hmac_file_matches_in_memory() {
        let path = tmp_path("hmac_file");
        let content = b"module image bytes \x00\x01\x02 arbitrary";
        std::fs::write(&path, content).unwrap();
        let from_file = hmac_file(&path).unwrap();
        let in_mem = hmac_sha256(&INTEGRITY_HMAC_KEY, content).unwrap();
        assert_eq!(from_file, in_mem, "파일 스트리밍 HMAC == 인메모리 HMAC");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn verify_image_at_roundtrip_and_tamper() {
        let path = tmp_path("roundtrip");
        std::fs::write(&path, b"v1 compiled module image").unwrap();
        let _sidecar = stamp_file_sidecar(&path).unwrap();
        assert!(verify_image_at(&path).is_ok(), "스탬프 직후 검증 통과");

        // 이미지 변조 → 불일치 감지.
        std::fs::write(&path, b"v1 compiled module image!").unwrap();
        assert_eq!(
            verify_image_at(&path),
            Err("INTEGRITY_BINARY_FAILURE"),
            "바이너리 패치(1 byte 추가) 감지"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(sidecar_path(&path));
    }

    #[test]
    fn verify_image_at_missing_sidecar() {
        let path = tmp_path("no_sidecar");
        std::fs::write(&path, b"image without sidecar").unwrap();
        assert_eq!(verify_image_at(&path), Err("INTEGRITY_SIDECAR_MISSING"));
        let _ = std::fs::remove_file(&path);
    }

    /// 첫 `fail_first` 회 read 는 지정 오류, 그 뒤로는 data 를 작은 조각으로 내주는 reader.
    struct FlakyReader<'a> {
        data: &'a [u8],
        fail_first: usize,
        kind: std::io::ErrorKind,
    }
    impl std::io::Read for FlakyReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.fail_first > 0 {
                self.fail_first -= 1;
                return Err(std::io::Error::from(self.kind));
            }
            let n = self.data.len().min(buf.len()).min(7);
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    /// ST-02: EINTR(`Interrupted`) 는 일시적 조건 — 재시도해야 하며 HMAC 결과는 동일해야 한다.
    #[test]
    fn hmac_reader_retries_on_interrupted() {
        let data = b"module image bytes read across an interrupted syscall";
        let mut r = FlakyReader { data, fail_first: 2, kind: std::io::ErrorKind::Interrupted };
        assert_eq!(hmac_reader(&mut r), Ok(hmac_sha256(&INTEGRITY_HMAC_KEY, data).unwrap()));
    }

    /// ST-02: 그 밖의 read 오류는 여전히 실패 (fail-closed).
    #[test]
    fn hmac_reader_other_error_is_fatal() {
        let mut r = FlakyReader { data: b"x", fail_first: 1, kind: std::io::ErrorKind::Other };
        assert_eq!(hmac_reader(&mut r), Err("INTEGRITY_FILE_READ"));
    }

    /// ST-03: sidecar 가 **존재하지만 읽을 수 없는** 경우(자기참조 symlink → ELOOP)를
    /// "부재" 로 취급하면 power_on 이 이미지 검사를 건너뛴다 (fail-open). 부재가 아니라
    /// 읽기 실패로 분류되어야 한다.
    #[cfg(unix)]
    #[test]
    fn verify_image_at_unreadable_sidecar_is_not_missing() {
        let path = tmp_path("loop_sidecar");
        std::fs::write(&path, b"image with unreadable sidecar").unwrap();
        let sidecar = sidecar_path(&path);
        let _ = std::fs::remove_file(&sidecar);
        std::os::unix::fs::symlink(&sidecar, &sidecar).unwrap();
        let got = verify_image_at(&path);
        let _ = std::fs::remove_file(&sidecar);
        let _ = std::fs::remove_file(&path);
        assert_eq!(got, Err("INTEGRITY_SIDECAR_READ"));
    }

    /// sidecar 자리에 일반 파일이 아닌 것(끝없는 장치, FIFO)이 있으면 읽지 않고 거부한다.
    /// 상한 없는 `fs::read` 는 power_on 이 상태 쓰기 락을 쥔 채 멈추거나 메모리를 소진했다.
    #[cfg(unix)]
    #[test]
    fn verify_image_at_non_regular_sidecar_is_rejected_without_reading() {
        let path = tmp_path("devzero_sidecar");
        std::fs::write(&path, b"image with endless sidecar").unwrap();
        let sidecar = sidecar_path(&path);
        let _ = std::fs::remove_file(&sidecar);
        std::os::unix::fs::symlink("/dev/zero", &sidecar).unwrap();
        let got = verify_image_at(&path);
        let _ = std::fs::remove_file(&sidecar);
        let _ = std::fs::remove_file(&path);
        assert_eq!(got, Err("INTEGRITY_SIDECAR_READ"));
    }

    /// 32 byte 보다 긴 sidecar 는 전체를 읽지 않고 길이 오류.
    #[test]
    fn verify_image_at_oversized_sidecar_is_len_error() {
        let path = tmp_path("big_sidecar");
        std::fs::write(&path, b"image with oversized sidecar").unwrap();
        let sidecar = sidecar_path(&path);
        std::fs::write(&sidecar, vec![0u8; 4096]).unwrap();
        let got = verify_image_at(&path);
        let _ = std::fs::remove_file(&sidecar);
        let _ = std::fs::remove_file(&path);
        assert_eq!(got, Err("INTEGRITY_SIDECAR_LEN"));
        assert_eq!(read_sidecar_bounded(&sidecar_path(&tmp_path("absent"))).err(), Some("INTEGRITY_SIDECAR_MISSING"));
    }

    // --- sidecar 필수 여부 (모듈 자신의 공유객체일 때만) ---

    /// 이름만으로 판정하는 순수 함수 — 파일 시스템을 보지 않는다.
    #[test]
    fn is_module_shared_object_name_table() {
        let yes = [
            "/opt/kcmvp/lib/libcrypto_module.so",
            "/opt/kcmvp/lib/libcrypto_module.so.1",
            "/opt/kcmvp/lib/libcrypto_module.so.1.2.3",
            "/opt/kcmvp/lib/libcrypto_module.dylib",
            "/opt/kcmvp/lib/libcrypto_module.1.dylib",
            "/x/crypto_module.dll",
            "/x/CRYPTO_MODULE.DLL",
            // cargo 가 deps/ 에 붙이는 16 자리 소문자 16진 해시 — 여전히 모듈 자신의 산출물.
            "/t/release/deps/libcrypto_module-0123456789abcdef.so",
            "/t/release/deps/libcrypto_module-0123456789abcdef.dylib",
            "libcrypto_module.so",
        ];
        for p in yes {
            assert!(is_module_shared_object(Path::new(p)), "모듈 공유객체여야: {p}");
        }
        let no = [
            // 정적 링크 호스트: 시험 바이너리, 러너, 임의 실행파일.
            "/t/debug/deps/crypto_module-0123456789abcdef",
            "/t/release/integrity_stamp",
            "/usr/bin/myapp",
            // 다른 라이브러리 / 모듈을 정적으로 품은 래퍼 (이름이 다르면 호스트로 본다).
            "/usr/lib/libfoo.so",
            "/usr/lib/libcrypto_module_ffi.so",
            "/usr/lib/libcrypto_module-ffi.so",
            "/usr/lib/libcrypto_module-0123456789abcde.so",   // 15 자리
            "/usr/lib/libcrypto_module-0123456789ABCDEF.so",  // 대문자 — cargo 해시 아님
            "/usr/lib/libcrypto_module-0123456789abcdef0.so", // 17 자리
            "/usr/lib/libcrypto_module.so.bak",
            "/usr/lib/libcrypto_module.so.",
            "/usr/lib/libcrypto_module.so.1.",
            "/usr/lib/libcrypto_module.so.hmac",
            "/usr/lib/libcrypto_module.rlib",
            "/usr/lib/libcrypto_module.a",
            "/usr/lib/libcrypto_module",
            "/usr/lib/xlibcrypto_module.so",
            "/usr/lib/crypto_module.so",
            "/usr/lib/libcrypto_module.dll",
            // 디렉터리 이름은 판정에 쓰이지 않는다.
            "/opt/libcrypto_module.so/myapp",
            "/",
            "",
        ];
        for p in no {
            assert!(!is_module_shared_object(Path::new(p)), "모듈 공유객체가 아니어야: {p}");
        }
    }

    /// 시험별 고유 디렉터리 안에 지정한 **파일 이름** 그대로 이미지를 만든다.
    fn image_named(tag: &str, file_name: &str) -> (PathBuf, PathBuf) {
        let dir = tmp_path(tag);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let image = dir.join(file_name);
        std::fs::write(&image, b"module image for sidecar policy").unwrap();
        (dir, image)
    }

    /// 모듈 자신의 공유객체인데 sidecar 가 없다 → 검증되지 않은 납품 이미지 → 별도 오류.
    #[test]
    fn located_module_image_without_sidecar_is_required_error() {
        let (dir, image) = image_named("req_so", "libcrypto_module.so");
        let got = verify_located_image_with(Some(&image), false, None);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got, Err("INTEGRITY_SIDECAR_REQUIRED"));
    }

    /// 정적 링크 호스트(임의 실행파일)는 종전대로 "부재" — 호출자가 소스 검사로 fallback.
    #[test]
    fn located_host_image_without_sidecar_stays_missing() {
        let (dir, image) = image_named("host_exe", "crypto_module-0123456789abcdef");
        let got = verify_located_image_with(Some(&image), false, None);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got, Err("INTEGRITY_SIDECAR_MISSING"));
    }

    /// 상대경로로 로드된 모듈 공유객체는 측정 대상을 신뢰할 수 없다 — 소스 검사로 fallback
    /// 하지 않고 (그러면 미검증 납품 이미지가 통과) 읽지도 않고 거부한다.
    #[test]
    fn relative_module_shared_object_fails_closed() {
        for rel in ["libcrypto_module.so", "./libcrypto_module.so", "lib/libcrypto_module.so.1"] {
            assert_eq!(
                verify_located_image_with(Some(Path::new(rel)), false, None),
                Err("INTEGRITY_MODULE_PATH_RELATIVE"),
                "{rel}"
            );
        }
    }

    /// dladdr 결과 분류: 상대경로 호스트는 종전대로 버리고 (None), 상대경로 모듈 공유객체는
    /// 버리지 않고 넘겨 위 검사에서 걸리게 한다. 절대경로는 그대로.
    #[test]
    fn dladdr_path_classification() {
        let by_name = |p: &str| classify_self_path_with(PathBuf::from(p), false);
        assert_eq!(by_name("myapp"), None);
        assert_eq!(by_name("./bin/myapp"), None);
        assert_eq!(by_name("./libcrypto_module.so"), Some(PathBuf::from("./libcrypto_module.so")));
        assert_eq!(by_name("/opt/m/libcrypto_module.so"), Some(PathBuf::from("/opt/m/libcrypto_module.so")));
        assert_eq!(by_name("/usr/bin/myapp"), Some(PathBuf::from("/usr/bin/myapp")));
        // capi 빌드: 어떤 상대경로도 버리지 않는다 — 이름을 바꾼 공유객체가 상대경로로 로드돼
        // "자기 위치 실패" (fallback) 로 빠져나가는 길을 막는다. 판정은 verify 쪽에서.
        for p in ["myapp", "./bin/myapp", "./libcmx.so", "./libcrypto_module.so", "/usr/bin/myapp"] {
            assert_eq!(classify_self_path_with(PathBuf::from(p), true), Some(PathBuf::from(p)), "{p}");
        }
    }

    // ---- capi 빌드의 규칙: sidecar 부재는 "찾아낸 이미지 = 프로세스 주 실행파일" 일 때만 허용 ----

    #[test]
    fn main_executable_decision_is_fail_closed() {
        assert!(is_main_executable(Some((7, 42)), Some((7, 42))));
        assert!(!is_main_executable(Some((7, 42)), Some((7, 43))), "inode 다름");
        assert!(!is_main_executable(Some((8, 42)), Some((7, 42))), "장치 다름");
        assert!(!is_main_executable(None, Some((7, 42))), "찾아낸 이미지의 metadata 오류");
        assert!(!is_main_executable(Some((7, 42)), None), "current_exe 를 알 수 없음");
        assert!(!is_main_executable(None, None), "둘 다 모르면 같다고 보지 않는다");
    }

    /// 찾아낸 이미지 = 주 실행파일 (모듈이 정적으로 링크된 호스트) → sidecar 부재는 fallback.
    #[cfg(unix)]
    #[test]
    fn capi_rule_allows_missing_sidecar_only_for_the_main_executable() {
        // 이름은 무관하다 — 호스트 이름이든 모듈 공유객체 이름이든 같은 판정.
        for name in ["myapp", "libcmx.so", "libcrypto_module.so"] {
            let (dir, image) = image_named("capi_main", name);
            let id = file_identity(&image);
            assert!(id.is_some());
            let got = verify_located_image_with(Some(&image), true, id);
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(got, Err("INTEGRITY_SIDECAR_MISSING"), "{name}: 주 실행파일은 fallback");
        }
    }

    /// 주 실행파일이 아닌 이미지 (= 로드된 공유객체) 는 **이름과 무관하게** sidecar 필수.
    /// 이름 기반 규칙에서는 `libcmx.so` 로 바꾼 이미지가 sidecar 없이 통과했다 (fail-open).
    #[cfg(unix)]
    #[test]
    fn capi_rule_requires_a_sidecar_for_any_other_image_whatever_its_name() {
        let (other_dir, other) = image_named("capi_other_exe", "host");
        let main = file_identity(&other);
        for name in ["libcmx.so", "myapp", "plugin.bin", "libcrypto_module.so", "libcrypto_module_ffi.so"] {
            let (dir, image) = image_named("capi_renamed", name);
            let got = verify_located_image_with(Some(&image), true, main);
            // metadata 를 알 수 없으면 (current_exe 실패) 주 실행파일이 아닌 것으로 본다.
            let unknown = verify_located_image_with(Some(&image), true, None);
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(got, Err("INTEGRITY_SIDECAR_REQUIRED"), "{name}");
            assert_eq!(unknown, Err("INTEGRITY_SIDECAR_REQUIRED"), "{name}: current_exe 불명");
        }
        // 이름 기반 규칙 (기본 빌드) 은 그대로: 같은 `libcmx.so` 가 fallback 으로 분류된다.
        let (dir, image) = image_named("default_renamed", "libcmx.so");
        let by_name = verify_located_image_with(Some(&image), false, None);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&other_dir);
        assert_eq!(by_name, Err("INTEGRITY_SIDECAR_MISSING"));
    }

    /// capi 규칙에서도 sidecar 가 있으면 측정한다 (이름을 바꾼 이미지 포함), 변조는 불일치.
    #[cfg(unix)]
    #[test]
    fn capi_rule_verifies_a_renamed_image_against_its_sidecar() {
        let (dir, image) = image_named("capi_stamped", "libcmx.so");
        stamp_file_sidecar(&image).unwrap();
        let ok = verify_located_image_with(Some(&image), true, None);
        std::fs::write(&image, b"patched").unwrap();
        let bad = verify_located_image_with(Some(&image), true, None);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(ok, Ok(()));
        assert_eq!(bad, Err("INTEGRITY_BINARY_FAILURE"));
    }

    /// capi 규칙의 상대경로: 주 실행파일이 아니면 이름과 무관하게 읽지 않고 거부.
    /// 존재하지 않는 경로 (metadata 오류) 도 주 실행파일이 아닌 것으로 본다.
    #[test]
    fn capi_rule_rejects_any_relative_image_that_is_not_the_main_executable() {
        for rel in ["libcmx.so", "./libcmx.so", "./libcrypto_module.so", "bin/does-not-exist"] {
            assert_eq!(
                verify_located_image_with(Some(Path::new(rel)), true, Some((1, 1))),
                Err("INTEGRITY_MODULE_PATH_RELATIVE"),
                "{rel}"
            );
        }
        assert_eq!(verify_located_image_with(None, true, Some((1, 1))), Err("INTEGRITY_SELF_LOCATE_FAIL"));
    }

    /// 모듈 공유객체라도 sidecar 가 있으면 종전 판정 그대로 (통과 / 불일치).
    #[test]
    fn located_module_image_with_sidecar_is_verified_as_before() {
        let (dir, image) = image_named("stamped_so", "libcrypto_module.so");
        stamp_file_sidecar(&image).unwrap();
        let ok = verify_located_image_with(Some(&image), false, None);
        std::fs::write(&image, b"patched").unwrap();
        let bad = verify_located_image_with(Some(&image), false, None);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(ok, Ok(()));
        assert_eq!(bad, Err("INTEGRITY_BINARY_FAILURE"));
    }

    /// 자기 위치를 못 찾은 경우는 종전 코드 그대로.
    #[test]
    fn unlocated_image_is_self_locate_fail() {
        assert_eq!(verify_located_image(None), Err("INTEGRITY_SELF_LOCATE_FAIL"));
    }

    #[cfg(unix)]
    #[test]
    fn locate_self_returns_existing_path() {
        // dladdr 이 자기 이미지(테스트 바이너리)의 실존 경로를 돌려주는지만 확인.
        // (실제 러닝 바이너리 스탬프는 다른 power_on 테스트와의 sidecar 상호작용을 피하려 생략 —
        //  stamp→verify end-to-end 는 위 temp-file 테스트가 커버.)
        let p = locate_self().expect("dladdr 로 자기 이미지 경로 조회");
        assert!(p.exists(), "locate_self 경로는 실존 파일: {}", p.display());
    }
}
