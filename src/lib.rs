//! [API Gateway] 외부 앱이 호출하는 유일한 출입구
//!
//! # ⚠️ `kcavp` feature 는 시험 도구 전용이다
//!
//! `--features kcavp` 로 빌드하면
//! - 내부 모듈 (`core`, `rng`, `kcavp`) 이 `pub` 으로 열려 원시 primitive (블록암호 키 타입,
//!   모드 함수, DRBG) 를 직접 호출할 수 있고,
//! - 그 경로는 `CryptoEngine` 의 **FSM · 자가시험(POST) 게이트를 거치지 않는다**.
//!
//! 이 빌드는 KCAVP `.req` → `.rsp` 러너를 돌리기 위한 것이며 **검증 대상 모듈이 아니다**.
//! 제품·납품 빌드에서는 절대 켜지 말 것.
//!
//! Cargo 는 feature 를 빌드 그래프 전체에서 **합친다** (feature unification): 같은 빌드 안의
//! 어느 crate 하나라도 `crypto-module` 의 `kcavp` 를 켜면, 이 crate 를 쓰는 **모든** crate 에
//! 대해 켜진 채로 컴파일된다. 의존 그래프에 `kcavp` 를 켜는 crate 가 없는지
//! `cargo tree -e features -i crypto-module` 로 확인할 것.
// KCMVP 경계: 외부는 CryptoEngine API 로만 접근. 원시 primitive (블록암호 키 타입,
// 모드 함수, DRBG) 를 직접 노출하면 FSM/자가시험 게이트를 우회할 수 있으므로 product
// 빌드에서는 pub(crate) 로 숨긴다. 정당한 API 타입(키쌍·공개키·서명·공유비밀)은 아래
// 크레이트 루트의 `pub use` re-export 로만 공개된다.
// `kcavp` feature 빌드(검증 러너)는 primitive 직접 접근이 필요하므로 pub 로 노출.
#[cfg(not(feature = "kcavp"))]
pub(crate) mod core;
#[cfg(feature = "kcavp")]
pub mod core;

pub mod fsm;

#[cfg(not(feature = "kcavp"))]
pub(crate) mod rng;
#[cfg(feature = "kcavp")]
pub mod rng;

// 테스트 전용 모듈 (KAT 벡터 stub + 외부 oracle 교차검증 하니스). `external-xcheck`
// feature 를 켠 비-테스트 빌드에 OpenSSL/Python subprocess 하니스가 라이브러리로
// 들어가지 않도록 cfg(test) 로 한정한다.
#[cfg(test)]
mod tests;

#[cfg(feature = "kcavp")]
pub mod kcavp;

// C ABI (cdylib 의 `cm_*` export) — opt-in. 기본 빌드에는 컴파일되지 않는다.
#[cfg(feature = "capi")]
mod capi;

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use crate::rng::drbg::KcmvpDrbg;

// 외부에서 사용할 ECDSA 타입 재export
pub use crate::core::ecdsa::ecdsa::{
    EcdsaP256KeyPair, EcdsaP256PublicKey, EcdsaP256Signature, EcdsaP256,
};

// 외부에서 사용할 ECDH 타입 재export (우선순위 7b)
pub use crate::core::ecdh::{
    EcdhP256, EcdhP256PrivateKey, EcdhP256PublicKey, EcdhP256SharedSecret,
};

// ECDH P-224 (NIST FIPS 186-4) — 키설정 카테고리 P-256 옆에 P-224 추가.
pub use crate::core::ecdh_p224::{
    EcdhP224, EcdhP224PrivateKey, EcdhP224PublicKey, EcdhP224SharedSecret,
};

// FFDH (P2048/P3072) — KCMVP 키 설정 카테고리. 우선순위 7d.
pub use crate::core::dh::{DhParams, DhPrivateKey, DhPublicKey, DhSharedSecret};

/// 봉인(sealed) 장치 — 경계 밖에서는 `SharedSecret` 을 구현할 수도, Z 를 꺼낼 수도 없다.
mod shared_secret_seal {
    /// 크레이트 안에서만 만들 수 있는 토큰. 제네릭 경계로 `raw_z` 이름이 보여도
    /// 인자를 만들 수 없어 호출할 수 없다.
    pub struct Token(pub(crate) ());
    pub trait Sealed {
        fn raw_z(&self, token: Token) -> &[u8];
    }
}

/// 키 합의 결과(원시 공유 비밀 Z)를 나타내는 타입 — `EcdhP256SharedSecret`,
/// `EcdhP224SharedSecret`, `DhSharedSecret` 만 구현한다 (외부 구현 불가).
/// Z 는 `CryptoEngine::derive_key_from_shared_secret` 으로만 소비할 수 있다.
pub trait SharedSecret: shared_secret_seal::Sealed {}

impl shared_secret_seal::Sealed for EcdhP256SharedSecret {
    fn raw_z(&self, _: shared_secret_seal::Token) -> &[u8] { self.as_bytes() }
}
impl SharedSecret for EcdhP256SharedSecret {}
impl shared_secret_seal::Sealed for EcdhP224SharedSecret {
    fn raw_z(&self, _: shared_secret_seal::Token) -> &[u8] { self.as_bytes() }
}
impl SharedSecret for EcdhP224SharedSecret {}
impl shared_secret_seal::Sealed for DhSharedSecret {
    fn raw_z(&self, _: shared_secret_seal::Token) -> &[u8] { self.as_be_bytes() }
}
impl SharedSecret for DhSharedSecret {}

// 우선순위 9 — 하이브리드 키 설정 (ECDH ∥ ML-KEM-768 → KBKDF-HMAC-SHA256).
// NCSC 검증대상 카테고리 "양자내성암호 하이브리드 키 설정". ML-KEM 단독 타입은 X.
pub use crate::core::hybrid_kex::{
    HybridPublicKey, HybridResponderKeyPair, HybridSessionKey, HybridTransport,
    HYBRID_KEX_LABEL, HYBRID_KEX_SESSION_KEY_LEN,
};

/// [1] 유한상태모형(FSM) 정의: 엔진의 라이프사이클을 절대적으로 통제
///
/// 전이: `PowerOff → PowerOnSelfTest → Idle`, 모든 상태 → `ErrorCritical` (흡수 상태).
/// 서비스 제공 상태는 `Idle` 하나뿐이다. (예전의 `CryptoServiceReady` 는 진입 전이가
/// 없는 예약 상태였고 Idle 과 같은 뜻이라 제거했다.)
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum ModuleState {
    PowerOff,
    PowerOnSelfTest, // 부팅 시 KATS(기지답안검사) 수행
    Idle,            // 자가시험 통과 — 암호 서비스 제공 상태 (유일)
    ErrorCritical,   // 오류 발생 - 모든 서비스 즉각 차단 (복구 불가)
}

/// [2] KCMVP 중요 보안 매개변수 (CSP) 격리
/// 스코프 종료 시 ZeroizeOnDrop에 의해 메모리 즉각 소각 (컴파일러 최적화 방지)
///
/// The key is held on the heap (like the ECDH / DH key objects): moving a `SecretKey`
/// moves a pointer, so no unwiped copy of the key is left in the previous stack slot.
pub struct SecretKey {
    key_material: Box<[u8; 32]>, // AES-256 Key
}

impl Zeroize for SecretKey {
    fn zeroize(&mut self) {
        self.key_material.as_mut_slice().zeroize();
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SecretKey {}

/// [5] 메인 엔진 컨텍스트: 멀티스레드 환경의 동시성 제어
pub struct CryptoEngine {
    // 상태 읽기는 병렬로, 상태 변경(에러, 자가시험)은 독점적으로 제어하기 위해 RwLock 사용
    // KCMVP 경계: 외부에서 직접 필드 접근 금지. state()/power_on() 등 API만 사용
    pub(crate) current_state: Arc<RwLock<ModuleState>>,

    // DRBG는 내부 상태가 계속 변하므로 Mutex로 동기화 (또는 성능을 위해 Thread-local 사용 고려)
    pub(crate) drbg: Arc<Mutex<KcmvpDrbg>>,

    // 운영 DRBG 상태를 마지막으로 시딩/reseed 한 프로세스의 ID (fork 보호 — `lock_drbg` 참조).
    // 읽기·쓰기는 항상 DRBG 뮤텍스를 쥔 상태에서만 수행하므로 Relaxed 로 충분하다.
    pub(crate) drbg_owner_pid: AtomicU32,

    // ErrorCritical 래치 표식 — 서면 운영 DRBG 는 파기 대상이다 (`wipe_drbg_if_latched`).
    // 상태 락 없이 읽어야 하므로 (DRBG guard 해제 시점) 원자 변수. 한번 서면 내려가지 않는다.
    pub(crate) drbg_wipe_pending: std::sync::atomic::AtomicBool,
}

/// 운영 DRBG 난수 생성 + 자동 reseed (SP 800-90A §9.3).
///
/// `generate` 가 `RESEED_REQUIRED` (reseed_counter > MAX_RESEED_LIMIT) 를 반환하면
/// 이는 일상적 신호이므로 ErrorCritical 사유가 아니다 — reseed 후 1회 재시도한다 (모듈 brick 방지).
/// 실제 엔트로피원/건전성 시험 실패만 Err 로 전파 → 호출자가 ErrorCritical 전이.
/// 호출자는 이미 `drbg` 락을 보유해야 한다.
fn drbg_generate_with_reseed(drbg: &mut KcmvpDrbg, buf: &mut [u8]) -> Result<(), &'static str> {
    // keygen 경로와 동일한 자동 reseed 로직 (Drbg::generate_with_auto_reseed) 재사용.
    drbg.generate_with_auto_reseed(buf, &[])
}

/// ARIA-GCM 서비스의 "서비스 불가" 문구 (공통 GCM 헬퍼에 넘기는 서비스별 메시지).
const ARIA_GCM_NOT_READY: &str = "엔진이 ARIA-GCM 암호화 가능한 상태가 아닙니다.";
// ARIA-GCM 복호 3종 공용 오류 코드.
const ARIA_GCM_PKG_TOO_SHORT: &str = "ARIA_GCM_PKG_TOO_SHORT";
const ARIA_GCM_DECRYPT_FAIL: &str = "ARIA_GCM_DECRYPT_FAIL";

/// DRBG 하드웨어-결함 신호 판별. keygen 경로가 이런 오류를 만나면 건전성 시험 실패로
/// 간주해 모듈을 영구 잠금(ErrorCritical)해야 한다 (KCMVP §7.10 — 건전성 시험 실패 →
/// 서비스 중단). `RESEED_REQUIRED`(정상 신호)·`GENERATE_REQUEST_TOO_LONG`(호출자 오류)는
/// 결함이 아니므로 제외.
fn is_drbg_fatal_fault(e: &str) -> bool {
    matches!(
        e,
        "CRITICAL_RNG_FAILURE_CRNGT"
            | "KERNEL_ENTROPY_FAILED"
            | "NONCE_ENTROPY_FAILED"
            | "ENTROPY_HEALTH_TEST_FAILED"
            | "DRBG_NOT_INSTANTIATED"
            | "DRBG_FAULTED"
    )
}

/// `lock_drbg` 가 돌려주는 운영 DRBG guard.
///
/// 필드 선언 순서가 곧 drop 순서다: `guard` (뮤텍스 해제) → `_after_release`
/// (래치 표식 확인 후 비차단 소거). ErrorCritical 래치가 이 guard 때문에 DRBG 를 못 잡고
/// 지나갔다면, guard 를 놓는 쪽이 대신 파기한다 — 래치 후 마지막 해제자가 항상 소거.
struct DrbgGuard<'a> {
    guard: MutexGuard<'a, KcmvpDrbg>,
    _after_release: WipeAfterRelease<'a>,
}

/// DRBG 뮤텍스가 풀린 **뒤에** 실행되는 drop 훅 (어떤 락도 쥐지 않은 상태에서 호출됨).
struct WipeAfterRelease<'a>(&'a CryptoEngine);

impl Drop for WipeAfterRelease<'_> {
    fn drop(&mut self) {
        self.0.wipe_drbg_if_latched();
    }
}

impl std::ops::Deref for DrbgGuard<'_> {
    type Target = KcmvpDrbg;
    fn deref(&self) -> &KcmvpDrbg {
        &self.guard
    }
}

impl std::ops::DerefMut for DrbgGuard<'_> {
    fn deref_mut(&mut self) -> &mut KcmvpDrbg {
        &mut self.guard
    }
}

impl CryptoEngine {
    pub fn new() -> Self {
        Self {
            current_state: Arc::new(RwLock::new(ModuleState::PowerOff)),
            // 여기서는 all-zero(미인스턴스화) DRBG 로 둔다 — 실 시딩은 power_on() 이 POST 통과 직후 수행.
            // 그 전에는 FSM 게이트가 모든 서비스를 막고, DRBG 자체도 DRBG_NOT_INSTANTIATED 를 반환한다.
            drbg: Arc::new(Mutex::new(KcmvpDrbg::new_zeroed())),
            // 초기값 = 현재 pid: fork 가 없으면 lock_drbg 가 예기치 않은 reseed 를 하지 않는다.
            drbg_owner_pid: AtomicU32::new(std::process::id()),
            drbg_wipe_pending: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// 현재 FSM 상태 조회 (외부 관측용).
    ///
    /// 상태 락이 poisoned 이면 ErrorCritical 로 래치한 뒤 그 상태를 보고한다
    /// ("락 poisoning → ErrorCritical"). std 는 poison 플래그를 지우지 않으므로 Err 만
    /// 돌려주면 상태 조회 서비스가 영원히 실패해 ErrorCritical 을 보고할 수 없다.
    /// `clear_poison` 은 호출하지 않는다 — 이후 모든 게이트가 fail-closed 경로에 남는다.
    pub fn state(&self) -> Result<ModuleState, &'static str> {
        match self.current_state.read() {
            Ok(guard) => Ok(*guard),
            Err(poison_err) => {
                drop(poison_err); // read guard 해제 후 write 락 (self-deadlock 방지)
                self.enter_error_critical();
                Ok(ModuleState::ErrorCritical)
            }
        }
    }

    /// 모듈 전원 인가: PowerOff → PowerOnSelfTest → (KAT 전량) → Idle.
    /// KAT 1건이라도 실패 시 → ErrorCritical 영구 잠금 + Err 반환 (KCMVP §7.10).
    /// PowerOff 상태에서만 호출 가능. 다른 상태에서 호출 시 거부.
    pub fn power_on(&self) -> Result<(), &'static str> {
        // 실행 중인 이미지 경로 (Unix: dladdr). 그 밖의 플랫폼은 자기 위치 조회가 없다.
        #[cfg(unix)]
        let image = crate::core::integrity::locate_self();
        #[cfg(not(unix))]
        let image: Option<std::path::PathBuf> = None;
        self.power_on_with_image(image.as_deref())
    }

    /// `power_on` 본체. `image` = 이 모듈 코드를 담은 실행 이미지 경로 (시험에서 주입 가능).
    fn power_on_with_image(&self, image: Option<&std::path::Path>) -> Result<(), &'static str> {
        // 락 poisoning → ErrorCritical 래치 후 거부 (이전에는 Err 만 내고 저장 상태는 그대로였다).
        let mut state = match self.current_state.write() {
            Ok(guard) => guard,
            Err(poison_err) => {
                drop(poison_err); // write guard 해제 후 enter_error_critical 이 재획득
                self.enter_error_critical();
                return Err("STATE_LOCK_POISONED");
            }
        };

        if *state != ModuleState::PowerOff {
            return Err("power_on은 PowerOff 상태에서만 호출 가능");
        }

        *state = ModuleState::PowerOnSelfTest;

        // [10.6] 모듈 무결성 시험 — 어떤 KAT 보다 먼저.
        // build.rs 가 hash 한 canonical source bytes 를 런타임 재계산 → expected 와 비교.
        // 변조/corruption 감지 → ErrorCritical 영구 잠금.
        // KCMVP §10.2: 무결성 시험이 HMAC + SHA-256 의 KAT 를 겸함 (별도 KAT 불필요).
        if let Err(code) = crate::core::integrity::verify_module_integrity() {
            *state = ModuleState::ErrorCritical;
            // 이 시점의 DRBG 는 아직 미시딩(all-zero)이지만, "ErrorCritical 이면 소거 표시가
            // 서 있다" 는 불변식을 모든 잠금 경로에서 지킨다 (이하 초기 실패 경로 동일).
            self.drbg_wipe_pending.store(true, Ordering::SeqCst);
            return Err(code);
        }

        // [10.6] 배포 모듈 이미지(.so/.dylib) 무결성 — cdylib 로 배포 + sidecar 스탬프 시
        // 실제 컴파일 바이너리를 대조 (소스 canonical 검사가 못 잡는 바이너리 패치 감지).
        // 자기위치 실패, 그리고 **정적 링크 호스트**의 sidecar 부재는 소스 검사로 fallback
        // (임의의 호스트 실행파일에는 sidecar 가 있을 수 없다). 그 밖의 sidecar 부재는
        // 검증 안 된 납품 이미지 → 별도 코드로 영구 잠금. "정적 링크 호스트" 의 판정:
        //  - `--features capi` 빌드 (공유 모듈로 납품, scripts/check_capi.sh (c) 가 실
        //    공유객체로 확인): 찾아낸 이미지가 프로세스의 **주 실행파일** (장치+inode 가
        //    `current_exe()` 와 같음) 일 때만. 로드된 공유객체는 **이름과 무관하게** sidecar
        //    필수 — 이름을 바꾼 이미지도 통과하지 못한다. 판정 불가는 필수 쪽 (fail-closed).
        //  - 기본 빌드 (cdylib 에 export 가 없어 로드되지 않는다): 종전의 파일 이름 규칙.
        // sidecar 는 로더가 쓴 경로 옆에서 찾는다 (심볼릭 링크 설치면 `<링크 경로>.hmac`).
        // 남은 fail-open: 자기 위치를 못 찾은 경우 (`image == None` — dladdr 실패, 비-Unix).
        match crate::core::integrity::verify_located_image(image) {
            Ok(())
            | Err("INTEGRITY_SELF_LOCATE_FAIL")
            | Err("INTEGRITY_SIDECAR_MISSING") => {}
            Err(code @ ("INTEGRITY_SIDECAR_REQUIRED" | "INTEGRITY_MODULE_PATH_RELATIVE")) => {
                *state = ModuleState::ErrorCritical;
                self.drbg_wipe_pending.store(true, Ordering::SeqCst);
                return Err(code);
            }
            Err(_) => {
                *state = ModuleState::ErrorCritical;
                self.drbg_wipe_pending.store(true, Ordering::SeqCst);
                return Err("INTEGRITY_BINARY_FAILURE");
            }
        }

        // POST: 나머지 승인 알고리즘 KAT 일괄 실행.
        // 실패 시 ErrorCritical 일방통행 잠금 — 동일 프로세스에서 복구 불가.
        if let Err(code) = crate::core::self_test::run_post_kats() {
            *state = ModuleState::ErrorCritical;
            self.drbg_wipe_pending.store(true, Ordering::SeqCst);
            return Err(code);
        }

        // 운영 DRBG 시딩 (SP 800-90A §9.2 / KCMVP §9.2) — POST 통과 직후, Idle 진입 전.
        // new_zeroed() 의 all-zero 상태를 실 커널 엔트로피(+RDRAND) 로 교체 + RCT/APT 건전성 시험.
        // 미시딩 시 모든 난수(GCM nonce·키쌍)가 결정적 → 같은 키 GCM IV 재사용 등 치명적.
        // 락 순서: 이미 current_state.write() 보유 → drbg.lock() 획득. 두 락을 함께 쥐는 곳은 여기뿐이고
        // (서비스 경로는 state guard 를 놓은 뒤 lock_drbg 호출), 순서가 state→drbg 로 고정이라 교착 없음.
        // 실패 시 보유 중인 state guard 로 직접 ErrorCritical 설정 (enter_error_critical() 호출 금지 — write 락 재획득 → self-deadlock).
        match self.drbg.lock() {
            Ok(mut drbg) => {
                if let Err(code) = drbg.reseed() {
                    drbg.wipe_and_fault(); // 이미 쥔 guard 로 파기 (재획득 없음)
                    drop(drbg);
                    self.drbg_wipe_pending.store(true, Ordering::SeqCst);
                    *state = ModuleState::ErrorCritical;
                    return Err(code);
                }
                // 이 프로세스가 시딩했음을 기록 (DRBG 락 보유 중) — fork 보호의 기준점.
                self.drbg_owner_pid.store(std::process::id(), Ordering::Relaxed);
            }
            Err(poison_err) => {
                // poisoned 여도 안의 DRBG 는 파기한다 — guard 를 꺼내 소거 후 즉시 해제.
                let mut poisoned_drbg = poison_err.into_inner();
                poisoned_drbg.wipe_and_fault();
                drop(poisoned_drbg);
                self.drbg_wipe_pending.store(true, Ordering::SeqCst);
                *state = ModuleState::ErrorCritical;
                return Err("DRBG_LOCK_POISONED");
            }
        }

        *state = ModuleState::Idle;
        Ok(())
    }

    /// 엔진을 ErrorCritical로 강제 전이 (락 poisoning 내성) + 운영 DRBG 작업 상태 파기.
    /// 락이 poisoned이어도 PoisonError::into_inner()로 guard를 회수해 상태 설정 보장.
    ///
    /// ErrorCritical 은 일방통행이라 DRBG 의 Key/V (CSP) 는 다시 쓰일 일이 없다 →
    /// 엔진이 drop 될 때까지 남겨 두지 않고 여기서 소거한다.
    ///
    /// 락 규율: 상태 write guard 를 **놓은 뒤에** DRBG 를 `try_lock` 한다 (두 락 동시 보유
    /// 없음, 차단 없음). 호출자가 DRBG guard 를 아직 쥐고 있거나 다른 스레드가 쥐고 있으면
    /// 그냥 지나가고, 그 guard (`DrbgGuard`) 가 풀릴 때 표식을 보고 대신 파기한다.
    fn enter_error_critical(&self) {
        let mut state = match self.current_state.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *state = ModuleState::ErrorCritical;
        // 같은 write guard 아래에서 표식을 세운다 → "ErrorCritical 이 보이면 표식도 서 있다".
        self.drbg_wipe_pending.store(true, Ordering::SeqCst);
        drop(state); // DRBG 뮤텍스를 건드리기 전에 상태 guard 해제
        self.wipe_drbg_if_latched();
    }

    /// 래치 표식이 서 있으면 운영 DRBG 를 **비차단으로** 잡아 파기한다.
    /// 어떤 락도 쥐지 않은 상태에서만 호출할 것 (`enter_error_critical` 끝, `DrbgGuard` 해제 직후).
    ///
    /// - 획득 → 소거 + 결함 표식 (`wipe_and_fault`).
    /// - poisoned → PoisonError 에서 guard 를 꺼내 똑같이 소거.
    /// - WouldBlock → 누군가 (이 스레드 포함) 쥐고 있다. 기다리지 않는다 (self-deadlock 방지).
    ///   보유자는 `DrbgGuard` 이고, 풀리는 즉시 이 함수를 다시 부른다.
    ///
    /// 불변식: 표식이 선 뒤 진행 중인 호출이 모두 끝나면 DRBG 는 파기돼 있다. 표식은 래치의
    /// try_lock **전에** 서고, 모든 보유자는 해제 **후에** 표식을 읽는다 (둘 다 SeqCst). 래치의
    /// try_lock 이 실패했다면 그 보유자의 해제는 표식 이후 → 해제자가 표식을 보고 시도한다.
    /// 그 시도가 또 실패하면 더 늦은 보유자가 있다는 뜻이고 같은 논리가 적용된다 — 마지막
    /// 해제자의 시도는 경쟁자가 없으므로 성공한다.
    fn wipe_drbg_if_latched(&self) {
        if !self.drbg_wipe_pending.load(Ordering::SeqCst) {
            return;
        }
        match self.drbg.try_lock() {
            Ok(mut drbg) => drbg.wipe_and_fault(),
            Err(std::sync::TryLockError::Poisoned(poison_err)) => {
                poison_err.into_inner().wipe_and_fault()
            }
            Err(std::sync::TryLockError::WouldBlock) => {}
        }
    }

    /// 운영 DRBG 락 획득의 **유일한** 서비스 경로 — 락 poisoning 처리 + fork 보호.
    ///
    /// fork() 직후 부모와 자식은 바이트 단위로 같은 DRBG 상태를 갖는다. 그대로 뽑으면
    /// 양쪽이 같은 키 아래 같은 96-bit GCM nonce, 같은 HIGHT-CTR 초기 카운터, 같은
    /// ECDH/FFDH/하이브리드 비밀키를 만든다 ("GCM IV 재사용 절대 금지" 위반).
    /// 그래서 DRBG 뮤텍스를 쥔 채, **어떤 출력도 뽑기 전에** 현재 pid 를 마지막 시딩
    /// 프로세스의 pid 와 비교하고, 다르면 `reseed()` (새 커널 엔트로피 + 논스를 기존
    /// 상태에 혼합) 로 자식의 출력열을 부모와 분기시킨 뒤 pid 를 갱신한다.
    ///
    /// 실패 처리 (오류 코드는 기존과 동일):
    /// - 락 poisoning → ErrorCritical + `DRBG_LOCK_POISONED`
    /// - reseed 실패 (엔트로피원/건전성 시험) → DRBG guard 를 먼저 놓고 ErrorCritical + reseed 코드
    ///
    /// 락 규율: 호출자는 `current_state` guard 를 쥐고 있으면 안 된다 (이 함수가
    /// `enter_error_critical()` 로 write 락을 잡을 수 있다 → self-deadlock).
    ///
    /// 잔여 한계 — pid 비교만으로는 못 잡는 경우 (atfork/MADV_WIPEONFORK 는 `unsafe`
    /// 가 필요해 도입하지 않음, 운영자 지침으로 다룬다):
    /// - pid 재활용: 원래 부모가 종료한 뒤 그 pid 를 손자 프로세스가 다시 받는 경우
    /// - pid namespace: 부모도 pid 1, 새 namespace 의 자식도 pid 1 인 경우
    /// - VM 스냅샷/복제: 프로세스 전체가 복제되어 pid 가 같다
    /// - 멀티스레드 프로세스의 fork: 다른 스레드가 DRBG 뮤텍스를 쥔 순간 fork 하면
    ///   자식에서 그 뮤텍스는 영원히 잠긴 채 남는다 (자식 교착)
    /// 권장: fork **이후** 각 프로세스에서 `power_on()` 을 호출하거나, fork 후 exec 한다.
    fn lock_drbg(&self) -> Result<DrbgGuard<'_>, &'static str> {
        let mut drbg = match self.drbg.lock() {
            Ok(guard) => guard,
            Err(poison_err) => {
                drop(poison_err); // guard 해제 → 아래 래치가 poisoned 뮤텍스를 try_lock 으로 잡아 소거
                self.enter_error_critical();
                return Err("DRBG_LOCK_POISONED");
            }
        };

        // 게이트 통과 후 다른 스레드가 래치했고 그 소거가 아직 못 들어온 경우: 살아 있는
        // DRBG 를 내주지 않는다. 쥔 자리에서 파기하고 그대로 돌려준다 → 호출자의 generate 가
        // 기존 치명 코드 `DRBG_NOT_INSTANTIATED` 로 거부된다 (새 오류 코드 없음).
        if self.drbg_wipe_pending.load(Ordering::SeqCst) {
            drbg.wipe_and_fault();
            return Ok(DrbgGuard { guard: drbg, _after_release: WipeAfterRelease(self) });
        }

        // pid 비교 → reseed → pid 기록을 모두 DRBG 뮤텍스 안에서, 출력 전에 수행.
        let pid = std::process::id();
        if self.drbg_owner_pid.load(Ordering::Relaxed) != pid {
            if let Err(code) = drbg.reseed() {
                drop(drbg); // DRBG guard 해제 후 상태 write 락 (두 락 동시 보유 금지)
                self.enter_error_critical();
                return Err(code);
            }
            self.drbg_owner_pid.store(pid, Ordering::Relaxed);
        }
        Ok(DrbgGuard { guard: drbg, _after_release: WipeAfterRelease(self) })
    }

    /// FSM 게이트 — Idle 일 때만 Ok. 락 poisoning → ErrorCritical 전이.
    /// 모든 mode wrapper 의 1단계 검문소. 일반 문구를 쓰는 `check_service_state_with` 의 얇은 래퍼.
    fn check_service_state(&self) -> Result<(), &'static str> {
        self.check_service_state_with("엔진이 암호 서비스 가능한 상태가 아닙니다.")
    }

    /// FSM 게이트 본체 — 모든 서비스가 공유하는 **단 하나의** poison-safe 상태 검사.
    /// `not_ready` 는 서비스별 "서비스 불가" 문구 (기존 호출자가 보던 문자열 유지용).
    /// read guard 는 모든 분기에서 반환 전에 해제된다 → 호출자는 이후 DRBG 락을 잡아도
    /// 두 락을 동시에 쥐지 않는다.
    fn check_service_state_with(&self, not_ready: &'static str) -> Result<(), &'static str> {
        let state = match self.current_state.read() {
            Ok(g) => g,
            Err(poison_err) => {
                drop(poison_err);
                self.enter_error_critical();
                return Err("STATE_LOCK_POISONED");
            }
        };
        let ready = *state == ModuleState::Idle; // 서비스 제공 상태는 Idle 하나뿐
        drop(state);
        if ready {
            Ok(())
        } else {
            Err(not_ready)
        }
    }

    /// KBKDF-HMAC-SHA256 Counter Mode 키 유도 (SP 800-108 Rev.1 §4.1).
    ///
    /// FSM 상태가 `Idle` 이어야 호출 가능.
    /// Label/Context 는 도메인 분리용 (빈 값 허용이지만 KCMVP 심사에서는 명시 권장).
    /// `out.len()` 은 1..=`KBKDF_MAX_OUTPUT_BYTES` 범위.
    pub fn derive_kdf_key(
        &self,
        ki: &[u8],
        label: &[u8],
        context: &[u8],
        out: &mut [u8],
    ) -> Result<(), &'static str> {
        self.check_service_state_with("엔진이 키 유도 가능한 상태가 아닙니다.")?;

        crate::core::kbkdf::kbkdf_counter_hmac_sha256(ki, label, context, out)
    }

    /// ECDSA P-256 결정적 서명 (RFC 6979). Idle 상태에서만 허용.
    ///
    /// `d_be`: 비밀키 32 byte BE. `msg`: 임의 길이 메시지 (내부적으로 SHA-256 해싱).
    /// 반환: 서명 객체 + 공개키 (서명 시 d·G 계산을 활용한 사이드프로덕트).
    pub fn ecdsa_p256_sign(
        &self,
        d_be: &[u8; 32],
        msg: &[u8],
    ) -> Result<(EcdsaP256Signature, EcdsaP256PublicKey), &'static str> {
        // 본문은 인라인 금지 `sign_inner` 에서 실행하고, 반환 직후 그 죽은 프레임을 덮는다
        // (키 쌍 d 의 사본·spill 이 Engine 프레임에 남지 않게 — 오류 경로 포함).
        #[inline(never)]
        fn sign_inner(
            engine: &CryptoEngine,
            d_be: &[u8; 32],
            msg: &[u8],
        ) -> Result<(EcdsaP256Signature, EcdsaP256PublicKey), &'static str> {
            engine.check_service_state_with("엔진이 ECDSA 서명 가능한 상태가 아닙니다.")?;

            // 키 쌍을 `Result` 에서 꺼내지(move) 않는다 — 꺼내면 d 의 원본 슬롯이 소거되지
            // 않는다. 제자리에서 빌려 쓰고, 모든 경로에서 `ZeroizeOnDrop` 이 그 슬롯을 지운다.
            let kp_slot = EcdsaP256KeyPair::from_private_be(d_be);
            let kp = match kp_slot.as_ref() {
                Ok(kp) => kp,
                Err(e) => return Err(*e),
            };
            let sig = kp.sign_deterministic(msg)?;
            let pk = kp.public_key();
            Ok((sig, pk))
        }
        let out = sign_inner(self, d_be, msg);
        crate::core::ecdsa::p256::scrub_dead_stack();
        out
    }

    /// ECDSA P-256 검증. Idle 상태에서만 허용.
    pub fn ecdsa_p256_verify(
        &self,
        pk: &EcdsaP256PublicKey,
        msg: &[u8],
        sig: &EcdsaP256Signature,
    ) -> Result<bool, &'static str> {
        self.check_service_state_with("엔진이 ECDSA 검증 가능한 상태가 아닙니다.")?;

        Ok(EcdsaP256::verify(pk, msg, sig))
    }

    /// 우선순위 7b — ECDH P-256 키쌍 생성 (DRBG reject sampling).
    /// SP 800-56A Rev.3 — d ∈ [1, n-1], Q = d·G. Idle 에서만 허용.
    /// CSP 노출: 반환된 비밀키는 호출자가 즉시 사용·소각 책임. `EcdhP256PrivateKey` 는 `ZeroizeOnDrop`.
    pub fn ecdh_p256_keygen(
        &self,
    ) -> Result<(EcdhP256PrivateKey, EcdhP256PublicKey), &'static str> {
        // 본문은 인라인 금지 `keygen_inner` 에서 실행하고, 반환 직후 그 죽은 프레임을 덮는다.
        // `sk` 의 d 는 힙에 있어 이동 시 포인터만 복사된다. 덮기는 PCT 프레임(d·G 임시값)용.
        #[inline(never)]
        fn keygen_inner(
            engine: &CryptoEngine,
        ) -> Result<(EcdhP256PrivateKey, EcdhP256PublicKey), &'static str> {
            engine.check_service_state()?;

            // DRBG 락 — state read guard 는 check_service_state 안에서 이미 해제됨 (두 락 동시 보유 금지).
            let mut drbg_lock = engine.lock_drbg()?;
            let sk = match EcdhP256PrivateKey::generate_with_drbg(&mut drbg_lock) {
                Ok(sk) => sk,
                Err(e) => {
                    drop(drbg_lock);
                    // ECDH_KEYGEN_REJECT_LIMIT 발생 확률 ≈ 2^-(16·256) — 발생 시 DRBG 고장 강력 신호.
                    // DRBG 하드웨어 결함(CRNGT 등)도 KCMVP §7.10 RNG 실패 → ErrorCritical 영구 잠금.
                    if e == "ECDH_KEYGEN_REJECT_LIMIT" || is_drbg_fatal_fault(e) {
                        engine.enter_error_critical();
                    }
                    return Err(e);
                }
            };
            drop(drbg_lock);

            // PCT (KCMVP §7.10 권고): 생성 즉시 자기 키로 ECDSA-style sanity check 대신
            // d·G == public_key().{x,y} 를 두 번 도출해 일치 확인 (결정성 검증).
            let pk1 = sk.public_key()?;
            let pk2 = sk.public_key()?;
            if pk1 != pk2 {
                engine.enter_error_critical();
                return Err("ECDH_KEYGEN_PCT_FAIL");
            }
            Ok((sk, pk1))
        }
        let out = keygen_inner(self);
        crate::core::ecdsa::p256::scrub_dead_stack();
        out
    }

    /// 우선순위 7b — ECDH P-256 키 합의 (CDH primitive).
    /// `peer_pk` 는 `EcdhP256PublicKey::from_be_coords` 가 Full PK Validation 통과한 경우만 생성됨.
    /// 결과 Z 는 raw 공유비밀 — 경계 밖에서 읽을 수 없고 `derive_key_from_shared_secret` 로만 소비.
    pub fn ecdh_p256_agree(
        &self,
        sk: &EcdhP256PrivateKey,
        peer_pk: &EcdhP256PublicKey,
    ) -> Result<EcdhP256SharedSecret, &'static str> {
        self.check_service_state()?;
        EcdhP256::key_agreement(sk, peer_pk)
    }

    // =====================================================================
    // ECDH P-224 (NIST FIPS 186-4) — P-256 옆에 추가. 28-byte 좌표/공유비밀.
    // =====================================================================

    /// ECDH P-224 키쌍 생성 — DRBG reject sampling. PCT (d·G 두 번 도출 비교) 자동.
    pub fn ecdh_p224_keygen(
        &self,
    ) -> Result<(EcdhP224PrivateKey, EcdhP224PublicKey), &'static str> {
        // 본문은 인라인 금지 `keygen_inner` 에서 실행하고, 반환 직후 그 죽은 프레임을 덮는다.
        // `sk` 의 d 는 힙에 있어 이동 시 포인터만 복사된다. 덮기는 PCT 프레임(d·G 임시값)용.
        #[inline(never)]
        fn keygen_inner(
            engine: &CryptoEngine,
        ) -> Result<(EcdhP224PrivateKey, EcdhP224PublicKey), &'static str> {
            engine.check_service_state()?;

            let mut drbg_lock = engine.lock_drbg()?;
            let sk = match EcdhP224PrivateKey::generate_with_drbg(&mut drbg_lock) {
                Ok(sk) => sk,
                Err(e) => {
                    drop(drbg_lock);
                    if e == "ECDH_P224_KEYGEN_REJECT_LIMIT" || is_drbg_fatal_fault(e) {
                        engine.enter_error_critical();
                    }
                    return Err(e);
                }
            };
            drop(drbg_lock);

            // PCT (KCMVP §7.10) — d·G 두 번 도출 비교.
            let pk1 = sk.public_key()?;
            let pk2 = sk.public_key()?;
            if pk1 != pk2 {
                engine.enter_error_critical();
                return Err("ECDH_P224_KEYGEN_PCT_FAIL");
            }
            Ok((sk, pk1))
        }
        let out = keygen_inner(self);
        crate::core::ecdsa::p256::scrub_dead_stack();
        out
    }

    /// ECDH P-224 키 합의. peer_pk 는 from_be_coords 통과한 경우만.
    pub fn ecdh_p224_agree(
        &self,
        sk: &EcdhP224PrivateKey,
        peer_pk: &EcdhP224PublicKey,
    ) -> Result<EcdhP224SharedSecret, &'static str> {
        self.check_service_state()?;
        EcdhP224::key_agreement(sk, peer_pk)
    }

    // =====================================================================
    // 우선순위 7d — FFDH (P2048/P3072) 키쌍 생성 + 합의.
    // SP 800-56A Rev.3 §5.7.1.1 FFC DH Primitive. peer_pk Full PK Validation 강제.
    // =====================================================================

    /// FFDH 키쌍 생성 (DRBG reject sampling x ∈ [1, q-1]). FSM 게이트 + DRBG 락. PCT 자동.
    pub fn dh_keygen(
        &self,
        params: &DhParams,
    ) -> Result<(DhPrivateKey, DhPublicKey), &'static str> {
        // 본문은 인라인 금지 `keygen_inner` 에서 실행하고, 반환 직후 그 죽은 프레임을 덮는다
        // (ECDH keygen 과 같은 모양). `sk` 의 x 는 힙에 있어 이동 시 포인터만 복사된다.
        #[inline(never)]
        fn keygen_inner(
            engine: &CryptoEngine,
            params: &DhParams,
        ) -> Result<(DhPrivateKey, DhPublicKey), &'static str> {
            engine.check_service_state()?;
            // DRBG 락 구간은 비밀 지수 표본추출뿐 — 블록 끝에서 guard 해제.
            let sampled = {
                let mut drbg_lock = engine.lock_drbg()?;
                params.sample_private_key_with_drbg(&mut drbg_lock)
            };
            // g^x mod p (수십 ms) 는 락 밖에서 — 다른 서비스의 난수 요청을 막지 않는다.
            let keypair = sampled.and_then(|sk| params.derive_public(&sk).map(|pk| (sk, pk)));
            let (sk, pk) = match keypair {
                Ok(pair) => pair,
                Err(e) => {
                    if e == "DH_KEYGEN_REJECT_LIMIT" || is_drbg_fatal_fault(e) {
                        engine.enter_error_critical();
                    }
                    return Err(e);
                }
            };

            // PCT (KCMVP §7.10) — g^x 두 번 도출 비교. DRBG 락을 놓은 뒤 수행 (락 순서 규칙).
            if params.pairwise_consistency_check(&sk, &pk).is_err() {
                engine.enter_error_critical();
                return Err("DH_KEYGEN_PCT_FAIL");
            }
            Ok((sk, pk))
        }
        let out = keygen_inner(self, params);
        crate::core::ecdsa::p256::scrub_dead_stack();
        out
    }

    /// FFDH 합의. derive_shared 내부에서 Full PK Validation 자동.
    pub fn dh_agree(
        &self,
        params: &DhParams,
        sk: &DhPrivateKey,
        peer_pk: &DhPublicKey,
    ) -> Result<DhSharedSecret, &'static str> {
        self.check_service_state()?;
        params.derive_shared(sk, peer_pk)
    }

    /// 키 합의 결과 Z 로부터 키 재료를 **경계 안에서** 유도한다 — SP 800-56C Rev.2 §5
    /// 2단계 키 유도 (extract-then-expand). 승인된 HMAC-SHA-256 과 KBKDF 만으로 구성:
    ///
    /// 1. 난수성 추출: `K_DK = HMAC-SHA-256(salt, Z)`, salt = 기본값 = 0x00 × 64
    ///    (해시 입력 블록 길이 512 bit 의 전부 0 인 바이트열). Z 는 균일한 키가 아니므로
    ///    PRF 키로 직접 쓰지 않는다.
    /// 2. 키 확장: KBKDF-HMAC-SHA-256 Counter Mode (SP 800-108r1 §4.1), KI = K_DK,
    ///    `K(i) = HMAC(K_DK, [i]_32 ‖ Label ‖ 0x00 ‖ Context ‖ [L]_32)`.
    ///
    /// 두 단계 모두 §5.1 이 규정한다 (§5.2 는 MAC 선택·보안강도 표, §5.3 은 다중 확장 조건).
    /// K_DK 는 경계 안 스택에만 있고 유도가 끝나면(성공·실패 모두) 소거된다.
    ///
    /// **보안강도**: 유도된 키 재료의 강도는 출력 길이와 무관하게 Z 의 강도를 넘지 않는다 —
    /// ECDH P-256 128 bit, ECDH P-224 · FFDH P2048 (Q224/Q256) 112 bit, FFDH P3072-Q256
    /// 128 bit (K_DK 는 256 bit 이므로 병목이 아니다). 출력을 길게 뽑아 여러 키로 나눠도
    /// 전체가 이 강도를 공유한다. 길이 상한은 KBKDF 와 같다.
    ///
    /// - `label`, `context`: 도메인 분리 — **비어 있으면 거부**
    ///   (`SHARED_SECRET_KDF_EMPTY_LABEL` / `SHARED_SECRET_KDF_EMPTY_CONTEXT`).
    ///   Label 은 0x00 을 포함할 수 없다 (`KBKDF_LABEL_CONTAINS_NUL`).
    /// - `out.len()`: 1..=`KBKDF_MAX_OUTPUT_BYTES`.
    /// - 어떤 오류든 `out` 은 0 으로 채워진다. DRBG 를 쓰지 않는 결정적 서비스.
    /// - Z 객체는 소비되지 않는다 — 유도가 끝나면 호출자가 drop 해 소거한다.
    pub fn derive_key_from_shared_secret<S: SharedSecret>(
        &self,
        z: &S,
        label: &[u8],
        context: &[u8],
        out: &mut [u8],
    ) -> Result<(), &'static str> {
        // 제네릭 껍데기는 Z 의 참조만 넘긴다 — 게이트·검사·유도는 아래 비제네릭 본체에서.
        self.kdf_from_raw_shared_secret(z.raw_z(shared_secret_seal::Token(())), label, context, out)
    }

    fn kdf_from_raw_shared_secret(
        &self,
        z: &[u8],
        label: &[u8],
        context: &[u8],
        out: &mut [u8],
    ) -> Result<(), &'static str> {
        let r = self
            .check_service_state_with("엔진이 키 유도 가능한 상태가 아닙니다.")
            .and_then(|()| {
                if label.is_empty() {
                    return Err("SHARED_SECRET_KDF_EMPTY_LABEL");
                }
                if context.is_empty() {
                    return Err("SHARED_SECRET_KDF_EMPTY_CONTEXT");
                }
                // 추출 후 확장 — Z 사본을 만들지 않는다. K_DK·PRF 중간값은 kbkdf 가 소거.
                crate::core::kbkdf::two_step_kdf_hmac_sha256(z, label, context, out)
            });
        if r.is_err() {
            out.zeroize();
        }
        r
    }

    // =====================================================================
    // F1 보완 — CSP 반입(import) 및 FFC 파라미터/공개키 검증의 **게이트 경유** 진입점.
    //
    // F1 이 비대칭 연산 메서드를 `pub(crate)` 로 닫으면서, 외부 응용이 저장해 둔 장기
    // 비밀키를 다시 불러올 방법(import)까지 사라졌다. 정적-임시(static-ephemeral) ECDH /
    // FFDH (SP 800-56A) 는 장기 키를 재기동 후 복원해야 하므로, **FSM 게이트를 거치는**
    // import 경로를 여기서 복원한다. 평문 CSP **반출**(export)은 KCMVP 원칙상 계속 금지 —
    // 아래 평문 import 는 모듈 밖에서 만들어져 응용이 따로 보관해 온 키 바이트용이다
    // (모듈은 그런 바이트를 내놓지 않는다).
    //
    // **모듈이 만든 키** (keygen 결과, `HybridResponderKeyPair` 포함) 의 저장·복원은
    // `wrap_private_key` / `unwrap_private_key` 로 한다 — KEK (AES-256-GCM) 아래 암호화된
    // 블롭만 경계를 넘는다.
    // =====================================================================

    /// 저장된 ECDH P-256 비밀키 바이트를 모듈 안으로 반입. `d ∈ [1, n-1]` 검증.
    pub fn ecdh_p256_import_private_key(
        &self,
        d_be: &[u8; 32],
    ) -> Result<EcdhP256PrivateKey, &'static str> {
        self.check_service_state()?;
        EcdhP256PrivateKey::from_be_bytes(d_be)
    }

    /// AES-256 비밀키 바이트를 모듈 안으로 반입 — `encrypt_aes_gcm` / `decrypt_aes_gcm`
    /// 이 받는 `SecretKey` 를 얻는 유일한 공개 경로 (FSM 게이트 통과 필수).
    ///
    /// `SecretKey` 는 필드가 비공개이고 export 메서드가 없어, 반입 후에는 키 바이트가
    /// 모듈 경계 밖으로 나가지 않는다. drop 시 `ZeroizeOnDrop` 으로 소거.
    /// 호출자가 넘긴 원본 `key` 버퍼의 소거는 호출자 책임.
    pub fn aes256_import_key(&self, key: &[u8; 32]) -> Result<SecretKey, &'static str> {
        self.check_service_state()?;
        // Allocate first, then copy straight from the caller's buffer (no stack-local copy).
        let mut key_material = Box::new([0u8; 32]);
        key_material.copy_from_slice(key);
        Ok(SecretKey { key_material })
    }

    /// 저장된 ECDH P-224 비밀키 바이트를 모듈 안으로 반입.
    pub fn ecdh_p224_import_private_key(
        &self,
        d_be: &[u8; 28],
    ) -> Result<EcdhP224PrivateKey, &'static str> {
        self.check_service_state()?;
        EcdhP224PrivateKey::from_be_bytes(d_be)
    }

    /// 저장된 FFDH 비밀키 바이트를 모듈 안으로 반입. 길이 = q_bits/8 검증.
    pub fn dh_import_private_key(
        &self,
        params: &DhParams,
        x_be: &[u8],
    ) -> Result<DhPrivateKey, &'static str> {
        self.check_service_state()?;
        // params 가 q 를 보유하므로 길이뿐 아니라 [1, q-1] 범위까지 검증한다.
        params.import_private_key(x_be)
    }

    /// FFC 도메인 파라미터 구성 + 검증 (KCAVP DH PVT 카테고리에 해당하는 **서비스**).
    ///
    /// p·q 소수성(Miller-Rabin) + g 의 order-q 부분군 소속을 확인해 약하거나 트랩도어가
    /// 심긴 그룹을 거부한다. 수백 ms 급 연산이므로 **자가시험 통과 상태에서만** 수행한다
    /// (미인증 상태 서비스 제공 금지 + 미인증 입력에 의한 자원 소모 방지).
    pub fn dh_params_from_components(
        &self,
        p_be: &[u8],
        q_be: &[u8],
        g_be: &[u8],
    ) -> Result<DhParams, &'static str> {
        self.check_service_state()?;
        DhParams::from_components(p_be, q_be, g_be)
    }

    /// SP 800-56A Rev.3 §5.6.2.3.1 Full Public-Key Validation (단독 호출용).
    /// `dh_agree` 는 내부에서 자동 수행하므로 별도 호출 불필요.
    pub fn dh_validate_public_key(
        &self,
        params: &DhParams,
        pk: &DhPublicKey,
    ) -> Result<(), &'static str> {
        self.check_service_state()?;
        params.validate_public_key(pk)
    }

    // =====================================================================
    // 우선순위 9 — 하이브리드 키 설정 (ECDH ∥ ML-KEM-768 → KBKDF).
    // NCSC 검증대상 카테고리. ML-KEM 단독 API 노출 절대 금지 (NCSC 원칙).
    // =====================================================================

    /// Responder 의 장기 하이브리드 키쌍 생성 (ECDH P-256 + ML-KEM-768).
    /// 내부에서 ECDH PCT + ML-KEM PCT 자동 수행 (KCMVP §7.10).
    /// PCT 실패 또는 DRBG keygen reject limit → ErrorCritical 영구 잠금.
    pub fn hybrid_kex_responder_keygen(
        &self,
    ) -> Result<(HybridResponderKeyPair, HybridPublicKey), &'static str> {
        self.check_service_state()?;

        let mut drbg_lock = self.lock_drbg()?;
        match crate::core::hybrid_kex::responder_keygen_with_drbg(&mut drbg_lock) {
            Ok(pair) => Ok(pair),
            Err(e) => {
                drop(drbg_lock);
                // KCMVP §7.10 — 모듈 영구 잠금 사유:
                //  - MLKEM_PCT_FAIL : ML-KEM 키쌍 round-trip 실패 (HW glitch 등)
                //  - ECDH_PCT_FAIL  : ECDH d·G 두 번 도출 불일치 (HW glitch)
                //  - ECDH_KEYGEN_REJECT_LIMIT : DRBG 가 16 회 연속 invalid d 반환 (≈ 2^-(16·256))
                if e == "MLKEM_PCT_FAIL"
                    || e == "ECDH_PCT_FAIL"
                    || e == "ECDH_KEYGEN_REJECT_LIMIT"
                    || is_drbg_fatal_fault(e)
                {
                    self.enter_error_critical();
                }
                Err(e)
            }
        }
    }

    /// Initiator (A) 가 peer 의 `HybridPublicKey` 로 캡슐화. 세션마다 ephemeral ECDH 신규.
    /// `context` 비어있으면 거부 (KCMVP 도메인 분리 강제). 양측이 동일 `context` 사용 필수.
    pub fn hybrid_kex_initiator_encapsulate(
        &self,
        peer_pub: &HybridPublicKey,
        context: &[u8],
    ) -> Result<(HybridTransport, HybridSessionKey), &'static str> {
        self.check_service_state()?;
        // 빈 context 는 DRBG 락 획득 전 거부 — caller error 로 mutex 잡기 회피.
        if context.is_empty() {
            return Err("HYBRID_KEX_EMPTY_CONTEXT");
        }

        let mut drbg_lock = self.lock_drbg()?;
        match crate::core::hybrid_kex::initiator_encapsulate(&mut drbg_lock, peer_pub, context) {
            Ok(r) => Ok(r),
            Err(e) => {
                drop(drbg_lock);
                // ephemeral ECDH keygen 의 reject-limit + DRBG 하드웨어 결함 동일 처리 (DRBG 고장 신호).
                if e == "ECDH_KEYGEN_REJECT_LIMIT" || is_drbg_fatal_fault(e) {
                    self.enter_error_critical();
                }
                Err(e)
            }
        }
    }

    /// Responder (B) 가 받은 transport 로 디캡슐화. DRBG 미사용 (결정적 연산).
    /// `context` 는 Initiator 와 동일해야 함 — 불일치 시 다른 키 도출 (설계된 안전 fail).
    pub fn hybrid_kex_responder_decapsulate(
        &self,
        keypair: &HybridResponderKeyPair,
        transport: &HybridTransport,
        context: &[u8],
    ) -> Result<HybridSessionKey, &'static str> {
        self.check_service_state()?;
        crate::core::hybrid_kex::responder_decapsulate(keypair, transport, context)
    }

    /// [6] API 포털: 외부 어플리케이션이 호출하는 암호화 인터페이스
    pub fn encrypt_aes_gcm(&self, key: &SecretKey, plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        // 1. 상태 검사: 읽기 락으로 다수 스레드가 병목 없이 통과. 락 poisoning 시 패닉 대신
        //    ErrorCritical 전이 후 Err (공통 게이트가 처리).
        //    락 규율: 게이트는 state read guard 를 반환 전에 해제한다 — DRBG 락과 동시 보유 금지.
        //    쥔 채로 DRBG 를 기다리면 ErrorCritical 전이(write 락)가 느린 keygen 뒤에 묶인다.
        self.check_service_state_with("엔진이 암호화 가능한 상태가 아닙니다.")?;

        // 2. DRBG 락을 획득하여 96-bit nonce 생성 (state 락은 이미 해제된 상태).
        let mut nonce = [0u8; 12];
        let drbg_result = {
            // 락 poisoning → ErrorCritical, fork 감지 → reseed (lock_drbg 가 처리).
            let mut drbg_lock = self.lock_drbg()?;
            drbg_generate_with_reseed(&mut drbg_lock, &mut nonce)
        };

        if let Err(e) = drbg_result {
            // RNG 에러: DRBG 락은 위 블록에서 이미 해제됨 → ErrorCritical 로 전이
            self.enter_error_critical();
            return Err(e);
        }

        // 3. 실제 암호화 (어떤 락도 쥐지 않고 실행 — 다른 스레드의 동시성 보장).
        //    SecretKey가 32바이트 = AES-256. AAD는 v1에서 지원 안 함 (빈 슬라이스).
        //    출력 형식: nonce(12B) || ciphertext(NB) || tag(16B). 수신자가 같은 키로
        //    nonce를 분리해 gcm_decrypt 호출할 수 있도록 자기-기술적 패키징.
        use crate::core::aes::AesKey256;
        let aes = AesKey256::new(&key.key_material);
        let (ciphertext, tag) = aes
            .gcm_encrypt(plaintext, &[], &nonce)
            .map_err(|_| "AES-GCM 암호화 실패")?;

        let mut out = Vec::with_capacity(12 + ciphertext.len() + 16);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// ARIA-GCM 암호화 — 우선순위 6b. AES-GCM 과 동일한 FSM gating + DRBG nonce
    /// 패턴. SecretKey 는 현재 AES-256 (32바이트) 전용이므로 raw key slice 입력.
    /// 출력 = nonce(12) || ciphertext(N) || tag(16). ARIA 의 다른 모드는 `aria_*`
    /// mode wrapper (우선순위 1b) 가 제공한다. ARIA 전용 SecretKey 타입은 현재 없다.
    /// 복호는 짝 서비스 `decrypt_aria_gcm_128/192/256` (SEED 는 `decrypt_seed_gcm_128`).
    pub fn encrypt_aria_gcm_128(&self, key: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.gcm_encrypt_with_drbg_nonce(ARIA_GCM_NOT_READY, |nonce| {
            crate::core::aria::AriaKey128::new(key)
                .gcm_encrypt(plaintext, &[], nonce)
        })
    }

    pub fn encrypt_aria_gcm_192(&self, key: &[u8; 24], plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.gcm_encrypt_with_drbg_nonce(ARIA_GCM_NOT_READY, |nonce| {
            crate::core::aria::AriaKey192::new(key)
                .gcm_encrypt(plaintext, &[], nonce)
        })
    }

    pub fn encrypt_aria_gcm_256(&self, key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.gcm_encrypt_with_drbg_nonce(ARIA_GCM_NOT_READY, |nonce| {
            crate::core::aria::AriaKey256::new(key)
                .gcm_encrypt(plaintext, &[], nonce)
        })
    }

    /// SEED-GCM 암호화 — 우선순위 6c. 단일 키 사이즈(128bit). AES-/ARIA-GCM 과 동일한
    /// FSM gating + DRBG nonce 패턴 (`gcm_encrypt_with_drbg_nonce` 공유).
    /// 출력 = nonce(12) || ciphertext(N) || tag(16).
    pub fn encrypt_seed_gcm_128(&self, key: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        // 공통 헬퍼를 쓰되 문구는 SEED 고유 — 이전에는 ARIA-GCM 문구가 그대로 나갔다.
        self.gcm_encrypt_with_drbg_nonce("엔진이 SEED-GCM 암호화 가능한 상태가 아닙니다.", |nonce| {
            crate::core::seed::SeedKey128::new(key)
                .gcm_encrypt(plaintext, &[], nonce)
        })
    }

    /// `encrypt_aria_gcm_128` 의 짝. 입력은 nonce(12) || ciphertext(N) || tag(16) 패키지.
    /// DRBG 미사용 (결정적 연산). 태그 불일치 시 평문 없이 `ARIA_GCM_DECRYPT_FAIL`,
    /// 28 byte 미만 패키지는 `ARIA_GCM_PKG_TOO_SHORT`.
    pub fn decrypt_aria_gcm_128(&self, key: &[u8; 16], package: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.gcm_decrypt_package(ARIA_GCM_PKG_TOO_SHORT, ARIA_GCM_DECRYPT_FAIL, package, |ct, nonce, tag| {
            crate::core::aria::AriaKey128::new(key).gcm_decrypt(ct, &[], nonce, tag)
        })
    }

    /// `encrypt_aria_gcm_192` 의 짝 — 형식·오류 코드는 `decrypt_aria_gcm_128` 과 동일.
    pub fn decrypt_aria_gcm_192(&self, key: &[u8; 24], package: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.gcm_decrypt_package(ARIA_GCM_PKG_TOO_SHORT, ARIA_GCM_DECRYPT_FAIL, package, |ct, nonce, tag| {
            crate::core::aria::AriaKey192::new(key).gcm_decrypt(ct, &[], nonce, tag)
        })
    }

    /// `encrypt_aria_gcm_256` 의 짝 — 형식·오류 코드는 `decrypt_aria_gcm_128` 과 동일.
    pub fn decrypt_aria_gcm_256(&self, key: &[u8; 32], package: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.gcm_decrypt_package(ARIA_GCM_PKG_TOO_SHORT, ARIA_GCM_DECRYPT_FAIL, package, |ct, nonce, tag| {
            crate::core::aria::AriaKey256::new(key).gcm_decrypt(ct, &[], nonce, tag)
        })
    }

    /// `encrypt_seed_gcm_128` 의 짝. 입력은 nonce(12) || ciphertext(N) || tag(16) 패키지.
    /// DRBG 미사용. 태그 불일치 시 평문 없이 `SEED_GCM_DECRYPT_FAIL`,
    /// 28 byte 미만 패키지는 `SEED_GCM_PKG_TOO_SHORT`.
    pub fn decrypt_seed_gcm_128(&self, key: &[u8; 16], package: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.gcm_decrypt_package("SEED_GCM_PKG_TOO_SHORT", "SEED_GCM_DECRYPT_FAIL", package, |ct, nonce, tag| {
            crate::core::seed::SeedKey128::new(key).gcm_decrypt(ct, &[], nonce, tag)
        })
    }

    /// HIGHT-CTR 암호화 — 우선순위 6d. **GCM 부재** (8-byte 블록 birthday bound).
    /// CTR 모드를 nonce-IV 패턴으로 노출 — DRBG 가 8-byte counter 초기값 생성.
    /// 출력 = init_counter(8) || ciphertext(N).
    pub fn encrypt_hight_ctr(&self, key: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        // 상태 검사 — 게이트가 state read guard 를 해제한 뒤 반환 (DRBG 락과 동시 보유 금지).
        self.check_service_state_with("엔진이 HIGHT 암호화 가능한 상태가 아닙니다.")?;

        // DRBG 로 8-byte 초기 카운터 생성 (state 락 해제 후 DRBG 락 — keygen 경로와 동일 규율)
        let mut counter = [0u8; 8];
        let drbg_result = {
            let mut drbg_lock = self.lock_drbg()?;
            drbg_generate_with_reseed(&mut drbg_lock, &mut counter)
        };
        if let Err(e) = drbg_result {
            self.enter_error_critical();
            return Err(e);
        }

        // 암호화
        let cipher = crate::core::hight::HightKey128::new(key);
        let ct = cipher.ctr_crypt(plaintext, &counter);
        let mut out = Vec::with_capacity(8 + ct.len());
        out.extend_from_slice(&counter);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// 내부 공통 — FSM check + DRBG nonce + cipher 호출 + nonce||ct||tag pack.
    /// ARIA-GCM 3종 + SEED-GCM 이 공유한다. `not_ready` = 서비스별 "서비스 불가" 문구.
    /// `cipher_op` 클로저가 (ciphertext, 16-byte tag) 반환 — 코어 `gcm_encrypt` 의 반환형
    /// 그대로라 호출마다 tag 를 Vec 로 재할당하지 않는다.
    fn gcm_encrypt_with_drbg_nonce<F>(
        &self,
        not_ready: &'static str,
        cipher_op: F,
    ) -> Result<Vec<u8>, &'static str>
    where
        F: FnOnce(&[u8; 12]) -> Result<(Vec<u8>, [u8; 16]), &'static str>,
    {
        // 상태 검사 — 게이트가 state read guard 를 해제한 뒤 반환 (DRBG 락과 동시 보유 금지).
        self.check_service_state_with(not_ready)?;

        // DRBG nonce 생성 — state 락 해제 후 DRBG 락 (keygen 경로와 동일 규율).
        let mut nonce = [0u8; 12];
        let drbg_result = {
            let mut drbg_lock = self.lock_drbg()?;
            drbg_generate_with_reseed(&mut drbg_lock, &mut nonce)
        };
        if let Err(e) = drbg_result {
            self.enter_error_critical();
            return Err(e);
        }

        // 암호화
        let (ciphertext, tag) = cipher_op(&nonce)?;
        let mut out = Vec::with_capacity(12 + ciphertext.len() + tag.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// 내부 공통 — FSM check + nonce(12) || ct || tag(16) 분해 + cipher 호출.
    /// AES-GCM + ARIA-GCM 3종 + SEED-GCM 복호가 공유한다 (`gcm_encrypt_with_drbg_nonce` 의 짝).
    /// 게이트가 입력 검사보다 먼저다. DRBG·락을 쓰지 않는다 (게이트는 guard 를 놓고 반환).
    /// `cipher_op` 는 코어 `gcm_decrypt` — 태그를 상수시간 비교로 먼저 검증하고, 불일치면
    /// 복호 자체를 하지 않는다. 코어 오류는 사유를 가리지 않고 `auth_fail` 하나로 내보낸다.
    fn gcm_decrypt_package<F>(
        &self,
        too_short: &'static str,
        auth_fail: &'static str,
        package: &[u8],
        cipher_op: F,
    ) -> Result<Vec<u8>, &'static str>
    where
        F: FnOnce(&[u8], &[u8; 12], &[u8; 16]) -> Result<Vec<u8>, &'static str>,
    {
        self.check_service_state()?;
        if package.len() < 12 + 16 {
            return Err(too_short);
        }
        let (nonce, rest) = package.split_at(12);
        let (ct, tag) = rest.split_at(rest.len() - 16);
        // 길이는 위에서 확인됨 → 변환 실패는 도달 불가지만 패닉 대신 오류로 처리.
        let nonce: &[u8; 12] = nonce.try_into().map_err(|_| too_short)?;
        let tag: &[u8; 16] = tag.try_into().map_err(|_| too_short)?;
        cipher_op(ct, nonce, tag).map_err(|_| auth_fail)
    }

    /// 테스트 전용: Engine 의 DRBG 경로(`KcmvpDrbg = Drbg<AesKey256>` 별칭)로
    /// 무작위 바이트 생성. Task 11 회귀 — generic refactor 후에도 nonce 경로가
    /// 그대로 동작함을 보증.
    #[cfg(test)]
    pub(crate) fn gen_random_for_test(&self, buf: &mut [u8]) -> Result<(), &'static str> {
        // 운영 서비스와 같은 경로 (락 poisoning → ErrorCritical, fork 감지 → reseed).
        let mut drbg_lock = self.lock_drbg()?;
        drbg_generate_with_reseed(&mut drbg_lock, buf)
    }
}

// =============================================================================
// 우선순위 1b — 블록암호 모드 wrapper (KCMVP Engine API)
// 패턴: check_service_state() → key 길이 분기 → 코어 함수 호출.
// IV/key 는 호출자 제공 (KCAVP/외부 interop 용). DRBG nonce 경로는 별도 *_gcm 메서드.
// HIGHT 는 8-byte 블록 → IV: &[u8; 8]. GCM 부재 (SP 800-38D §5.2.1.1).
//
// ⚠️ 보안 경고 (호출자 책임):
//   - ECB: 동일 키로 다중 블록 암호화 시 deterministic leak (ECB 펭귄). 단일/무관 블록만.
//   - CTR/OFB/CFB: 동일 (key, IV/counter) 재사용 절대 금지 — keystream 재사용 = 평문 노출.
//   - 고수준 안전성이 필요하면 *_gcm (DRBG nonce 자동 생성) 사용 권장.
// =============================================================================
impl CryptoEngine {
    // -------------------------- AES (FIPS-197, SP 800-38A/D) --------------------------

    pub fn aes_ecb_encrypt(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aes::{AesKey128, AesKey192, AesKey256};
        match key.len() {
            16 => AesKey128::new(key.try_into().unwrap()).encrypt_ecb(data),
            24 => AesKey192::new(key.try_into().unwrap()).encrypt_ecb(data),
            32 => AesKey256::new(key.try_into().unwrap()).encrypt_ecb(data),
            _ => Err("AES_KEY_LEN_INVALID"),
        }
    }

    pub fn aes_ecb_decrypt(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aes::{AesKey128, AesKey192, AesKey256};
        match key.len() {
            16 => AesKey128::new(key.try_into().unwrap()).decrypt_ecb(data),
            24 => AesKey192::new(key.try_into().unwrap()).decrypt_ecb(data),
            32 => AesKey256::new(key.try_into().unwrap()).decrypt_ecb(data),
            _ => Err("AES_KEY_LEN_INVALID"),
        }
    }

    pub fn aes_cbc_encrypt_pkcs7(&self, key: &[u8], iv: &[u8; 16], pt: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aes::{AesKey128, AesKey192, AesKey256};
        Ok(match key.len() {
            16 => AesKey128::new(key.try_into().unwrap()).cbc_encrypt(pt, iv),
            24 => AesKey192::new(key.try_into().unwrap()).cbc_encrypt(pt, iv),
            32 => AesKey256::new(key.try_into().unwrap()).cbc_encrypt(pt, iv),
            _ => return Err("AES_KEY_LEN_INVALID"),
        })
    }

    pub fn aes_cbc_decrypt_pkcs7(&self, key: &[u8], iv: &[u8; 16], ct: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aes::{AesKey128, AesKey192, AesKey256};
        match key.len() {
            16 => AesKey128::new(key.try_into().unwrap()).cbc_decrypt(ct, iv),
            24 => AesKey192::new(key.try_into().unwrap()).cbc_decrypt(ct, iv),
            32 => AesKey256::new(key.try_into().unwrap()).cbc_decrypt(ct, iv),
            _ => Err("AES_KEY_LEN_INVALID"),
        }
    }

    pub fn aes_cbc_encrypt_nopad(&self, key: &[u8], iv: &[u8; 16], pt: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aes::{AesKey128, AesKey192, AesKey256};
        match key.len() {
            16 => AesKey128::new(key.try_into().unwrap()).cbc_encrypt_nopad(pt, iv),
            24 => AesKey192::new(key.try_into().unwrap()).cbc_encrypt_nopad(pt, iv),
            32 => AesKey256::new(key.try_into().unwrap()).cbc_encrypt_nopad(pt, iv),
            _ => Err("AES_KEY_LEN_INVALID"),
        }
    }

    pub fn aes_cbc_decrypt_nopad(&self, key: &[u8], iv: &[u8; 16], ct: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aes::{AesKey128, AesKey192, AesKey256};
        match key.len() {
            16 => AesKey128::new(key.try_into().unwrap()).cbc_decrypt_nopad(ct, iv),
            24 => AesKey192::new(key.try_into().unwrap()).cbc_decrypt_nopad(ct, iv),
            32 => AesKey256::new(key.try_into().unwrap()).cbc_decrypt_nopad(ct, iv),
            _ => Err("AES_KEY_LEN_INVALID"),
        }
    }

    pub fn aes_ctr_crypt(&self, key: &[u8], init_counter: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aes::{AesKey128, AesKey192, AesKey256};
        Ok(match key.len() {
            16 => AesKey128::new(key.try_into().unwrap()).ctr_crypt(data, init_counter),
            24 => AesKey192::new(key.try_into().unwrap()).ctr_crypt(data, init_counter),
            32 => AesKey256::new(key.try_into().unwrap()).ctr_crypt(data, init_counter),
            _ => return Err("AES_KEY_LEN_INVALID"),
        })
    }

    pub fn aes_ofb_crypt(&self, key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aes::{AesKey128, AesKey192, AesKey256};
        Ok(match key.len() {
            16 => AesKey128::new(key.try_into().unwrap()).ofb_crypt(data, iv),
            24 => AesKey192::new(key.try_into().unwrap()).ofb_crypt(data, iv),
            32 => AesKey256::new(key.try_into().unwrap()).ofb_crypt(data, iv),
            _ => return Err("AES_KEY_LEN_INVALID"),
        })
    }

    pub fn aes_cfb_encrypt(&self, key: &[u8], iv: &[u8; 16], pt: &[u8], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aes::{AesKey128, AesKey192, AesKey256};
        match key.len() {
            16 => AesKey128::new(key.try_into().unwrap()).cfb_encrypt(pt, iv, segment_bits),
            24 => AesKey192::new(key.try_into().unwrap()).cfb_encrypt(pt, iv, segment_bits),
            32 => AesKey256::new(key.try_into().unwrap()).cfb_encrypt(pt, iv, segment_bits),
            _ => Err("AES_KEY_LEN_INVALID"),
        }
    }

    pub fn aes_cfb_decrypt(&self, key: &[u8], iv: &[u8; 16], ct: &[u8], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aes::{AesKey128, AesKey192, AesKey256};
        match key.len() {
            16 => AesKey128::new(key.try_into().unwrap()).cfb_decrypt(ct, iv, segment_bits),
            24 => AesKey192::new(key.try_into().unwrap()).cfb_decrypt(ct, iv, segment_bits),
            32 => AesKey256::new(key.try_into().unwrap()).cfb_decrypt(ct, iv, segment_bits),
            _ => Err("AES_KEY_LEN_INVALID"),
        }
    }

    pub fn aes_cfb1_encrypt(&self, key: &[u8], iv: &[u8; 16], pt_bits: &[u8], bit_count: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aes::{AesKey128, AesKey192, AesKey256};
        match key.len() {
            16 => AesKey128::new(key.try_into().unwrap()).cfb1_encrypt(pt_bits, bit_count, iv),
            24 => AesKey192::new(key.try_into().unwrap()).cfb1_encrypt(pt_bits, bit_count, iv),
            32 => AesKey256::new(key.try_into().unwrap()).cfb1_encrypt(pt_bits, bit_count, iv),
            _ => Err("AES_KEY_LEN_INVALID"),
        }
    }

    pub fn aes_cfb1_decrypt(&self, key: &[u8], iv: &[u8; 16], ct_bits: &[u8], bit_count: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aes::{AesKey128, AesKey192, AesKey256};
        match key.len() {
            16 => AesKey128::new(key.try_into().unwrap()).cfb1_decrypt(ct_bits, bit_count, iv),
            24 => AesKey192::new(key.try_into().unwrap()).cfb1_decrypt(ct_bits, bit_count, iv),
            32 => AesKey256::new(key.try_into().unwrap()).cfb1_decrypt(ct_bits, bit_count, iv),
            _ => Err("AES_KEY_LEN_INVALID"),
        }
    }

    /// `encrypt_aes_gcm` 의 짝. 입력은 nonce(12)||ct(N)||tag(16) 패키지.
    /// ARIA/SEED-GCM 복호와 같은 공용 헬퍼 사용 (게이트 → 길이 → 태그 검증, 오류 코드 불변).
    pub fn decrypt_aes_gcm(&self, key: &SecretKey, package: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.gcm_decrypt_package("AES_GCM_PKG_TOO_SHORT", "AES_GCM_DECRYPT_FAIL", package, |ct, nonce, tag| {
            crate::core::aes::AesKey256::new(&key.key_material).gcm_decrypt(ct, &[], nonce, tag)
        })
    }

    // -------------------------- LEA (TTAK.KO-12.0223) --------------------------

    pub fn lea_ecb_encrypt(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};
        match key.len() {
            16 => LeaKey128::new(key.try_into().unwrap()).ecb_encrypt(data),
            24 => LeaKey192::new(key.try_into().unwrap()).ecb_encrypt(data),
            32 => LeaKey256::new(key.try_into().unwrap()).ecb_encrypt(data),
            _ => Err("LEA_KEY_LEN_INVALID"),
        }
    }

    pub fn lea_ecb_decrypt(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};
        match key.len() {
            16 => LeaKey128::new(key.try_into().unwrap()).ecb_decrypt(data),
            24 => LeaKey192::new(key.try_into().unwrap()).ecb_decrypt(data),
            32 => LeaKey256::new(key.try_into().unwrap()).ecb_decrypt(data),
            _ => Err("LEA_KEY_LEN_INVALID"),
        }
    }

    pub fn lea_cbc_encrypt_pkcs7(&self, key: &[u8], iv: &[u8; 16], pt: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};
        Ok(match key.len() {
            16 => LeaKey128::new(key.try_into().unwrap()).cbc_encrypt(pt, iv),
            24 => LeaKey192::new(key.try_into().unwrap()).cbc_encrypt(pt, iv),
            32 => LeaKey256::new(key.try_into().unwrap()).cbc_encrypt(pt, iv),
            _ => return Err("LEA_KEY_LEN_INVALID"),
        })
    }

    pub fn lea_cbc_decrypt_pkcs7(&self, key: &[u8], iv: &[u8; 16], ct: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};
        match key.len() {
            16 => LeaKey128::new(key.try_into().unwrap()).cbc_decrypt(ct, iv),
            24 => LeaKey192::new(key.try_into().unwrap()).cbc_decrypt(ct, iv),
            32 => LeaKey256::new(key.try_into().unwrap()).cbc_decrypt(ct, iv),
            _ => Err("LEA_KEY_LEN_INVALID"),
        }
    }

    pub fn lea_cbc_encrypt_nopad(&self, key: &[u8], iv: &[u8; 16], pt: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};
        match key.len() {
            16 => LeaKey128::new(key.try_into().unwrap()).cbc_encrypt_nopad(pt, iv),
            24 => LeaKey192::new(key.try_into().unwrap()).cbc_encrypt_nopad(pt, iv),
            32 => LeaKey256::new(key.try_into().unwrap()).cbc_encrypt_nopad(pt, iv),
            _ => Err("LEA_KEY_LEN_INVALID"),
        }
    }

    pub fn lea_cbc_decrypt_nopad(&self, key: &[u8], iv: &[u8; 16], ct: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};
        match key.len() {
            16 => LeaKey128::new(key.try_into().unwrap()).cbc_decrypt_nopad(ct, iv),
            24 => LeaKey192::new(key.try_into().unwrap()).cbc_decrypt_nopad(ct, iv),
            32 => LeaKey256::new(key.try_into().unwrap()).cbc_decrypt_nopad(ct, iv),
            _ => Err("LEA_KEY_LEN_INVALID"),
        }
    }

    pub fn lea_ctr_crypt(&self, key: &[u8], init_counter: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};
        Ok(match key.len() {
            16 => LeaKey128::new(key.try_into().unwrap()).ctr_crypt(data, init_counter),
            24 => LeaKey192::new(key.try_into().unwrap()).ctr_crypt(data, init_counter),
            32 => LeaKey256::new(key.try_into().unwrap()).ctr_crypt(data, init_counter),
            _ => return Err("LEA_KEY_LEN_INVALID"),
        })
    }

    pub fn lea_ofb_crypt(&self, key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};
        Ok(match key.len() {
            16 => LeaKey128::new(key.try_into().unwrap()).ofb_crypt(data, iv),
            24 => LeaKey192::new(key.try_into().unwrap()).ofb_crypt(data, iv),
            32 => LeaKey256::new(key.try_into().unwrap()).ofb_crypt(data, iv),
            _ => return Err("LEA_KEY_LEN_INVALID"),
        })
    }

    pub fn lea_cfb_encrypt(&self, key: &[u8], iv: &[u8; 16], pt: &[u8], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};
        match key.len() {
            16 => LeaKey128::new(key.try_into().unwrap()).cfb_encrypt(pt, iv, segment_bits),
            24 => LeaKey192::new(key.try_into().unwrap()).cfb_encrypt(pt, iv, segment_bits),
            32 => LeaKey256::new(key.try_into().unwrap()).cfb_encrypt(pt, iv, segment_bits),
            _ => Err("LEA_KEY_LEN_INVALID"),
        }
    }

    pub fn lea_cfb_decrypt(&self, key: &[u8], iv: &[u8; 16], ct: &[u8], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};
        match key.len() {
            16 => LeaKey128::new(key.try_into().unwrap()).cfb_decrypt(ct, iv, segment_bits),
            24 => LeaKey192::new(key.try_into().unwrap()).cfb_decrypt(ct, iv, segment_bits),
            32 => LeaKey256::new(key.try_into().unwrap()).cfb_decrypt(ct, iv, segment_bits),
            _ => Err("LEA_KEY_LEN_INVALID"),
        }
    }

    pub fn lea_cfb1_encrypt(&self, key: &[u8], iv: &[u8; 16], pt_bits: &[u8], bit_count: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};
        match key.len() {
            16 => LeaKey128::new(key.try_into().unwrap()).cfb1_encrypt(pt_bits, bit_count, iv),
            24 => LeaKey192::new(key.try_into().unwrap()).cfb1_encrypt(pt_bits, bit_count, iv),
            32 => LeaKey256::new(key.try_into().unwrap()).cfb1_encrypt(pt_bits, bit_count, iv),
            _ => Err("LEA_KEY_LEN_INVALID"),
        }
    }

    pub fn lea_cfb1_decrypt(&self, key: &[u8], iv: &[u8; 16], ct_bits: &[u8], bit_count: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::lea::{LeaKey128, LeaKey192, LeaKey256};
        match key.len() {
            16 => LeaKey128::new(key.try_into().unwrap()).cfb1_decrypt(ct_bits, bit_count, iv),
            24 => LeaKey192::new(key.try_into().unwrap()).cfb1_decrypt(ct_bits, bit_count, iv),
            32 => LeaKey256::new(key.try_into().unwrap()).cfb1_decrypt(ct_bits, bit_count, iv),
            _ => Err("LEA_KEY_LEN_INVALID"),
        }
    }

    // -------------------------- ARIA (RFC 5794 / KS X 1213-1) --------------------------

    pub fn aria_ecb_encrypt(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
        match key.len() {
            16 => AriaKey128::new(key.try_into().unwrap()).ecb_encrypt(data),
            24 => AriaKey192::new(key.try_into().unwrap()).ecb_encrypt(data),
            32 => AriaKey256::new(key.try_into().unwrap()).ecb_encrypt(data),
            _ => Err("ARIA_KEY_LEN_INVALID"),
        }
    }

    pub fn aria_ecb_decrypt(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
        match key.len() {
            16 => AriaKey128::new(key.try_into().unwrap()).ecb_decrypt(data),
            24 => AriaKey192::new(key.try_into().unwrap()).ecb_decrypt(data),
            32 => AriaKey256::new(key.try_into().unwrap()).ecb_decrypt(data),
            _ => Err("ARIA_KEY_LEN_INVALID"),
        }
    }

    pub fn aria_cbc_encrypt_pkcs7(&self, key: &[u8], iv: &[u8; 16], pt: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
        Ok(match key.len() {
            16 => AriaKey128::new(key.try_into().unwrap()).cbc_encrypt(pt, iv),
            24 => AriaKey192::new(key.try_into().unwrap()).cbc_encrypt(pt, iv),
            32 => AriaKey256::new(key.try_into().unwrap()).cbc_encrypt(pt, iv),
            _ => return Err("ARIA_KEY_LEN_INVALID"),
        })
    }

    pub fn aria_cbc_decrypt_pkcs7(&self, key: &[u8], iv: &[u8; 16], ct: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
        match key.len() {
            16 => AriaKey128::new(key.try_into().unwrap()).cbc_decrypt(ct, iv),
            24 => AriaKey192::new(key.try_into().unwrap()).cbc_decrypt(ct, iv),
            32 => AriaKey256::new(key.try_into().unwrap()).cbc_decrypt(ct, iv),
            _ => Err("ARIA_KEY_LEN_INVALID"),
        }
    }

    pub fn aria_cbc_encrypt_nopad(&self, key: &[u8], iv: &[u8; 16], pt: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
        match key.len() {
            16 => AriaKey128::new(key.try_into().unwrap()).cbc_encrypt_nopad(pt, iv),
            24 => AriaKey192::new(key.try_into().unwrap()).cbc_encrypt_nopad(pt, iv),
            32 => AriaKey256::new(key.try_into().unwrap()).cbc_encrypt_nopad(pt, iv),
            _ => Err("ARIA_KEY_LEN_INVALID"),
        }
    }

    pub fn aria_cbc_decrypt_nopad(&self, key: &[u8], iv: &[u8; 16], ct: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
        match key.len() {
            16 => AriaKey128::new(key.try_into().unwrap()).cbc_decrypt_nopad(ct, iv),
            24 => AriaKey192::new(key.try_into().unwrap()).cbc_decrypt_nopad(ct, iv),
            32 => AriaKey256::new(key.try_into().unwrap()).cbc_decrypt_nopad(ct, iv),
            _ => Err("ARIA_KEY_LEN_INVALID"),
        }
    }

    pub fn aria_ctr_crypt(&self, key: &[u8], init_counter: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
        Ok(match key.len() {
            16 => AriaKey128::new(key.try_into().unwrap()).ctr_crypt(data, init_counter),
            24 => AriaKey192::new(key.try_into().unwrap()).ctr_crypt(data, init_counter),
            32 => AriaKey256::new(key.try_into().unwrap()).ctr_crypt(data, init_counter),
            _ => return Err("ARIA_KEY_LEN_INVALID"),
        })
    }

    pub fn aria_ofb_crypt(&self, key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
        Ok(match key.len() {
            16 => AriaKey128::new(key.try_into().unwrap()).ofb_crypt(data, iv),
            24 => AriaKey192::new(key.try_into().unwrap()).ofb_crypt(data, iv),
            32 => AriaKey256::new(key.try_into().unwrap()).ofb_crypt(data, iv),
            _ => return Err("ARIA_KEY_LEN_INVALID"),
        })
    }

    pub fn aria_cfb_encrypt(&self, key: &[u8], iv: &[u8; 16], pt: &[u8], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
        match key.len() {
            16 => AriaKey128::new(key.try_into().unwrap()).cfb_encrypt(pt, iv, segment_bits),
            24 => AriaKey192::new(key.try_into().unwrap()).cfb_encrypt(pt, iv, segment_bits),
            32 => AriaKey256::new(key.try_into().unwrap()).cfb_encrypt(pt, iv, segment_bits),
            _ => Err("ARIA_KEY_LEN_INVALID"),
        }
    }

    pub fn aria_cfb_decrypt(&self, key: &[u8], iv: &[u8; 16], ct: &[u8], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
        match key.len() {
            16 => AriaKey128::new(key.try_into().unwrap()).cfb_decrypt(ct, iv, segment_bits),
            24 => AriaKey192::new(key.try_into().unwrap()).cfb_decrypt(ct, iv, segment_bits),
            32 => AriaKey256::new(key.try_into().unwrap()).cfb_decrypt(ct, iv, segment_bits),
            _ => Err("ARIA_KEY_LEN_INVALID"),
        }
    }

    pub fn aria_cfb1_encrypt(&self, key: &[u8], iv: &[u8; 16], pt_bits: &[u8], bit_count: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
        match key.len() {
            16 => AriaKey128::new(key.try_into().unwrap()).cfb1_encrypt(pt_bits, bit_count, iv),
            24 => AriaKey192::new(key.try_into().unwrap()).cfb1_encrypt(pt_bits, bit_count, iv),
            32 => AriaKey256::new(key.try_into().unwrap()).cfb1_encrypt(pt_bits, bit_count, iv),
            _ => Err("ARIA_KEY_LEN_INVALID"),
        }
    }

    pub fn aria_cfb1_decrypt(&self, key: &[u8], iv: &[u8; 16], ct_bits: &[u8], bit_count: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        use crate::core::aria::{AriaKey128, AriaKey192, AriaKey256};
        match key.len() {
            16 => AriaKey128::new(key.try_into().unwrap()).cfb1_decrypt(ct_bits, bit_count, iv),
            24 => AriaKey192::new(key.try_into().unwrap()).cfb1_decrypt(ct_bits, bit_count, iv),
            32 => AriaKey256::new(key.try_into().unwrap()).cfb1_decrypt(ct_bits, bit_count, iv),
            _ => Err("ARIA_KEY_LEN_INVALID"),
        }
    }

    // -------------------------- SEED-128 (RFC 4269 / KS X 1213) --------------------------

    pub fn seed_ecb_encrypt(&self, key: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        crate::core::seed::SeedKey128::new(key).ecb_encrypt(data)
    }

    pub fn seed_ecb_decrypt(&self, key: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        crate::core::seed::SeedKey128::new(key).ecb_decrypt(data)
    }

    pub fn seed_cbc_encrypt_pkcs7(&self, key: &[u8; 16], iv: &[u8; 16], pt: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        Ok(crate::core::seed::SeedKey128::new(key).cbc_encrypt(pt, iv))
    }

    pub fn seed_cbc_decrypt_pkcs7(&self, key: &[u8; 16], iv: &[u8; 16], ct: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        crate::core::seed::SeedKey128::new(key).cbc_decrypt(ct, iv)
    }

    pub fn seed_cbc_encrypt_nopad(&self, key: &[u8; 16], iv: &[u8; 16], pt: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        crate::core::seed::SeedKey128::new(key).cbc_encrypt_nopad(pt, iv)
    }

    pub fn seed_cbc_decrypt_nopad(&self, key: &[u8; 16], iv: &[u8; 16], ct: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        crate::core::seed::SeedKey128::new(key).cbc_decrypt_nopad(ct, iv)
    }

    pub fn seed_ctr_crypt(&self, key: &[u8; 16], init_counter: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        Ok(crate::core::seed::SeedKey128::new(key).ctr_crypt(data, init_counter))
    }

    pub fn seed_ofb_crypt(&self, key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        Ok(crate::core::seed::SeedKey128::new(key).ofb_crypt(data, iv))
    }

    pub fn seed_cfb_encrypt(&self, key: &[u8; 16], iv: &[u8; 16], pt: &[u8], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        crate::core::seed::SeedKey128::new(key).cfb_encrypt(pt, iv, segment_bits)
    }

    pub fn seed_cfb_decrypt(&self, key: &[u8; 16], iv: &[u8; 16], ct: &[u8], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        crate::core::seed::SeedKey128::new(key).cfb_decrypt(ct, iv, segment_bits)
    }

    pub fn seed_cfb1_encrypt(&self, key: &[u8; 16], iv: &[u8; 16], pt_bits: &[u8], bit_count: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        crate::core::seed::SeedKey128::new(key).cfb1_encrypt(pt_bits, bit_count, iv)
    }

    pub fn seed_cfb1_decrypt(&self, key: &[u8; 16], iv: &[u8; 16], ct_bits: &[u8], bit_count: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        crate::core::seed::SeedKey128::new(key).cfb1_decrypt(ct_bits, bit_count, iv)
    }

    // -------------------------- HIGHT-128 (ISO/IEC 18033-3, IETF kisa-hight) --------------------------
    //   8-byte 블록 → IV/counter: &[u8; 8]. GCM 부재 (SP 800-38D §5.2.1.1: 64-bit block 금지).

    pub fn hight_ecb_encrypt(&self, key: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        crate::core::hight::HightKey128::new(key).ecb_encrypt(data)
    }

    pub fn hight_ecb_decrypt(&self, key: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        crate::core::hight::HightKey128::new(key).ecb_decrypt(data)
    }

    pub fn hight_cbc_encrypt_pkcs7(&self, key: &[u8; 16], iv: &[u8; 8], pt: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        Ok(crate::core::hight::HightKey128::new(key).cbc_encrypt(pt, iv))
    }

    pub fn hight_cbc_decrypt_pkcs7(&self, key: &[u8; 16], iv: &[u8; 8], ct: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        crate::core::hight::HightKey128::new(key).cbc_decrypt(ct, iv)
    }

    pub fn hight_cbc_encrypt_nopad(&self, key: &[u8; 16], iv: &[u8; 8], pt: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        crate::core::hight::HightKey128::new(key).cbc_encrypt_nopad(pt, iv)
    }

    pub fn hight_cbc_decrypt_nopad(&self, key: &[u8; 16], iv: &[u8; 8], ct: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        crate::core::hight::HightKey128::new(key).cbc_decrypt_nopad(ct, iv)
    }

    pub fn hight_ctr_crypt_with_counter(&self, key: &[u8; 16], init_counter: &[u8; 8], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        Ok(crate::core::hight::HightKey128::new(key).ctr_crypt(data, init_counter))
    }

    pub fn hight_ofb_crypt(&self, key: &[u8; 16], iv: &[u8; 8], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        Ok(crate::core::hight::HightKey128::new(key).ofb_crypt(data, iv))
    }

    pub fn hight_cfb_encrypt(&self, key: &[u8; 16], iv: &[u8; 8], pt: &[u8], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        crate::core::hight::HightKey128::new(key).cfb_encrypt(pt, iv, segment_bits)
    }

    pub fn hight_cfb_decrypt(&self, key: &[u8; 16], iv: &[u8; 8], ct: &[u8], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        crate::core::hight::HightKey128::new(key).cfb_decrypt(ct, iv, segment_bits)
    }

    pub fn hight_cfb1_encrypt(&self, key: &[u8; 16], iv: &[u8; 8], pt_bits: &[u8], bit_count: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        crate::core::hight::HightKey128::new(key).cfb1_encrypt(pt_bits, bit_count, iv)
    }

    pub fn hight_cfb1_decrypt(&self, key: &[u8; 16], iv: &[u8; 8], ct_bits: &[u8], bit_count: usize) -> Result<Vec<u8>, &'static str> {
        self.check_service_state()?;
        crate::core::hight::HightKey128::new(key).cfb1_decrypt(ct_bits, bit_count, iv)
    }
}

// =============================================================================
// 장기 비밀키의 암호화 반출·반입 (키 래핑) — 모듈이 만든 키가 프로세스 수명을 넘길 수 있게 한다.
//
// 평문 CSP 는 경계를 넘지 않는다: 비밀키는 호출자가 넣은 키 암호화 키 (KEK, `SecretKey` =
// AES-256) 아래 **AES-256-GCM 으로 암호화된 블롭** 으로만 나가고, 같은 KEK 로만 돌아온다.
// 새 알고리즘은 없다 — 승인된 AES-256-GCM (SP 800-38D) 과 운영 DRBG 만 쓴다.
//
// 블롭 (전부 공개 가능):
//   version(1) = 0x01 ∥ key-type(1) ∥ nonce(12, DRBG) ∥ ciphertext(N) ∥ tag(16)
// AAD (블롭에 들어가지 않는다 — unwrap 때 호출자가 준 공개키·그룹으로 다시 만든다):
//   "kcmvp-key-wrap-v1"(17) ∥ version(1) ∥ key-type(1) ∥ 결합 데이터
//
// | key-type | 타입                     | 평문 (N)                         | 결합 데이터 (공개값)                          |
// |----------|--------------------------|----------------------------------|-----------------------------------------------|
// | 0x01     | `EcdhP256PrivateKey`     | d (32, BE)                       | Q.x(32) ∥ Q.y(32)                             |
// | 0x02     | `EcdhP224PrivateKey`     | d (28, BE)                       | Q.x(28) ∥ Q.y(28)                             |
// | 0x03     | `DhPrivateKey`           | x (q 길이, BE)                   | [p_bits]16 ∥ [q_bits]16 ∥ p ∥ q ∥ g ∥ y       |
// | 0x04     | `HybridResponderKeyPair` | ECDH d(32) ∥ ML-KEM seed d∥z(64) | Q_B.x(32) ∥ Q_B.y(32) ∥ ek(1184)              |
//
// 결합의 효과: 블롭은 다른 종류·다른 그룹·**다른 키의 공개키** 아래에서는 열리지 않는다
// (같은 KEK 로 싼 블롭끼리 바꿔치기해도 인증에서 걸린다). `decrypt_aes_gcm` 은 AAD 가
// 비어 있으므로 같은 KEK 로도 블롭을 열지 못한다 — 평문 CSP 를 꺼내는 우회로가 없다.
// =============================================================================

const KEY_WRAP_VERSION: u8 = 0x01;
const KEY_WRAP_AAD_DOMAIN: &[u8] = b"kcmvp-key-wrap-v1";
const KEY_WRAP_HEADER_LEN: usize = 2;
const KEY_WRAP_NONCE_LEN: usize = 12;
const KEY_WRAP_TAG_LEN: usize = 16;
/// 모듈 자신의 계산이 스스로와 어긋났다 (같은 d 에서 두 번 도출한 공개키가 다름, ML-KEM
/// round-trip 실패) — 블롭 내용으로는 일으킬 수 없는 결함 신호. **ErrorCritical 래치.**
const KEY_WRAP_PCT_FAIL: &str = "KEY_WRAP_PCT_FAIL";
/// 인증은 통과했지만 안의 값이 유효한 비밀키가 아니다 (범위 밖) — 블롭 내용의 문제. 래치 없음.
const KEY_WRAP_INVALID_KEY: &str = "KEY_WRAP_INVALID_KEY";

/// 봉인(sealed) 장치 — 경계 밖에서는 `WrappableKey` 를 구현할 수도, 평문 직렬화를 부를 수도 없다.
mod private_key_wrap_seal {
    /// 크레이트 안에서만 만들 수 있는 토큰 (`shared_secret_seal::Token` 과 같은 장치).
    pub struct Token(pub(crate) ());

    pub trait Sealed: Sized {
        /// 키가 속한 도메인 — FFDH 는 `DhParams`, 나머지는 `()`.
        type Domain;
        /// 짝 공개키 타입 — unwrap 때 호출자가 제시하고, 복원한 비밀키와 대조된다.
        type PublicKey;
        const TYPE_ID: u8;
        /// 평문 (= 암호문) 길이.
        fn secret_len(domain: &Self::Domain) -> usize;
        /// 호출자가 준 공개키로 만든 결합 데이터.
        fn public_binding(
            domain: &Self::Domain,
            public_key: &Self::PublicKey,
        ) -> Result<Vec<u8>, &'static str>;
        /// 평문을 `secret_out` (호출자의 소거 버퍼) 에 쓰고, 비밀키에서 **다시 도출한**
        /// 공개값의 결합 데이터를 돌려준다. 평문을 값으로 돌려주지 않는다.
        fn export_for_wrap(
            &self,
            domain: &Self::Domain,
            secret_out: &mut [u8],
            token: Token,
        ) -> Result<Vec<u8>, &'static str>;
        /// 평문 → 검증된 키 객체 + 그 키에서 도출한 결합 데이터.
        fn import_from_wrap(
            domain: &Self::Domain,
            secret: &[u8],
            token: Token,
        ) -> Result<(Self, Vec<u8>), &'static str>;
    }
}

/// `CryptoEngine::wrap_private_key` / `unwrap_private_key` 로 암호화 저장·복원할 수 있는
/// 비밀키 타입 — 아래 넷만 구현한다 (외부 구현 불가).
///
/// | 타입 | `Domain` | `PublicKey` |
/// |---|---|---|
/// | `EcdhP256PrivateKey` | `()` | `EcdhP256PublicKey` |
/// | `EcdhP224PrivateKey` | `()` | `EcdhP224PublicKey` |
/// | `DhPrivateKey` | `DhParams` | `DhPublicKey` |
/// | `HybridResponderKeyPair` | `()` | `HybridPublicKey` |
pub trait WrappableKey: private_key_wrap_seal::Sealed {}

impl private_key_wrap_seal::Sealed for EcdhP256PrivateKey {
    type Domain = ();
    type PublicKey = EcdhP256PublicKey;
    const TYPE_ID: u8 = 0x01;

    fn secret_len(_: &()) -> usize {
        32
    }

    fn public_binding(_: &(), pk: &EcdhP256PublicKey) -> Result<Vec<u8>, &'static str> {
        let mut b = Vec::with_capacity(64);
        b.extend_from_slice(&pk.x_be());
        b.extend_from_slice(&pk.y_be());
        Ok(b)
    }

    fn export_for_wrap(
        &self,
        domain: &(),
        secret_out: &mut [u8],
        _: private_key_wrap_seal::Token,
    ) -> Result<Vec<u8>, &'static str> {
        // Q = d·G 를 두 번 도출 — 한 번의 결함이 복원 불가능한 블롭을 만들지 않게.
        let pk = self.public_key()?;
        if pk != self.public_key()? || secret_out.len() != 32 {
            return Err(KEY_WRAP_PCT_FAIL);
        }
        secret_out.copy_from_slice(self.wrap_plaintext());
        Self::public_binding(domain, &pk)
    }

    fn import_from_wrap(
        domain: &(),
        secret: &[u8],
        _: private_key_wrap_seal::Token,
    ) -> Result<(Self, Vec<u8>), &'static str> {
        // 참조 변환 — d 의 스택 사본을 만들지 않는다. 범위 검사는 기존 반입 경로 그대로.
        let d: &[u8; 32] = secret.try_into().map_err(|_| KEY_WRAP_INVALID_KEY)?;
        let sk = EcdhP256PrivateKey::from_be_bytes(d).map_err(|_| KEY_WRAP_INVALID_KEY)?;
        let pk = sk.public_key()?;
        if pk != sk.public_key()? {
            return Err(KEY_WRAP_PCT_FAIL);
        }
        let binding = Self::public_binding(domain, &pk)?;
        Ok((sk, binding))
    }
}
impl WrappableKey for EcdhP256PrivateKey {}

impl private_key_wrap_seal::Sealed for EcdhP224PrivateKey {
    type Domain = ();
    type PublicKey = EcdhP224PublicKey;
    const TYPE_ID: u8 = 0x02;

    fn secret_len(_: &()) -> usize {
        28
    }

    fn public_binding(_: &(), pk: &EcdhP224PublicKey) -> Result<Vec<u8>, &'static str> {
        let mut b = Vec::with_capacity(56);
        b.extend_from_slice(&pk.x_be());
        b.extend_from_slice(&pk.y_be());
        Ok(b)
    }

    fn export_for_wrap(
        &self,
        domain: &(),
        secret_out: &mut [u8],
        _: private_key_wrap_seal::Token,
    ) -> Result<Vec<u8>, &'static str> {
        let pk = self.public_key()?;
        if pk != self.public_key()? || secret_out.len() != 28 {
            return Err(KEY_WRAP_PCT_FAIL);
        }
        secret_out.copy_from_slice(self.wrap_plaintext());
        Self::public_binding(domain, &pk)
    }

    fn import_from_wrap(
        domain: &(),
        secret: &[u8],
        _: private_key_wrap_seal::Token,
    ) -> Result<(Self, Vec<u8>), &'static str> {
        let d: &[u8; 28] = secret.try_into().map_err(|_| KEY_WRAP_INVALID_KEY)?;
        let sk = EcdhP224PrivateKey::from_be_bytes(d).map_err(|_| KEY_WRAP_INVALID_KEY)?;
        let pk = sk.public_key()?;
        if pk != sk.public_key()? {
            return Err(KEY_WRAP_PCT_FAIL);
        }
        let binding = Self::public_binding(domain, &pk)?;
        Ok((sk, binding))
    }
}
impl WrappableKey for EcdhP224PrivateKey {}

impl private_key_wrap_seal::Sealed for DhPrivateKey {
    type Domain = DhParams;
    type PublicKey = DhPublicKey;
    const TYPE_ID: u8 = 0x03;

    fn secret_len(params: &DhParams) -> usize {
        params.q_byte_len()
    }

    fn public_binding(params: &DhParams, pk: &DhPublicKey) -> Result<Vec<u8>, &'static str> {
        // 그룹 원문 (p, q, g) + 공개키 y. 길이가 다른 y 는 그대로 들어가 인증에서 걸린다.
        let mut b = params.wrap_group_binding()?;
        b.extend_from_slice(pk.as_be_bytes());
        Ok(b)
    }

    fn export_for_wrap(
        &self,
        params: &DhParams,
        secret_out: &mut [u8],
        _: private_key_wrap_seal::Token,
    ) -> Result<Vec<u8>, &'static str> {
        // x 가 이 그룹의 [1, q-1] 밖이면 거부. 이 검사만으로는 다른 그룹을 걸러내지 못한다
        // (q 길이가 같은 그룹이면 x < q' 가 거의 항상 성립) — 그 경우는 호출자 공개키와의
        // 대조 (`wrap_private_key` 의 `KEY_WRAP_PUBLIC_KEY_MISMATCH`) 가 잡는다.
        params
            .private_key_wrap_plaintext_into(self, secret_out)
            .map_err(|_| "KEY_WRAP_KEY_NOT_IN_GROUP")?;
        let r = params
            .derive_public(self)
            .map_err(|_| "KEY_WRAP_KEY_NOT_IN_GROUP")
            .and_then(|pk| {
                // y = g^x 를 다시 도출해 비교 (keygen 의 PCT 와 같은 검사).
                params.pairwise_consistency_check(self, &pk).map_err(|_| KEY_WRAP_PCT_FAIL)?;
                Self::public_binding(params, &pk)
            });
        if r.is_err() {
            secret_out.zeroize();
        }
        r
    }

    fn import_from_wrap(
        params: &DhParams,
        secret: &[u8],
        _: private_key_wrap_seal::Token,
    ) -> Result<(Self, Vec<u8>), &'static str> {
        // 기존 반입 경로 — 길이 + [1, q-1] 범위 검증.
        let sk = params.import_private_key(secret).map_err(|_| KEY_WRAP_INVALID_KEY)?;
        let pk = params.derive_public(&sk).map_err(|_| KEY_WRAP_INVALID_KEY)?;
        params.pairwise_consistency_check(&sk, &pk).map_err(|_| KEY_WRAP_PCT_FAIL)?;
        let binding = Self::public_binding(params, &pk)?;
        Ok((sk, binding))
    }
}
impl WrappableKey for DhPrivateKey {}

impl private_key_wrap_seal::Sealed for HybridResponderKeyPair {
    type Domain = ();
    type PublicKey = HybridPublicKey;
    const TYPE_ID: u8 = 0x04;

    fn secret_len(_: &()) -> usize {
        crate::core::hybrid_kex::HYBRID_WRAP_PLAINTEXT_LEN
    }

    fn public_binding(_: &(), pk: &HybridPublicKey) -> Result<Vec<u8>, &'static str> {
        Ok(pk.wrap_binding())
    }

    fn export_for_wrap(
        &self,
        _: &(),
        secret_out: &mut [u8],
        _: private_key_wrap_seal::Token,
    ) -> Result<Vec<u8>, &'static str> {
        let out: &mut [u8; crate::core::hybrid_kex::HYBRID_WRAP_PLAINTEXT_LEN] =
            secret_out.try_into().map_err(|_| "KEY_WRAP_EXPORT_FAIL")?;
        let r = self.wrap_plaintext_into(out).map_err(|e| match e {
            "ECDH_PCT_FAIL" => KEY_WRAP_PCT_FAIL,
            _ => "KEY_WRAP_EXPORT_FAIL", // 방어적 — seed 는 항상 있다
        });
        if r.is_err() {
            out.zeroize();
        }
        r
    }

    fn import_from_wrap(
        _: &(),
        secret: &[u8],
        _: private_key_wrap_seal::Token,
    ) -> Result<(Self, Vec<u8>), &'static str> {
        // keygen 과 같은 검증 (범위, ECDH PCT, ML-KEM PCT) 을 다시 한다.
        crate::core::hybrid_kex::responder_keypair_from_wrap_plaintext(secret).map_err(|e| match e {
            "ECDH_PCT_FAIL" | "MLKEM_PCT_FAIL" => KEY_WRAP_PCT_FAIL,
            _ => KEY_WRAP_INVALID_KEY,
        })
    }
}
impl WrappableKey for HybridResponderKeyPair {}

impl CryptoEngine {
    /// 비밀키를 KEK (AES-256-GCM) 로 암호화한 블롭으로 내보낸다 — 장기 키의 저장용.
    ///
    /// - `key`: `EcdhP256PrivateKey` / `EcdhP224PrivateKey` / `DhPrivateKey` /
    ///   `HybridResponderKeyPair` (`WrappableKey` — 다른 타입은 컴파일되지 않는다).
    /// - `domain`: FFDH 는 그 키의 `DhParams`, 나머지는 `&()`.
    /// - `public_key`: 이 비밀키의 **짝 공개키** (keygen 이 돌려준 것) — unwrap 과 대칭.
    ///   비밀키에서 (그 `domain` 아래) 다시 도출한 공개키와 다르면 블롭을 내지 않는다.
    /// - 반환: `version ∥ key-type ∥ nonce(12) ∥ ciphertext ∥ tag(16)` — 비밀이 아니다.
    ///   복원에는 같은 KEK 와 같은 공개키 (FFDH 는 그룹도) 가 필요하므로 함께 보관할 것.
    ///
    /// 평문 비밀키는 경계 안의 소거 버퍼에만 있고 반환 전에 지워진다. 공개값은 비밀키에서
    /// 다시 도출해 (두 번, 비교) 호출자의 공개키와 대조한 뒤 AAD 에 묶는다.
    ///
    /// **왜 공개키를 받는가**: `DhPrivateKey` 는 x 만 담고 그룹을 모른다. 다른 그룹의
    /// `DhParams` 를 넘겨도 x < q' 이기만 하면 (q 길이가 같으면 거의 항상) 범위 검사를
    /// 통과하고, 블롭은 (그 그룹, y' = g'^x) 에 묶여 **실제 그룹·공개키로는 열 수 없게**
    /// 된다. 호출자가 아는 공개키와 대조해야 저장 시점에 걸러진다.
    ///
    /// **Nonce**: 호출마다 운영 DRBG 에서 96 bit 를 새로 뽑는다. 무작위 nonce 이므로 한 KEK
    /// 로 수행하는 GCM 암호화는 (`encrypt_aes_gcm` 호출을 포함해) **2^32 회 이하** 여야
    /// 한다 (SP 800-38D §8.3). KEK 는 키 래핑 전용으로 두기를 권한다.
    ///
    /// 오류 — 상태 불변, 블롭 없음, DRBG 출력 미소비:
    /// - 게이트 거부.
    /// - `KEY_WRAP_KEY_NOT_IN_GROUP` (FFDH — x 가 그 그룹의 [1, q-1] 이 아님).
    /// - `KEY_WRAP_PUBLIC_KEY_MISMATCH` — `public_key` 가 이 비밀키 (와 `domain`) 의 짝이
    ///   아니다: 다른 키의 공개키, 또는 FFDH 에서 다른 그룹. **호출자 입력 오류.**
    ///
    /// **ErrorCritical 래치**: DRBG 결함, 그리고 `KEY_WRAP_PCT_FAIL` — 같은 비밀키에서
    /// 공개키를 두 번 도출했는데 서로 다르다 (계산 결함; 호출자의 공개키와는 무관한 검사).
    pub fn wrap_private_key<K: WrappableKey>(
        &self,
        kek: &SecretKey,
        key: &K,
        domain: &K::Domain,
        public_key: &K::PublicKey,
    ) -> Result<Vec<u8>, &'static str> {
        // 본문은 인라인 금지 `wrap_inner` 에서 실행하고, 반환 직후 그 죽은 프레임 (KEK 키
        // 스케줄의 이동 사본, GCM 블록 임시값) 을 덮는다. 반환값은 암호문 블롭.
        #[inline(never)]
        fn wrap_inner<K: WrappableKey>(
            engine: &CryptoEngine,
            kek: &SecretKey,
            key: &K,
            domain: &K::Domain,
            public_key: &K::PublicKey,
        ) -> Result<Vec<u8>, &'static str> {
            engine.check_service_state()?;
            // 호출자가 준 공개키의 결합 데이터 (공개값만 — 비밀키를 건드리기 전에 만든다).
            let expected = K::public_binding(domain, public_key)?;
            // 평문은 정확한 길이의 힙 버퍼 하나에만 — 재할당 없음, 모든 경로에서 소거.
            let mut secret = zeroize::Zeroizing::new(vec![0u8; K::secret_len(domain)]);
            let token = private_key_wrap_seal::Token(());
            let binding = match key.export_for_wrap(domain, &mut secret, token) {
                Ok(binding) => binding,
                Err(e) => {
                    if e == KEY_WRAP_PCT_FAIL {
                        engine.enter_error_critical();
                    }
                    return Err(e);
                }
            };
            // 비밀키에서 도출한 공개값 ≠ 호출자의 공개값 → 복원할 수 없는 블롭이 된다.
            // 봉인 (DRBG nonce) 전에 거부. 공개값끼리의 비교라 상수시간일 필요가 없고,
            // 계산 결함 (`KEY_WRAP_PCT_FAIL`, 위) 과 달리 입력 오류이므로 래치하지 않는다.
            if binding != expected {
                return Err("KEY_WRAP_PUBLIC_KEY_MISMATCH");
            }
            engine.seal_wrapped_key(kek, K::TYPE_ID, &binding, &secret)
        }
        let out = wrap_inner(self, kek, key, domain, public_key);
        crate::core::ml_kem::scrub_dead_stack();
        out
    }

    /// `wrap_private_key` 의 짝 — 블롭을 열어 검증된 비밀키 객체로 복원한다.
    ///
    /// - `domain`: FFDH 는 래핑 때와 같은 `DhParams`, 나머지는 `&()`.
    /// - `public_key`: 이 비밀키의 짝 공개키 (keygen 이 돌려준 것). AAD 를 다시 만드는 데
    ///   쓰이고, 복원한 비밀키에서 도출한 공개키와 대조된다.
    /// - 반환 타입 `K` 는 호출 쪽에서 지정한다:
    ///   `let sk: EcdhP256PrivateKey = engine.unwrap_private_key(&kek, &blob, &(), &pk)?;`
    ///
    /// 순서: 게이트 → 형식 검사 → **태그 검증 (복호보다 먼저)** → 범위 검증 (기존 반입
    /// 경로와 같은 검사) → 공개키 재도출·대조 (하이브리드는 ML-KEM round-trip 포함).
    /// DRBG 를 쓰지 않는다.
    ///
    /// 오류 (비밀에 의존하는 정보를 담지 않는다):
    /// - `KEY_WRAP_BLOB_TOO_SHORT` / `KEY_WRAP_UNSUPPORTED_VERSION` / `KEY_WRAP_TYPE_MISMATCH`
    ///   / `KEY_WRAP_BLOB_LEN` — 형식 (공개 헤더·길이만 본다).
    /// - `KEY_WRAP_AUTH_FAIL` — 태그 불일치. 다른 KEK, 변조, 다른 공개키·그룹·종류를 구분하지
    ///   않는 **단일 코드** 이고, 이 경우 복호 자체를 하지 않는다 (평문 없음).
    /// - `KEY_WRAP_INVALID_KEY` / `KEY_WRAP_PUBLIC_KEY_MISMATCH` — 인증은 통과했지만 안의
    ///   값이 유효한 키가 아니거나 제시된 공개키와 짝이 아니다. 이 모듈의 wrap 은 그런
    ///   블롭을 만들지 않으므로 KEK 를 아는 쪽이 밖에서 만든 블롭이다 — **블롭의 문제** 로
    ///   보고 래치하지 않는다 (결정적으로 재현되는 입력 오류).
    /// - `KEY_WRAP_PCT_FAIL` — 같은 비밀키에서 공개키를 두 번 도출했는데 서로 다르거나
    ///   ML-KEM round-trip 이 실패. 블롭 내용으로는 일으킬 수 없는 **모듈 결함** 이므로
    ///   ErrorCritical 로 래치한다 (keygen 의 PCT 실패와 같은 분류).
    pub fn unwrap_private_key<K: WrappableKey>(
        &self,
        kek: &SecretKey,
        blob: &[u8],
        domain: &K::Domain,
        public_key: &K::PublicKey,
    ) -> Result<K, &'static str> {
        // `wrap_private_key` 와 같은 구조. 반환되는 키 객체의 비밀은 힙에 있어 이동 시
        // 포인터만 복사된다.
        #[inline(never)]
        fn unwrap_inner<K: WrappableKey>(
            engine: &CryptoEngine,
            kek: &SecretKey,
            blob: &[u8],
            domain: &K::Domain,
            public_key: &K::PublicKey,
        ) -> Result<K, &'static str> {
            engine.check_service_state()?;
            let expected = K::public_binding(domain, public_key)?;
            let secret =
                engine.open_wrapped_key(kek, K::TYPE_ID, K::secret_len(domain), &expected, blob)?;
            let token = private_key_wrap_seal::Token(());
            let (key, derived) = match K::import_from_wrap(domain, &secret, token) {
                Ok(pair) => pair,
                Err(e) => {
                    if e == KEY_WRAP_PCT_FAIL {
                        engine.enter_error_critical();
                    }
                    return Err(e);
                }
            };
            // 공개값끼리의 비교 — 상수시간일 필요가 없다. 불일치 시 `key` 는 drop 으로 소거.
            if derived != expected {
                return Err("KEY_WRAP_PUBLIC_KEY_MISMATCH");
            }
            Ok(key)
        }
        let out = unwrap_inner(self, kek, blob, domain, public_key);
        crate::core::ml_kem::scrub_dead_stack();
        out
    }

    /// AAD = 도메인 문자열 ∥ version ∥ key-type ∥ 결합 데이터 (전부 공개값).
    fn key_wrap_aad(type_id: u8, binding: &[u8]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(KEY_WRAP_AAD_DOMAIN.len() + 2 + binding.len());
        aad.extend_from_slice(KEY_WRAP_AAD_DOMAIN);
        aad.push(KEY_WRAP_VERSION);
        aad.push(type_id);
        aad.extend_from_slice(binding);
        aad
    }

    /// wrap 공통 (비제네릭) — DRBG nonce + AES-256-GCM + 블롭 조립. 게이트는 호출자가 통과.
    /// 락 규율: 상태 guard 없이 `lock_drbg()` 만 잡고, nonce 를 뽑은 블록 끝에서 놓는다.
    fn seal_wrapped_key(
        &self,
        kek: &SecretKey,
        type_id: u8,
        binding: &[u8],
        secret: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        let mut nonce = [0u8; KEY_WRAP_NONCE_LEN];
        let drbg_result = {
            let mut drbg_lock = self.lock_drbg()?;
            drbg_generate_with_reseed(&mut drbg_lock, &mut nonce)
        };
        if let Err(e) = drbg_result {
            // DRBG 락은 위 블록에서 해제됨 → 다른 nonce 서비스와 같이 ErrorCritical.
            self.enter_error_critical();
            return Err(e);
        }

        let aad = Self::key_wrap_aad(type_id, binding);
        let (ciphertext, tag) = crate::core::aes::AesKey256::new(&kek.key_material)
            .gcm_encrypt(secret, &aad, &nonce)
            .map_err(|_| "KEY_WRAP_ENCRYPT_FAIL")?;

        let mut out =
            Vec::with_capacity(KEY_WRAP_HEADER_LEN + KEY_WRAP_NONCE_LEN + ciphertext.len() + KEY_WRAP_TAG_LEN);
        out.push(KEY_WRAP_VERSION);
        out.push(type_id);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// unwrap 공통 (비제네릭) — 형식 검사 + AES-256-GCM 인증·복호. 게이트는 호출자가 통과.
    /// 코어 `gcm_decrypt` 는 태그를 상수시간으로 **먼저** 검증하고 불일치면 복호하지 않는다.
    /// 평문은 소거 버퍼 (`Zeroizing`) 로만 나간다.
    fn open_wrapped_key(
        &self,
        kek: &SecretKey,
        type_id: u8,
        secret_len: usize,
        binding: &[u8],
        blob: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, &'static str> {
        const OVERHEAD: usize = KEY_WRAP_HEADER_LEN + KEY_WRAP_NONCE_LEN + KEY_WRAP_TAG_LEN;
        if blob.len() < OVERHEAD {
            return Err("KEY_WRAP_BLOB_TOO_SHORT");
        }
        if blob[0] != KEY_WRAP_VERSION {
            return Err("KEY_WRAP_UNSUPPORTED_VERSION");
        }
        if blob[1] != type_id {
            return Err("KEY_WRAP_TYPE_MISMATCH");
        }
        if blob.len() - OVERHEAD != secret_len {
            return Err("KEY_WRAP_BLOB_LEN");
        }
        let (nonce, rest) = blob[KEY_WRAP_HEADER_LEN..].split_at(KEY_WRAP_NONCE_LEN);
        let (ciphertext, tag) = rest.split_at(secret_len);
        // 길이는 위에서 확인됨 → 변환 실패는 도달 불가지만 패닉 대신 오류로 처리.
        let tag: &[u8; KEY_WRAP_TAG_LEN] = tag.try_into().map_err(|_| "KEY_WRAP_BLOB_LEN")?;

        let aad = Self::key_wrap_aad(type_id, binding);
        crate::core::aes::AesKey256::new(&kek.key_material)
            .gcm_decrypt(ciphertext, &aad, nonce, tag)
            .map(zeroize::Zeroizing::new)
            .map_err(|_| "KEY_WRAP_AUTH_FAIL")
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    // Task 11: Engine DRBG nonce 경로가 generic refactor (KcmvpDrbg = Drbg<AesKey256>) 후에도
    // 정상 동작하는지 검증하는 smoke test.
    #[test]
    fn engine_drbg_nonce_path_unchanged() {
        let engine = CryptoEngine::new();
        engine.power_on().unwrap();
        let mut buf = [0u8; 16];
        engine.gen_random_for_test(&mut buf).unwrap();
        assert!(buf.iter().any(|&b| b != 0), "DRBG는 모두 0 출력 금지");
    }

    // Fix 1: FSM 진입 경로
    #[test]
    fn new_engine_starts_in_power_off() {
        let engine = CryptoEngine::new();
        assert_eq!(engine.state().unwrap(), ModuleState::PowerOff);
    }

    #[test]
    fn power_on_transitions_to_idle() {
        let engine = CryptoEngine::new();
        engine.power_on().expect("power_on should succeed from PowerOff");
        assert_eq!(engine.state().unwrap(), ModuleState::Idle);
    }

    #[test]
    fn power_on_rejects_when_not_in_power_off() {
        let engine = CryptoEngine::new();
        engine.power_on().unwrap();
        assert!(
            engine.power_on().is_err(),
            "second power_on must fail: only PowerOff to PowerOnSelfTest transition allowed"
        );
    }

    /// power_on 의 이미지 무결성 단계용: 고유 디렉터리에 지정한 파일 이름으로 이미지를 만든다.
    fn image_fixture(tag: &str, file_name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir()
            .join(format!("kcmvp_power_on_image_{}_{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let image = dir.join(file_name);
        std::fs::write(&image, b"power_on image fixture").unwrap();
        (dir, image)
    }

    /// 실행 중인 이미지가 모듈 자신의 공유객체인데 sidecar 가 없으면 power_on 은 실패하고
    /// 영구 잠금된다 (검증되지 않은 납품 이미지). 실제 공유객체를 로드하지 않고 경로만 주입.
    #[test]
    fn power_on_fails_closed_when_module_shared_object_has_no_sidecar() {
        let (dir, image) = image_fixture("so_no_sidecar", "libcrypto_module.so");
        let engine = CryptoEngine::new();
        let got = engine.power_on_with_image(Some(&image));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got, Err("INTEGRITY_SIDECAR_REQUIRED"));
        assert_eq!(engine.state().unwrap(), ModuleState::ErrorCritical);
        assert!(engine.power_on().is_err(), "잠금 후 재시도 불가");
    }

    /// 상대경로로 로드된 모듈 공유객체 → 소스 검사로 fallback 하지 않고 영구 잠금.
    /// power_on 초기 실패 경로도 다른 잠금 경로처럼 DRBG 소거 표시를 남긴다.
    #[test]
    fn power_on_fails_closed_for_relative_module_shared_object() {
        let engine = CryptoEngine::new();
        let got = engine.power_on_with_image(Some(std::path::Path::new("./libcrypto_module.so")));
        assert_eq!(got, Err("INTEGRITY_MODULE_PATH_RELATIVE"));
        assert_eq!(engine.state().unwrap(), ModuleState::ErrorCritical);
        assert!(engine.drbg_wipe_pending.load(Ordering::SeqCst), "초기 실패 경로도 소거 표시");
    }

    /// 정적 링크 호스트(임의 실행파일)는 sidecar 가 없어도 종전대로 통과 — 기본 빌드의
    /// 이름 규칙: 모듈 공유객체 이름이 아니면 호스트로 본다.
    #[cfg(not(feature = "capi"))]
    #[test]
    fn power_on_passes_for_static_host_without_sidecar() {
        let (dir, image) = image_fixture("host_no_sidecar", "myapp");
        let engine = CryptoEngine::new();
        let got = engine.power_on_with_image(Some(&image));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got, Ok(()));
        assert_eq!(engine.state().unwrap(), ModuleState::Idle);
    }

    /// capi 빌드: 정적 링크 호스트 = 이 프로세스의 주 실행파일 (여기서는 시험 바이너리) 만
    /// sidecar 없이 통과한다. 주 실행파일이 아닌 이미지는 이름이 무엇이든 영구 잠금 —
    /// 이름을 바꾼 공유객체 (`libcmx.so`) 가 sidecar 없이 통과하던 길이 닫혔다.
    #[cfg(all(unix, feature = "capi"))]
    #[test]
    fn capi_build_accepts_a_missing_sidecar_only_for_the_main_executable() {
        let exe = std::env::current_exe().unwrap();
        let host = CryptoEngine::new();
        assert_eq!(host.power_on_with_image(Some(&exe)), Ok(()));
        assert_eq!(host.state().unwrap(), ModuleState::Idle);

        for name in ["libcmx.so", "myapp"] {
            let (dir, image) = image_fixture("capi_not_main", name);
            let engine = CryptoEngine::new();
            let got = engine.power_on_with_image(Some(&image));
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(got, Err("INTEGRITY_SIDECAR_REQUIRED"), "{name}");
            assert_eq!(engine.state().unwrap(), ModuleState::ErrorCritical);
            assert!(engine.drbg_wipe_pending.load(Ordering::SeqCst));
        }
    }

    /// 자기 위치를 못 찾은 경우도 종전대로 통과 (소스 측정만).
    #[test]
    fn power_on_passes_when_image_is_not_located() {
        let engine = CryptoEngine::new();
        assert_eq!(engine.power_on_with_image(None), Ok(()));
        assert_eq!(engine.state().unwrap(), ModuleState::Idle);
    }

    /// 모듈 공유객체 + 올바른 sidecar → 통과, 이미지가 바뀌면 종전 오류 코드로 잠금.
    #[test]
    fn power_on_with_stamped_module_shared_object() {
        let (dir, image) = image_fixture("so_stamped", "libcrypto_module.so");
        crate::core::integrity::stamp_file_sidecar(&image).unwrap();
        let ok_engine = CryptoEngine::new();
        let ok = ok_engine.power_on_with_image(Some(&image));
        std::fs::write(&image, b"patched image").unwrap();
        let bad_engine = CryptoEngine::new();
        let bad = bad_engine.power_on_with_image(Some(&image));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(ok, Ok(()));
        assert_eq!(ok_engine.state().unwrap(), ModuleState::Idle);
        assert_eq!(bad, Err("INTEGRITY_BINARY_FAILURE"));
        assert_eq!(bad_engine.state().unwrap(), ModuleState::ErrorCritical);
    }

    /// 우선순위 5 — power_on() 이 실제로 KAT 전량 실행 후에만 Idle 진입.
    /// (KAT 함수 자체의 정확성은 `core::self_test::tests` 의 KAT별 회귀가 보증.)
    #[test]
    fn power_on_runs_post_kats_before_idle() {
        let engine = CryptoEngine::new();
        // run_post_kats 직접 호출 — power_on 이 동일 진입점을 사용함을 보증.
        crate::core::self_test::run_post_kats().expect("POST KATs must pass on healthy build");
        // power_on 도 동일한 KAT 통과 후 Idle 로 전이.
        engine.power_on().expect("power_on with passing KATs reaches Idle");
        assert_eq!(engine.state().unwrap(), ModuleState::Idle);
    }

    // 참고: Fix 2 (generate 버퍼 길이) 회귀 테스트는 src/rng/drbg.rs로 이동.

    // Fix 3: Lock poisoning 내성
    // 다른 스레드가 락을 쥔 채 패닉하면 락이 poisoned 상태가 됨.
    // KCMVP 모듈은 이 경우에도 패닉 대신 ErrorCritical로 전이하고 Err을 반환해야 함.
    #[test]
    fn encrypt_does_not_panic_on_poisoned_state_lock() {
        use std::sync::Arc;
        use std::thread;

        let engine = Arc::new(CryptoEngine::new());
        engine.power_on().unwrap();

        // 의도적으로 쓰기 락을 쥔 채 패닉 → 락 poisoning 유도
        let engine_clone = Arc::clone(&engine);
        let _ = thread::spawn(move || {
            let _guard = engine_clone.current_state.write().unwrap();
            panic!("intentional panic to poison state lock");
        })
        .join();

        let key = SecretKey { key_material: Box::new([0; 32]) };
        // 과거에는 .unwrap() 으로 패닉했다 (Fix 3) — 지금은 ErrorCritical 래치 + Err 반환
        let result = engine.encrypt_aes_gcm(&key, &[1, 2, 3]);
        assert!(result.is_err(), "poisoned state lock: Err 반환 (패닉 금지)");
        assert_eq!(stored_state(&engine), ModuleState::ErrorCritical, "poisoning → ErrorCritical 래치");
    }

    /// 다른 스레드가 state write 락을 쥔 채 패닉 → 락 poisoning 유도.
    fn poison_state_lock(engine: &Arc<CryptoEngine>) {
        let engine_clone = Arc::clone(engine);
        let _ = std::thread::spawn(move || {
            let _guard = engine_clone.current_state.write().unwrap();
            panic!("intentional panic to poison state lock");
        })
        .join();
        assert!(engine.current_state.is_poisoned());
    }

    /// poison 여부와 무관하게 저장된 FSM 값을 읽는다 (래치 여부 확인용).
    fn stored_state(engine: &CryptoEngine) -> ModuleState {
        *engine.current_state.read().unwrap_or_else(|p| p.into_inner())
    }

    // ENG-R4-03: 상태 조회 서비스도 poisoning 을 ErrorCritical 로 래치하고 그 상태를 보고해야 한다.
    // (std 는 poison 플래그를 지우지 않으므로, 래치 없이 Err 만 내면 state() 는 영원히 Err.)
    #[test]
    fn state_reports_error_critical_after_state_lock_poison() {
        let engine = Arc::new(ready_engine());
        poison_state_lock(&engine);
        assert_eq!(engine.state(), Ok(ModuleState::ErrorCritical));
        assert_eq!(stored_state(&engine), ModuleState::ErrorCritical);
        // 이후 호출도 계속 ErrorCritical 을 보고 (일방통행).
        assert_eq!(engine.state(), Ok(ModuleState::ErrorCritical));
    }

    #[test]
    fn power_on_latches_on_poisoned_state_lock() {
        let engine = Arc::new(CryptoEngine::new());
        poison_state_lock(&engine);
        assert_eq!(engine.power_on(), Err("STATE_LOCK_POISONED"));
        assert_eq!(stored_state(&engine), ModuleState::ErrorCritical, "power_on 이 래치해야");
        // 래치 후에는 재시도해도 복구 불가.
        assert!(engine.power_on().is_err());
        assert_eq!(stored_state(&engine), ModuleState::ErrorCritical);
    }

    #[test]
    fn encrypt_does_not_panic_on_poisoned_drbg_lock() {
        use std::sync::Arc;
        use std::thread;

        let engine = Arc::new(CryptoEngine::new());
        engine.power_on().unwrap();

        let engine_clone = Arc::clone(&engine);
        let _ = thread::spawn(move || {
            let _guard = engine_clone.drbg.lock().unwrap();
            panic!("intentional panic to poison drbg lock");
        })
        .join();

        let key = SecretKey { key_material: Box::new([0; 32]) };
        let result = engine.encrypt_aes_gcm(&key, &[1, 2, 3]);
        assert_eq!(result, Err("DRBG_LOCK_POISONED"), "poisoned drbg lock: Err 반환 (패닉 금지)");
        assert_eq!(stored_state(&engine), ModuleState::ErrorCritical, "DRBG poisoning → ErrorCritical 래치");
    }

    // --- Priority 1 Phase 4: CryptoEngine::encrypt_aes_gcm 실 GCM 연결 검증 ---

    #[test]
    fn encrypt_aes_gcm_returns_nonce_ct_tag_format() {
        // 출력 형식: 12B nonce || NB ciphertext || 16B tag
        let engine = CryptoEngine::new();
        engine.power_on().unwrap();
        let key = SecretKey { key_material: Box::new([0x42; 32]) };
        let pt = b"Hello, KCMVP world!";
        let out = engine.encrypt_aes_gcm(&key, pt).expect("암호화 성공");
        assert_eq!(out.len(), 12 + pt.len() + 16, "nonce+ct+tag 길이");
    }

    #[test]
    fn encrypt_aes_gcm_roundtrip_via_aes_key256() {
        // engine.encrypt_aes_gcm 출력을 같은 키로 AesKey256::gcm_decrypt에 통과.
        // CSP 호환성·자기-기술적 패키징 검증.
        use crate::core::aes::AesKey256;
        let engine = CryptoEngine::new();
        engine.power_on().unwrap();
        let key_bytes = [0x77u8; 32];
        let key = SecretKey { key_material: Box::new(key_bytes) };
        let pt = b"end-to-end through CryptoEngine portal";
        let out = engine.encrypt_aes_gcm(&key, pt).expect("암호화 성공");

        // 형식 분리
        let nonce: [u8; 12] = out[..12].try_into().unwrap();
        let tag: [u8; 16] = out[out.len() - 16..].try_into().unwrap();
        let ct = &out[12..out.len() - 16];

        let aes = AesKey256::new(&key_bytes);
        let decrypted = aes.gcm_decrypt(ct, &[], &nonce, &tag).expect("복호화 성공");
        assert_eq!(&decrypted[..], &pt[..]);
    }

    #[test]
    fn encrypt_aes_gcm_two_calls_use_different_nonces() {
        // 같은 키·평문이라도 nonce가 매 호출 달라야 (DRBG 출력 다름) → 출력 다름
        let engine = CryptoEngine::new();
        engine.power_on().unwrap();
        let key = SecretKey { key_material: Box::new([0x33; 32]) };
        let pt = b"identical plaintext twice";
        let out1 = engine.encrypt_aes_gcm(&key, pt).unwrap();
        let out2 = engine.encrypt_aes_gcm(&key, pt).unwrap();
        assert_ne!(out1, out2, "DRBG nonce 변동으로 출력은 매 호출 달라야");
    }

    #[test]
    fn independent_engines_produce_different_gcm_nonces() {
        // KCMVP §9.2 / SP 800-90A: 운영 DRBG 는 power_on 시 실 엔트로피로 시딩되어야 한다.
        // 두 독립 엔진이 같은 키·평문으로 GCM 암호화 시 nonce 가 달라야 한다
        // (시딩되지 않으면 두 엔진 모두 all-zero seed 에서 동일 결정적 nonce 생성 →
        //  같은 키 하 GCM IV 재사용 = 치명적 취약점).
        let e1 = CryptoEngine::new();
        e1.power_on().unwrap();
        let e2 = CryptoEngine::new();
        e2.power_on().unwrap();

        let key = SecretKey { key_material: Box::new([0x5a; 32]) };
        let pt = b"same key, same plaintext, two fresh engines";
        let out1 = e1.encrypt_aes_gcm(&key, pt).unwrap();
        let out2 = e2.encrypt_aes_gcm(&key, pt).unwrap();

        let nonce1 = &out1[..12];
        let nonce2 = &out2[..12];
        assert_ne!(
            nonce1, nonce2,
            "독립 엔진이 동일 nonce 생성 — 운영 DRBG 가 엔트로피로 시딩되지 않음 (GCM IV 재사용)"
        );
    }

    #[test]
    fn module_reseeds_instead_of_bricking_at_reseed_limit() {
        // SP 800-90A §9.3: reseed_counter 한계 도달은 일상 신호 — reseed 후 계속 동작해야지
        // ErrorCritical 로 모듈 전체를 영구 brick 시키면 안 된다.
        let e = CryptoEngine::new();
        e.power_on().unwrap();
        // 1,000,000+ 회 generate 호출 상황을 시뮬레이션 (한계 초과로 강제).
        {
            let mut d = e.drbg.lock().unwrap();
            d.state.reseed_counter = KcmvpDrbg::MAX_RESEED_LIMIT + 1;
        }
        let key = SecretKey { key_material: Box::new([0x5a; 32]) };
        let out = e.encrypt_aes_gcm(&key, b"after reseed limit");
        assert!(out.is_ok(), "한계 도달 시 reseed 후 동작해야 — got {:?}", out.err());
        assert_eq!(
            e.state().unwrap(),
            ModuleState::Idle,
            "RESEED_REQUIRED 로 ErrorCritical brick 되면 안 됨"
        );
    }

    // 참고: DRBG generate / reseed 단위 테스트는 src/rng/drbg.rs로 이동 (Phase 3).

    #[test]
    fn keygen_reseeds_instead_of_bricking_at_reseed_limit() {
        // F3 회귀: keygen 경로도 reseed 한계 도달 시 자동 reseed 후 계속 동작해야 —
        // RESEED_REQUIRED 로 keygen 서비스가 영구 실패(가용성 DoS)하면 안 된다.
        let e = CryptoEngine::new();
        e.power_on().unwrap();
        {
            let mut d = e.drbg.lock().unwrap();
            d.state.reseed_counter = KcmvpDrbg::MAX_RESEED_LIMIT + 1;
        }
        let r = e.ecdh_p256_keygen();
        assert!(r.is_ok(), "한계 도달 시 keygen 은 reseed 후 성공해야 — got {:?}", r.err());
        assert_eq!(
            e.state().unwrap(),
            ModuleState::Idle,
            "RESEED_REQUIRED 로 keygen 이 모듈을 brick 하면 안 됨"
        );
    }

    #[test]
    fn crngt_fault_during_keygen_locks_module() {
        // H-2 회귀: keygen 경로에서 CRNGT(하드웨어 결함) 발생 시 모듈이 영구 잠금돼야 한다.
        // (이전엔 reject-limit 만 잠갔고 CRNGT 는 평범한 Err 로 새어나가 Idle 유지.)
        let e = CryptoEngine::new();
        e.power_on().unwrap();
        assert_eq!(e.state().unwrap(), ModuleState::Idle);

        // 동일 결정적 시드의 별도 DRBG 로 다음 출력 블록을 학습.
        let seed = [0x33u8; 48];
        let first_block = {
            let mut probe = KcmvpDrbg::new_zeroed();
            probe.instantiate_with_entropy(&seed, &[], &[], true).unwrap();
            let mut b = [0u8; 16];
            probe.generate(&mut b, &[]).unwrap();
            b
        };
        // Engine DRBG 를 같은 시드로 재인스턴스화 + previous_block 프라이밍 → 다음 generate 블록 0 에서 CRNGT.
        {
            let mut d = e.drbg.lock().unwrap();
            d.instantiate_with_entropy(&seed, &[], &[], true).unwrap();
            d.previous_block.copy_from_slice(&first_block);
        }

        let r = e.ecdh_p256_keygen();
        assert!(r.is_err(), "CRNGT 결함 시 keygen 실패해야");
        assert_eq!(
            e.state().unwrap(),
            ModuleState::ErrorCritical,
            "CRNGT 하드웨어 결함 → 모듈 영구 잠금 (H-2)"
        );
    }

    // --- 우선순위 7: Engine ECDSA P-256 게이팅 ---

    #[test]
    fn ecdsa_sign_rejects_power_off() {
        let engine = CryptoEngine::new();
        let d = [0x01u8; 32];
        let r = engine.ecdsa_p256_sign(&d, b"msg");
        assert!(r.is_err());
    }

    #[test]
    fn ecdsa_sign_allows_idle() {
        let engine = CryptoEngine::new();
        engine.power_on().unwrap();
        let d_be: [u8; 32] = [
            0xC9,0xAF,0xA9,0xD8,0x45,0xBA,0x75,0x16,
            0x6B,0x5C,0x21,0x57,0x67,0xB1,0xD6,0x93,
            0x4E,0x50,0xC3,0xDB,0x36,0xE8,0x9B,0x12,
            0x7B,0x8A,0x62,0x2B,0x12,0x0F,0x67,0x21,
        ];
        let (sig, pk) = engine.ecdsa_p256_sign(&d_be, b"sample").unwrap();
        let ok = engine.ecdsa_p256_verify(&pk, b"sample", &sig).unwrap();
        assert!(ok);
    }

    #[test]
    fn ecdsa_verify_rejects_tampered() {
        let engine = CryptoEngine::new();
        engine.power_on().unwrap();
        let d_be: [u8; 32] = [0x42u8; 32];
        let (sig, pk) = engine.ecdsa_p256_sign(&d_be, b"hello").unwrap();
        assert!(engine.ecdsa_p256_verify(&pk, b"hello", &sig).unwrap());
        assert!(!engine.ecdsa_p256_verify(&pk, b"hello!", &sig).unwrap());
    }

    #[test]
    fn ecdsa_sign_propagates_invalid_private_key() {
        let engine = CryptoEngine::new();
        engine.power_on().unwrap();
        let zero = [0u8; 32];
        assert!(engine.ecdsa_p256_sign(&zero, b"msg").is_err());
    }

    // --- Priority 4b: Engine::derive_kdf_key FSM 게이팅 ---

    #[test]
    fn derive_kdf_key_rejects_power_off() {
        let engine = CryptoEngine::new();
        let ki = [0u8; 16];
        let mut out = [0u8; 32];
        let r = engine.derive_kdf_key(&ki, b"label", b"ctx", &mut out);
        assert!(r.is_err(), "PowerOff 상태에서는 KDF 거부");
    }

    #[test]
    fn derive_kdf_key_allows_idle() {
        let engine = CryptoEngine::new();
        engine.power_on().unwrap();
        let ki = [0x5au8; 32];
        let mut out = [0u8; 32];
        engine
            .derive_kdf_key(&ki, b"kcmvp-hybrid-kex-v1", b"test-ctx", &mut out)
            .expect("Idle 상태에서 KDF 성공");
        assert_ne!(out, [0u8; 32], "유도 키가 zero 여서는 안 됨");
    }

    #[test]
    fn derive_kdf_key_matches_core_function() {
        let engine = CryptoEngine::new();
        engine.power_on().unwrap();
        let ki = [0x77u8; 32];
        let label = b"kcmvp-hybrid-kex-v1";
        let context = b"session-007";

        let mut via_engine = [0u8; 32];
        engine
            .derive_kdf_key(&ki, label, context, &mut via_engine)
            .unwrap();

        let via_core =
            crate::core::kbkdf::kbkdf_derive_key_256(&ki, label, context).unwrap();
        assert_eq!(via_engine, via_core);
    }

    #[test]
    fn derive_kdf_key_propagates_short_key_error() {
        let engine = CryptoEngine::new();
        engine.power_on().unwrap();
        let ki = [0u8; 15]; // < 16
        let mut out = [0u8; 32];
        assert!(matches!(
            engine.derive_kdf_key(&ki, b"L", b"C", &mut out),
            Err("KBKDF_KEY_TOO_SHORT")
        ));
    }

    // ---------- 우선순위 6b: ARIA-GCM Engine API ----------

    #[test]
    fn engine_aria_gcm_128_rejects_power_off() {
        let engine = CryptoEngine::new();
        let key = [0xa5u8; 16];
        assert!(engine.encrypt_aria_gcm_128(&key, b"data").is_err(),
                "PowerOff 상태에서 ARIA-GCM 거부");
    }

    #[test]
    fn engine_aria_gcm_round_trip_all_sizes() {
        let engine = CryptoEngine::new();
        engine.power_on().unwrap();

        // ARIA-128
        let k128 = [0x11u8; 16];
        let pt = b"ARIA-128 GCM Engine test".to_vec();
        let pkg = engine.encrypt_aria_gcm_128(&k128, &pt).expect("aria-128 enc");
        assert!(pkg.len() == 12 + pt.len() + 16, "nonce(12)||ct(N)||tag(16) packed");
        // 패킹 분리 검증 — nonce 첫 12, ct, tag 16
        let (nonce, rest) = pkg.split_at(12);
        let (ct, tag) = rest.split_at(rest.len() - 16);
        let nonce_arr: [u8; 12] = nonce.try_into().unwrap();
        let tag_arr: [u8; 16] = tag.try_into().unwrap();
        let dec = crate::core::aria::AriaKey128::new(&k128)
            .gcm_decrypt(ct, &[], &nonce_arr, &tag_arr).unwrap();
        assert_eq!(dec, pt);

        // ARIA-192
        let k192 = [0x22u8; 24];
        let pkg = engine.encrypt_aria_gcm_192(&k192, &pt).expect("aria-192 enc");
        let (nonce, rest) = pkg.split_at(12);
        let (ct, tag) = rest.split_at(rest.len() - 16);
        let nonce_arr: [u8; 12] = nonce.try_into().unwrap();
        let tag_arr: [u8; 16] = tag.try_into().unwrap();
        let dec = crate::core::aria::AriaKey192::new(&k192)
            .gcm_decrypt(ct, &[], &nonce_arr, &tag_arr).unwrap();
        assert_eq!(dec, pt);

        // ARIA-256
        let k256 = [0x33u8; 32];
        let pkg = engine.encrypt_aria_gcm_256(&k256, &pt).expect("aria-256 enc");
        let (nonce, rest) = pkg.split_at(12);
        let (ct, tag) = rest.split_at(rest.len() - 16);
        let nonce_arr: [u8; 12] = nonce.try_into().unwrap();
        let tag_arr: [u8; 16] = tag.try_into().unwrap();
        let dec = crate::core::aria::AriaKey256::new(&k256)
            .gcm_decrypt(ct, &[], &nonce_arr, &tag_arr).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn engine_aria_gcm_uses_unique_nonces() {
        let engine = CryptoEngine::new();
        engine.power_on().unwrap();
        let k = [0x44u8; 16];
        let pt = b"same plaintext".to_vec();
        let pkg1 = engine.encrypt_aria_gcm_128(&k, &pt).unwrap();
        let pkg2 = engine.encrypt_aria_gcm_128(&k, &pt).unwrap();
        // 동일 키 + 동일 PT 라도 nonce 가 달라 패키지 출력이 달라야 함.
        assert_ne!(pkg1, pkg2, "DRBG nonce 매 호출 마다 새로 생성되어야 함");
        assert_ne!(&pkg1[0..12], &pkg2[0..12], "nonce 중복 금지 (KCMVP GCM 핵심)");
    }

    // ---------- 우선순위 6c: SEED-GCM Engine API ----------

    #[test]
    fn engine_seed_gcm_128_rejects_power_off() {
        let engine = CryptoEngine::new();
        let key = [0xa5u8; 16];
        let err = engine.encrypt_seed_gcm_128(&key, b"data").expect_err("PowerOff 상태에서 SEED-GCM 거부");
        // ENG-R4-08: SEED 서비스가 ARIA 문구를 내면 안 된다 (공통 헬퍼 공유의 부작용이었다).
        assert!(!err.contains("ARIA"), "SEED-GCM 이 ARIA 오류 문구를 반환: {err}");
        assert_eq!(err, "엔진이 SEED-GCM 암호화 가능한 상태가 아닙니다.");
    }

    #[test]
    fn engine_seed_gcm_round_trip() {
        let engine = CryptoEngine::new();
        engine.power_on().unwrap();
        let k = [0x77u8; 16];
        let pt = b"SEED-128 GCM Engine test".to_vec();
        let pkg = engine.encrypt_seed_gcm_128(&k, &pt).expect("seed-128 enc");
        assert!(pkg.len() == 12 + pt.len() + 16, "nonce(12)||ct(N)||tag(16) packed");
        let (nonce, rest) = pkg.split_at(12);
        let (ct, tag) = rest.split_at(rest.len() - 16);
        let nonce_arr: [u8; 12] = nonce.try_into().unwrap();
        let tag_arr: [u8; 16] = tag.try_into().unwrap();
        let dec = crate::core::seed::SeedKey128::new(&k)
            .gcm_decrypt(ct, &[], &nonce_arr, &tag_arr).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn engine_seed_gcm_uses_unique_nonces() {
        let engine = CryptoEngine::new();
        engine.power_on().unwrap();
        let k = [0x88u8; 16];
        let pt = b"same plaintext".to_vec();
        let pkg1 = engine.encrypt_seed_gcm_128(&k, &pt).unwrap();
        let pkg2 = engine.encrypt_seed_gcm_128(&k, &pt).unwrap();
        assert_ne!(pkg1, pkg2, "SEED-GCM DRBG nonce 매 호출 마다 새로 생성되어야 함");
        assert_ne!(&pkg1[0..12], &pkg2[0..12], "nonce 중복 금지");
    }

    // ---------- 우선순위 6d: HIGHT-CTR Engine API (GCM 부재) ----------

    #[test]
    fn engine_hight_ctr_rejects_power_off() {
        let engine = CryptoEngine::new();
        let key = [0xa5u8; 16];
        assert!(engine.encrypt_hight_ctr(&key, b"data").is_err(),
                "PowerOff 상태에서 HIGHT-CTR 거부");
    }

    #[test]
    fn engine_hight_ctr_round_trip() {
        let engine = CryptoEngine::new();
        engine.power_on().unwrap();
        let k = [0x99u8; 16];
        let pt = b"HIGHT-CTR Engine round-trip!!!".to_vec();
        let pkg = engine.encrypt_hight_ctr(&k, &pt).expect("hight enc");
        assert_eq!(pkg.len(), 8 + pt.len(), "init_counter(8)||ct(N) packed");
        let (counter, ct) = pkg.split_at(8);
        let counter_arr: [u8; 8] = counter.try_into().unwrap();
        // 복호화: HIGHT CTR 은 self-symmetric → 같은 함수로 다시 XOR
        let dec = crate::core::hight::HightKey128::new(&k).ctr_crypt(ct, &counter_arr);
        assert_eq!(dec, pt);
    }

    #[test]
    fn engine_hight_ctr_uses_unique_counters() {
        let engine = CryptoEngine::new();
        engine.power_on().unwrap();
        let k = [0xAAu8; 16];
        let pt = b"same plaintext".to_vec();
        let pkg1 = engine.encrypt_hight_ctr(&k, &pt).unwrap();
        let pkg2 = engine.encrypt_hight_ctr(&k, &pt).unwrap();
        assert_ne!(pkg1, pkg2, "HIGHT-CTR DRBG init counter 매 호출 마다 새로 생성되어야 함");
        assert_ne!(&pkg1[0..8], &pkg2[0..8], "init counter 중복 금지");
    }

    // ================================================================
    // 우선순위 1b — 5 cipher 가족 mode wrapper Engine API 회귀
    // ================================================================

    fn ready_engine() -> CryptoEngine {
        let e = CryptoEngine::new();
        e.power_on().unwrap();
        e
    }

    // ---------- FSM 게이팅 (PowerOff 거부) — cipher 가족당 1건 ----------

    #[test]
    fn engine_aes_ecb_rejects_power_off() {
        let e = CryptoEngine::new();
        let key = [0u8; 16];
        let pt = [0u8; 16];
        assert!(e.aes_ecb_encrypt(&key, &pt).is_err());
    }

    #[test]
    fn engine_lea_cbc_rejects_power_off() {
        let e = CryptoEngine::new();
        let key = [0u8; 16]; let iv = [0u8; 16]; let pt = [0u8; 16];
        assert!(e.lea_cbc_encrypt_pkcs7(&key, &iv, &pt).is_err());
    }

    #[test]
    fn engine_aria_ctr_rejects_power_off() {
        let e = CryptoEngine::new();
        let key = [0u8; 24]; let ic = [0u8; 16]; let data = [0u8; 17];
        assert!(e.aria_ctr_crypt(&key, &ic, &data).is_err());
    }

    #[test]
    fn engine_seed_ofb_rejects_power_off() {
        let e = CryptoEngine::new();
        let key = [0u8; 16]; let iv = [0u8; 16]; let data = [0u8; 7];
        assert!(e.seed_ofb_crypt(&key, &iv, &data).is_err());
    }

    #[test]
    fn engine_hight_ecb_rejects_power_off() {
        let e = CryptoEngine::new();
        let key = [0u8; 16]; let pt = [0u8; 8];
        assert!(e.hight_ecb_encrypt(&key, &pt).is_err());
    }

    // ---------- AES wrappers ----------

    #[test]
    fn engine_aes_ecb_round_trip_all_keys() {
        let e = ready_engine();
        let pt = b"16-byte exact!!!".to_vec(); // 16B 정렬
        for &klen in &[16usize, 24, 32] {
            let key: Vec<u8> = (0..klen as u8).collect();
            let ct = e.aes_ecb_encrypt(&key, &pt).expect("ecb enc");
            let dec = e.aes_ecb_decrypt(&key, &ct).expect("ecb dec");
            assert_eq!(dec, pt, "AES-{} ECB round-trip", klen * 8);
        }
    }

    #[test]
    fn engine_aes_cbc_pkcs7_round_trip() {
        let e = ready_engine();
        let key = [0x42u8; 32];
        let iv = [0x33u8; 16];
        let pt = b"variable length plaintext for PKCS7 padding".to_vec(); // 비-블록 정렬
        let ct = e.aes_cbc_encrypt_pkcs7(&key, &iv, &pt).unwrap();
        let dec = e.aes_cbc_decrypt_pkcs7(&key, &iv, &ct).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn engine_aes_cbc_nopad_round_trip() {
        let e = ready_engine();
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let pt = vec![0xAB; 32]; // 블록 정렬 필수 (no-pad)
        let ct = e.aes_cbc_encrypt_nopad(&key, &iv, &pt).unwrap();
        let dec = e.aes_cbc_decrypt_nopad(&key, &iv, &ct).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn engine_aes_ctr_round_trip() {
        let e = ready_engine();
        let key = [0x77u8; 24];
        let ic = [0x55u8; 16];
        let pt = b"CTR mode arbitrary length data!".to_vec();
        let ct = e.aes_ctr_crypt(&key, &ic, &pt).unwrap();
        let pt2 = e.aes_ctr_crypt(&key, &ic, &ct).unwrap(); // self-symmetric
        assert_eq!(pt2, pt);
    }

    #[test]
    fn engine_aes_ofb_round_trip() {
        let e = ready_engine();
        let key = [0x88u8; 16];
        let iv = [0x99u8; 16];
        let pt = b"OFB stream XOR test bytes".to_vec();
        let ct = e.aes_ofb_crypt(&key, &iv, &pt).unwrap();
        let pt2 = e.aes_ofb_crypt(&key, &iv, &ct).unwrap();
        assert_eq!(pt2, pt);
    }

    #[test]
    fn engine_aes_cfb_segment_round_trip() {
        let e = ready_engine();
        let key = [0xAAu8; 32];
        let iv = [0xBBu8; 16];
        let pt = vec![0xCC; 64]; // CFB128 = 16-byte 정렬
        let ct = e.aes_cfb_encrypt(&key, &iv, &pt, 128).unwrap();
        let dec = e.aes_cfb_decrypt(&key, &iv, &ct, 128).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn engine_aes_cfb1_round_trip() {
        let e = ready_engine();
        let key = [0xDDu8; 16];
        let iv = [0xEEu8; 16];
        let bits = vec![0xA5u8; 4]; // 32 bit
        let n_bits = 32;
        let ct = e.aes_cfb1_encrypt(&key, &iv, &bits, n_bits).unwrap();
        let dec = e.aes_cfb1_decrypt(&key, &iv, &ct, n_bits).unwrap();
        assert_eq!(&dec[..4], &bits[..4]);
    }

    #[test]
    fn engine_aes_invalid_key_len_rejected() {
        let e = ready_engine();
        let bad = vec![0u8; 17];
        let pt = vec![0u8; 16];
        assert_eq!(e.aes_ecb_encrypt(&bad, &pt), Err("AES_KEY_LEN_INVALID"));
    }

    #[test]
    fn engine_decrypt_aes_gcm_round_trip() {
        let e = ready_engine();
        let key = SecretKey { key_material: Box::new([0x66u8; 32]) };
        let pt = b"AES-GCM round-trip via Engine portal".to_vec();
        let pkg = e.encrypt_aes_gcm(&key, &pt).unwrap();
        let dec = e.decrypt_aes_gcm(&key, &pkg).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn engine_decrypt_aes_gcm_rejects_short_pkg() {
        let e = ready_engine();
        let key = SecretKey { key_material: Box::new([0u8; 32]) };
        let short = vec![0u8; 27]; // < 12 + 16
        assert_eq!(e.decrypt_aes_gcm(&key, &short), Err("AES_GCM_PKG_TOO_SHORT"));
    }

    /// `decrypt_aes_gcm` 의 실패 사례별 오류 코드 고정 (공용 헬퍼로 옮겨도 그대로여야 한다).
    #[test]
    fn decrypt_aes_gcm_error_codes_are_pinned_for_every_failure_case() {
        const NOT_READY: &str = "엔진이 암호 서비스 가능한 상태가 아닙니다.";
        let e = ready_engine();
        let key = SecretKey { key_material: Box::new([0x5Au8; 32]) };
        let pt = b"pinned failure cases".to_vec();
        let pkg = e.encrypt_aes_gcm(&key, &pt).unwrap();
        assert_eq!(pkg.len(), 12 + pt.len() + 16);
        assert_eq!(e.decrypt_aes_gcm(&key, &pkg), Ok(pt.clone()));

        // 길이: 28 미만은 전부 TOO_SHORT, 28 은 형식상 유효 (태그 검증으로 넘어간다).
        for len in [0usize, 1, 11, 12, 16, 27] {
            assert_eq!(e.decrypt_aes_gcm(&key, &vec![0u8; len]), Err("AES_GCM_PKG_TOO_SHORT"), "len {len}");
            assert_eq!(e.decrypt_aes_gcm(&key, &pkg[..len]), Err("AES_GCM_PKG_TOO_SHORT"), "prefix {len}");
        }
        assert_eq!(e.decrypt_aes_gcm(&key, &[0u8; 28]), Err("AES_GCM_DECRYPT_FAIL"));
        assert_eq!(e.decrypt_aes_gcm(&key, &pkg[..28]), Err("AES_GCM_DECRYPT_FAIL"));

        // 변조: nonce / 암호문 / 태그의 처음·끝 바이트, 그리고 잘린·늘어난 패키지.
        let last = pkg.len() - 1;
        for idx in [0usize, 11, 12, 12 + pt.len() - 1, 12 + pt.len(), last] {
            let mut bad = pkg.clone();
            bad[idx] ^= 0x01;
            assert_eq!(e.decrypt_aes_gcm(&key, &bad), Err("AES_GCM_DECRYPT_FAIL"), "변조 위치 {idx}");
        }
        assert_eq!(e.decrypt_aes_gcm(&key, &pkg[..last]), Err("AES_GCM_DECRYPT_FAIL"));
        let mut longer = pkg.clone();
        longer.push(0);
        assert_eq!(e.decrypt_aes_gcm(&key, &longer), Err("AES_GCM_DECRYPT_FAIL"));

        // 다른 키.
        let wrong = SecretKey { key_material: Box::new([0x5Bu8; 32]) };
        assert_eq!(e.decrypt_aes_gcm(&wrong, &pkg), Err("AES_GCM_DECRYPT_FAIL"));

        // 실패는 호출자 오류 — 모듈을 잠그지 않고 이후 복호도 정상.
        assert_eq!(e.state(), Ok(ModuleState::Idle));
        assert_eq!(e.decrypt_aes_gcm(&key, &pkg), Ok(pt));

        // 게이트가 입력 검사보다 먼저: power_on 전 / ErrorCritical 에서는 길이와 무관하게 거부.
        let off = CryptoEngine::new();
        for input in [&pkg[..], &pkg[..0], &pkg[..27]] {
            assert_eq!(off.decrypt_aes_gcm(&key, input), Err(NOT_READY));
        }
        assert_eq!(off.state(), Ok(ModuleState::PowerOff));
        e.enter_error_critical();
        for input in [&pkg[..], &pkg[..0], &pkg[..27]] {
            assert_eq!(e.decrypt_aes_gcm(&key, input), Err(NOT_READY));
        }

        // 상태 락 poisoning → 래치 + 전용 코드.
        let poisoned = Arc::new(ready_engine());
        poison_state_lock(&poisoned);
        assert_eq!(poisoned.decrypt_aes_gcm(&key, &pkg), Err("STATE_LOCK_POISONED"));
        assert_eq!(stored_state(&poisoned), ModuleState::ErrorCritical);
    }

    /// 함정 5: GCM 복호 쌍둥이는 전부 공용 헬퍼를 거친다 — 패키지 분해를 직접 하지 않는다.
    #[test]
    fn every_gcm_decrypt_service_uses_the_shared_package_helper() {
        let production = include_str!("lib.rs").split("\nmod unit_tests {").next().unwrap();
        let mut seen = 0;
        for (start, _) in production.match_indices("    pub fn decrypt_") {
            let rest = &production[start..];
            let body = &rest[..rest.find("\n    }\n").expect("함수 끝")];
            let name: String = body["    pub fn ".len()..].chars().take_while(|c| *c != '(').collect();
            if !name.contains("_gcm") {
                continue;
            }
            seen += 1;
            assert!(body.contains("self.gcm_decrypt_package("), "{name}: 공용 헬퍼 미사용");
            assert!(!body.contains("unwrap"), "{name}: unwrap 금지");
            assert!(!body.contains("package["), "{name}: 패키지를 직접 자르지 않는다");
        }
        assert_eq!(seen, 5, "GCM 복호 서비스 수 (AES 1 + ARIA 3 + SEED 1)");
    }

    // ---------- LEA wrappers ----------

    #[test]
    fn engine_lea_modes_round_trip() {
        let e = ready_engine();
        let pt = b"LEA mode coverage roundtrip".to_vec();

        // ECB (16B 정렬)
        let pt_aligned = vec![0xCDu8; 16];
        for &klen in &[16usize, 24, 32] {
            let key: Vec<u8> = (0..klen as u8).collect();
            let ct = e.lea_ecb_encrypt(&key, &pt_aligned).unwrap();
            assert_eq!(e.lea_ecb_decrypt(&key, &ct).unwrap(), pt_aligned);
        }

        // CBC pkcs7 (LEA-192)
        let key192 = [0x11u8; 24]; let iv = [0x22u8; 16];
        let ct = e.lea_cbc_encrypt_pkcs7(&key192, &iv, &pt).unwrap();
        assert_eq!(e.lea_cbc_decrypt_pkcs7(&key192, &iv, &ct).unwrap(), pt);

        // CTR (LEA-256)
        let key256 = [0x33u8; 32]; let ic = [0x44u8; 16];
        let ct = e.lea_ctr_crypt(&key256, &ic, &pt).unwrap();
        assert_eq!(e.lea_ctr_crypt(&key256, &ic, &ct).unwrap(), pt);

        // CFB1 bit-level (LEA-128)
        let key128 = [0x55u8; 16];
        let bits = vec![0xF0u8; 2]; // 16 bit
        let ct = e.lea_cfb1_encrypt(&key128, &iv, &bits, 16).unwrap();
        let dec = e.lea_cfb1_decrypt(&key128, &iv, &ct, 16).unwrap();
        assert_eq!(&dec[..2], &bits[..2]);
    }

    #[test]
    fn engine_lea_invalid_key_len_rejected() {
        let e = ready_engine();
        let bad = vec![0u8; 0];
        assert_eq!(e.lea_ecb_encrypt(&bad, &[]), Err("LEA_KEY_LEN_INVALID"));
    }

    // ---------- ARIA wrappers ----------

    #[test]
    fn engine_aria_modes_round_trip() {
        let e = ready_engine();

        // ECB (16B aligned) — 모든 키 길이
        let pt_aligned = vec![0xAAu8; 16];
        for &klen in &[16usize, 24, 32] {
            let key: Vec<u8> = (0..klen as u8).collect();
            let ct = e.aria_ecb_encrypt(&key, &pt_aligned).unwrap();
            assert_eq!(e.aria_ecb_decrypt(&key, &ct).unwrap(), pt_aligned);
        }

        // CBC nopad (ARIA-256)
        let key256 = [0x77u8; 32]; let iv = [0x88u8; 16];
        let pt = vec![0xEEu8; 32];
        let ct = e.aria_cbc_encrypt_nopad(&key256, &iv, &pt).unwrap();
        assert_eq!(e.aria_cbc_decrypt_nopad(&key256, &iv, &ct).unwrap(), pt);

        // OFB (ARIA-192)
        let key192 = [0x99u8; 24];
        let pt2 = b"variable length OFB".to_vec();
        let ct = e.aria_ofb_crypt(&key192, &iv, &pt2).unwrap();
        assert_eq!(e.aria_ofb_crypt(&key192, &iv, &ct).unwrap(), pt2);

        // CFB128 (ARIA-128)
        let key128 = [0xBBu8; 16];
        let pt3 = vec![0xCCu8; 32];
        let ct = e.aria_cfb_encrypt(&key128, &iv, &pt3, 128).unwrap();
        assert_eq!(e.aria_cfb_decrypt(&key128, &iv, &ct, 128).unwrap(), pt3);
    }

    // ---------- SEED wrappers ----------

    #[test]
    fn engine_seed_modes_round_trip() {
        let e = ready_engine();
        let key = [0x12u8; 16]; let iv = [0x34u8; 16];

        // ECB
        let pt_aligned = vec![0x56u8; 16];
        let ct = e.seed_ecb_encrypt(&key, &pt_aligned).unwrap();
        assert_eq!(e.seed_ecb_decrypt(&key, &ct).unwrap(), pt_aligned);

        // CBC pkcs7
        let pt = b"SEED CBC PKCS7 random length".to_vec();
        let ct = e.seed_cbc_encrypt_pkcs7(&key, &iv, &pt).unwrap();
        assert_eq!(e.seed_cbc_decrypt_pkcs7(&key, &iv, &ct).unwrap(), pt);

        // CTR
        let ct = e.seed_ctr_crypt(&key, &iv, &pt).unwrap();
        assert_eq!(e.seed_ctr_crypt(&key, &iv, &ct).unwrap(), pt);

        // CFB1
        let bits = vec![0x99u8; 1];
        let ct = e.seed_cfb1_encrypt(&key, &iv, &bits, 8).unwrap();
        let dec = e.seed_cfb1_decrypt(&key, &iv, &ct, 8).unwrap();
        assert_eq!(dec[0], bits[0]);
    }

    // ---------- HIGHT wrappers (8-byte block / IV) ----------

    // ---------- 엣지 케이스 (double-check 회귀) ----------

    #[test]
    fn engine_aes_ecb_accepts_empty_input() {
        // 코어 ecb_process 가 빈 입력을 0-byte 출력으로 허용 → wrapper 도 통과해야.
        let e = ready_engine();
        let key = [0u8; 16];
        assert_eq!(e.aes_ecb_encrypt(&key, &[]).unwrap(), Vec::<u8>::new());
        assert_eq!(e.aes_ecb_decrypt(&key, &[]).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn engine_decrypt_aes_gcm_handles_min_pkg_empty_ct() {
        // 패키지 = nonce(12) || ct(0) || tag(16) = 28 byte. 빈 평문도 정상 round-trip.
        let e = ready_engine();
        let key = SecretKey { key_material: Box::new([0x11u8; 32]) };
        let pkg = e.encrypt_aes_gcm(&key, &[]).unwrap();
        assert_eq!(pkg.len(), 28, "빈 평문 GCM 패키지 = nonce+tag");
        let dec = e.decrypt_aes_gcm(&key, &pkg).unwrap();
        assert!(dec.is_empty());
    }

    #[test]
    fn engine_aes_ctr_does_not_panic_on_poisoned_state_lock() {
        // 락 poisoning 시 신규 wrapper 도 패닉 없이 Err 반환 (encrypt_aes_gcm 와 동일 규율).
        use std::sync::Arc;
        use std::thread;

        let engine = Arc::new(CryptoEngine::new());
        engine.power_on().unwrap();

        let engine_clone = Arc::clone(&engine);
        let _ = thread::spawn(move || {
            let _guard = engine_clone.current_state.write().unwrap();
            panic!("intentional panic to poison state lock");
        }).join();

        let key = [0u8; 16]; let ic = [0u8; 16]; let data = [0u8; 16];
        assert!(engine.aes_ctr_crypt(&key, &ic, &data).is_err(),
                "poisoned state: aes_ctr_crypt 도 Err 반환 (패닉 금지)");
        assert_eq!(stored_state(&engine), ModuleState::ErrorCritical, "poisoning → ErrorCritical 래치");
    }

    #[test]
    fn engine_hight_modes_round_trip() {
        let e = ready_engine();
        let key = [0xABu8; 16]; let iv = [0xCDu8; 8];

        // ECB
        let pt_aligned = vec![0x12u8; 8];
        let ct = e.hight_ecb_encrypt(&key, &pt_aligned).unwrap();
        assert_eq!(e.hight_ecb_decrypt(&key, &ct).unwrap(), pt_aligned);

        // CBC pkcs7 (variable)
        let pt = b"HIGHT CBC PKCS7 stream".to_vec();
        let ct = e.hight_cbc_encrypt_pkcs7(&key, &iv, &pt).unwrap();
        assert_eq!(e.hight_cbc_decrypt_pkcs7(&key, &iv, &ct).unwrap(), pt);

        // CBC nopad (8B aligned)
        let pt_aligned2 = vec![0x34u8; 16];
        let ct = e.hight_cbc_encrypt_nopad(&key, &iv, &pt_aligned2).unwrap();
        assert_eq!(e.hight_cbc_decrypt_nopad(&key, &iv, &ct).unwrap(), pt_aligned2);

        // CTR with caller counter (구분: encrypt_hight_ctr 는 DRBG 경로)
        let ct = e.hight_ctr_crypt_with_counter(&key, &iv, &pt).unwrap();
        assert_eq!(e.hight_ctr_crypt_with_counter(&key, &iv, &ct).unwrap(), pt);

        // OFB
        let ct = e.hight_ofb_crypt(&key, &iv, &pt).unwrap();
        assert_eq!(e.hight_ofb_crypt(&key, &iv, &ct).unwrap(), pt);

        // CFB segment 32-bit (HIGHT 8B 블록 → segment ∈ {1,8,32,64})
        let pt32 = vec![0x77u8; 8]; // 32-bit segment 정렬: 길이는 4 byte 배수
        let ct = e.hight_cfb_encrypt(&key, &iv, &pt32, 32).unwrap();
        assert_eq!(e.hight_cfb_decrypt(&key, &iv, &ct, 32).unwrap(), pt32);

        // CFB1
        let bits = vec![0x55u8; 1];
        let ct = e.hight_cfb1_encrypt(&key, &iv, &bits, 8).unwrap();
        let dec = e.hight_cfb1_decrypt(&key, &iv, &ct, 8).unwrap();
        assert_eq!(dec[0], bits[0]);
    }

    // ================================================================
    // 우선순위 7b — ECDH P-256 Engine API
    // ================================================================

    #[test]
    fn engine_ecdh_keygen_rejects_power_off() {
        let e = CryptoEngine::new();
        assert!(e.ecdh_p256_keygen().is_err(), "PowerOff 상태에서 ECDH keygen 거부");
    }

    #[test]
    fn engine_ecdh_agree_rejects_power_off() {
        let e = CryptoEngine::new();
        let d = [0x01u8; 32];
        let sk = EcdhP256PrivateKey::from_be_bytes(&d).unwrap();
        let pk = sk.public_key().unwrap();
        assert!(e.ecdh_p256_agree(&sk, &pk).is_err(), "PowerOff 상태에서 ECDH agree 거부");
    }

    #[test]
    fn engine_ecdh_keygen_then_agree_round_trip() {
        let e = ready_engine();
        // Alice keypair (DRBG keygen)
        let (sk_a, pk_a) = e.ecdh_p256_keygen().expect("Alice keygen");
        // Bob keypair
        let (sk_b, pk_b) = e.ecdh_p256_keygen().expect("Bob keygen");

        // 양방향 합의 — d_a · Q_b == d_b · Q_a.
        let z_ab = e.ecdh_p256_agree(&sk_a, &pk_b).expect("alice agree");
        let z_ba = e.ecdh_p256_agree(&sk_b, &pk_a).expect("bob agree");
        assert_eq!(z_ab.as_bytes(), z_ba.as_bytes(), "ECDH 양방향 합의 Z 일치");
        // Z 가 모두 0 인 결과는 산술 회귀 — Engine 경로 sanity.
        assert!(z_ab.as_bytes().iter().any(|&b| b != 0), "Z 가 모두 0 이면 산술 회귀");
    }

    #[test]
    fn engine_ecdh_keygen_produces_unique_keys() {
        let e = ready_engine();
        let (sk1, pk1) = e.ecdh_p256_keygen().unwrap();
        let (sk2, pk2) = e.ecdh_p256_keygen().unwrap();
        assert_ne!(sk1.as_be_bytes(), sk2.as_be_bytes(), "DRBG 가 매번 새 d 생성");
        assert_ne!(pk1, pk2, "다른 d → 다른 Q");
    }

    // =========================================================================
    // 우선순위 9 — 하이브리드 KEX Engine API 회귀.
    // =========================================================================

    #[test]
    fn engine_hybrid_kex_responder_keygen_rejects_power_off() {
        let e = CryptoEngine::new();
        assert!(e.hybrid_kex_responder_keygen().is_err(), "PowerOff 거부");
    }

    #[test]
    fn engine_hybrid_kex_encap_rejects_power_off() {
        // PowerOff 상태에서는 keygen 도 안 되므로 임의 pub_b 를 만들 수 없음 → ready_engine 에서
        // pub_b 추출 후, 새 PowerOff 엔진에서 encap 시도.
        let setup = ready_engine();
        let (_kp, pub_b) = setup.hybrid_kex_responder_keygen().unwrap();
        let off = CryptoEngine::new();
        assert!(
            off.hybrid_kex_initiator_encapsulate(&pub_b, b"ctx").is_err(),
            "PowerOff 상태 encap 거부"
        );
    }

    #[test]
    fn engine_hybrid_kex_round_trip_initiator_responder() {
        let e_b = ready_engine();
        let (kp, pub_b) = e_b.hybrid_kex_responder_keygen().expect("Responder keygen");

        let e_a = ready_engine();
        let ctx = b"engine-test-session-1";
        let (transport, sess_a) = e_a
            .hybrid_kex_initiator_encapsulate(&pub_b, ctx)
            .expect("Initiator encap");

        let sess_b = e_b
            .hybrid_kex_responder_decapsulate(&kp, &transport, ctx)
            .expect("Responder decap");

        assert_eq!(sess_a, sess_b, "Engine API 양측 세션 키 일치");
    }

    #[test]
    fn engine_hybrid_kex_empty_context_rejected() {
        let e = ready_engine();
        let (kp, pub_b) = e.hybrid_kex_responder_keygen().unwrap();
        assert!(
            e.hybrid_kex_initiator_encapsulate(&pub_b, &[]).is_err(),
            "encap 빈 context 거부"
        );

        // 일단 valid encap 후 decap 만 빈 context 거부.
        let (transport, _) = e.hybrid_kex_initiator_encapsulate(&pub_b, b"x").unwrap();
        assert!(
            e.hybrid_kex_responder_decapsulate(&kp, &transport, &[]).is_err(),
            "decap 빈 context 거부"
        );
    }

    #[test]
    fn engine_hybrid_kex_distinct_keygen_runs_yield_distinct_pubkeys() {
        let e = ready_engine();
        let (_kp1, pub1) = e.hybrid_kex_responder_keygen().unwrap();
        let (_kp2, pub2) = e.hybrid_kex_responder_keygen().unwrap();
        assert_ne!(pub1.to_bytes(), pub2.to_bytes(), "DRBG 진행 → 다른 hybrid pub");
    }

    /// Fix 4 회귀 — 빈 context 가 DRBG 락 획득 전 거부됨을 확인 (정확한 에러 코드).
    /// 락 획득 전 거부 = 동시성 비용 0. (실제 mutex 미획득 관찰은 hard, 에러 코드로 대체.)
    #[test]
    fn engine_hybrid_kex_empty_context_returns_specific_error() {
        let e = ready_engine();
        let (_kp, pub_b) = e.hybrid_kex_responder_keygen().unwrap();
        let err = e.hybrid_kex_initiator_encapsulate(&pub_b, &[]).unwrap_err();
        assert_eq!(err, "HYBRID_KEX_EMPTY_CONTEXT", "Fix 4: 빈 context 즉시 거부");
    }

    /// Fix 1 회귀 — wire format round-trip 가 Engine 통해 동작.
    /// Responder.to_bytes → 다른 호출자가 from_bytes → encap → 원본 responder decap 일치.
    #[test]
    fn engine_hybrid_kex_wire_format_round_trip() {
        let e_b = ready_engine();
        let (kp, pub_b) = e_b.hybrid_kex_responder_keygen().unwrap();

        // wire 직렬화 + 역직렬화 (다른 응용/노드 시뮬레이션).
        let wire = pub_b.to_bytes();
        let pub_b_decoded = HybridPublicKey::from_bytes(&wire).expect("wire 디코딩");

        let e_a = ready_engine();
        let ctx = b"engine-wire-rt";
        let (transport, sess_a) =
            e_a.hybrid_kex_initiator_encapsulate(&pub_b_decoded, ctx).unwrap();

        // transport 도 wire 왕복 후 decap.
        let t_wire = transport.to_bytes();
        let transport_decoded = HybridTransport::from_bytes(&t_wire).expect("transport 디코딩");

        let sess_b = e_b
            .hybrid_kex_responder_decapsulate(&kp, &transport_decoded, ctx)
            .unwrap();
        assert_eq!(sess_a, sess_b, "wire 왕복 후에도 양측 세션 키 일치");
    }

    // =========================================================================
    // ECDH P-224 — Engine API 회귀.
    // =========================================================================

    #[test]
    fn engine_ecdh_p224_keygen_rejects_power_off() {
        let e = CryptoEngine::new();
        assert!(e.ecdh_p224_keygen().is_err(), "PowerOff 거부");
    }

    #[test]
    fn engine_ecdh_p224_round_trip() {
        let e_a = ready_engine();
        let (sk_a, pk_a) = e_a.ecdh_p224_keygen().unwrap();
        let e_b = ready_engine();
        let (sk_b, pk_b) = e_b.ecdh_p224_keygen().unwrap();

        let z_ab = e_a.ecdh_p224_agree(&sk_a, &pk_b).unwrap();
        let z_ba = e_b.ecdh_p224_agree(&sk_b, &pk_a).unwrap();
        assert_eq!(z_ab.as_bytes(), z_ba.as_bytes(), "ECDH P-224 양방향 합의");
    }

    #[test]
    fn engine_ecdh_p224_distinct_keys() {
        let e = ready_engine();
        let (sk1, pk1) = e.ecdh_p224_keygen().unwrap();
        let (sk2, pk2) = e.ecdh_p224_keygen().unwrap();
        assert_ne!(sk1.as_be_bytes(), sk2.as_be_bytes(), "DRBG 매번 새 d");
        assert_ne!(pk1, pk2, "다른 d → 다른 Q");
    }

    // =========================================================================
    // 4차 리뷰 (ENG-R4-02) — 락 규율: current_state 와 drbg 를 동시에 쥐지 않는다.
    // =========================================================================

    /// nonce 를 뽑는 서비스 6종이 DRBG 뮤텍스를 기다리는 동안 state read guard 를
    /// 쥐고 있으면 안 된다 — 쥐고 있으면 ErrorCritical 전이(write 락)가 그 뒤에 묶인다.
    #[test]
    fn nonce_services_do_not_hold_state_guard_while_waiting_for_drbg() {
        use std::thread;
        use std::time::Duration;

        type Svc = fn(&CryptoEngine) -> Result<Vec<u8>, &'static str>;
        let services: [(&str, Svc); 6] = [
            ("encrypt_aes_gcm", |e| {
                let key = SecretKey { key_material: Box::new([0x42; 32]) };
                e.encrypt_aes_gcm(&key, b"pt")
            }),
            ("encrypt_aria_gcm_128", |e| e.encrypt_aria_gcm_128(&[0x11; 16], b"pt")),
            ("encrypt_aria_gcm_192", |e| e.encrypt_aria_gcm_192(&[0x22; 24], b"pt")),
            ("encrypt_aria_gcm_256", |e| e.encrypt_aria_gcm_256(&[0x33; 32], b"pt")),
            ("encrypt_seed_gcm_128", |e| e.encrypt_seed_gcm_128(&[0x44; 16], b"pt")),
            ("encrypt_hight_ctr", |e| e.encrypt_hight_ctr(&[0x55; 16], b"pt")),
        ];

        let engine = Arc::new(ready_engine());
        for (name, svc) in services {
            // 테스트 스레드가 DRBG 를 점유 → 서비스 스레드는 DRBG 뮤텍스에서 대기.
            let held = engine.drbg.lock().unwrap();
            let worker_engine = Arc::clone(&engine);
            let worker = thread::spawn(move || svc(&worker_engine));
            thread::sleep(Duration::from_millis(300));

            // try_write guard 는 이 문장 끝에서 즉시 해제된다 (DRBG guard 보다 먼저).
            let state_write_free = engine.current_state.try_write().is_ok();
            drop(held);
            let result = worker.join().expect("서비스 스레드 패닉 금지");

            assert!(
                state_write_free,
                "{name}: DRBG 대기 중 state read guard 를 쥐고 있음 (락 규율 위반)"
            );
            assert!(result.is_ok(), "{name}: DRBG 해제 후 정상 완료해야 — {:?}", result.err());
        }
    }

    /// ARIA-/SEED-GCM 복호는 결정적 연산 — DRBG 를 잡지 않는다. 다른 스레드가 DRBG
    /// 뮤텍스를 쥐고 있어도 (느린 keygen 등) 복호는 끝나야 한다.
    #[test]
    fn aria_seed_gcm_decrypt_does_not_touch_the_drbg() {
        use std::sync::mpsc;
        use std::time::Duration;

        type Dec = fn(&CryptoEngine, &[u8]) -> Result<Vec<u8>, &'static str>;
        let engine = Arc::new(ready_engine());
        let cases: [(&str, Vec<u8>, Dec); 4] = [
            ("decrypt_aria_gcm_128", engine.encrypt_aria_gcm_128(&[0x11; 16], b"pt").unwrap(),
             |e, p| e.decrypt_aria_gcm_128(&[0x11; 16], p)),
            ("decrypt_aria_gcm_192", engine.encrypt_aria_gcm_192(&[0x22; 24], b"pt").unwrap(),
             |e, p| e.decrypt_aria_gcm_192(&[0x22; 24], p)),
            ("decrypt_aria_gcm_256", engine.encrypt_aria_gcm_256(&[0x33; 32], b"pt").unwrap(),
             |e, p| e.decrypt_aria_gcm_256(&[0x33; 32], p)),
            ("decrypt_seed_gcm_128", engine.encrypt_seed_gcm_128(&[0x44; 16], b"pt").unwrap(),
             |e, p| e.decrypt_seed_gcm_128(&[0x44; 16], p)),
        ];

        let held = engine.drbg.lock().unwrap();
        for (name, pkg, dec) in cases {
            let (tx, rx) = mpsc::channel();
            let worker_engine = Arc::clone(&engine);
            std::thread::spawn(move || {
                let _ = tx.send(dec(&worker_engine, &pkg));
            });
            let got = rx
                .recv_timeout(Duration::from_secs(20))
                .unwrap_or_else(|_| panic!("{name}: DRBG 뮤텍스를 기다림 (복호가 DRBG 사용)"));
            assert_eq!(got, Ok(b"pt".to_vec()), "{name}");
        }
        drop(held);
    }

    // =========================================================================
    // 4차 리뷰 (ENG-R4-01) — fork 보호: 프로세스 ID 가 바뀌면 운영 DRBG 를 reseed.
    // 실제 fork() 는 unsafe/libc 가 필요하므로, 저장된 소유자 pid 를 바꿔 "자식에서
    // 깨어난" 상황을 만든다 (자식이 보는 것도 정확히 "저장 pid != 현재 pid" 이다).
    // =========================================================================

    const FORK_TEST_SEED: [u8; 48] = [0x33; 48];

    /// 엔진 DRBG 를 고정 시드로 재인스턴스화 → 다음 출력이 결정적이 된다.
    fn ready_engine_with_fixed_drbg_seed() -> CryptoEngine {
        let e = ready_engine();
        e.drbg
            .lock()
            .unwrap()
            .instantiate_with_entropy(&FORK_TEST_SEED, &[], &[], true)
            .unwrap();
        e
    }

    /// 같은 고정 시드의 독립 DRBG (기대값 계산용).
    fn probe_drbg_with_fixed_seed() -> KcmvpDrbg {
        let mut probe = KcmvpDrbg::new_zeroed();
        probe.instantiate_with_entropy(&FORK_TEST_SEED, &[], &[], true).unwrap();
        probe
    }

    fn pretend_forked(e: &CryptoEngine) {
        e.drbg_owner_pid.store(std::process::id() ^ 1, Ordering::Relaxed);
    }

    #[test]
    fn drbg_reseeds_when_process_id_changes() {
        let key = SecretKey { key_material: Box::new([0x42; 32]) };

        // --- GCM nonce ---
        let mut expected_nonce = [0u8; 12];
        probe_drbg_with_fixed_seed().generate(&mut expected_nonce, &[]).unwrap();

        // 대조군: pid 가 그대로면 reseed 없이 결정적 nonce (테스트 하니스 고정).
        let control = ready_engine_with_fixed_drbg_seed();
        let pkg = control.encrypt_aes_gcm(&key, b"pt").unwrap();
        assert_eq!(&pkg[..12], &expected_nonce, "pid 동일: 고정 시드의 결정적 nonce");

        // fork 된 자식: 부모와 같은 DRBG 상태지만 pid 가 다르다 → reseed 로 분기해야.
        let child = ready_engine_with_fixed_drbg_seed();
        pretend_forked(&child);
        let pkg = child.encrypt_aes_gcm(&key, b"pt").unwrap();
        assert_ne!(&pkg[..12], &expected_nonce, "pid 변경: 부모와 같은 GCM nonce 재사용 금지");
        assert_eq!(
            child.drbg_owner_pid.load(Ordering::Relaxed),
            std::process::id(),
            "reseed 후 소유자 pid 갱신"
        );
        assert_eq!(child.state().unwrap(), ModuleState::Idle);

        // --- ECDH keygen ---
        let expected_pk = EcdhP256PrivateKey::generate_with_drbg(&mut probe_drbg_with_fixed_seed())
            .unwrap()
            .public_key().unwrap();

        let control = ready_engine_with_fixed_drbg_seed();
        let (_sk, pk) = control.ecdh_p256_keygen().unwrap();
        assert!(pk == expected_pk, "pid 동일: 고정 시드의 결정적 키쌍");

        let child = ready_engine_with_fixed_drbg_seed();
        pretend_forked(&child);
        let (_sk, pk) = child.ecdh_p256_keygen().unwrap();
        assert!(pk != expected_pk, "pid 변경: 부모와 같은 ECDH 키쌍 생성 금지");
        assert_eq!(child.drbg_owner_pid.load(Ordering::Relaxed), std::process::id());
    }

    /// 초기값 고정: new() 와 power_on() 모두 현재 pid 를 기록한다 → fork 가 없으면
    /// 예기치 않은 reseed 가 일어나지 않는다 (결정적 CRNGT 프라이밍 테스트 보호,
    /// 미시딩 DRBG 의 DRBG_NOT_INSTANTIATED 동작 유지).
    #[test]
    fn drbg_owner_pid_is_current_process_without_fork() {
        let e = CryptoEngine::new();
        assert_eq!(e.drbg_owner_pid.load(Ordering::Relaxed), std::process::id());
        // 미시딩 엔진: reseed 가 끼어들지 않으므로 이전과 동일하게 미인스턴스화 오류.
        let mut buf = [0u8; 16];
        assert_eq!(e.gen_random_for_test(&mut buf), Err("DRBG_NOT_INSTANTIATED"));

        // 다른 pid 가 기록돼 있어도 power_on 이 시딩 직후 현재 pid 로 덮어쓴다.
        pretend_forked(&e);
        e.power_on().unwrap();
        assert_eq!(e.drbg_owner_pid.load(Ordering::Relaxed), std::process::id());

        // gen_random_for_test 도 같은 fork 보호 경로를 탄다.
        let child = ready_engine_with_fixed_drbg_seed();
        pretend_forked(&child);
        let mut expected = [0u8; 16];
        probe_drbg_with_fixed_seed().generate(&mut expected, &[]).unwrap();
        let mut got = [0u8; 16];
        child.gen_random_for_test(&mut got).unwrap();
        assert_ne!(got, expected);
    }

    /// ENG-R4-08 고정 테스트: 게이트를 공통 헬퍼로 모으는 리팩터링 전후로 서비스별
    /// "서비스 불가" 문구가 글자 그대로 유지되어야 한다 (호출자가 보는 오류 문자열).
    #[test]
    fn not_ready_error_strings_are_stable_per_service() {
        let ready = ready_engine();
        let (sig, pk) = ready.ecdsa_p256_sign(&[0x42; 32], b"m").unwrap();
        let key = SecretKey { key_material: Box::new([0; 32]) };

        let off = CryptoEngine::new();
        let mut out = [0u8; 32];
        assert_eq!(
            off.derive_kdf_key(&[0u8; 32], b"l", b"c", &mut out),
            Err("엔진이 키 유도 가능한 상태가 아닙니다.")
        );
        assert_eq!(
            off.ecdsa_p256_sign(&[0x42; 32], b"m").err(),
            Some("엔진이 ECDSA 서명 가능한 상태가 아닙니다.")
        );
        assert_eq!(
            off.ecdsa_p256_verify(&pk, b"m", &sig),
            Err("엔진이 ECDSA 검증 가능한 상태가 아닙니다.")
        );
        assert_eq!(
            off.encrypt_aes_gcm(&key, b"pt"),
            Err("엔진이 암호화 가능한 상태가 아닙니다.")
        );
        assert_eq!(
            off.encrypt_hight_ctr(&[0; 16], b"pt"),
            Err("엔진이 HIGHT 암호화 가능한 상태가 아닙니다.")
        );
        let aria_msg = Err("엔진이 ARIA-GCM 암호화 가능한 상태가 아닙니다.");
        assert_eq!(off.encrypt_aria_gcm_128(&[0; 16], b"pt"), aria_msg);
        assert_eq!(off.encrypt_aria_gcm_192(&[0; 24], b"pt"), aria_msg);
        assert_eq!(off.encrypt_aria_gcm_256(&[0; 32], b"pt"), aria_msg);
        assert_eq!(
            off.aes_ecb_encrypt(&[0; 16], &[0; 16]),
            Err("엔진이 암호 서비스 가능한 상태가 아닙니다.")
        );
        assert_eq!(
            off.ecdh_p256_keygen().err(),
            Some("엔진이 암호 서비스 가능한 상태가 아닙니다.")
        );
        assert_eq!(off.state(), Ok(ModuleState::PowerOff));
    }

    // =========================================================================
    // 4차 리뷰 (ENG-R4-05) — 게이트·일방통행 래치·FFDH Engine 경로 회귀.
    // =========================================================================

    /// POST 가 쓰는 P2048-Q224 그룹 상수를 `core/self_test.rs` 소스에서 읽는다
    /// (같은 hex 를 두 번째 장소에 복사하지 않기 위함 — 상수는 그 파일이 유일한 원본).
    fn post_const_hex(name: &str) -> Vec<u8> {
        let src = include_str!("core/self_test.rs");
        let marker = format!("const {name}: &str = \"");
        let start = src.find(&marker).unwrap_or_else(|| panic!("{name} 상수를 찾지 못함")) + marker.len();
        let len = src[start..].find('"').expect("hex 리터럴 끝");
        let hex = &src[start..start + len];
        assert!(!hex.is_empty() && hex.len() % 2 == 0, "{name}: hex 길이 이상");
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex digit"))
            .collect()
    }

    fn post_dh_group(e: &CryptoEngine) -> Result<DhParams, &'static str> {
        e.dh_params_from_components(
            &post_const_hex("P2048_Q224_P_HEX"),
            &post_const_hex("P2048_Q224_Q_HEX"),
            &post_const_hex("P2048_Q224_G_HEX"),
        )
    }

    /// 게이트 표 테스트용 — 정상 엔진에서 미리 만든 **유효한** 인자들.
    /// (인자가 유효해야 게이트가 빠졌을 때 호출이 Ok 가 되어 테스트가 잡아낸다.)
    struct ServiceFixtures {
        aes_key: SecretKey,
        gcm_pkg: Vec<u8>,
        // 복호는 유효한 패키지가 필요 (ARIA-128/192/256, SEED-128 순 — 키는 표의 호출과 동일).
        aria_seed_gcm_pkgs: [Vec<u8>; 4],
        ecdsa_sig: EcdsaP256Signature,
        ecdsa_pk: EcdsaP256PublicKey,
        p256_sk: EcdhP256PrivateKey,
        p256_pk: EcdhP256PublicKey,
        p224_sk: EcdhP224PrivateKey,
        p224_pk: EcdhP224PublicKey,
        p256_z: EcdhP256SharedSecret,
        dh_params: DhParams,
        dh_sk: DhPrivateKey,
        dh_pk: DhPublicKey,
        hy_kp: HybridResponderKeyPair,
        hy_pub: HybridPublicKey,
        hy_transport: HybridTransport,
        // 키 래핑 블롭 (P-256, P-224, FFDH, 하이브리드 순 — `aes_key` 로 쌌다).
        wrap_blobs: [Vec<u8>; 4],
        // PKCS#7 복호는 유효한 패딩이 필요 → 가족별 실제 암호문 (AES, LEA, ARIA, SEED, HIGHT 순).
        cbc_pkcs7_ct: [Vec<u8>; 5],
    }

    const GATE_K16: [u8; 16] = [0x11; 16];
    const GATE_IV16: [u8; 16] = [0x22; 16];
    const GATE_IV8: [u8; 8] = [0x33; 8];
    const GATE_DATA: [u8; 16] = [0x44; 16];

    fn service_fixtures() -> ServiceFixtures {
        let e = ready_engine();
        let aes_key = SecretKey { key_material: Box::new([0x42; 32]) };
        let gcm_pkg = e.encrypt_aes_gcm(&aes_key, b"fixture").unwrap();
        let aria_seed_gcm_pkgs = [
            e.encrypt_aria_gcm_128(&[0x11; 16], b"fixture").unwrap(),
            e.encrypt_aria_gcm_192(&[0x22; 24], b"fixture").unwrap(),
            e.encrypt_aria_gcm_256(&[0x33; 32], b"fixture").unwrap(),
            e.encrypt_seed_gcm_128(&[0x44; 16], b"fixture").unwrap(),
        ];
        let (ecdsa_sig, ecdsa_pk) = e.ecdsa_p256_sign(&[0x42; 32], b"m").unwrap();
        let (p256_sk, p256_pk) = e.ecdh_p256_keygen().unwrap();
        let (p224_sk, p224_pk) = e.ecdh_p224_keygen().unwrap();
        let p256_z = e.ecdh_p256_agree(&p256_sk, &p256_pk).unwrap();
        let dh_params = post_dh_group(&e).unwrap();
        let (dh_sk, dh_pk) = e.dh_keygen(&dh_params).unwrap();
        let (hy_kp, hy_pub) = e.hybrid_kex_responder_keygen().unwrap();
        let (hy_transport, _) = e.hybrid_kex_initiator_encapsulate(&hy_pub, b"ctx").unwrap();
        let cbc_pkcs7_ct = [
            e.aes_cbc_encrypt_pkcs7(&GATE_K16, &GATE_IV16, &GATE_DATA).unwrap(),
            e.lea_cbc_encrypt_pkcs7(&GATE_K16, &GATE_IV16, &GATE_DATA).unwrap(),
            e.aria_cbc_encrypt_pkcs7(&GATE_K16, &GATE_IV16, &GATE_DATA).unwrap(),
            e.seed_cbc_encrypt_pkcs7(&GATE_K16, &GATE_IV16, &GATE_DATA).unwrap(),
            e.hight_cbc_encrypt_pkcs7(&GATE_K16, &GATE_IV8, &GATE_DATA).unwrap(),
        ];
        let wrap_blobs = [
            e.wrap_private_key(&aes_key, &p256_sk, &(), &p256_pk).unwrap(),
            e.wrap_private_key(&aes_key, &p224_sk, &(), &p224_pk).unwrap(),
            e.wrap_private_key(&aes_key, &dh_sk, &dh_params, &dh_pk).unwrap(),
            e.wrap_private_key(&aes_key, &hy_kp, &(), &hy_pub).unwrap(),
        ];
        ServiceFixtures {
            cbc_pkcs7_ct,
            wrap_blobs,
            aes_key, gcm_pkg, aria_seed_gcm_pkgs, ecdsa_sig, ecdsa_pk, p256_sk, p256_pk, p224_sk, p224_pk,
            dh_params, dh_sk, dh_pk, hy_kp, hy_pub, hy_transport, p256_z,
        }
    }

    /// `power_on`/`state`/`new` 을 뺀 **모든** 공개 서비스를 한 번씩 호출해
    /// (이름, 거부 여부) 를 돌려준다.
    fn call_every_gated_service(e: &CryptoEngine, f: &ServiceFixtures) -> Vec<(&'static str, bool)> {
        macro_rules! refused {
            ($v:ident, $name:ident $(::<$t:ty>)? ( $($arg:expr),* )) => {
                $v.push((stringify!($name), e.$name$(::<$t>)?($($arg),*).is_err()));
            };
        }
        let mut v: Vec<(&'static str, bool)> = Vec::new();
        let (k16, iv16, iv8, data) = (GATE_K16, GATE_IV16, GATE_IV8, GATE_DATA);
        let mut kdf_out = [0u8; 32];

        refused!(v, derive_kdf_key(&[0x5a; 32], b"label", b"ctx", &mut kdf_out));
        refused!(v, ecdsa_p256_sign(&[0x42; 32], b"m"));
        refused!(v, ecdsa_p256_verify(&f.ecdsa_pk, b"m", &f.ecdsa_sig));
        refused!(v, ecdh_p256_keygen());
        refused!(v, ecdh_p256_agree(&f.p256_sk, &f.p256_pk));
        refused!(v, ecdh_p224_keygen());
        refused!(v, ecdh_p224_agree(&f.p224_sk, &f.p224_pk));
        refused!(v, dh_keygen(&f.dh_params));
        refused!(v, dh_agree(&f.dh_params, &f.dh_sk, &f.dh_pk));
        refused!(v, derive_key_from_shared_secret(&f.p256_z, b"label", b"ctx", &mut kdf_out));
        refused!(v, ecdh_p256_import_private_key(&[0x01; 32]));
        refused!(v, aes256_import_key(&[0x42; 32]));
        refused!(v, ecdh_p224_import_private_key(&[0x01; 28]));
        refused!(v, dh_import_private_key(&f.dh_params, f.dh_sk.test_only_x_be()));
        refused!(v, dh_params_from_components(
            &post_const_hex("P2048_Q224_P_HEX"),
            &post_const_hex("P2048_Q224_Q_HEX"),
            &post_const_hex("P2048_Q224_G_HEX")
        ));
        refused!(v, dh_validate_public_key(&f.dh_params, &f.dh_pk));
        refused!(v, hybrid_kex_responder_keygen());
        refused!(v, hybrid_kex_initiator_encapsulate(&f.hy_pub, b"ctx"));
        refused!(v, hybrid_kex_responder_decapsulate(&f.hy_kp, &f.hy_transport, b"ctx"));
        refused!(v, encrypt_aes_gcm(&f.aes_key, b"pt"));
        refused!(v, decrypt_aes_gcm(&f.aes_key, &f.gcm_pkg));
        refused!(v, encrypt_aria_gcm_128(&[0; 16], b"pt"));
        refused!(v, encrypt_aria_gcm_192(&[0; 24], b"pt"));
        refused!(v, encrypt_aria_gcm_256(&[0; 32], b"pt"));
        refused!(v, encrypt_seed_gcm_128(&[0; 16], b"pt"));
        refused!(v, decrypt_aria_gcm_128(&[0x11; 16], &f.aria_seed_gcm_pkgs[0]));
        refused!(v, decrypt_aria_gcm_192(&[0x22; 24], &f.aria_seed_gcm_pkgs[1]));
        refused!(v, decrypt_aria_gcm_256(&[0x33; 32], &f.aria_seed_gcm_pkgs[2]));
        refused!(v, decrypt_seed_gcm_128(&[0x44; 16], &f.aria_seed_gcm_pkgs[3]));
        refused!(v, encrypt_hight_ctr(&[0; 16], b"pt"));
        // 키 래핑 — 네 키 종류 모두.
        refused!(v, wrap_private_key(&f.aes_key, &f.p256_sk, &(), &f.p256_pk));
        refused!(v, wrap_private_key(&f.aes_key, &f.p224_sk, &(), &f.p224_pk));
        refused!(v, wrap_private_key(&f.aes_key, &f.dh_sk, &f.dh_params, &f.dh_pk));
        refused!(v, wrap_private_key(&f.aes_key, &f.hy_kp, &(), &f.hy_pub));
        refused!(v, unwrap_private_key::<EcdhP256PrivateKey>(&f.aes_key, &f.wrap_blobs[0], &(), &f.p256_pk));
        refused!(v, unwrap_private_key::<EcdhP224PrivateKey>(&f.aes_key, &f.wrap_blobs[1], &(), &f.p224_pk));
        refused!(v, unwrap_private_key::<DhPrivateKey>(&f.aes_key, &f.wrap_blobs[2], &f.dh_params, &f.dh_pk));
        refused!(v, unwrap_private_key::<HybridResponderKeyPair>(&f.aes_key, &f.wrap_blobs[3], &(), &f.hy_pub));

        // AES / LEA / ARIA — 가변 키 길이 (&[u8]) wrapper.
        refused!(v, aes_ecb_encrypt(&k16, &data));
        refused!(v, aes_ecb_decrypt(&k16, &data));
        refused!(v, aes_cbc_encrypt_pkcs7(&k16, &iv16, &data));
        refused!(v, aes_cbc_decrypt_pkcs7(&k16, &iv16, &f.cbc_pkcs7_ct[0]));
        refused!(v, aes_cbc_encrypt_nopad(&k16, &iv16, &data));
        refused!(v, aes_cbc_decrypt_nopad(&k16, &iv16, &data));
        refused!(v, aes_ctr_crypt(&k16, &iv16, &data));
        refused!(v, aes_ofb_crypt(&k16, &iv16, &data));
        refused!(v, aes_cfb_encrypt(&k16, &iv16, &data, 8));
        refused!(v, aes_cfb_decrypt(&k16, &iv16, &data, 8));
        refused!(v, aes_cfb1_encrypt(&k16, &iv16, &data, 8));
        refused!(v, aes_cfb1_decrypt(&k16, &iv16, &data, 8));

        refused!(v, lea_ecb_encrypt(&k16, &data));
        refused!(v, lea_ecb_decrypt(&k16, &data));
        refused!(v, lea_cbc_encrypt_pkcs7(&k16, &iv16, &data));
        refused!(v, lea_cbc_decrypt_pkcs7(&k16, &iv16, &f.cbc_pkcs7_ct[1]));
        refused!(v, lea_cbc_encrypt_nopad(&k16, &iv16, &data));
        refused!(v, lea_cbc_decrypt_nopad(&k16, &iv16, &data));
        refused!(v, lea_ctr_crypt(&k16, &iv16, &data));
        refused!(v, lea_ofb_crypt(&k16, &iv16, &data));
        refused!(v, lea_cfb_encrypt(&k16, &iv16, &data, 8));
        refused!(v, lea_cfb_decrypt(&k16, &iv16, &data, 8));
        refused!(v, lea_cfb1_encrypt(&k16, &iv16, &data, 8));
        refused!(v, lea_cfb1_decrypt(&k16, &iv16, &data, 8));

        refused!(v, aria_ecb_encrypt(&k16, &data));
        refused!(v, aria_ecb_decrypt(&k16, &data));
        refused!(v, aria_cbc_encrypt_pkcs7(&k16, &iv16, &data));
        refused!(v, aria_cbc_decrypt_pkcs7(&k16, &iv16, &f.cbc_pkcs7_ct[2]));
        refused!(v, aria_cbc_encrypt_nopad(&k16, &iv16, &data));
        refused!(v, aria_cbc_decrypt_nopad(&k16, &iv16, &data));
        refused!(v, aria_ctr_crypt(&k16, &iv16, &data));
        refused!(v, aria_ofb_crypt(&k16, &iv16, &data));
        refused!(v, aria_cfb_encrypt(&k16, &iv16, &data, 8));
        refused!(v, aria_cfb_decrypt(&k16, &iv16, &data, 8));
        refused!(v, aria_cfb1_encrypt(&k16, &iv16, &data, 8));
        refused!(v, aria_cfb1_decrypt(&k16, &iv16, &data, 8));

        // SEED — 16-byte 키 / 16-byte 블록.
        refused!(v, seed_ecb_encrypt(&k16, &data));
        refused!(v, seed_ecb_decrypt(&k16, &data));
        refused!(v, seed_cbc_encrypt_pkcs7(&k16, &iv16, &data));
        refused!(v, seed_cbc_decrypt_pkcs7(&k16, &iv16, &f.cbc_pkcs7_ct[3]));
        refused!(v, seed_cbc_encrypt_nopad(&k16, &iv16, &data));
        refused!(v, seed_cbc_decrypt_nopad(&k16, &iv16, &data));
        refused!(v, seed_ctr_crypt(&k16, &iv16, &data));
        refused!(v, seed_ofb_crypt(&k16, &iv16, &data));
        refused!(v, seed_cfb_encrypt(&k16, &iv16, &data, 8));
        refused!(v, seed_cfb_decrypt(&k16, &iv16, &data, 8));
        refused!(v, seed_cfb1_encrypt(&k16, &iv16, &data, 8));
        refused!(v, seed_cfb1_decrypt(&k16, &iv16, &data, 8));

        // HIGHT — 16-byte 키 / 8-byte 블록.
        refused!(v, hight_ecb_encrypt(&k16, &data));
        refused!(v, hight_ecb_decrypt(&k16, &data));
        refused!(v, hight_cbc_encrypt_pkcs7(&k16, &iv8, &data));
        refused!(v, hight_cbc_decrypt_pkcs7(&k16, &iv8, &f.cbc_pkcs7_ct[4]));
        refused!(v, hight_cbc_encrypt_nopad(&k16, &iv8, &data));
        refused!(v, hight_cbc_decrypt_nopad(&k16, &iv8, &data));
        refused!(v, hight_ctr_crypt_with_counter(&k16, &iv8, &data));
        refused!(v, hight_ofb_crypt(&k16, &iv8, &data));
        refused!(v, hight_cfb_encrypt(&k16, &iv8, &data, 8));
        refused!(v, hight_cfb_decrypt(&k16, &iv8, &data, 8));
        refused!(v, hight_cfb1_encrypt(&k16, &iv8, &data, 8));
        refused!(v, hight_cfb1_decrypt(&k16, &iv8, &data, 8));
        v
    }

    fn assert_all_refused(label: &str, calls: &[(&'static str, bool)]) {
        let leaked: Vec<&str> = calls.iter().filter(|(_, refused)| !refused).map(|(n, _)| *n).collect();
        assert!(leaked.is_empty(), "{label}: 게이트 없이 서비스가 제공됨 — {leaked:?}");
    }

    /// 표가 실제로 "모든 공개 서비스" 인지 확인: lib.rs 운영 코드의 `pub fn` 을 전부
    /// 뽑아 표에 없는 이름이 있으면 실패 (새 서비스 추가 시 게이트 테스트 누락 방지).
    /// 같은 표가 정상 엔진에서는 전부 Ok — 인자가 유효하다는 증거 (거부 사유가 게이트뿐).
    #[test]
    fn gate_table_covers_every_public_service_and_passes_when_ready() {
        let f = service_fixtures();
        let calls = call_every_gated_service(&ready_engine(), &f);
        let failed: Vec<&str> = calls.iter().filter(|(_, refused)| *refused).map(|(n, _)| *n).collect();
        assert!(failed.is_empty(), "정상 엔진에서 실패한 서비스 (표의 인자가 잘못됨): {failed:?}");

        let production = include_str!("lib.rs").split("\nmod unit_tests {").next().unwrap();
        let mut declared = Vec::new();
        for line in production.lines() {
            if let Some(rest) = line.trim_start().strip_prefix("pub fn ") {
                let name: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
                declared.push(name);
            }
        }
        assert!(declared.len() > 80, "pub fn 추출 실패 ({}개)", declared.len());
        let ungated = ["new", "state", "power_on"];
        let missing: Vec<&String> = declared
            .iter()
            .filter(|n| !ungated.contains(&n.as_str()) && !calls.iter().any(|(c, _)| c == n))
            .collect();
        assert!(missing.is_empty(), "게이트 표에 없는 공개 서비스: {missing:?}");
    }

    /// 자가시험 통과 전(PowerOff / PowerOnSelfTest)과 ErrorCritical 에서는 어떤 서비스도
    /// 제공되지 않는다. ErrorCritical 은 일방통행 — power_on 으로도 복구 불가.
    #[test]
    fn every_service_is_refused_unless_self_tests_passed() {
        let f = service_fixtures();

        // PowerOff: 거부하되 상태는 그대로 (거부가 래치를 일으키지 않는다).
        let off = CryptoEngine::new();
        assert_all_refused("PowerOff", &call_every_gated_service(&off, &f));
        assert_eq!(off.state(), Ok(ModuleState::PowerOff));

        // PowerOnSelfTest: 자가시험 진행 중. power_on 재진입도 거부.
        let post = CryptoEngine::new();
        *post.current_state.write().unwrap() = ModuleState::PowerOnSelfTest;
        assert_all_refused("PowerOnSelfTest", &call_every_gated_service(&post, &f));
        assert!(post.power_on().is_err(), "PowerOnSelfTest 에서 power_on 재진입 거부");
        assert_eq!(post.state(), Ok(ModuleState::PowerOnSelfTest));

        // ErrorCritical: 정상 동작하던 엔진이 잠긴 뒤 — 전 서비스 거부 + 복구 불가.
        let locked = ready_engine();
        locked.enter_error_critical();
        assert_all_refused("ErrorCritical", &call_every_gated_service(&locked, &f));
        assert!(locked.power_on().is_err(), "ErrorCritical 은 power_on 으로 복구 불가");
        assert_eq!(locked.state(), Ok(ModuleState::ErrorCritical));
        assert_all_refused("ErrorCritical (power_on 재시도 후)", &call_every_gated_service(&locked, &f));
    }

    /// 공유 비밀 KDF 서비스 = SP 800-56C Rev.2 2단계 유도 (세 방식 모두):
    /// K_DK = HMAC-SHA-256(0x00×64, Z) → KBKDF(K_DK, Label, Context). 기대값은 프리미티브로
    /// 따로 계산한다. 원시 Z 를 그대로 KI 로 쓴 1단계 값과는 달라야 한다.
    /// Z 는 `cfg(test)` 에서만 읽을 수 있다 — 외부 관점 시험은 `tests/public_api.rs`.
    #[test]
    fn derive_key_from_shared_secret_is_two_step_extract_then_expand() {
        use crate::core::kbkdf::kbkdf_counter_hmac_sha256;
        use crate::core::mac::hmac_sha256;
        let e = ready_engine();
        let (label, ctx) = (b"app-kex".as_slice(), b"session-1".as_slice());
        let check = |name: &str, raw_z: &[u8], via_engine: &[u8]| {
            let k_dk = hmac_sha256(&[0u8; 64], raw_z).unwrap();
            let mut expected = vec![0u8; via_engine.len()];
            kbkdf_counter_hmac_sha256(&k_dk, label, ctx, &mut expected).unwrap();
            assert_eq!(via_engine, &expected[..], "{name}");
            let mut one_step = vec![0u8; via_engine.len()];
            kbkdf_counter_hmac_sha256(raw_z, label, ctx, &mut one_step).unwrap();
            assert_ne!(via_engine, &one_step[..], "{name}: KI = Z 직접 사용 금지");
        };

        let (sk, _) = e.ecdh_p256_keygen().unwrap();
        let (_, pk) = e.ecdh_p256_keygen().unwrap();
        let z = e.ecdh_p256_agree(&sk, &pk).unwrap();
        let mut out = [0u8; 48]; // 두 PRF 블록에 걸친 출력
        e.derive_key_from_shared_secret(&z, label, ctx, &mut out).unwrap();
        check("ECDH P-256", z.as_bytes(), &out);

        let (sk, _) = e.ecdh_p224_keygen().unwrap();
        let (_, pk) = e.ecdh_p224_keygen().unwrap();
        let z = e.ecdh_p224_agree(&sk, &pk).unwrap();
        let mut out = [0u8; 32];
        e.derive_key_from_shared_secret(&z, label, ctx, &mut out).unwrap();
        check("ECDH P-224", z.as_bytes(), &out);

        let params = post_dh_group(&e).unwrap();
        let (sk, _) = e.dh_keygen(&params).unwrap();
        let (_, pk) = e.dh_keygen(&params).unwrap();
        let z = e.dh_agree(&params, &sk, &pk).unwrap();
        let mut out = [0u8; 16];
        e.derive_key_from_shared_secret(&z, label, ctx, &mut out).unwrap();
        check("FFDH P2048-Q224", z.as_be_bytes(), &out);

        // 빈 Label/Context 거부, 실패·게이트 거부 시 출력 소거, 문구는 derive_kdf_key 와 동일.
        let mut out = [0xAAu8; 16];
        assert_eq!(e.derive_key_from_shared_secret(&z, b"", ctx, &mut out), Err("SHARED_SECRET_KDF_EMPTY_LABEL"));
        assert_eq!(out, [0u8; 16]);
        assert_eq!(e.derive_key_from_shared_secret(&z, label, b"", &mut out), Err("SHARED_SECRET_KDF_EMPTY_CONTEXT"));
        let mut out = [0xAAu8; 16];
        assert_eq!(
            CryptoEngine::new().derive_key_from_shared_secret(&z, label, ctx, &mut out),
            Err("엔진이 키 유도 가능한 상태가 아닙니다.")
        );
        assert_eq!(out, [0u8; 16]);
        assert_eq!(e.state(), Ok(ModuleState::Idle));
    }

    /// FFDH Engine 경로 왕복 — POST 의 P2048-Q224 그룹.
    #[test]
    fn engine_dh_round_trip_validate_and_import() {
        let e = ready_engine();
        let params = post_dh_group(&e).expect("POST 그룹은 검증 통과");
        assert_eq!((params.p_bits(), params.q_bits()), (2048, 224));

        let (sk_a, pk_a) = e.dh_keygen(&params).unwrap();
        let (sk_b, pk_b) = e.dh_keygen(&params).unwrap();
        assert_ne!(pk_a, pk_b, "DRBG 진행 → 다른 키쌍");
        e.dh_validate_public_key(&params, &pk_a).expect("생성한 공개키는 Full PK Validation 통과");

        let z_ab = e.dh_agree(&params, &sk_a, &pk_b).unwrap();
        let z_ba = e.dh_agree(&params, &sk_b, &pk_a).unwrap();
        assert_eq!(z_ab.as_be_bytes(), z_ba.as_be_bytes(), "FFDH 양방향 합의 Z 일치");
        assert!(z_ab.as_be_bytes().iter().any(|&b| b != 0));

        // import: 왕복한 키는 같은 Z 를 낸다. 0 / 길이 오류 / q 이상은 거부.
        let sk_a2 = e.dh_import_private_key(&params, sk_a.test_only_x_be()).unwrap();
        let z2 = e.dh_agree(&params, &sk_a2, &pk_b).unwrap();
        assert_eq!(z2.as_be_bytes(), z_ab.as_be_bytes());
        assert_eq!(e.dh_import_private_key(&params, &[0u8; 28]).err(), Some("DH_PRIV_ZERO"));
        assert_eq!(e.dh_import_private_key(&params, &[1u8; 27]).err(), Some("DH_PRIV_LEN_NOT_QBITS"));
        assert_eq!(e.dh_import_private_key(&params, &[]).err(), Some("DH_PRIV_LEN_NOT_QBITS"));
        assert_eq!(e.dh_import_private_key(&params, &[0xFF; 28]).err(), Some("DH_PRIV_OUT_OF_RANGE"));

        // 범위 밖 공개키 (y = 1, y = 0) 는 검증·합의 모두 거부.
        for bad in [0u8, 1u8] {
            let mut y = vec![0u8; 256];
            y[255] = bad;
            let pk = DhPublicKey::from_be_bytes(&y, 2048).unwrap();
            assert!(e.dh_validate_public_key(&params, &pk).is_err(), "y={bad} 거부");
            assert!(e.dh_agree(&params, &sk_a, &pk).is_err(), "y={bad} 합의 거부");
        }
        // 잘못된 그룹 (g 를 p 로 바꿈) 은 파라미터 검증에서 거부.
        let p = post_const_hex("P2048_Q224_P_HEX");
        let q = post_const_hex("P2048_Q224_Q_HEX");
        assert!(e.dh_params_from_components(&p, &q, &p).is_err());
        assert_eq!(e.state(), Ok(ModuleState::Idle), "호출자 입력 오류는 모듈을 잠그지 않는다");
    }

    /// 엔진 DRBG 를 "다음 generate 의 블록 0 에서 CRNGT 발생" 상태로 만든다
    /// (`crngt_fault_during_keygen_locks_module` 과 같은 기법). 저장 pid 는 건드리지
    /// 않으므로 fork 보호 reseed 가 프라이밍을 지우지 않는다.
    fn prime_crngt_fault(e: &CryptoEngine) {
        let seed = [0x33u8; 48];
        let first_block = {
            let mut probe = KcmvpDrbg::new_zeroed();
            probe.instantiate_with_entropy(&seed, &[], &[], true).unwrap();
            let mut b = [0u8; 16];
            probe.generate(&mut b, &[]).unwrap();
            b
        };
        let mut d = e.drbg.lock().unwrap();
        d.instantiate_with_entropy(&seed, &[], &[], true).unwrap();
        d.previous_block.copy_from_slice(&first_block);
    }

    /// DRBG 하드웨어 결함(CRNGT)은 **모든** DRBG 소비 서비스에서 모듈을 영구 잠가야 한다.
    /// (P-256 keygen 만 테스트돼 있었다 — 나머지 래치 분기는 지워도 스위트가 통과했다.)
    #[test]
    fn crngt_fault_locks_module_on_every_drbg_service() {
        const CRNGT: &str = "CRITICAL_RNG_FAILURE_CRNGT";
        let setup = ready_engine();
        let dh_params = post_dh_group(&setup).unwrap();
        let (_kp, hy_pub) = setup.hybrid_kex_responder_keygen().unwrap();
        let aes_key = SecretKey { key_material: Box::new([0x42; 32]) };
        let (wrap_sk, wrap_pk) = setup.ecdh_p256_keygen().unwrap();

        type Draw<'a> = Box<dyn Fn(&CryptoEngine) -> Option<&'static str> + 'a>;
        let services: Vec<(&str, Draw)> = vec![
            ("ecdh_p256_keygen", Box::new(|e| e.ecdh_p256_keygen().err())),
            ("ecdh_p224_keygen", Box::new(|e| e.ecdh_p224_keygen().err())),
            ("dh_keygen", Box::new(|e| e.dh_keygen(&dh_params).err())),
            ("hybrid_kex_responder_keygen", Box::new(|e| e.hybrid_kex_responder_keygen().err())),
            (
                "hybrid_kex_initiator_encapsulate",
                Box::new(|e| e.hybrid_kex_initiator_encapsulate(&hy_pub, b"ctx").err()),
            ),
            ("encrypt_aes_gcm", Box::new(|e| e.encrypt_aes_gcm(&aes_key, b"pt").err())),
            ("encrypt_aria_gcm_128", Box::new(|e| e.encrypt_aria_gcm_128(&[0; 16], b"pt").err())),
            ("encrypt_seed_gcm_128", Box::new(|e| e.encrypt_seed_gcm_128(&[0; 16], b"pt").err())),
            ("encrypt_hight_ctr", Box::new(|e| e.encrypt_hight_ctr(&[0; 16], b"pt").err())),
            ("wrap_private_key", Box::new(|e| e.wrap_private_key(&aes_key, &wrap_sk, &(), &wrap_pk).err())),
        ];

        for (name, draw) in &services {
            let e = ready_engine();
            prime_crngt_fault(&e);
            assert_eq!(draw(&e), Some(CRNGT), "{name}: CRNGT 결함은 Err 로 드러나야");
            assert_eq!(
                e.state(),
                Ok(ModuleState::ErrorCritical),
                "{name}: CRNGT 하드웨어 결함 → 모듈 영구 잠금"
            );
            // 잠긴 뒤에는 같은 서비스가 게이트에서 거부된다 (DRBG 에 닿지 않음).
            assert_ne!(draw(&e), Some(CRNGT), "{name}: 잠금 후에는 게이트가 먼저 거부");
            assert!(draw(&e).is_some());
        }
    }

    // =========================================================================
    // 4차 리뷰 (ENG-R4-07) — DRBG 오류 코드 ↔ is_drbg_fatal_fault 문자열 결합 가드.
    // =========================================================================

    /// keygen/encapsulate 경로가 ErrorCritical 로 래치할지는 `is_drbg_fatal_fault` 의
    /// 문자열 비교에 달려 있다. `src/rng` 에서 오류 코드가 새로 생기거나 이름이 바뀌면
    /// 컴파일은 되지만 그 코드에서 **래치가 조용히 멈춘다** (Err 는 여전히 반환되어 키가
    /// 나가지는 않는다). 이 가드는 `src/rng` 의 모든 비-테스트 소스에서 오류 코드 리터럴을
    /// 뽑아, 치명(fatal) 이거나 아래 NON_FATAL 목록에 명시돼 있지 않으면 실패한다.
    #[test]
    fn drbg_error_codes_are_all_classified_for_latching() {
        // 결함이 아닌 코드: 정상 신호 / 호출자 입력 오류 (KCAVP 결정적 경로 포함).
        const NON_FATAL: [&str; 7] = [
            "RESEED_REQUIRED",
            // DF 모드 엔트로피 입력이 보안 강도보다 짧음 — 상태 변경 전 거부되는 호출자 입력 오류.
            "DRBG_ENTROPY_TOO_SHORT",
            "GENERATE_REQUEST_TOO_LONG",
            // 입력 합계 상한 초과 — 상태를 건드리기 전에 거부하는 호출자 입력 오류.
            "DRBG_INPUT_TOO_LONG",
            "NO_DF_ENTROPY_LEN_MISMATCH",
            "NO_DF_PERSONALIZATION_TOO_LONG",
            // no-DF instantiate given a nonce it cannot use — caller input error, state untouched.
            "NO_DF_NONCE_NOT_SUPPORTED",
        ];
        const FATAL: [&str; 6] = [
            "CRITICAL_RNG_FAILURE_CRNGT",
            "KERNEL_ENTROPY_FAILED",
            "NONCE_ENTROPY_FAILED",
            "ENTROPY_HEALTH_TEST_FAILED",
            "DRBG_NOT_INSTANTIATED",
            // 결함 난(또는 ErrorCritical 래치로 소거된) 인스턴스에 대한 reseed/instantiate 거부.
            "DRBG_FAULTED",
        ];
        const SOURCES: [(&str, &str); 11] = [
            ("mod.rs", include_str!("rng/mod.rs")),
            ("entropy.rs", include_str!("rng/entropy.rs")),
            ("drbg/mod.rs", include_str!("rng/drbg/mod.rs")),
            ("drbg/core.rs", include_str!("rng/drbg/core.rs")),
            ("drbg/df.rs", include_str!("rng/drbg/df.rs")),
            ("drbg/trait_def.rs", include_str!("rng/drbg/trait_def.rs")),
            ("drbg/aes_backend.rs", include_str!("rng/drbg/aes_backend.rs")),
            ("drbg/aria_backend.rs", include_str!("rng/drbg/aria_backend.rs")),
            ("drbg/hight_backend.rs", include_str!("rng/drbg/hight_backend.rs")),
            ("drbg/lea_backend.rs", include_str!("rng/drbg/lea_backend.rs")),
            ("drbg/seed_backend.rs", include_str!("rng/drbg/seed_backend.rs")),
        ];

        // SOURCES 가 src/rng 의 비-테스트 파일 전부인지 확인 (새 파일 추가 시 목록 갱신 강제).
        fn collect(dir: &std::path::Path, base: &std::path::Path, out: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).expect("src/rng 읽기") {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    if path.file_name().unwrap() != "tests" {
                        collect(&path, base, out);
                    }
                } else if path.extension().map_or(false, |x| x == "rs") {
                    out.push(path.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/"));
                }
            }
        }
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/rng");
        let mut on_disk = Vec::new();
        collect(&base, &base, &mut on_disk);
        on_disk.sort();
        let mut listed: Vec<String> = SOURCES.iter().map(|(n, _)| n.to_string()).collect();
        listed.sort();
        assert_eq!(on_disk, listed, "src/rng 파일 목록이 가드의 SOURCES 와 다름");

        // `Err("CODE")`, `map_err(|_| "CODE")`, `ok_or("CODE")` 형태의 UPPER_SNAKE 리터럴 추출.
        let mut codes: Vec<(&str, &str)> = Vec::new();
        for (file, src) in SOURCES {
            let production = src.split("#[cfg(test)]\nmod tests {").next().unwrap();
            for opener in ["Err(\"", "map_err(|_| \"", "ok_or(\""] {
                for piece in production.split(opener).skip(1) {
                    let lit = &piece[..piece.find('"').expect("리터럴 끝")];
                    let upper_snake = lit.len() > 1
                        && lit.starts_with(|c: char| c.is_ascii_uppercase())
                        && lit.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
                    if upper_snake {
                        codes.push((file, lit));
                    }
                }
            }
        }
        assert!(!codes.is_empty(), "오류 코드 리터럴을 하나도 추출하지 못함 — 추출기 고장");

        let unclassified: Vec<&(&str, &str)> = codes
            .iter()
            .filter(|(_, c)| !is_drbg_fatal_fault(c) && !NON_FATAL.contains(c))
            .collect();
        assert!(
            unclassified.is_empty(),
            "분류되지 않은 DRBG 오류 코드 (is_drbg_fatal_fault 에 추가하거나 NON_FATAL 에 명시): {unclassified:?}"
        );

        // 역방향: 치명 코드와 NON_FATAL 목록이 모두 소스에 실제로 존재 (이름 변경 감지).
        for code in FATAL {
            assert!(is_drbg_fatal_fault(code), "{code}: is_drbg_fatal_fault 가 더 이상 인식하지 않음");
            assert!(codes.iter().any(|(_, c)| *c == code), "{code}: src/rng 에서 사라짐 (이름 변경?)");
        }
        for code in NON_FATAL {
            assert!(!is_drbg_fatal_fault(code), "{code}: 정상 신호/호출자 오류가 치명으로 분류됨");
            assert!(codes.iter().any(|(_, c)| *c == code), "{code}: src/rng 에서 사라짐 — NON_FATAL 정리 필요");
        }
        // is_drbg_fatal_fault 의 리터럴 수가 FATAL 과 같아야 한다 (한쪽만 늘어나는 것 방지).
        let lib = include_str!("lib.rs");
        let body_start = lib.find("fn is_drbg_fatal_fault(e: &str) -> bool {").expect("함수 본문");
        let body = &lib[body_start..body_start + lib[body_start..].find("\n}\n").unwrap()];
        assert_eq!(body.matches('"').count() / 2, FATAL.len(), "is_drbg_fatal_fault 목록과 FATAL 불일치");
    }

    /// 가드: 운영 코드에서 DRBG 뮤텍스를 직접 잠그는 곳은 `lock_drbg` (fork 보호) 와
    /// `power_on` (초기 시딩) 둘뿐이어야 한다. 새 서비스가 직접 잠그면 fork 보호를 우회한다.
    #[test]
    fn production_code_locks_drbg_only_through_lock_drbg() {
        let src = include_str!("lib.rs");
        let production = src
            .split("\nmod unit_tests {")
            .next()
            .expect("lib.rs 운영 코드 구간");
        assert!(production.len() < src.len(), "unit_tests 경계를 찾지 못함");
        let needle = ["self.drbg", ".lock()"].concat();
        assert_eq!(
            production.matches(needle.as_str()).count(),
            2,
            "DRBG 직접 잠금은 lock_drbg + power_on 두 곳만 허용"
        );
        assert!(production.contains("fn lock_drbg(&self)"), "lock_drbg 헬퍼가 사라짐");

        // 비차단 잠금(try_lock)은 ErrorCritical 래치의 소거 헬퍼 한 곳만 허용한다 —
        // 출력을 뽑지 않고 상태를 파기만 하므로 fork 보호와 무관하다.
        let try_needle = ["self.drbg", ".try_lock()"].concat();
        assert_eq!(
            production.matches(try_needle.as_str()).count(),
            1,
            "DRBG try_lock 은 wipe_drbg_if_latched 한 곳만 허용"
        );
        let helper_start = production.find("fn wipe_drbg_if_latched(&self)").expect("소거 헬퍼가 사라짐");
        let helper = &production[helper_start..helper_start + production[helper_start..].find("\n    }\n").unwrap()];
        assert!(helper.contains(try_needle.as_str()), "try_lock 이 소거 헬퍼 밖으로 나감");
        assert!(helper.contains("wipe_and_fault"), "소거 헬퍼가 DRBG 를 파기하지 않음");
        // 이름·필드 접근을 바꿔 위 계수를 피하는 것 방지: `.drbg` 를 잠그는 표현 전체를 센다.
        let any_lock = production.matches(".drbg.lock()").count()
            + production.matches(".drbg.try_lock()").count();
        assert_eq!(any_lock, 3, "DRBG 뮤텍스 잠금 지점은 lock_drbg + power_on + 소거 헬퍼 뿐");
    }

    // =========================================================================
    // 5차 — ErrorCritical 래치가 운영 DRBG 작업 상태(Key/V)를 파기한다.
    // =========================================================================

    /// 운영 DRBG 가 파기됐는지 확인 (뮤텍스가 poisoned 여도 guard 를 꺼내 본다).
    fn assert_drbg_destroyed(e: &CryptoEngine, why: &str) {
        let d = e.drbg.lock().unwrap_or_else(|p| p.into_inner());
        assert!(d.is_faulted(), "{why}: DRBG 결함 표식");
        assert_eq!(d.peek_key_for_test(), vec![0u8; 32], "{why}: Key 소거");
        assert_eq!(d.state.v.as_ref(), &[0u8; 16][..], "{why}: V 소거");
        assert_eq!(d.peek_reseed_counter_for_test(), 0, "{why}: 미인스턴스화");
        assert_eq!(d.previous_block.as_ref(), &[0u8; 16][..], "{why}: 직전 출력 블록 소거");
    }

    fn assert_drbg_live(e: &CryptoEngine) {
        let d = e.drbg.lock().unwrap();
        assert!(!d.is_faulted());
        assert_ne!(d.peek_key_for_test(), vec![0u8; 32], "시딩된 DRBG 여야 시험이 의미 있음");
        assert_eq!(d.peek_reseed_counter_for_test() > 0, true);
    }

    /// 다른 스레드가 DRBG 뮤텍스를 쥔 채 패닉 → poisoning.
    fn poison_drbg_lock(engine: &Arc<CryptoEngine>) {
        let engine_clone = Arc::clone(engine);
        let _ = std::thread::spawn(move || {
            let _guard = engine_clone.drbg.lock().unwrap();
            panic!("intentional panic to poison drbg lock");
        })
        .join();
        assert!(engine.drbg.is_poisoned());
    }

    #[test]
    fn error_latch_destroys_drbg_working_state() {
        let e = ready_engine();
        let mut warm = [0u8; 16];
        e.gen_random_for_test(&mut warm).unwrap(); // previous_block 도 채워 둔다
        assert_drbg_live(&e);

        e.enter_error_critical();
        assert_eq!(stored_state(&e), ModuleState::ErrorCritical);
        assert_drbg_destroyed(&e, "enter_error_critical");

        // 게이트를 우회한 내부 경로도 더 이상 출력을 얻지 못한다. 래치는 멱등.
        let mut buf = [0xEEu8; 16];
        assert_eq!(e.gen_random_for_test(&mut buf), Err("DRBG_NOT_INSTANTIATED"));
        assert_eq!(buf, [0xEEu8; 16]);
        e.enter_error_critical();
        assert_drbg_destroyed(&e, "두 번째 래치");
    }

    /// ErrorCritical 로 들어가는 경로마다 DRBG 가 파기되어 있어야 한다.
    #[test]
    fn every_path_into_error_critical_destroys_the_drbg() {
        let key = SecretKey { key_material: Box::new([0x42; 32]) };

        // (1) DRBG 하드웨어 결함 (CRNGT) — 서비스 경로.
        let e = ready_engine();
        prime_crngt_fault(&e);
        assert_eq!(e.encrypt_aes_gcm(&key, b"pt").err(), Some("CRITICAL_RNG_FAILURE_CRNGT"));
        assert_eq!(stored_state(&e), ModuleState::ErrorCritical);
        assert_drbg_destroyed(&e, "CRNGT (GCM)");

        let e = ready_engine();
        prime_crngt_fault(&e);
        assert!(e.ecdh_p256_keygen().is_err());
        assert_drbg_destroyed(&e, "CRNGT (keygen)");

        // (2) 상태 락 poisoning — state() 조회.
        let e = Arc::new(ready_engine());
        poison_state_lock(&e);
        assert_eq!(e.state(), Ok(ModuleState::ErrorCritical));
        assert_drbg_destroyed(&e, "state() poison");

        // (3) 상태 락 poisoning — 서비스 게이트.
        let e = Arc::new(ready_engine());
        poison_state_lock(&e);
        assert_eq!(e.encrypt_aes_gcm(&key, b"pt"), Err("STATE_LOCK_POISONED"));
        assert_drbg_destroyed(&e, "gate poison");

        // (4) 상태 락 poisoning — power_on 재호출.
        let e = Arc::new(ready_engine());
        poison_state_lock(&e);
        assert_eq!(e.power_on(), Err("STATE_LOCK_POISONED"));
        assert_drbg_destroyed(&e, "power_on state poison");

        // (5) DRBG 뮤텍스 poisoning — guard 를 PoisonError 에서 꺼내 소거해야 한다.
        let e = Arc::new(ready_engine());
        poison_drbg_lock(&e);
        assert_eq!(e.encrypt_aes_gcm(&key, b"pt"), Err("DRBG_LOCK_POISONED"));
        assert_eq!(stored_state(&e), ModuleState::ErrorCritical);
        assert_drbg_destroyed(&e, "DRBG lock poison");
    }

    /// power_on 의 DRBG 구간에서 뮤텍스가 poisoned 이면 그 안의 상태도 파기한다.
    #[test]
    fn power_on_with_poisoned_drbg_lock_destroys_the_drbg() {
        let e = Arc::new(CryptoEngine::new());
        // 시험용으로 살아 있는 상태를 심어 둔다 (소거가 실제로 일어나는지 보기 위해).
        e.drbg.lock().unwrap().instantiate_with_entropy(&[0x33; 48], &[], &[], true).unwrap();
        poison_drbg_lock(&e);
        assert_eq!(e.power_on(), Err("DRBG_LOCK_POISONED"));
        assert_eq!(stored_state(&e), ModuleState::ErrorCritical);
        assert_drbg_destroyed(&e, "power_on DRBG poison");
    }

    /// 다른 스레드가 (운영 경로 `lock_drbg` 로) DRBG guard 를 쥐고 있는 동안 래치가 걸려도
    /// 교착하지 않고, 그 스레드가 guard 를 놓는 순간 DRBG 가 파기된다.
    #[test]
    fn latch_while_another_thread_holds_the_drbg_does_not_deadlock_and_wipes_on_release() {
        use std::sync::mpsc;
        use std::time::Duration;

        let engine = Arc::new(ready_engine());
        let (held_tx, held_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let holder_engine = Arc::clone(&engine);
        let holder = std::thread::spawn(move || {
            let guard = holder_engine.lock_drbg().unwrap();
            held_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            // 래치는 쥐고 있는 guard 를 기다리지 않는다 → 이 시점의 상태는 아직 살아 있다.
            let live_while_held = !guard.is_faulted();
            drop(guard);
            live_while_held
        });
        held_rx.recv_timeout(Duration::from_secs(20)).expect("holder 가 DRBG 를 잡아야");

        let (done_tx, done_rx) = mpsc::channel::<()>();
        let latch_engine = Arc::clone(&engine);
        std::thread::spawn(move || {
            latch_engine.enter_error_critical();
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("DRBG guard 보유 중 래치가 교착 (DRBG 뮤텍스를 기다림)");
        assert_eq!(stored_state(&engine), ModuleState::ErrorCritical);

        release_tx.send(()).unwrap();
        assert!(holder.join().unwrap(), "in-flight guard 는 래치 시점에 살아 있었다");
        // guard 를 놓은 스레드가 마지막 해제자 → 그 자리에서 파기.
        assert_drbg_destroyed(&engine, "holder 해제 직후");

        // 이후 어떤 서비스도 거부되고, DRBG 는 파기된 채로 남는다.
        let key = SecretKey { key_material: Box::new([0x42; 32]) };
        assert!(engine.encrypt_aes_gcm(&key, b"pt").is_err());
        assert!(engine.ecdh_p256_keygen().is_err());
        assert_drbg_destroyed(&engine, "래치 후 서비스 호출");
    }

    /// 같은 스레드가 DRBG guard 를 쥔 채 래치해도 self-deadlock 하지 않는다 (std Mutex 는
    /// 재진입 불가). guard 를 놓을 때 파기된다.
    #[test]
    fn latch_on_the_thread_that_holds_the_drbg_guard_does_not_self_deadlock() {
        use std::sync::mpsc;
        use std::time::Duration;

        let engine = Arc::new(ready_engine());
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let worker_engine = Arc::clone(&engine);
        std::thread::spawn(move || {
            let guard = worker_engine.lock_drbg().unwrap();
            worker_engine.enter_error_critical();
            drop(guard);
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("guard 보유 스레드의 래치가 self-deadlock");
        assert_eq!(stored_state(&engine), ModuleState::ErrorCritical);
        assert_drbg_destroyed(&engine, "같은 스레드 guard 해제 후");
    }

    /// 래치 표식이 선 뒤 (다른 스레드의 소거가 아직 못 들어온 틈) `lock_drbg` 로 들어온
    /// 호출은 살아 있는 DRBG 에서 출력을 얻지 못한다 — 락을 잡은 자리에서 파기한다.
    #[test]
    fn lock_drbg_after_latch_never_hands_out_a_live_drbg() {
        let e = ready_engine();
        assert_drbg_live(&e);
        // 래치의 앞 절반만 재현: 표식은 섰지만 소거는 아직.
        e.drbg_wipe_pending.store(true, Ordering::SeqCst);

        let guard = e.lock_drbg().expect("오류 코드는 그대로 — 파기된 guard 를 돌려준다");
        assert!(guard.is_faulted());
        drop(guard);
        let mut buf = [0xEEu8; 12];
        assert_eq!(e.gen_random_for_test(&mut buf), Err("DRBG_NOT_INSTANTIATED"));
        assert_eq!(buf, [0xEEu8; 12]);
        assert_drbg_destroyed(&e, "표식 후 lock_drbg");
    }

    /// 정상 동작 중에는 guard 해제가 DRBG 를 건드리지 않는다 (오탐 소거 방지).
    #[test]
    fn releasing_the_drbg_guard_without_a_latch_keeps_the_drbg_alive() {
        let e = ready_engine();
        for _ in 0..3 {
            let mut buf = [0u8; 16];
            e.gen_random_for_test(&mut buf).unwrap();
        }
        assert_drbg_live(&e);
        assert!(!e.drbg_wipe_pending.load(Ordering::SeqCst));
    }

    // ---------- 유한상태모형: 상태 집합과 전이 고정 (ISO/IEC 19790 §7.11) ----------

    /// 운영 코드에서 `enum ModuleState` 의 variant 이름을 뽑는다.
    fn declared_module_states(production: &str) -> Vec<String> {
        let start = production.find("pub enum ModuleState {").expect("ModuleState 정의");
        let body = &production[start..];
        let body = &body[body.find('{').unwrap() + 1..body.find("\n}").expect("enum 끝")];
        body.lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with("//"))
            .map(|l| l.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect::<String>())
            .filter(|n| !n.is_empty())
            .collect()
    }

    /// 가드: 문서화되는 상태는 코드가 실제로 들어가는 상태뿐이어야 한다.
    /// 어떤 운영 코드도 대입하지 않는 variant (진입 전이가 없는 상태) 가 생기면 실패.
    #[test]
    fn every_module_state_variant_is_entered_by_production_code() {
        let src = include_str!("lib.rs");
        let production = src.split("\nmod unit_tests {").next().unwrap();
        assert!(production.len() < src.len(), "unit_tests 경계를 찾지 못함");

        let variants = declared_module_states(production);
        assert_eq!(
            variants,
            ["PowerOff", "PowerOnSelfTest", "Idle", "ErrorCritical"],
            "상태 집합이 바뀌면 유한상태모델 명세서도 함께 고칠 것"
        );
        for v in &variants {
            let assigned = production.contains(&format!("*state = ModuleState::{v};"));
            let initial = production.contains(&format!("RwLock::new(ModuleState::{v})"));
            assert!(assigned || initial, "ModuleState::{v}: 운영 코드에 진입 전이가 없다");
        }
    }

    /// 가드: 상태를 쓰는 곳은 `power_on_with_image` 와 `enter_error_critical` 둘뿐이고,
    /// 각 함수가 만드는 전이 대상은 아래 표와 정확히 같아야 한다.
    #[test]
    fn state_is_written_only_by_power_on_and_the_error_latch() {
        let src = include_str!("lib.rs");
        let production = src.split("\nmod unit_tests {").next().unwrap();

        let mut writes: Vec<(String, String)> = Vec::new();
        let needle = ["*state = ", "ModuleState::"].concat();
        for (at, _) in production.match_indices(needle.as_str()) {
            let target: String = production[at + needle.len()..]
                .chars()
                .take_while(|c| c.is_alphanumeric())
                .collect();
            // 둘러싼 메서드 = 직전의 4칸 들여쓰기 `fn`.
            let before = &production[..at];
            let fn_at = before.rfind("\n    fn ").max(before.rfind("\n    pub fn ")).expect("둘러싼 함수");
            let header = &before[fn_at..];
            let name: String = header[header.find("fn ").unwrap() + 3..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !writes.contains(&(name.clone(), target.clone())) {
                writes.push((name, target));
            }
        }
        writes.sort();
        let expected: Vec<(String, String)> = [
            ("enter_error_critical", "ErrorCritical"),
            ("power_on_with_image", "ErrorCritical"),
            ("power_on_with_image", "Idle"),
            ("power_on_with_image", "PowerOnSelfTest"),
        ]
        .iter()
        .map(|(f, t)| (f.to_string(), t.to_string()))
        .collect();
        assert_eq!(writes, expected, "상태 전이를 만드는 (함수, 대상) 표");

        // Idle / PowerOnSelfTest 진입은 각각 한 곳, 초기 상태는 생성자 한 곳.
        for (pat, n) in [
            ("*state = ModuleState::Idle;", 1),
            ("*state = ModuleState::PowerOnSelfTest;", 1),
            ("RwLock::new(ModuleState::", 1),
            ("RwLock::new(ModuleState::PowerOff)", 1),
        ] {
            assert_eq!(production.matches(pat).count(), n, "{pat}");
        }
        // 상태 write 락을 잡는 곳도 그 두 함수뿐.
        let write_lock = ["self.current_state", ".write()"].concat();
        assert_eq!(production.matches(write_lock.as_str()).count(), 2);
    }

    /// 서비스 한 건으로 "이 상태에서 서비스가 제공되는가" 를 본다.
    fn service_available(e: &CryptoEngine) -> bool {
        e.aes_ecb_encrypt(&[0u8; 16], &[0u8; 16]).is_ok()
    }

    /// 서비스 제공 상태는 Idle 하나뿐이다 (게이트를 상태 값마다 직접 확인).
    #[test]
    fn idle_is_the_only_state_that_provides_services() {
        for state in [
            ModuleState::PowerOff,
            ModuleState::PowerOnSelfTest,
            ModuleState::Idle,
            ModuleState::ErrorCritical,
        ] {
            // 빠짐없는 match — variant 가 늘면 여기서 컴파일이 깨진다.
            let serves = match state {
                ModuleState::Idle => true,
                ModuleState::PowerOff | ModuleState::PowerOnSelfTest | ModuleState::ErrorCritical => false,
            };
            let e = CryptoEngine::new();
            *e.current_state.write().unwrap() = state;
            assert_eq!(e.check_service_state().is_ok(), serves, "{state:?}");
            assert_eq!(service_available(&e), serves, "{state:?}");
            assert_eq!(e.state(), Ok(state), "게이트 거부/통과는 상태를 바꾸지 않는다");
        }
    }

    /// 코드가 구현하는 전이 전체를 엔진을 직접 몰아 확인한다:
    /// PowerOff → (PowerOnSelfTest) → Idle, 모든 상태 → ErrorCritical, ErrorCritical 은 흡수 상태.
    #[test]
    fn fsm_transitions_follow_the_documented_model() {
        let key = SecretKey { key_material: Box::new([0x24; 32]) };

        // PowerOff → Idle. PowerOnSelfTest 는 power_on 이 write 락을 쥔 동안만 존재한다.
        let e = CryptoEngine::new();
        assert_eq!(e.state(), Ok(ModuleState::PowerOff));
        assert!(!service_available(&e));
        assert_eq!(e.state(), Ok(ModuleState::PowerOff), "거부된 서비스는 전이를 만들지 않는다");
        assert_eq!(e.power_on(), Ok(()));
        assert_eq!(e.state(), Ok(ModuleState::Idle));
        assert!(service_available(&e));

        // Idle → Idle: power_on 재호출 거부, 서비스 성공·호출자 오류 모두 상태 불변.
        assert!(e.power_on().is_err());
        assert_eq!(e.decrypt_aes_gcm(&key, &[0u8; 28]), Err("AES_GCM_DECRYPT_FAIL"));
        assert_eq!(e.state(), Ok(ModuleState::Idle));

        // Idle → ErrorCritical (DRBG 결함). 이후 흡수: power_on·서비스·재래치 모두 상태 불변.
        prime_crngt_fault(&e);
        assert_eq!(e.encrypt_aes_gcm(&key, b"pt").err(), Some("CRITICAL_RNG_FAILURE_CRNGT"));
        for _ in 0..2 {
            assert_eq!(e.state(), Ok(ModuleState::ErrorCritical));
            assert!(e.power_on().is_err(), "ErrorCritical 에서 power_on 거부");
            assert!(!service_available(&e));
            e.enter_error_critical();
        }
        assert_eq!(stored_state(&e), ModuleState::ErrorCritical);
        assert_drbg_destroyed(&e, "ErrorCritical 진입");

        // PowerOff → PowerOnSelfTest → ErrorCritical (전원 인가 자가시험 실패).
        let e = CryptoEngine::new();
        assert_eq!(
            e.power_on_with_image(Some(std::path::Path::new("./libcrypto_module.so"))),
            Err("INTEGRITY_MODULE_PATH_RELATIVE")
        );
        assert_eq!(e.state(), Ok(ModuleState::ErrorCritical));
        assert!(e.power_on().is_err(), "실패한 power_on 뒤 재시도 불가");
        assert_eq!(e.state(), Ok(ModuleState::ErrorCritical));
        assert!(!service_available(&e));

        // PowerOff → ErrorCritical (상태 락 poisoning — power_on).
        let e = Arc::new(CryptoEngine::new());
        poison_state_lock(&e);
        assert_eq!(e.power_on(), Err("STATE_LOCK_POISONED"));
        assert_eq!(stored_state(&e), ModuleState::ErrorCritical);
        assert!(e.power_on().is_err());
        assert_eq!(stored_state(&e), ModuleState::ErrorCritical);

        // PowerOff → ErrorCritical (상태 락 poisoning — 서비스 게이트).
        let e = Arc::new(CryptoEngine::new());
        poison_state_lock(&e);
        assert_eq!(e.aes_ecb_encrypt(&[0u8; 16], &[0u8; 16]).err(), Some("STATE_LOCK_POISONED"));
        assert_eq!(stored_state(&e), ModuleState::ErrorCritical);

        // Idle → ErrorCritical (상태 락 poisoning — 서비스 게이트 / 상태 조회).
        let e = Arc::new(ready_engine());
        poison_state_lock(&e);
        assert_eq!(e.aes_ecb_encrypt(&[0u8; 16], &[0u8; 16]).err(), Some("STATE_LOCK_POISONED"));
        assert_eq!(stored_state(&e), ModuleState::ErrorCritical);
        let e = Arc::new(ready_engine());
        poison_state_lock(&e);
        assert_eq!(e.state(), Ok(ModuleState::ErrorCritical));
        assert!(e.power_on().is_err());
        assert_eq!(stored_state(&e), ModuleState::ErrorCritical);

        // Idle → ErrorCritical (DRBG 락 poisoning).
        let e = Arc::new(ready_engine());
        poison_drbg_lock(&e);
        assert_eq!(e.encrypt_aes_gcm(&key, b"pt"), Err("DRBG_LOCK_POISONED"));
        assert_eq!(stored_state(&e), ModuleState::ErrorCritical);
        assert!(e.power_on().is_err());
        assert_eq!(stored_state(&e), ModuleState::ErrorCritical);
    }

    // =========================================================================
    // 키 래핑 (wrap_private_key / unwrap_private_key) — 블롭 형식·AAD 고정, 평문 비노출,
    // 인증 통과 후 검사의 분류 (블롭 문제 = 래치 없음 / 계산 결함 = 래치).
    // 외부 관점 왕복·변조 시험은 `tests/public_api.rs`.
    // =========================================================================

    const WRAP_TEST_KEK: [u8; 32] = [0x6b; 32];

    /// 문서화된 AAD 를 시험이 **따로** 조립한다 (구현의 헬퍼를 쓰지 않는다).
    fn documented_wrap_aad(type_id: u8, binding: &[u8]) -> Vec<u8> {
        let mut aad = b"kcmvp-key-wrap-v1".to_vec();
        aad.push(0x01);
        aad.push(type_id);
        aad.extend_from_slice(binding);
        aad
    }

    /// 문서화된 블롭 형식대로 코어 AES-256-GCM 으로 직접 연다 (엔진의 unwrap 을 거치지 않는다).
    fn open_blob_with_core_gcm(blob: &[u8], type_id: u8, binding: &[u8]) -> Vec<u8> {
        assert_eq!(&blob[..2], &[0x01, type_id], "version ∥ key-type");
        let nonce = &blob[2..14];
        let (ct, tag) = blob[14..].split_at(blob.len() - 14 - 16);
        let tag: [u8; 16] = tag.try_into().unwrap();
        crate::core::aes::AesKey256::new(&WRAP_TEST_KEK)
            .gcm_decrypt(ct, &documented_wrap_aad(type_id, binding), nonce, &tag)
            .expect("문서화된 형식·AAD 로 열려야 한다")
    }

    /// 모듈 밖에서 (KEK 를 아는 쪽이) 만든 블롭 — 문서화된 형식 그대로.
    fn forge_blob(type_id: u8, binding: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let nonce = [0xA5u8; 12];
        let (ct, tag) = crate::core::aes::AesKey256::new(&WRAP_TEST_KEK)
            .gcm_encrypt(plaintext, &documented_wrap_aad(type_id, binding), &nonce)
            .unwrap();
        let mut blob = vec![0x01, type_id];
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ct);
        blob.extend_from_slice(&tag);
        blob
    }

    /// 블롭 어디에도 평문 비밀의 8 byte 조각이 그대로 나타나지 않는다.
    fn assert_no_plaintext_window(blob: &[u8], secret: &[u8], what: &str) {
        for w in secret.windows(8) {
            assert!(!blob.windows(8).any(|b| b == w), "{what}: 블롭에 평문 비밀 조각이 있다");
        }
    }

    fn dh_documented_binding(y: &DhPublicKey) -> Vec<u8> {
        let mut b = vec![0x08, 0x00, 0x00, 0xE0]; // [2048]_16 ∥ [224]_16
        b.extend_from_slice(&post_const_hex("P2048_Q224_P_HEX"));
        b.extend_from_slice(&post_const_hex("P2048_Q224_Q_HEX"));
        b.extend_from_slice(&post_const_hex("P2048_Q224_G_HEX"));
        b.extend_from_slice(y.as_be_bytes());
        b
    }

    #[test]
    fn wrapped_blob_has_the_documented_layout_and_never_carries_the_plaintext_key() {
        let e = ready_engine();
        let kek = SecretKey { key_material: Box::new(WRAP_TEST_KEK) };

        // ECDH P-256 — 평문 = d (32), 결합 = Q.x ∥ Q.y.
        let (sk, pk) = e.ecdh_p256_keygen().unwrap();
        let blob = e.wrap_private_key(&kek, &sk, &(), &pk).unwrap();
        assert_eq!(blob.len(), 2 + 12 + 32 + 16);
        let binding = [pk.x_be(), pk.y_be()].concat();
        assert_eq!(open_blob_with_core_gcm(&blob, 0x01, &binding), sk.as_be_bytes());
        assert_no_plaintext_window(&blob, sk.as_be_bytes(), "P-256");

        // ECDH P-224 — 평문 = d (28).
        let (sk, pk) = e.ecdh_p224_keygen().unwrap();
        let blob = e.wrap_private_key(&kek, &sk, &(), &pk).unwrap();
        assert_eq!(blob.len(), 2 + 12 + 28 + 16);
        let binding = [pk.x_be(), pk.y_be()].concat();
        assert_eq!(open_blob_with_core_gcm(&blob, 0x02, &binding), sk.as_be_bytes());
        assert_no_plaintext_window(&blob, sk.as_be_bytes(), "P-224");

        // FFDH — 평문 = x (q 길이), 결합 = [p_bits]16 ∥ [q_bits]16 ∥ p ∥ q ∥ g ∥ y.
        let group = post_dh_group(&e).unwrap();
        let (sk, pk) = e.dh_keygen(&group).unwrap();
        let blob = e.wrap_private_key(&kek, &sk, &group, &pk).unwrap();
        assert_eq!(blob.len(), 2 + 12 + 28 + 16);
        assert_eq!(open_blob_with_core_gcm(&blob, 0x03, &dh_documented_binding(&pk)), sk.test_only_x_be());
        assert_no_plaintext_window(&blob, sk.test_only_x_be(), "FFDH");

        // 하이브리드 — 평문 = ECDH d (32) ∥ ML-KEM seed (64), 결합 = HybridPublicKey wire format.
        let (kp, public) = e.hybrid_kex_responder_keygen().unwrap();
        let blob = e.wrap_private_key(&kek, &kp, &(), &public).unwrap();
        assert_eq!(blob.len(), 2 + 12 + 96 + 16);
        let plain = open_blob_with_core_gcm(&blob, 0x04, &public.to_bytes());
        assert_eq!(&plain[..32], kp.ecdh_sk.as_be_bytes());
        // seed 는 그 키쌍의 ML-KEM 키를 그대로 다시 만든다 (공개 ek 로 확인).
        let seed: [u8; 64] = plain[32..].try_into().unwrap();
        let (_dk, ek) = crate::core::ml_kem::ml_kem768_keygen_from_seed(&seed).unwrap();
        assert_eq!(crate::core::ml_kem::ek_to_bytes(&ek)[..], public.to_bytes()[64..]);
        assert_no_plaintext_window(&blob, &plain, "하이브리드");

        // 같은 KEK 의 일반 AES-GCM 복호 서비스로는 블롭이 열리지 않는다 (AAD 도메인 분리).
        assert_eq!(e.decrypt_aes_gcm(&kek, &blob[2..]), Err("AES_GCM_DECRYPT_FAIL"));
        assert_eq!(e.decrypt_aes_gcm(&kek, &blob), Err("AES_GCM_DECRYPT_FAIL"));
    }

    /// 인증은 통과하지만 내용이 유효한 키가 아닌 블롭 (KEK 를 아는 쪽이 밖에서 만든 것) —
    /// 고정 코드로 거부하고 **래치하지 않는다**. 결정적으로 재현되는 입력 오류이기 때문.
    #[test]
    fn authentic_blob_with_an_invalid_or_mismatched_key_is_rejected_without_latching() {
        let e = ready_engine();
        let kek = SecretKey { key_material: Box::new(WRAP_TEST_KEK) };
        const P256_N: [u8; 32] = [
            0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
        ];

        // ECDH P-256: d = 0, d = n → 범위 밖. 유효한 다른 d → 공개키 불일치.
        let (_sk, pk) = e.ecdh_p256_keygen().unwrap();
        let binding = [pk.x_be(), pk.y_be()].concat();
        for bad in [[0u8; 32], P256_N] {
            let blob = forge_blob(0x01, &binding, &bad);
            assert_eq!(
                e.unwrap_private_key::<EcdhP256PrivateKey>(&kek, &blob, &(), &pk).err(),
                Some("KEY_WRAP_INVALID_KEY")
            );
        }
        let (other_sk, _other_pk) = e.ecdh_p256_keygen().unwrap();
        let blob = forge_blob(0x01, &binding, other_sk.as_be_bytes());
        assert_eq!(
            e.unwrap_private_key::<EcdhP256PrivateKey>(&kek, &blob, &(), &pk).err(),
            Some("KEY_WRAP_PUBLIC_KEY_MISMATCH")
        );

        // ECDH P-224: d = 0.
        let (_sk, pk224) = e.ecdh_p224_keygen().unwrap();
        let blob = forge_blob(0x02, &[pk224.x_be(), pk224.y_be()].concat(), &[0u8; 28]);
        assert_eq!(
            e.unwrap_private_key::<EcdhP224PrivateKey>(&kek, &blob, &(), &pk224).err(),
            Some("KEY_WRAP_INVALID_KEY")
        );

        // FFDH: x = 0, x = q → 범위 밖. 유효한 다른 x → 공개키 불일치.
        let group = post_dh_group(&e).unwrap();
        let (_sk, y) = e.dh_keygen(&group).unwrap();
        let q = post_const_hex("P2048_Q224_Q_HEX");
        for bad in [vec![0u8; 28], q.clone()] {
            let blob = forge_blob(0x03, &dh_documented_binding(&y), &bad);
            assert_eq!(
                e.unwrap_private_key::<DhPrivateKey>(&kek, &blob, &group, &y).err(),
                Some("KEY_WRAP_INVALID_KEY")
            );
        }
        let (other_x, _) = e.dh_keygen(&group).unwrap();
        let blob = forge_blob(0x03, &dh_documented_binding(&y), other_x.test_only_x_be());
        assert_eq!(
            e.unwrap_private_key::<DhPrivateKey>(&kek, &blob, &group, &y).err(),
            Some("KEY_WRAP_PUBLIC_KEY_MISMATCH")
        );

        // 하이브리드: ECDH d = 0 → 범위 밖. 다른 키쌍의 평문 → 공개키 불일치.
        let (_kp, public) = e.hybrid_kex_responder_keygen().unwrap();
        let blob = forge_blob(0x04, &public.to_bytes(), &[0u8; 96]);
        assert_eq!(
            e.unwrap_private_key::<HybridResponderKeyPair>(&kek, &blob, &(), &public).err(),
            Some("KEY_WRAP_INVALID_KEY")
        );
        let (other_kp, other_public) = e.hybrid_kex_responder_keygen().unwrap();
        let other_blob = e.wrap_private_key(&kek, &other_kp, &(), &other_public).unwrap();
        let other_plain = open_blob_with_core_gcm(&other_blob, 0x04, &other_public.to_bytes());
        let blob = forge_blob(0x04, &public.to_bytes(), &other_plain);
        assert_eq!(
            e.unwrap_private_key::<HybridResponderKeyPair>(&kek, &blob, &(), &public).err(),
            Some("KEY_WRAP_PUBLIC_KEY_MISMATCH")
        );

        // FFDH wrap: 그 그룹의 [1, q-1] 밖인 키 (다른 그룹의 키) 는 저장 시점에 거부.
        let x_eq_q = DhPrivateKey::from_be_bytes(&q, 224).unwrap();
        let (dh_sk, dh_pk) = e.dh_keygen(&group).unwrap();
        assert_eq!(
            e.wrap_private_key(&kek, &x_eq_q, &group, &dh_pk).err(),
            Some("KEY_WRAP_KEY_NOT_IN_GROUP")
        );
        // 같은 (p, q) 에 생성원만 다른 그룹 — x < q 는 통과하지만 y' = g'^x ≠ y. 예전에는
        // 여기서 블롭이 나왔고 실제 그룹으로는 열 수 없었다. 이제 저장 시점에 거부한다.
        let other_group = e
            .dh_params_from_components(
                &post_const_hex("P2048_Q224_P_HEX"),
                &post_const_hex("P2048_Q224_Q_HEX"),
                dh_pk.as_be_bytes(),
            )
            .unwrap();
        let counter = |e: &CryptoEngine| e.drbg.lock().unwrap().peek_reseed_counter_for_test();
        let before = counter(&e);
        assert_eq!(
            e.wrap_private_key(&kek, &dh_sk, &other_group, &dh_pk).err(),
            Some("KEY_WRAP_PUBLIC_KEY_MISMATCH")
        );
        assert_eq!(counter(&e), before, "거부된 wrap 은 DRBG 출력을 소비하지 않는다");
        e.wrap_private_key(&kek, &dh_sk, &group, &dh_pk).expect("올바른 그룹·공개키");

        assert_eq!(e.state(), Ok(ModuleState::Idle), "블롭·호출자 입력 오류는 래치하지 않는다");
    }

    /// 보관된 공개값과 비밀키에서 다시 도출한 공개값이 다르면 (계산 결함의 모형) wrap 은
    /// 블롭을 내지 않고 모듈을 잠근다 — 잘못된 공개값에 묶인 블롭은 복원할 수 없다.
    #[test]
    fn wrap_latches_when_the_rederived_public_key_disagrees() {
        let e = ready_engine();
        let kek = SecretKey { key_material: Box::new(WRAP_TEST_KEK) };
        let (mut kp, public) = e.hybrid_kex_responder_keygen().unwrap();
        let (_other_sk, other_pk) = e.ecdh_p256_keygen().unwrap();
        kp.ecdh_pk = other_pk; // d·G 와 어긋난 Q_B (결함 주입)
        // 호출자의 공개키는 올바르다 — 결함 검사 (PCT) 가 입력 대조 (MISMATCH) 와 별개임을 확인.
        assert_eq!(e.wrap_private_key(&kek, &kp, &(), &public).err(), Some("KEY_WRAP_PCT_FAIL"));
        assert_eq!(e.state(), Ok(ModuleState::ErrorCritical));
        assert_drbg_destroyed(&e, "wrap PCT 실패");
    }

    /// 래치 분류 고정: `KEY_WRAP_PCT_FAIL` 만 ErrorCritical 로 가고, unwrap 은 DRBG 를 쓰지 않는다.
    #[test]
    fn key_wrap_latches_only_on_pct_failure_and_unwrap_never_touches_the_drbg() {
        let src = include_str!("lib.rs").split("\nmod unit_tests {").next().unwrap();
        let at = |name: &str| src.find(name).unwrap_or_else(|| panic!("{name} 없음"));
        let wrap = &src[at("pub fn wrap_private_key<")..at("pub fn unwrap_private_key<")];
        let unwrap = &src[at("pub fn unwrap_private_key<")..at("fn key_wrap_aad(")];
        let seal = &src[at("fn seal_wrapped_key(")..at("fn open_wrapped_key(")];
        let open = &src[at("fn open_wrapped_key(")..];
        for (name, body) in [("wrap", wrap), ("unwrap", unwrap)] {
            assert_eq!(body.matches("enter_error_critical()").count(), 1, "{name}: 래치는 한 곳");
            assert!(body.contains("if e == KEY_WRAP_PCT_FAIL {"), "{name}: PCT 실패에만 래치");
            // 본문 (`*_inner`) 의 첫 문장이 게이트.
            assert!(
                body.contains("&'static str> {\n            engine.check_service_state()?;\n"),
                "{name}: 게이트가 먼저"
            );
        }
        assert_eq!(seal.matches("lock_drbg()").count(), 1);
        assert_eq!(seal.matches("enter_error_critical()").count(), 1, "DRBG 결함 → 래치");
        assert!(!unwrap.contains("lock_drbg") && !open.contains("lock_drbg"), "unwrap 은 DRBG 미사용");
        assert!(!open.contains("enter_error_critical"), "형식·인증 실패는 래치 없음");
    }

    // A caller can zeroize a private key object (public `Zeroize` impl) and still pass it
    // to the engine. Deriving its public key must fail cleanly: no panic, no off-curve
    // (0, 0) public key, and no ErrorCritical latch (caller error, not a module fault).
    #[test]
    fn wrap_private_key_rejects_a_zeroized_ecdh_key_without_panicking() {
        let e = ready_engine();
        let kek = SecretKey { key_material: Box::new(WRAP_TEST_KEK) };

        let (mut sk, pk) = e.ecdh_p224_keygen().unwrap();
        sk.zeroize();
        assert_eq!(e.wrap_private_key(&kek, &sk, &(), &pk), Err("ECDH_P224_PRIV_OUT_OF_RANGE"));
        assert_eq!(e.state().unwrap(), ModuleState::Idle);

        let (mut sk, pk) = e.ecdh_p256_keygen().unwrap();
        sk.zeroize();
        assert_eq!(e.wrap_private_key(&kek, &sk, &(), &pk), Err("ECDH_PRIV_ZERO"));
        assert_eq!(e.state().unwrap(), ModuleState::Idle);
    }

    // The AES-256 key / KEK lives on the heap: moving a `SecretKey` (out of the import
    // `Result`, into a Box / Arc / struct) moves a pointer, not the 32 key bytes, so no
    // unwiped copy is left in the old stack slot. An inline `[u8; 32]` field fails both checks.
    #[test]
    fn secret_key_material_is_heap_held_and_does_not_move_with_the_object() {
        assert_eq!(std::mem::size_of::<SecretKey>(), std::mem::size_of::<usize>());

        let e = ready_engine();
        let key = e.aes256_import_key(&[0x5A; 32]).unwrap();
        let before = key.key_material.as_ptr() as usize;
        let moved = Box::new(key);
        assert_eq!(moved.key_material.as_ptr() as usize, before);
        assert_eq!(moved.key_material[..], [0x5A; 32]);
    }
}
