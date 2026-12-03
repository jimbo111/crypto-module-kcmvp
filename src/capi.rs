//! C ABI (`--features capi`) — 공유 모듈(`libcrypto_module.so`)의 유일한 export 표면.
//!
//! 계약 전문은 `include/crypto_module.h` (영문). 이 파일은 그 헤더와 1:1 이어야 하며
//! `scripts/check_capi.sh` 가 export 심볼 ↔ 헤더 선언을 대조한다. 모든 함수는 기존
//! `CryptoEngine` 메서드 하나에 대응한다 — 여기서 암호 기능을 새로 만들지 않는다.
//!
//! # 안전 규칙 (이 파일이 crate 에서 `unsafe` 를 쓰는 유일한 새 장소)
//!
//! 1. **핸들은 포인터가 아니라 토큰이다.** 객체는 전역 레지스트리(`REGISTRY`)가 `Arc` 로
//!    소유하고, C 에는 단조 증가 번호를 포인터 타입에 담아 준다. 핸들을 역참조하는 코드는
//!    없다 → 해제된·위조된·다른 종류의 핸들, 이중 해제는 UB 가 아니라
//!    `CM_ERR_INVALID_HANDLE` 이다. 호출은 `Arc` 사본을 쥐고 일하므로 다른 스레드의
//!    해제와 경합해도 객체는 호출이 끝날 때까지 살아 있다.
//! 2. **원시 포인터 접근은 `Call` 의 등록 함수 네 개와 `wipe_outputs` 에만 있다.**
//!    등록 시 NULL(길이 0 일 때만 허용) · 길이 ≤ `isize::MAX` · 주소 범위 overflow ·
//!    영역 겹침(쓰기 영역이 다른 어떤 영역과도 겹치면 거부)을 확인한 뒤에야 슬라이스를
//!    만들거나 쓴다. 호출자가 약속하지 않은 (ptr, len) 으로는 슬라이스를 만들지 않는다.
//! 3. **패닉은 FFI 경계를 넘지 않는다.** 모든 `extern "C"` 본문은 `catch_unwind` 안에서
//!    돈다. 패닉 시 출력 소거 + 엔진 `ErrorCritical` 래치 + `CM_ERR_PANIC`.
//! 4. **오류 시 출력 소거.** 등록된 출력 버퍼 전체(용량)·out_len·출력 핸들·출력 정수를 0 으로.
//! 5. **비밀 중간값 소거.** 엔진이 돌려준 평문/암호문 `Vec` 는 `Zeroizing` 으로 감싼다.
//!    키 바이트는 호출자 버퍼를 빌려 쓸 뿐 복사하지 않는다. 비밀키·공유 비밀은 핸들로만
//!    존재하고 읽는 함수가 없다 (CSP 는 경계를 넘지 않는다 — Rust API 와 같은 규칙).
//! 6. **락.** 레지스트리 뮤텍스는 조회/삽입/삭제 동안만 쥐고, 엔진 호출·객체 drop 은 그 밖에서
//!    한다 (엔진의 `current_state`/`drbg` 락과 겹치지 않는다). poisoned 면 `into_inner`.
#![deny(unsafe_op_in_unsafe_fn)]

use core::ffi::{c_char, c_void};
use core::ptr::without_provenance_mut;
use std::cell::{OnceCell, RefCell};
use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, MutexGuard};

use zeroize::Zeroizing;

use crate::core::hybrid_kex::{HYBRID_PUBLIC_KEY_BYTES, HYBRID_TRANSPORT_BYTES};
use crate::{
    CryptoEngine, DhParams, DhPrivateKey, DhPublicKey, DhSharedSecret, EcdhP224PrivateKey,
    EcdhP224PublicKey, EcdhP224SharedSecret, EcdhP256PrivateKey, EcdhP256PublicKey,
    EcdhP256SharedSecret, EcdsaP256PublicKey, EcdsaP256Signature, HybridPublicKey,
    HybridResponderKeyPair, HybridTransport, ModuleState, SecretKey, WrappableKey,
    HYBRID_KEX_SESSION_KEY_LEN,
};

// =============================================================================
// 상수 (헤더의 #define 과 같은 값)
// =============================================================================

const CM_ABI_VERSION: u32 = 1;

const CM_OK: i32 = 0;
const CM_ERR_NULL_POINTER: i32 = -1;
const CM_ERR_INVALID_HANDLE: i32 = -2;
const CM_ERR_INVALID_ARGUMENT: i32 = -3;
const CM_ERR_BUFFER_TOO_SMALL: i32 = -4;
const CM_ERR_OVERLAP: i32 = -5;
const CM_ERR_SERVICE: i32 = -6;
const CM_ERR_PANIC: i32 = -7;

/// (상태 코드, `cm_last_error` 에 기록할 문자열).
type Fail = (i32, &'static str);
const NULL: Fail = (CM_ERR_NULL_POINTER, "CM_ERR_NULL_POINTER");
const HANDLE: Fail = (CM_ERR_INVALID_HANDLE, "CM_ERR_INVALID_HANDLE");
const ARG: Fail = (CM_ERR_INVALID_ARGUMENT, "CM_ERR_INVALID_ARGUMENT");
const TOO_SMALL: Fail = (CM_ERR_BUFFER_TOO_SMALL, "CM_ERR_BUFFER_TOO_SMALL");
const OVERLAP: Fail = (CM_ERR_OVERLAP, "CM_ERR_OVERLAP");
const PANIC_CODE: &str = "CM_ERR_PANIC";

/// 모듈(엔진)이 낸 오류 — 코드 문자열은 Rust 호출자가 보는 것 그대로.
fn svc(code: &'static str) -> Fail {
    (CM_ERR_SERVICE, code)
}

const ALG_AES: i32 = 1;
const ALG_ARIA: i32 = 2;
const ALG_SEED: i32 = 3;
const ALG_LEA: i32 = 4;
const ALG_HIGHT: i32 = 5;

const GCM_OVERHEAD: usize = 12 + 16;
const HIGHT_CTR_OVERHEAD: usize = 8;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Ecb,
    CbcPkcs7,
    CbcNopad,
    Ctr,
    Ofb,
    Cfb,
    Cfb1,
}

/// `CM_MODE_*` → 모드.
fn mode_from_code(code: i32) -> Option<Mode> {
    Some(match code {
        1 => Mode::Ecb,
        2 => Mode::CbcPkcs7,
        3 => Mode::CbcNopad,
        4 => Mode::Ctr,
        5 => Mode::Ofb,
        6 => Mode::Cfb,
        7 => Mode::Cfb1,
        _ => return None,
    })
}

/// `CM_ENCRYPT` / `CM_DECRYPT` → 암호화인가.
fn encrypt_from_code(code: i32) -> Option<bool> {
    match code {
        1 => Some(true),
        0 => Some(false),
        _ => None,
    }
}

/// 모듈 상태 → `CM_STATE_*`.
fn state_code(state: ModuleState) -> i32 {
    match state {
        ModuleState::PowerOff => 0,
        ModuleState::PowerOnSelfTest => 1,
        ModuleState::Idle => 2,
        // 3 은 은퇴한 값 (예전 CryptoServiceReady) — 재사용·재번호 금지.
        ModuleState::ErrorCritical => 4,
    }
}

// ---- 불투명 핸들 타입 (크기 0 — 실체가 없다) ----
macro_rules! opaque {
    ($($name:ident),*) => { $( #[repr(C)] pub struct $name { _opaque: [u8; 0] } )* };
}
opaque!(CmEngine, CmAesKey, CmEcdhP256Key, CmEcdhP224Key, CmDhParams, CmDhKey, CmSharedSecret, CmHybridKeyPair);

// =============================================================================
// 객체 레지스트리 — 핸들 토큰 → 객체
// =============================================================================

/// 핸들 뒤의 객체. 종류 검사는 이 enum 의 variant 로 한다 (타입 태그).
enum Obj {
    Engine(CryptoEngine),
    AesKey(SecretKey),
    EcdhP256Key(EcdhP256PrivateKey),
    EcdhP224Key(EcdhP224PrivateKey),
    DhParams(DhParams),
    DhKey(DhPrivateKey),
    Secret(Secret),
    HybridKeyPair(HybridResponderKeyPair),
}

/// 키 합의 결과 Z — 세 방식 공용 핸들 (`derive_key_from_shared_secret` 로만 소비).
enum Secret {
    P256(EcdhP256SharedSecret),
    P224(EcdhP224SharedSecret),
    Dh(DhSharedSecret),
}

struct Registry {
    next: usize,
    live: BTreeMap<usize, Arc<Obj>>,
}

static REGISTRY: Mutex<Registry> = Mutex::new(Registry { next: 1, live: BTreeMap::new() });

/// 토큰 하위 4 bit 표식 — 정렬된 실제 포인터와 같은 값이 될 수 없게 한다 (홀수).
const TOKEN_TAG: usize = 0xB;

/// 레지스트리 락. poisoned 여도 맵은 일관된 상태 (삽입/삭제는 패닉 지점이 없다) → 그대로 쓴다.
fn registry() -> MutexGuard<'static, Registry> {
    match REGISTRY.lock() {
        Ok(guard) => guard,
        Err(poison_err) => poison_err.into_inner(),
    }
}

/// 객체를 등록하고 새 토큰을 돌려준다. 번호는 재사용하지 않는다 (소진 시 오류).
fn register(obj: Arc<Obj>) -> Result<usize, Fail> {
    let mut reg = registry();
    let id = reg.next;
    let token = id.checked_mul(16).ok_or((CM_ERR_SERVICE, "CAPI_HANDLE_SPACE_EXHAUSTED"))? | TOKEN_TAG;
    reg.next = id + 1;
    reg.live.insert(token, obj);
    Ok(token)
}

/// 토큰 → 객체 (`Arc` 사본). 락은 이 함수 안에서만 쥔다.
fn lookup(token: usize) -> Option<Arc<Obj>> {
    registry().live.get(&token).cloned()
}

/// `cm_*_free` 공통. NULL 은 no-op, 종류가 다르거나 없는 토큰은 거부 (해제하지 않는다).
fn release(token: usize, is_kind: fn(&Obj) -> bool) -> i32 {
    catch_unwind(|| {
        if token == 0 {
            return CM_OK;
        }
        let removed = {
            let mut reg = registry();
            match reg.live.get(&token) {
                Some(obj) if is_kind(obj) => reg.live.remove(&token),
                _ => None,
            }
        };
        // 객체 drop (비밀 소거) 은 레지스트리 락 밖에서. 진행 중인 호출이 있으면 그 호출이 끝날 때.
        match removed {
            Some(obj) => {
                drop(obj);
                CM_OK
            }
            None => CM_ERR_INVALID_HANDLE,
        }
    })
    .unwrap_or(CM_ERR_PANIC)
}

// =============================================================================
// 스레드별 · 엔진별 마지막 오류
// =============================================================================

const LAST_ERROR_SLOTS: usize = 16;

thread_local! {
    /// (엔진 토큰, 코드). 토큰은 재사용되지 않으므로 낡은 항목은 무해하다. 가장 오래된 것부터 밀어낸다.
    static LAST_ERROR: RefCell<Vec<(usize, &'static str)>> = const { RefCell::new(Vec::new()) };
}

fn record_error(engine_token: usize, code: &'static str) {
    // 스레드 종료 중(TLS 파괴 후)이면 기록하지 않는다 — 패닉 금지.
    let _ = LAST_ERROR.try_with(|slots| {
        if let Ok(mut slots) = slots.try_borrow_mut() {
            if let Some(slot) = slots.iter_mut().find(|slot| slot.0 == engine_token) {
                slot.1 = code;
            } else {
                if slots.len() >= LAST_ERROR_SLOTS {
                    slots.remove(0);
                }
                slots.push((engine_token, code));
            }
        }
    });
}

fn recorded_error(engine_token: usize) -> &'static str {
    LAST_ERROR
        .try_with(|slots| {
            slots
                .try_borrow()
                .ok()
                .and_then(|slots| slots.iter().find(|slot| slot.0 == engine_token).map(|slot| slot.1))
        })
        .ok()
        .flatten()
        .unwrap_or("")
}

// =============================================================================
// 호출 컨텍스트 — 포인터 검증·영역 겹침 검사·오류 시 소거
// =============================================================================

/// 오류/패닉 시 되돌릴 출력.
enum Cleanup {
    /// 가변 길이 출력 (버퍼, 용량, out_len 자리, BUFFER_TOO_SMALL 때 보고할 크기).
    Bytes { ptr: *mut u8, cap: usize, len: *mut usize, need: Option<usize> },
    /// 호출자가 길이를 정한 출력.
    Exact { ptr: *mut u8, len: usize },
    /// 출력 핸들 자리.
    Handle(*mut *mut c_void),
    /// 출력 정수.
    Int(*mut i32),
}

struct Call {
    engine_handle: usize,
    engine: OnceCell<Arc<Obj>>,
    /// 이 호출이 약속받은 메모리 영역 (주소, 길이, 쓰기 여부).
    regions: RefCell<Vec<(usize, usize, bool)>>,
    cleanup: RefCell<Vec<Cleanup>>,
    /// 패닉 시험용 (단위 시험만 켠다).
    #[cfg(test)]
    panic_after_engine: std::cell::Cell<bool>,
}

/// 가변 길이 출력 하나. `Call::output` 만 만든다 (그때 영역이 검증된다).
struct Out<'c> {
    call: &'c Call,
    index: usize,
    ptr: *mut u8,
    cap: usize,
    len: *mut usize,
}

/// 출력 핸들 자리. `Call::out_handle` 만 만든다.
struct HandleOut(*mut *mut c_void);

/// 출력 정수 자리. `Call::out_int` 만 만든다.
struct IntOut(*mut i32);

impl Call {
    fn new(engine_handle: usize) -> Self {
        Self {
            engine_handle,
            engine: OnceCell::new(),
            regions: RefCell::new(Vec::new()),
            cleanup: RefCell::new(Vec::new()),
            #[cfg(test)]
            panic_after_engine: std::cell::Cell::new(false),
        }
    }

    /// 영역 등록: 길이 상한·주소 overflow·겹침 검사. 길이 0 은 영역이 아니다.
    /// 쓰기 영역은 다른 어떤 영역과도, 읽기 영역은 쓰기 영역과 겹치면 안 된다.
    fn claim(&self, addr: usize, len: usize, writable: bool) -> Result<(), Fail> {
        if len == 0 {
            return Ok(());
        }
        if len > isize::MAX as usize {
            return Err(ARG);
        }
        let end = addr.checked_add(len).ok_or(ARG)?;
        let mut regions = self.regions.borrow_mut();
        for &(other, other_len, other_writable) in regions.iter() {
            if (writable || other_writable) && addr < other + other_len && other < end {
                return Err(OVERLAP);
            }
        }
        regions.push((addr, len, writable));
        Ok(())
    }

    /// 입력 (ptr, len) → 슬라이스. NULL 은 len == 0 일 때만 (빈 입력).
    ///
    /// # Safety
    /// `len > 0` 이면 `ptr` 은 이 호출 동안 유효하고 다른 스레드가 쓰지 않는 `len` byte 를 가리켜야 한다.
    unsafe fn input(&self, ptr: *const u8, len: usize) -> Result<&[u8], Fail> {
        if len == 0 {
            return Ok(&[]); // ptr 은 보지 않는다 (NULL·dangling 허용)
        }
        if ptr.is_null() {
            return Err(NULL);
        }
        self.claim(ptr.addr(), len, false)?;
        // SAFETY: non-null, len ≤ isize::MAX, 범위 overflow 없음 (claim), 호출자가 len byte 의
        // 유효성을 약속. 이 호출이 쓰는 어떤 영역과도 겹치지 않으므로 (claim) 수명 동안 불변.
        // u8 은 정렬 요구가 없다.
        Ok(unsafe { core::slice::from_raw_parts(ptr, len) })
    }

    /// 가변 길이 출력 (버퍼, 용량, out_len). 버퍼 NULL 은 용량 0 일 때만 (크기 질의).
    ///
    /// # Safety
    /// `len` 은 쓸 수 있는 `size_t` 하나, `cap > 0` 이면 `ptr` 은 쓸 수 있는 `cap` byte 를 가리켜야 한다.
    unsafe fn output(&self, ptr: *mut u8, cap: usize, len: *mut usize) -> Result<Out<'_>, Fail> {
        if len.is_null() {
            return Err(NULL);
        }
        self.claim(len.addr(), size_of::<usize>(), true)?;
        // SAFETY: non-null, 호출자가 size_t 하나의 쓰기를 약속, 다른 영역과 겹치지 않음 (claim).
        // 정렬은 가정하지 않는다 (write_unaligned).
        unsafe { len.write_unaligned(0) };
        if ptr.is_null() && cap != 0 {
            return Err(NULL);
        }
        self.claim(ptr.addr(), cap, true)?;
        let mut cleanup = self.cleanup.borrow_mut();
        cleanup.push(Cleanup::Bytes { ptr, cap, len, need: None });
        Ok(Out { call: self, index: cleanup.len() - 1, ptr, cap, len })
    }

    /// 호출자가 길이를 정한 출력 (KDF) → 그 길이의 가변 슬라이스.
    ///
    /// # Safety
    /// `len > 0` 이면 `ptr` 은 쓸 수 있는 `len` byte 를 가리켜야 한다.
    unsafe fn out_exact(&self, ptr: *mut u8, len: usize) -> Result<&mut [u8], Fail> {
        if len == 0 {
            return Ok(&mut []);
        }
        if ptr.is_null() {
            return Err(NULL);
        }
        self.claim(ptr.addr(), len, true)?;
        self.cleanup.borrow_mut().push(Cleanup::Exact { ptr, len });
        // SAFETY: non-null, len ≤ isize::MAX, overflow 없음, 호출자가 len byte 쓰기를 약속,
        // 다른 모든 영역과 겹치지 않음 (claim) → 이 호출에서 유일한 접근 경로. 같은 영역으로
        // 슬라이스를 두 번 만들 수 없다 (두 번째 claim 이 OVERLAP).
        Ok(unsafe { core::slice::from_raw_parts_mut(ptr, len) })
    }

    /// 출력 핸들 자리. 등록 즉시 NULL 을 써 둔다.
    ///
    /// # Safety
    /// `slot` 은 쓸 수 있는 포인터 하나를 가리켜야 한다.
    unsafe fn out_handle<T>(&self, slot: *mut *mut T) -> Result<HandleOut, Fail> {
        if slot.is_null() {
            return Err(NULL);
        }
        self.claim(slot.addr(), size_of::<*mut c_void>(), true)?;
        let slot = slot.cast::<*mut c_void>();
        // SAFETY: non-null, 호출자가 포인터 하나의 쓰기를 약속, 겹침 없음 (claim). 정렬 가정 없음.
        unsafe { slot.write_unaligned(core::ptr::null_mut()) };
        self.cleanup.borrow_mut().push(Cleanup::Handle(slot));
        Ok(HandleOut(slot))
    }

    /// 출력 정수 자리. 등록 즉시 0 을 써 둔다.
    ///
    /// # Safety
    /// `slot` 은 쓸 수 있는 `int32_t` 하나를 가리켜야 한다.
    unsafe fn out_int(&self, slot: *mut i32) -> Result<IntOut, Fail> {
        if slot.is_null() {
            return Err(NULL);
        }
        self.claim(slot.addr(), size_of::<i32>(), true)?;
        // SAFETY: non-null, 호출자가 int32_t 하나의 쓰기를 약속, 겹침 없음 (claim). 정렬 가정 없음.
        unsafe { slot.write_unaligned(0) };
        self.cleanup.borrow_mut().push(Cleanup::Int(slot));
        Ok(IntOut(slot))
    }

    /// 핸들 토큰 → 객체. 역참조 없음 — 레지스트리에 없으면 거부.
    fn object(&self, token: usize) -> Result<Arc<Obj>, Fail> {
        if token == 0 {
            return Err(NULL);
        }
        lookup(token).ok_or(HANDLE)
    }

    /// 이 호출의 엔진. 출력 등록 **뒤에** 부른다 (핸들 오류에도 출력이 지워지도록).
    fn engine(&self) -> Result<&CryptoEngine, Fail> {
        if self.engine.get().is_none() {
            let obj = self.object(self.engine_handle)?;
            if !matches!(&*obj, Obj::Engine(_)) {
                return Err(HANDLE);
            }
            let _ = self.engine.set(obj);
        }
        #[cfg(test)]
        {
            if self.panic_after_engine.get() {
                panic!("capi 패닉 경로 시험");
            }
        }
        match self.engine.get().map(|obj| &**obj) {
            Some(Obj::Engine(engine)) => Ok(engine),
            _ => Err(HANDLE),
        }
    }

    /// 오류/패닉 뒤: 등록된 출력을 모두 0 으로. `status` 가 BUFFER_TOO_SMALL 이면 out_len 에
    /// 필요한 용량을 남긴다.
    fn wipe_outputs(&self, status: i32) {
        for item in self.cleanup.borrow().iter() {
            match *item {
                Cleanup::Bytes { ptr, cap, len, need } => {
                    let report = if status == CM_ERR_BUFFER_TOO_SMALL { need.unwrap_or(0) } else { 0 };
                    // SAFETY: `output` 이 검증·등록한 영역 (non-null 또는 cap 0, 쓰기 약속, 겹침 없음).
                    // 본문이 만든 참조는 이 시점에 모두 끝났다 (본문 반환 또는 unwind 후).
                    unsafe {
                        if cap != 0 {
                            ptr.write_bytes(0, cap);
                        }
                        len.write_unaligned(report);
                    }
                }
                Cleanup::Exact { ptr, len } => {
                    // SAFETY: `out_exact` 가 검증·등록한 영역. 본문의 `&mut [u8]` 는 더 쓰이지 않는다.
                    unsafe { ptr.write_bytes(0, len) };
                }
                Cleanup::Handle(slot) => {
                    // SAFETY: `out_handle` 이 검증·등록한 자리.
                    unsafe { slot.write_unaligned(core::ptr::null_mut()) };
                }
                Cleanup::Int(slot) => {
                    // SAFETY: `out_int` 이 검증·등록한 자리.
                    unsafe { slot.write_unaligned(0) };
                }
            }
        }
    }
}

impl Out<'_> {
    /// 필요한 용량을 기록하고, 모자라면 거부 (서비스 실행 **전에** 부른다).
    fn need(&self, n: usize) -> Result<(), Fail> {
        if let Some(Cleanup::Bytes { need, .. }) = self.call.cleanup.borrow_mut().get_mut(self.index) {
            *need = Some(n);
        }
        if self.cap < n {
            return Err(TOO_SMALL);
        }
        Ok(())
    }

    /// 결과를 호출자 버퍼에 복사하고 out_len 을 쓴다.
    fn put(&self, data: &[u8]) -> Result<(), Fail> {
        self.need(data.len())?;
        // SAFETY: 목적지는 `output` 이 검증한 cap byte 쓰기 영역이고 data.len() ≤ cap (need).
        // `data` 는 모듈이 소유한 메모리 또는 겹침 검사를 통과한 입력이라 목적지와 겹치지 않는다.
        unsafe {
            if !data.is_empty() {
                core::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr, data.len());
            }
            self.len.write_unaligned(data.len());
        }
        Ok(())
    }

    /// 문자열 + NUL 종단. out_len 은 NUL 을 뺀 길이, 필요한 용량은 길이 + 1.
    fn put_cstr(&self, text: &str) -> Result<(), Fail> {
        self.need(text.len() + 1)?;
        // SAFETY: `put` 과 같다 — text.len() + 1 ≤ cap (need), `text` 는 'static 문자열.
        unsafe {
            core::ptr::copy_nonoverlapping(text.as_ptr(), self.ptr, text.len());
            self.ptr.add(text.len()).write(0);
            self.len.write_unaligned(text.len());
        }
        Ok(())
    }
}

impl HandleOut {
    /// 새 객체를 등록하고 그 토큰을 출력 자리에 쓴다 (모든 다른 출력을 쓴 **뒤** 마지막에).
    fn set(&self, obj: Obj) -> Result<(), Fail> {
        let token = register(Arc::new(obj))?;
        // SAFETY: `out_handle` 이 검증한 자리. 토큰은 주소가 아닌 번호 — provenance 없는 포인터 값.
        unsafe { self.0.write_unaligned(without_provenance_mut(token)) };
        Ok(())
    }
}

impl IntOut {
    fn set(&self, value: i32) {
        // SAFETY: `out_int` 이 검증한 자리.
        unsafe { self.0.write_unaligned(value) };
    }
}

/// 모든 엔진 서비스의 공통 틀: 본문을 `catch_unwind` 안에서 돌리고, 실패·패닉 시 출력을
/// 지우고 (`record` 면) 스레드별 마지막 오류를 기록한다. 패닉이면 엔진을 ErrorCritical 로.
fn run(engine: *mut CmEngine, record: bool, body: impl FnOnce(&Call) -> Result<(), Fail>) -> i32 {
    run_call(Call::new(engine.addr()), record, body)
}

fn run_call(call: Call, record: bool, body: impl FnOnce(&Call) -> Result<(), Fail>) -> i32 {
    let outcome = catch_unwind(AssertUnwindSafe(|| body(&call)));
    // 뒷정리도 패닉이 경계를 넘지 않게 한 번 더 감싼다.
    catch_unwind(AssertUnwindSafe(|| {
        let (status, code) = match outcome {
            Ok(Ok(())) => return CM_OK,
            Ok(Err(fail)) => fail,
            Err(payload) => {
                // payload 의 Drop 이 다시 패닉할 수 있다 → 버린다 (누수 1 회, 치명 경로).
                core::mem::forget(payload);
                (CM_ERR_PANIC, PANIC_CODE)
            }
        };
        call.wipe_outputs(status);
        // 엔진을 아직 찾지 않은 채 실패했으면 (출력 포인터 오류 등) 기록을 위해 지금 찾는다.
        let engine = call.engine.get().cloned().or_else(|| lookup(call.engine_handle));
        if let Some(Obj::Engine(engine)) = engine.as_deref() {
            if status == CM_ERR_PANIC {
                // 불변식이 깨졌다 — 락 poisoning 과 같은 취급: 영구 잠금 + DRBG 파기.
                // 이 시점에 이 스레드는 엔진의 어떤 락도 쥐고 있지 않다 (unwind 로 guard 해제).
                engine.enter_error_critical();
            }
            if record {
                record_error(call.engine_handle, code);
            }
        }
        status
    }))
    .unwrap_or(CM_ERR_PANIC)
}

// ---- 고정 길이 입력 도우미 (복사 없이 배열 참조로) ----

fn exact<const N: usize>(bytes: &[u8]) -> Result<&[u8; N], Fail> {
    bytes.try_into().map_err(|_| ARG)
}

/// 2N byte → (앞 N, 뒤 N). 공개키 x‖y, 서명 r‖s.
fn halves<const N: usize>(bytes: &[u8]) -> Result<(&[u8; N], &[u8; N]), Fail> {
    if bytes.len() != 2 * N {
        return Err(ARG);
    }
    let (a, b) = bytes.split_at(N);
    Ok((exact(a)?, exact(b)?))
}

fn joined<const N: usize, const M: usize>(a: &[u8; N], b: &[u8; N]) -> [u8; M] {
    let mut out = [0u8; M];
    out[..N].copy_from_slice(a);
    out[N..].copy_from_slice(b);
    out
}

/// 래핑 블롭 길이 = version(1) + key-type(1) + nonce(12) + 평문 길이 + tag(16).
/// 서비스 실행 (DRBG nonce 소비) 전에 용량을 확인하기 위한 값 — 엔진의 블롭 형식 상수를 쓴다.
fn wrapped_len<K: WrappableKey>(domain: &K::Domain) -> Result<usize, Fail> {
    K::secret_len(domain)
        .checked_add(crate::KEY_WRAP_HEADER_LEN + crate::KEY_WRAP_NONCE_LEN + crate::KEY_WRAP_TAG_LEN)
        .ok_or(ARG)
}

/// 자가시험 게이트 — 공개 입력(공개키·transport)을 파싱하기 **전에** 확인한다.
/// Rust API 에서는 이 파싱 생성자들이 게이트 밖이지만, C ABI 는 자가시험 전에 곡선 연산조차
/// 하지 않는다.
fn gate(engine: &CryptoEngine) -> Result<(), Fail> {
    engine.check_service_state().map_err(svc)
}

// =============================================================================
// 수명주기
// =============================================================================

#[no_mangle]
pub extern "C" fn cm_abi_version() -> u32 {
    CM_ABI_VERSION
}

#[no_mangle]
pub extern "C" fn cm_engine_new() -> *mut CmEngine {
    let token = catch_unwind(|| register(Arc::new(Obj::Engine(CryptoEngine::new()))).unwrap_or(0)).unwrap_or(0);
    without_provenance_mut(token) // 실패 시 0 = NULL
}

macro_rules! free_fn {
    ($($name:ident($ty:ident) => $variant:ident;)*) => {$(
        #[no_mangle]
        pub extern "C" fn $name(handle: *mut $ty) -> i32 {
            release(handle.addr(), |obj| matches!(obj, Obj::$variant(..)))
        }
    )*};
}
free_fn! {
    cm_engine_free(CmEngine) => Engine;
    cm_aes256_key_free(CmAesKey) => AesKey;
    cm_ecdh_p256_key_free(CmEcdhP256Key) => EcdhP256Key;
    cm_ecdh_p224_key_free(CmEcdhP224Key) => EcdhP224Key;
    cm_dh_params_free(CmDhParams) => DhParams;
    cm_dh_key_free(CmDhKey) => DhKey;
    cm_shared_secret_free(CmSharedSecret) => Secret;
    cm_hybrid_keypair_free(CmHybridKeyPair) => HybridKeyPair;
}

#[no_mangle]
pub extern "C" fn cm_power_on(engine: *mut CmEngine) -> i32 {
    run(engine, true, |c| c.engine()?.power_on().map_err(svc))
}

/// # Safety
/// `out_state` 는 NULL 이거나 쓸 수 있는 `int32_t` 를 가리켜야 한다.
#[no_mangle]
pub unsafe extern "C" fn cm_state(engine: *mut CmEngine, out_state: *mut i32) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 (함수 문서) — NULL 은 out_int 가 거부.
        let out = unsafe { c.out_int(out_state) }?;
        out.set(state_code(c.engine()?.state().map_err(svc)?));
        Ok(())
    })
}

/// # Safety
/// `buf` 는 NULL(cap 0) 이거나 쓸 수 있는 `cap` byte, `out_len` 은 쓸 수 있는 `size_t`.
#[no_mangle]
pub unsafe extern "C" fn cm_last_error(engine: *mut CmEngine, buf: *mut c_char, cap: usize, out_len: *mut usize) -> i32 {
    // record = false: 이 함수의 실패가 기록을 덮어쓰지 않는다.
    run(engine, false, |c| {
        // SAFETY: 호출자 계약 — (buf, cap) 쓰기, out_len 쓰기. NULL·겹침은 output 이 거부.
        let out = unsafe { c.output(buf.cast::<u8>(), cap, out_len) }?;
        c.engine()?;
        out.put_cstr(recorded_error(c.engine_handle))
    })
}

// =============================================================================
// 블록암호 모드
// =============================================================================

/// 한 가족의 12 개 모드 메서드로 분기. `$key`/`$iv` 의 타입은 가족마다 다르다.
macro_rules! cipher_modes {
    ($e:expr, $mode:expr, $encrypt:expr, $key:expr, $iv:expr, $data:expr, $param:expr;
     $ecb_e:ident $ecb_d:ident $cbcp_e:ident $cbcp_d:ident $cbcn_e:ident $cbcn_d:ident
     $ctr:ident $ofb:ident $cfb_e:ident $cfb_d:ident $cfb1_e:ident $cfb1_d:ident) => {
        match ($mode, $encrypt) {
            (Mode::Ecb, true) => $e.$ecb_e($key, $data),
            (Mode::Ecb, false) => $e.$ecb_d($key, $data),
            (Mode::CbcPkcs7, true) => $e.$cbcp_e($key, $iv, $data),
            (Mode::CbcPkcs7, false) => $e.$cbcp_d($key, $iv, $data),
            (Mode::CbcNopad, true) => $e.$cbcn_e($key, $iv, $data),
            (Mode::CbcNopad, false) => $e.$cbcn_d($key, $iv, $data),
            (Mode::Ctr, _) => $e.$ctr($key, $iv, $data),
            (Mode::Ofb, _) => $e.$ofb($key, $iv, $data),
            (Mode::Cfb, true) => $e.$cfb_e($key, $iv, $data, $param),
            (Mode::Cfb, false) => $e.$cfb_d($key, $iv, $data, $param),
            (Mode::Cfb1, true) => $e.$cfb1_e($key, $iv, $data, $param),
            (Mode::Cfb1, false) => $e.$cfb1_d($key, $iv, $data, $param),
        }
    };
}

/// ECB 는 IV 를 쓰지 않는다 — 메서드 시그니처를 맞추기 위한 자리표 (읽히지 않는다).
static NO_IV16: [u8; 16] = [0; 16];
static NO_IV8: [u8; 8] = [0; 8];

/// # Safety
/// 각 (포인터, 길이) 쌍은 NULL(길이 0) 이거나 그 길이만큼 유효해야 하고, `out` 은 `out_cap`
/// byte 쓰기, `out_len` 은 `size_t` 쓰기가 가능해야 한다 (헤더의 Buffers 절).
#[no_mangle]
pub unsafe extern "C" fn cm_cipher(
    engine: *mut CmEngine,
    alg: i32,
    mode: i32,
    direction: i32,
    mode_param: usize,
    key: *const u8,
    key_len: usize,
    iv: *const u8,
    iv_len: usize,
    input: *const u8,
    in_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 아래 네 등록 함수가 NULL/길이/겹침을 검증한 뒤에만 접근한다.
        let out = unsafe { c.output(out, out_cap, out_len) }?;
        let e = c.engine()?;
        // SAFETY: 위와 같다.
        let (key, iv, data) = unsafe { (c.input(key, key_len)?, c.input(iv, iv_len)?, c.input(input, in_len)?) };

        let mode = mode_from_code(mode).ok_or(ARG)?;
        let encrypt = encrypt_from_code(direction).ok_or(ARG)?;
        let block = match alg {
            ALG_AES | ALG_ARIA | ALG_SEED | ALG_LEA => 16usize,
            ALG_HIGHT => 8,
            _ => return Err(ARG),
        };
        // IV: ECB 는 없음, 그 외는 정확히 블록 크기.
        if iv.len() != if mode == Mode::Ecb { 0 } else { block } {
            return Err(ARG);
        }
        if !matches!(mode, Mode::Cfb | Mode::Cfb1) && mode_param != 0 {
            return Err(ARG);
        }
        // 용량은 서비스 실행 전에 확인 (PKCS#7 암호화만 입력보다 길다).
        let capacity = if mode == Mode::CbcPkcs7 && encrypt {
            (data.len() / block + 1).checked_mul(block).ok_or(ARG)?
        } else {
            data.len()
        };
        out.need(capacity)?;

        let iv16: &[u8; 16] = if iv.len() == 16 { exact(iv)? } else { &NO_IV16 };
        let iv8: &[u8; 8] = if iv.len() == 8 { exact(iv)? } else { &NO_IV8 };
        let result = match alg {
            ALG_AES => cipher_modes!(e, mode, encrypt, key, iv16, data, mode_param;
                aes_ecb_encrypt aes_ecb_decrypt aes_cbc_encrypt_pkcs7 aes_cbc_decrypt_pkcs7
                aes_cbc_encrypt_nopad aes_cbc_decrypt_nopad aes_ctr_crypt aes_ofb_crypt
                aes_cfb_encrypt aes_cfb_decrypt aes_cfb1_encrypt aes_cfb1_decrypt),
            ALG_ARIA => cipher_modes!(e, mode, encrypt, key, iv16, data, mode_param;
                aria_ecb_encrypt aria_ecb_decrypt aria_cbc_encrypt_pkcs7 aria_cbc_decrypt_pkcs7
                aria_cbc_encrypt_nopad aria_cbc_decrypt_nopad aria_ctr_crypt aria_ofb_crypt
                aria_cfb_encrypt aria_cfb_decrypt aria_cfb1_encrypt aria_cfb1_decrypt),
            ALG_LEA => cipher_modes!(e, mode, encrypt, key, iv16, data, mode_param;
                lea_ecb_encrypt lea_ecb_decrypt lea_cbc_encrypt_pkcs7 lea_cbc_decrypt_pkcs7
                lea_cbc_encrypt_nopad lea_cbc_decrypt_nopad lea_ctr_crypt lea_ofb_crypt
                lea_cfb_encrypt lea_cfb_decrypt lea_cfb1_encrypt lea_cfb1_decrypt),
            ALG_SEED => {
                let key: &[u8; 16] = exact(key)?;
                cipher_modes!(e, mode, encrypt, key, iv16, data, mode_param;
                    seed_ecb_encrypt seed_ecb_decrypt seed_cbc_encrypt_pkcs7 seed_cbc_decrypt_pkcs7
                    seed_cbc_encrypt_nopad seed_cbc_decrypt_nopad seed_ctr_crypt seed_ofb_crypt
                    seed_cfb_encrypt seed_cfb_decrypt seed_cfb1_encrypt seed_cfb1_decrypt)
            }
            _ => {
                let key: &[u8; 16] = exact(key)?;
                cipher_modes!(e, mode, encrypt, key, iv8, data, mode_param;
                    hight_ecb_encrypt hight_ecb_decrypt hight_cbc_encrypt_pkcs7 hight_cbc_decrypt_pkcs7
                    hight_cbc_encrypt_nopad hight_cbc_decrypt_nopad hight_ctr_crypt_with_counter hight_ofb_crypt
                    hight_cfb_encrypt hight_cfb_decrypt hight_cfb1_encrypt hight_cfb1_decrypt)
            }
        };
        // 복호 결과는 평문 — 호출자 버퍼로 옮긴 뒤 모듈 쪽 사본을 소거.
        let result = Zeroizing::new(result.map_err(svc)?);
        out.put(&result)
    })
}

// =============================================================================
// AEAD / HIGHT-CTR
// =============================================================================

/// AES-256 키 반입 본체. `SecretKey` 는 키를 inline 으로 담아 값 이동마다 사본이 생긴다
/// → 인라인 금지 함수에서 힙(`Arc`)으로 옮기고, 호출자가 반환 직후
/// 이 프레임을 덮는다.
#[inline(never)]
fn aes_key_import_inner(engine: &CryptoEngine, key: &[u8; 32], out: &HandleOut) -> Result<(), Fail> {
    out.set(Obj::AesKey(engine.aes256_import_key(key).map_err(svc)?))
}

/// # Safety
/// `key` 는 `key_len` byte 읽기, `out_key` 는 포인터 하나 쓰기가 가능해야 한다.
#[no_mangle]
pub unsafe extern "C" fn cm_aes256_key_import(engine: *mut CmEngine, key: *const u8, key_len: usize, out_key: *mut *mut CmAesKey) -> i32 {
    let status = run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let out = unsafe { c.out_handle(out_key) }?;
        let e = c.engine()?;
        // SAFETY: 위와 같다.
        let key = unsafe { c.input(key, key_len) }?;
        aes_key_import_inner(e, exact(key)?, &out)
    });
    // 키 사본이 지나간 죽은 스택을 덮는다 (성공·실패 모두).
    crate::core::ecdsa::p256::scrub_dead_stack();
    status
}

/// # Safety
/// 헤더의 Buffers 절: (`pt`, `pt_len`) 읽기, (`out`, `out_cap`) 쓰기, `out_len` 쓰기.
#[no_mangle]
pub unsafe extern "C" fn cm_aes256_gcm_encrypt(
    engine: *mut CmEngine,
    key: *mut CmAesKey,
    pt: *const u8,
    pt_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let out = unsafe { c.output(out, out_cap, out_len) }?;
        let e = c.engine()?;
        let key = c.object(key.addr())?;
        let Obj::AesKey(key) = &*key else { return Err(HANDLE) };
        // SAFETY: 위와 같다.
        let pt = unsafe { c.input(pt, pt_len) }?;
        out.need(pt.len().checked_add(GCM_OVERHEAD).ok_or(ARG)?)?;
        let package = Zeroizing::new(e.encrypt_aes_gcm(key, pt).map_err(svc)?);
        out.put(&package)
    })
}

/// # Safety
/// 헤더의 Buffers 절: (`pkg`, `pkg_len`) 읽기, (`out`, `out_cap`) 쓰기, `out_len` 쓰기.
#[no_mangle]
pub unsafe extern "C" fn cm_aes256_gcm_decrypt(
    engine: *mut CmEngine,
    key: *mut CmAesKey,
    pkg: *const u8,
    pkg_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let out = unsafe { c.output(out, out_cap, out_len) }?;
        let e = c.engine()?;
        let key = c.object(key.addr())?;
        let Obj::AesKey(key) = &*key else { return Err(HANDLE) };
        // SAFETY: 위와 같다.
        let pkg = unsafe { c.input(pkg, pkg_len) }?;
        out.need(pkg.len().saturating_sub(GCM_OVERHEAD))?;
        let plaintext = Zeroizing::new(e.decrypt_aes_gcm(key, pkg).map_err(svc)?);
        out.put(&plaintext)
    })
}

/// # Safety
/// 헤더의 Buffers 절: (`key`, `key_len`)·(`pt`, `pt_len`) 읽기, (`out`, `out_cap`)·`out_len` 쓰기.
#[no_mangle]
pub unsafe extern "C" fn cm_gcm_encrypt(
    engine: *mut CmEngine,
    alg: i32,
    key: *const u8,
    key_len: usize,
    pt: *const u8,
    pt_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let out = unsafe { c.output(out, out_cap, out_len) }?;
        let e = c.engine()?;
        // SAFETY: 위와 같다.
        let (key, pt) = unsafe { (c.input(key, key_len)?, c.input(pt, pt_len)?) };
        if !matches!((alg, key.len()), (ALG_ARIA, 16 | 24 | 32) | (ALG_SEED, 16)) {
            return Err(ARG);
        }
        out.need(pt.len().checked_add(GCM_OVERHEAD).ok_or(ARG)?)?;
        let package = match (alg, key.len()) {
            (ALG_ARIA, 16) => e.encrypt_aria_gcm_128(exact(key)?, pt),
            (ALG_ARIA, 24) => e.encrypt_aria_gcm_192(exact(key)?, pt),
            (ALG_ARIA, _) => e.encrypt_aria_gcm_256(exact(key)?, pt),
            _ => e.encrypt_seed_gcm_128(exact(key)?, pt),
        };
        let package = Zeroizing::new(package.map_err(svc)?);
        out.put(&package)
    })
}

/// # Safety
/// 헤더의 Buffers 절: (`key`, `key_len`)·(`pkg`, `pkg_len`) 읽기, (`out`, `out_cap`)·`out_len` 쓰기.
#[no_mangle]
pub unsafe extern "C" fn cm_gcm_decrypt(
    engine: *mut CmEngine,
    alg: i32,
    key: *const u8,
    key_len: usize,
    pkg: *const u8,
    pkg_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let out = unsafe { c.output(out, out_cap, out_len) }?;
        let e = c.engine()?;
        // SAFETY: 위와 같다.
        let (key, pkg) = unsafe { (c.input(key, key_len)?, c.input(pkg, pkg_len)?) };
        if !matches!((alg, key.len()), (ALG_ARIA, 16 | 24 | 32) | (ALG_SEED, 16)) {
            return Err(ARG);
        }
        out.need(pkg.len().saturating_sub(GCM_OVERHEAD))?;
        let plaintext = match (alg, key.len()) {
            (ALG_ARIA, 16) => e.decrypt_aria_gcm_128(exact(key)?, pkg),
            (ALG_ARIA, 24) => e.decrypt_aria_gcm_192(exact(key)?, pkg),
            (ALG_ARIA, _) => e.decrypt_aria_gcm_256(exact(key)?, pkg),
            _ => e.decrypt_seed_gcm_128(exact(key)?, pkg),
        };
        let plaintext = Zeroizing::new(plaintext.map_err(svc)?);
        out.put(&plaintext)
    })
}

/// # Safety
/// 헤더의 Buffers 절: (`key`, `key_len`)·(`pt`, `pt_len`) 읽기, (`out`, `out_cap`)·`out_len` 쓰기.
#[no_mangle]
pub unsafe extern "C" fn cm_hight_ctr_encrypt(
    engine: *mut CmEngine,
    key: *const u8,
    key_len: usize,
    pt: *const u8,
    pt_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let out = unsafe { c.output(out, out_cap, out_len) }?;
        let e = c.engine()?;
        // SAFETY: 위와 같다.
        let (key, pt) = unsafe { (c.input(key, key_len)?, c.input(pt, pt_len)?) };
        let key: &[u8; 16] = exact(key)?;
        out.need(pt.len().checked_add(HIGHT_CTR_OVERHEAD).ok_or(ARG)?)?;
        let package = Zeroizing::new(e.encrypt_hight_ctr(key, pt).map_err(svc)?);
        out.put(&package)
    })
}

// =============================================================================
// 키 유도
// =============================================================================

/// # Safety
/// (`ki`, `ki_len`)·(`label`, `label_len`)·(`context`, `context_len`) 읽기, (`out`, `out_len`) 쓰기.
#[no_mangle]
pub unsafe extern "C" fn cm_kdf_derive(
    engine: *mut CmEngine,
    ki: *const u8,
    ki_len: usize,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증. 엔진이 호출자 버퍼에 직접 쓴다 (중간 사본 없음).
        let out = unsafe { c.out_exact(out, out_len) }?;
        let e = c.engine()?;
        // SAFETY: 위와 같다.
        let (ki, label, context) = unsafe { (c.input(ki, ki_len)?, c.input(label, label_len)?, c.input(context, context_len)?) };
        e.derive_kdf_key(ki, label, context, out).map_err(svc)
    })
}

/// # Safety
/// (`label`, `label_len`)·(`context`, `context_len`) 읽기, (`out`, `out_len`) 쓰기.
#[no_mangle]
pub unsafe extern "C" fn cm_shared_secret_derive(
    engine: *mut CmEngine,
    secret: *mut CmSharedSecret,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let out = unsafe { c.out_exact(out, out_len) }?;
        let e = c.engine()?;
        let secret = c.object(secret.addr())?;
        let Obj::Secret(secret) = &*secret else { return Err(HANDLE) };
        // SAFETY: 위와 같다.
        let (label, context) = unsafe { (c.input(label, label_len)?, c.input(context, context_len)?) };
        match secret {
            Secret::P256(z) => e.derive_key_from_shared_secret(z, label, context, out),
            Secret::P224(z) => e.derive_key_from_shared_secret(z, label, context, out),
            Secret::Dh(z) => e.derive_key_from_shared_secret(z, label, context, out),
        }
        .map_err(svc)
    })
}

// =============================================================================
// ECDSA P-256
// =============================================================================

/// # Safety
/// (`d`, `d_len`)·(`msg`, `msg_len`) 읽기, (`sig`, `sig_cap`)·`sig_len`·(`pubkey`, `pub_cap`)·`pub_len` 쓰기.
#[no_mangle]
pub unsafe extern "C" fn cm_ecdsa_p256_sign(
    engine: *mut CmEngine,
    d: *const u8,
    d_len: usize,
    msg: *const u8,
    msg_len: usize,
    sig: *mut u8,
    sig_cap: usize,
    sig_len: *mut usize,
    pubkey: *mut u8,
    pub_cap: usize,
    pub_len: *mut usize,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let (sig, pubkey) = unsafe { (c.output(sig, sig_cap, sig_len)?, c.output(pubkey, pub_cap, pub_len)?) };
        let e = c.engine()?;
        // SAFETY: 위와 같다.
        let (d, msg) = unsafe { (c.input(d, d_len)?, c.input(msg, msg_len)?) };
        let d: &[u8; 32] = exact(d)?;
        // 두 출력 모두 필요한 크기를 기록한 뒤 판정.
        let (sig_fits, pub_fits) = (sig.need(64), pubkey.need(64));
        sig_fits.and(pub_fits)?;
        let (signature, public) = e.ecdsa_p256_sign(d, msg).map_err(svc)?;
        let (qx, qy) = public.to_affine_be();
        sig.put(&joined::<32, 64>(&signature.r_be(), &signature.s_be()))?;
        pubkey.put(&joined::<32, 64>(&qx, &qy))
    })
}

/// # Safety
/// (`pubkey`, `pub_len`)·(`msg`, `msg_len`)·(`sig`, `sig_len`) 읽기, `out_valid` 쓰기.
#[no_mangle]
pub unsafe extern "C" fn cm_ecdsa_p256_verify(
    engine: *mut CmEngine,
    pubkey: *const u8,
    pub_len: usize,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
    sig_len: usize,
    out_valid: *mut i32,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let valid = unsafe { c.out_int(out_valid) }?;
        let e = c.engine()?;
        // SAFETY: 위와 같다.
        let (pubkey, msg, sig) = unsafe { (c.input(pubkey, pub_len)?, c.input(msg, msg_len)?, c.input(sig, sig_len)?) };
        let (qx, qy) = halves::<32>(pubkey)?;
        let (r, s) = halves::<32>(sig)?;
        gate(e)?;
        let public = EcdsaP256PublicKey::from_affine_be(qx, qy).map_err(svc)?;
        let signature = EcdsaP256Signature::from_be(r, s).map_err(svc)?;
        valid.set(e.ecdsa_p256_verify(&public, msg, &signature).map_err(svc)? as i32);
        Ok(())
    })
}

// =============================================================================
// ECDH P-256 / P-224 — 좌표 길이만 다른 쌍둥이 (매크로로 한 벌)
// =============================================================================

macro_rules! ecdh_fns {
    ($coord:literal, $public_len:literal, $key_ty:ident, $variant:ident, $secret:ident, $pk:ident,
     $keygen:ident => $e_keygen:ident, $import:ident => $e_import:ident,
     $validate:ident, $agree:ident => $e_agree:ident, $sk:ident, $wrap:ident, $unwrap:ident) => {
        /// # Safety
        /// `out_key` 는 포인터 하나 쓰기, (`pubkey`, `pub_cap`)·`pub_len` 쓰기가 가능해야 한다.
        #[no_mangle]
        pub unsafe extern "C" fn $keygen(engine: *mut CmEngine, out_key: *mut *mut $key_ty, pubkey: *mut u8, pub_cap: usize, pub_len: *mut usize) -> i32 {
            run(engine, true, |c| {
                // SAFETY: 호출자 계약 — 등록 함수가 검증.
                let (handle, pubkey) = unsafe { (c.out_handle(out_key)?, c.output(pubkey, pub_cap, pub_len)?) };
                let e = c.engine()?;
                pubkey.need($public_len)?;
                // 비밀키 본체는 힙 (`Box`) — 이동해도 포인터만 복사된다.
                let (private, public) = e.$e_keygen().map_err(svc)?;
                pubkey.put(&joined::<$coord, $public_len>(&public.x_be(), &public.y_be()))?;
                handle.set(Obj::$variant(private))
            })
        }

        /// # Safety
        /// (`d`, `d_len`) 읽기, `out_key` 는 포인터 하나 쓰기가 가능해야 한다.
        #[no_mangle]
        pub unsafe extern "C" fn $import(engine: *mut CmEngine, d: *const u8, d_len: usize, out_key: *mut *mut $key_ty) -> i32 {
            run(engine, true, |c| {
                // SAFETY: 호출자 계약 — 등록 함수가 검증.
                let handle = unsafe { c.out_handle(out_key) }?;
                let e = c.engine()?;
                // SAFETY: 위와 같다.
                let d = unsafe { c.input(d, d_len) }?;
                handle.set(Obj::$variant(e.$e_import(exact(d)?).map_err(svc)?))
            })
        }

        /// # Safety
        /// (`pubkey`, `pub_len`) 읽기가 가능해야 한다.
        #[no_mangle]
        pub unsafe extern "C" fn $validate(engine: *mut CmEngine, pubkey: *const u8, pub_len: usize) -> i32 {
            run(engine, true, |c| {
                let e = c.engine()?;
                // SAFETY: 호출자 계약 — 등록 함수가 검증.
                let pubkey = unsafe { c.input(pubkey, pub_len) }?;
                let (x, y) = halves::<$coord>(pubkey)?;
                gate(e)?;
                // 생성자가 Full Public-Key Validation 을 수행한다.
                $pk::from_be_coords(x, y).map(|_| ()).map_err(svc)
            })
        }

        /// # Safety
        /// (`peer_pub`, `peer_pub_len`) 읽기, `out_secret` 은 포인터 하나 쓰기가 가능해야 한다.
        #[no_mangle]
        pub unsafe extern "C" fn $agree(engine: *mut CmEngine, key: *mut $key_ty, peer_pub: *const u8, peer_pub_len: usize, out_secret: *mut *mut CmSharedSecret) -> i32 {
            run(engine, true, |c| {
                // SAFETY: 호출자 계약 — 등록 함수가 검증.
                let handle = unsafe { c.out_handle(out_secret) }?;
                let e = c.engine()?;
                let key = c.object(key.addr())?;
                let Obj::$variant(key) = &*key else { return Err(HANDLE) };
                // SAFETY: 위와 같다.
                let peer = unsafe { c.input(peer_pub, peer_pub_len) }?;
                let (x, y) = halves::<$coord>(peer)?;
                gate(e)?;
                let peer = $pk::from_be_coords(x, y).map_err(svc)?;
                // Z 본체는 힙 — 핸들로만 존재하고 읽는 함수가 없다.
                handle.set(Obj::Secret(Secret::$secret(e.$e_agree(key, &peer).map_err(svc)?)))
            })
        }

        /// # Safety
        /// (`pubkey`, `pub_len`) 읽기, (`blob`, `blob_cap`)·`blob_len` 쓰기가 가능해야 한다.
        #[no_mangle]
        pub unsafe extern "C" fn $wrap(engine: *mut CmEngine, kek: *mut CmAesKey, key: *mut $key_ty, pubkey: *const u8, pub_len: usize, blob: *mut u8, blob_cap: usize, blob_len: *mut usize) -> i32 {
            run(engine, true, |c| {
                // SAFETY: 호출자 계약 — 등록 함수가 검증.
                let blob = unsafe { c.output(blob, blob_cap, blob_len) }?;
                let e = c.engine()?;
                let kek = c.object(kek.addr())?;
                let Obj::AesKey(kek) = &*kek else { return Err(HANDLE) };
                let key = c.object(key.addr())?;
                let Obj::$variant(key) = &*key else { return Err(HANDLE) };
                // SAFETY: 위와 같다.
                let pubkey = unsafe { c.input(pubkey, pub_len) }?;
                let (x, y) = halves::<$coord>(pubkey)?;
                blob.need(wrapped_len::<$sk>(&())?)?;
                gate(e)?;
                let public = $pk::from_be_coords(x, y).map_err(svc)?;
                // 블롭은 암호문 (공개 가능) — 평문 비밀키는 엔진 안의 소거 버퍼에만 있다.
                // 공개키가 이 비밀키의 짝이 아니면 엔진이 봉인 전에 거부한다.
                blob.put(&e.wrap_private_key(kek, key, &(), &public).map_err(svc)?)
            })
        }

        /// # Safety
        /// (`blob`, `blob_len`)·(`pubkey`, `pub_len`) 읽기, `out_key` 는 포인터 하나 쓰기가 가능해야 한다.
        #[no_mangle]
        pub unsafe extern "C" fn $unwrap(engine: *mut CmEngine, kek: *mut CmAesKey, blob: *const u8, blob_len: usize, pubkey: *const u8, pub_len: usize, out_key: *mut *mut $key_ty) -> i32 {
            run(engine, true, |c| {
                // SAFETY: 호출자 계약 — 등록 함수가 검증.
                let handle = unsafe { c.out_handle(out_key) }?;
                let e = c.engine()?;
                let kek = c.object(kek.addr())?;
                let Obj::AesKey(kek) = &*kek else { return Err(HANDLE) };
                // SAFETY: 위와 같다.
                let (blob, pubkey) = unsafe { (c.input(blob, blob_len)?, c.input(pubkey, pub_len)?) };
                let (x, y) = halves::<$coord>(pubkey)?;
                gate(e)?;
                let public = $pk::from_be_coords(x, y).map_err(svc)?;
                // 복원된 비밀키 본체는 힙 — 이동해도 포인터만 복사된다.
                handle.set(Obj::$variant(e.unwrap_private_key::<$sk>(kek, blob, &(), &public).map_err(svc)?))
            })
        }
    };
}

ecdh_fns!(32, 64, CmEcdhP256Key, EcdhP256Key, P256, EcdhP256PublicKey,
    cm_ecdh_p256_keygen => ecdh_p256_keygen, cm_ecdh_p256_key_import => ecdh_p256_import_private_key,
    cm_ecdh_p256_validate_public_key, cm_ecdh_p256_agree => ecdh_p256_agree,
    EcdhP256PrivateKey, cm_ecdh_p256_key_wrap, cm_ecdh_p256_key_unwrap);
ecdh_fns!(28, 56, CmEcdhP224Key, EcdhP224Key, P224, EcdhP224PublicKey,
    cm_ecdh_p224_keygen => ecdh_p224_keygen, cm_ecdh_p224_key_import => ecdh_p224_import_private_key,
    cm_ecdh_p224_validate_public_key, cm_ecdh_p224_agree => ecdh_p224_agree,
    EcdhP224PrivateKey, cm_ecdh_p224_key_wrap, cm_ecdh_p224_key_unwrap);

// =============================================================================
// FFDH
// =============================================================================

/// # Safety
/// (`p`, `p_len`)·(`q`, `q_len`)·(`g`, `g_len`) 읽기, `out_params` 는 포인터 하나 쓰기.
#[no_mangle]
pub unsafe extern "C" fn cm_dh_params_new(
    engine: *mut CmEngine,
    p: *const u8,
    p_len: usize,
    q: *const u8,
    q_len: usize,
    g: *const u8,
    g_len: usize,
    out_params: *mut *mut CmDhParams,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let handle = unsafe { c.out_handle(out_params) }?;
        let e = c.engine()?;
        // SAFETY: 위와 같다.
        let (p, q, g) = unsafe { (c.input(p, p_len)?, c.input(q, q_len)?, c.input(g, g_len)?) };
        handle.set(Obj::DhParams(e.dh_params_from_components(p, q, g).map_err(svc)?))
    })
}

/// # Safety
/// `out_key` 는 포인터 하나 쓰기, (`pubkey`, `pub_cap`)·`pub_len` 쓰기가 가능해야 한다.
#[no_mangle]
pub unsafe extern "C" fn cm_dh_keygen(
    engine: *mut CmEngine,
    params: *mut CmDhParams,
    out_key: *mut *mut CmDhKey,
    pubkey: *mut u8,
    pub_cap: usize,
    pub_len: *mut usize,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let (handle, pubkey) = unsafe { (c.out_handle(out_key)?, c.output(pubkey, pub_cap, pub_len)?) };
        let e = c.engine()?;
        let params = c.object(params.addr())?;
        let Obj::DhParams(params) = &*params else { return Err(HANDLE) };
        pubkey.need(params.p_byte_len())?;
        let (private, public) = e.dh_keygen(params).map_err(svc)?;
        pubkey.put(public.as_be_bytes())?;
        handle.set(Obj::DhKey(private))
    })
}

/// # Safety
/// (`x`, `x_len`) 읽기, `out_key` 는 포인터 하나 쓰기가 가능해야 한다.
#[no_mangle]
pub unsafe extern "C" fn cm_dh_key_import(engine: *mut CmEngine, params: *mut CmDhParams, x: *const u8, x_len: usize, out_key: *mut *mut CmDhKey) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let handle = unsafe { c.out_handle(out_key) }?;
        let e = c.engine()?;
        let params = c.object(params.addr())?;
        let Obj::DhParams(params) = &*params else { return Err(HANDLE) };
        // SAFETY: 위와 같다.
        let x = unsafe { c.input(x, x_len) }?;
        handle.set(Obj::DhKey(e.dh_import_private_key(params, x).map_err(svc)?))
    })
}

/// # Safety
/// (`pubkey`, `pub_len`) 읽기가 가능해야 한다.
#[no_mangle]
pub unsafe extern "C" fn cm_dh_validate_public_key(engine: *mut CmEngine, params: *mut CmDhParams, pubkey: *const u8, pub_len: usize) -> i32 {
    run(engine, true, |c| {
        let e = c.engine()?;
        let params = c.object(params.addr())?;
        let Obj::DhParams(params) = &*params else { return Err(HANDLE) };
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let pubkey = unsafe { c.input(pubkey, pub_len) }?;
        gate(e)?;
        let public = DhPublicKey::from_be_bytes(pubkey, params.p_bits()).map_err(svc)?;
        e.dh_validate_public_key(params, &public).map_err(svc)
    })
}

/// # Safety
/// (`peer_pub`, `peer_pub_len`) 읽기, `out_secret` 은 포인터 하나 쓰기가 가능해야 한다.
#[no_mangle]
pub unsafe extern "C" fn cm_dh_agree(
    engine: *mut CmEngine,
    params: *mut CmDhParams,
    key: *mut CmDhKey,
    peer_pub: *const u8,
    peer_pub_len: usize,
    out_secret: *mut *mut CmSharedSecret,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let handle = unsafe { c.out_handle(out_secret) }?;
        let e = c.engine()?;
        let params = c.object(params.addr())?;
        let Obj::DhParams(params) = &*params else { return Err(HANDLE) };
        let key = c.object(key.addr())?;
        let Obj::DhKey(key) = &*key else { return Err(HANDLE) };
        // SAFETY: 위와 같다.
        let peer = unsafe { c.input(peer_pub, peer_pub_len) }?;
        gate(e)?;
        let peer = DhPublicKey::from_be_bytes(peer, params.p_bits()).map_err(svc)?;
        handle.set(Obj::Secret(Secret::Dh(e.dh_agree(params, key, &peer).map_err(svc)?)))
    })
}

// =============================================================================
// 하이브리드 키 설정
// =============================================================================

/// # Safety
/// `out_keypair` 는 포인터 하나 쓰기, (`pubkey`, `pub_cap`)·`pub_len` 쓰기가 가능해야 한다.
#[no_mangle]
pub unsafe extern "C" fn cm_hybrid_kex_responder_keygen(
    engine: *mut CmEngine,
    out_keypair: *mut *mut CmHybridKeyPair,
    pubkey: *mut u8,
    pub_cap: usize,
    pub_len: *mut usize,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let (handle, pubkey) = unsafe { (c.out_handle(out_keypair)?, c.output(pubkey, pub_cap, pub_len)?) };
        let e = c.engine()?;
        pubkey.need(HYBRID_PUBLIC_KEY_BYTES)?;
        // 키쌍의 두 비밀은 힙 — 이동해도 포인터만 복사된다.
        let (keypair, public) = e.hybrid_kex_responder_keygen().map_err(svc)?;
        pubkey.put(&public.to_bytes())?;
        handle.set(Obj::HybridKeyPair(keypair))
    })
}

/// # Safety
/// (`peer_pub`, `peer_pub_len`)·(`context`, `context_len`) 읽기, 두 출력 버퍼와 그 길이 자리 쓰기.
#[no_mangle]
pub unsafe extern "C" fn cm_hybrid_kex_initiator_encapsulate(
    engine: *mut CmEngine,
    peer_pub: *const u8,
    peer_pub_len: usize,
    context: *const u8,
    context_len: usize,
    transport: *mut u8,
    transport_cap: usize,
    transport_len: *mut usize,
    session_key: *mut u8,
    session_key_cap: usize,
    session_key_len: *mut usize,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let (transport, session_key) = unsafe {
            (c.output(transport, transport_cap, transport_len)?, c.output(session_key, session_key_cap, session_key_len)?)
        };
        let e = c.engine()?;
        // SAFETY: 위와 같다.
        let (peer, context) = unsafe { (c.input(peer_pub, peer_pub_len)?, c.input(context, context_len)?) };
        let (transport_fits, key_fits) = (transport.need(HYBRID_TRANSPORT_BYTES), session_key.need(HYBRID_KEX_SESSION_KEY_LEN));
        transport_fits.and(key_fits)?;
        gate(e)?;
        let peer = HybridPublicKey::from_bytes(peer).map_err(svc)?;
        // 세션 키는 힙에 있고 drop 시 소거된다 — 호출자 버퍼로 직접 복사 (스택 사본 없음).
        let (wire, key) = e.hybrid_kex_initiator_encapsulate(&peer, context).map_err(svc)?;
        transport.put(&wire.to_bytes())?;
        session_key.put(key.as_bytes())
    })
}

/// # Safety
/// (`transport`, `transport_len`)·(`context`, `context_len`) 읽기, (`session_key`, `session_key_cap`)·`session_key_len` 쓰기.
#[no_mangle]
pub unsafe extern "C" fn cm_hybrid_kex_responder_decapsulate(
    engine: *mut CmEngine,
    keypair: *mut CmHybridKeyPair,
    transport: *const u8,
    transport_len: usize,
    context: *const u8,
    context_len: usize,
    session_key: *mut u8,
    session_key_cap: usize,
    session_key_len: *mut usize,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let session_key = unsafe { c.output(session_key, session_key_cap, session_key_len) }?;
        let e = c.engine()?;
        let keypair = c.object(keypair.addr())?;
        let Obj::HybridKeyPair(keypair) = &*keypair else { return Err(HANDLE) };
        // SAFETY: 위와 같다.
        let (wire, context) = unsafe { (c.input(transport, transport_len)?, c.input(context, context_len)?) };
        session_key.need(HYBRID_KEX_SESSION_KEY_LEN)?;
        gate(e)?;
        let wire = HybridTransport::from_bytes(wire).map_err(svc)?;
        let key = e.hybrid_kex_responder_decapsulate(keypair, &wire, context).map_err(svc)?;
        session_key.put(key.as_bytes())
    })
}

// =============================================================================
// 키 래핑 — 장기 비밀키의 암호화 반출·반입 (ECDH 두 종은 위 `ecdh_fns!` 안)
// =============================================================================

/// # Safety
/// (`pubkey`, `pub_len`) 읽기, (`blob`, `blob_cap`)·`blob_len` 쓰기가 가능해야 한다.
#[no_mangle]
pub unsafe extern "C" fn cm_dh_key_wrap(
    engine: *mut CmEngine,
    kek: *mut CmAesKey,
    params: *mut CmDhParams,
    key: *mut CmDhKey,
    pubkey: *const u8,
    pub_len: usize,
    blob: *mut u8,
    blob_cap: usize,
    blob_len: *mut usize,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let blob = unsafe { c.output(blob, blob_cap, blob_len) }?;
        let e = c.engine()?;
        let kek = c.object(kek.addr())?;
        let Obj::AesKey(kek) = &*kek else { return Err(HANDLE) };
        let params = c.object(params.addr())?;
        let Obj::DhParams(params) = &*params else { return Err(HANDLE) };
        let key = c.object(key.addr())?;
        let Obj::DhKey(key) = &*key else { return Err(HANDLE) };
        // SAFETY: 위와 같다.
        let pubkey = unsafe { c.input(pubkey, pub_len) }?;
        blob.need(wrapped_len::<DhPrivateKey>(params)?)?;
        gate(e)?;
        let public = DhPublicKey::from_be_bytes(pubkey, params.p_bits()).map_err(svc)?;
        // 다른 그룹의 params 를 넘기면 y' = g'^x 가 `public` 과 달라 엔진이 거부한다.
        blob.put(&e.wrap_private_key(kek, key, params, &public).map_err(svc)?)
    })
}

/// # Safety
/// (`blob`, `blob_len`)·(`pubkey`, `pub_len`) 읽기, `out_key` 는 포인터 하나 쓰기가 가능해야 한다.
#[no_mangle]
pub unsafe extern "C" fn cm_dh_key_unwrap(
    engine: *mut CmEngine,
    kek: *mut CmAesKey,
    params: *mut CmDhParams,
    blob: *const u8,
    blob_len: usize,
    pubkey: *const u8,
    pub_len: usize,
    out_key: *mut *mut CmDhKey,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let handle = unsafe { c.out_handle(out_key) }?;
        let e = c.engine()?;
        let kek = c.object(kek.addr())?;
        let Obj::AesKey(kek) = &*kek else { return Err(HANDLE) };
        let params = c.object(params.addr())?;
        let Obj::DhParams(params) = &*params else { return Err(HANDLE) };
        // SAFETY: 위와 같다.
        let (blob, pubkey) = unsafe { (c.input(blob, blob_len)?, c.input(pubkey, pub_len)?) };
        gate(e)?;
        let public = DhPublicKey::from_be_bytes(pubkey, params.p_bits()).map_err(svc)?;
        handle.set(Obj::DhKey(e.unwrap_private_key::<DhPrivateKey>(kek, blob, params, &public).map_err(svc)?))
    })
}

/// # Safety
/// (`pubkey`, `pub_len`) 읽기, (`blob`, `blob_cap`)·`blob_len` 쓰기가 가능해야 한다.
#[no_mangle]
pub unsafe extern "C" fn cm_hybrid_keypair_wrap(
    engine: *mut CmEngine,
    kek: *mut CmAesKey,
    keypair: *mut CmHybridKeyPair,
    pubkey: *const u8,
    pub_len: usize,
    blob: *mut u8,
    blob_cap: usize,
    blob_len: *mut usize,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let blob = unsafe { c.output(blob, blob_cap, blob_len) }?;
        let e = c.engine()?;
        let kek = c.object(kek.addr())?;
        let Obj::AesKey(kek) = &*kek else { return Err(HANDLE) };
        let keypair = c.object(keypair.addr())?;
        let Obj::HybridKeyPair(keypair) = &*keypair else { return Err(HANDLE) };
        // SAFETY: 위와 같다.
        let pubkey = unsafe { c.input(pubkey, pub_len) }?;
        blob.need(wrapped_len::<HybridResponderKeyPair>(&())?)?;
        gate(e)?;
        let public = HybridPublicKey::from_bytes(pubkey).map_err(svc)?;
        blob.put(&e.wrap_private_key(kek, keypair, &(), &public).map_err(svc)?)
    })
}

/// # Safety
/// (`blob`, `blob_len`)·(`pubkey`, `pub_len`) 읽기, `out_keypair` 는 포인터 하나 쓰기가 가능해야 한다.
#[no_mangle]
pub unsafe extern "C" fn cm_hybrid_keypair_unwrap(
    engine: *mut CmEngine,
    kek: *mut CmAesKey,
    blob: *const u8,
    blob_len: usize,
    pubkey: *const u8,
    pub_len: usize,
    out_keypair: *mut *mut CmHybridKeyPair,
) -> i32 {
    run(engine, true, |c| {
        // SAFETY: 호출자 계약 — 등록 함수가 검증.
        let handle = unsafe { c.out_handle(out_keypair) }?;
        let e = c.engine()?;
        let kek = c.object(kek.addr())?;
        let Obj::AesKey(kek) = &*kek else { return Err(HANDLE) };
        // SAFETY: 위와 같다.
        let (blob, pubkey) = unsafe { (c.input(blob, blob_len)?, c.input(pubkey, pub_len)?) };
        gate(e)?;
        let public = HybridPublicKey::from_bytes(pubkey).map_err(svc)?;
        handle.set(Obj::HybridKeyPair(
            e.unwrap_private_key::<HybridResponderKeyPair>(kek, blob, &(), &public).map_err(svc)?,
        ))
    })
}

// =============================================================================
// 단위 시험 — 통합 시험(tests/capi.rs)이 C 쪽에서 만들 수 없는 경로 (패닉, 내부 불변식)
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn engine_state(engine: *mut CmEngine) -> i32 {
        let mut state = -1;
        assert_eq!(unsafe { cm_state(engine, &mut state) }, CM_OK);
        state
    }

    #[test]
    fn a_panic_never_crosses_the_boundary_wipes_outputs_and_latches_error_critical() {
        let engine = cm_engine_new();
        assert_eq!(cm_power_on(engine), CM_OK);
        assert_eq!(engine_state(engine), 2);

        let mut out = [0xAAu8; 32];
        let mut out_len = 7usize;
        let mut exact_out = [0xAAu8; 16];
        let mut handle = 1usize as *mut CmAesKey;
        let mut flag = 9i32;
        let (out_ptr, len_ptr, exact_ptr, handle_ptr, flag_ptr) =
            (out.as_mut_ptr(), &mut out_len as *mut usize, exact_out.as_mut_ptr(), &mut handle as *mut _, &mut flag as *mut i32);

        let call = Call::new(engine.addr());
        call.panic_after_engine.set(true);
        let status = run_call(call, true, |c| {
            let out = unsafe { c.output(out_ptr, 32, len_ptr) }?;
            let exact_out = unsafe { c.out_exact(exact_ptr, 16) }?;
            let _handle = unsafe { c.out_handle::<CmAesKey>(handle_ptr) }?;
            let _flag = unsafe { c.out_int(flag_ptr) }?;
            // 패닉 전에 "비밀" 을 출력에 써 둔다 — 패닉 뒤 지워져야 한다.
            out.put(&[0x55; 20])?;
            exact_out.fill(0x55);
            c.engine()?; // 여기서 패닉
            unreachable!()
        });

        assert_eq!(status, CM_ERR_PANIC);
        assert_eq!((out, out_len), ([0u8; 32], 0));
        assert_eq!(exact_out, [0u8; 16]);
        assert!(handle.is_null());
        assert_eq!(flag, 0);
        assert_eq!(engine_state(engine), 4, "패닉 → ErrorCritical 래치");
        assert_eq!(recorded_error(engine.addr()), PANIC_CODE);
        // 잠긴 엔진은 이후 서비스를 거부한다 (게이트).
        let mut n = 0usize;
        let st = unsafe { cm_hight_ctr_encrypt(engine, [1u8; 16].as_ptr(), 16, core::ptr::null(), 0, out.as_mut_ptr(), 32, &mut n) };
        assert_eq!(st, CM_ERR_SERVICE);
        assert_eq!(cm_engine_free(engine), CM_OK);
    }

    #[test]
    fn tokens_are_never_reused_and_never_look_like_aligned_pointers() {
        let a = cm_engine_new();
        assert_eq!(cm_engine_free(a), CM_OK);
        let b = cm_engine_new();
        assert_ne!(a, b);
        assert!(b.addr() > a.addr(), "단조 증가");
        assert_eq!(b.addr() & 0xF, TOKEN_TAG);
        assert!(lookup(a.addr()).is_none());
        assert_eq!(cm_engine_free(b), CM_OK);
    }

    #[test]
    fn claim_rejects_overlap_overflow_and_oversized_regions() {
        let call = Call::new(0);
        assert_eq!(call.claim(0x1000, 16, false), Ok(()));
        assert_eq!(call.claim(0x1008, 16, false), Ok(()), "읽기끼리는 겹쳐도 된다");
        assert_eq!(call.claim(0x100F, 1, true), Err(OVERLAP));
        assert_eq!(call.claim(0x0FF0, 17, true), Err(OVERLAP));
        assert_eq!(call.claim(0x0FF0, 16, true), Ok(()), "맞닿기만 하면 허용");
        assert_eq!(call.claim(0x0FF8, 4, false), Err(OVERLAP), "읽기 ↔ 쓰기");
        assert_eq!(call.claim(0x2000, isize::MAX as usize + 1, false), Err(ARG));
        assert_eq!(call.claim(usize::MAX - 3, 8, false), Err(ARG));
        assert_eq!(call.claim(0xDEAD, 0, true), Ok(()), "길이 0 은 영역이 아니다");
    }

    #[test]
    fn last_error_slots_are_bounded() {
        for token in 1..=(LAST_ERROR_SLOTS + 4) {
            record_error(token, "X");
        }
        assert_eq!(recorded_error(1), "", "가장 오래된 항목부터 밀려난다");
        assert_eq!(recorded_error(LAST_ERROR_SLOTS + 4), "X");
        LAST_ERROR.with(|slots| assert_eq!(slots.borrow().len(), LAST_ERROR_SLOTS));
    }

    // =========================================================================
    // 헤더 ↔ 구현 기계 대조 (F6). 이름만 맞추는 `scripts/check_capi.sh` (b) 를 보완한다.
    //  (i)  헤더의 모든 `#define CM_*` 값 = 그것이 비추는 엔진/ABI 상수.
    //  (ii) 헤더의 모든 원형 = 컴파일러가 본 `extern "C" fn` 의 실제 시그니처
    //       (매개변수 수·순서·포인터 const 여부·정수 폭·반환형). Rust 쪽은 소스 텍스트가
    //       아니라 **타입 시스템** 에서 얻는다 (매크로로 만든 함수도 전개된 그대로).
    // =========================================================================

    const HEADER: &str = include_str!("../include/crypto_module.h");

    /// C 주석 (`/* … */`) 을 지운다.
    fn strip_c_comments(text: &str) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some(start) = rest.find("/*") {
            out.push_str(&rest[..start]);
            let end = rest[start..].find("*/").expect("닫히지 않은 주석");
            out.push(' ');
            rest = &rest[start + end + 2..];
        }
        out.push_str(rest);
        out
    }

    /// 헤더의 `#define CM_NAME value` → (이름, 정수 값). 헤더 가드는 제외.
    fn header_defines(text: &str) -> Vec<(String, i64)> {
        let mut out = Vec::new();
        for line in strip_c_comments(text).lines() {
            let mut words = line.split_whitespace();
            if words.next() != Some("#define") {
                continue;
            }
            let name = words.next().expect("#define 이름").to_string();
            let Some(value) = words.next() else { continue }; // CRYPTO_MODULE_H
            assert!(words.next().is_none(), "{name}: 값 뒤에 토큰이 더 있다");
            let digits = value.trim_matches(|c| c == '(' || c == ')').trim_end_matches('u');
            out.push((name.clone(), digits.parse::<i64>().unwrap_or_else(|_| panic!("{name}: 정수가 아님 `{value}`"))));
        }
        out
    }

    /// 헤더 상수가 비추는 구현 쪽 값 — 엔진 상수에서 **계산** 한다 (숫자를 다시 적지 않는다).
    fn expected_defines() -> Vec<(&'static str, i64)> {
        use crate::core::kbkdf::{KBKDF_MAX_OUTPUT_BYTES, KBKDF_MIN_KEY_BYTES};
        let n = |v: usize| v as i64;
        let wrap = |len: Result<usize, Fail>| n(len.unwrap());
        // 키·공개키·서명 길이는 엔진 API 의 배열 타입에서 얻는다.
        let p256_private = core::mem::size_of_val(&[0u8; 32]); // ecdh_p256_import_private_key(&[u8; 32])
        let _: fn(&CryptoEngine, &[u8; 32]) -> Result<EcdhP256PrivateKey, &'static str> = CryptoEngine::ecdh_p256_import_private_key;
        let p224_private = core::mem::size_of_val(&[0u8; 28]);
        let _: fn(&CryptoEngine, &[u8; 28]) -> Result<EcdhP224PrivateKey, &'static str> = CryptoEngine::ecdh_p224_import_private_key;
        let _: fn(&[u8; 32], &[u8; 32]) -> Result<EcdsaP256Signature, &'static str> = EcdsaP256Signature::from_be;
        let _: fn(&[u8; 32], &[u8; 32]) -> Result<EcdhP256PublicKey, &'static str> = EcdhP256PublicKey::from_be_coords;
        let _: fn(&[u8; 28], &[u8; 28]) -> Result<EcdhP224PublicKey, &'static str> = EcdhP224PublicKey::from_be_coords;
        vec![
            ("CM_ABI_VERSION", CM_ABI_VERSION as i64),
            ("CM_OK", CM_OK as i64),
            ("CM_ERR_NULL_POINTER", CM_ERR_NULL_POINTER as i64),
            ("CM_ERR_INVALID_HANDLE", CM_ERR_INVALID_HANDLE as i64),
            ("CM_ERR_INVALID_ARGUMENT", CM_ERR_INVALID_ARGUMENT as i64),
            ("CM_ERR_BUFFER_TOO_SMALL", CM_ERR_BUFFER_TOO_SMALL as i64),
            ("CM_ERR_OVERLAP", CM_ERR_OVERLAP as i64),
            ("CM_ERR_SERVICE", CM_ERR_SERVICE as i64),
            ("CM_ERR_PANIC", CM_ERR_PANIC as i64),
            ("CM_STATE_POWER_OFF", state_code(ModuleState::PowerOff) as i64),
            ("CM_STATE_POWER_ON_SELF_TEST", state_code(ModuleState::PowerOnSelfTest) as i64),
            ("CM_STATE_IDLE", state_code(ModuleState::Idle) as i64),
            ("CM_STATE_ERROR_CRITICAL", state_code(ModuleState::ErrorCritical) as i64),
            ("CM_ALG_AES", ALG_AES as i64),
            ("CM_ALG_ARIA", ALG_ARIA as i64),
            ("CM_ALG_SEED", ALG_SEED as i64),
            ("CM_ALG_LEA", ALG_LEA as i64),
            ("CM_ALG_HIGHT", ALG_HIGHT as i64),
            ("CM_MODE_ECB", mode_code(Mode::Ecb)),
            ("CM_MODE_CBC_PKCS7", mode_code(Mode::CbcPkcs7)),
            ("CM_MODE_CBC_NOPAD", mode_code(Mode::CbcNopad)),
            ("CM_MODE_CTR", mode_code(Mode::Ctr)),
            ("CM_MODE_OFB", mode_code(Mode::Ofb)),
            ("CM_MODE_CFB", mode_code(Mode::Cfb)),
            ("CM_MODE_CFB1", mode_code(Mode::Cfb1)),
            ("CM_DECRYPT", (0..=1).find(|&c| encrypt_from_code(c) == Some(false)).unwrap() as i64),
            ("CM_ENCRYPT", (0..=1).find(|&c| encrypt_from_code(c) == Some(true)).unwrap() as i64),
            // nonce(12) + tag(16): 키 래핑 블롭과 같은 AES-GCM 매개변수.
            ("CM_GCM_OVERHEAD", n(GCM_OVERHEAD)),
            ("CM_HIGHT_CTR_OVERHEAD", n(HIGHT_CTR_OVERHEAD)),
            ("CM_KDF_MIN_KEY_LEN", n(KBKDF_MIN_KEY_BYTES)),
            ("CM_KDF_MAX_OUTPUT", n(KBKDF_MAX_OUTPUT_BYTES)),
            ("CM_ECDSA_P256_PRIVATE_LEN", n(p256_private)),
            ("CM_ECDSA_P256_SIGNATURE_LEN", n(2 * p256_private)),
            ("CM_P256_PUBLIC_LEN", n(2 * p256_private)),
            ("CM_P256_PRIVATE_LEN", n(p256_private)),
            ("CM_P224_PUBLIC_LEN", n(2 * p224_private)),
            ("CM_P224_PRIVATE_LEN", n(p224_private)),
            ("CM_HYBRID_PUBLIC_KEY_LEN", n(HYBRID_PUBLIC_KEY_BYTES)),
            ("CM_HYBRID_TRANSPORT_LEN", n(HYBRID_TRANSPORT_BYTES)),
            ("CM_HYBRID_SESSION_KEY_LEN", n(HYBRID_KEX_SESSION_KEY_LEN)),
            ("CM_KEY_WRAP_OVERHEAD", n(crate::KEY_WRAP_HEADER_LEN + crate::KEY_WRAP_NONCE_LEN + crate::KEY_WRAP_TAG_LEN)),
            ("CM_P256_WRAPPED_KEY_LEN", wrap(wrapped_len::<EcdhP256PrivateKey>(&()))),
            ("CM_P224_WRAPPED_KEY_LEN", wrap(wrapped_len::<EcdhP224PrivateKey>(&()))),
            ("CM_HYBRID_WRAPPED_KEYPAIR_LEN", wrap(wrapped_len::<HybridResponderKeyPair>(&()))),
        ]
    }

    fn mode_code(mode: Mode) -> i64 {
        (0..=64).find(|&c| mode_from_code(c) == Some(mode)).expect("모드 코드") as i64
    }

    /// 컴파일러가 본 시그니처: [반환형, 매개변수…] 의 타입 이름.
    trait Signature {
        fn types() -> Vec<&'static str>;
    }
    macro_rules! impl_signature {
        ($($arg:ident),*) => {
            impl<R: 'static, $($arg: 'static),*> Signature for unsafe extern "C" fn($($arg),*) -> R {
                fn types() -> Vec<&'static str> {
                    vec![core::any::type_name::<R>(), $(core::any::type_name::<$arg>()),*]
                }
            }
        };
    }
    impl_signature!();
    impl_signature!(A1);
    impl_signature!(A1, A2);
    impl_signature!(A1, A2, A3);
    impl_signature!(A1, A2, A3, A4);
    impl_signature!(A1, A2, A3, A4, A5);
    impl_signature!(A1, A2, A3, A4, A5, A6);
    impl_signature!(A1, A2, A3, A4, A5, A6, A7);
    impl_signature!(A1, A2, A3, A4, A5, A6, A7, A8);
    impl_signature!(A1, A2, A3, A4, A5, A6, A7, A8, A9);
    impl_signature!(A1, A2, A3, A4, A5, A6, A7, A8, A9, A10);
    impl_signature!(A1, A2, A3, A4, A5, A6, A7, A8, A9, A10, A11);
    impl_signature!(A1, A2, A3, A4, A5, A6, A7, A8, A9, A10, A11, A12);
    impl_signature!(A1, A2, A3, A4, A5, A6, A7, A8, A9, A10, A11, A12, A13);
    impl_signature!(A1, A2, A3, A4, A5, A6, A7, A8, A9, A10, A11, A12, A13, A14);

    fn types_of<F: Signature>(_: F) -> Vec<&'static str> {
        F::types()
    }

    /// 모든 export 의 (이름, 실제 시그니처). `_` 의 수 = 매개변수 수 — 틀리면 컴파일되지 않는다.
    /// (안전한 `extern "C" fn` 도 unsafe 함수 포인터로 강제 변환된다.)
    fn exported_signatures() -> Vec<(&'static str, Vec<&'static str>)> {
        macro_rules! sig {
            ($($name:ident($($arg:tt),*);)*) => {
                vec![$((stringify!($name), types_of($name as unsafe extern "C" fn($($arg),*) -> _))),*]
            };
        }
        sig! {
            cm_abi_version();
            cm_engine_new();
            cm_engine_free(_);
            cm_power_on(_);
            cm_state(_, _);
            cm_last_error(_, _, _, _);
            cm_cipher(_, _, _, _, _, _, _, _, _, _, _, _, _, _);
            cm_aes256_key_import(_, _, _, _);
            cm_aes256_key_free(_);
            cm_aes256_gcm_encrypt(_, _, _, _, _, _, _);
            cm_aes256_gcm_decrypt(_, _, _, _, _, _, _);
            cm_gcm_encrypt(_, _, _, _, _, _, _, _, _);
            cm_gcm_decrypt(_, _, _, _, _, _, _, _, _);
            cm_hight_ctr_encrypt(_, _, _, _, _, _, _, _);
            cm_kdf_derive(_, _, _, _, _, _, _, _, _);
            cm_shared_secret_derive(_, _, _, _, _, _, _, _);
            cm_shared_secret_free(_);
            cm_ecdsa_p256_sign(_, _, _, _, _, _, _, _, _, _, _);
            cm_ecdsa_p256_verify(_, _, _, _, _, _, _, _);
            cm_ecdh_p256_keygen(_, _, _, _, _);
            cm_ecdh_p256_key_import(_, _, _, _);
            cm_ecdh_p256_validate_public_key(_, _, _);
            cm_ecdh_p256_agree(_, _, _, _, _);
            cm_ecdh_p256_key_free(_);
            cm_ecdh_p224_keygen(_, _, _, _, _);
            cm_ecdh_p224_key_import(_, _, _, _);
            cm_ecdh_p224_validate_public_key(_, _, _);
            cm_ecdh_p224_agree(_, _, _, _, _);
            cm_ecdh_p224_key_free(_);
            cm_dh_params_new(_, _, _, _, _, _, _, _);
            cm_dh_params_free(_);
            cm_dh_keygen(_, _, _, _, _, _);
            cm_dh_key_import(_, _, _, _, _);
            cm_dh_validate_public_key(_, _, _, _);
            cm_dh_agree(_, _, _, _, _, _);
            cm_dh_key_free(_);
            cm_hybrid_kex_responder_keygen(_, _, _, _, _);
            cm_hybrid_kex_initiator_encapsulate(_, _, _, _, _, _, _, _, _, _, _);
            cm_hybrid_kex_responder_decapsulate(_, _, _, _, _, _, _, _, _);
            cm_hybrid_keypair_free(_);
            cm_ecdh_p256_key_wrap(_, _, _, _, _, _, _, _);
            cm_ecdh_p256_key_unwrap(_, _, _, _, _, _, _);
            cm_ecdh_p224_key_wrap(_, _, _, _, _, _, _, _);
            cm_ecdh_p224_key_unwrap(_, _, _, _, _, _, _);
            cm_dh_key_wrap(_, _, _, _, _, _, _, _, _);
            cm_dh_key_unwrap(_, _, _, _, _, _, _, _);
            cm_hybrid_keypair_wrap(_, _, _, _, _, _, _, _);
            cm_hybrid_keypair_unwrap(_, _, _, _, _, _, _);
        }
    }

    /// C 타입 (이름 떼어 낸 뒤) → Rust 타입 이름. 모르는 타입은 `Err`.
    fn c_type_to_rust(c_type: &str) -> Result<String, String> {
        let tokens: Vec<&str> = c_type.split_whitespace().collect();
        let stars = tokens.iter().filter(|t| **t == "*").count();
        let is_const = tokens.contains(&"const");
        let base: Vec<&str> = tokens.iter().copied().filter(|t| *t != "*" && *t != "const").collect();
        let [base] = base[..] else { return Err(format!("해석할 수 없는 C 타입 `{c_type}`")) };
        let base = match base {
            "void" => "()".to_string(),
            "uint8_t" => "u8".into(),
            "int32_t" => "i32".into(),
            "uint32_t" => "u32".into(),
            "size_t" => "usize".into(),
            "char" => core::any::type_name::<c_char>().into(),
            "CmEngine" => core::any::type_name::<CmEngine>().into(),
            "CmAesKey" => core::any::type_name::<CmAesKey>().into(),
            "CmEcdhP256Key" => core::any::type_name::<CmEcdhP256Key>().into(),
            "CmEcdhP224Key" => core::any::type_name::<CmEcdhP224Key>().into(),
            "CmDhParams" => core::any::type_name::<CmDhParams>().into(),
            "CmDhKey" => core::any::type_name::<CmDhKey>().into(),
            "CmSharedSecret" => core::any::type_name::<CmSharedSecret>().into(),
            "CmHybridKeyPair" => core::any::type_name::<CmHybridKeyPair>().into(),
            other => return Err(format!("모르는 C 타입 `{other}`")),
        };
        // const 는 가장 안쪽 (가리켜지는 값) 에만 쓰인다: `const uint8_t *` → `*const u8`.
        let mut out = base;
        for level in 0..stars {
            out = format!("{} {out}", if level == 0 && is_const { "*const" } else { "*mut" });
        }
        if is_const && stars == 0 {
            return Err(format!("값 매개변수의 const `{c_type}`"));
        }
        Ok(out)
    }

    /// 헤더의 함수 원형 → (이름, [반환형, 매개변수…]) (Rust 타입 이름으로 정규화).
    fn header_prototypes(text: &str) -> Result<Vec<(String, Vec<String>)>, String> {
        // `*` 를 독립 토큰으로 만들고, 전처리 지시문·typedef·extern "C" 줄을 뺀다.
        let code: String = strip_c_comments(text)
            .lines()
            .filter(|l| !l.trim_start().starts_with('#') && !l.contains("extern \"C\"") && !l.trim_start().starts_with("typedef"))
            .collect::<Vec<_>>()
            .join(" ")
            .replace('*', " * ");
        let mut out = Vec::new();
        for statement in code.split(';') {
            let statement = statement.trim().trim_matches(|c| c == '{' || c == '}').trim();
            if statement.is_empty() {
                continue;
            }
            let open = statement.find('(').ok_or_else(|| format!("원형이 아닌 문장 `{statement}`"))?;
            let close = statement.rfind(')').ok_or_else(|| format!("닫는 괄호 없음 `{statement}`"))?;
            let head: Vec<&str> = statement[..open].split_whitespace().collect();
            let (name, ret) = head.split_last().ok_or_else(|| format!("이름 없음 `{statement}`"))?;
            let mut types = vec![c_type_to_rust(&ret.join(" "))?];
            let params = statement[open + 1..close].trim();
            if params != "void" {
                for param in params.split(',') {
                    let words: Vec<&str> = param.split_whitespace().collect();
                    // 마지막 토큰 = 매개변수 이름 (헤더는 모든 매개변수에 이름을 붙인다).
                    let (pname, ty) = words.split_last().ok_or_else(|| format!("{name}: 빈 매개변수"))?;
                    if ty.is_empty() || *pname == "*" {
                        return Err(format!("{name}: 이름 없는 매개변수 `{param}`"));
                    }
                    types.push(c_type_to_rust(&ty.join(" "))?);
                }
            }
            out.push((name.to_string(), types));
        }
        Ok(out)
    }

    /// 헤더 전문을 구현과 대조해 불일치 목록을 돌려준다 (비어 있으면 일치).
    fn header_mismatches(header: &str) -> Vec<String> {
        let mut problems = Vec::new();

        // (i) 상수 — 양방향.
        let defined = header_defines(header);
        let expected = expected_defines();
        for (name, value) in &defined {
            match expected.iter().find(|(n, _)| n == name) {
                Some((_, want)) if want == value => {}
                Some((_, want)) => problems.push(format!("#define {name} = {value}, 구현은 {want}")),
                None => problems.push(format!("#define {name}: 대조할 구현 상수가 없다 (표에 추가할 것)")),
            }
        }
        for (name, _) in &expected {
            if defined.iter().filter(|(n, _)| n == name).count() != 1 {
                problems.push(format!("#define {name}: 헤더에 정확히 한 번 있어야 한다"));
            }
        }

        // (ii) 원형 — 양방향.
        let declared = match header_prototypes(header) {
            Ok(d) => d,
            Err(e) => return vec![format!("헤더 원형 해석 실패: {e}")],
        };
        let exported = exported_signatures();
        for (name, c_types) in &declared {
            match exported.iter().find(|(n, _)| n == name) {
                None => problems.push(format!("{name}: 헤더에만 있다")),
                Some((_, rust_types)) => {
                    let rust_types: Vec<String> = rust_types.iter().map(|t| t.to_string()).collect();
                    if &rust_types != c_types {
                        problems.push(format!("{name}: 헤더 {c_types:?} ≠ 구현 {rust_types:?}"));
                    }
                }
            }
        }
        for (name, _) in &exported {
            if declared.iter().filter(|(n, _)| n == name).count() != 1 {
                problems.push(format!("{name}: 헤더에 정확히 한 번 선언돼야 한다"));
            }
        }
        problems
    }

    #[test]
    fn header_constants_and_prototypes_match_the_implementation() {
        let problems = header_mismatches(HEADER);
        assert!(problems.is_empty(), "include/crypto_module.h 가 구현과 다르다:\n{}", problems.join("\n"));
        // 공허한 통과가 아님: 실제로 48 개 원형과 모든 상수를 읽었다.
        assert_eq!(header_prototypes(HEADER).unwrap().len(), 48);
        assert_eq!(exported_signatures().len(), 48);
        assert_eq!(header_defines(HEADER).len(), expected_defines().len());
        // 정규화 예: 실제 시그니처가 기대한 꼴로 읽힌다.
        let kdf = &exported_signatures().into_iter().find(|(n, _)| *n == "cm_kdf_derive").unwrap().1;
        assert_eq!(kdf[0], "i32");
        assert_eq!((kdf[2], kdf[3], kdf[8], kdf[9]), ("*const u8", "usize", "*mut u8", "usize"));
    }

    /// 대조기 자체의 변이 시험 — 헤더를 한 군데씩 틀리게 고치면 반드시 잡혀야 한다.
    #[test]
    fn header_check_detects_every_kind_of_drift() {
        let mutate = |from: &str, to: &str| -> Vec<String> {
            assert_eq!(HEADER.matches(from).count(), 1, "변이 대상이 헤더에 정확히 한 번 있어야 한다: {from}");
            header_mismatches(&HEADER.replace(from, to))
        };
        let caught = |problems: Vec<String>, needle: &str| {
            assert!(problems.iter().any(|p| p.contains(needle)), "`{needle}` 불일치를 잡지 못함: {problems:?}");
        };

        // 매개변수 두 개의 순서 바꿈 (길이 ↔ 포인터, 핸들 ↔ 핸들).
        caught(mutate("const uint8_t *ki, size_t ki_len,", "size_t ki_len, const uint8_t *ki,"), "cm_kdf_derive");
        caught(
            mutate("int32_t cm_dh_agree(CmEngine *engine, CmDhParams *params, CmDhKey *key,", "int32_t cm_dh_agree(CmEngine *engine, CmDhKey *key, CmDhParams *params,"),
            "cm_dh_agree",
        );
        // 포인터 const 여부.
        caught(mutate("int32_t cm_ecdh_p256_validate_public_key(CmEngine *engine,\n                                         const uint8_t *pub,", "int32_t cm_ecdh_p256_validate_public_key(CmEngine *engine,\n                                         uint8_t *pub,"), "cm_ecdh_p256_validate_public_key");
        // 정수 폭 / 반환형.
        caught(mutate("int32_t cm_state(CmEngine *engine, int32_t *out_state);", "int32_t cm_state(CmEngine *engine, uint32_t *out_state);"), "cm_state");
        caught(mutate("uint32_t cm_abi_version(void);", "int32_t cm_abi_version(void);"), "cm_abi_version");
        // 매개변수 빠짐 / 더해짐, 핸들 종류, 간접 단계.
        caught(mutate("int32_t cm_power_on(CmEngine *engine);", "int32_t cm_power_on(CmEngine *engine, int32_t flags);"), "cm_power_on");
        caught(mutate("int32_t cm_dh_key_free(CmDhKey *key);", "int32_t cm_dh_key_free(CmDhParams *key);"), "cm_dh_key_free");
        caught(mutate("int32_t cm_dh_params_free(CmDhParams *params);", "int32_t cm_dh_params_free(CmDhParams **params);"), "cm_dh_params_free");
        // 선언 빠짐 / 구현에 없는 선언.
        caught(mutate("int32_t cm_hybrid_keypair_free(CmHybridKeyPair *keypair);", ""), "cm_hybrid_keypair_free");
        caught(mutate("int32_t cm_shared_secret_free(CmSharedSecret *secret);", "int32_t cm_shared_secret_free(CmSharedSecret *secret);\nint32_t cm_bogus(void);"), "cm_bogus");
        // 상수 값 / 대조표에 없는 상수 / 빠진 상수.
        caught(mutate("#define CM_KDF_MIN_KEY_LEN          16", "#define CM_KDF_MIN_KEY_LEN          14"), "CM_KDF_MIN_KEY_LEN");
        caught(mutate("#define CM_KEY_WRAP_OVERHEAD            30", "#define CM_KEY_WRAP_OVERHEAD            28"), "CM_KEY_WRAP_OVERHEAD");
        caught(mutate("#define CM_STATE_ERROR_CRITICAL       4", "#define CM_STATE_ERROR_CRITICAL       3"), "CM_STATE_ERROR_CRITICAL");
        caught(mutate("#define CM_ERR_PANIC             (-7)", "#define CM_ERR_PANIC             (-8)"), "CM_ERR_PANIC");
        caught(mutate("#define CM_DECRYPT 0", "#define CM_DECRYPT 0\n#define CM_NEW_LIMIT 5"), "CM_NEW_LIMIT");
        caught(mutate("#define CM_P224_WRAPPED_KEY_LEN         58\n", ""), "CM_P224_WRAPPED_KEY_LEN");
    }
}
