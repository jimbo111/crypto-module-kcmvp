//! ML-KEM (FIPS 203, Module-Lattice-Based KEM) thin wrappers — **3 parameter sets**.
//!
//! ⚠️ **본 모듈은 KCMVP boundary 외부**. NCSC 검증대상 등재 전까지 root crate 와 분리.
//!
//! ## 모듈 구조
//!
//! ```text
//! ml_kem::
//!   ├── MlKemSharedSecret      ← param-independent, 항상 32 byte
//!   ├── mlkem512::*             ← FIPS 203 §7 ML-KEM-512  (cat 1, 128-bit)
//!   ├── mlkem768::*             ← FIPS 203 §7 ML-KEM-768  (cat 3, 192-bit, 범용)
//!   └── mlkem1024::*            ← FIPS 203 §7 ML-KEM-1024 (cat 5, 256-bit)
//! ```
//!
//! 각 sub-module 은 동일 API 표면 — `EncKey`, `DecKey`, `Ciphertext`, `EK_BYTES`,
//! `CT_BYTES`, `keygen_from_seed`, `encap_from_message`, `decap`, `pct`,
//! `ek_to_bytes`, `ct_to_bytes`, `ek_from_bytes`, `ct_from_bytes`. 매크로
//! `impl_mlkem_param!` 로 코드 중복 회피.
//!
//! ## 결정성 API 채택 이유
//!
//! `ml-kem` v0.3 의 두 keygen 경로 중 **결정적 경로만** 노출:
//!   - `DecapsulationKey::from_seed(Seed64)` — FIPS 203 §7.1 Algorithm 16
//!   - `EncapsulationKey::encapsulate_deterministic(&B32)` — §7.2 Algorithm 17
//! 호출자가 외부 RNG/DRBG 에서 seed/message 추출 → 결정적 함수 호출 → byte-exact 검증.
//! 결정적 API 는 upstream 의 RNG trait 버전에 묶이지 않는다 (ml-kem 0.3 의 randomized
//! 경로는 `rand_core` 0.10 의 RNG 를 요구) + KCMVP §7.10 자가시험 결정성 보장.
//!
//! ## 보안
//! - `ml-kem` `zeroize` feature 활성 → `DecapsulationKey` Drop 시 비밀 자료 정리.
//! - `DecKey` 는 키 본문을 힙 (`Box`) 에 둔다 — move 는 포인터만 옮긴다. keygen 중
//!   upstream 이 스택에 만드는 사본 (하위 프레임) 은 safe Rust 로 닿을 수 없어 남는다.
//! - `MlKemSharedSecret` 도 `ZeroizeOnDrop` + 상수시간 PartialEq + redact Debug.
//! - FO 변환 implicit rejection 보존 — invalid ct → deterministic random ss (FIPS 203 §7.3).
//!
//! ## 회귀 잠금 과 NIST ACVP
//!
//! 각 sub-module 의 `tests::upstream_regression_lock_in` 은 **NIST 벡터가 아니다** —
//! 고정 seed/m 에 대해 본 crate (RustCrypto `ml-kem` v0.3) 가 낸 출력의 일부
//! (ek/ct 첫 16 byte + ss 32 byte) 를 그대로 채록해 잠근 것으로, upstream 출력이
//! 바뀌면 검출하는 용도다. 표준 적합성의 근거는 별도 integration test
//! `tests/cross_check_nist_acvp.rs` (feature `nist-acvp-vectors`) 의 NIST ACVP
//! keyGen / encapsulation / encapsulationKeyCheck 벡터 대조다.
//!
//! ## `DecKey` 내부 필드 비공개 (S-9)
//!
//! `DecKey` 의 내부 `DecapsulationKey` 는 비공개 필드다 (3 param set 공통 매크로).
//! 아래 두 doctest 는 한 쌍 — 첫째는 같은 import/keygen 이 정상 컴파일됨을,
//! 둘째는 `.0` 접근만 추가하면 컴파일이 거부됨 (E0616) 을 고정한다.
//!
//! ```
//! use crypto_module_pqc_pending::ml_kem::mlkem768;
//! let (dk, _ek) = mlkem768::keygen_from_seed(&[0u8; 64]).unwrap();
//! let _ = &dk;
//! ```
//!
//! ```compile_fail,E0616
//! use crypto_module_pqc_pending::ml_kem::mlkem768;
//! let (dk, _ek) = mlkem768::keygen_from_seed(&[0u8; 64]).unwrap();
//! let _ = &dk.0;
//! ```

use zeroize::{Zeroize, ZeroizeOnDrop};

// ===========================================================================
// SharedSecret — 3 param set 공통 (FIPS 203: SharedKey = 32 byte 고정).
// ===========================================================================

/// ML-KEM SharedSecret (32 bytes, FIPS 203 §6 SharedKeySize). Drop 시 zeroize, 상수시간 비교.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKemSharedSecret {
    bytes: [u8; 32],
}

impl MlKemSharedSecret {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl PartialEq for MlKemSharedSecret {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq_32(&self.bytes, &other.bytes)
    }
}
impl Eq for MlKemSharedSecret {}

// 비밀 자료 — Debug 출력에서 byte 노출 금지.
impl core::fmt::Debug for MlKemSharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MlKemSharedSecret([REDACTED 32B])")
    }
}

/// 상수시간 32-byte 비교 — 모든 sub-module 의 SharedSecret 비교에 사용.
fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut acc: u8 = 0;
    for i in 0..32 {
        acc |= a[i] ^ b[i];
    }
    // 컴파일러가 누적 OR 를 조기 종료 비교로 되돌리지 못하게 배리어를 둔다
    // — root crate `core::ml_kem` 의 동일 helper 와 같은 정책 (F5).
    core::hint::black_box(acc) == 0
}

// ===========================================================================
// 매크로 — 3 param set 동일 API 표면 생성.
// ===========================================================================

/// `impl_mlkem_param!(mod_name, ParamType, EkSizeNum, EkSizeTypenum, CtSizeNum, label,
///                     err_seed, err_msg, err_ek_len, err_ek_invalid, err_ct_len, err_pct)`
///
/// 인자 (12 개):
/// - `mod_name`        : sub-module 이름 (예: `mlkem512`)
/// - `ParamType`       : `ml_kem::MlKem512` 같은 marker type
/// - `EkSizeNum`       : usize encapsulation key byte 길이 (예: 800)
/// - `EkSizeTypenum`   : `ml_kem::array::sizes::U800` 같은 typenum
/// - `CtSizeNum`       : usize ciphertext byte 길이 (예: 768)
/// - `label`           : 문자열 라벨 (docstring 용, 예: "ML-KEM-512")
/// - `err_seed`        : seed 길이 오류 문자열 — 입력이 `&[u8; 64]` 라 **도달 불가**
/// - `err_msg`         : message 길이 오류 문자열 — 입력이 `&[u8; 32]` 라 **도달 불가**
/// - `err_ek_len`      : ek 길이 오류 문자열 (예: "MLKEM512_EK_LEN")
/// - `err_ek_invalid`  : ek 의미 검증 (FIPS 203 §7.2 modulus check) 실패 문자열
/// - `err_ct_len`      : ciphertext 길이 오류 문자열 (길이 확인 뒤의 도달 불가 변환
///                       실패도 이 문자열로 매핑)
/// - `err_pct`         : PCT 불일치 문자열
macro_rules! impl_mlkem_param {
    (
        $mod_name:ident,
        $param:path,
        $ek_size:expr,
        $ek_size_typenum:path,
        $ct_size:expr,
        $label:literal,
        $err_seed:literal,
        $err_msg:literal,
        $err_ek_len:literal,
        $err_ek_invalid:literal,
        $err_ct_len:literal,
        $err_pct:literal
    ) => {
        #[doc = concat!("FIPS 203 ", $label, " thin wrapper. ")]
        #[doc = "결정적 keygen + encap, FO implicit rejection 보존, PCT helper 제공."]
        pub mod $mod_name {
            use super::MlKemSharedSecret;
            use ml_kem::{
                kem::{Decapsulate, KeyExport},
                Ciphertext as MlKemCt, B32, Seed,
            };

            type DkInner = ml_kem::DecapsulationKey<$param>;
            type EkInner = ml_kem::EncapsulationKey<$param>;

            /// EncapsulationKey wrapper. 공개 자료 — Clone 안전.
            #[derive(Clone)]
            pub struct EncKey(pub EkInner);

            /// DecapsulationKey wrapper. **CSP** — Drop 시 ml-kem zeroize feature 가 정리.
            /// **S-9**: 내부 필드는 **비공개** — `pub` 이면 호출자가 upstream
            /// `DecapsulationKey` 에 직접 접근해 `to_seed()` 로 d∥z seed 를 꺼내거나,
            /// `Clone`/`Debug` 로 CSP 사본·출력을 만들거나, 검증 없는 `from_expanded`
            /// 키를 감쌀 수 있다. wrapper 자체도 `Clone`/`Debug`/`PartialEq` 를
            /// 구현하지 않는다. (`EncKey` 는 공개 자료라 그대로 둔다.)
            ///
            /// 키 본문은 **힙** 에 둔다 (`Box`) — inline 이면 move (반환 튜플, 호출자의
            /// 이동) 마다 키 전체가 memcpy 되고 원본은 소거되지 않는다. `Box` 는 포인터만
            /// 옮기며, Drop 시 upstream 의 소거 `Drop` 이 해제 **전에** 실행된다.
            pub struct DecKey(Box<DkInner>);

            #[cfg(test)]
            impl DecKey {
                // 시험용 — 키 본문의 힙 주소.
                pub(crate) fn heap_addr(&self) -> usize {
                    &*self.0 as *const DkInner as usize
                }
            }

            /// Ciphertext alias.
            pub type Ciphertext = MlKemCt<$param>;

            /// EncapsulationKey 직렬화 길이.
            pub const EK_BYTES: usize = $ek_size;
            /// Ciphertext 직렬화 길이.
            pub const CT_BYTES: usize = $ct_size;

            // upstream keygen 결과를 곧바로 힙에 넣는다. upstream 은 키를 값으로 돌려주므로
            // 스택 사본 (조립된 키 1 벌 + `generate` 의 반환 튜플) 은 피할 수 없다. 별도
            // 함수로 두어 그 사본이 이 함수의 (반환과 함께 죽는) 프레임에만 남고
            // `keygen_from_seed` 와 호출자의 프레임에는 키가 올라가지 않게 한다.
            #[inline(never)]
            fn dk_from_seed(seed: Seed) -> Box<DkInner> {
                Box::new(DkInner::from_seed(seed))
            }

            /// 결정적 keygen — `seed = d(32) ∥ z(32)` 64 byte 호출자 주입.
            /// FIPS 203 §7.1 Algorithm 16. 동일 seed → 동일 (dk, ek).
            ///
            /// ⚠️ seed 는 비밀 자료 — 호출자가 사용 후 즉시 zeroize 책임.
            pub fn keygen_from_seed(seed: &[u8; 64]) -> Result<(DecKey, EncKey), &'static str> {
                // `&[u8; 64]` 입력이라 이 변환은 실패하지 않는다 (`$err_seed` 는 도달 불가).
                let mut seed_arr: Seed = Seed::try_from(&seed[..]).map_err(|_| $err_seed)?;
                let dk_inner: Box<DkInner> = dk_from_seed(seed_arr);
                // d∥z 의 래퍼 소유 사본 소거 (`Seed` 는 `Copy` — 값 전달 뒤에도 원본이 남는다).
                let seed_bytes: &mut [u8] = seed_arr.as_mut();
                zeroize::Zeroize::zeroize(seed_bytes);
                let ek_inner = dk_inner.encapsulation_key().clone();
                Ok((DecKey(dk_inner), EncKey(ek_inner)))
            }

            /// 결정적 encap — `m` 32-byte uniformly random 호출자 주입.
            /// FIPS 203 §7.2 Algorithm 17. 동일 (ek, m) → 동일 (ct, ss).
            ///
            /// 보안 주의: `m` 이 uniformly random 이 아니면 catastrophic failure.
            /// KCMVP DRBG (SP 800-90A) 출력은 안전.
            pub fn encap_from_message(
                ek: &EncKey,
                m: &[u8; 32],
            ) -> Result<(Ciphertext, MlKemSharedSecret), &'static str> {
                // `&[u8; 32]` 입력이라 이 변환은 실패하지 않는다 (`$err_msg` 는 도달 불가).
                let mut m_arr: B32 = B32::try_from(&m[..]).map_err(|_| $err_msg)?;
                let (ct, mut ss_inner) = ek.0.encapsulate_deterministic(&m_arr);
                // S-9: 메시지 m (ss 와 동등한 비밀) 과 upstream ss 의 로컬 사본을 소거
                // — root crate 의 `core::ml_kem` 과 동일 정책. guard 의 Drop 은 반환값이
                // 기록된 **뒤** 에 실행되므로, ss 를 별도 `[u8; 32]` 로컬 (Copy — 값으로
                // 넘긴 뒤 원본이 스택에 잔류) 에 받아 둘 필요가 없다.
                // (decap 과 달리 `black_box` 배리어는 두지 않는다 — release 기계어에서
                //  배리어가 (ct, ss) 튜플 전체를 스택 임시 영역에 한 번 더 만들게 한다.)
                let _m_guard = super::WipeOnDrop(m_arr.as_mut_slice());
                let ss = super::WipeOnDrop(ss_inner.as_mut_slice());
                Ok((ct, MlKemSharedSecret::__from_slice(ss.0)))
            }

            /// Decapsulation — FIPS 203 §7.3. FO implicit rejection 보존
            /// (invalid ct → deterministic random ss, 명시적 에러 없음).
            pub fn decap(dk: &DecKey, ct: &Ciphertext) -> Result<MlKemSharedSecret, &'static str> {
                let mut ss_inner = dk.0.decapsulate(ct);
                // S-9: upstream ss 로컬 사본은 guard 가 반환값 기록 뒤에 소거.
                // `black_box` 는 ss 버퍼의 주소를 불투명하게 만들어, 컴파일러가 ss 를
                // 레지스터로 전달(forward) 하지 못하고 guard 가 소거할 바로 그 메모리에서
                // 읽게 한다 (소거가 SROA 로 분리된 죽은 슬롯에 떨어지는 것을 방지).
                let ss = super::WipeOnDrop(core::hint::black_box(&mut ss_inner).as_mut_slice());
                Ok(MlKemSharedSecret::__from_slice(ss.0))
            }

            /// PCT helper — 호출자가 keygen 직후 1회 호출. 실패 시 키쌍 폐기.
            ///
            /// `pct_message` 는 32-byte random — 호출자 제공.
            pub fn pct(
                dk: &DecKey,
                ek: &EncKey,
                pct_message: &[u8; 32],
            ) -> Result<(), &'static str> {
                let (ct, ss_enc) = encap_from_message(ek, pct_message)?;
                let ss_dec = decap(dk, &ct)?;
                if ss_enc != ss_dec {
                    return Err($err_pct);
                }
                Ok(())
            }

            /// EncapsulationKey 직렬화.
            pub fn ek_to_bytes(ek: &EncKey) -> Vec<u8> {
                ek.0.to_bytes().to_vec()
            }

            /// Ciphertext 직렬화.
            pub fn ct_to_bytes(ct: &Ciphertext) -> Vec<u8> {
                ct.to_vec()
            }

            /// Wire format → `EncKey`. 길이 + ml-kem `EncapsulationKey::new` 의미 검증.
            pub fn ek_from_bytes(bytes: &[u8]) -> Result<EncKey, &'static str> {
                if bytes.len() != EK_BYTES {
                    return Err($err_ek_len);
                }
                let arr: ml_kem::array::Array<u8, $ek_size_typenum> =
                    ml_kem::array::Array::try_from(bytes).map_err(|_| $err_ek_len)?;
                let inner = ml_kem::EncapsulationKey::<$param>::new(&arr)
                    .map_err(|_| $err_ek_invalid)?;
                Ok(EncKey(inner))
            }

            /// Wire format → `Ciphertext`. 길이 + ml-kem upstream try_from.
            pub fn ct_from_bytes(bytes: &[u8]) -> Result<Ciphertext, &'static str> {
                if bytes.len() != CT_BYTES {
                    return Err($err_ct_len);
                }
                // 위에서 길이를 확인했으므로 이 변환은 실패하지 않는다 (같은 길이의 모든
                // byte 열이 유효한 ciphertext). 도달 불가 경로는 같은 길이 에러로 매핑.
                MlKemCt::<$param>::try_from(bytes).map_err(|_| $err_ct_len)
            }
        }
    };
}

// Drop 시 대상 버퍼를 소거하는 guard — sub-module 의 encap/decap 이 upstream 이
// 돌려준 ss / 메시지 m 로컬 사본에 건다. Drop 은 반환식 평가 뒤에 실행되므로
// "반환값에 복사 → 원본 소거" 순서가 보장되고, panic unwind 경로에서도 소거된다.
struct WipeOnDrop<'a>(&'a mut [u8]);

impl Drop for WipeOnDrop<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

// 비밀 `[u8; 32]` 를 값으로 받는 생성자 (`__new(bytes)`) 는 두지 않는다 — 배열은 Copy 라
// 호출 측 스택에 소거되지 않는 사본이 남는다 (release 디스어셈블리로 확인).
// `__from_slice` 는 항상 인라인되어 반환값 자리에 직접 복사한다. `src` 는 32 byte 여야
// 한다 (호출부는 모두 upstream 의 고정 길이 32 byte 배열).
impl MlKemSharedSecret {
    #[inline(always)]
    fn __from_slice(src: &[u8]) -> Self {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(src);
        Self { bytes }
    }
}

// ===========================================================================
// 3 param set instantiation.
// ===========================================================================

impl_mlkem_param!(
    mlkem512,
    ml_kem::MlKem512,
    800,
    ml_kem::array::sizes::U800,
    768,
    "ML-KEM-512",
    "MLKEM512_SEED_LEN",
    "MLKEM512_M_LEN",
    "MLKEM512_EK_LEN",
    "MLKEM512_EK_INVALID",
    "MLKEM512_CT_LEN",
    "MLKEM512_PCT_FAIL"
);

impl_mlkem_param!(
    mlkem768,
    ml_kem::MlKem768,
    1184,
    ml_kem::array::sizes::U1184,
    1088,
    "ML-KEM-768",
    "MLKEM768_SEED_LEN",
    "MLKEM768_M_LEN",
    "MLKEM768_EK_LEN",
    "MLKEM768_EK_INVALID",
    "MLKEM768_CT_LEN",
    "MLKEM768_PCT_FAIL"
);

impl_mlkem_param!(
    mlkem1024,
    ml_kem::MlKem1024,
    1568,
    ml_kem::array::sizes::U1568,
    1568,
    "ML-KEM-1024",
    "MLKEM1024_SEED_LEN",
    "MLKEM1024_M_LEN",
    "MLKEM1024_EK_LEN",
    "MLKEM1024_EK_INVALID",
    "MLKEM1024_CT_LEN",
    "MLKEM1024_PCT_FAIL"
);

// ===========================================================================
// Tests — 결정적 round-trip + size invariants + PCT + ek/ct 디코딩 거부 + 회귀 잠금.
//
// 매 sub-module 마다 동일 패턴 11 tests + 1 회귀 잠금 (self-captured) = 12 tests.
// 합계 37 tests (3 param × 12 + 상수시간 비교 1).
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// Tests are organized per sub-module via macro `mlkem_test_block!`.
    /// 각 block 은 독립 mod 로 분리되어 test 이름 충돌 없음.
    macro_rules! mlkem_test_block {
        (
            $test_mod:ident,
            $sub:ident,
            $ek_size:expr,
            $ct_size:expr,
            $kat_seed:expr,
            $kat_m:expr,
            $expected_ek_first16:expr,
            $expected_ct_first16:expr,
            $expected_ss:expr,
            $err_pct:literal,
            $err_ek_len:literal,
            $err_ct_len:literal,
            $err_ek_invalid:literal
        ) => {
            mod $test_mod {
                use super::super::*;
                use super::super::$sub;

                const KAT_SEED: [u8; 64] = $kat_seed;
                const KAT_M: [u8; 32] = $kat_m;

                #[test]
                fn deterministic_round_trip() {
                    let (dk, ek) = $sub::keygen_from_seed(&KAT_SEED).unwrap();
                    let (ct, ss_a) = $sub::encap_from_message(&ek, &KAT_M).unwrap();
                    let ss_b = $sub::decap(&dk, &ct).unwrap();
                    assert_eq!(ss_a, ss_b);
                }

                #[test]
                fn distinct_seeds_yield_distinct_eks() {
                    let (_dk1, ek1) = $sub::keygen_from_seed(&KAT_SEED).unwrap();
                    let mut s2 = KAT_SEED;
                    s2[0] ^= 0xFF;
                    let (_dk2, ek2) = $sub::keygen_from_seed(&s2).unwrap();
                    assert_ne!($sub::ek_to_bytes(&ek1), $sub::ek_to_bytes(&ek2));
                }

                #[test]
                fn fo_implicit_rejection_on_modified_ct() {
                    let (dk, ek) = $sub::keygen_from_seed(&KAT_SEED).unwrap();
                    let (ct, ss_orig) = $sub::encap_from_message(&ek, &KAT_M).unwrap();
                    // Re-encode → mutate first byte → re-decode.
                    let mut ct_bytes = $sub::ct_to_bytes(&ct);
                    ct_bytes[0] ^= 0x01;
                    let ct_bad = $sub::ct_from_bytes(&ct_bytes).expect("동일 길이 ct 재구성");
                    let ss_bad = $sub::decap(&dk, &ct_bad).unwrap();
                    assert_ne!(ss_orig, ss_bad);
                }

                #[test]
                fn pct_passes_consistent_pair() {
                    let (dk, ek) = $sub::keygen_from_seed(&KAT_SEED).unwrap();
                    $sub::pct(&dk, &ek, &KAT_M).expect("PCT 통과");
                }

                #[test]
                fn pct_fails_for_mismatched_pair() {
                    let (dk1, _) = $sub::keygen_from_seed(&KAT_SEED).unwrap();
                    let mut s2 = KAT_SEED;
                    s2[0] ^= 0xFF;
                    let (_, ek2) = $sub::keygen_from_seed(&s2).unwrap();
                    match $sub::pct(&dk1, &ek2, &KAT_M) {
                        Err(e) => assert_eq!(e, $err_pct),
                        Ok(_) => panic!("mismatched pair PCT must fail"),
                    }
                }

                // DecKey 는 힙 핸들 — move 가 키 본문을 복사하지 않는다.
                #[test]
                fn dec_key_move_keeps_heap_address() {
                    assert_eq!(
                        core::mem::size_of::<$sub::DecKey>(),
                        core::mem::size_of::<usize>()
                    );
                    let (dk, ek) = $sub::keygen_from_seed(&KAT_SEED).unwrap();
                    let before = dk.heap_addr();
                    let moved = Box::new((dk, 0u8)).0;
                    assert_eq!(before, moved.heap_addr());
                    let (ct, ss) = $sub::encap_from_message(&ek, &KAT_M).unwrap();
                    assert_eq!($sub::decap(&moved, &ct).unwrap(), ss);
                }

                #[test]
                fn ek_size_invariant() {
                    let (_dk, ek) = $sub::keygen_from_seed(&KAT_SEED).unwrap();
                    assert_eq!($sub::ek_to_bytes(&ek).len(), $ek_size);
                    assert_eq!($sub::EK_BYTES, $ek_size);
                }

                #[test]
                fn ct_size_invariant() {
                    let (_dk, ek) = $sub::keygen_from_seed(&KAT_SEED).unwrap();
                    let (ct, _) = $sub::encap_from_message(&ek, &KAT_M).unwrap();
                    assert_eq!($sub::ct_to_bytes(&ct).len(), $ct_size);
                    assert_eq!($sub::CT_BYTES, $ct_size);
                }

                #[test]
                fn ek_from_bytes_round_trip() {
                    let (dk, ek) = $sub::keygen_from_seed(&KAT_SEED).unwrap();
                    let bytes = $sub::ek_to_bytes(&ek);
                    let ek2 = $sub::ek_from_bytes(&bytes).expect("valid ek 디코딩");
                    let (ct, ss_a) = $sub::encap_from_message(&ek2, &KAT_M).unwrap();
                    let ss_b = $sub::decap(&dk, &ct).unwrap();
                    assert_eq!(ss_a, ss_b);
                }

                #[test]
                fn ek_from_bytes_wrong_length_rejected() {
                    let buf_short = vec![0u8; $ek_size - 1];
                    match $sub::ek_from_bytes(&buf_short) {
                        Err(e) => assert_eq!(e, $err_ek_len),
                        Ok(_) => panic!("길이 부족 거부 해야"),
                    }
                    let buf_long = vec![0u8; $ek_size + 1];
                    match $sub::ek_from_bytes(&buf_long) {
                        Err(e) => assert_eq!(e, $err_ek_len),
                        Ok(_) => panic!("길이 초과 거부 해야"),
                    }
                }

                /// FIPS 203 §7.2 modulus check — 길이는 맞지만 계수가 q 이상인
                /// (비정규 인코딩) ek 는 `*_EK_INVALID` 로 거부되어야 한다.
                #[test]
                fn ek_from_bytes_non_canonical_rejected() {
                    let buf = vec![0xFFu8; $ek_size];
                    match $sub::ek_from_bytes(&buf) {
                        Err(e) => assert_eq!(e, $err_ek_invalid),
                        Ok(_) => panic!("비정규 (계수 ≥ q) ek 거부 해야"),
                    }
                }

                #[test]
                fn ct_from_bytes_wrong_length_rejected() {
                    let buf_short = vec![0u8; $ct_size - 1];
                    match $sub::ct_from_bytes(&buf_short) {
                        Err(e) => assert_eq!(e, $err_ct_len),
                        Ok(_) => panic!("길이 부족 거부 해야"),
                    }
                    let buf_long = vec![0u8; $ct_size + 1];
                    match $sub::ct_from_bytes(&buf_long) {
                        Err(e) => assert_eq!(e, $err_ct_len),
                        Ok(_) => panic!("길이 초과 거부 해야"),
                    }
                }

                /// upstream 회귀 잠금 (self-captured regression lock) — **NIST 벡터가 아니다**.
                ///
                /// EXPECTED 는 본 crate (RustCrypto `ml-kem` v0.3) 의 첫 build 시 실측치를
                /// 그대로 채록한 것. 의존성 버전·feature 변경이 출력을 바꾸면 검출하는
                /// 용도이며 표준 적합성의 근거는 아니다 (그 근거는
                /// `tests/cross_check_nist_acvp.rs` 의 NIST ACVP 벡터 대조).
                ///
                /// 검증 항목: ek 첫 16 byte + ct 첫 16 byte + ss 전체 32 byte.
                /// (전체 ek/ct 잠금은 거대 const → 관리 비용; 첫 16 byte 로 충분한 회귀 잠금.)
                #[test]
                fn upstream_regression_lock_in() {
                    let (dk, ek) = $sub::keygen_from_seed(&KAT_SEED).unwrap();
                    let ek_bytes = $sub::ek_to_bytes(&ek);
                    assert_eq!(
                        &ek_bytes[..16], &$expected_ek_first16,
                        "ek 첫 16 byte 회귀 — RustCrypto ml-kem 0.3 출력 변경 시 즉시 검출"
                    );

                    let (ct, ss_a) = $sub::encap_from_message(&ek, &KAT_M).unwrap();
                    let ct_bytes = $sub::ct_to_bytes(&ct);
                    assert_eq!(
                        &ct_bytes[..16], &$expected_ct_first16,
                        "ct 첫 16 byte 회귀"
                    );

                    let ss_b = $sub::decap(&dk, &ct).unwrap();
                    assert_eq!(ss_a, ss_b, "round-trip");
                    assert_eq!(
                        ss_a.as_bytes(), &$expected_ss,
                        "shared secret 전체 32 byte 회귀"
                    );
                }
            }
        };
    }

    // ML-KEM-512 회귀 잠금 입력 — seed (64B) / m (32B) 은 3 param set 공통 고정값.
    // EXPECTED 는 RustCrypto ml-kem 0.3 실측치를 채록한 것 (NIST 벡터 아님).
    mlkem_test_block!(
        mlkem512_tests,
        mlkem512,
        800,
        768,
        [
            0x7c, 0x99, 0x35, 0xa0, 0xb0, 0x76, 0x94, 0xaa, 0x0c, 0x6d, 0x10, 0xe4, 0xdb, 0x6b,
            0x1a, 0xdd, 0x2f, 0xd8, 0x1a, 0x25, 0xcc, 0xb1, 0x48, 0x03, 0x2d, 0xcd, 0x73, 0x99,
            0x36, 0x73, 0x7f, 0x2d, 0x80, 0x71, 0xff, 0x67, 0x4e, 0x10, 0xa6, 0x69, 0xab, 0xfe,
            0x42, 0xb1, 0x5e, 0x77, 0x42, 0xa3, 0x07, 0x73, 0xf6, 0x9d, 0x32, 0x2f, 0x1f, 0x73,
            0x39, 0x3d, 0x80, 0x1f, 0x57, 0xf8, 0x96, 0x4d
        ],
        [
            0x14, 0x7c, 0x03, 0xf7, 0xa5, 0xbe, 0xbb, 0xa4, 0x06, 0xc8, 0xfa, 0xe1, 0x87, 0x4d,
            0x7f, 0x13, 0xc8, 0x0e, 0xfe, 0x79, 0xa3, 0xa9, 0xa8, 0x74, 0xcc, 0x09, 0xfe, 0x76,
            0xf6, 0x99, 0x76, 0x15
        ],
        [0x40, 0x08, 0x65, 0xed, 0x10, 0xb6, 0x19, 0xaa, 0x58, 0x11, 0x13, 0x9b, 0xc0, 0x86, 0x82, 0x57],
        [0x11, 0x3d, 0xb2, 0xdd, 0x06, 0x87, 0x12, 0x35, 0xe7, 0xbc, 0x36, 0xc9, 0xdc, 0xaa, 0x52, 0x8f],
        [
            0x31, 0x98, 0x39, 0xe8, 0x2a, 0xb6, 0xb2, 0x22, 0xde, 0x7b, 0x61, 0x9e, 0x80, 0xda,
            0x83, 0x91, 0x52, 0x2b, 0xbb, 0x37, 0x67, 0x70, 0x18, 0x49, 0x4a, 0x47, 0x42, 0xc5,
            0x3f, 0x9a, 0xbf, 0xdf
        ],
        "MLKEM512_PCT_FAIL",
        "MLKEM512_EK_LEN",
        "MLKEM512_CT_LEN",
        "MLKEM512_EK_INVALID"
    );

    mlkem_test_block!(
        mlkem768_tests,
        mlkem768,
        1184,
        1088,
        [
            0x7c, 0x99, 0x35, 0xa0, 0xb0, 0x76, 0x94, 0xaa, 0x0c, 0x6d, 0x10, 0xe4, 0xdb, 0x6b,
            0x1a, 0xdd, 0x2f, 0xd8, 0x1a, 0x25, 0xcc, 0xb1, 0x48, 0x03, 0x2d, 0xcd, 0x73, 0x99,
            0x36, 0x73, 0x7f, 0x2d, 0x80, 0x71, 0xff, 0x67, 0x4e, 0x10, 0xa6, 0x69, 0xab, 0xfe,
            0x42, 0xb1, 0x5e, 0x77, 0x42, 0xa3, 0x07, 0x73, 0xf6, 0x9d, 0x32, 0x2f, 0x1f, 0x73,
            0x39, 0x3d, 0x80, 0x1f, 0x57, 0xf8, 0x96, 0x4d
        ],
        [
            0x14, 0x7c, 0x03, 0xf7, 0xa5, 0xbe, 0xbb, 0xa4, 0x06, 0xc8, 0xfa, 0xe1, 0x87, 0x4d,
            0x7f, 0x13, 0xc8, 0x0e, 0xfe, 0x79, 0xa3, 0xa9, 0xa8, 0x74, 0xcc, 0x09, 0xfe, 0x76,
            0xf6, 0x99, 0x76, 0x15
        ],
        [0xa8, 0xe6, 0x51, 0xa1, 0xe6, 0x85, 0xf2, 0x24, 0x78, 0xa8, 0x95, 0x4f, 0x00, 0x7b, 0xc7, 0x71],
        [0xc8, 0x39, 0x10, 0x85, 0xb8, 0xd3, 0xea, 0x97, 0x94, 0x21, 0x25, 0x41, 0xb2, 0x91, 0x4f, 0x08],
        [
            0xe7, 0x18, 0x4a, 0x09, 0x75, 0xee, 0x34, 0x70, 0x87, 0x8d, 0x2d, 0x15, 0x9e, 0xc8,
            0x31, 0x29, 0xc8, 0xae, 0xc2, 0x53, 0xd4, 0xee, 0x17, 0xb4, 0x81, 0x03, 0x11, 0xd1,
            0x98, 0xcd, 0x03, 0x68
        ],
        "MLKEM768_PCT_FAIL",
        "MLKEM768_EK_LEN",
        "MLKEM768_CT_LEN",
        "MLKEM768_EK_INVALID"
    );

    mlkem_test_block!(
        mlkem1024_tests,
        mlkem1024,
        1568,
        1568,
        [
            0x7c, 0x99, 0x35, 0xa0, 0xb0, 0x76, 0x94, 0xaa, 0x0c, 0x6d, 0x10, 0xe4, 0xdb, 0x6b,
            0x1a, 0xdd, 0x2f, 0xd8, 0x1a, 0x25, 0xcc, 0xb1, 0x48, 0x03, 0x2d, 0xcd, 0x73, 0x99,
            0x36, 0x73, 0x7f, 0x2d, 0x80, 0x71, 0xff, 0x67, 0x4e, 0x10, 0xa6, 0x69, 0xab, 0xfe,
            0x42, 0xb1, 0x5e, 0x77, 0x42, 0xa3, 0x07, 0x73, 0xf6, 0x9d, 0x32, 0x2f, 0x1f, 0x73,
            0x39, 0x3d, 0x80, 0x1f, 0x57, 0xf8, 0x96, 0x4d
        ],
        [
            0x14, 0x7c, 0x03, 0xf7, 0xa5, 0xbe, 0xbb, 0xa4, 0x06, 0xc8, 0xfa, 0xe1, 0x87, 0x4d,
            0x7f, 0x13, 0xc8, 0x0e, 0xfe, 0x79, 0xa3, 0xa9, 0xa8, 0x74, 0xcc, 0x09, 0xfe, 0x76,
            0xf6, 0x99, 0x76, 0x15
        ],
        [0x53, 0x79, 0x11, 0x95, 0x7c, 0x12, 0x51, 0x48, 0xa8, 0x7f, 0x41, 0x58, 0x9c, 0xb2, 0x22, 0xd0],
        [0xc9, 0xbe, 0xad, 0x6b, 0x0c, 0x11, 0x14, 0x38, 0x9b, 0xd4, 0x76, 0x1c, 0x73, 0xab, 0x90, 0x95],
        [
            0x48, 0x9d, 0xd1, 0xe9, 0xc2, 0xbe, 0x4a, 0xf3, 0x48, 0x2b, 0xdb, 0x35, 0xbb, 0x26,
            0xce, 0x76, 0x0e, 0x6e, 0x41, 0x4d, 0xa6, 0xec, 0xbe, 0x48, 0x99, 0x85, 0x74, 0x8a,
            0x82, 0x5f, 0x1c, 0xd6
        ],
        "MLKEM1024_PCT_FAIL",
        "MLKEM1024_EK_LEN",
        "MLKEM1024_CT_LEN",
        "MLKEM1024_EK_INVALID"
    );

    /// SharedSecret 상수시간 비교 sanity.
    #[test]
    fn ct_eq_constant_time_works() {
        let a = [0xAAu8; 32];
        let mut b = [0xAAu8; 32];
        assert!(constant_time_eq_32(&a, &b));
        b[31] ^= 0x01;
        assert!(!constant_time_eq_32(&a, &b));
        // 일부 byte 만 비교하는 구현을 잡기 위해 앞/중간 위치와 모든 단일 byte 차이도 확인.
        for pos in [0usize, 15] {
            let mut c = a;
            c[pos] ^= 0x80;
            assert!(!constant_time_eq_32(&a, &c), "byte {pos} 차이 미검출");
            assert!(!constant_time_eq_32(&c, &a), "byte {pos} 차이 미검출 (역방향)");
        }
        for pos in 0..32 {
            let mut c = a;
            c[pos] ^= 0x01;
            assert!(!constant_time_eq_32(&a, &c), "byte {pos} 차이 미검출");
        }
    }
}
