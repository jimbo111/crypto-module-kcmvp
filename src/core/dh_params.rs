//! FFC DH parameter validation (PVT) + parameter generation (PGT).
//!
//! - **PVT**: Miller-Rabin primality test for P, Q + G subgroup membership.
//! - **PGT**: TTAK.KO-12.0001 (KCDSA) DSA-style FFC 도메인 파라미터 생성 — KCAVP 규약.
//!   J 를 먼저 생성 → Count 루프로 q = 2^(β-1)∨PPGF(Seed‖Count,β)∨1, p = 2Jq+1.
//!   (FIPS 186-4 §A.1.1.2 아님 — NSR 채점기는 TTAK PPGF 규약으로 재검증.)
//!
//! 우선순위 7d 의 KCMVP DH (P2048)(Q224), DH (P2048)(Q256), DH (P3072)(Q256) 카테고리 PGT/PVT 처리.

use core::cmp::Ordering;
use crypto_bigint::{
    BoxedUint, NonZero, Odd, Resize,
    modular::{BoxedMontyForm, BoxedMontyParams},
};
// PGT (generate_g_with_random_h) 전용.
#[cfg(any(test, feature = "kcavp"))]
use crypto_bigint::DivVartime;

#[cfg(any(test, feature = "kcavp"))]
use crate::core::hash::{Sha224, Sha256};

// ===========================================================================
// 승인 FFC 크기 쌍 — 운영 서비스(DhParams)와 PGT 가 공유하는 단일 게이트.
// ===========================================================================

/// KCMVP 검증대상 FFC 크기 쌍 (PLen, QLen) — **바이트** 길이.
/// DH (P2048)(Q224), DH (P2048)(Q256), DH (P3072)(Q256) 뿐이다. (3072, 224) 는 비승인.
const APPROVED_FFC_BYTE_LENS: [(usize, usize); 3] = [(256, 28), (256, 32), (384, 32)];

/// 승인 쌍 중 하나에 등장하는 PLen 인가 (단일 길이 오류 메시지 구분용).
pub(crate) fn ffc_p_len_supported(p_len: usize) -> bool {
    APPROVED_FFC_BYTE_LENS.iter().any(|&(p, _)| p == p_len)
}

/// 승인 쌍 중 하나에 등장하는 QLen 인가.
pub(crate) fn ffc_q_len_supported(q_len: usize) -> bool {
    APPROVED_FFC_BYTE_LENS.iter().any(|&(_, q)| q == q_len)
}

/// (p, q) 바이트 길이 → 승인 쌍이면 `(p_bits, q_bits)`.
///
/// 길이는 `usize` 그대로 비교한다 — `len() as u32 * 8` 은 2^29 byte 이상에서 잘리거나
/// 넘쳐 게이트가 이후 디코드 오류에 의존하게 된다. 표의 값만 비트로 환산하므로 넘침 없음.
pub(crate) fn approved_ffc_sizes(p_len: usize, q_len: usize) -> Option<(u32, u32)> {
    APPROVED_FFC_BYTE_LENS
        .iter()
        .find(|&&(p, q)| p == p_len && q == q_len)
        .map(|&(p, q)| ((p * 8) as u32, (q * 8) as u32))
}

/// PVT 진입점이 받는 big-endian 정수의 최대 바이트 길이 (8192 bit).
/// 승인 크기는 최대 384 byte 다 — 그보다 훨씬 넉넉하되, KCAVP 러너가 `.req` 의 임의 길이
/// 값을 그대로 넘겨도 정밀도 산술이 넘치거나 거대 Miller-Rabin 이 돌지 않게 한다.
const MAX_FFC_BE_LEN: usize = 1024;

/// 바이트 길이 → 비트 수. `len() as u32 * 8` 의 잘림/넘침 대신 검사 산술.
/// 빈 입력과 `MAX_FFC_BE_LEN` 초과는 None (호출측이 `false` 로 거부).
fn be_len_bits(len: usize) -> Option<u32> {
    if len == 0 || len > MAX_FFC_BE_LEN {
        return None;
    }
    u32::try_from(len).ok()?.checked_mul(8)
}

/// witness 축약용 확장 폭 (bits + 64) — 넘치면 Err (감싸진 좁은 폭으로 진행하지 않는다).
fn witness_wide_bits(bits: u32) -> Result<u32, &'static str> {
    bits.checked_add(64).ok_or("DH_PARAM_MR_INTERNAL")
}

// ===========================================================================
// PVT — IsPrime(P), IsPrime(Q), IsValid(G).
// ===========================================================================

/// FIPS 186-4 Table C.1: Miller-Rabin 라운드 수 — **(L, N) 쌍**으로 정해지며
/// 그 그룹의 p 와 q **양쪽**에 같은 값을 적용한다.
/// - L=2048, N=224 → 56
/// - L=2048, N=256 → 56
/// - L=3072, N=256 → 64
/// 표에 없는 조합(승인 쌍이 아님)은 보수적으로 64.
fn mr_rounds(p_bits: u32, q_bits: u32) -> u32 {
    match (p_bits, q_bits) {
        (2048, 224) | (2048, 256) => 56,
        _ => 64,
    }
}

/// PVT: P 가 소수인가?
/// p 만으로 호출되지만 Table C.1 은 L=2048 의 두 N 모두 56 이므로 N 을 몰라도 값이 정해진다.
///
/// KCAVP 러너용 bool 래퍼 — OS 난수원 고장 시 종전대로 panic (도구 경로에서 고장을
/// "합성수" 로 채점 응답에 적는 것보다 중단이 옳다). 운영 경로는 `try_is_prime_p`.
/// 기본(운영) 빌드에는 컴파일되지 않는다 — panic 가능한 래퍼를 운영 바이너리에 두지 않음.
#[cfg(any(test, feature = "kcavp"))]
pub fn is_prime_pvt(p_be: &[u8]) -> bool {
    try_is_prime_p(p_be).expect("getrandom")
}

/// P 소수성 — **운영 서비스용 fallible 진입점**. witness 난수원 고장은
/// `Err("DH_PARAM_WITNESS_RNG_FAILED")` (panic 도 `false` 도 아님).
pub(crate) fn try_is_prime_p(p_be: &[u8]) -> Result<bool, &'static str> {
    let Some(bits) = be_len_bits(p_be.len()) else { return Ok(false) };
    let p = match BoxedUint::from_be_slice(p_be, bits) {
        Ok(u) => u,
        Err(_) => return Ok(false),
    };
    miller_rabin_with(&p, mr_rounds(bits, 256), &mut os_witness_fill)
}

/// PVT: Q 가 소수인가? (KCAVP 러너용 — 그룹 문맥 없이 q 만 받는다.)
/// 224-bit q 는 승인 쌍 중 L=2048 에만 속하므로 56, 그 외에는 q 가 3072-bit 그룹에
/// 속할 수 있으므로 64 라운드. 운영 경로는 `try_is_prime_q_for_group` 을 쓴다.
/// bool 래퍼 — OS 난수원 고장 시 종전대로 panic (`is_prime_pvt` 주석 참조).
#[cfg(any(test, feature = "kcavp"))]
pub fn is_prime_pvt_q(q_be: &[u8]) -> bool {
    let p_bits_assumed = if q_be.len() == 28 { 2048 } else { 3072 };
    try_is_prime_q_for_group(q_be, p_bits_assumed).expect("getrandom")
}

/// `p_bits` 그룹에 속한 Q 의 소수성 — 라운드 수를 (L, N) 쌍으로 결정한다 (Table C.1).
/// **운영 서비스용 fallible 진입점** (q 검사의 유일한 운영 진입점). witness 난수원
/// 고장은 `Err("DH_PARAM_WITNESS_RNG_FAILED")`.
pub(crate) fn try_is_prime_q_for_group(q_be: &[u8], p_bits: u32) -> Result<bool, &'static str> {
    let Some(bits) = be_len_bits(q_be.len()) else { return Ok(false) };
    let q = match BoxedUint::from_be_slice(q_be, bits) {
        Ok(u) => u,
        Err(_) => return Ok(false),
    };
    miller_rabin_with(&q, mr_rounds(p_bits, bits), &mut os_witness_fill)
}

/// PVT: G 가 유효한 subgroup 생성자인가?
///   2 ≤ g ≤ p-2 ∧ g^q ≡ 1 mod p
pub fn is_valid_g(p_be: &[u8], q_be: &[u8], g_be: &[u8]) -> bool {
    if g_be.len() != p_be.len() { return false; }
    let Some(p_bits) = be_len_bits(p_be.len()) else { return false };
    let p = match BoxedUint::from_be_slice(p_be, p_bits) { Ok(u) => u, Err(_) => return false };
    let g = match BoxedUint::from_be_slice(g_be, p_bits) { Ok(u) => u, Err(_) => return false };
    let q = match BoxedUint::from_be_slice(q_be, p_bits) { Ok(u) => u, Err(_) => return false };
    let two = BoxedUint::from(2u8).resize_unchecked(p_bits);
    if g.cmp_vartime(&two) == Ordering::Less { return false; }
    let p_minus_two = p.wrapping_sub(&BoxedUint::one_with_precision(p_bits))
        .wrapping_sub(&BoxedUint::one_with_precision(p_bits));
    if g.cmp_vartime(&p_minus_two) == Ordering::Greater { return false; }
    let p_odd: Odd<BoxedUint> = match Option::<Odd<BoxedUint>>::from(p.to_odd()) { Some(o) => o, None => return false };

    // 퇴화 q 거부 — q ∈ {0, 1} 은 부분군 검사를 무의미하게 만든다.
    // 특히 q = 0 이면 `bits_vartime() == 0` 이고, crypto-bigint 의 `pow_bounded_exp` 는
    // `exponent_bits == 0` 을 **무조건 1 반환**으로 단락 처리하므로(modular/pow.rs), 어떤 g
    // 에 대해서도 `g^q ≡ 1` 로 보여 검사가 통과해 버린다 (PVT 오답 → 채점 라운드 실패).
    if q.cmp_vartime(&two) == Ordering::Less {
        return false;
    }

    // 지수 상한은 **선언된 길이**(q_be 바이트 수)로 잡는다 — 값 기반 `bits_vartime()` 은
    // 위 단락 경로를 열어주고, 선행 0 바이트가 있는 q 에서도 값에 따라 흔들린다.
    let Some(q_bits_declared) = be_len_bits(q_be.len()) else { return false };
    let monty = BoxedMontyParams::new_vartime(p_odd);
    let g_m = BoxedMontyForm::new(g, &monty);
    let one_m = g_m.pow_bounded_exp(&q, q_bits_declared);
    let one_u = one_m.retrieve();
    is_one_vartime(&one_u)
}

// ===========================================================================
// Miller-Rabin (probable prime, vartime — exponents/witnesses are non-secret).
// ===========================================================================

/// FIPS 186-4 Appendix C.3.1 Miller-Rabin probabilistic primality test.
/// `n` is candidate odd integer. Returns true iff `n` is probably prime
/// after `rounds` iterations with random witnesses.
///
/// Witness 는 **공개값**이며 OS 난수원(`getrandom`)에서 뽑는다 (DRBG 락을 잡지 않음 —
/// 비밀이 아니므로 승인 DRBG 출력을 소모할 이유가 없고, 락 순서 규칙과도 무관해진다).
/// 이 코드는 KCAVP PVT/PGT 도구뿐 아니라 **운영 서비스**
/// (`CryptoEngine::dh_params_from_components` → `DhParams::build`) 와 매 기동 POST
/// (`dh_kat` 의 q 검사) 에서도 실행된다. 따라서 난수원 고장을 panic 으로 풀지 않는다 —
/// 운영 경로는 `try_*` 진입점으로 `Err` 를 받는다.
///
/// 본 함수는 KCAVP 도구·시험용 bool 래퍼로, OS 난수원 고장 시 종전대로 panic 한다.
/// 기본(운영) 빌드에는 컴파일되지 않는다.
#[cfg(any(test, feature = "kcavp"))]
pub fn miller_rabin_probable_prime(n: &BoxedUint, rounds: u32) -> bool {
    miller_rabin_with(n, rounds, &mut os_witness_fill).expect("getrandom")
}

/// witness 난수원 고장을 알리는 오류 문자열.
const WITNESS_RNG_FAILED: &str = "DH_PARAM_WITNESS_RNG_FAILED";

/// witness 바이트 공급자. **이 파일 밖으로 노출하지 않는다** — 운영 호출자는 항상
/// `os_witness_fill` 을 넘기며, 호출자가 witness 원천을 고를 수 있는 `pub(crate)`
/// 진입점은 없다 (고정 witness 는 Miller-Rabin 을 무력화한다). 시험만 다른 공급자를 쓴다.
type WitnessFill<'a> = &'a mut dyn FnMut(&mut [u8]) -> Result<(), &'static str>;

/// OS 난수원 기반 공급자 — 실패는 panic 이 아니라 Err.
fn os_witness_fill(buf: &mut [u8]) -> Result<(), &'static str> {
    getrandom::getrandom(buf).map_err(|_| WITNESS_RNG_FAILED)
}

/// Miller-Rabin 본체 — fallible. `Ok(true)` = probable prime, `Ok(false)` = 합성수,
/// `Err` = witness 난수원 고장(판정 불가). 고장을 `Ok(false)` 로 바꾸면 엔트로피 결함이
/// "p/q 가 소수가 아님" 으로 오표기되므로 반드시 구분한다.
fn miller_rabin_with(n: &BoxedUint, rounds: u32, fill: WitnessFill<'_>) -> Result<bool, &'static str> {
    let bits = n.bits_precision();
    // n < 2 → false
    let two = BoxedUint::from(2u8).resize_unchecked(bits);
    if n.cmp_vartime(&two) == Ordering::Less {
        return Ok(false);
    }
    // n == 2 → true
    if n.cmp_vartime(&two) == Ordering::Equal {
        return Ok(true);
    }
    // n even (and > 2) → composite
    if n.as_words()[0] & 1 == 0 {
        return Ok(false);
    }
    // small-prime sieve (efficiency — 99% of composites caught early)
    const SMALL_PRIMES: &[u64] = &[
        3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73,
        79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157,
        163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239,
        241, 251,
    ];
    for &sp in SMALL_PRIMES {
        let sp_u = BoxedUint::from(sp).resize_unchecked(bits);
        if n.cmp_vartime(&sp_u) == Ordering::Equal {
            return Ok(true);
        }
        // 도달 불가 분기(sp ≥ 3)도 panic 대신 Err — 운영 경로에 unwrap 을 두지 않는다.
        let sp_nz: NonZero<BoxedUint> = Option::<NonZero<BoxedUint>>::from(sp_u.to_nz())
            .ok_or("DH_PARAM_MR_INTERNAL")?;
        let r = n.rem_vartime(&sp_nz);
        if is_zero_vartime(&r) {
            return Ok(false);
        }
    }

    // Write n - 1 = 2^s * d, d odd
    let n_minus_one = n.wrapping_sub(&BoxedUint::one_with_precision(bits));
    let s = trailing_zeros_vartime(&n_minus_one);
    // n 은 홀수이고 > 2 → n-1 ≠ 0 이므로 s < bits (도달 불가 분기는 Err).
    let d = n_minus_one.shr_vartime(s).ok_or("DH_PARAM_MR_INTERNAL")?;

    let n_odd: Odd<BoxedUint> = Option::<Odd<BoxedUint>>::from(n.to_odd())
        .ok_or("DH_PARAM_MR_INTERNAL")?;
    let monty = BoxedMontyParams::new_vartime(n_odd);
    let one_m = BoxedMontyForm::one(&monty);
    let n_minus_one_m = BoxedMontyForm::new(n_minus_one.clone(), &monty);

    for _ in 0..rounds {
        // witness a ∈ [2, n-2]
        let a = random_witness(n, bits, &mut *fill)?;
        let a_m = BoxedMontyForm::new(a, &monty);
        let mut x = a_m.pow_bounded_exp(&d, bits);
        if x == one_m || x == n_minus_one_m {
            continue;
        }
        let mut composite = true;
        for _ in 0..(s - 1) {
            x = x.square();
            if x == n_minus_one_m {
                composite = false;
                break;
            }
        }
        if composite {
            return Ok(false);
        }
    }
    Ok(true)
}

/// [2, n-2] 균일 근사 witness — **모듈러 축약** 방식.
///
/// ⚠️ 과거 결함(F0): rejection 샘플링(`a ∈ [2, 2^bits-2]` 뽑아 `[2,n-2]` 만 수락)은
/// `n ≪ 2^bits` 일 때 붕괴한다. crypto-bigint 0.7 은 `bits_precision` 을 64 배수로 올림
/// 하므로 224-bit q 의 precision 이 256 이 되고, 수락확률이 `q/2^256 ≈ 2^-32` 로 떨어져
/// 64회 재시도가 거의 항상 실패 → 고정 `2` 반환 → Miller-Rabin 전 라운드가 base-2 단일
/// 검사로 축소되어 base-2 강한유사소수 합성수를 소수로 오판했다.
///
/// 수정: `a = 2 + (R mod (n-3))` — 결과는 항상 `[2, n-2]`.
///
/// **편향 제거 (extra-64)**: `R` 을 `n` 폭 그대로 뽑으면 `2^bits / (n-3)` 이 정수가
/// 아닐 때 일부 잔여류가 최대 ⌈K⌉/⌊K⌋ 배 더 자주 나온다. p(2048-bit, precision 2048)
/// 처럼 `K ∈ (1,2]` 인 경우 **최대 2배 편향**이 생겨, 합성수에 대한 라운드당 오류
/// 상한이 1/4 → 1/2 로 악화되고 56 라운드 보증이 2^-112 → 2^-56 로 반감된다.
/// 따라서 `R` 을 **64 bit 더 넓게** 뽑아 축약한다 (FIPS 186-4 B.1.1 계열 표준 기법) —
/// 상대 편향 ≤ 2^-64 로 무시 가능하며 2^-112 보증이 유지된다.
///
/// primality witness 는 비밀이 아니므로 vartime 축약을 쓴다.
/// 난수원 고장은 Err 로 전달한다 (panic 금지 — 운영 서비스에서 도달 가능).
fn random_witness(n: &BoxedUint, bits: u32, fill: WitnessFill<'_>) -> Result<BoxedUint, &'static str> {
    let one = BoxedUint::one_with_precision(bits);
    let two = (&one).wrapping_add(&one);
    let three = (&two).wrapping_add(&one);
    // m = n - 3. 호출 경로 보장: (a) miller_rabin 은 소수체(≤251) 통과 후 호출하므로
    // n ≥ 257, (b) PGT 의 H 생성은 2048/3072-bit 소수 p 로 호출. 양쪽 모두 m ≥ 2.
    let m = n.wrapping_sub(&three);

    // 축약 계산은 (bits + 64) 폭에서 수행 — 양쪽 피연산자 precision 일치 필요.
    let wide = witness_wide_bits(bits)?;
    let m_wide = m.resize_unchecked(wide);
    let m_nz: NonZero<BoxedUint> = match Option::<NonZero<BoxedUint>>::from(m_wide.to_nz()) {
        Some(nz) => nz,
        None => return Ok(two), // n ≤ 3 — 위 보장으로 도달 불가. 방어적 fallback.
    };

    let mut buf = vec![0u8; wide.div_ceil(8) as usize];
    fill(&mut buf)?;
    let r = BoxedUint::from_be_slice(&buf, wide).map_err(|_| "DH_PARAM_MR_INTERNAL")?;

    // a = 2 + (r mod (n-3)) ∈ [2, n-2].
    // r_mod < m ≤ 2^bits 이므로 bits 폭으로의 축소는 무손실.
    let r_mod = r.rem_vartime(&m_nz).resize_unchecked(bits);
    Ok((&two).wrapping_add(&r_mod))
}

// ===========================================================================
// PGT — TTAK.KO-12.0001 (KCDSA) 도메인 파라미터 생성: J → (Count 루프) q, p = 2Jq+1 → g.
// (FIPS 186-4 §A.1.1.2 / §A.2.1 이 **아니다** — KCAVP 채점기는 TTAK 규약으로 재검증한다.)
// ===========================================================================

/// TTAK.KO-12.0001 (KCDSA) 생성 결과. `generate_probable_primes` 가 채운다.
/// h 는 FIPS 의 "시작값 2" 가 아니라 **큰 무작위 H** 이며 g = H^(2J) mod p
/// (`generate_g_with_random_h`).
///
/// **(Seed, J, Count, h, P, Q, G) — KCAVP PGT 출력 7-필드.**
/// `J = (P-1)/(2Q)` (TTAK cofactor — p = 2Jq+1 이므로 J 는 먼저 생성된 값 그대로).
#[cfg(any(test, feature = "kcavp"))]
pub struct PgtResult {
    pub seed_be: Vec<u8>,    // first_seed = q_bits / 8 byte
    pub j_be: Vec<u8>,        // TTAK cofactor (P-1)/(2Q) = J, KCAVP hexInt(J, α-β) → (p_bits-q_bits)/8 byte
    pub counter: u32,         // TTAK Count (1..2^24)
    pub h_be: Vec<u8>,        // TTAK H (큰 무작위, g = H^(2J) mod p), KCAVP hexInt(H, α) → p_bits/8 byte
    pub p_be: Vec<u8>,        // p_bits / 8 byte
    pub q_be: Vec<u8>,        // q_bits / 8 byte
    pub g_be: Vec<u8>,        // p_bits / 8 byte
}

/// TTAK.KO-12.0001 PGT 해시 함수 선택.
/// - (2048, 224): **SHA-224** (TTAK 권고 — A2048B224SHA224)
/// - (2048, 256) / (3072, 256): SHA-256
#[derive(Copy, Clone)]
#[cfg(any(test, feature = "kcavp"))]
pub enum PgtHash {
    Sha224,
    Sha256,
}

#[cfg(any(test, feature = "kcavp"))]
impl PgtHash {
    fn out_len(self) -> usize {
        match self {
            PgtHash::Sha224 => 28,
            PgtHash::Sha256 => 32,
        }
    }
    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            PgtHash::Sha224 => {
                let mut h = Sha224::new();
                h.update(data);
                h.finalize().to_vec()
            }
            PgtHash::Sha256 => {
                let mut h = Sha256::new();
                h.update(data);
                h.finalize().to_vec()
            }
        }
    }
}

/// (p_bits, q_bits) → TTAK 권고 해시.
#[cfg(any(test, feature = "kcavp"))]
fn pgt_hash_for(p_bits: u32, q_bits: u32) -> PgtHash {
    match (p_bits, q_bits) {
        (2048, 224) => PgtHash::Sha224,
        _ => PgtHash::Sha256,
    }
}

/// TTAK.KO-12.0001 PPGF (일방향 비트 생성 함수).
/// `block_ctr = Hash(prefix ‖ [ctr])`, ctr=0,1,...; dst 를 뒤(LSB)부터 lh byte 씩 채움.
/// 마지막으로 상위 (8·⌈n/8⌉ − n) 비트를 0 으로 마스크 (RightMost).
///
/// 출처: 규범 근거는 **TTAK.KO-12.0001 (KCDSA) 표준 본문**이며, 이 함수는 그 절차를 구현한 것이다.
/// 구현 중 출력 대조에 쓴 참조 구현은 공개 Go 프로젝트 go-krypto (GitHub `RyuaNerin/go-krypto`,
/// 및 그 포크 `pedroalbanese/go-krypto`) 의 `internal/kcdsa/ppgf.go` 로, 같은 입력에 대해
/// byte-exact 로 같은 출력을 낸다. 해당 프로젝트의 라이선스 조건은 여기서 확인·단정하지 않는다 —
/// 배포 전에 저장소 소유자가 직접 확인할 것.
#[cfg(any(test, feature = "kcavp"))]
fn ppgf(prefix: &[u8], n_bits: u32, hash: PgtHash) -> Vec<u8> {
    let lh = hash.out_len();
    let n_bytes = n_bits.div_ceil(8) as usize;
    let mut dst = vec![0u8; n_bytes];
    let mut i = n_bytes;
    let mut ctr: u8 = 0;
    loop {
        let mut input = Vec::with_capacity(prefix.len() + 1);
        input.extend_from_slice(prefix);
        input.push(ctr);
        let hbuf = hash.digest(&input);
        if i >= lh {
            i -= lh;
            dst[i..i + lh].copy_from_slice(&hbuf);
            if i == 0 {
                break;
            }
        } else {
            dst[0..i].copy_from_slice(&hbuf[lh - i..lh]);
            break;
        }
        ctr = ctr.wrapping_add(1);
    }
    // RightMost(dst, n_bits): 상위 byte 를 n_bits%8 비트로 마스크.
    let rem = n_bits % 8;
    if rem != 0 {
        dst[0] &= (1u8 << rem) - 1;
    }
    dst
}

/// TTAK §단계 2-3: `U ← PPGF(Seed, α-β-4); J ← 2^(α-β-1) ∨ U ∨ 1`.
/// 반환 byte 길이 = ⌈(α-β-4)/8⌉. 모든 (α,β) 조합에서 bit (α-β-1) 은 정확히
/// byte[0] 의 MSB (마스크 후 정렬 보장) → `byte[0] |= 0x80`.
#[cfg(any(test, feature = "kcavp"))]
fn generate_j_bytes(seed: &[u8], p_bits: u32, q_bits: u32, hash: PgtHash) -> Vec<u8> {
    let n = p_bits - q_bits - 4;
    let mut u = ppgf(seed, n, hash);
    let last = u.len() - 1;
    u[last] |= 0x01;
    u[0] |= 0x80;
    u
}

/// TTAK §단계 8-9: `U ← PPGF(Seed ‖ Count₄ᵇᵉ, β); q ← 2^(β-1) ∨ U ∨ 1`.
/// β (224/256) 는 8 의 배수 → byte[0] MSB = bit (β-1).
#[cfg(any(test, feature = "kcavp"))]
fn ttak_q_at_count(seed: &[u8], count: u32, q_bits: u32, hash: PgtHash) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(seed.len() + 4);
    prefix.extend_from_slice(seed);
    prefix.extend_from_slice(&count.to_be_bytes());
    let mut u = ppgf(&prefix, q_bits, hash);
    let last = u.len() - 1;
    u[last] |= 0x01;
    u[0] |= 0x80;
    u
}

/// TTAK.KO-12.0001 (KCDSA) — DSA-style FFC 도메인 파라미터 생성 (KCAVP DH PGT 규약).
/// J 를 먼저 생성 (소수) → Count 루프로 q, p = 2Jq+1 생성. 해시: (2048,224)=SHA-224, else SHA-256.
/// `p_bits` ∈ {2048, 3072}, `q_bits` ∈ {224, 256}.
#[cfg(any(test, feature = "kcavp"))]
pub fn generate_probable_primes(
    p_bits: u32,
    q_bits: u32,
) -> Result<PgtResult, &'static str> {
    // 운영 서비스(DhParams::build)와 **같은** 승인 쌍 표를 쓴다 — 두 게이트가 어긋나지 않게.
    let q_byte_len = (q_bits / 8) as usize;
    let p_byte_len = (p_bits / 8) as usize;
    if p_bits % 8 != 0 || !ffc_p_len_supported(p_byte_len) {
        return Err("PGT_PLEN_NOT_SUPPORTED");
    }
    if q_bits % 8 != 0 || !ffc_q_len_supported(q_byte_len) {
        return Err("PGT_QLEN_NOT_SUPPORTED");
    }
    if approved_ffc_sizes(p_byte_len, q_byte_len).is_none() {
        return Err("PGT_PLEN_QLEN_INVALID");
    }
    let hash = pgt_hash_for(p_bits, q_bits);
    let work_bits = p_bits + 64; // 2Jq+1 오버플로 탐지용 여유 정밀도
    // Table C.1 — 그룹 (L, N) 의 라운드 수를 p 와 q 양쪽에 적용.
    let mr_q = mr_rounds(p_bits, q_bits);
    let mr_p = mr_rounds(p_bits, q_bits);
    let one_work = BoxedUint::one_with_precision(work_bits);

    'outer: loop {
        // 1. Seed (β bits) 무작위.
        let mut seed = vec![0u8; q_byte_len];
        // OS 난수원 고장은 panic 이 아니라 Err (함수가 이미 Result 를 반환).
        getrandom::getrandom(&mut seed).map_err(|_| "PGT_SEED_RNG_FAILED")?;

        // 2-4. J = 2^(α-β-1) ∨ PPGF(Seed, α-β-4) ∨ 1, 소수여야 함 (아니면 새 seed).
        let j_bytes = generate_j_bytes(&seed, p_bits, q_bits, hash);
        let j_uint = BoxedUint::from_be_slice(&j_bytes, work_bits)
            .map_err(|_| "PGT_J_DECODE")?;
        // 소수성 검사는 J 의 고유 폭 (α-β bit) 정밀도로 수행한다. work_bits (α+64) 는
        // 2Jq+1 곱에만 필요하며, 그 폭으로 Miller-Rabin 을 돌리면 limb 연산과 지수 상한이
        // 모두 불필요하게 커진다 (J 탐색 구간 약 1/3 절감). J 는 공개값이고 판정 기준은
        // 같으므로 (Seed, Count, J, P, Q) 출력은 불변. j_bytes 는 정확히 (α-β)/8 byte 라
        // 이 디코드는 실패하지 않는다. (정밀도는 64 배수로 올림: 1824 → 1856.)
        let j_small = BoxedUint::from_be_slice(&j_bytes, p_bits - q_bits)
            .map_err(|_| "PGT_J_DECODE")?;
        if !miller_rabin_with(&j_small, mr_p, &mut os_witness_fill)? {
            continue 'outer;
        }

        // 5-12. Count 루프 (1..2^24): q = 2^(β-1) ∨ PPGF(Seed‖Count₄, β) ∨ 1, p = 2Jq+1.
        for count in 1u32..=(1u32 << 24) {
            let q_bytes = ttak_q_at_count(&seed, count, q_bits, hash);
            // q 소수 판정 먼저 (224/256-bit — sieve 가 대부분 조기 기각, 효율).
            let q_small = BoxedUint::from_be_slice(&q_bytes, q_bits)
                .map_err(|_| "PGT_Q_DECODE")?;
            if !miller_rabin_with(&q_small, mr_q, &mut os_witness_fill)? {
                continue;
            }
            // p = 2Jq + 1.
            let q_work = BoxedUint::from_be_slice(&q_bytes, work_bits)
                .map_err(|_| "PGT_Q_DECODE2")?;
            let jq = j_uint.wrapping_mul(&q_work);
            let two_jq = (&jq).wrapping_add(&jq);
            let p_work = two_jq.wrapping_add(&one_work);
            // 단계 10: |p| > α → 기각.
            if p_work.bit_width_vartime() > p_bits {
                continue;
            }
            let p_be = padded_be(&p_work, p_byte_len);
            let p_pb = BoxedUint::from_be_slice(&p_be, p_bits)
                .map_err(|_| "PGT_P_PB")?;
            // 단계 12: p 소수 판정.
            if !miller_rabin_with(&p_pb, mr_p, &mut os_witness_fill)? {
                continue;
            }
            // SUCCESS.
            let q_out = padded_be(&q_small, q_byte_len);
            let q_pb = BoxedUint::from_be_slice(&q_out, p_bits)
                .map_err(|_| "PGT_Q_PB")?;
            // TTAK GenerateHG — 큰 무작위 H, g = H^(2J) mod p. h 필드 = hexInt(H, α).
            let (g_be, h_be) = generate_g_with_random_h(&p_pb, &q_pb, p_bits, p_byte_len)?;
            // J 출력 = (p-1)/(2q) = 먼저 생성한 J. KCAVP hexInt(J, α-β) → (p_bits-q_bits)/8 byte.
            let j_be = padded_be(&j_uint, ((p_bits - q_bits) / 8) as usize);
            return Ok(PgtResult {
                seed_be: seed,
                j_be,
                counter: count,
                h_be,
                p_be,
                q_be: q_out,
                g_be,
            });
        }
        // Count > 2^24 → 새 seed (단계 7).
    }
}

/// TTAK GenerateHG — 임의 H ∈ [2, p-2] 선택, g = H^(2J) mod p = H^((p-1)/q) mod p,
/// g > 1 까지 재시도. KCAVP 는 h 필드로 **이 큰 H 값** 을 `hexInt(H, α)` 로 출력 (작은 2 아님).
/// 반환 (g_be, h_be) 둘 다 p_byte_len 패딩.
#[cfg(any(test, feature = "kcavp"))]
fn generate_g_with_random_h(
    p: &BoxedUint,
    q: &BoxedUint,
    p_bits: u32,
    p_byte_len: usize,
) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    let one = BoxedUint::one_with_precision(p_bits);
    let p_minus_one = p.wrapping_sub(&one);
    let q_nz: NonZero<BoxedUint> = Option::<NonZero<BoxedUint>>::from(q.to_nz())
        .ok_or("PGT_Q_ZERO_FOR_G")?;
    let e = p_minus_one.div_vartime(&q_nz); // e = (p-1)/q = 2J

    let p_odd: Odd<BoxedUint> = Option::<Odd<BoxedUint>>::from(p.to_odd())
        .ok_or("PGT_P_EVEN_FOR_G")?;
    let monty = BoxedMontyParams::new_vartime(p_odd);

    for _ in 0..1000 {
        // H ∈ [2, p-2] 무작위 (random_witness 재사용).
        let h = random_witness(p, p_bits, &mut os_witness_fill)?;
        let h_m = BoxedMontyForm::new(h.clone(), &monty);
        let g_m = h_m.pow_bounded_exp(&e, p_bits);
        let g_u = g_m.retrieve();
        if !is_one_vartime(&g_u) && !is_zero_vartime(&g_u) {
            let g_be = padded_be(&g_u, p_byte_len);
            let h_be = padded_be(&h, p_byte_len);
            return Ok((g_be, h_be));
        }
    }
    Err("PGT_G_GENERATION_FAILED")
}

// ===========================================================================
// 헬퍼.
// ===========================================================================

/// 공개 값(P, Q, G, J, H)의 고정 길이 big-endian 직렬화 — PGT 전용. J 처럼 정밀도가
/// 목표 길이와 다른 값이 있어 trim/pad 분기가 필요하다. 비밀(z)은 dh.rs 의
/// `uint_to_be_fixed` 를 쓴다 (사본 소거, panic 없음).
#[cfg(any(test, feature = "kcavp"))]
pub(crate) fn padded_be(u: &BoxedUint, target_len: usize) -> Vec<u8> {
    let raw = u.to_be_bytes();
    let raw_len = raw.len();
    if raw_len == target_len {
        return raw.to_vec();
    }
    if raw_len > target_len {
        // strip leading zeros
        let strip = raw_len - target_len;
        for &b in &raw[..strip] {
            assert_eq!(b, 0, "padded_be: value larger than target");
        }
        return raw[strip..].to_vec();
    }
    let mut out = vec![0u8; target_len];
    out[target_len - raw_len..].copy_from_slice(&raw);
    out
}

/// **공개 값 전용** 0 판정 (첫 비-0 word 에서 단락). dh.rs 와 공유 — 비밀에는
/// `dh.rs::ct_is_zero_secret` 을 쓴다.
pub(crate) fn is_zero_vartime(u: &BoxedUint) -> bool {
    u.as_words().iter().all(|w| *w == 0)
}
/// **공개 값 전용** "== 1" 판정 (조기 종료). dh.rs 와 공유 — 비밀에는
/// `dh.rs::ct_is_one_secret` 을 쓴다.
pub(crate) fn is_one_vartime(u: &BoxedUint) -> bool {
    let words = u.as_words();
    if words.is_empty() { return false; }
    if words[0] != 1 { return false; }
    words[1..].iter().all(|w| *w == 0)
}

fn trailing_zeros_vartime(u: &BoxedUint) -> u32 {
    let words = u.as_words();
    let mut count = 0u32;
    for w in words {
        if *w == 0 {
            count += crypto_bigint::Word::BITS;
        } else {
            count += w.trailing_zeros();
            break;
        }
    }
    count
}

// ===========================================================================
// 테스트.
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// **TTAK.KO-12.0001 공식 표준 worked example 4종** byte-exact 회귀 잠금.
    /// 출처: 값의 규범 근거는 TTAK.KO-12.0001 표준 부록 (pp.36-48) 이고, 벡터는 공개 Go 프로젝트
    /// go-krypto (GitHub `RyuaNerin/go-krypto`, 포크 `pedroalbanese/go-krypto`) 의
    /// `kcdsa/testcases_ttak_test.go` 에 실린 것을 옮겼다 (해당 프로젝트 라이선스는 여기서 단정하지 않음). (Seed, Count) → J, Q, P = 2Jq+1 재생성.
    /// **KCAVP DH PGT 규약 = 이 알고리즘** (FIPS 186-4 아님 — 5차 NSR 시도 근거).
    /// Python `scripts/ttak_pgt_verify.py` 와 동일 oracle (30/30 byte-exact 검증됨).
    #[test]
    fn ttak_pgt_vectors_byte_exact() {
        for v in ttak_vectors() {
            let work = v.p_bits + 64;
            let seed = hex(v.seed);
            // J = 2^(α-β-1) ∨ PPGF(Seed, α-β-4) ∨ 1
            let j_bytes = generate_j_bytes(&seed, v.p_bits, v.q_bits, v.hash);
            let j = BoxedUint::from_be_slice(&j_bytes, work).unwrap();
            let j_exp = BoxedUint::from_be_slice(&hex(v.j), work).unwrap();
            assert_eq!(j, j_exp, "J mismatch (seed {})", v.seed);
            // q = 2^(β-1) ∨ PPGF(Seed‖Count, β) ∨ 1
            let q_bytes = ttak_q_at_count(&seed, v.count, v.q_bits, v.hash);
            let q = BoxedUint::from_be_slice(&q_bytes, work).unwrap();
            let q_exp = BoxedUint::from_be_slice(&hex(v.q), work).unwrap();
            assert_eq!(q, q_exp, "Q mismatch (seed {})", v.seed);
            // p = 2Jq + 1
            let jq = j.wrapping_mul(&q);
            let p = jq.wrapping_add(&jq).wrapping_add(&BoxedUint::one_with_precision(work));
            let p_exp = BoxedUint::from_be_slice(&hex(v.p), work).unwrap();
            assert_eq!(p, p_exp, "P mismatch (seed {})", v.seed);
        }
    }

    /// FFDH-10 고정 — PGT 는 J 의 소수성을 J 고유 폭 (α-β bit) 정밀도에서 판정한다.
    /// 표준 벡터의 J 네 개는 그 정밀도에서도 소수로 판정되어야 하고 (판정 불변),
    /// 생성 바이트 길이는 그 정밀도에 정확히 들어맞아야 한다 (디코드 실패 불가).
    #[test]
    fn miller_rabin_accepts_ttak_j_at_native_precision() {
        for v in ttak_vectors() {
            let native = v.p_bits - v.q_bits;
            let j_bytes = generate_j_bytes(&hex(v.seed), v.p_bits, v.q_bits, v.hash);
            assert_eq!(j_bytes.len(), (native / 8) as usize, "J 는 (α-β)/8 byte");
            assert_eq!(j_bytes, hex(v.j));
            let j_small = BoxedUint::from_be_slice(&j_bytes, native).unwrap();
            let j_work = BoxedUint::from_be_slice(&j_bytes, v.p_bits + 64).unwrap();
            assert!(j_small.bits_precision() < j_work.bits_precision());
            // 소수는 라운드 수와 무관하게 통과하므로 4 라운드면 충분 (시험 시간 절약 —
            // 여기서 고정하려는 것은 라운드 수가 아니라 정밀도에 따른 판정 불변).
            let rounds = 4;
            assert!(miller_rabin_probable_prime(&j_small, rounds), "J 는 소수 (seed {})", v.seed);
            // 합성수 J+2 … 는 두 정밀도에서 같은 판정 (Ⅱ.1 한 벡터로 충분 — 속도).
            if v.count == 80383 {
                let mut c_small = j_small.clone();
                let mut c_work = j_work.clone();
                for _ in 0..24 {
                    c_small = c_small.wrapping_add(&BoxedUint::from(2u8).resize_unchecked(c_small.bits_precision()));
                    c_work = c_work.wrapping_add(&BoxedUint::from(2u8).resize_unchecked(c_work.bits_precision()));
                    assert_eq!(
                        miller_rabin_probable_prime(&c_small, rounds),
                        miller_rabin_probable_prime(&c_work, rounds)
                    );
                }
            }
        }
    }

    /// TTAK.KO-12.0001 부록 Ⅱ.1 ~ Ⅱ.4 표준 벡터.
    struct V {
        p_bits: u32,
        q_bits: u32,
        hash: PgtHash,
        count: u32,
        seed: &'static str,
        j: &'static str,
        q: &'static str,
        p: &'static str,
    }
    fn ttak_vectors() -> [V; 4] {
        let vectors = [
            // Ⅱ.1 (2048,224) SHA-224
            V { p_bits: 2048, q_bits: 224, hash: PgtHash::Sha224, count: 80383,
                seed: "c052a2764100f0f4ec906b9c5c6b106e3470dfc1369f12c062f80ee9",
                j: "870145cb93f25fb29509261c4510929eb5451582b0fede9054a459272b87bd400c7005d1a7eae1568d3e2600f7d0e0ad74e5a2fe88ae771de1dd2652be027d5966c951901774e69045c15353b5fb92e05cdff939e9d54647ae18a2db9df24ff3ba5413b3307088bd5e04fe25d7a29595703317b9d821fea2e5d7075323660cf70898322fc0b4fdf7b7f1fab0b8f3e9be012e3164ca8218d6fd17a3a2d0660776eadab6f31b76797aa9a8bc543b1de07440a60b43a7afa1b99b3f52e34315047ea15222d0ed54b5cac864f1bdb0453eaa90765e78677b5d1d8407eefd2befadb136516e13",
                q: "864f18841ec103cdfd1be7fee54650f22a3bb997537f32cc79a51f53",
                p: "8da8c1b5c95d11be46661df58c9f803eb729b800dd92751b3a4f10c6a5448e9f3bc0e916f042e399b34af9bee582ccfc3ff5000cff23569494351cfea5529ea347dcf43f302f5894380709ea2e1c416b51a5cdfc7593b18b7e3788d51b9cc9ae828b4f8fb06e0e9057f7fa0f93bb0397031fe7d50a6828da0c1160a0e66d4e5d2a18ad17a811e70b14f4f4311a0282603233444f98763c5a1e829c764cf36adb56980bd4c54bbe297e7902284292d75ca3600ff459310b09291cbefbc721528a13403b8b93b711c303a2182b6e6397e083380bf2886af3b9afcc9f5055d8b7136c0ebd08c5cf0b38888cd11572787f6df384c97c91b58c31dee5655ecbf3fa53" },
            // Ⅱ.2 (2048,224) SHA-256
            V { p_bits: 2048, q_bits: 224, hash: PgtHash::Sha256, count: 38197,
                seed: "e175cad0eacb74ddb45f15f1f25722bf1556ef860a0fe0317118449b",
                j: "853cd825d245b074cbc4f83df6a9f1824591223bef5aafe95b0c14fc6e63fc862f6233ace777dc96530b68300050adb07caf66b6cf68bdc72c0053ac2a9a02b9b06e5c777c8cb831ba645aa1b5f5df5438681e1f36577f860212e30fdab29b2fa3a190ff608b9a00962043d1868a7087bddd2fb62fdd12efc6b20789420e9487d1398f07a813e4a67d79be8ea28cd3ed7ffef03e5f17a36ece0cc76e848ca342b6a7d0641515c05018a0e634eec1e67c55b51b3ce1e1530547dbdf0f85bd3da05d7a797f3242dcd0358f8e7a85b431e789f8a6b119e915a447fc2c6d431cf567ccf49ced",
                q: "bb6a5c40316bd80e78246e92ac9bf881a9eb0cb96c7212eb1e46ae0d",
                p: "c3159a30cdbcc00ce2a990439634f7d3fb16feb12c5799322c14f8b8a0d9b98e35f724bfe14c4afc475d78f93a83f8fb4636a5def357bd6fb0c6245cac4ef29c8f7da5e9b39f3158f4fd27c84088bcbb6286d96429c90e82b7f31bf3e76e93c68a3163cfb82370e275159d6608f82601013476d550b386ca347363886df337d7a54db7e98cc2df0d828c31ebc62f3bc23f070c899648e2762b26ffeda9d88ffbf684c5704937fedc03f60c105b69542ed40f910b4c66fc091f5e1c1247628abce989b74ab0ef6f1a14e2567fc083991e1c8462420bb8fbf9b3f67b66b02de0420a18d49a6d4896d0d1dddbed24ee16118090221f9fe9a1e12194e0d2b3c61c13" },
            // Ⅱ.3 (2048,256) SHA-256
            V { p_bits: 2048, q_bits: 256, hash: PgtHash::Sha256, count: 52733,
                seed: "f75abda0032ce218ce04baf0a6dc92c87eb46aa0568c42782e644cc2b82e249a",
                j: "804e0d9f553ee7d23d093a41cfdc7ef9cc389257f6a67cfc392e06b9b292899c1d7e81639d48603df18ec5fb5e7833dcaf9675682c1491e9366dc57e9e20cd9c04048f43b8abdf4d8f5ba69e87b5d3914bd91f24589211541bc8ce9b2e1707c790cab99f453e8f880db8754d509b029fab06bcd926ab39f3669bf3fea49a3c000dea937801a9e3f9ab247edb1458a7a92bdc0b15e859c6e3bb8428320951ec985a24f453e20cb508400ad47a5cec76f4bd4e6505b59423a867f1fad559f19b7603f9095a8ca9aa181fa1632e573e446b61deefefc55ed7a402e46d4c5706a0ab",
                q: "cfefed9c75b5610fdb100d91c4cb8187a007791733128ff143ffedf97f6ffd65",
                p: "d06eb9f275b3ac7f2970b578ad1c31732a0126844776f95cf07b4194c6def6f416a66751458b0667cdbc44af3f6b58770e674a861c8febf4eea0e50450ec527226b8470717ee768cf39cfd32bc2540d2924e0968e64d47ee4cf0ab6cd192284b826c75082e18840b67bc4cb1f1708173f08825ba4f6e5fb86a357f02c06f8283f3cd58a1ed4d3062f4a5c0d2f26e54c0fa511b5ed5cfd27019d4a90dda7aca50561397abeede9cff45ec6cf3e22dac5caf454b7b9b3b5ffe16128197768114c9cd4be4e9ecdc431a0cc0ed544fd4da1c9e98a2c3cb4297fe1d1387d81c51d4925ede6a8bbaf660ef675549b4aea5267fb5f778d5308dd69175de580ec316c4ef" },
            // Ⅱ.4 (3072,256) SHA-256
            V { p_bits: 3072, q_bits: 256, hash: PgtHash::Sha256, count: 3448,
                seed: "b85620163855a7c0057613dcd1f2ae6180c434d09890ea70220083f28d2754ad",
                j: "85eee24d8bc775c7adab89639c4013f6ad8f98c8350bcd4ddb7ed3ca1e56bd4697fdb8aa9896e1de0514d8296c47d0db8a68bbb01b6b4ffd400c4cf0c14d2d017f50c3c5cd8fcce8b2bba2a518ac63fe409e8e5a3c9cc82320f4fd457cdf86d00802c95aee823b0f057f83a9433fda6108de1fedb745c8086308e82822503ddf8f775a611800db092ceaa1336cf0314079c198b871222b504973896732c3920153e1c174cb77f7c21f16e0125607afeec73e0e1a9dcabf0288c278150972525d315801d9b2989b72eca689294f795af4163c8489fd37861f9f6ac78dbeb18ff6e80f874783b08f05520b59c67b2fb4b39dc8f7a65dd206c76f614d8e92fad0671286d37550ba9baddf01a7e63d3d344eeadbdb75a2ec4943bc07a2d98a5e8e63ba941d85c9740d50b15a0ec29e7e3f70054b1ec84dba0662cfe5d301cfe7825541fe867b7b1ec83cecc813ae92f91c373891dfd6790d83d267c3b52a557f8701",
                q: "c2a8caf48718007966f2ec134eaba3cbb07f31a8f2667acb5d9b872fa760a401",
                p: "cbaeace3677e98adb2e49c002b8b0f434143b466515839bf813b097d2d1ee6815008c27a3415bc22316098745e5844f33ecc8887c16dfb1cfb77dc4c3f3571cceefd42918f6c48c3702ab6ef0919b7e8402fc89b35d09a0e5040e3091ee4674be891933c1007e017edd408187e4114b6be5548d78db58b848475a42262d7eb795f08d1611055efea8a6aeb20eb0f1c22f002a2e8195bcbba830b84613531bdd9ec71e5a97a9dccc65d6117b85d0ca66c3fdaa3476e97adcd05a1f4902bd04b92f400c42ba0c9940a326004433b6d300128bf930f484eaa6302cd7a319ee5e561a12a3625594020c240dba3bebd8a47515841f198ebe432182639616f6a7f9bd7434f05348f7f1db3115a9feeba984a2b73784334de7737ee3704535fca2f4904cb4ad58f172f2648e1d62d058539ac783d032d1833d2b9aad96982c9692e0ddbb661550883ed66f7aa8bce8ff0663a0adda226c7bd0e06dfc72594a387c676a3ca06a30062be1d85f23e3e02c4d65e061b619b04e83a318ec55eca069eb85603" },
        ];
        vectors
    }

    /// FFDH-2 — PGT 의 크기 게이트는 운영 게이트와 같은 표를 쓰며 PGT_* 문자열을 유지한다.
    /// (모두 생성 루프 진입 전에 반환되므로 빠르다.)
    #[test]
    fn pgt_size_gate_matches_approved_pairs() {
        let err_of = |r: Result<PgtResult, &'static str>| match r {
            Ok(_) => "OK",
            Err(e) => e,
        };
        assert_eq!(err_of(generate_probable_primes(1024, 160)), "PGT_PLEN_NOT_SUPPORTED");
        assert_eq!(err_of(generate_probable_primes(2049, 224)), "PGT_PLEN_NOT_SUPPORTED");
        assert_eq!(err_of(generate_probable_primes(2048, 160)), "PGT_QLEN_NOT_SUPPORTED");
        assert_eq!(err_of(generate_probable_primes(2048, 225)), "PGT_QLEN_NOT_SUPPORTED");
        assert_eq!(err_of(generate_probable_primes(3072, 224)), "PGT_PLEN_QLEN_INVALID");
        // 극단값도 산술 넘침 없이 게이트에서 거부 (p_bits + 64 등은 게이트 뒤에만 계산).
        assert_eq!(err_of(generate_probable_primes(u32::MAX, u32::MAX)), "PGT_PLEN_NOT_SUPPORTED");
        assert_eq!(err_of(generate_probable_primes(u32::MAX - 7, 224)), "PGT_PLEN_NOT_SUPPORTED");
        assert_eq!(err_of(generate_probable_primes(2048, u32::MAX - 7)), "PGT_QLEN_NOT_SUPPORTED");
    }

    /// TTAK 파라미터 **생성**(PGT) 코드는 KCAVP 러너와 시험만 쓴다 — 기본(제출) 빌드에
    /// 컴파일되면 안 된다. 각 항목 바로 위 줄이 게이트여야 하고, dead_code 억제는 금지.
    #[test]
    fn pgt_generation_code_not_compiled_into_shipped_module() {
        const GATE: &str = "#[cfg(any(test, feature = \"kcavp\"))]";
        let src = include_str!("dh_params.rs");
        let production = src.split("#[cfg(test)]\nmod tests {").next().unwrap();
        let lines: Vec<&str> = production.lines().map(str::trim).collect();
        let items = [
            "use crate::core::hash::{Sha224, Sha256};",
            "pub struct PgtResult {",
            "pub enum PgtHash {",
            "impl PgtHash {",
            "fn pgt_hash_for(",
            "fn ppgf(",
            "fn generate_j_bytes(",
            "fn ttak_q_at_count(",
            "pub fn generate_probable_primes(",
            "fn generate_g_with_random_h(",
            "pub(crate) fn padded_be(",
        ];
        for item in items {
            let at: Vec<usize> = (0..lines.len()).filter(|&i| lines[i].starts_with(item)).collect();
            assert_eq!(at.len(), 1, "항목을 못 찾음 — 가드 갱신 필요: {item}");
            assert_eq!(lines[at[0] - 1], GATE, "게이트 없음: {item}");
        }
        let allow = ["#[allow(", "dead_code)]"].concat();
        assert!(!production.contains(allow.as_str()), "dh_params.rs 운영 코드에 dead_code 억제");
        // 운영 검증 경로(DhParams::build 가 쓰는 것)는 게이트되면 안 된다.
        for item in [
            "pub(crate) fn try_is_prime_p(",
            "pub(crate) fn try_is_prime_q_for_group(",
            "pub fn is_valid_g(",
            "pub(crate) fn approved_ffc_sizes(",
            "fn miller_rabin_with(",
            "fn random_witness(",
        ] {
            let i = lines.iter().position(|l| l.starts_with(item)).expect(item);
            assert_ne!(lines[i - 1], GATE, "운영 경로가 게이트됨: {item}");
        }
    }

    /// 길이 → 비트 환산은 검사 산술이며 상한(`MAX_FFC_BE_LEN`)을 넘는 길이를 거부한다.
    #[test]
    fn be_len_bits_is_checked_and_bounded() {
        assert_eq!(be_len_bits(0), None, "빈 입력");
        assert_eq!(be_len_bits(1), Some(8));
        assert_eq!(be_len_bits(28), Some(224));
        assert_eq!(be_len_bits(32), Some(256));
        assert_eq!(be_len_bits(256), Some(2048));
        assert_eq!(be_len_bits(384), Some(3072));
        assert_eq!(be_len_bits(MAX_FFC_BE_LEN), Some(8 * MAX_FFC_BE_LEN as u32));
        assert_eq!(be_len_bits(MAX_FFC_BE_LEN + 1), None);
        // `len as u32 * 8` 이 잘리거나 넘치던 길이들.
        assert_eq!(be_len_bits(1 << 29), None);
        assert_eq!(be_len_bits((1 << 29) + 32), None, "u32 곱 넘침 → 256 으로 보이던 값");
        assert_eq!(be_len_bits(u32::MAX as usize), None);
        assert_eq!(be_len_bits(usize::MAX), None);
        // 상한 안에서는 witness 폭(bits + 64)도 넘치지 않는다.
        assert!(8 * (MAX_FFC_BE_LEN as u64) + 64 <= u32::MAX as u64);
        assert_eq!(witness_wide_bits(8 * MAX_FFC_BE_LEN as u32), Ok(8 * MAX_FFC_BE_LEN as u32 + 64));
        assert_eq!(witness_wide_bits(u32::MAX - 63), Err("DH_PARAM_MR_INTERNAL"));
        assert_eq!(witness_wide_bits(u32::MAX), Err("DH_PARAM_MR_INTERNAL"));
    }

    /// PVT 진입점은 빈/과대/길이 불일치 입력을 panic·넘침 없이 거부한다
    /// (KCAVP 러너가 `.req` 의 임의 길이 값을 그대로 넘긴다).
    #[test]
    fn pvt_entry_points_reject_degenerate_and_oversize_lengths() {
        let empty: [u8; 0] = [];
        let over = vec![0xFFu8; MAX_FFC_BE_LEN + 1];
        let q = hex("D6258E460522542E1CEDAF87114D64DBFAB12211601D776402D597D1");

        assert_eq!(try_is_prime_p(&empty), Ok(false));
        assert_eq!(try_is_prime_p(&over), Ok(false));
        assert_eq!(try_is_prime_q_for_group(&empty, 2048), Ok(false));
        assert_eq!(try_is_prime_q_for_group(&over, 2048), Ok(false));
        assert!(!is_prime_pvt(&empty) && !is_prime_pvt(&over));
        assert!(!is_prime_pvt_q(&empty) && !is_prime_pvt_q(&over));

        assert!(!is_valid_g(&empty, &empty, &empty));
        assert!(!is_valid_g(&over, &q, &over), "과대 p");
        assert!(!is_valid_g(&[0xFB], &empty, &[0x02]), "빈 q");
        assert!(!is_valid_g(&[0xFB], &over, &[0x02]), "p 보다 긴 q");
        assert!(!is_valid_g(&[0xFB], &[0x05], &[0x02, 0x00]), "g 길이 ≠ p 길이");

        // 상한 초과 길이는 **값과 무관하게** 거부 — 선행 0 으로 부풀린 작은 소수/부분군도.
        let pad = |v: u8| { let mut b = vec![0u8; MAX_FFC_BE_LEN + 1]; b[MAX_FFC_BE_LEN] = v; b };
        assert_eq!(try_is_prime_p(&pad(0xFB)), Ok(false));
        assert_eq!(try_is_prime_q_for_group(&pad(0xFB), 3072), Ok(false));
        assert!(!is_valid_g(&pad(0xFB), &[0x05], &pad(20)));
        // 상한 바로 아래(= 상한 길이)는 종전대로 값으로 판정.
        let fit = |v: u8| { let mut b = vec![0u8; MAX_FFC_BE_LEN]; b[MAX_FFC_BE_LEN - 1] = v; b };
        assert_eq!(try_is_prime_p(&fit(0xFB)), Ok(true));
        assert!(is_valid_g(&fit(0xFB), &[0x05], &fit(20)));

        // 유효 크기의 결과는 그대로 — 1 byte 소수와 작은 부분군 (p=251, q=5, g=20: 20^5 ≡ 1).
        assert_eq!(try_is_prime_p(&[0xFB]), Ok(true));
        assert_eq!(try_is_prime_p(&[0xF9]), Ok(false)); // 249 = 3·83
        assert_eq!(try_is_prime_q_for_group(&q, 2048), Ok(true));
        assert!(is_valid_g(&[0xFB], &[0x05], &[20]));
        assert!(!is_valid_g(&[0xFB], &[0x05], &[21]));
    }

    /// FFDH-3 — FIPS 186-4 Table C.1 은 라운드 수를 **(L, N) 쌍**으로 정하며 p 와 q 에
    /// 같은 값을 쓴다. 3072-bit 그룹의 q(256-bit)는 64 라운드여야 한다 (과거: q_bits 만
    /// 보고 56 → 합성수 q 오수락 상한 2^-112, 128-bit 보안강도 그룹에 미달).
    #[test]
    fn mr_rounds_follow_fips186_table_c1() {
        assert_eq!(mr_rounds(2048, 224), 56);
        assert_eq!(mr_rounds(2048, 256), 56);
        assert_eq!(mr_rounds(3072, 256), 64);
        // 표에 없는 조합은 보수적으로 최대값.
        assert_eq!(mr_rounds(3072, 224), 64);
        assert_eq!(mr_rounds(1024, 160), 64);
        assert_eq!(mr_rounds(4096, 256), 64);

        // 그룹 문맥이 있는 q 검사: 실제 소수는 라운드 수와 무관하게 PRIME.
        let is_prime_q_for_group =
            |q: &[u8], p_bits: u32| try_is_prime_q_for_group(q, p_bits).expect("OS RNG");
        let q224 = hex("D6258E460522542E1CEDAF87114D64DBFAB12211601D776402D597D1");
        assert!(is_prime_q_for_group(&q224, 2048));
        // TTAK Ⅱ.4 (3072,256) 의 q.
        let q256 = hex("c2a8caf48718007966f2ec134eaba3cbb07f31a8f2667acb5d9b872fa760a401");
        assert!(is_prime_q_for_group(&q256, 3072));
        assert!(is_prime_pvt_q(&q256));
        // 합성수는 계속 거부.
        let mut c = [0u8; 32];
        c[24..].copy_from_slice(&(1093u64 * 1093).to_be_bytes());
        assert!(!is_prime_q_for_group(&c, 3072));
    }

    /// FFDH-4 — witness 난수원 실패는 **Err** 로 보고된다. panic 도, `Ok(false)`(= 엔트로피
    /// 고장을 "합성수" 로 오표기)도 아니다. 운영 경로(`DhParams::build`)는 이 Err 를 그대로
    /// 전달하고, POST(`dh_kat`)는 모든 Err 를 KAT_DH_PARAMS_REJECT → ErrorCritical 로
    /// 처리하므로 기동 시 엔트로피 고장은 fail-closed 다.
    #[test]
    fn miller_rabin_reports_rng_failure_as_error() {
        let q_be = hex("D6258E460522542E1CEDAF87114D64DBFAB12211601D776402D597D1");
        let q = BoxedUint::from_be_slice(&q_be, 224).unwrap();
        let mut calls = 0u32;
        let mut failing = |_: &mut [u8]| -> Result<(), &'static str> {
            calls += 1;
            Err(WITNESS_RNG_FAILED)
        };
        assert_eq!(miller_rabin_with(&q, 56, &mut failing), Err("DH_PARAM_WITNESS_RNG_FAILED"));
        assert_eq!(calls, 1, "첫 실패에서 즉시 중단");

        // 소수체를 통과하는 합성수도 witness 없이는 판정 불가 → Err (false 아님).
        let c = BoxedUint::from(1093u64 * 1093).resize_unchecked(256);
        let mut failing = |_: &mut [u8]| -> Result<(), &'static str> { Err(WITNESS_RNG_FAILED) };
        assert_eq!(miller_rabin_with(&c, 56, &mut failing), Err("DH_PARAM_WITNESS_RNG_FAILED"));

        // witness 가 필요 없는 판정(짝수·소수체)은 난수원을 건드리지 않는다.
        let even = BoxedUint::from(1_000_000u64).resize_unchecked(256);
        let by_three = BoxedUint::from(3u64 * 1093).resize_unchecked(256);
        let mut failing = |_: &mut [u8]| -> Result<(), &'static str> { Err(WITNESS_RNG_FAILED) };
        assert_eq!(miller_rabin_with(&even, 56, &mut failing), Ok(false));
        assert_eq!(miller_rabin_with(&by_three, 56, &mut failing), Ok(false));

        // 정상 난수원에서는 fallible 진입점이 Ok(판정) 을 준다.
        assert_eq!(try_is_prime_q_for_group(&q_be, 2048), Ok(true));
        assert_eq!(try_is_prime_q_for_group(&[0u8; 28], 2048), Ok(false));
    }

    /// FFDH-4 — 고정 바이트열 공급 시 판정이 결정적이다 (카운터 바이트: 1, 2, 3, …).
    /// 1093² 은 base-2 강한유사소수지만 이 바이트열이 만드는 witness 들에는 강한
    /// 거짓말쟁이가 없어 거부된다 (1093² 의 강한 거짓말쟁이 비율 ≈ 1092/1093² ≈ 0.09%).
    #[test]
    fn miller_rabin_with_fixed_bytes_is_deterministic() {
        fn run(n: &BoxedUint, rounds: u32) -> (Result<bool, &'static str>, usize) {
            let mut ctr = 0u8;
            let mut total = 0usize;
            let mut fill = |buf: &mut [u8]| -> Result<(), &'static str> {
                for b in buf.iter_mut() {
                    ctr = ctr.wrapping_add(1);
                    *b = ctr;
                }
                total += buf.len();
                Ok(())
            };
            let r = miller_rabin_with(n, rounds, &mut fill);
            (r, total)
        }
        let q = BoxedUint::from_be_slice(
            &hex("D6258E460522542E1CEDAF87114D64DBFAB12211601D776402D597D1"),
            224,
        )
        .unwrap();
        // 소수: 전 라운드 수행 — 라운드당 (256 + 64)/8 = 40 byte 소비.
        assert_eq!(run(&q, 8), (Ok(true), 8 * 40));
        assert_eq!(run(&q, 8), run(&q, 8));

        let c = BoxedUint::from(1093u64 * 1093).resize_unchecked(256);
        let (verdict, used) = run(&c, 8);
        assert_eq!(verdict, Ok(false), "1093^2 는 합성수");
        assert_eq!(used, 40, "첫 witness 에서 합성수 판정");
        assert_eq!(run(&c, 8), run(&c, 8));
    }

    #[test]
    fn miller_rabin_small_primes() {
        // 7, 11, 13 are all primes; our small-prime sieve will catch them.
        let bits = 64;
        for &p in &[7u64, 11, 13, 17, 19, 23, 97, 101, 103] {
            let u = BoxedUint::from(p).resize_unchecked(bits);
            assert!(miller_rabin_probable_prime(&u, 8), "{} is prime", p);
        }
    }

    #[test]
    fn miller_rabin_small_composites() {
        let bits = 64;
        for &c in &[4u64, 9, 15, 25, 49, 100, 121, 187] {
            let u = BoxedUint::from(c).resize_unchecked(bits);
            assert!(!miller_rabin_probable_prime(&u, 8), "{} is composite", c);
        }
    }

    /// 퇴화 q 회귀 — `is_valid_g` 가 q ∈ {0,1} 을 유효로 보고하면 안 된다.
    /// (q=0 일 때 `pow_bounded_exp(exponent_bits=0)` 이 무조건 1 을 반환하는 단락 경로.)
    #[test]
    fn is_valid_g_rejects_degenerate_q() {
        let p = hex("D7C7A46FFA38EBCCDAF540540F0C4A95F3D5F867990724C403C90C8D38C84B7FC39C7CECF1E94F1DDA813B119072ED58AB132ABE5D30A828861AE733C8D9D936E0078200BF1DD7D9D391AC7A74BF5B900688D326BA78BDC9B488440F942F39F6B1D6BEDFA70E5681E3EF555970932DE95004016AF533385B4D23598E7ECDAC624A6F53DA751AD69B06D990BCA06DF909E4EE915F2B54D5823D0A07AB7D8AC0A9AD1B49648925A242820C030F37A1D5F7603D0D94C34F5D901A5586DFCF576F69E442B4C22829DC5FFA85E7B39193D9981C974485C613C6D0DCF826700ED9D9CBCD96553C699E6ACCBD95D8E6DB02D7A616C276FB8FE6F642505F23173C204BB7");
        let g = hex("29CD7BF7D86609B0A7D88CDEC859329FD10B233205E88A9F7715FFBCFAEC6A8C03EAE9535CD1AB28A7F5334CE5428224D323BEE6CE28C2DBDEC0524301E21A70F1DB09A2ADFCFD950C5B773EE2E1A8CB4EEB7D7F2C1493F8D22A6A161018F5CD85DFC81971B2B2A059FB09493AEAF94B80E3565A216F0859737ED57C297350AD3EB4549C76F8C5055A3D11C48E733FD588E58605D3468A65F7EDE91FD39CF3DC4048B6835F6E8FBB2A6060A924340F6D3B8573FEBA3DC178ED655AF32B362131AAA9F55000914FE9C5BBEA2A8FF613139024B8B83571967472F75C944144425CB533F9162138F7466A4A80F30D1E9A95D27F0322AA0F69EE06AF388A90F51505");

        let q_zero = vec![0u8; 28];
        assert!(!is_valid_g(&p, &q_zero, &g), "q = 0 을 유효 generator 로 보고함");

        let mut q_one = vec![0u8; 28];
        q_one[27] = 1;
        assert!(!is_valid_g(&p, &q_one, &g), "q = 1 을 유효 generator 로 보고함");

        // 정상 q 는 계속 통과 (control).
        let q = hex("D6258E460522542E1CEDAF87114D64DBFAB12211601D776402D597D1");
        assert!(is_valid_g(&p, &q, &g), "정상 (p,q,g) 는 유효해야 함");
    }

    #[test]
    fn miller_rabin_rejects_base2_strong_pseudoprimes_at_q224_width() {
        // F0 회귀: crypto-bigint 가 224→256-bit 정밀도 올림 → random_witness 의 rejection
        // 샘플링 수락창이 ~2^-32 로 좁아져 고정 base-2 로 붕괴하던 결함. base-2 강한
        // 유사소수(Wieferich 제곱 1093²·3511², 인수>251 이라 소수체 통과, base-2 sprp
        // 이나 base-3 아님)를 28-byte(224-bit) q 로 넣으면 합성수이므로 반드시 거부.
        for n in [1093u64 * 1093, 3511u64 * 3511] {
            let mut q28 = [0u8; 28];
            q28[20..].copy_from_slice(&n.to_be_bytes());
            assert!(
                !is_prime_pvt_q(&q28),
                "base-2 강한유사소수 {} 를 소수로 오판 (Miller-Rabin base-2 붕괴)",
                n
            );
        }
        // 실제 NSR 소수 q 는 여전히 통과 (control — 정확성 보존 확인).
        let q_be = hex("D6258E460522542E1CEDAF87114D64DBFAB12211601D776402D597D1");
        assert!(is_prime_pvt_q(&q_be), "NSR Q-224 는 소수 — 통과해야 함");
    }

    /// F0 회귀 (기전 수준) — `random_witness` 가 실제로 **다양한** witness 를 [2, n-2]
    /// 범위에서 뽑는지 직접 확인한다. 과거 결함은 rejection 수락창이 좁아져 고정 `2` 로
    /// 붕괴한 것이었으므로, 결과값 테스트(유사소수 거부)와 별개로 기전 자체를 잠근다.
    #[test]
    fn random_witness_is_diverse_and_in_range() {
        // 224-bit q — 과거 붕괴가 발생하던 정확한 형상 (precision 이 256 으로 올림됨).
        let q_be = hex("D6258E460522542E1CEDAF87114D64DBFAB12211601D776402D597D1");
        let n = BoxedUint::from_be_slice(&q_be, 224).unwrap();
        let bits = n.bits_precision();
        assert_eq!(bits, 256, "crypto-bigint 는 224 → 256 으로 정밀도를 올린다 (결함 전제)");

        let two = BoxedUint::from(2u8).resize_unchecked(bits);
        let n_minus_two = n
            .wrapping_sub(&BoxedUint::one_with_precision(bits))
            .wrapping_sub(&BoxedUint::one_with_precision(bits));

        let mut distinct = std::collections::HashSet::new();
        for _ in 0..32 {
            let a = random_witness(&n, bits, &mut os_witness_fill).expect("OS RNG");
            assert!(a.cmp_vartime(&two) != Ordering::Less, "witness ≥ 2");
            assert!(a.cmp_vartime(&n_minus_two) != Ordering::Greater, "witness ≤ n-2");
            distinct.insert(a.to_be_bytes().to_vec());
        }
        assert!(
            distinct.len() >= 30,
            "witness 가 붕괴됨 — 32 회 중 서로 다른 값이 {} 개뿐 (고정 base 회귀)",
            distinct.len()
        );
    }

    #[test]
    fn miller_rabin_large_prime_p2048() {
        // NSR DH (P2048)(Q224) 첫 record P (KCAVP 요청 record 에 실린 소수 — 검증 완료 주장 아님)
        let p_hex = "D7C7A46FFA38EBCCDAF540540F0C4A95F3D5F867990724C403C90C8D38C84B7FC39C7CECF1E94F1DDA813B119072ED58AB132ABE5D30A828861AE733C8D9D936E0078200BF1DD7D9D391AC7A74BF5B900688D326BA78BDC9B488440F942F39F6B1D6BEDFA70E5681E3EF555970932DE95004016AF533385B4D23598E7ECDAC624A6F53DA751AD69B06D990BCA06DF909E4EE915F2B54D5823D0A07AB7D8AC0A9AD1B49648925A242820C030F37A1D5F7603D0D94C34F5D901A5586DFCF576F69E442B4C22829DC5FFA85E7B39193D9981C974485C613C6D0DCF826700ED9D9CBCD96553C699E6ACCBD95D8E6DB02D7A616C276FB8FE6F642505F23173C204BB7";
        let p_be = hex(p_hex);
        assert!(is_prime_pvt(&p_be), "NSR P-2048 must be PRIME");
    }

    #[test]
    fn miller_rabin_large_prime_q224() {
        let q_hex = "D6258E460522542E1CEDAF87114D64DBFAB12211601D776402D597D1";
        let q_be = hex(q_hex);
        assert!(is_prime_pvt_q(&q_be), "NSR Q-224 must be PRIME");
    }

    /// Minimal MR — just 4 rounds — to see if it works at all for 224 bits.
    #[test]
    fn miller_rabin_q224_minimal_rounds() {
        let q_hex = "D6258E460522542E1CEDAF87114D64DBFAB12211601D776402D597D1";
        let q_be = hex(q_hex);
        let q = BoxedUint::from_be_slice(&q_be, 224).unwrap();
        let result = miller_rabin_probable_prime(&q, 4);
        assert!(result, "MR-4 returns prime for known prime");
    }

    /// PGT — generate ONE P2048-Q224 parameter set, validate with MR.
    /// Marked `#[ignore]` because slow (~30s-2min) — run manually.
    #[test]
    #[ignore]
    fn pgt_p2048_q224_generates_valid_params() {
        let r = generate_probable_primes(2048, 224).unwrap();
        assert_eq!(r.p_be.len(), 256);
        assert_eq!(r.q_be.len(), 28);
        assert_eq!(r.g_be.len(), 256);
        assert!(is_prime_pvt(&r.p_be), "generated P must be prime");
        assert!(is_prime_pvt_q(&r.q_be), "generated Q must be prime");
        assert!(is_valid_g(&r.p_be, &r.q_be, &r.g_be), "generated G must be valid");
    }

    #[test]
    fn nsr_g_validates() {
        let p = hex("D7C7A46FFA38EBCCDAF540540F0C4A95F3D5F867990724C403C90C8D38C84B7FC39C7CECF1E94F1DDA813B119072ED58AB132ABE5D30A828861AE733C8D9D936E0078200BF1DD7D9D391AC7A74BF5B900688D326BA78BDC9B488440F942F39F6B1D6BEDFA70E5681E3EF555970932DE95004016AF533385B4D23598E7ECDAC624A6F53DA751AD69B06D990BCA06DF909E4EE915F2B54D5823D0A07AB7D8AC0A9AD1B49648925A242820C030F37A1D5F7603D0D94C34F5D901A5586DFCF576F69E442B4C22829DC5FFA85E7B39193D9981C974485C613C6D0DCF826700ED9D9CBCD96553C699E6ACCBD95D8E6DB02D7A616C276FB8FE6F642505F23173C204BB7");
        let q = hex("D6258E460522542E1CEDAF87114D64DBFAB12211601D776402D597D1");
        let g = hex("29CD7BF7D86609B0A7D88CDEC859329FD10B233205E88A9F7715FFBCFAEC6A8C03EAE9535CD1AB28A7F5334CE5428224D323BEE6CE28C2DBDEC0524301E21A70F1DB09A2ADFCFD950C5B773EE2E1A8CB4EEB7D7F2C1493F8D22A6A161018F5CD85DFC81971B2B2A059FB09493AEAF94B80E3565A216F0859737ED57C297350AD3EB4549C76F8C5055A3D11C48E733FD588E58605D3468A65F7EDE91FD39CF3DC4048B6835F6E8FBB2A6060A924340F6D3B8573FEBA3DC178ED655AF32B362131AAA9F55000914FE9C5BBEA2A8FF613139024B8B83571967472F75C944144425CB533F9162138F7466A4A80F30D1E9A95D27F0322AA0F69EE06AF388A90F51505");
        assert!(is_valid_g(&p, &q, &g), "NSR G must be valid subgroup generator");
    }

    fn hex(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() / 2);
        let bytes = s.as_bytes();
        let mut i = 0;
        while i + 1 < bytes.len() {
            let hi = nibble(bytes[i]);
            let lo = nibble(bytes[i + 1]);
            out.push((hi << 4) | lo);
            i += 2;
        }
        out
    }
    fn nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("bad hex byte"),
        }
    }
}
