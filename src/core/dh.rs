//! FFC Diffie-Hellman (P2048/P3072) — SP 800-56A Rev.3 §5.7.1.1 FFC DH Primitive.
//!
//! 우선순위 7d (FFDH) — KCMVP 키 설정 카테고리 DH (P2048)(Q224), DH (P2048)(Q256),
//! DH (P3072)(Q256) 의 KAT 처리 핵심.
//!
//! ## 산술 백엔드
//! `crypto-bigint 0.7` `BoxedUint` + Montgomery exponentiation. 산술만 위임 — DH 자체는 우리.
//!
//! ## API
//! - `DhParams::from_components(p, q, g)` — bytes 입력, **전체 도메인 파라미터 검증**:
//!   - 크기: (PLen, QLen) ∈ {(2048,224), (2048,256), (3072,256)} — 쌍으로 승인 목록과 대조
//!   - 구조: p 홀수·MSB set, q MSB set, q | p-1, 2 ≤ g ≤ p-2
//!   - 소수성: p, q Miller-Rabin (`dh_params::try_is_prime_p`, `try_is_prime_q_for_group`)
//!   - 부분군: g^q ≡ 1 mod p (`dh_params::is_valid_g`)
//! - `DhParams::from_trusted_constants(p, q, g)` — 내장 상수 전용, p 소수성 검사만 생략
//! - `DhParams::generate_keypair_with_drbg(rng)` — DRBG reject sampling x ∈ [1, q-1]
//! - `DhParams::import_private_key(x)` — 저장된 비밀키 반입, [1, q-1] 범위 검증
//! - `DhParams::derive_public(sk)` — y = g^x mod p
//! - `DhParams::derive_shared(sk, peer_pk)` — z = peer_y^x mod p
//!     - **Full PK Validation (SP 800-56A §5.6.2.3.1)**: 2 ≤ peer_y ≤ p-2 ∧ peer_y^q ≡ 1 mod p
//!
//! ## 보안 결정
//! - 모든 외부 진입점이 검증 — peer_y 가 작은 부분군에 속하면 derive_shared 즉시 Err.
//! - `x`, `z` 는 `ZeroizeOnDrop` — 평문 CSP 메모리 잔류 방지. 연산 중의 `BoxedUint` 사본
//!   (비밀 지수, z, z 의 Montgomery 형)은 `Zeroizing` 으로 감싸 모든 반환 경로에서 소거.
//! - 비밀 값의 0/1 판정과 범위 비교는 상수시간 (`ct_is_zero_secret`, `ct_is_one_secret`,
//!   `Ord::cmp`). `*_vartime` 은 공개 값에만 쓴다.
//! - `z` 는 raw 공유비밀 — 직접 키로 사용 금지 (KBKDF/HKDF 통과 후).
//! - **힙 잔류물**: 비밀 지수의 거듭제곱은 upstream `pow_bounded_exp` 가 아니라
//!   `pow_secret_exponent` 로 한다. upstream 은 창 선택 버퍼(base^(x 의 마지막 4 bit))를
//!   소거 없이 해제해, 공개 테이블과 대조하면 x 의 하위 4 bit 가 해제된 힙에 남는다.
//! - **스택 잔류물**: 지수 limb·창 값의 spill 은 소스에서 이름으로 지울 수 없다. 비밀을
//!   다루는 본문은 인라인 금지 `*_inner` 에서 실행하고, 래퍼가 반환 직후 같은 깊이에서
//!   `p256::scrub_dead_stack` (16 KiB) 을 부른다. release 실측 (rustc 1.97.0, x86_64):
//!   FFDH 경로의 스택 깊이는 Engine 진입점 아래 약 1.6 KiB (2048·3072-bit 동일 — 큰 수는
//!   전부 힙에 있다). 구조는 scripts/check_ct_scalar_mul.sh (10) 이 기계어에서 확인.

use core::cmp::Ordering;
use crypto_bigint::{
    BoxedUint, CtAssign, CtEq, MontyForm, MontyMultiplier, NonZero, Odd, Resize, Word,
    modular::{BoxedMontyForm, BoxedMontyParams},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::core::dh_params::{is_one_vartime, is_zero_vartime};
use crate::core::ecdsa::p256::scrub_dead_stack;
use crate::rng::drbg::KcmvpDrbg;

/// FFC DH 파라미터 (P, Q, G). PLen ∈ {2048, 3072}, QLen ∈ {224, 256}.
#[derive(Clone, Debug)]
pub struct DhParams {
    p: BoxedUint,
    q: BoxedUint,
    g: BoxedUint,
    p_bits: u32,
    q_bits: u32,
    /// Pre-computed Montgomery params for p (재사용 — keygen + derive_shared 매 호출).
    monty_p: BoxedMontyParams,
}

/// FFC DH 비밀키 (스칼라 x ∈ [1, q-1]).
/// big-endian (q_bits 와 동일한 byte 길이).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DhPrivateKey {
    x_be: Vec<u8>,
}

/// FFC DH 공개키 (y = g^x mod p, big-endian, p_bits / 8 byte).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhPublicKey {
    y_be: Vec<u8>,
}

/// FFC DH 공유비밀 (z = peer_y^x mod p, big-endian, p_bits / 8 byte).
/// Raw 공유비밀 — 직접 키로 사용 금지 (KBKDF 후 사용).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DhSharedSecret {
    z_be: Vec<u8>,
}

impl DhParams {
    /// (p, q, g) bytes (big-endian) → 검증 후 `DhParams`.
    /// - (`p_bits`, `q_bits`) ∈ {(2048,224), (2048,256), (3072,256)} — 승인 쌍만
    /// - p odd, p·q 는 선언 길이를 꽉 채움 (MSB set)
    /// - (p - 1) mod q == 0  ← q 가 p-1 의 인수
    /// - 2 ≤ g ≤ p - 2 (g ≠ 0, ≠ 1, ≠ p-1)
    /// - **p, q 소수성** — Miller-Rabin, 라운드 수는 FIPS 186-4 Table C.1 의 (L, N) 쌍 기준
    ///   (`dh_params::try_is_prime_p`, `dh_params::try_is_prime_q_for_group`)
    /// - **g 의 부분군 소속** — g^q ≡ 1 mod p (`dh_params::is_valid_g`)
    ///
    /// witness 난수원(OS) 고장은 `DH_PARAM_WITNESS_RNG_FAILED` 로 보고된다 (판정 불가 —
    /// "소수가 아님" 과 구분).
    /// **F1 보완 — `pub(crate)`**: 이 검증은 KCAVP DH PVT 로 채점되는 **서비스**이며
    /// 수백 ms 의 연산을 소모한다. 외부 진입점은 FSM 게이트를 거치는
    /// `CryptoEngine::dh_params_from_components`.
    pub(crate) fn from_components(p_be: &[u8], q_be: &[u8], g_be: &[u8]) -> Result<Self, &'static str> {
        Self::build(p_be, q_be, g_be, true)
    }

    /// **모듈에 내장된 상수 전용** — `from_components` 와 같되 **p 의 소수성 검사만 생략**.
    ///
    /// 2048-bit p 의 Miller-Rabin 56 라운드는 약 180 ms 로, POST(`dh_kat`) 가 기동마다
    /// 같은 내장 상수의 소수성을 다시 증명하느라 `power_on()` 시간의 약 90% 를 썼다.
    /// 내장 상수는 (1) 모듈 무결성 HMAC 이 보호하고 (2) 단위 시험
    /// `dh_kat_constants_pass_full_validation` 이 전체 검증 통과를 고정하며 (3) KAT 의
    /// byte-exact 비교가 산술 오류를 검출하므로, 기동 시 재증명은 불필요하다.
    /// 구조 검사·q 소수성·g 부분군 검사는 그대로 수행한다.
    ///
    /// **호출자 제공 파라미터에는 절대 사용 금지** — 합성수 p 를 수락하게 된다.
    pub(crate) fn from_trusted_constants(p_be: &[u8], q_be: &[u8], g_be: &[u8]) -> Result<Self, &'static str> {
        Self::build(p_be, q_be, g_be, false)
    }

    fn build(p_be: &[u8], q_be: &[u8], g_be: &[u8], check_p_prime: bool) -> Result<Self, &'static str> {
        // 크기 게이트 — 길이는 usize 로 비교하고, (PLen, QLen) 을 **쌍으로** 승인 목록과 대조.
        // 두 길이를 따로 보면 비승인 조합 (3072, 224) 가 통과한다.
        use crate::core::dh_params::{approved_ffc_sizes, ffc_p_len_supported, ffc_q_len_supported};
        if !ffc_p_len_supported(p_be.len()) {
            return Err("DH_PARAM_PLEN_NOT_SUPPORTED");
        }
        if !ffc_q_len_supported(q_be.len()) {
            return Err("DH_PARAM_QLEN_NOT_SUPPORTED");
        }
        let (p_bits_actual, q_bits_actual) = approved_ffc_sizes(p_be.len(), q_be.len())
            .ok_or("DH_PARAM_PLEN_QLEN_NOT_APPROVED")?;
        if g_be.len() != p_be.len() {
            return Err("DH_PARAM_G_LEN_NOT_PLEN");
        }

        let p = BoxedUint::from_be_slice(p_be, p_bits_actual)
            .map_err(|_| "DH_PARAM_P_DECODE")?;
        let q = BoxedUint::from_be_slice(q_be, p_bits_actual)
            .map_err(|_| "DH_PARAM_Q_DECODE")?;
        let g = BoxedUint::from_be_slice(g_be, p_bits_actual)
            .map_err(|_| "DH_PARAM_G_DECODE")?;

        // p must be odd & ≥ 2^(p_bits-1) — 첫 바이트의 MSB 확인.
        let p_odd: Odd<BoxedUint> = Option::<Odd<BoxedUint>>::from(p.to_odd())
            .ok_or("DH_PARAM_P_EVEN")?;
        if p_be[0] & 0x80 == 0 {
            return Err("DH_PARAM_P_NOT_FULL_LENGTH");
        }
        if q_be[0] & 0x80 == 0 {
            return Err("DH_PARAM_Q_NOT_FULL_LENGTH");
        }

        // q | (p - 1)
        let p_minus_one = p.wrapping_sub(&BoxedUint::one_with_precision(p_bits_actual));
        let q_nz: NonZero<BoxedUint> = Option::<NonZero<BoxedUint>>::from(q.to_nz())
            .ok_or("DH_PARAM_Q_ZERO")?;
        let rem = p_minus_one.rem_vartime(&q_nz);
        if !is_zero_vartime(&rem) {
            return Err("DH_PARAM_Q_NOT_DIVIDES_P_MINUS_ONE");
        }

        // 2 ≤ g ≤ p - 2
        let two = BoxedUint::from(2u8).resize_unchecked(p_bits_actual);
        let p_minus_two = p_minus_one.wrapping_sub(&BoxedUint::one_with_precision(p_bits_actual));
        if g.cmp_vartime(&two) == Ordering::Less {
            return Err("DH_PARAM_G_LT_2");
        }
        if g.cmp_vartime(&p_minus_two) == Ordering::Greater {
            return Err("DH_PARAM_G_GT_P_MINUS_2");
        }

        // 소수성 + generator 부분군 검증 — 약한/트랩도어 FFC 그룹 거부 (SP 800-56A §5.5.1.1).
        // 호출자 제공 파라미터의 신뢰 경계: composite p/q 또는 order-q 부분군 밖 g 거부.
        // (PVT 카테고리는 from_components 가 아닌 is_prime_pvt 를 직접 호출하므로 영향 없음.)
        // witness 난수원(OS) 고장은 `?` 로 DH_PARAM_WITNESS_RNG_FAILED 를 그대로 전달한다 —
        // panic 도 아니고, "소수가 아님" 으로 오표기하지도 않는다. POST(dh_kat)는 어떤
        // Err 든 KAT_DH_PARAMS_REJECT → ErrorCritical 로 처리하므로 기동 시에는 fail-closed.
        if check_p_prime && !crate::core::dh_params::try_is_prime_p(p_be)? {
            return Err("DH_PARAM_P_NOT_PRIME");
        }
        // q 의 Miller-Rabin 라운드 수는 그룹 (L, N) 쌍으로 결정 (FIPS 186-4 Table C.1).
        if !crate::core::dh_params::try_is_prime_q_for_group(q_be, p_bits_actual)? {
            return Err("DH_PARAM_Q_NOT_PRIME");
        }
        if !crate::core::dh_params::is_valid_g(p_be, q_be, g_be) {
            return Err("DH_PARAM_G_NOT_IN_SUBGROUP");  // g^q ≢ 1 mod p
        }

        let monty_p = BoxedMontyParams::new(p_odd);

        Ok(Self {
            p,
            q,
            g,
            p_bits: p_bits_actual,
            q_bits: q_bits_actual,
            monty_p,
        })
    }

    pub fn p_bits(&self) -> u32 { self.p_bits }
    pub fn q_bits(&self) -> u32 { self.q_bits }

    /// p_bits / 8 (output byte length for KTB1, KAB).
    pub fn p_byte_len(&self) -> usize { (self.p_bits / 8) as usize }
    /// q_bits / 8 (private key byte length).
    pub fn q_byte_len(&self) -> usize { (self.q_bits / 8) as usize }

    /// FFDH 비밀 지수 표본추출 — DRBG reject sampling, x ∈ [1, q-1]. **DRBG 를 쓰는 유일한 구간.**
    ///
    /// 공개키 유도(g^x mod p, 3072-bit 에서 수십 ms)는 여기서 하지 않는다 — 호출측
    /// (`CryptoEngine::dh_keygen`)이 DRBG 락을 놓은 뒤 `derive_public` 을 부른다.
    /// 이 함수에 지수 연산을 넣지 말 것 (`no_exponentiation_while_drbg_guard_is_alive`).
    ///
    /// **재시도 한도 (S-6, 2026-08-26)**: 과거 16 회는 FFDH 에 부족했다. ECDH 와 달리
    /// FFC 의 q 는 자기 비트폭 하한 바로 위일 수 있어(예: RFC 5114 group 23 —
    /// q/2^224 = 0.50043) **시도당 기각확률이 ≈ 0.5** 다. 16 회 연속 기각 확률은
    /// 0.49957^16 ≈ **1/66,440** 이고, 호출측(`CryptoEngine::dh_keygen`)이 이 소진을 DRBG
    /// 고장으로 보아 `ErrorCritical` 로 **영구 잠금**하므로, 정상 키생성 66,440 회당
    /// 1 회 모듈이 벽돌이 된다. 128 회로 올리면 0.5^128 = 2^-128 — 이 수준의 연속
    /// 기각은 실제로 DRBG 고장이므로 fatal 처리가 비로소 타당해진다.
    /// (ECDH P-256/P-224 는 n 이 2^bits 에 근접해 기각확률 ≈ 2^-32 → 16 회로 충분.)
    ///
    /// **F1 — `pub(crate)`**: 외부 진입점은 `CryptoEngine::dh_keygen`.
    #[inline(never)] // 호출자에 합쳐지면 본문 프레임이 호출자의 살아 있는 프레임이 된다.
    pub(crate) fn sample_private_key_with_drbg(
        &self,
        drbg: &mut KcmvpDrbg,
    ) -> Result<DhPrivateKey, &'static str> {
        let out = self.sample_private_key_inner(drbg);
        scrub_dead_stack(); // 후보 바이트의 spill 과 DRBG 출력 경로의 프레임을 덮는다.
        out
    }

    /// `sample_private_key_with_drbg` 본문. `#[inline(never)]` — 래퍼에 합쳐지면 이 프레임이
    /// 래퍼의 살아 있는 프레임이 되어 스택 소거가 닿지 않는다.
    #[inline(never)]
    fn sample_private_key_inner(
        &self,
        drbg: &mut KcmvpDrbg,
    ) -> Result<DhPrivateKey, &'static str> {
        for _ in 0..128 {
            // 후보 바이트와 그 BoxedUint 사본은 모두 `Zeroizing` — DRBG 오류의 `?`,
            // 기각 `continue`, 디코드 오류 등 **어느 탈출 경로에서도** 소거된다.
            let mut x_be = Zeroizing::new(vec![0u8; self.q_byte_len()]);
            // DRBG 오류 문자열은 그대로 전달 (호출측이 is_drbg_fatal_fault 로 판별).
            drbg.generate_with_auto_reseed(&mut x_be, &[])?;
            let x = self.secret_exponent(&x_be).map_err(|_| "DH_KEYGEN_X_DECODE")?;
            if x.cmp(&self.q) != Ordering::Less {  // F6: 비밀 지수 → 상수시간 비교
                continue;  // x ≥ q → 재시도
            }
            if ct_is_zero_secret(&x) {  // F6: 비밀 지수
                continue;  // x == 0 → 재시도
            }
            drop(x);  // BoxedUint 사본 불필요 — 여기서 소거
            // 수락된 경우에만 바이트를 sk 로 이동 (sk 는 ZeroizeOnDrop). 남는 것은 빈 Vec.
            return Ok(DhPrivateKey { x_be: core::mem::take(&mut *x_be) });
        }
        Err("DH_KEYGEN_REJECT_LIMIT")
    }

    /// 일체형 키쌍 생성 = 표본추출 + 공개키 유도 (시험용 — 락 없이 DRBG 를 직접 쥔 호출자).
    /// 운영 경로(`CryptoEngine::dh_keygen`)는 두 반쪽 사이에서 DRBG 락을 놓는다.
    #[cfg(test)]
    pub(crate) fn generate_keypair_with_drbg(
        &self,
        drbg: &mut KcmvpDrbg,
    ) -> Result<(DhPrivateKey, DhPublicKey), &'static str> {
        let sk = self.sample_private_key_with_drbg(drbg)?;
        let pk = self.derive_public(&sk)?;
        Ok((sk, pk))
    }

    /// 비밀 지수 바이트 → `p_bits` 정밀도의 **자동 소거** `BoxedUint`.
    ///
    /// crypto-bigint 의 `BoxedUint` 는 `Zeroize` 는 구현하지만 `Drop` 소거는 없어서,
    /// 수동 `x.zeroize()` 는 `?`/조기 반환 한 줄만 추가돼도 누락된다. 비밀 지수를
    /// 디코드하는 모든 경로가 이 함수를 거치게 해 소거를 타입으로 강제한다.
    /// 길이 검사와 디코드만 수행 — 0 / 범위 판정은 호출측(`ct_is_zero_secret`, `cmp`).
    fn secret_exponent(&self, x_be: &[u8]) -> Result<Zeroizing<BoxedUint>, &'static str> {
        if x_be.len() != self.q_byte_len() {
            return Err("DH_PRIV_LEN_MISMATCH");
        }
        BoxedUint::from_be_slice(x_be, self.p_bits)
            .map(Zeroizing::new)
            .map_err(|_| "DH_PRIV_DECODE")
    }

    /// 키쌍 일치 시험 (KCMVP §7.10 PCT) — y 를 x 에서 **다시** 유도해 비교한다.
    /// 한 번뿐인 g^x 계산에 결함(HW glitch 등)이 있으면 잘못된 공개키가 그대로 나가므로,
    /// ECDH P-256/P-224 keygen 과 같은 "두 번 도출 비교" 를 FFDH 에도 적용한다.
    /// 공개키는 공개값이라 비교는 상수시간일 필요가 없다.
    pub(crate) fn pairwise_consistency_check(
        &self,
        sk: &DhPrivateKey,
        pk: &DhPublicKey,
    ) -> Result<(), &'static str> {
        let again = self.derive_public(sk)?;
        if again == *pk { Ok(()) } else { Err("DH_KEYGEN_PCT_FAIL") }
    }

    /// base^x mod p (Montgomery 형) — **비밀 지수 전용** 고정 4-bit 창 지수 연산.
    /// 지수는 하위 `q_bits` 만 쓴다 (x < q).
    ///
    /// upstream `pow_bounded_exp` 와 같은 알고리즘이지만, 창 선택 버퍼와 누산기를 이 crate 가
    /// 소유해 `Zeroizing` 으로 소거한다. upstream 은 선택 버퍼를 소거 없이 해제한다 — 마지막
    /// 창에서 고른 base^(x mod 16) 이 해제된 힙에 남고, 공개 테이블과 대조하면 x 의 하위
    /// 4 bit 가 나온다 (할당자 프로브로 실측, 2026-12). 곱셈기 내부 버퍼는 upstream 이 drop
    /// 시 소거한다 (`zeroize` feature). 테이블 base^0..15 는 base 가 공개값이라 공개값이다.
    ///
    /// 상수시간: 창 값은 16 항목 전수 `ct_assign` 의 선택 비트로만 쓰인다 — 분기·색인 없음.
    /// 루프 횟수는 공개값 `q_bits` 로 고정. 곱셈은 upstream 의 완전 축약 Montgomery 곱.
    fn pow_secret_exponent(&self, base: &BoxedMontyForm, x: &BoxedUint) -> Zeroizing<BoxedMontyForm> {
        const WINDOW: usize = 4;
        const PER_WORD: usize = Word::BITS as usize / WINDOW;
        let mut mul = <BoxedMontyForm as MontyForm>::Multiplier::from(&self.monty_p);
        let one = BoxedMontyForm::one(&self.monty_p);
        let mut table: Vec<BoxedMontyForm> = Vec::with_capacity(1 << WINDOW);
        table.push(one.clone());
        for i in 1..(1 << WINDOW) {
            let mut next = table[i - 1].clone();
            mul.mul_assign(&mut next, base);
            table.push(next);
        }

        let mut acc = Zeroizing::new(one.clone());
        let mut selected = Zeroizing::new(one);
        let words = x.as_words();
        let windows = self.q_bits as usize / WINDOW; // q_bits ∈ {224, 256}
        for k in (0..windows).rev() {
            if k + 1 != windows {
                for _ in 0..WINDOW {
                    mul.square_assign(&mut acc);
                }
            }
            let nibble: Word = (words[k / PER_WORD] >> (WINDOW * (k % PER_WORD))) & 0xF;
            for (i, entry) in table.iter().enumerate() {
                selected
                    .as_montgomery_mut()
                    .ct_assign(entry.as_montgomery(), (i as Word).ct_eq(&nibble));
            }
            mul.mul_assign(&mut acc, &selected);
        }
        acc
    }

    /// y = g^x mod p (Montgomery exponentiation).
    /// **F1 — `pub(crate)`**: 비밀키 연산은 `CryptoEngine` 경유.
    #[inline(never)]
    pub(crate) fn derive_public(&self, sk: &DhPrivateKey) -> Result<DhPublicKey, &'static str> {
        let out = self.derive_public_inner(sk);
        scrub_dead_stack(); // 지수 limb·창 값의 spill 을 덮는다. 반환값 y 는 공개값.
        out
    }

    /// `derive_public` 본문. `#[inline(never)]` — `sample_private_key_inner` 와 같은 이유.
    #[inline(never)]
    fn derive_public_inner(&self, sk: &DhPrivateKey) -> Result<DhPublicKey, &'static str> {
        let x = self.secret_exponent(&sk.x_be)?;  // 길이 검사 + 디코드, drop 시 소거
        // x must be in [1, q-1] of *this* group (the key object carries no group).
        // Both verdicts are computed before branching, as in `import_private_key_inner`.
        let is_zero = ct_is_zero_secret(&x);  // F6: 비밀 지수
        let out_of_range = x.cmp(&self.q) != Ordering::Less;
        if is_zero {
            return Err("DH_PRIV_ZERO");
        }
        if out_of_range {
            return Err("DH_PRIV_OUT_OF_RANGE");
        }

        let g_monty = BoxedMontyForm::new(self.g.clone(), &self.monty_p);
        // 지수는 q_bits 만 사용 — 효율 (전체 p_bits 보다 짧음).
        let y_monty = self.pow_secret_exponent(&g_monty, &x);
        drop(x);  // 비밀 지수 BoxedUint 사본 소거 (y 는 공개값)
        let y = y_monty.retrieve();
        let y_be = uint_to_be_fixed(&y, self.p_byte_len())?;
        Ok(DhPublicKey { y_be })
    }

    /// z = peer_y^x mod p.
    /// **Full PK Validation 강제** — peer_y 가 [2, p-2] ∧ peer_y^q ≡ 1 mod p.
    /// 검증 실패 → 즉시 Err. 후속 계산 절대 수행 금지 (small-subgroup attack 방어).
    /// **F1 — `pub(crate)`**: 외부 진입점은 `CryptoEngine::dh_agree`.
    #[inline(never)]
    pub(crate) fn derive_shared(
        &self,
        sk: &DhPrivateKey,
        peer_pk: &DhPublicKey,
    ) -> Result<DhSharedSecret, &'static str> {
        let out = self.derive_shared_inner(sk, peer_pk);
        // 지수 limb·창 값·z 의 spill 을 덮는다. 반환값의 z 는 힙에 있다 (포인터만 이동).
        scrub_dead_stack();
        out
    }

    /// `derive_shared` 본문. `#[inline(never)]` — `sample_private_key_inner` 와 같은 이유.
    #[inline(never)]
    fn derive_shared_inner(
        &self,
        sk: &DhPrivateKey,
        peer_pk: &DhPublicKey,
    ) -> Result<DhSharedSecret, &'static str> {
        // derive_public 과 동일한 비밀키 길이 검증 — 잘못된 길이의 x 가 zero-pad 되어
        // 지수가 조용히 truncate/오해석되는 것을 방지.
        if sk.x_be.len() != self.q_byte_len() {
            return Err("DH_PRIV_LEN_MISMATCH");
        }
        self.validate_public_key(peer_pk)?;

        // 비밀 지수·공유비밀의 모든 중간 사본은 `Zeroizing` — 조기 반환에서도 소거된다.
        let x = self.secret_exponent(&sk.x_be)?;
        // x must be in [1, q-1] of *this* group — same check as `derive_public_inner`.
        let is_zero = ct_is_zero_secret(&x);  // F6: 비밀 지수
        let out_of_range = x.cmp(&self.q) != Ordering::Less;
        if is_zero {
            return Err("DH_PRIV_ZERO");
        }
        if out_of_range {
            return Err("DH_PRIV_OUT_OF_RANGE");
        }
        let peer_y = BoxedUint::from_be_slice(&peer_pk.y_be, self.p_bits)
            .map_err(|_| "DH_PEER_DECODE")?;

        let peer_monty = BoxedMontyForm::new(peer_y, &self.monty_p);
        // Montgomery 형 공유비밀(z·R mod p, 가역)도 CSP — `Zeroizing` 으로 돌아온다.
        let z_monty = self.pow_secret_exponent(&peer_monty, &x);
        drop(x);  // 비밀 지수 BoxedUint 사본 소거
        let z = Zeroizing::new(z_monty.retrieve());
        drop(z_monty);
        // z == 1 (이론상 발생 불가지만 spec 권고) → 거부
        // z 는 비밀 → 조기 종료하는 is_one_vartime 이 아니라 상수시간 판정.
        if ct_is_one_secret(&z) {
            return Err("DH_SHARED_IS_ONE");
        }
        // z_be 는 DhSharedSecret 로 이동 (ZeroizeOnDrop); z 는 scope 종료 시 소거.
        // 길이 불변식 위반(Err) 시에도 z 는 Zeroizing 이므로 `?` 반환 전에 소거된다.
        let z_be = uint_to_be_fixed(&z, self.p_byte_len())?;
        Ok(DhSharedSecret { z_be })
    }

    /// 저장된 비밀키 바이트 반입 — **[1, q-1] 전 범위 검증** (SP 800-56A Rev.3 §5.6.1.1).
    ///
    /// `DhPrivateKey::from_be_bytes` 는 q 를 모르므로 길이만 본다. 여기서는 `self.q` 를
    /// 보유하므로 생성 경로(`generate_keypair_with_drbg`)와 **동일한** 범위 검증을 적용해,
    /// x = 0 이나 x ≥ q 인 키가 반입되어 이후 합의가 조용히 무의미해지는 것을 막는다.
    #[inline(never)]
    pub(crate) fn import_private_key(&self, x_be: &[u8]) -> Result<DhPrivateKey, &'static str> {
        let out = self.import_private_key_inner(x_be);
        scrub_dead_stack(); // 반입 지수 바이트의 spill 을 덮는다.
        out
    }

    /// `import_private_key` 본문. `#[inline(never)]` — `sample_private_key_inner` 와 같은 이유.
    #[inline(never)]
    fn import_private_key_inner(&self, x_be: &[u8]) -> Result<DhPrivateKey, &'static str> {
        // 길이 오류는 종전대로 from_be_bytes 의 DH_PRIV_LEN_NOT_QBITS.
        let sk = DhPrivateKey::from_be_bytes(x_be, self.q_bits)?;
        // 반입 지수의 BoxedUint 사본 — 세 탈출 경로(0 / 범위 초과 / 성공) 모두에서 소거.
        let x = self.secret_exponent(&sk.x_be)?;
        // 두 판정을 모두 계산한 뒤 분기 (F6: 비밀 지수 → 상수시간 판정·비교).
        let is_zero = ct_is_zero_secret(&x);
        let out_of_range = x.cmp(&self.q) != Ordering::Less;
        drop(x);
        if is_zero {
            return Err("DH_PRIV_ZERO");
        }
        if out_of_range {
            return Err("DH_PRIV_OUT_OF_RANGE");
        }
        Ok(sk)
    }

    /// 키 래핑 전용 — 비밀 지수 x 를 이 그룹의 [1, q-1] 로 **다시 검증한 뒤** 호출자의
    /// (소거되는) 버퍼 `out` 에 big-endian q 길이로 쓴다. 값으로 돌려주지 않는다.
    ///
    /// 범위 검사가 여기 있는 이유: x ≥ q 인 값을 이 그룹 아래에서 래핑하면 unwrap 의 범위
    /// 검사에서 걸려 **복원할 수 없는 블롭**이 된다 — 저장 시점에 거부한다.
    /// **한계**: 이 검사는 "다른 그룹의 키" 를 걸러내지 못한다 — q 길이가 같은 그룹이면
    /// x < q' 가 거의 항상 성립한다. 그 경우는 `CryptoEngine::wrap_private_key` 가 이 그룹에서
    /// 도출한 y' = g'^x 를 호출자의 공개키와 대조해 거부한다 (`KEY_WRAP_PUBLIC_KEY_MISMATCH`).
    /// `pub(crate)`: 유일한 호출자는 `CryptoEngine::wrap_private_key` (AES-256-GCM 평문).
    #[inline(never)]
    pub(crate) fn private_key_wrap_plaintext_into(
        &self,
        sk: &DhPrivateKey,
        out: &mut [u8],
    ) -> Result<(), &'static str> {
        let r = self.private_key_wrap_plaintext_inner(sk, out);
        scrub_dead_stack(); // 지수 limb 의 spill 을 덮는다.
        r
    }

    /// `private_key_wrap_plaintext_into` 본문. `#[inline(never)]` — `sample_private_key_inner` 와 같은 이유.
    #[inline(never)]
    fn private_key_wrap_plaintext_inner(
        &self,
        sk: &DhPrivateKey,
        out: &mut [u8],
    ) -> Result<(), &'static str> {
        if out.len() != self.q_byte_len() {
            return Err("DH_PRIV_LEN_MISMATCH");
        }
        let x = self.secret_exponent(&sk.x_be)?; // 길이 검사 + 디코드, drop 시 소거
        // 두 판정을 모두 계산한 뒤 분기 (`import_private_key_inner` 와 같은 상수시간 판정).
        let is_zero = ct_is_zero_secret(&x);
        let out_of_range = x.cmp(&self.q) != Ordering::Less;
        drop(x);
        if is_zero {
            return Err("DH_PRIV_ZERO");
        }
        if out_of_range {
            return Err("DH_PRIV_OUT_OF_RANGE");
        }
        out.copy_from_slice(&sk.x_be);
        Ok(())
    }

    /// 키 래핑의 그룹 결합 데이터 (공개값) —
    /// `[p_bits]_16 ∥ [q_bits]_16 ∥ p ∥ q ∥ g` (big-endian; p·g 는 p 길이, q 는 q 길이).
    /// 해시가 아니라 원문을 쓴다: 길이 필드가 있어 부호화가 단사이고, 결합이 해시의
    /// 충돌 저항성에 기대지 않는다 (GHASH 로 1 KiB 남짓을 더 인증할 뿐).
    pub(crate) fn wrap_group_binding(&self) -> Result<Vec<u8>, &'static str> {
        let (p_len, q_len) = (self.p_byte_len(), self.q_byte_len());
        let mut out = Vec::with_capacity(4 + 2 * p_len + q_len);
        // 승인 크기는 2048/3072 · 224/256 뿐 — u16 에 들어간다 (넘치면 오류).
        let p_bits = u16::try_from(self.p_bits).map_err(|_| "DH_ENCODE_LEN")?;
        let q_bits = u16::try_from(self.q_bits).map_err(|_| "DH_ENCODE_LEN")?;
        out.extend_from_slice(&p_bits.to_be_bytes());
        out.extend_from_slice(&q_bits.to_be_bytes());
        out.extend_from_slice(&uint_to_be_fixed(&self.p, p_len)?);
        // q 는 p 정밀도로 보관된다 — 하위 q 길이만 쓴다 (상위는 0).
        let q_wide = uint_to_be_fixed(&self.q, p_len)?;
        out.extend_from_slice(&q_wide[p_len - q_len..]);
        out.extend_from_slice(&uint_to_be_fixed(&self.g, p_len)?);
        Ok(out)
    }

    /// SP 800-56A Rev.3 §5.6.2.3.1 Full Public-Key Validation:
    ///   (1) 2 ≤ y ≤ p - 2
    ///   (2) y^q ≡ 1 mod p   (subgroup membership)
    /// **F1 보완 — `pub(crate)`**: 외부 진입점은 `CryptoEngine::dh_validate_public_key`.
    pub(crate) fn validate_public_key(&self, pk: &DhPublicKey) -> Result<(), &'static str> {
        if pk.y_be.len() != self.p_byte_len() {
            return Err("DH_PUB_LEN_MISMATCH");
        }
        let y = BoxedUint::from_be_slice(&pk.y_be, self.p_bits)
            .map_err(|_| "DH_PUB_DECODE")?;
        let two = BoxedUint::from(2u8).resize_unchecked(self.p_bits);
        let p_minus_two = self.p
            .wrapping_sub(&BoxedUint::one_with_precision(self.p_bits))
            .wrapping_sub(&BoxedUint::one_with_precision(self.p_bits));
        if y.cmp_vartime(&two) == Ordering::Less {
            return Err("DH_PUB_LT_2");
        }
        if y.cmp_vartime(&p_minus_two) == Ordering::Greater {
            return Err("DH_PUB_GT_P_MINUS_2");
        }
        // y^q ≡ 1 mod p
        let y_monty = BoxedMontyForm::new(y, &self.monty_p);
        let one_monty = y_monty.pow_bounded_exp(&self.q, self.q_bits);
        let one_uint = one_monty.retrieve();
        if !is_one_vartime(&one_uint) {
            return Err("DH_PUB_NOT_IN_SUBGROUP");
        }
        Ok(())
    }
}

impl DhPrivateKey {
    /// raw bytes — 내부 KAT/KCAVP 전용. 길이만 검증하며 [1,q-1] 범위 검증은 불가
    /// (q 모듈러스 미보유). 운영 키 설정 경로는 `DhParams::generate_keypair_with_drbg`.
    /// 오용 방지를 위해 **크레이트 외부로는 노출하지 않는다** (`pub(crate)`).
    pub(crate) fn from_be_bytes(x_be: &[u8], q_bits: u32) -> Result<Self, &'static str> {
        // usize 비교 (len*8 의 u32 잘림 회피) + 바이트 정렬되지 않은 q_bits 거부.
        if q_bits % 8 != 0 || x_be.len() != (q_bits / 8) as usize {
            return Err("DH_PRIV_LEN_NOT_QBITS");
        }
        Ok(Self { x_be: x_be.to_vec() })
    }
    // 평문 비밀 지수를 돌려주는 접근자는 **두지 않는다** — `DhPrivateKey` 는 크레이트 루트에서
    // 재공개되는 타입이라 kcavp 빌드에서 CSP 반출 경로가 된다. (모듈 내 시험은 `x_be` 직접 참조.)
    /// 크레이트 내부 단위 시험 전용 (import 왕복 검증). `cfg(test)` + `pub(crate)` 라서
    /// 어떤 배포 빌드(kcavp 포함)에도 존재하지 않는다.
    #[cfg(test)]
    pub(crate) fn test_only_x_be(&self) -> &[u8] { &self.x_be }
}

impl DhPublicKey {
    /// peer 가 보낸 y bytes. **Full PK Validation 은 `derive_shared` 안에서 수행** —
    /// 단독 호출 시 반드시 `DhParams::validate_public_key` 호출 필요.
    pub fn from_be_bytes(y_be: &[u8], p_bits: u32) -> Result<Self, &'static str> {
        // usize 비교 (len*8 의 u32 잘림 회피) + 바이트 정렬되지 않은 p_bits 거부.
        if p_bits % 8 != 0 || y_be.len() != (p_bits / 8) as usize {
            return Err("DH_PUB_LEN_NOT_PBITS");
        }
        Ok(Self { y_be: y_be.to_vec() })
    }
    pub fn as_be_bytes(&self) -> &[u8] { &self.y_be }
}

impl DhSharedSecret {
    /// Z 의 raw p_bits / 8 byte (big-endian) — **검증 도구 전용** (`kcavp` feature / 단위 시험).
    /// 기본(제출) 빌드에는 공개 접근자가 없다: Z 는 경계 밖으로 나가지 않고
    /// `CryptoEngine::derive_key_from_shared_secret` 로만 소비된다 (SP 800-56A §5.8).
    #[cfg(any(test, feature = "kcavp"))]
    pub fn as_be_bytes(&self) -> &[u8] { &self.z_be }
    /// 경계 내부 전용 (POST KAT, 하이브리드 KEX, 엔진 KDF).
    #[cfg(not(any(test, feature = "kcavp")))]
    pub(crate) fn as_be_bytes(&self) -> &[u8] { &self.z_be }
}

// ---------------------------------------------------------------------------
// 헬퍼: BoxedUint → 고정 길이 big-endian bytes.
// ---------------------------------------------------------------------------

/// `u` 를 정확히 `target_len` byte 의 big-endian 으로 직렬화한다 (y, z 공용).
///
/// **불변식**: `p_bits % 64 == 0`. `build()` 가 p_bits 를 2048/3072 로 제한하고
/// crypto-bigint 의 `to_be_bytes` 는 limb 수 × 8 byte 를 돌려주므로, p_bits 정밀도의
/// 값은 항상 정확히 `p_bits / 8` byte 가 된다. 따라서 길이가 같은 경우 하나만 처리하면
/// 충분하고 trim/pad 분기는 필요 없다. 불변식이 깨지면 (panic 이 아니라) Err 를
/// 돌려주되, 그 전에 사본을 소거한다 — 비밀 z 경로에서 호출되기 때문.
/// `into_vec` 은 재할당 없이 같은 버퍼를 넘기므로 z 의 추가 힙 사본이 생기지 않는다.
fn uint_to_be_fixed(u: &BoxedUint, target_len: usize) -> Result<Vec<u8>, &'static str> {
    let mut raw = u.to_be_bytes();
    if raw.len() != target_len {
        raw.zeroize();
        return Err("DH_ENCODE_LEN");
    }
    Ok(raw.into_vec())
}

/// **비밀 값 전용** 0 판정 — 조기 종료 없이 전 word 를 OR-누적한다 (F6).
///
/// `is_zero_vartime` 의 `.all()` 은 첫 비-0 word 에서 단락하므로, 비밀 지수 `x` 에
/// 쓰면 "몇 번째 word 가 처음 비-0 인가" 가 타이밍으로 새어나간다. 비밀 대상 검사는
/// 항상 이 함수를 쓴다. `black_box` 로 옵티마이저의 단락 재도입도 차단.
fn ct_is_zero_secret(u: &BoxedUint) -> bool {
    let mut acc: u64 = 0;
    for w in u.as_words() {
        acc |= *w;
    }
    core::hint::black_box(acc) == 0
}

/// **비밀 값 전용** "== 1" 판정 — `ct_is_zero_secret` 과 같은 형태 (FFDH-5).
///
/// `is_one_vartime` 은 최하위 word 가 1 이 아니면 즉시 반환하고 나머지도 `.all()` 로
/// 단락하므로 공유비밀 `z` 에 쓰면 비밀 limb 에 의존하는 분기가 생긴다. 여기서는
/// (word[0] ^ 1) 과 나머지 word 를 전부 OR-누적한 뒤 한 번만 비교한다.
/// `black_box` 로 옵티마이저의 단락 재도입을 차단. (BoxedUint 는 limb 가 1 개 이상.)
fn ct_is_one_secret(u: &BoxedUint) -> bool {
    let words = u.as_words();
    if words.is_empty() {
        return false; // 길이는 공개 정보
    }
    let mut acc: u64 = words[0] ^ 1;
    for w in &words[1..] {
        acc |= *w;
    }
    core::hint::black_box(acc) == 0
}

// 공개 값용 `is_zero_vartime` / `is_one_vartime` 은 dh_params.rs 의 것을 공유한다
// (과거 두 파일에 같은 본문이 중복). 비밀 값에는 위 두 `ct_*_secret` 만 쓴다.

// ===========================================================================
// 테스트
// ===========================================================================

#[cfg(test)]
mod tests {
    /// `from_trusted_constants` 는 p 의 소수성 검사 **하나만** 생략한다 — 구조 검사,
    /// q 소수성, g 부분군 검사는 그대로 수행되어야 한다.
    #[test]
    fn from_trusted_constants_skips_only_p_primality() {
        let (p, q, g, _rb, _kta1) = nsr_p2048_q224_first_record();
        let err_of = |r: Result<DhParams, &'static str>| match r {
            Ok(_) => "OK",
            Err(e) => e,
        };

        // 정상 상수: 두 생성자 모두 수락, 동일한 파라미터.
        let full = DhParams::from_components(&p, &q, &g).expect("full");
        let fast = DhParams::from_trusted_constants(&p, &q, &g).expect("trusted");
        assert_eq!((full.p_bits(), full.q_bits()), (fast.p_bits(), fast.q_bits()));

        // 구조 검사 유지: 짝수 p.
        let mut p_even = p.clone();
        *p_even.last_mut().unwrap() &= 0xfe;
        assert_eq!(err_of(DhParams::from_trusted_constants(&p_even, &q, &g)), "DH_PARAM_P_EVEN");

        // q 소수성 유지: q+2 는 (p-1) 을 나누지 않으므로 구조 검사에서 먼저 걸린다.
        let mut q_bad = q.clone();
        *q_bad.last_mut().unwrap() ^= 0x02;
        assert_ne!(err_of(DhParams::from_trusted_constants(&p, &q_bad, &g)), "OK");

        // g 부분군 검사 유지: g = 2 는 (압도적 확률로) 위수 q 부분군 밖.
        let mut g_two = vec![0u8; g.len()];
        *g_two.last_mut().unwrap() = 2;
        assert_eq!(
            err_of(DhParams::from_trusted_constants(&p, &q, &g_two)),
            "DH_PARAM_G_NOT_IN_SUBGROUP"
        );

        // 생략되는 검사(p 소수성)는 전체 검증 경로에서 계속 수행된다.
        assert!(crate::core::dh_params::is_prime_pvt(&p));
    }

    use super::*;
    use crate::rng::drbg::KcmvpDrbg;

    /// NSR `<vendor>_kex_I_0/DH_(P2048)(Q224)_KAT.req` 의 첫 record (P, Q, G, rB, KTA1).
    /// 자체 round-trip 검증용 — KTB1, KAB 는 우리 구현이 출력.
    fn nsr_p2048_q224_first_record() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let p = hex_decode_strip("D7C7A46FFA38EBCCDAF540540F0C4A95F3D5F867990724C403C90C8D38C84B7FC39C7CECF1E94F1DDA813B119072ED58AB132ABE5D30A828861AE733C8D9D936E0078200BF1DD7D9D391AC7A74BF5B900688D326BA78BDC9B488440F942F39F6B1D6BEDFA70E5681E3EF555970932DE95004016AF533385B4D23598E7ECDAC624A6F53DA751AD69B06D990BCA06DF909E4EE915F2B54D5823D0A07AB7D8AC0A9AD1B49648925A242820C030F37A1D5F7603D0D94C34F5D901A5586DFCF576F69E442B4C22829DC5FFA85E7B39193D9981C974485C613C6D0DCF826700ED9D9CBCD96553C699E6ACCBD95D8E6DB02D7A616C276FB8FE6F642505F23173C204BB7");
        let q = hex_decode_strip("D6258E460522542E1CEDAF87114D64DBFAB12211601D776402D597D1");
        let g = hex_decode_strip("29CD7BF7D86609B0A7D88CDEC859329FD10B233205E88A9F7715FFBCFAEC6A8C03EAE9535CD1AB28A7F5334CE5428224D323BEE6CE28C2DBDEC0524301E21A70F1DB09A2ADFCFD950C5B773EE2E1A8CB4EEB7D7F2C1493F8D22A6A161018F5CD85DFC81971B2B2A059FB09493AEAF94B80E3565A216F0859737ED57C297350AD3EB4549C76F8C5055A3D11C48E733FD588E58605D3468A65F7EDE91FD39CF3DC4048B6835F6E8FBB2A6060A924340F6D3B8573FEBA3DC178ED655AF32B362131AAA9F55000914FE9C5BBEA2A8FF613139024B8B83571967472F75C944144425CB533F9162138F7466A4A80F30D1E9A95D27F0322AA0F69EE06AF388A90F51505");
        let rb = hex_decode_strip("730B0AB3E9C6A362C51DF46C569E9CAF013AE3A08C6FCF3A090D70BC");
        let kta1 = hex_decode_strip("2AADBE3FC16B779C27A3F2D95EEB45080853392FFDBC2D1188CA26D52E01F3B3D8863E62CF2B5FBDA73BED671915078B9BF7599C12D11B3AB16A6E078EFF308EF632ABD578DD5B1DAF9CCB12DEB1E6BD61660C5375CF7B45010B12EC05BF3F77E074A43BA2F31319E6A9BDCBEA1FCBF0BF7484525BF25DCD26ED10921033B7B05A172DE5A732AC50228F569708CC55E867FEBA3D556941964523583203F86CAA4D84FD4183F9081E7B1DF808CA29982D0C7A3D50D02E507CA6EC846ED728D63FF2A49503D8FE1F7B26152BC5D25D78B4F5B2A9BF08AAABA5D8C9713A31781431218AF31C83C186BC74B81F10484DC8E0E1DA9647B2D827AA10F43F601A75BC50");
        (p, q, g, rb, kta1)
    }

    fn hex_decode_strip(s: &str) -> Vec<u8> {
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

    #[test]
    fn dh_params_construction_p2048_q224_succeeds() {
        let (p, q, g, _, _) = nsr_p2048_q224_first_record();
        let params = DhParams::from_components(&p, &q, &g).unwrap();
        assert_eq!(params.p_bits(), 2048);
        assert_eq!(params.q_bits(), 224);
        assert_eq!(params.p_byte_len(), 256);
        assert_eq!(params.q_byte_len(), 28);
    }

    /// 반입 비밀키 범위 검증 — x = 0 및 x ≥ q 거부 (SP 800-56A §5.6.1.1).
    /// (`DhPrivateKey` 는 CSP 라 `Debug` 미구현 → `unwrap_err()` 대신 match 사용.)
    #[test]
    fn import_private_key_enforces_range() {
        let (p, q, g, _, _) = nsr_p2048_q224_first_record();
        let params = DhParams::from_components(&p, &q, &g).unwrap();
        let qlen = params.q_byte_len();

        fn err_of(r: Result<DhPrivateKey, &'static str>) -> &'static str {
            match r { Err(e) => e, Ok(_) => "UNEXPECTED_OK" }
        }

        assert_eq!(err_of(params.import_private_key(&vec![0u8; qlen])), "DH_PRIV_ZERO");
        assert_eq!(err_of(params.import_private_key(&q)), "DH_PRIV_OUT_OF_RANGE");
        assert_eq!(
            err_of(params.import_private_key(&vec![0u8; qlen - 1])),
            "DH_PRIV_LEN_NOT_QBITS"
        );

        // x = q-1 → 허용 (경계 내 최대값)
        let mut qm1 = q.clone();
        let n = qm1.len();
        qm1[n - 1] -= 1;
        assert!(params.import_private_key(&qm1).is_ok(), "x = q-1 은 유효");

        // x = q+1, x = 2^224 - 1 → 범위 초과 (q 의 마지막 바이트 0xD1 → +1 은 자리올림 없음).
        let mut qp1 = q.clone();
        qp1[n - 1] += 1;
        assert_eq!(err_of(params.import_private_key(&qp1)), "DH_PRIV_OUT_OF_RANGE");
        assert_eq!(err_of(params.import_private_key(&vec![0xFFu8; qlen])), "DH_PRIV_OUT_OF_RANGE");
    }

    // A `DhPrivateKey` carries no group. Used under a group other than its own (same q
    // length) its exponent may be >= that group's q; the derivation paths must reject it
    // like the import and wrap paths do, not exponentiate with it.
    #[test]
    fn derive_paths_reject_exponent_not_below_q() {
        let (p, q, g, _, _) = nsr_p2048_q224_first_record();
        let params = DhParams::from_components(&p, &q, &g).unwrap();
        let mut qm1 = q.clone();
        *qm1.last_mut().unwrap() -= 1;
        let good = params.import_private_key(&qm1).unwrap();
        let peer = params.derive_public(&good).unwrap();

        for x in [q.clone(), vec![0xFFu8; q.len()]] {
            let sk = DhPrivateKey { x_be: x };
            assert_eq!(params.derive_public(&sk).err(), Some("DH_PRIV_OUT_OF_RANGE"));
            assert_eq!(params.derive_shared(&sk, &peer).err(), Some("DH_PRIV_OUT_OF_RANGE"));
        }
        // x = q-1 (largest valid exponent) still works on both paths.
        assert!(params.derive_shared(&good, &peer).is_ok());
    }

    /// FFDH-1 회귀 잠금 — 비밀 지수의 BoxedUint 사본은 **항상** `Zeroizing` 으로 감싸져
    /// 어떤 조기 반환 경로에서도 소거된다. 힙 잔류 자체는 unsafe 없이 관측할 수 없으므로
    /// 반환 타입(컴파일 시점 보증)을 잠근다. helper 는 길이 검사 + 디코드만 하고,
    /// 0 판정은 호출측(`ct_is_zero_secret`)에 남는다.
    #[test]
    fn secret_exponent_rejects_wrong_length_and_is_zeroizing() {
        let (p, q, g, rb, _) = nsr_p2048_q224_first_record();
        let params = DhParams::from_components(&p, &q, &g).unwrap();
        let qlen = params.q_byte_len();

        // 반환 타입 고정: Zeroizing<BoxedUint>.
        let x: zeroize::Zeroizing<BoxedUint> = match params.secret_exponent(&rb) {
            Ok(x) => x,
            Err(e) => panic!("유효한 길이의 지수를 거부함: {e}"),
        };
        assert_eq!(x.bits_precision(), 2048, "p_bits 정밀도로 디코드");
        assert_eq!(&x.to_be_bytes()[256 - qlen..], &rb[..]);

        // 길이 불일치는 helper 에서 DH_PRIV_LEN_MISMATCH.
        for bad_len in [0usize, qlen - 1, qlen + 1, 256] {
            match params.secret_exponent(&vec![1u8; bad_len]) {
                Err(e) => assert_eq!(e, "DH_PRIV_LEN_MISMATCH", "len {bad_len}"),
                Ok(_) => panic!("잘못된 길이 {bad_len} 를 수락함"),
            }
        }

        // helper 는 0 을 거부하지 않는다 (keygen 루프가 문자열 분기 없이 continue 하도록).
        assert!(params.secret_exponent(&vec![0u8; qlen]).is_ok());

        // 0 거부는 호출측에서: derive_public / derive_shared / import_private_key.
        let zero_sk = DhPrivateKey { x_be: vec![0u8; qlen] };
        match params.derive_public(&zero_sk) {
            Err(e) => assert_eq!(e, "DH_PRIV_ZERO"),
            Ok(_) => panic!("x = 0 으로 공개키를 도출함"),
        }
        let sk = DhPrivateKey::from_be_bytes(&rb, 224).unwrap();
        let peer = params.derive_public(&sk).unwrap();
        match params.derive_shared(&zero_sk, &peer) {
            Err(e) => assert_eq!(e, "DH_PRIV_ZERO"),
            Ok(_) => panic!("x = 0 으로 합의를 수행함"),
        }
        match params.import_private_key(&vec![0u8; qlen]) {
            Err(e) => assert_eq!(e, "DH_PRIV_ZERO"),
            Ok(_) => panic!("x = 0 을 반입함"),
        }
    }

    #[test]
    fn derive_shared_rejects_wrong_length_private_key() {
        // M12: derive_shared 는 derive_public 과 동일한 비밀키 길이 검증을 해야 한다.
        let (p, q, g, _, _) = nsr_p2048_q224_first_record();
        let params = DhParams::from_components(&p, &q, &g).unwrap();
        let bad_sk = DhPrivateKey { x_be: vec![0u8; 5] }; // q_byte_len=28, 5 아님
        let dummy_pk = DhPublicKey { y_be: vec![0u8; params.p_byte_len()] };
        match params.derive_shared(&bad_sk, &dummy_pk) {
            Err(e) => assert_eq!(e, "DH_PRIV_LEN_MISMATCH"),
            Ok(_) => panic!("잘못된 길이 비밀키를 수락함"),
        }
    }

    #[test]
    fn from_components_rejects_generator_outside_subgroup() {
        // M14: g 가 order-q 부분군 밖이면 (g^q ≢ 1 mod p) 거부해야 한다.
        // g=3 은 범위 [2,p-2] 내지만 부분군 밖일 확률 ~1 (P(in subgroup) ≈ 2^-1824).
        let (p, q, _, _, _) = nsr_p2048_q224_first_record();
        let mut bad_g = vec![0u8; p.len()];
        let n = bad_g.len();
        bad_g[n - 1] = 3;
        match DhParams::from_components(&p, &q, &bad_g) {
            Err(e) => assert_eq!(e, "DH_PARAM_G_NOT_IN_SUBGROUP"),
            Ok(_) => panic!("부분군 밖 generator 를 수락함"),
        }
    }

    #[test]
    fn dh_params_rejects_q_not_dividing_p_minus_one() {
        let (p, _, g, _, _) = nsr_p2048_q224_first_record();
        // q with MSB=1 + LSB=1 (passes length/odd checks) but random → doesn't divide p-1
        let bad_q = hex_decode_strip("99887766554433221100FFEEDDCCBBAA9988776655443322110011223345");
        // Must be exactly 28 bytes (224 bits)
        let bad_q = &bad_q[..28];
        let r = DhParams::from_components(&p, bad_q, &g);
        assert!(r.is_err(), "임의 q 거부");
        assert_eq!(r.unwrap_err(), "DH_PARAM_Q_NOT_DIVIDES_P_MINUS_ONE");
    }

    #[test]
    fn dh_params_rejects_g_eq_one() {
        let (p, q, _, _, _) = nsr_p2048_q224_first_record();
        let mut bad_g = vec![0u8; 256];
        bad_g[255] = 1;
        let r = DhParams::from_components(&p, &q, &bad_g);
        assert!(r.is_err());
        assert_eq!(r.unwrap_err(), "DH_PARAM_G_LT_2");
    }

    /// NSR KAT 첫 record — round-trip 일관성: derive_public(rB) == KTB1.
    /// (실제 NSR 채점은 이를 .rsp 출력에서 확인 — 여기서는 자체 구현 일관성만)
    #[test]
    fn dh_kat_first_record_derive_public_round_trip() {
        let (p, q, g, rb, kta1) = nsr_p2048_q224_first_record();
        let params = DhParams::from_components(&p, &q, &g).unwrap();
        let sk = DhPrivateKey::from_be_bytes(&rb, 224).unwrap();
        let ktb1 = params.derive_public(&sk).unwrap();
        assert_eq!(ktb1.as_be_bytes().len(), 256);

        // peer_y = KTA1 → derive_shared → z 길이 256 + 1 이 아님
        let peer = DhPublicKey::from_be_bytes(&kta1, 2048).unwrap();
        let z = params.derive_shared(&sk, &peer).unwrap();
        assert_eq!(z.as_be_bytes().len(), 256);

        // FFDH-7(d): 길이만이 아니라 **바이트**를 고정한다. 기대값은 Montgomery 경로와
        // 무관한 독립 계산(이진 제곱-곱 + 나눗셈 축약)으로 구한다. 같은 record 의
        // KTB1/KAB 상수 자체와의 byte-exact 비교는 POST `self_test::dh_kat` 가 수행한다.
        assert_eq!(ktb1.as_be_bytes(), &naive_modexp(&g, &rb, &p)[..], "KTB1 = g^rB mod p");
        assert_eq!(z.as_be_bytes(), &naive_modexp(&kta1, &rb, &p)[..], "KAB = KTA1^rB mod p");
    }

    /// 시험용 독립 모듈러 거듭제곱 — `base^exp mod modulus` (공개 시험 벡터 전용, vartime).
    /// 운영 코드의 `BoxedMontyForm::pow_bounded_exp` 와 경로를 공유하지 않는다.
    fn naive_modexp(base: &[u8], exp: &[u8], modulus: &[u8]) -> Vec<u8> {
        let len = modulus.len();
        let wide = (len as u32) * 16; // 곱이 넘치지 않는 2배 폭
        let m = BoxedUint::from_be_slice(modulus, wide).unwrap();
        let m_nz: NonZero<BoxedUint> = Option::from(m.to_nz()).unwrap();
        let b = BoxedUint::from_be_slice(base, wide).unwrap().rem_vartime(&m_nz);
        let mut acc = BoxedUint::one_with_precision(wide);
        for byte in exp {
            for i in (0..8).rev() {
                acc = acc.wrapping_mul(&acc).rem_vartime(&m_nz);
                if (byte >> i) & 1 == 1 {
                    acc = acc.wrapping_mul(&b).rem_vartime(&m_nz);
                }
            }
        }
        acc.to_be_bytes()[len..].to_vec()
    }

    fn err_of_params(r: Result<DhParams, &'static str>) -> &'static str {
        match r {
            Ok(_) => "OK",
            Err(e) => e,
        }
    }

    fn g_two(len: usize) -> Vec<u8> {
        let mut g = vec![0u8; len];
        g[len - 1] = 2;
        g
    }

    /// FFDH-7(a) — 합성수 p 거부 (소수체에서 걸리는 경우).
    /// p = q·2^1824 + 1 = 2·J·q + 1 (J = 2^1823, q = NSR 소수). 2048-bit, 홀수, q | p-1,
    /// g = 2 는 범위 내 → 구조 검사를 모두 통과하고 **소수성 검사에서만** 걸린다.
    /// 3 | p (J ∈ {2^1823, +1, +2} 중 정확히 하나가 3 의 배수 p 를 만들며 그것이 k = 0;
    /// scratch `gen_ffdh7.py` 로 확인). `from_trusted_constants` 는 p 검사를 생략하므로
    /// 같은 입력이 q/g 단계까지 진행한다 — 생략 범위가 p 소수성 하나뿐임도 함께 고정.
    #[test]
    fn from_components_rejects_composite_p_small_factor() {
        let (_, q, _, _, _) = nsr_p2048_q224_first_record();
        let mut p = vec![0u8; 256];
        p[..28].copy_from_slice(&q);
        p[255] = 1;
        // 3 | p 확인 (시험 전제).
        let p_u = BoxedUint::from_be_slice(&p, 2048).unwrap();
        let three: NonZero<BoxedUint> =
            Option::from(BoxedUint::from(3u8).resize_unchecked(2048).to_nz()).unwrap();
        assert!(is_zero_vartime(&p_u.rem_vartime(&three)), "전제: 3 | p");

        assert_eq!(err_of_params(DhParams::from_components(&p, &q, &g_two(256))), "DH_PARAM_P_NOT_PRIME");
        assert_eq!(
            err_of_params(DhParams::from_trusted_constants(&p, &q, &g_two(256))),
            "DH_PARAM_G_NOT_IN_SUBGROUP"
        );
    }

    /// FFDH-7(a2) — 합성수 p 거부 (소수체를 **통과**하는 경우 → Miller-Rabin 본체가 판정).
    /// p = r², r 은 1024-bit 소수, r ≡ 1 (mod q) → q | r-1 | p-1. p 는 2048-bit (MSB set),
    /// 251 이하 소인수 없음. r² 의 강한 거짓말쟁이는 r-1 개뿐이라 (비율 ≈ 2^-1024)
    /// 무작위 witness 로 확정 거부된다.
    /// 생성: scratch `gen_ffdh7.py` — `random.Random(0xFFD7A2)`, m 무작위, r = 2·m·q + 1 이
    /// sympy.isprime 일 때까지. 독립 확인: `openssl prime -hex` → r "is prime", r² "is not prime".
    #[test]
    fn from_components_rejects_composite_p_square_of_prime() {
        let (_, q, _, _, _) = nsr_p2048_q224_first_record();
        let r = hex_decode_strip("E149678CD85E11CA6E07ABD20F71AB8B92C280A8FC11EC74C92415F4C9F246F7A17B7E4BB8CAAF59402511C25329C2F52A39F04915E0447143679817433E83BFAF4C24B80DB36952A571029FA7FE1B6FECAB1E29204819B7AECFDFED9A9A85A852ACCFF26313941069D272B385E29340FB665DC9754B405F1AE461BDC88C421B");
        assert_eq!(r.len(), 128);
        let r_u = BoxedUint::from_be_slice(&r, 2048).unwrap();
        let p = r_u.wrapping_mul(&r_u).to_be_bytes().to_vec();
        assert_eq!(p.len(), 256);
        assert_eq!(p[0] & 0x80, 0x80, "전제: p 는 2048-bit");

        assert_eq!(err_of_params(DhParams::from_components(&p, &q, &g_two(256))), "DH_PARAM_P_NOT_PRIME");
    }

    /// FFDH-7(b) — 합성수 q 거부. q = r1·r2 (112-bit 소수 둘의 곱, 224-bit, MSB set),
    /// p = 2·J·q + 1 은 **실제 소수** (2048-bit), g = 2. 구조 검사와 p 소수성 검사를 모두
    /// 통과하고 **q 소수성 검사에서만** 걸린다.
    /// 생성: scratch `gen_ffdh7.py` — `random.Random(0xFFD7B)`, r1/r2 = nextprime(112-bit 난수),
    /// J = 1823-bit 난수로 p 가 sympy.isprime 일 때까지 (419 회).
    /// r1 = CA5142F661BCDE080C303C1564ED, r2 = D07865B1A3B310B7D2A6E9217E27.
    /// 독립 확인: `openssl prime -hex` → p "is prime", q "is not prime", r1·r2 각각 "is prime".
    #[test]
    fn from_components_rejects_composite_q() {
        let q = hex_decode_strip("A4C12CDE05E10782C21E0655026B4FDC2F9B0610BA35AC37667C061B");
        let p = hex_decode_strip("9734141FC0926E9CC256416B79DADCFA7EAA695B71C68D0D396B7398E9AF116E68625514B1399CA59E6FFD01930EDBAE729606DC3618C0999FA4BCC60AAAE2AC93F1D64FCFB08C2B51CE5FFD8C8AD0951CE8216E7EC0D011D4C19C36A58CE73E4336D4BAADD2A622DCD0B86C37CEA771C4862854A10469E03A0524FB8FFC8F7B21245F8195A930E8A24E281ACBA07A13D077028E44627782BCF1C39D3696DF34C7FDAD5485D3D62E2E41F34D8DA6CB421F70B9FCB24C6DEDCC221487A5AB850D3F3302923373AB4AB36376D06D139408B9DEB911D9088C87FCD30D0823A1097E16781D17052D8BD96477EB39894B9957A5F3663172CF58CEDD1225F276CD0171");
        assert_eq!((p.len(), q.len()), (256, 28));
        // 전제: q = r1·r2.
        let r1 = BoxedUint::from_be_slice(&hex_decode_strip("CA5142F661BCDE080C303C1564ED"), 256).unwrap();
        let r2 = BoxedUint::from_be_slice(&hex_decode_strip("D07865B1A3B310B7D2A6E9217E27"), 256).unwrap();
        assert_eq!(&r1.wrapping_mul(&r2).to_be_bytes()[4..], &q[..], "전제: q = r1·r2");

        assert_eq!(err_of_params(DhParams::from_components(&p, &q, &g_two(256))), "DH_PARAM_Q_NOT_PRIME");
        // q 검사는 내장 상수 경로에서도 생략되지 않는다.
        assert_eq!(
            err_of_params(DhParams::from_trusted_constants(&p, &q, &g_two(256))),
            "DH_PARAM_Q_NOT_PRIME"
        );
    }

    /// TTAK.KO-12.0001 부록 Ⅱ.3 (2048,256) / Ⅱ.4 (3072,256) 의 (p, q) —
    /// `dh_params::tests::ttak_pgt_vectors_byte_exact` 의 벡터와 동일한 값.
    const TTAK_2048_256_P: &str = "d06eb9f275b3ac7f2970b578ad1c31732a0126844776f95cf07b4194c6def6f416a66751458b0667cdbc44af3f6b58770e674a861c8febf4eea0e50450ec527226b8470717ee768cf39cfd32bc2540d2924e0968e64d47ee4cf0ab6cd192284b826c75082e18840b67bc4cb1f1708173f08825ba4f6e5fb86a357f02c06f8283f3cd58a1ed4d3062f4a5c0d2f26e54c0fa511b5ed5cfd27019d4a90dda7aca50561397abeede9cff45ec6cf3e22dac5caf454b7b9b3b5ffe16128197768114c9cd4be4e9ecdc431a0cc0ed544fd4da1c9e98a2c3cb4297fe1d1387d81c51d4925ede6a8bbaf660ef675549b4aea5267fb5f778d5308dd69175de580ec316c4ef";
    const TTAK_2048_256_Q: &str = "cfefed9c75b5610fdb100d91c4cb8187a007791733128ff143ffedf97f6ffd65";
    const TTAK_3072_256_P: &str = "cbaeace3677e98adb2e49c002b8b0f434143b466515839bf813b097d2d1ee6815008c27a3415bc22316098745e5844f33ecc8887c16dfb1cfb77dc4c3f3571cceefd42918f6c48c3702ab6ef0919b7e8402fc89b35d09a0e5040e3091ee4674be891933c1007e017edd408187e4114b6be5548d78db58b848475a42262d7eb795f08d1611055efea8a6aeb20eb0f1c22f002a2e8195bcbba830b84613531bdd9ec71e5a97a9dccc65d6117b85d0ca66c3fdaa3476e97adcd05a1f4902bd04b92f400c42ba0c9940a326004433b6d300128bf930f484eaa6302cd7a319ee5e561a12a3625594020c240dba3bebd8a47515841f198ebe432182639616f6a7f9bd7434f05348f7f1db3115a9feeba984a2b73784334de7737ee3704535fca2f4904cb4ad58f172f2648e1d62d058539ac783d032d1833d2b9aad96982c9692e0ddbb661550883ed66f7aa8bce8ff0663a0adda226c7bd0e06dfc72594a387c676a3ca06a30062be1d85f23e3e02c4d65e061b619b04e83a318ec55eca069eb85603";
    const TTAK_3072_256_Q: &str = "c2a8caf48718007966f2ec134eaba3cbb07f31a8f2667acb5d9b872fa760a401";

    /// g = 2^((p-1)/q) mod p — 위수 q 부분군의 생성원 (시험에서 계산).
    fn subgroup_generator(p: &[u8], q: &[u8]) -> Vec<u8> {
        let mut e_bytes = {
            // e = (p-1)/q 를 독립 경로로: (p-1) = e·q 를 만족하는 e 를 나눗셈으로 구한다.
            use crypto_bigint::DivVartime;
            let bits = (p.len() * 8) as u32;
            let p_u = BoxedUint::from_be_slice(p, bits).unwrap();
            let q_u = BoxedUint::from_be_slice(q, bits).unwrap();
            let q_nz: NonZero<BoxedUint> = Option::from(q_u.to_nz()).unwrap();
            let pm1 = p_u.wrapping_sub(&BoxedUint::one_with_precision(bits));
            assert!(is_zero_vartime(&pm1.rem_vartime(&q_nz)), "전제: q | p-1");
            pm1.div_vartime(&q_nz).to_be_bytes().to_vec()
        };
        // 선행 0 바이트 제거 (지수 길이만큼만 제곱-곱).
        let nz = e_bytes.iter().position(|b| *b != 0).unwrap();
        e_bytes.drain(..nz);
        let g = naive_modexp(&g_two(p.len()), &e_bytes, p);
        assert!(g.iter().rev().skip(1).any(|b| *b != 0) || g[g.len() - 1] > 1, "g > 1");
        g
    }

    /// 구성 + 키 생성 + 양방향 합의 + 반입 왕복.
    fn construct_and_agree(p_hex: &str, q_hex: &str, p_bits: u32, q_bits: u32) {
        let p = hex_decode_strip(p_hex);
        let q = hex_decode_strip(q_hex);
        let g = subgroup_generator(&p, &q);
        let params = DhParams::from_components(&p, &q, &g).expect("승인 크기 쌍의 유효 파라미터");
        assert_eq!((params.p_bits(), params.q_bits()), (p_bits, q_bits));

        let mut drbg = KcmvpDrbg::new_zeroed();
        drbg.instantiate_with_entropy(&[0x5Au8; 48], &[0xC3u8; 16], b"dh_ffdh7_c", true).expect("inst");
        let (sk_a, pk_a) = params.generate_keypair_with_drbg(&mut drbg).unwrap();
        let (sk_b, pk_b) = params.generate_keypair_with_drbg(&mut drbg).unwrap();
        assert_eq!(sk_a.x_be.len(), (q_bits / 8) as usize);
        assert_eq!(pk_a.as_be_bytes().len(), (p_bits / 8) as usize);
        params.validate_public_key(&pk_a).unwrap();
        params.validate_public_key(&pk_b).unwrap();
        let z_ab = params.derive_shared(&sk_a, &pk_b).unwrap();
        let z_ba = params.derive_shared(&sk_b, &pk_a).unwrap();
        assert_eq!(z_ab.as_be_bytes(), z_ba.as_be_bytes(), "양방향 합의 일치");
        assert_eq!(z_ab.as_be_bytes().len(), (p_bits / 8) as usize);
        // 공개키·공유비밀을 독립 계산과 대조.
        assert_eq!(pk_a.as_be_bytes(), &naive_modexp(&g, &sk_a.x_be, &p)[..]);
        assert_eq!(z_ab.as_be_bytes(), &naive_modexp(pk_b.as_be_bytes(), &sk_a.x_be, &p)[..]);
        // 생성된 키는 반입 범위 검증을 통과한다.
        assert!(params.import_private_key(&sk_a.x_be).is_ok());
    }

    /// FFDH-7(c) — DH (P2048)(Q256) 구성·키생성·합의.
    #[test]
    fn dh_p2048_q256_construct_keygen_agree() {
        construct_and_agree(TTAK_2048_256_P, TTAK_2048_256_Q, 2048, 256);
    }

    /// FFDH-7(c) — DH (P3072)(Q256) 구성·키생성·합의.
    /// `#[ignore]`: 3072-bit 전체 검증(Miller-Rabin 64 라운드)이 시험 프로파일에서 약 7 초 —
    /// 기본 실행에서는 제외하고 `cargo test --lib dh_p3072_q256 -- --ignored` 로 수동 실행.
    #[test]
    #[ignore]
    fn dh_p3072_q256_construct_keygen_agree() {
        construct_and_agree(TTAK_3072_256_P, TTAK_3072_256_Q, 3072, 256);
    }

    /// FFDH-7(e) — `generate_keypair_with_drbg` 가 돌려주는 x 는 항상 1 ≤ x < q.
    /// 생성 키의 바이트를 `import_private_key`(0 / ≥ q 거부)에 다시 넣어 범위를 고정하고,
    /// 공개키가 그 x 의 `derive_public` 결과와 같은지 확인한다. (x_be 는 모듈 내 직접 참조 —
    /// 평문 접근자는 FFDH-6 에서 제거됨.)
    #[test]
    fn keygen_private_keys_are_in_range() {
        let (p, q, g, _, _) = nsr_p2048_q224_first_record();
        let params = DhParams::from_components(&p, &q, &g).unwrap();
        let mut drbg = KcmvpDrbg::new_zeroed();
        drbg.instantiate_with_entropy(&[0x17u8; 48], &[0x71u8; 16], b"dh_ffdh7_e", true).expect("inst");
        let mut seen = std::collections::HashSet::new();
        for i in 0..32 {
            let (sk, pk) = params.generate_keypair_with_drbg(&mut drbg).unwrap();
            assert_eq!(sk.x_be.len(), 28);
            let imported = match params.import_private_key(&sk.x_be) {
                Ok(k) => k,
                Err(e) => panic!("keygen #{i} 의 x 가 범위 밖: {e}"),
            };
            assert_eq!(params.derive_public(&imported).unwrap(), pk, "pk = g^x (#{i})");
            assert!(seen.insert(sk.x_be.clone()), "키 중복 (#{i})");
        }
    }

    /// 표본추출 반쪽은 x ∈ [1, q-1] 만 돌려주고, "표본추출 → 공개키 유도" 합성은
    /// 같은 DRBG 상태에서 `generate_keypair_with_drbg` 와 같은 키쌍을 낸다.
    #[test]
    fn sample_private_key_is_in_range_and_composes_to_keypair() {
        let (p, q, g, _, _) = nsr_p2048_q224_first_record();
        let params = DhParams::from_components(&p, &q, &g).unwrap();
        let fresh = || {
            let mut d = KcmvpDrbg::new_zeroed();
            d.instantiate_with_entropy(&[0x3Cu8; 48], &[0xC3u8; 16], b"dh_split", true).expect("inst");
            d
        };
        let (mut whole, mut halves) = (fresh(), fresh());
        for i in 0..16 {
            let (sk_ref, pk_ref) = params.generate_keypair_with_drbg(&mut whole).unwrap();
            let sk = params.sample_private_key_with_drbg(&mut halves).unwrap();
            assert_eq!(sk.x_be.len(), 28);
            // import_private_key 는 0 과 ≥ q 를 거부 → 통과하면 1 ≤ x ≤ q-1.
            assert!(params.import_private_key(&sk.x_be).is_ok(), "x 범위 밖 (#{i})");
            let pk = params.derive_public(&sk).unwrap();
            assert_eq!(sk.x_be, sk_ref.x_be, "비밀키 불일치 (#{i})");
            assert_eq!(pk, pk_ref, "공개키 불일치 (#{i})");
        }
    }

    /// 표본추출 반쪽은 DRBG 오류 문자열을 그대로 전달한다 (엔진의 고장 분류가 의존).
    #[test]
    fn sample_private_key_propagates_drbg_error() {
        let (p, q, g, _, _) = nsr_p2048_q224_first_record();
        let params = DhParams::from_components(&p, &q, &g).unwrap();
        let mut drbg = KcmvpDrbg::new_zeroed(); // 미인스턴스
        let whole = params.generate_keypair_with_drbg(&mut drbg).err();
        let half = params.sample_private_key_with_drbg(&mut drbg).err();
        assert!(half.is_some());
        assert_eq!(half, whole);
    }

    /// DRBG 락 구간에 모듈러 지수 연산이 없다 — 구조 고정 (소스 스캔).
    /// (a) 표본추출 함수 본문은 지수 연산/공개키 유도를 부르지 않는다.
    /// (b) `CryptoEngine::dh_keygen` 은 락 블록 안에서 표본추출만 하고, 블록이 닫힌 뒤에
    ///     공개키 유도와 PCT 를 수행한다.
    #[test]
    fn no_exponentiation_while_drbg_guard_is_alive() {
        fn between<'a>(src: &'a str, start: &str, end: &str) -> &'a str {
            let from = src.find(start).unwrap_or_else(|| panic!("시작 표식 없음: {start}"));
            let len = src[from..].find(end).unwrap_or_else(|| panic!("끝 표식 없음: {end}"));
            &src[from..from + len]
        }
        let heavy = ["derive_public", "pairwise_consistency_check", "pow", "MontyForm", "derive_shared"];

        // (a) dh.rs — 표본추출 함수 본문.
        let dh = include_str!("dh.rs").split("\n#[cfg(test)]\nmod tests {").next().unwrap();
        let sample = between(dh, "fn sample_private_key_inner(", "\n    }\n");
        assert!(sample.contains("generate_with_auto_reseed"), "표본추출 본문을 못 찾음");
        for h in heavy {
            assert!(!sample.contains(h), "표본추출 함수가 `{h}` 를 사용");
        }

        // (b) lib.rs — dh_keygen 의 락 블록.
        let lib = include_str!("../lib.rs").split("\nmod unit_tests {").next().unwrap();
        let body = between(lib, "pub fn dh_keygen(", "\n    }\n");
        assert_eq!(body.matches("lock_drbg()").count(), 1, "락 획득은 한 번");
        let lock_at = body.find("lock_drbg()").unwrap();
        let close_at = lock_at + body[lock_at..].find("\n            };").expect("락 블록의 끝");
        let locked = &body[lock_at..close_at];
        assert!(locked.contains("sample_private_key_with_drbg("), "락 구간에서 표본추출");
        for h in heavy.iter().chain(["generate_keypair_with_drbg"].iter()) {
            assert!(!locked.contains(h), "DRBG 락 구간에 `{h}`");
        }
        let after = &body[close_at..];
        assert!(!after.contains("drbg_lock"), "락 블록 밖에서 guard 사용");
        assert!(!body.contains("generate_keypair_with_drbg"), "일체형 keygen 은 엔진에서 쓰지 않는다");
        let derive_at = after.find("derive_public(").expect("락 해제 뒤 공개키 유도");
        let pct_at = after.find("pairwise_consistency_check(").expect("PCT 유지");
        assert!(derive_at < pct_at, "유도 → PCT 순서");
        assert!(after.contains("\"DH_KEYGEN_PCT_FAIL\""), "PCT 실패 코드 유지");
    }

    /// 비밀 지수 경로는 upstream `pow_bounded_exp` 를 쓰지 않는다 — 그 함수는 창 선택 버퍼
    /// (base^(x 의 마지막 nibble))를 소거 없이 해제한다 (할당자 프로브로 실측). 공개 지수 q 를
    /// 쓰는 `validate_public_key` 한 곳만 허용. 그리고 비밀을 다루는 네 본문은 인라인 금지
    /// `*_inner` 이고 래퍼가 그 직후 `scrub_dead_stack` 을 부른다 (구조 고정 — 소스 스캔.
    /// 기계어 수준 확인은 scripts/check_ct_scalar_mul.sh (10)).
    #[test]
    fn secret_exponent_paths_own_their_buffers_and_scrub_the_stack() {
        let dh = include_str!("dh.rs").split("\n#[cfg(test)]\nmod tests {").next().unwrap();
        let lines: Vec<&str> = dh.lines().filter(|l| !l.trim_start().starts_with("//")).collect();
        let code: String = lines.join("\n");
        assert_eq!(code.matches(".pow_bounded_exp(").count(), 1, "upstream pow 는 공개 지수 한 곳만");
        assert!(code.contains(".pow_bounded_exp(&self.q, self.q_bits)"), "허용된 호출은 y^q 검사");
        assert_eq!(code.matches(".pow(").count(), 0);
        assert_eq!(code.matches("self.pow_secret_exponent(").count(), 2, "derive_public + derive_shared");

        for name in ["sample_private_key", "derive_public", "derive_shared", "import_private_key"] {
            let wrapper = if name == "sample_private_key" { "sample_private_key_with_drbg" } else { name };
            let at = code.find(&format!("fn {wrapper}(")).unwrap_or_else(|| panic!("{wrapper} 없음"));
            let end = at + code[at..].find("\n    }\n").unwrap();
            let body = &code[at..end];
            let inner_at = body.find(&format!("{name}_inner(")).unwrap_or_else(|| panic!("{wrapper}: inner 호출 없음"));
            let scrub_at = body.find("scrub_dead_stack()").unwrap_or_else(|| panic!("{wrapper}: 스택 소거 없음"));
            assert!(inner_at < scrub_at, "{wrapper}: inner → scrub 순서");
            // 래퍼와 inner 둘 다 인라인 금지 (정의 바로 윗줄).
            for f in [wrapper.to_string(), format!("{name}_inner")] {
                let i = lines.iter().position(|l| l.contains(&format!("fn {f}("))).unwrap_or_else(|| panic!("{f} 없음"));
                assert!(lines[i - 1].trim_start().starts_with("#[inline(never)]"), "{f}: 인라인 금지 없음");
            }
        }
    }

    /// `pow_secret_exponent` 는 upstream `pow_bounded_exp` 와 같은 값을 낸다 (경계 지수 포함).
    #[test]
    fn pow_secret_exponent_matches_upstream_pow() {
        fn check(params: &DhParams, base_be: &[u8], exps: &[Vec<u8>]) {
            let base = BoxedUint::from_be_slice(base_be, params.p_bits).unwrap();
            let base_m = BoxedMontyForm::new(base, &params.monty_p);
            for e in exps {
                assert_eq!(e.len(), params.q_byte_len());
                let x = BoxedUint::from_be_slice(e, params.p_bits).unwrap();
                let want = base_m.pow_bounded_exp(&x, params.q_bits).retrieve();
                let got = params.pow_secret_exponent(&base_m, &x).retrieve();
                assert_eq!(got, want, "지수 {:02x?}", e);
            }
        }
        fn edge_exponents(q: &[u8]) -> Vec<Vec<u8>> {
            let n = q.len();
            let small = |v: u8| { let mut e = vec![0u8; n]; e[n - 1] = v; e };
            let mut v = vec![small(0), small(1), small(2), small(15), small(16), small(17), small(0xF0), small(0xFF)];
            v.push(vec![0xFF; n]);                    // 모든 창 = 15 (q 이상이어도 함수는 그대로 계산)
            v.push(vec![0x10; n]);                    // 창 값 0 과 1 이 번갈아
            let mut top = vec![0u8; n]; top[0] = 0x80; v.push(top); // 최상위 bit 만
            let mut qm1 = q.to_vec(); *qm1.last_mut().unwrap() -= 1; v.push(qm1); // q-1 (q 는 홀수)
            v.push((0..n).map(|i| (i as u8).wrapping_mul(0x9D).wrapping_add(0x3B)).collect());
            v
        }
        let (p, q, g, rb, kta1) = nsr_p2048_q224_first_record();
        let params = DhParams::from_trusted_constants(&p, &q, &g).unwrap();
        let mut exps = edge_exponents(&q);
        exps.push(rb);
        check(&params, &g, &exps);
        check(&params, &kta1, &exps);

        let p = hex_decode_strip(TTAK_2048_256_P);
        let q = hex_decode_strip(TTAK_2048_256_Q);
        let g = subgroup_generator(&p, &q);
        let params = DhParams::from_trusted_constants(&p, &q, &g).unwrap();
        check(&params, &g, &edge_exponents(&q));
    }

    /// 같은 대조를 3072-bit 에서 (구성이 느려 기본 실행에서는 제외).
    #[test]
    #[ignore]
    fn pow_secret_exponent_matches_upstream_pow_p3072() {
        let p = hex_decode_strip(TTAK_3072_256_P);
        let q = hex_decode_strip(TTAK_3072_256_Q);
        let g = subgroup_generator(&p, &q);
        let params = DhParams::from_trusted_constants(&p, &q, &g).unwrap();
        let base_m = BoxedMontyForm::new(BoxedUint::from_be_slice(&g, 3072).unwrap(), &params.monty_p);
        for seed in [0x3Bu8, 0x7F, 0xFF, 0x01] {
            let e: Vec<u8> = (0..32).map(|i| (i as u8).wrapping_mul(0x9D).wrapping_add(seed)).collect();
            let x = BoxedUint::from_be_slice(&e, 3072).unwrap();
            assert_eq!(
                params.pow_secret_exponent(&base_m, &x).retrieve(),
                base_m.pow_bounded_exp(&x, 256).retrieve()
            );
        }
    }

    /// KCMVP §7.10 PCT: 정상 키쌍은 통과, 공개키가 다른 키의 것이면 (g^x 계산 결함 모사) 거부.
    #[test]
    fn keypair_pairwise_consistency_detects_mismatch() {
        let (p, q, g, _, _) = nsr_p2048_q224_first_record();
        let params = DhParams::from_components(&p, &q, &g).unwrap();
        let mut drbg = KcmvpDrbg::new_zeroed();
        drbg.instantiate_with_entropy(&[0x29u8; 48], &[0x92u8; 16], b"dh_pct", true).expect("inst");
        let (sk_a, pk_a) = params.generate_keypair_with_drbg(&mut drbg).unwrap();
        let (_sk_b, pk_b) = params.generate_keypair_with_drbg(&mut drbg).unwrap();
        assert_eq!(params.pairwise_consistency_check(&sk_a, &pk_a), Ok(()));
        assert_eq!(params.pairwise_consistency_check(&sk_a, &pk_b), Err("DH_KEYGEN_PCT_FAIL"));
    }

    /// Alice + Bob 양방향 합의 일관성. 자체 round-trip — KTA1, KTB1 모두 우리 생성.
    #[test]
    fn dh_self_keygen_bidirectional_agreement() {
        let (p, q, g, _, _) = nsr_p2048_q224_first_record();
        let params = DhParams::from_components(&p, &q, &g).unwrap();
        let mut drbg = KcmvpDrbg::new_zeroed();
        let entropy = [0x42u8; 48];
        let nonce = [0x99u8; 16];
        drbg.instantiate_with_entropy(&entropy, &nonce, b"dh_test_seed_v1", true).expect("inst");
        let (sk_a, pk_a) = params.generate_keypair_with_drbg(&mut drbg).unwrap();
        let (sk_b, pk_b) = params.generate_keypair_with_drbg(&mut drbg).unwrap();
        let z_ab = params.derive_shared(&sk_a, &pk_b).unwrap();
        let z_ba = params.derive_shared(&sk_b, &pk_a).unwrap();
        assert_eq!(z_ab.as_be_bytes(), z_ba.as_be_bytes(), "양방향 합의 일치");
    }

    #[test]
    fn dh_validate_pk_rejects_y_eq_one() {
        let (p, q, g, _, _) = nsr_p2048_q224_first_record();
        let params = DhParams::from_components(&p, &q, &g).unwrap();
        let mut bad = vec![0u8; 256];
        bad[255] = 1;
        let pk = DhPublicKey::from_be_bytes(&bad, 2048).unwrap();
        let r = params.validate_public_key(&pk);
        assert!(r.is_err());
        assert_eq!(r.unwrap_err(), "DH_PUB_LT_2");
    }

    #[test]
    fn dh_validate_pk_rejects_y_eq_p_minus_one() {
        // y = p - 1 은 위수 2 원소 (작은 부분군). 부분군 검사까지 가면 q 가 홀수 소수라
        // y^q ≡ -1 ≢ 1 로 걸리겠지만, 그 전에 범위 검사 (y ≤ p-2) 에서 먼저 거부된다 —
        // 따라서 기대 오류는 DH_PUB_NOT_IN_SUBGROUP 이 아니라 DH_PUB_GT_P_MINUS_2.
        let (p, q, g, _, _) = nsr_p2048_q224_first_record();
        let params = DhParams::from_components(&p, &q, &g).unwrap();
        let p_minus_one: Vec<u8> = {
            let mut tmp = p.clone();
            // subtract 1
            for i in (0..tmp.len()).rev() {
                if tmp[i] == 0 { tmp[i] = 0xff; } else { tmp[i] -= 1; break; }
            }
            tmp
        };
        let pk = DhPublicKey::from_be_bytes(&p_minus_one, 2048).unwrap();
        let r = params.validate_public_key(&pk);
        assert!(r.is_err(), "y = p-1 (= p-2 + 1) 거부");
        assert_eq!(r.unwrap_err(), "DH_PUB_GT_P_MINUS_2");
    }

    /// FFDH-2 — 승인된 FFC 크기 쌍은 (2048,224), (2048,256), (3072,256) 뿐이다.
    /// (3072,224) 는 PLen·QLen 각각은 지원 값이지만 쌍으로는 비승인 → 크기 게이트에서 거부.
    /// (수정 전에는 두 길이를 독립 검사해 게이트를 통과했고, 아래 입력은 뒤의 구조 검사
    /// DH_PARAM_Q_NOT_DIVIDES_P_MINUS_ONE 에서야 걸렸다 — 실제 3072/224 파라미터는 수락됐다.)
    #[test]
    fn from_components_rejects_unapproved_size_pair() {
        let err_of = |r: Result<DhParams, &'static str>| match r {
            Ok(_) => "OK",
            Err(e) => e,
        };
        let p = vec![0xFFu8; 384];
        let mut q = vec![0x55u8; 28];
        q[0] |= 0x80;
        q[27] |= 0x01;
        let mut g = vec![0u8; 384];
        g[383] = 2;
        assert_eq!(err_of(DhParams::from_components(&p, &q, &g)), "DH_PARAM_PLEN_QLEN_NOT_APPROVED");
        assert_eq!(
            err_of(DhParams::from_trusted_constants(&p, &q, &g)),
            "DH_PARAM_PLEN_QLEN_NOT_APPROVED"
        );

        // 오류 우선순위: PLen → QLen → 쌍 → g 길이.
        let g_short = vec![2u8; 256];
        assert_eq!(err_of(DhParams::from_components(&p, &q, &g_short)), "DH_PARAM_PLEN_QLEN_NOT_APPROVED");
        assert_eq!(
            err_of(DhParams::from_components(&vec![0xFFu8; 255], &q, &g)),
            "DH_PARAM_PLEN_NOT_SUPPORTED"
        );
        assert_eq!(
            err_of(DhParams::from_components(&vec![0xFFu8; 255], &vec![0xFFu8; 27], &g)),
            "DH_PARAM_PLEN_NOT_SUPPORTED"
        );
        assert_eq!(
            err_of(DhParams::from_components(&p, &vec![0xFFu8; 27], &g)),
            "DH_PARAM_QLEN_NOT_SUPPORTED"
        );
        let q32 = vec![0xFFu8; 32];
        assert_eq!(err_of(DhParams::from_components(&p, &q32, &g_short)), "DH_PARAM_G_LEN_NOT_PLEN");

        // 승인 3쌍은 게이트 통과 (helper 직접 확인 — 전체 구성은 실제 파라미터가 필요).
        use crate::core::dh_params::approved_ffc_sizes;
        assert_eq!(approved_ffc_sizes(256, 28), Some((2048, 224)));
        assert_eq!(approved_ffc_sizes(256, 32), Some((2048, 256)));
        assert_eq!(approved_ffc_sizes(384, 32), Some((3072, 256)));
        assert_eq!(approved_ffc_sizes(384, 28), None);
        assert_eq!(approved_ffc_sizes(128, 20), None);
        assert_eq!(approved_ffc_sizes(0, 0), None);
        assert_eq!(approved_ffc_sizes(usize::MAX, 32), None);
    }

    /// FFDH-5 — 비밀 z 의 "== 1" 판정은 조기 종료 없는 `ct_is_one_secret` 을 쓴다.
    /// 결과는 vartime 쌍둥이와 항상 같아야 한다 (판정값 불변, 실행 형태만 다름).
    #[test]
    fn ct_is_one_secret_matches_vartime() {
        let bits = 2048;
        let one = BoxedUint::one_with_precision(bits);
        let mut cases = vec![
            BoxedUint::zero_with_precision(bits),
            one.clone(),
            BoxedUint::from(2u8).resize_unchecked(bits),
            BoxedUint::from(1u128 << 64).resize_unchecked(bits),       // 2^64   (low limb 0)
            BoxedUint::from((1u128 << 64) + 1).resize_unchecked(bits), // 2^64+1 (low limb 1)
            BoxedUint::from(u64::MAX).resize_unchecked(bits),
            BoxedUint::from_be_slice(&[0xFFu8; 256], bits).unwrap(),
        ];
        // 최상위 limb 만 1, 최하위 limb 가 1 이고 최상위 비트도 선 값.
        let mut top = vec![0u8; 256];
        top[0] = 0x80;
        cases.push(BoxedUint::from_be_slice(&top, bits).unwrap());
        top[255] = 0x01;
        cases.push(BoxedUint::from_be_slice(&top, bits).unwrap());
        for (i, c) in cases.iter().enumerate() {
            assert_eq!(ct_is_one_secret(c), is_one_vartime(c), "case {i}");
        }
        assert!(ct_is_one_secret(&one));
        assert_eq!(cases.iter().filter(|c| ct_is_one_secret(c)).count(), 1);
        // 3072-bit 정밀도에서도 동일.
        assert!(ct_is_one_secret(&BoxedUint::one_with_precision(3072)));
        assert!(!ct_is_one_secret(&BoxedUint::zero_with_precision(3072)));
    }

    /// FFDH-9 고정 — dh.rs 의 직렬화는 PGT 의 `padded_be` 와 같은 바이트를 낸다
    /// (2048/3072-bit, 선행 0 바이트 포함). 리팩터 전후로 동일해야 한다.
    #[test]
    fn to_be_fixed_matches_padded_be() {
        use crate::core::dh_params::padded_be;
        for (bits, len) in [(2048u32, 256usize), (3072, 384)] {
            let mut full = vec![0u8; len];
            for (i, b) in full.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(37).wrapping_add(0x81);
            }
            let mut lead_zero = full.clone();
            lead_zero[..9].fill(0);
            let mut small = vec![0u8; len];
            small[len - 1] = 1;
            for bytes in [full, lead_zero, small, vec![0u8; len], vec![0xFFu8; len]] {
                let u = BoxedUint::from_be_slice(&bytes, bits).unwrap();
                let ours = uint_to_be_fixed(&u, len).unwrap();
                assert_eq!(ours, bytes, "원본 바이트 복원 ({bits})");
                assert_eq!(ours, padded_be(&u, len), "padded_be 와 동일 ({bits})");
            }
        }
        // 길이 불변식 위반은 panic 이 아니라 Err (정밀도 2048 → 255/257 byte 요청).
        let u = BoxedUint::one_with_precision(2048);
        assert_eq!(uint_to_be_fixed(&u, 255), Err("DH_ENCODE_LEN"));
        assert_eq!(uint_to_be_fixed(&u, 257), Err("DH_ENCODE_LEN"));
    }

    /// FFDH-2 — 키 바이트 길이 검사는 usize 에서 수행하되, 바이트 정렬되지 않은
    /// `bits` 인자는 종전처럼 거부한다 (`len == bits / 8` 만 보면 2049 가 256 byte 로 통과).
    #[test]
    fn key_from_be_bytes_rejects_non_byte_aligned_bits() {
        assert!(DhPublicKey::from_be_bytes(&[1u8; 256], 2048).is_ok());
        assert_eq!(DhPublicKey::from_be_bytes(&[1u8; 256], 2049).unwrap_err(), "DH_PUB_LEN_NOT_PBITS");
        assert_eq!(DhPublicKey::from_be_bytes(&[1u8; 256], 2055).unwrap_err(), "DH_PUB_LEN_NOT_PBITS");
        assert_eq!(DhPublicKey::from_be_bytes(&[1u8; 255], 2048).unwrap_err(), "DH_PUB_LEN_NOT_PBITS");
        assert_eq!(DhPublicKey::from_be_bytes(&[], 0).map(|k| k.as_be_bytes().len()), Ok(0));

        let err_of = |r: Result<DhPrivateKey, &'static str>| match r {
            Ok(_) => "OK",
            Err(e) => e,
        };
        assert_eq!(err_of(DhPrivateKey::from_be_bytes(&[1u8; 28], 224)), "OK");
        assert_eq!(err_of(DhPrivateKey::from_be_bytes(&[1u8; 28], 225)), "DH_PRIV_LEN_NOT_QBITS");
        assert_eq!(err_of(DhPrivateKey::from_be_bytes(&[1u8; 28], 231)), "DH_PRIV_LEN_NOT_QBITS");
        assert_eq!(err_of(DhPrivateKey::from_be_bytes(&[1u8; 29], 224)), "DH_PRIV_LEN_NOT_QBITS");
    }
}
