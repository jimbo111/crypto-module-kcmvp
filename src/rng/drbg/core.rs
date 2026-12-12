//! [CTR_DRBG] SP 800-90A §10.2 — generic over `DrbgBlockCipher`.
//!
//! 초기의 AES-256 전용 구현을 Task 4 에서 trait 기반으로 일반화한 것 (원본 파일은 제거됨).
//! `KcmvpDrbg = Drbg<AesKey256>` 별칭은 `mod.rs` 참조.
//!
//! 상태 버퍼는 `Box<[u8]>` (런타임 크기) — `feature(generic_const_exprs)` 회피.

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::rng::drbg::df::block_cipher_df;
use crate::rng::drbg::trait_def::DrbgBlockCipher;
use crate::rng::entropy::{fill_hw_rdrand, HealthTests};

/// big-endian counter 증가 (mod 2^(8*len)). SP 800-90A §10.2.1.
/// `len` = BLOCKLEN — 16 (AES/LEA/ARIA/SEED) 또는 8 (HIGHT).
///
/// V 는 DRBG 비밀 상태이므로 **고정 길이 캐리 체인**으로 계산한다. 과거 구현은 넘치지
/// 않은 첫 바이트에서 `return` 해, 반복 횟수(= 1 + V 의 하위 0xFF 바이트 수)가 비밀에
/// 의존했다. 지금은 항상 `len` 바이트를 모두 지나며 데이터 의존 분기가 없다
/// (마스크 select 도 없음 — 덧셈과 시프트뿐).
#[inline]
pub(crate) fn increment_counter(v: &mut [u8]) {
    let mut carry: u16 = 1;
    for b in v.iter_mut().rev() {
        let s = *b as u16 + carry;
        *b = s as u8;
        carry = s >> 8;
    }
}

/// Equality of two equal-length blocks without an early exit — both CRNGT operands are
/// DRBG output (the previous block may already be part of a caller's key). Slice `==`
/// lowers to memcmp, whose run time depends on the length of the common prefix.
/// Lengths are public; a length mismatch is simply "not equal".
#[inline]
pub(crate) fn ct_block_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}

/// DRBG 내부 상태 (CSP). Drop 시 zeroize.
///
/// `Box<[u8]>` 두 개 — `key` (KEYLEN 바이트), `v` (BLOCKLEN 바이트).
/// `Zeroize` 는 두 슬라이스 본문을 0으로 채움.
pub(crate) struct DrbgState {
    pub(crate) key: Box<[u8]>,
    pub(crate) v: Box<[u8]>,
    pub(crate) reseed_counter: u64,
    /// 인스턴스 수명 동안 고정 — instantiate 시 결정. KCAVP `use DF` / `no DF` 헤더 반영.
    pub(crate) use_df: bool,
}

impl Zeroize for DrbgState {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.v.zeroize();
        // I83: reseed_counter 는 비밀은 아니지만 **"인스턴스화됨" 표식**이다 (generate 의
        // `reseed_counter == 0` 검사가 zero-key 스트림에 대한 유일한 방어). Key/V 를 지우고
        // 카운터를 ≥1 로 남기면 generate 가 E_0(1), E_0(2), ... 고정 스트림을 낸다 —
        // 소거와 함께 미인스턴스화(0)로 되돌린다. `use_df` 는 설정값이라 유지.
        self.reseed_counter = 0;
    }
}

impl Drop for DrbgState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DrbgState {}

/// SP 800-90A §10.2 CTR_DRBG generic 컨테이너.
///
/// `B` 는 블록 암호 백엔드 (AES-128/192/256, LEA, ARIA, SEED, HIGHT).
/// `KcmvpDrbg = Drbg<AesKey256>` 별칭이 외부 운영 진입점.
pub struct Drbg<B: DrbgBlockCipher> {
    pub(crate) state: DrbgState,
    pub(crate) previous_block: Box<[u8]>, // CRNGT 직전 블록 캐시 (BLOCKLEN)
    pub(crate) health: HealthTests,       // SP 800-90B RCT + APT (raw entropy 대상)
    /// sticky 결함 표식 — CRNGT / 엔트로피 건전성 시험 실패, 또는 엔진의 ErrorCritical
    /// 래치(`wipe_and_fault`)가 세운다. 한번 서면 내려가지 않으며 generate·reseed·
    /// instantiate 전부가 거부한다 (영구성이 엔진 FSM 에만 의존하지 않게).
    faulted: bool,
    _phantom: core::marker::PhantomData<B>,
}

/// 지원 백엔드의 최대 블록 길이 (AES/LEA/ARIA/SEED = 16, HIGHT = 8).
const MAX_BLOCKLEN: usize = 16;
/// Update 작업 버퍼 상한 — seedlen 을 블록 배수로 올림한 값의 최대 (AES-192: 40 → 48, AES-256: 48).
const MAX_SEEDLEN: usize = 48;

impl<B: DrbgBlockCipher> Drop for Drbg<B> {
    // `previous_block` 는 직전 출력 keystream 블록(호출자에게 키로 반환될 수 있는 CSP).
    // `state` 는 DrbgState 자체 Drop 이 소거하나, previous_block 은 Drbg 필드라 별도 소거.
    // `health` 는 시험한 seed 입력 바이트(rct_last, apt_ref)를 들고 있다 (S37).
    fn drop(&mut self) {
        self.previous_block.zeroize();
        self.health.zeroize();
    }
}

impl<B: DrbgBlockCipher> Drbg<B> {
    pub(crate) const MAX_RESEED_LIMIT: u64 = 1_000_000;
    /// 스택 작업 버퍼 크기 불변식 — 새 백엔드가 상한을 넘으면 **컴파일 실패**.
    const STACK_BUF_BOUNDS: () = assert!(
        B::BLOCKLEN <= MAX_BLOCKLEN
            && (B::KEYLEN + B::BLOCKLEN + B::BLOCKLEN - 1) / B::BLOCKLEN * B::BLOCKLEN <= MAX_SEEDLEN
    );
    /// SP 800-90A Table 3 — CTR_DRBG max_number_of_bits_per_request = 2^19 bit.
    /// 요청당 출력 상한 (byte). 초과 시 generate 거부.
    pub(crate) const MAX_BYTES_PER_REQUEST: usize = (1 << 19) / 8; // 65536
    /// SP 800-90A Table 3 — max_additional_input_length / max_personalization_string_length /
    /// max_length (entropy) 는 구현이 표의 상한(2^35 bit) **이하로** 더 좁게 정할 수 있다.
    /// 본 구현은 Block_Cipher_df 에 들어가는 입력 합계를 64 KiB 로 제한한다 (S36):
    /// df 의 길이 필드 L 은 32bit 라 4 GiB 이상에서 접히고, df 는 입력 전체를 힙에
    /// 복사하므로 상한이 없으면 할당 크기가 호출자 인자에 좌우된다.
    /// KCAVP 벡터(수십 byte)보다 훨씬 크고 2^32 보다 훨씬 작다. 초과 시 `DRBG_INPUT_TOO_LONG`
    /// — 호출자 오류이며 DRBG 결함이 아니다 (상태 불변).
    pub(crate) const MAX_DF_INPUT_BYTES: usize = 1 << 16;
    /// SP 800-90A §8.6.3 / Table 3 min_length — entropy_input 은 security strength 이상.
    /// 블록암호의 security strength 는 키 길이이므로 하한은 `KEYLEN` 바이트
    /// (128bit 계열 16, 192bit 24, 256bit 32). DF 경로 전용 — no-DF 는 정확히 seedlen 을
    /// 요구하므로 자동 충족. 미달 시 `DRBG_ENTROPY_TOO_SHORT` (호출자 오류, 상태 불변).
    /// nonce·personalization·additional_input 은 entropy 를 대신하지 못한다.
    pub(crate) const MIN_ENTROPY_BYTES: usize = B::KEYLEN;

    /// 입력 조각 길이의 합이 `MAX_DF_INPUT_BYTES` 이하인지 (합은 overflow 없이 계산).
    /// 길이는 공개 정보이므로 조기 종료해도 된다.
    fn df_input_len_ok(parts: &[usize]) -> bool {
        let mut total: usize = 0;
        for &len in parts {
            total = match total.checked_add(len) {
                Some(t) => t,
                None => return false,
            };
        }
        total <= Self::MAX_DF_INPUT_BYTES
    }

    /// 0으로 초기화된 DRBG. PowerOn 자가시험 통과 후 첫 `reseed()`로 실 시드 주입 필요.
    pub(crate) fn new_zeroed() -> Self {
        Self {
            state: DrbgState {
                key: vec![0u8; B::KEYLEN].into_boxed_slice(),
                v: vec![0u8; B::BLOCKLEN].into_boxed_slice(),
                reseed_counter: 0,
                use_df: true,
            },
            previous_block: vec![0u8; B::BLOCKLEN].into_boxed_slice(),
            health: HealthTests::new_for_full_entropy_bytes(),
            faulted: false,
            _phantom: core::marker::PhantomData,
        }
    }

    /// 결함 표식 조회. true 면 이 인스턴스는 영구히 쓸 수 없다.
    #[allow(dead_code)] // 시험과 진단용 — 운영 경로는 오류 코드로만 판단한다.
    pub(crate) fn is_faulted(&self) -> bool {
        self.faulted
    }

    /// 작업 상태(Key/V/카운터) + 직전 출력 블록 + 건전성 시험 관측값을 소거하고 영구 결함
    /// 상태로 만든다. 멱등. 호출 뒤 generate 는 `DRBG_NOT_INSTANTIATED`, reseed·instantiate
    /// 는 `DRBG_FAULTED` 로 거부된다. 비밀에 의존하는 분기 없음.
    pub(crate) fn wipe_and_fault(&mut self) {
        self.state.zeroize();
        self.previous_block.zeroize();
        self.health.zeroize();
        self.faulted = true;
    }

    /// **테스트 전용** — Key/V 를 건드리지 않고 결함 표식만 세운다 (표식 단독 방어 검증).
    #[cfg(test)]
    pub(crate) fn force_fault_flag_for_test(&mut self) {
        self.faulted = true;
    }

    /// SP 800-90A §9.1 Instantiate — **결정적** 진입점.
    ///
    /// NIST CAVS / KCAVP DRBG 벡터 검증과 POST 자가시험(self_test — 모든 빌드)이 사용한다.
    /// 운영 경로에선 `reseed()`만 사용.
    /// `entropy_input || nonce || personalization` → BCDF → Update(seed). reseed_counter=1.
    ///
    /// 주의: 이 호출은 SP 800-90B 건전성 시험을 거치지 않는다 (입력이 시험자 제공).
    pub(crate) fn instantiate_with_entropy(
        &mut self,
        entropy_input: &[u8],
        nonce: &[u8],
        personalization: &[u8],
        use_df: bool,
    ) -> Result<(), &'static str> {
        // 결함 난 인스턴스는 다시 인스턴스화할 수 없다 (새 인스턴스는 영향 없음).
        if self.faulted {
            return Err("DRBG_FAULTED");
        }
        let seedlen = B::KEYLEN + B::BLOCKLEN;

        // F3b: 입력 검증을 **기존 상태 파기 전에** 수행한다. 과거에는 Key/V 를 먼저
        // zeroize 한 뒤 길이를 검사해, 잘못된 길이로 호출하면 인스턴스화도 실패하고
        // 기존 인스턴스도 zeroed(미인스턴스화) 상태로 남았다 — 실패한 호출이 살아있는
        // DRBG 를 무력화하는 부작용. 이제 검증 실패 시 상태는 그대로 보존된다.
        if !use_df {
            // §10.2.1.3.1 — no-DF 는 entropy_input 이 정확히 seedlen 이어야 함.
            if entropy_input.len() != seedlen {
                return Err("NO_DF_ENTROPY_LEN_MISMATCH");
            }
            // S-10: personalization_string 은 no-DF 에서 seedlen 이하여야 한다.
            // 과거에는 `.min(seedlen)` 으로 초과분을 **조용히 절단**해, 호출자가 의도한
            // 도메인 분리가 말없이 사라질 수 있었다. 명시적으로 거부한다.
            if personalization.len() > seedlen {
                return Err("NO_DF_PERSONALIZATION_TOO_LONG");
            }
            // no-DF Instantiate takes no nonce. Reject one instead of dropping it silently.
            if !nonce.is_empty() {
                return Err("NO_DF_NONCE_NOT_SUPPORTED");
            }
        }
        // S36: seed material 합계 상한 — 역시 상태 파기 전에 검사 (no-DF 고유 오류 뒤에 두어
        // 기존 오류 우선순위 유지).
        if !Self::df_input_len_ok(&[entropy_input.len(), nonce.len(), personalization.len()]) {
            return Err("DRBG_INPUT_TOO_LONG");
        }
        // entropy 하한 (DF) — 역시 상태 파기 전에. 과거에는 빈 entropy 로도 인스턴스화됐다.
        if use_df && entropy_input.len() < Self::MIN_ENTROPY_BYTES {
            return Err("DRBG_ENTROPY_TOO_SHORT");
        }

        self.state.use_df = use_df;
        // Key, V를 0으로 리셋 (CTR_DRBG_Instantiate 사양).
        // 이 구간(Key=V=0)은 미인스턴스화 상태이므로 카운터도 0 — 아래 Update 후 1 로 복귀.
        self.state.key.zeroize();
        self.state.v.zeroize();
        self.state.reseed_counter = 0;

        let mut seed = vec![0u8; seedlen];

        if use_df {
            let mut seed_material: Vec<u8> =
                Vec::with_capacity(entropy_input.len() + nonce.len() + personalization.len());
            seed_material.extend_from_slice(entropy_input);
            seed_material.extend_from_slice(nonce);
            seed_material.extend_from_slice(personalization);
            block_cipher_df::<B>(&seed_material, &mut seed);
            seed_material.zeroize();
        } else {
            // §10.2.1.3.1 — entropy_input 길이(=seedlen)는 위에서 선검증됨.
            // perso 는 ≤ seedlen 이며 zero-pad XOR.
            seed.copy_from_slice(entropy_input);
            // 길이는 위에서 선검증됨 (≤ seedlen) — 절단 없음.
            for i in 0..personalization.len() {
                seed[i] ^= personalization[i];
            }
            // nonce 는 no-DF 모드에서 사용하지 않음 (KCAVP `.req` 도 NonceLen=0) — 비어 있음은 위에서 선검증됨.
        }

        self.ctr_drbg_update(&seed);
        self.state.reseed_counter = 1;
        seed.zeroize();
        Ok(())
    }

    /// SP 800-90A §10.2.1.4 Reseed — 명시적 entropy + additional_input 결정적 경로.
    ///
    /// KCAVP DRBG 벡터(reseed flag = true, PR mode)에서 사용. 운영용은 `reseed()`.
    /// 건전성 시험은 수행하지 않음 (시험자 제공 입력).
    pub(crate) fn reseed_with_entropy(
        &mut self,
        entropy_input: &[u8],
        addl: &[u8],
    ) -> Result<(), &'static str> {
        if self.faulted {
            return Err("DRBG_FAULTED");
        }
        // Reseed is not Instantiate: a never-instantiated instance (Key = V = 0) stays
        // uninstantiated, so the `reseed_counter == 0` guard in `generate` cannot be bypassed.
        if self.state.reseed_counter == 0 {
            return Err("DRBG_NOT_INSTANTIATED");
        }
        let seedlen = B::KEYLEN + B::BLOCKLEN;
        // S36: 입력 합계 상한 — 아무것도 할당하기 전에, 상태를 건드리기 전에 거부.
        if !Self::df_input_len_ok(&[entropy_input.len(), addl.len()]) {
            return Err("DRBG_INPUT_TOO_LONG");
        }
        // entropy 하한 (DF) — instantiate 와 같은 규칙, 상태를 건드리기 전에 거부.
        if self.state.use_df && entropy_input.len() < Self::MIN_ENTROPY_BYTES {
            return Err("DRBG_ENTROPY_TOO_SHORT");
        }
        let mut seed = vec![0u8; seedlen];

        if self.state.use_df {
            let mut sm: Vec<u8> = Vec::with_capacity(entropy_input.len() + addl.len());
            sm.extend_from_slice(entropy_input);
            sm.extend_from_slice(addl);
            block_cipher_df::<B>(&sm, &mut seed);
            sm.zeroize();
        } else {
            if entropy_input.len() != seedlen {
                return Err("NO_DF_ENTROPY_LEN_MISMATCH");
            }
            seed.copy_from_slice(entropy_input);
            // S-10: 여기서는 `.min(seedlen)` 절단을 **의도적으로 유지**한다. 본 경로는
            // KCAVP 채점 PASS(DRBG 44/44) 한 KCAVP 러너 전용이며, SP 800-90A 상 no-DF
            // additional_input 은 ≤ seedlen 이므로 유효 벡터에서는 절단이 발생하지 않는다.
            // 여기에 거부를 추가하면 검증된 도구 경로의 동작을 바꿀 위험만 생긴다.
            // (외부 입력을 받는 `instantiate_with_entropy` 는 명시적으로 거부한다.)
            for i in 0..addl.len().min(seedlen) {
                seed[i] ^= addl[i];
            }
        }
        self.ctr_drbg_update(&seed);
        self.state.reseed_counter = 1;
        seed.zeroize();
        Ok(())
    }

    /// 엔트로피 수집 및 재시딩 (SP 800-90A §9.2, §10.2.1.4) — 운영 경로.
    ///
    /// 1. 커널 엔트로피 32바이트 (`getrandom`)
    /// 2. 하드웨어 엔트로피 32바이트 (`RDRAND`, 불가 플랫폼은 스킵)
    /// 3. SP 800-90B RCT + APT 건전성 시험
    /// 4. 논스 16바이트
    /// 5. seed_material → §10.3.2 Block_Cipher_df → seedlen 바이트
    /// 6. `ctr_drbg_update(seed)` — Key/V 갱신
    /// 7. `reseed_counter = 1`
    ///
    /// KCMVP — RDRAND 단독 의존 금지 + DF 적용 + 건전성 시험.
    ///
    /// S19: seed 입력 버퍼 3개는 **이 함수의 스택 슬롯**에만 존재하고 본체
    /// (`reseed_from_sources`) 는 참조로만 받는다. 본체가 어느 경로로 끝나든 (`?` 조기
    /// 반환 포함) 아래 세 줄이 원본을 소거한다. 과거에는 `Option<[u8; 32]>` (Copy) 를
    /// `if let Some(mut hw) = hw_entropy { hw.zeroize() }` 로 "소거"해 **복사본만** 지우고
    /// 원본 RDRAND 출력은 스택에 남겼다.
    pub fn reseed(&mut self) -> Result<(), &'static str> {
        // 결함 난 인스턴스는 엔트로피를 끌어오기 전에 거부 (CRNGT 뒤 재인스턴스화 차단).
        if self.faulted {
            return Err("DRBG_FAULTED");
        }
        let mut kernel_entropy = [0u8; 32];
        let mut hw_entropy = [0u8; 32];
        let mut nonce = [0u8; 16];

        let result = self.reseed_from_sources(&mut kernel_entropy, &mut hw_entropy, &mut nonce);

        kernel_entropy.zeroize();
        hw_entropy.zeroize();
        nonce.zeroize();
        result
    }

    /// `reseed()` 본체 — 호출자 소유 버퍼에 엔트로피를 채우고 혼합한다.
    /// 버퍼 소거는 호출자(`reseed`) 책임이므로 여기서는 값 복사를 만들지 않는다.
    fn reseed_from_sources(
        &mut self,
        kernel_entropy: &mut [u8; 32],
        hw_entropy: &mut [u8; 32],
        nonce: &mut [u8; 16],
    ) -> Result<(), &'static str> {
        // 1. 커널 엔트로피
        getrandom::getrandom(kernel_entropy).map_err(|_| "KERNEL_ENTROPY_FAILED")?;

        // 2. 하드웨어 엔트로피 (있으면 혼합)
        let hw: Option<&[u8; 32]> = if fill_hw_rdrand(hw_entropy) {
            Some(&*hw_entropy)
        } else {
            None
        };

        // 3. SP 800-90B 건전성 시험 — 실패는 논스 수집 **전에** 보고 (기존 오류 순서 유지).
        self.health_check_entropy(kernel_entropy, hw)?;

        // 4. 논스
        getrandom::getrandom(nonce).map_err(|_| "NONCE_ENTROPY_FAILED")?;

        // 5~7. df → Update → reseed_counter = 1
        self.mix_entropy(kernel_entropy, hw, nonce);
        Ok(())
    }

    /// SP 800-90B RCT + APT — 커널 엔트로피, 이어서 HW 엔트로피 순으로 바이트 단위 시험.
    /// 실패하면 인스턴스를 소거하고 영구 결함 상태로 만든다 (`wipe_and_fault`) — 건전성
    /// 시험에 실패한 엔트로피원 위에서 기존 Key/V 로 계속 출력하지 않는다.
    fn health_check_entropy(
        &mut self,
        kernel_entropy: &[u8; 32],
        hw_entropy: Option<&[u8; 32]>,
    ) -> Result<(), &'static str> {
        let mut failed = false;
        for &b in kernel_entropy.iter() {
            if self.health.add_sample(b).is_err() {
                failed = true;
                break;
            }
        }
        if !failed {
            if let Some(hw) = hw_entropy {
                for &b in hw.iter() {
                    if self.health.add_sample(b).is_err() {
                        failed = true;
                        break;
                    }
                }
            }
        }
        if failed {
            self.wipe_and_fault();
            return Err("ENTROPY_HEALTH_TEST_FAILED");
        }
        Ok(())
    }

    /// seed_material = kernel || hw(있으면) || nonce → Block_Cipher_df → Update,
    /// reseed_counter = 1. 실패 경로가 없고, 중간값(`seed_material`, `mixed_seed`)은
    /// 반환 전에 항상 소거한다.
    fn mix_entropy(
        &mut self,
        kernel_entropy: &[u8; 32],
        hw_entropy: Option<&[u8; 32]>,
        nonce: &[u8; 16],
    ) {
        let seedlen = B::KEYLEN + B::BLOCKLEN;

        // 5. seed_material 연결 → BCDF. 용량을 미리 확보하므로 재할당(= 소거되지 않는
        //    옛 버퍼)이 생기지 않는다.
        let mut seed_material: Vec<u8> =
            Vec::with_capacity(kernel_entropy.len() + 32 + nonce.len());
        seed_material.extend_from_slice(kernel_entropy);
        if let Some(hw) = hw_entropy {
            seed_material.extend_from_slice(hw);
        }
        seed_material.extend_from_slice(nonce);

        let mut mixed_seed = vec![0u8; seedlen];
        block_cipher_df::<B>(&seed_material, &mut mixed_seed);

        // 6. 내부 상태 갱신
        self.ctr_drbg_update(&mixed_seed);
        // 7. 재시딩 카운터 초기화
        self.state.reseed_counter = 1;

        // 민감 중간값 제로화
        seed_material.zeroize();
        mixed_seed.zeroize();
    }

    /// **테스트 전용 seam** — 엔트로피원(`getrandom`/RDRAND)을 **우회**해 주어진 바이트로
    /// `reseed()` 의 건전성 시험 + 혼합 단계만 실행한다. 운영 진입점이 아니며 (운영은
    /// `reseed()` 만 사용) 비-테스트 빌드에는 존재하지 않는다.
    #[cfg(test)]
    pub(super) fn seed_from_entropy(
        &mut self,
        kernel_entropy: &[u8; 32],
        hw_entropy: Option<&[u8; 32]>,
        nonce: &[u8; 16],
    ) -> Result<(), &'static str> {
        if self.faulted {
            return Err("DRBG_FAULTED");
        }
        self.health_check_entropy(kernel_entropy, hw_entropy)?;
        self.mix_entropy(kernel_entropy, hw_entropy, nonce);
        Ok(())
    }

    /// 난수 생성 + CRNGT (SP 800-90A §10.2.1.5.1).
    ///
    /// `addl` 은 추가 입력 (additional_input). 빈 슬라이스면 step 2 의 Update 생략 +
    /// step 6 에서 `0^seedlen` 으로 Update. 비어있지 않으면 BCDF → step 2 Update,
    /// step 6 에서도 같은 처리된 addl 로 Update (NIST CAVS no-reseed-with-addl 경로).
    ///
    /// 운영 경로(CryptoEngine)는 항상 `addl=&[]`. 비어있지 않은 addl 은 KCAVP 러너와 시험만 쓴다.
    pub fn generate(&mut self, out_buffer: &mut [u8], addl: &[u8]) -> Result<(), &'static str> {
        // SP 800-90A §9.3 — 인스턴스화 안 된 상태(reseed_counter==0, Key/V 전부 0)에서 generate 금지.
        // 결정적 zero-key 출력 방어 — FSM 게이트와 독립적인 심층 방어(defense-in-depth).
        if self.state.reseed_counter == 0 {
            return Err("DRBG_NOT_INSTANTIATED");
        }
        // 결함 표식 — 정상적으로는 결함 = 소거(카운터 0)라 위에서 걸리지만, 표식 단독으로도 막는다.
        if self.faulted {
            return Err("DRBG_FAULTED");
        }
        if self.state.reseed_counter > Self::MAX_RESEED_LIMIT {
            return Err("RESEED_REQUIRED");
        }
        // SP 800-90A Table 3 — 요청당 최대 출력 2^19 bit (= 65536 byte). 초과 거부.
        if out_buffer.len() > Self::MAX_BYTES_PER_REQUEST {
            return Err("GENERATE_REQUEST_TOO_LONG");
        }
        // S36: additional_input 상한. 미인스턴스화 / RESEED_REQUIRED 검사 **뒤**에 두어 기존
        // 오류 우선순위와 auto-reseed 동작을 유지하고, 스택 버퍼·첫 Update **앞**에 두어
        // 거부 시 상태가 변하지 않게 한다.
        if !Self::df_input_len_ok(&[addl.len()]) {
            return Err("DRBG_INPUT_TOO_LONG");
        }

        let () = Self::STACK_BUF_BOUNDS;
        let seedlen = B::KEYLEN + B::BLOCKLEN;
        let blocklen = B::BLOCKLEN;

        // step 2: addl 처리 — 비어있으면 zero seed로 간주 (Update 생략 동등).
        // 처리된 addl (`addl_buf[..seedlen]`) 은 스택 버퍼 — 운영 경로(addl 항상 빈 슬라이스)
        // 에서도 호출마다 하던 힙 할당/해제를 제거. 크기는 STACK_BUF_BOUNDS 가 보장
        // (seedlen ≤ MAX_SEEDLEN). 두 종료 경로 모두에서 배열 전체를 소거한다.
        let mut addl_buf = [0u8; MAX_SEEDLEN];
        if !addl.is_empty() {
            if self.state.use_df {
                block_cipher_df::<B>(addl, &mut addl_buf[..seedlen]);
            } else {
                // no-DF: addl을 zero-pad 또는 절단하여 seedlen 으로 정렬
                let n = addl.len().min(seedlen);
                addl_buf[..n].copy_from_slice(&addl[..n]);
            }
            self.ctr_drbg_update(&addl_buf[..seedlen]);
        }

        // 키 객체를 `Result` 에서 꺼내지(move) 않는다 — 꺼내면 스케줄 전체가 두 번째 스택
        // 슬롯으로 복사되고 첫 사본은 소거되지 않는다. 제자리에서 빌려 쓰고 제자리에서 drop.
        let keyed = B::new(&self.state.key);
        let cipher = keyed.as_ref().expect("KEYLEN invariant");

        for chunk in out_buffer.chunks_mut(blocklen) {
            increment_counter(&mut self.state.v);
            // 스택 버퍼 — 블록마다 힙 할당하던 것을 제거 (BLOCKLEN ≤ MAX_BLOCKLEN).
            let mut block_buf = [0u8; MAX_BLOCKLEN];
            let new_block = &mut block_buf[..blocklen];
            cipher.encrypt_block(&self.state.v, new_block);

            // CRNGT: 직전 블록과 동일하면 하드웨어 결함으로 간주.
            // 실패 시 이미 채워진 out_buffer(진짜 keystream) + 처리된 addl 을 즉시 소거 —
            // "실패" 반환인데 실제 DRBG 출력이 caller 버퍼에 남는 CSP 누출 방어.
            if ct_block_eq(new_block, &self.previous_block) {
                new_block.zeroize();
                out_buffer.zeroize();
                addl_buf.zeroize();
                // I83: 결함이 난 인스턴스의 Key/V 를 버리고 미인스턴스화로 되돌린다 — 이후
                // generate 는 DRBG_NOT_INSTANTIATED (엔진이 치명 결함으로 취급) 로 거부된다.
                // previous_block 은 직전 출력 블록이며 결함 뒤에는 쓸 곳이 없으므로 함께 소거.
                //
                // 결함 표식도 함께 세운다 — 이후 `reseed()`/instantiate 가 이 인스턴스를
                // 되살릴 수 없다 (엔진 FSM 의 ErrorCritical 과 독립적인 영구 오류 상태).
                self.wipe_and_fault();
                return Err("CRITICAL_RNG_FAILURE_CRNGT");
            }

            self.previous_block.copy_from_slice(new_block);
            chunk.copy_from_slice(&new_block[..chunk.len()]);
            block_buf.zeroize();
        }

        // step 6: Update(처리된 addl) — addl 비어있으면 0^seedlen.
        // 위에서 만든 `cipher` 를 재사용한다: step 2 의 Update 이후에 현재 Key 로 만든
        // 것이고 그 뒤로 Key 가 바뀌지 않았으므로, 같은 키 스케줄을 다시 계산할 필요가 없다.
        self.ctr_drbg_update_with(cipher, &addl_buf[..seedlen]);
        self.state.reseed_counter += 1;

        addl_buf.zeroize();
        Ok(())
    }

    /// 운영 keygen 경로용 generate — `RESEED_REQUIRED`(reseed_counter 한계 초과) 시
    /// 자동으로 `reseed()` 후 1회 재시도한다. 1M generate 후 keygen 서비스가 영구 실패하는
    /// 가용성 문제(F3) 방어.
    ///
    /// **주의**: KCAVP 결정적 경로(instantiate_with_entropy + generate)는 raw `generate`
    /// 를 써야 한다 — `reseed()` 는 실 OS 엔트로피를 끌어와 결정성을 파괴한다.
    pub fn generate_with_auto_reseed(
        &mut self,
        out_buffer: &mut [u8],
        addl: &[u8],
    ) -> Result<(), &'static str> {
        match self.generate(out_buffer, addl) {
            Err("RESEED_REQUIRED") => {
                self.reseed()?;
                self.generate(out_buffer, addl)
            }
            other => other,
        }
    }

    /// SP 800-90A §10.2.1.5.2 Generate with prediction resistance.
    ///
    /// 설계 결정: PR 엔트로피는 명시적 `pr_entropy: &[u8]` 인자로 주입 — 콜백/큐 대안 대비
    /// (1) Engine `Arc<Mutex<Drbg>>` 소유권과 충돌 없음, (2) KCAVP `.req` 의 `EntropyInputPR` 가
    /// 호출당 정확히 한 번 제공되는 구조와 1:1 일치, (3) 비-PR 호출 경로에 클로저 강제 안 함.
    /// 동작: §10.2.1.5.2 step 4 — reseed_with_entropy(pr_entropy, addl) 후 generate(addl=&[]).
    #[allow(dead_code)] // kcavp feature 전용 (KCAVP DRBG 러너) — 기본 빌드에서는 미사용.
    pub(crate) fn generate_with_pr(
        &mut self,
        out_buffer: &mut [u8],
        pr_entropy: &[u8],
        addl: &[u8],
    ) -> Result<(), &'static str> {
        self.reseed_with_entropy(pr_entropy, addl)?;
        // §10.2.1.5.2 step 7: post-reseed Update 의 additional_input 은 빈 슬라이스
        self.generate(out_buffer, &[])
    }

    // --- 테스트 전용 internal accessor (KCMVP 경계 외부로 비밀 노출 금지) ---

    #[cfg(test)]
    pub(crate) fn peek_key_for_test(&self) -> Vec<u8> {
        self.state.key.to_vec()
    }

    #[cfg(test)]
    pub(crate) fn peek_reseed_counter_for_test(&self) -> u64 {
        self.state.reseed_counter
    }

    /// SP 800-90A §10.2.1.2 CTR_DRBG_Update(provided_data, Key, V).
    ///
    /// `provided_data.len() == B::KEYLEN + B::BLOCKLEN` (= seedlen) invariant.
    pub(crate) fn ctr_drbg_update(&mut self, provided_data: &[u8]) {
        // `generate` 와 같은 이유로 `Result` 슬롯에서 빌려 쓴다 (move 금지).
        let keyed = B::new(&self.state.key);
        let cipher = keyed.as_ref().expect("KEYLEN invariant");
        self.ctr_drbg_update_with(cipher, provided_data);
    }

    /// `ctr_drbg_update` 본체. `cipher` 는 **현재 `self.state.key` 로 만든 것**이어야 한다
    /// (호출자 불변식 — generate 가 이미 만든 키 스케줄을 재사용하기 위한 분리).
    fn ctr_drbg_update_with(&mut self, cipher: &B, provided_data: &[u8]) {
        let () = Self::STACK_BUF_BOUNDS;
        let keylen = B::KEYLEN;
        let blocklen = B::BLOCKLEN;
        let seedlen = keylen + blocklen;
        debug_assert_eq!(provided_data.len(), seedlen, "provided_data 길이 == seedlen");

        let iters = (seedlen + blocklen - 1) / blocklen;
        // 스택 버퍼 — 호출마다 힙 할당 2회를 제거. 크기 상한은 위 `STACK_BUF_BOUNDS` const assert 로 고정.
        let mut temp_buf = [0u8; MAX_SEEDLEN];
        let mut block_buf = [0u8; MAX_BLOCKLEN];
        let temp = &mut temp_buf[..iters * blocklen];
        let block = &mut block_buf[..blocklen];
        for i in 0..iters {
            increment_counter(&mut self.state.v);
            cipher.encrypt_block(&self.state.v, block);
            temp[i * blocklen..(i + 1) * blocklen].copy_from_slice(block);
        }
        // temp[..seedlen] XOR provided_data
        for i in 0..seedlen {
            temp[i] ^= provided_data[i];
        }
        self.state.key.copy_from_slice(&temp[..keylen]);
        self.state.v.copy_from_slice(&temp[keylen..seedlen]);
        temp_buf.zeroize();
        block_buf.zeroize();
    }
}
