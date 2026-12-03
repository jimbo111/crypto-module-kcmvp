//! SP 800-90B 엔트로피 수집 + §4.4 건전성 시험.
//!
//! 이 모듈은 KcmvpDrbg의 `reseed()` 경로에 필요한 원시연산을 제공.
//!
//! 1. `fill_hw_rdrand()`   — x86_64 RDRAND 기반 하드웨어 엔트로피 (호출자 버퍼에 직접 기록).
//!                           다른 아키텍처 또는 기능 미지원 시 `false` 반환.
//! 2. `HealthTests`        — SP 800-90B §4.4 RCT (Repetition Count Test) + APT (Adaptive Proportion Test).
//!                           원시 엔트로피 스트림의 고장·정체 감지.
//!
//! SP 800-90A §10.3.2 `block_cipher_df` 는 이 모듈에 없다 —
//! `crate::rng::drbg::df::block_cipher_df<B: DrbgBlockCipher>` 참조.

use zeroize::Zeroize;

/// 하드웨어 난수(RDRAND)로 **호출자 버퍼** 32바이트를 채운다. 성공 시 `true`.
///
/// - x86_64: `RDRAND` CPUID 검사 → 64비트씩 4회, 각 호출 최대 10회 재시도(Intel 권장)
/// - 그 외 아키텍처: 항상 `false` (getrandom이 유일한 엔트로피원)
///
/// **중요**: KCMVP는 RDRAND 단독 의존을 금지하므로, 이 함수의 출력은 반드시
/// 커널 엔트로피와 혼합해서 사용해야 함.
///
/// S19: 과거의 `fetch_hw_rdrand() -> Option<[u8; 32]>` 는 값 반환이라 seed 입력의
/// 복사본이 호출 프레임마다 생기고, 실패 경로(`return None`)는 부분적으로 채운 버퍼를
/// 소거하지 않았다. 이제 호출자 버퍼를 직접 채우므로 소거할 원본은 하나뿐이고,
/// 실패 시(`false`) `out` 은 **전부 0** 이다. 64비트 임시값 `v` 도 청크마다 소거한다.
pub(crate) fn fill_hw_rdrand(out: &mut [u8; 32]) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        if !std::is_x86_feature_detected!("rdrand") {
            out.zeroize();
            return false;
        }
        for chunk in out.chunks_mut(8) {
            let mut v: u64 = 0;
            let mut ok = false;
            for _ in 0..10 {
                // SAFETY: is_x86_feature_detected!가 RDRAND 지원을 확인했음
                if unsafe { core::arch::x86_64::_rdrand64_step(&mut v) } == 1 {
                    ok = true;
                    break;
                }
            }
            if ok {
                chunk.copy_from_slice(&v.to_le_bytes());
            }
            v.zeroize();
            if !ok {
                out.zeroize();
                return false;
            }
        }
        true
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        out.zeroize();
        false
    }
}

// ============================================================================
// SP 800-90B §4.4 건전성 시험 (Health Tests)
// ============================================================================

/// 건전성 시험 실패 원인
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum HealthTestError {
    /// RCT (§4.4.1) — 같은 값이 cutoff 이상 연속 관측
    RctFailure,
    /// APT (§4.4.2) — 윈도우 내 특정 값 빈도가 cutoff 초과
    AptFailure,
}

/// SP 800-90B §4.4 연속 건전성 시험.
///
/// 스트리밍 방식 — `add_sample(byte)`를 엔트로피 바이트마다 호출하고 실패 시 즉시 reseed 중단.
/// 상태는 엔트로피원 수명 동안 지속 (재시작 시에만 리셋).
///
/// ## 파라미터 (바이트 단위, 완전 엔트로피 가정)
///
/// - **H** (min-entropy) = 8 bits/byte (커널 엔트로피·RDRAND 가정)
/// - **α** (false alarm) = 2^-30
/// - **RCT cutoff** C = 1 + ⌈-log₂(α) / H⌉ = 1 + ⌈30/8⌉ = **5**
///   → 같은 바이트가 연속 5회 관측되면 실패 (α = 2^-30 달성)
/// - **APT window** W = 512, cutoff = **13** (윈도우 내 기준값 14회 이상 출현 시 실패)
///
/// **F7 정정 (2026-08-26, 2차 재정정)** — APT 의 실제 false-alarm 률은 α = 2^-30 이
/// **아니다**. 정확한 모델은 아래 구현 동작을 그대로 따라야 한다:
/// 윈도우 첫 샘플이 **기준값이 되면서 동시에 count=1 로 계수**되므로(`add_sample` 의
/// `apt_pos == 0` 분기), 실패 사건은 "512 개 중 14 개 일치" 가 아니라
/// **"나머지 511 개 중 13 개 추가 일치"** 이다:
///
/// ```text
///   Pr[Bin(511, 2^-8) ≥ 13] = 1.8165e-07 = 2^-22.39   ← 실제 (cutoff=13)
///   Pr[Bin(512, 2^-8) ≥ 14] = 2.5681e-08 = 2^-25.21   ← (1차 정정이 쓴 잘못된 모델, 7.07× 낙관)
/// ```
///
/// 즉 윈도우당 오경보 ≈ 2^-22.4. α = 2^-30 을 원하면 cutoff 를 **16** 으로 올려야 한다
/// (Pr[Bin(511,2^-8) ≥ 16] = 3.891e-10 = 2^-31.3; cutoff=15 는 2^-28.2 로 여전히 부족).
/// 현재 값은 **더 민감한**(= 더 일찍 실패하는) 쪽이므로 보안상 안전 방향이며, 그
/// 대가는 가용성(2^25 윈도우당 1회 오경보 기대)뿐이다. SP 800-90B §4.4.2 는 α 를
/// 구현자가 선택하도록 두므로 부적합은 아니나, 과거 주석의 "α=2^-30" 정량 주장은
/// 부정확했기에 실제 수치로 정정한다.
///
/// 두 시험 모두 실 kernel getrandom 스트림에서 오경보가 사실상 발생하지 않으면서
/// stuck-bit / 고정값 반복 같은 RNG 고장은 즉시 감지한다.
///
/// **적용 범위** — 본 시험은 OS 가 이미 조건화(conditioned)한 출력에 대한 liveness
/// 점검이다 (원시 잡음원 직접 접근 불가). 원시 잡음원 대상 SP 800-90B 전수 평가는
/// 플랫폼 엔트로피원 문서로 갈음한다.
pub struct HealthTests {
    // --- RCT ---
    rct_cutoff: u32,
    rct_last: Option<u8>,
    rct_count: u32,

    // --- APT ---
    apt_window_size: u32,
    apt_cutoff: u32,
    apt_pos: u32,
    apt_ref: u8,
    apt_count: u32,
}

/// S37: `rct_last` 와 `apt_ref` 는 시험한 **seed 입력 바이트 원본**이다 (reseed 마다 커널/
/// RDRAND 엔트로피의 마지막 바이트와 APT 기준 바이트가 남는다 — ≥384bit 입력 중 최대
/// 16bit). 관측 상태만 지우고 설정 파라미터 3개(cutoff·윈도우)는 유지한다.
///
/// `Drbg::drop` 에서만 호출한다. reseed 가 끝날 때마다 리셋하면 reseed 사이에 걸친 APT
/// 윈도우(보안정책서 §9.1.1 — 상태는 엔트로피원 수명 동안 지속)를 버리게 되므로 하지 않는다.
impl Zeroize for HealthTests {
    fn zeroize(&mut self) {
        self.rct_last.zeroize();
        self.rct_count.zeroize();
        self.apt_ref.zeroize();
        self.apt_count.zeroize();
        self.apt_pos.zeroize();
    }
}

impl HealthTests {
    /// 완전 엔트로피 바이트(H=8 bits/byte) 기준 파라미터: RCT cutoff 5 (α=2^-30),
    /// APT W=512 / cutoff 13 — APT 의 실제 오경보율은 구조체 문서 참조 (≈2^-22.4).
    pub fn new_for_full_entropy_bytes() -> Self {
        Self::with_params(5, 512, 13)
    }

    /// 수동 파라미터 구성 (테스트·튜닝용).
    ///
    /// - `rct_cutoff`: 이 횟수 이상 같은 값 연속 관측 시 실패. ≥2 권장.
    /// - `apt_window_size`: APT 윈도우 W. 보통 512 (멀티비트) 또는 1024 (1비트).
    /// - `apt_cutoff`: 윈도우 내 기준값 출현 허용 최대 횟수. 초과 시 실패.
    pub fn with_params(rct_cutoff: u32, apt_window_size: u32, apt_cutoff: u32) -> Self {
        assert!(rct_cutoff >= 2, "RCT cutoff >= 2");
        assert!(apt_window_size >= 1, "APT window size >= 1");
        Self {
            rct_cutoff,
            rct_last: None,
            rct_count: 0,
            apt_window_size,
            apt_cutoff,
            apt_pos: 0,
            apt_ref: 0,
            apt_count: 0,
        }
    }

    /// 엔트로피 바이트 1개를 시험에 통과시킴. 둘 중 하나라도 실패 시 Err 반환.
    pub fn add_sample(&mut self, sample: u8) -> Result<(), HealthTestError> {
        // --- RCT (§4.4.1) ---
        match self.rct_last {
            Some(prev) if prev == sample => {
                self.rct_count += 1;
                if self.rct_count >= self.rct_cutoff {
                    return Err(HealthTestError::RctFailure);
                }
            }
            _ => {
                self.rct_last = Some(sample);
                self.rct_count = 1;
            }
        }

        // --- APT (§4.4.2) ---
        if self.apt_pos == 0 {
            // 새 윈도우 시작: 기준값과 카운트 초기화
            self.apt_ref = sample;
            self.apt_count = 1;
        } else if sample == self.apt_ref {
            self.apt_count += 1;
            if self.apt_count > self.apt_cutoff {
                return Err(HealthTestError::AptFailure);
            }
        }
        self.apt_pos += 1;
        if self.apt_pos >= self.apt_window_size {
            self.apt_pos = 0; // 다음 윈도우
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- fill_hw_rdrand ---

    #[test]
    fn fill_hw_rdrand_fills_buffer_or_leaves_it_zero() {
        // 플랫폼 의존: x86_64 + RDRAND 있으면 true, 그 외는 false.
        // 버퍼를 0 이 아닌 값으로 채워 두고 호출 — 실패 시 "전부 0" 계약을 실제로 검증.
        let mut bytes = [0xA5u8; 32];
        if fill_hw_rdrand(&mut bytes) {
            // 32바이트 전부 0일 확률: 1/2^256. 사실상 불가능 → 0이면 RDRAND 결함 의심
            assert!(
                bytes.iter().any(|&b| b != 0),
                "RDRAND 전부 0 반환: 하드웨어 결함 가능"
            );
            // 4개 청크가 모두 채워졌는지 — 초기값 0xA5 패턴이 남은 청크가 없어야 한다.
            for chunk in bytes.chunks(8) {
                assert_ne!(chunk, &[0xA5u8; 8][..], "청크 미충전");
            }
        } else {
            // aarch64/wasm/i686 등에서 정상 경로 — 부분 출력이 남지 않아야 한다.
            assert_eq!(bytes, [0u8; 32], "실패 시 버퍼는 전부 0");
        }
    }

    // bcdf_* 테스트들은 Task 3에서 `crate::rng::drbg::df` 모듈로 이전됨
    // (`df_aes256_matches_legacy_output` 가 회귀 앵커로 동작).

    // --- HealthTests ---

    #[test]
    fn health_tests_pass_on_random_kernel_entropy() {
        // 기본 파라미터로 32바이트의 실 kernel entropy를 반복적으로 통과시키면
        // false-positive가 뜨지 않아야 함 (확률적 통과 — RCT α=2^-30, APT 는 윈도우당
        // ≈2^-22.4; 구조체 문서 참조)
        let mut ht = HealthTests::new_for_full_entropy_bytes();
        for _ in 0..10 {
            let mut buf = [0u8; 32];
            getrandom::getrandom(&mut buf).unwrap();
            for &b in &buf {
                ht.add_sample(b).expect("실 엔트로피는 통과해야 함");
            }
        }
    }

    #[test]
    fn rct_detects_stuck_value_at_cutoff() {
        // cutoff=5 → 5번째 같은 값에서 실패
        let mut ht = HealthTests::new_for_full_entropy_bytes();
        for _ in 0..4 {
            ht.add_sample(0x42).expect("1~4회 연속은 통과");
        }
        assert_eq!(
            ht.add_sample(0x42),
            Err(HealthTestError::RctFailure),
            "5번째 동일 값에서 RCT 실패"
        );
    }

    #[test]
    fn rct_resets_on_different_sample() {
        let mut ht = HealthTests::new_for_full_entropy_bytes();
        // 4회 연속 0x42 → 다른 값 → 다시 4회 연속 0x42 (카운트 리셋 확인)
        for _ in 0..4 {
            ht.add_sample(0x42).unwrap();
        }
        ht.add_sample(0x00).unwrap(); // 리셋
        for _ in 0..4 {
            ht.add_sample(0x42).expect("리셋 이후 4회는 다시 통과");
        }
    }

    #[test]
    fn apt_detects_dominant_value_in_window() {
        // 작은 윈도우로 명확한 APT 실패 구성: W=10, cutoff=3
        let mut ht = HealthTests::with_params(100, 10, 3);
        // 기준값 = 첫 샘플
        ht.add_sample(0xAA).unwrap(); // pos 0: ref=0xAA, count=1
        // 다른 샘플 3개
        ht.add_sample(0x01).unwrap();
        ht.add_sample(0x02).unwrap();
        ht.add_sample(0x03).unwrap();
        // ref 값 재등장 (count=2)
        ht.add_sample(0xAA).unwrap();
        // ref 값 재등장 (count=3)
        ht.add_sample(0xAA).unwrap();
        // ref 값 재등장 (count=4 > cutoff 3) → 실패
        assert_eq!(
            ht.add_sample(0xAA),
            Err(HealthTestError::AptFailure),
            "윈도우 내 cutoff 초과 출현 시 APT 실패"
        );
    }

    #[test]
    fn apt_resets_at_window_boundary() {
        // W=4, cutoff=2. 첫 윈도우는 간신히 통과 가능 구성으로 시작
        // RCT cutoff는 크게(100) 둬서 RCT 경로 비관여
        let mut ht = HealthTests::with_params(100, 4, 2);
        // 윈도우 1: pos 0..3
        ht.add_sample(0xAA).unwrap(); // ref=0xAA, count=1
        ht.add_sample(0x01).unwrap();
        ht.add_sample(0xAA).unwrap(); // count=2 (cutoff=2, 초과 안 함)
        ht.add_sample(0x02).unwrap(); // pos 3 → 다음 pos=4 → wrap
        // 윈도우 2: 완전 새 카운트 (0xAA 2개가 있어도 첫 값이 ref)
        ht.add_sample(0xBB).unwrap(); // ref=0xBB, count=1
        ht.add_sample(0xAA).unwrap(); // ref와 다름, 무시
        ht.add_sample(0xAA).unwrap();
        ht.add_sample(0xAA).unwrap();
        // 여기까지 APT는 실패하지 않아야 — 윈도우 경계에서 상태 리셋 확인
    }

    #[test]
    fn apt_does_not_fire_on_random_input() {
        // 큰 윈도우(512) cutoff(13)로 실 엔트로피 통과 확인 (이중검증)
        let mut ht = HealthTests::new_for_full_entropy_bytes();
        let mut buf = [0u8; 4096]; // 여러 윈도우 분량
        getrandom::getrandom(&mut buf).unwrap();
        for &b in &buf {
            ht.add_sample(b).expect("실 엔트로피로 APT false-positive 없어야");
        }
    }

    #[test]
    fn health_tests_zeroize_clears_observed_bytes() {
        // S37: zeroize 는 관측한 seed 입력 바이트(rct_last, apt_ref)와 카운터를 지우고
        // 설정 파라미터는 유지한다.
        // RCT: 0x42 4회 → zeroize → 다시 4회. 소거가 없으면 5번째 0x42 에서 실패.
        let mut ht = HealthTests::new_for_full_entropy_bytes();
        for _ in 0..4 {
            ht.add_sample(0x42).unwrap();
        }
        ht.zeroize();
        for _ in 0..4 {
            ht.add_sample(0x42).expect("zeroize 후 RCT 카운트는 처음부터");
        }
        // 파라미터(cutoff=5)는 유지 — 5번째에서 실패해야 한다.
        assert_eq!(ht.add_sample(0x42), Err(HealthTestError::RctFailure));

        // APT: W=10, cutoff=3. 0xAA 3회(count=3) → zeroize → 새 윈도우에서 0xAA 3회는 통과.
        // 소거가 없으면 zeroize 뒤 첫 0xAA 가 count=4 > 3 으로 실패.
        let mut ht = HealthTests::with_params(100, 10, 3);
        ht.add_sample(0xAA).unwrap();
        ht.add_sample(0x01).unwrap();
        ht.add_sample(0xAA).unwrap();
        ht.add_sample(0xAA).unwrap();
        ht.zeroize();
        ht.add_sample(0xAA).expect("새 윈도우 기준값 (count=1)");
        ht.add_sample(0x02).unwrap();
        ht.add_sample(0xAA).unwrap();
        ht.add_sample(0xAA).expect("count=3 == cutoff, 초과 아님");
        // 파라미터(cutoff=3)는 유지 — 4번째 0xAA 에서 실패.
        assert_eq!(ht.add_sample(0xAA), Err(HealthTestError::AptFailure));
    }

    #[test]
    fn health_tests_detect_constant_stream() {
        // [0x00; 100] 전체 고정값 → RCT가 5번째에서 즉시 잡아야
        let mut ht = HealthTests::new_for_full_entropy_bytes();
        let mut failed_at = None;
        for i in 0..100 {
            if ht.add_sample(0x00).is_err() {
                failed_at = Some(i);
                break;
            }
        }
        assert_eq!(failed_at, Some(4), "0,1,2,3까지 카운트, 인덱스 4(5번째)에서 실패");
    }
}
