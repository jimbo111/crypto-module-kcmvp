//! P-256 상수시간 스칼라 곱셈. 4-bit 고정 윈도우 + double-and-add-always
//! + 마스크 기반 테이블 선택 (secret-dependent branch 제거).

use super::point::JacPoint;
use super::scalar::Sc;

/// 상수시간 스칼라 곱: k·P. k 는 [0, 2^256) 범위 (n 의 mod 적용은 호출자 책임이지만
/// k≥n 도 안전하게 동작 — 정확성만 보장).
///
/// 알고리즘: 64 윈도우 × 4 doubling + 마스크 기반 1 add.
/// 16-entry 테이블 T[i] = i·P (i ∈ [0,15])를 미리 구성하고,
/// 각 nibble 에 대해 ct_table_select 로 branch 없이 선택.
///
/// 상수시간 보장: `double()`·`add()` 모두 branchless (마스크 cmov) — zero-nibble(w=0,
/// identity 가산) 이나 P==Q 케이스도 timing 으로 노출되지 않는다. 테이블 select 도 16
/// 항목 전체를 스캔. secret 스칼라 비트에 무관한 일정 시간.
///
/// 잔류 비밀: 본문(`scalar_mul_body`) 프레임에는 누산기의 부분 배수(k 의 상위 nibble 을
/// 드러냄), 마지막 선택 항목, 결과의 사본이 **이름 없는 임시 슬롯**으로 남고, 그 아래
/// add/double/fe_mul 프레임에도 중간 좌표가 남는다. 이름으로는 소거할 수 없으므로 본문이
/// 반환한 뒤 그 프레임 전체를 스택 소거로 덮는다 (ECDSA·ECDH 모든 호출자 공통).
pub(crate) fn scalar_mul(k: &Sc, p: &JacPoint) -> JacPoint {
    let out = scalar_mul_body(k, p);
    super::scrub_dead_stack();
    out
}

/// `scalar_mul` 본문. `#[inline(never)]` — 래퍼에 합쳐지면 이 프레임이 래퍼의 살아 있는
/// 프레임이 되어 스택 소거가 닿지 않는다. 상수시간 가드(scripts/check_ct_scalar_mul.sh)가
/// 검사하는 심볼이 이것이다.
#[inline(never)]
fn scalar_mul_body(k: &Sc, p: &JacPoint) -> JacPoint {
    // 16-entry 테이블: T[i] = i·P, i ∈ [0, 15].
    let mut table = [JacPoint::identity(); 16];
    table[1] = *p;
    for i in 2..16 {
        table[i] = table[i - 1].add(p);
    }

    let mut acc = JacPoint::identity();
    // k 를 상위 limb → 하위 limb, 각 limb 안에서 상위 nibble → 하위 nibble.
    for limb_idx in (0..4).rev() {
        for nibble_idx in (0..16).rev() {
            // 윈도우 진입 전 4번 doubling.
            acc = acc.double();
            acc = acc.double();
            acc = acc.double();
            acc = acc.double();

            let w = (k[limb_idx] >> (nibble_idx * 4)) & 0xf;
            // 상수시간 테이블 선택: 16 항목 모두 스캔하며 mask 로 누적.
            let sel = ct_table_select(&table, w);
            acc = acc.add(&sel);
        }
    }
    acc
}

/// 상수시간 4-bit 인덱스 테이블 lookup. mask = (i==w) ? 0xFF..FF : 0.
///
/// ⚠️ **컴파일러 배리어 필수 (S-4, 2026-08-26)** — 배리어가 없으면 LLVM 이 `w ∈ [0,15]`
/// 임을 증명하고 "정확히 하나의 mask 만 all-ones" 라는 사실을 이용해, 16 항목 OR-누적을
/// **`&table[w]` 직접 색인 로드 + 16-way `cmp/je` 분기 dispatch** 로 재작성한다
/// (rustc 1.94 / LLVM 21, opt-level=3 에서 실측: `and $0xf,%edx; lea (%rdx,%rdx,2),%rax;
/// shl $0x5,%eax` = 96*w = &table[w]). 그 결과 ECDSA nonce k / ECDH 비밀 스칼라 d 의
/// 4 비트가 윈도우마다 캐시·분기예측 측면채널로 노출되어, 서명 수십 개만으로 격자
/// 공격에 의한 개인키 복원이 가능해진다.
///
/// `black_box` 로 `w` 와 매 라운드 `mask` 를 불투명하게 만들어, 옵티마이저가 어느
/// 항목이 선택되는지 추론하지 못하게 한다 → 16 항목 전부를 실제로 읽고 OR-누적한다.
fn ct_table_select(table: &[JacPoint; 16], w: u64) -> JacPoint {
    // 비밀 인덱스를 옵티마이저에게 불투명하게 — 범위/값 추론 차단.
    let w = core::hint::black_box(w);
    let mut sel_x = [0u64; 4];
    let mut sel_y = [0u64; 4];
    let mut sel_z = [0u64; 4];
    for i in 0..16u64 {
        // 매 라운드 mask 도 불투명하게 — "이 항목만 살아남는다" 는 folding 차단.
        let mask = core::hint::black_box(ct_eq_mask(i, w));
        let t = &table[i as usize];
        for j in 0..4 {
            sel_x[j] |= t.x[j] & mask;
            sel_y[j] |= t.y[j] & mask;
            sel_z[j] |= t.z[j] & mask;
        }
    }
    JacPoint { x: sel_x, y: sel_y, z: sel_z }
}

/// (a == b) ? 0xFFFF...FFFF : 0  (상수시간)
#[inline]
fn ct_eq_mask(a: u64, b: u64) -> u64 {
    let x = a ^ b;         // 0 iff equal
    // 0이면 1, 아니면 0
    let zf = ((x | x.wrapping_neg()) >> 63) ^ 1;
    zf.wrapping_neg()      // 1 → 0xFF..FF, 0 → 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::point::JacPoint as JP;
    use super::super::N;

    #[test]
    fn zero_times_g_is_identity() {
        assert!(scalar_mul(&[0; 4], &JP::generator()).is_identity());
    }

    #[test]
    fn one_times_g_is_g() {
        let r = scalar_mul(&[1, 0, 0, 0], &JP::generator());
        assert_eq!(r.to_affine(), JP::generator().to_affine());
    }

    #[test]
    fn two_times_g_equals_double() {
        let r = scalar_mul(&[2, 0, 0, 0], &JP::generator());
        assert_eq!(r.to_affine(), JP::generator().double().to_affine());
    }

    #[test]
    fn order_n_times_g_is_identity() {
        // n·G = O — 가장 강력한 정확성 카나리.
        assert!(scalar_mul(&N, &JP::generator()).is_identity());
    }

    #[test]
    fn n_minus_1_times_g_is_neg_g() {
        let mut nm1 = N;
        nm1[0] -= 1;
        let r = scalar_mul(&nm1, &JP::generator());
        let expected = JP::generator().negate();
        assert_eq!(r.to_affine(), expected.to_affine());
    }

    #[test]
    fn fifteen_g_consistent() {
        // 15G via scalar_mul vs 반복 add
        let g = JP::generator();
        let mut acc = g;
        for _ in 0..14 {
            acc = acc.add(&g);
        }
        let via_mul = scalar_mul(&[15, 0, 0, 0], &g);
        assert_eq!(via_mul.to_affine(), acc.to_affine());
    }

    #[test]
    fn rfc6979_kg_known_x() {
        // RFC 6979 A.2.5 P-256 SHA-256 "sample" 메시지의 k·G x 좌표 (= r 시그니처 값).
        // k = 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60
        // (k·G).x mod n = 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
        let k_be: [u8; 32] = [
            0xA6, 0xE3, 0xC5, 0x7D, 0xD0, 0x1A, 0xBE, 0x90,
            0x08, 0x65, 0x38, 0x39, 0x83, 0x55, 0xDD, 0x4C,
            0x3B, 0x17, 0xAA, 0x87, 0x33, 0x82, 0xB0, 0xF2,
            0x4D, 0x61, 0x29, 0x49, 0x3D, 0x8A, 0xAD, 0x60,
        ];
        let r_be: [u8; 32] = [
            0xEF, 0xD4, 0x8B, 0x2A, 0xAC, 0xB6, 0xA8, 0xFD,
            0x11, 0x40, 0xDD, 0x9C, 0xD4, 0x5E, 0x81, 0xD6,
            0x9D, 0x2C, 0x87, 0x7B, 0x56, 0xAA, 0xF9, 0x91,
            0xC3, 0x4D, 0x0E, 0xA8, 0x4E, 0xAF, 0x37, 0x16,
        ];
        let k = super::super::limbs_from_be(&k_be);
        let kg = scalar_mul(&k, &JP::generator());
        let aff = kg.to_affine();
        assert_eq!(super::super::limbs_to_be(&aff.x()), r_be);
    }
}
