//! [Cryptographic Boundary] HMAC (RFC 2104 / FIPS 198-1)
//!
//! HMAC-SHA-256 / HMAC-SHA-512 — KCMVP 승인 해시 결합 MAC.
//!
//! - 키 길이 ≥ 112 bit 강제 (KCMVP 최소 키)
//! - 키 > B 면 H(key)로 축소, < B 면 0 패딩 (RFC 2104 §2)
//! - `verify()` 는 상수시간 비교 (timing-side-channel 방어)
//! - 외부 패드(K' XOR opad) 와 inner 해시 상태는 종료 시 제자리 소거 + Drop 시 재소거
//!
//! KCAVP/CAVP 호환 API (by-value — `cfg(any(test, feature = "kcavp"))` 에서만 컴파일, 기본 빌드 제외):
//! - `new(key) -> update(data)* -> finalize() -> tag`
//! - 일회성 `hmac_sha256(key, data)` / `hmac_sha512(key, data)`
//!
//! crate 내부 경로 (컨텍스트를 by-value 로 옮기지 않음 — 스택 사본 방지):
//! - `blank() -> init_in_place(key) -> update(data)* -> finalize_in_place() -> tag`
//!
//! 위 성질(spill 없음, 구조체 사본 없음, 정상 경로 소거)은 소스가 아니라 릴리스 빌드의
//! disassembly 로 확인한 것이다 — 툴체인이나 최적화 옵션이 바뀌면 다시 확인해야 한다.

use zeroize::Zeroize;

use crate::core::hash::{sha256, sha512, Sha256, Sha512};

const SHA256_BLOCK_BYTES: usize = 64;
const SHA256_OUTPUT_BYTES: usize = 32;
const SHA512_BLOCK_BYTES: usize = 128;
const SHA512_OUTPUT_BYTES: usize = 64;

const IPAD: u8 = 0x36;
const OPAD: u8 = 0x5c;

/// KCMVP 최소 HMAC 키 길이 (112 bit = 14 byte).
pub const KCMVP_MIN_KEY_BYTES: usize = 14;

// =============================================================================
// HMAC-SHA-256
// =============================================================================

/// RFC 2104 / FIPS 198-1 HMAC-SHA-256.
pub struct HmacSha256 {
    inner: Sha256,
    outer_key_pad: [u8; SHA256_BLOCK_BYTES],
}

impl HmacSha256 {
    /// 키가 설정되지 않은 빈 컨텍스트: 패드 전부 0 + 새 해시 상태. 비밀을 담지 않으므로
    /// by-value 로 옮겨도 잔류물이 없다. 반드시 `init_in_place` 로 키를 설정한 뒤 사용.
    pub(crate) fn blank() -> Self {
        Self {
            inner: Sha256::new(),
            outer_key_pad: [0u8; SHA256_BLOCK_BYTES],
        }
    }

    /// 새 HMAC 컨텍스트 생성. 키는 ≥ 112 bit 여야 함.
    // 기본(제출) 빌드에는 호출자가 없어 컴파일하지 않는다 — 시험·kcavp 공개 API 전용.
    #[cfg(any(test, feature = "kcavp"))]
    pub fn new(key: &[u8]) -> Result<Self, &'static str> {
        // 키 길이 검사는 init_in_place 가 키 바이트를 복사하기 전에 수행한다.
        let mut ctx = Self::blank();
        ctx.init_in_place(key)?;
        // by-value 반환이라 반환 슬롯으로의 복사는 피할 수 없다 (Rust 는 NRVO 를 보장하지
        // 않음 — 기계어상 `ctx` 는 이 프레임에 놓인다). `Ok(ctx)` 로 옮기면 옮겨진 지역은
        // Drop 되지 않아 K'^opad·inner 상태가 스택에 남는다. 대신 내용을 꺼내고(`replace`)
        // 지역 `ctx` 는 살려 두어, 스코프 종료 시 Drop 이 이 프레임의 사본을 휘발성 소거한다.
        Ok(core::mem::replace(&mut ctx, Self::blank()))
    }

    /// 컨텍스트가 놓인 자리에서 키를 설정한다 (이전 상태는 버려짐 — 재초기화 가능).
    ///
    /// K' 를 별도 값으로 두지 않는다. 패드 버퍼 하나(`outer_key_pad`)에 키(또는 H(key))를
    /// 넣고 → 제자리 XOR ipad → inner 에 흡수 → 제자리 XOR (ipad^opad) 로 K'^opad 로 바꾼다.
    /// (K'^ipad)^(ipad^opad) = K'^opad 이므로 출력은 RFC 2104 와 동일.
    ///
    /// 과거 구현은 `k_prime` 지역 버퍼에서 ipad/opad 를 함께 만들었는데, 컴파일러가 opad XOR 를
    /// `update()` 호출 뒤로 미루면서 K' 를 소스에 없는 spill 슬롯에 보관했고 `k_prime.zeroize()`
    /// 는 그 슬롯을 지우지 못했다 (기계어로만 확인 가능).
    ///
    /// 키가 너무 짧으면 키 바이트를 한 개도 복사하기 전에 에러를 반환한다.
    #[inline(never)]
    pub(crate) fn init_in_place(&mut self, key: &[u8]) -> Result<(), &'static str> {
        if key.len() < KCMVP_MIN_KEY_BYTES {
            return Err("HMAC_KEY_TOO_SHORT");
        }

        // 이전 키/상태 제거 후 빈 상태에서 시작 (제자리 — 스택 임시값 없음).
        self.inner.reset();
        self.outer_key_pad.zeroize();

        // 패드 ← K' : 키가 블록보다 길면 해시로 축소, 짧으면 그대로 (나머지는 0 패딩).
        if key.len() > SHA256_BLOCK_BYTES {
            let mut h = sha256(key);
            self.outer_key_pad[..SHA256_OUTPUT_BYTES].copy_from_slice(&h);
            h.zeroize(); // 키-등가 digest 소거
        } else {
            self.outer_key_pad[..key.len()].copy_from_slice(key);
        }

        // 패드 ← K' ^ ipad, inner 에 흡수.
        for b in self.outer_key_pad.iter_mut() {
            *b ^= IPAD;
        }
        self.inner.update(&self.outer_key_pad);

        // 패드 ← K' ^ opad. black_box: update() 이전에 레지스터에 있던 패드 값을
        // 옵티마이저가 호출 너머로 spill 해 재사용하지 못하게, 메모리에서 다시 읽게 한다.
        let pad = core::hint::black_box(&mut self.outer_key_pad);
        for b in pad.iter_mut() {
            *b ^= IPAD ^ OPAD;
        }
        Ok(())
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// 태그를 산출하고 **컨텍스트를 제자리에서 소거**한다.
    ///
    /// by-value `finalize(self)` 는 호출자가 컨텍스트 전체를 인자 임시 슬롯으로 memcpy 하고
    /// 그 사본만 Drop 으로 소거되어, 원본(K'^opad + inner 상태)이 호출자 프레임에 남는다.
    /// crate 내부 호출자는 모두 이 함수를 쓴다.
    ///
    /// 반환 전에 `outer_key_pad` 와 inner 해시 상태를 명시적으로 소거한다 (나중의 Drop 에
    /// 의존하지 않음). 반환 후 컨텍스트는 **사용 불가** — 다시 쓰려면 `init_in_place` 로
    /// 키를 재설정해야 한다.
    #[inline(never)]
    pub(crate) fn finalize_in_place(&mut self) -> [u8; SHA256_OUTPUT_BYTES] {
        // H((K' XOR opad) || H((K' XOR ipad) || m))
        // inner 는 clone 없이 제자리 종료 — 종료와 함께 inner 상태가 소거된다.
        let mut inner_digest = self.inner.finalize_in_place();
        let mut outer = Sha256::new();
        outer.update(&self.outer_key_pad);
        outer.update(&inner_digest);
        inner_digest.zeroize(); // H(K'^ipad || m) — 태그 직전 단계 값
        let tag = outer.finalize_in_place(); // outer 상태도 제자리 소거
        self.outer_key_pad.zeroize();
        tag
    }

    /// 태그 산출. self 소비 (`finalize_in_place` 위임 — 소비된 컨텍스트는 제자리 소거).
    // 기본(제출) 빌드에는 호출자가 없어 컴파일하지 않는다 — 시험·kcavp 공개 API 전용.
    #[cfg(any(test, feature = "kcavp"))]
    pub fn finalize(mut self) -> [u8; SHA256_OUTPUT_BYTES] {
        self.finalize_in_place()
    }

    /// 상수시간 태그 검증. 길이 불일치는 빠른 거절(길이는 민감 정보 아님).
    // 기본(제출) 빌드에는 호출자가 없어 컴파일하지 않는다 — 시험·kcavp 공개 API 전용.
    #[cfg(any(test, feature = "kcavp"))]
    pub fn verify(mut self, expected_tag: &[u8]) -> Result<(), &'static str> {
        if expected_tag.len() != SHA256_OUTPUT_BYTES {
            return Err("HMAC_TAG_LEN_MISMATCH");
        }
        let mut actual = self.finalize_in_place();
        let ok = ct_eq(&actual, expected_tag);
        // 올바른 태그를 스택에 남기지 않는다 — 비교가 끝난 뒤(수락/거절 공통)에만 소거.
        actual.zeroize();
        if ok {
            Ok(())
        } else {
            Err("HMAC_VERIFY_FAILED")
        }
    }
}

impl Drop for HmacSha256 {
    fn drop(&mut self) {
        // K' XOR opad 는 키 파생물 — 명시적 제로화. 이 Drop 은 `outer_key_pad` 를 위한 것이다.
        // `inner` (K'^ipad 를 흡수한 압축 상태) 는 Sha256 의 ZeroizeOnDrop 이 필드 drop 때 소거한다.
        self.outer_key_pad.zeroize();
    }
}

/// 일회성 HMAC-SHA-256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; SHA256_OUTPUT_BYTES], &'static str> {
    // 컨텍스트를 이 프레임에 먼저 두고 제자리에서 키 설정·종료한다 — `new()` 의 Result
    // 에서 지역으로, 지역에서 `finalize(self)` 인자로 옮기는 구조체 사본을 만들지 않는다.
    let mut h = HmacSha256::blank();
    h.init_in_place(key)?;
    h.update(data);
    Ok(h.finalize_in_place())
}

// =============================================================================
// HMAC-SHA-512
// =============================================================================

/// RFC 2104 / FIPS 198-1 HMAC-SHA-512.
pub struct HmacSha512 {
    inner: Sha512,
    outer_key_pad: [u8; SHA512_BLOCK_BYTES],
}

impl HmacSha512 {
    /// 키가 설정되지 않은 빈 컨텍스트: 패드 전부 0 + 새 해시 상태. 비밀을 담지 않으므로
    /// by-value 로 옮겨도 잔류물이 없다. 반드시 `init_in_place` 로 키를 설정한 뒤 사용.
    pub(crate) fn blank() -> Self {
        Self {
            inner: Sha512::new(),
            outer_key_pad: [0u8; SHA512_BLOCK_BYTES],
        }
    }

    /// 새 HMAC 컨텍스트 생성. 키는 ≥ 112 bit 여야 함.
    // 기본(제출) 빌드에는 호출자가 없어 컴파일하지 않는다 — 시험·kcavp 공개 API 전용.
    #[cfg(any(test, feature = "kcavp"))]
    pub fn new(key: &[u8]) -> Result<Self, &'static str> {
        // 키 길이 검사는 init_in_place 가 키 바이트를 복사하기 전에 수행한다.
        let mut ctx = Self::blank();
        ctx.init_in_place(key)?;
        // by-value 반환이라 반환 슬롯으로의 복사는 피할 수 없다 (Rust 는 NRVO 를 보장하지
        // 않음 — 기계어상 `ctx` 는 이 프레임에 놓인다). `Ok(ctx)` 로 옮기면 옮겨진 지역은
        // Drop 되지 않아 K'^opad·inner 상태가 스택에 남는다. 대신 내용을 꺼내고(`replace`)
        // 지역 `ctx` 는 살려 두어, 스코프 종료 시 Drop 이 이 프레임의 사본을 휘발성 소거한다.
        Ok(core::mem::replace(&mut ctx, Self::blank()))
    }

    /// 컨텍스트가 놓인 자리에서 키를 설정한다 (이전 상태는 버려짐 — 재초기화 가능).
    ///
    /// K' 를 별도 값으로 두지 않는다. 패드 버퍼 하나(`outer_key_pad`)에 키(또는 H(key))를
    /// 넣고 → 제자리 XOR ipad → inner 에 흡수 → 제자리 XOR (ipad^opad) 로 K'^opad 로 바꾼다.
    /// (K'^ipad)^(ipad^opad) = K'^opad 이므로 출력은 RFC 2104 와 동일.
    ///
    /// 과거 구현은 `k_prime` 지역 버퍼에서 ipad/opad 를 함께 만들었는데, 컴파일러가 opad XOR 를
    /// `update()` 호출 뒤로 미루면서 K' 를 소스에 없는 spill 슬롯에 보관했고 `k_prime.zeroize()`
    /// 는 그 슬롯을 지우지 못했다 (기계어로만 확인 가능).
    ///
    /// 키가 너무 짧으면 키 바이트를 한 개도 복사하기 전에 에러를 반환한다.
    #[inline(never)]
    pub(crate) fn init_in_place(&mut self, key: &[u8]) -> Result<(), &'static str> {
        if key.len() < KCMVP_MIN_KEY_BYTES {
            return Err("HMAC_KEY_TOO_SHORT");
        }

        // 이전 키/상태 제거 후 빈 상태에서 시작 (제자리 — 스택 임시값 없음).
        self.inner.reset();
        self.outer_key_pad.zeroize();

        // 패드 ← K' : 키가 블록보다 길면 해시로 축소, 짧으면 그대로 (나머지는 0 패딩).
        if key.len() > SHA512_BLOCK_BYTES {
            let mut h = sha512(key);
            self.outer_key_pad[..SHA512_OUTPUT_BYTES].copy_from_slice(&h);
            h.zeroize(); // 키-등가 digest 소거
        } else {
            self.outer_key_pad[..key.len()].copy_from_slice(key);
        }

        // 패드 ← K' ^ ipad, inner 에 흡수.
        for b in self.outer_key_pad.iter_mut() {
            *b ^= IPAD;
        }
        self.inner.update(&self.outer_key_pad);

        // 패드 ← K' ^ opad. black_box: update() 이전에 레지스터에 있던 패드 값을
        // 옵티마이저가 호출 너머로 spill 해 재사용하지 못하게, 메모리에서 다시 읽게 한다.
        let pad = core::hint::black_box(&mut self.outer_key_pad);
        for b in pad.iter_mut() {
            *b ^= IPAD ^ OPAD;
        }
        Ok(())
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// 태그를 산출하고 **컨텍스트를 제자리에서 소거**한다.
    ///
    /// by-value `finalize(self)` 는 호출자가 컨텍스트 전체를 인자 임시 슬롯으로 memcpy 하고
    /// 그 사본만 Drop 으로 소거되어, 원본(K'^opad + inner 상태)이 호출자 프레임에 남는다.
    /// crate 내부 호출자는 모두 이 함수를 쓴다.
    ///
    /// 반환 전에 `outer_key_pad` 와 inner 해시 상태를 명시적으로 소거한다 (나중의 Drop 에
    /// 의존하지 않음). 반환 후 컨텍스트는 **사용 불가** — 다시 쓰려면 `init_in_place` 로
    /// 키를 재설정해야 한다.
    #[inline(never)]
    pub(crate) fn finalize_in_place(&mut self) -> [u8; SHA512_OUTPUT_BYTES] {
        // H((K' XOR opad) || H((K' XOR ipad) || m))
        // inner 는 clone 없이 제자리 종료 — 종료와 함께 inner 상태가 소거된다.
        let mut inner_digest = self.inner.finalize_in_place();
        let mut outer = Sha512::new();
        outer.update(&self.outer_key_pad);
        outer.update(&inner_digest);
        inner_digest.zeroize(); // H(K'^ipad || m) — 태그 직전 단계 값
        let tag = outer.finalize_in_place(); // outer 상태도 제자리 소거
        self.outer_key_pad.zeroize();
        tag
    }

    /// 태그 산출. self 소비 (`finalize_in_place` 위임).
    // 기본(제출) 빌드에는 호출자가 없어 컴파일하지 않는다 — 시험·kcavp 공개 API 전용.
    #[cfg(any(test, feature = "kcavp"))]
    pub fn finalize(mut self) -> [u8; SHA512_OUTPUT_BYTES] {
        self.finalize_in_place()
    }

    /// 상수시간 태그 검증 (HMAC-SHA-256 과 동일 규칙).
    // 기본(제출) 빌드에는 호출자가 없어 컴파일하지 않는다 — 시험·kcavp 공개 API 전용.
    #[cfg(any(test, feature = "kcavp"))]
    pub fn verify(mut self, expected_tag: &[u8]) -> Result<(), &'static str> {
        if expected_tag.len() != SHA512_OUTPUT_BYTES {
            return Err("HMAC_TAG_LEN_MISMATCH");
        }
        let mut actual = self.finalize_in_place();
        let ok = ct_eq(&actual, expected_tag);
        // 올바른 태그를 스택에 남기지 않는다 — 비교가 끝난 뒤(수락/거절 공통)에만 소거.
        actual.zeroize();
        if ok {
            Ok(())
        } else {
            Err("HMAC_VERIFY_FAILED")
        }
    }
}

impl Drop for HmacSha512 {
    fn drop(&mut self) {
        // HmacSha256 과 동일: 패드는 여기서, `inner` 는 Sha512 의 ZeroizeOnDrop 이 소거.
        self.outer_key_pad.zeroize();
    }
}

pub fn hmac_sha512(key: &[u8], data: &[u8]) -> Result<[u8; SHA512_OUTPUT_BYTES], &'static str> {
    // 컨텍스트를 이 프레임에 먼저 두고 제자리에서 키 설정·종료한다 — `new()` 의 Result
    // 에서 지역으로, 지역에서 `finalize(self)` 인자로 옮기는 구조체 사본을 만들지 않는다.
    let mut h = HmacSha512::blank();
    h.init_in_place(key)?;
    h.update(data);
    Ok(h.finalize_in_place())
}

// =============================================================================
// Constant-time comparison
// =============================================================================

/// 상수시간 바이트 배열 동등성. 길이가 다르면 false (길이는 비밀이 아니므로 조기 반환).
// by-value `verify` 전용 — 같은 조건으로 게이트.
#[cfg(any(test, feature = "kcavp"))]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    // F8: 릴리스 빌드에서도 길이 불일치를 명시적으로 거부한다. `zip` 은 짧은 쪽까지만
    // 순회하므로, 길이 검사가 없으면 릴리스에서 prefix 만 비교돼 절단-태그 위조 위험이
    // 생긴다(현재 호출자는 길이를 검증하지만 방어심층으로 여기서도 보장).
    // (과거의 debug_assert 는 debug 빌드에서 패닉을 유발 — 런타임 검사로 대체.)
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    // 단일 분기 — diff != 0 이면 false. xor 누적 자체는 분기 없음.
    // black_box: 옵티마이저가 XOR-fold 를 조기-단락 memcmp 로 치환하는 것을 차단 (no-dep).
    core::hint::black_box(diff) == 0
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // -------------------------------------------------------------------------
    // RFC 4231 — HMAC-SHA-256 KAT
    // -------------------------------------------------------------------------

    /// RFC 4231 §4.2 Test Case 1
    #[test]
    fn rfc4231_tc1_hmac_sha256() {
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let expected = hex32(
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        );
        assert_eq!(hmac_sha256(&key, data).unwrap(), expected);
    }

    /// RFC 4231 §4.4 Test Case 3
    #[test]
    fn rfc4231_tc3_hmac_sha256() {
        let key = [0xaau8; 20];
        let data = [0xddu8; 50];
        let expected = hex32(
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        );
        assert_eq!(hmac_sha256(&key, &data).unwrap(), expected);
    }

    /// RFC 4231 §4.5 Test Case 4
    #[test]
    fn rfc4231_tc4_hmac_sha256() {
        let mut key = [0u8; 25];
        for (i, b) in key.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        let data = [0xcdu8; 50];
        let expected = hex32(
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
        );
        assert_eq!(hmac_sha256(&key, &data).unwrap(), expected);
    }

    /// RFC 4231 §4.7 Test Case 6 — key 131 byte > B=64, exercises hash-then-pad path
    #[test]
    fn rfc4231_tc6_hmac_sha256() {
        let key = [0xaau8; 131];
        let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let expected = hex32(
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        );
        assert_eq!(hmac_sha256(&key, data).unwrap(), expected);
    }

    /// RFC 4231 §4.8 Test Case 7 — long key + long message
    #[test]
    fn rfc4231_tc7_hmac_sha256() {
        let key = [0xaau8; 131];
        let data: &[u8] = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
        let expected = hex32(
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
        );
        assert_eq!(hmac_sha256(&key, data).unwrap(), expected);
    }

    // -------------------------------------------------------------------------
    // RFC 4231 — HMAC-SHA-512 KAT
    // -------------------------------------------------------------------------

    #[test]
    fn rfc4231_tc1_hmac_sha512() {
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let expected = hex64(
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        );
        assert_eq!(hmac_sha512(&key, data).unwrap(), expected);
    }

    #[test]
    fn rfc4231_tc3_hmac_sha512() {
        let key = [0xaau8; 20];
        let data = [0xddu8; 50];
        let expected = hex64(
            "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
        );
        assert_eq!(hmac_sha512(&key, &data).unwrap(), expected);
    }

    #[test]
    fn rfc4231_tc4_hmac_sha512() {
        let mut key = [0u8; 25];
        for (i, b) in key.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        let data = [0xcdu8; 50];
        let expected = hex64(
            "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
        );
        assert_eq!(hmac_sha512(&key, &data).unwrap(), expected);
    }

    /// TC6 SHA-512 — key 131 byte > B=128, hash-then-pad 경로.
    #[test]
    fn rfc4231_tc6_hmac_sha512() {
        let key = [0xaau8; 131];
        let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let expected = hex64(
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
        );
        assert_eq!(hmac_sha512(&key, data).unwrap(), expected);
    }

    #[test]
    fn rfc4231_tc7_hmac_sha512() {
        let key = [0xaau8; 131];
        let data: &[u8] = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
        let expected = hex64(
            "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
        );
        assert_eq!(hmac_sha512(&key, data).unwrap(), expected);
    }

    // -------------------------------------------------------------------------
    // 키 길이 = 블록 크기 경계 (B-1 / B / B+1)
    //
    // `key.len() > B` 분기의 off-by-one 을 고정한다. RFC 4231 벡터의 키 길이는
    // 20/25/131 뿐이라 경계를 지나지 않는다.
    // 오라클: Python `hmac.new(key, msg, hashlib.sha256|sha512).hexdigest()`
    //   key[i] = (7*i + 1) mod 256, msg = b"kcmvp-hmac-block-boundary"
    // -------------------------------------------------------------------------

    const BOUNDARY_MSG: &[u8] = b"kcmvp-hmac-block-boundary";

    fn boundary_key(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((7 * i + 1) % 256) as u8).collect()
    }

    #[test]
    fn hmac_sha256_key_len_block_boundary() {
        const VECTORS: [(usize, &str); 3] = [
            (63, "06f9e12fcd6040e968b55ef9b7da25c23ef6153f6dd50022e3deaf919977ecb1"),
            (64, "e6f99303bfe51dec6ec6d641a5a2295b8caf2ff152e49963d1318b39a61f59a2"),
            (65, "950c7b42617a0bf2462b50d5e9cb2e629fa8673a12716034c981b547c88bb882"),
        ];
        for (len, expected) in VECTORS {
            let key = boundary_key(len);
            assert_eq!(
                hmac_sha256(&key, BOUNDARY_MSG).unwrap(),
                hex32(expected),
                "키 길이 {} byte",
                len
            );
        }
    }

    #[test]
    fn hmac_sha512_key_len_block_boundary() {
        const VECTORS: [(usize, &str); 3] = [
            (127, "46bcce406edb963a13196355a0881dfe2269ee01530a3dbd3464fc9ac1e90aadbd2227fc289dc6e03c22072f401dad6fb9bd53f01fe37c4e62fb9cc08c3a03d2"),
            (128, "6b315bdef13fc8eaa1a5b27dcf428c53cbb99d8161e182718d4d0de235167c8be5caa2701aa75c2d4b17f75684ce7f0c1c24c4e740858999b826cce6e19e19d4"),
            (129, "b3ce2a4d1ba2da165efb70c528fb034df41af75763d7f3f7237378a4431222c1669a705a7f6a0eb4ea6df9450668e7cdd0dff2230d4f1729cece0cbfd34a3c1e"),
        ];
        for (len, expected) in VECTORS {
            let key = boundary_key(len);
            assert_eq!(
                hmac_sha512(&key, BOUNDARY_MSG).unwrap(),
                hex64(expected),
                "키 길이 {} byte",
                len
            );
        }
    }

    // -------------------------------------------------------------------------
    // init_in_place — 제자리 키 설정 (HMK-1)
    // -------------------------------------------------------------------------

    /// 한 컨텍스트를 다른 키로 재초기화해도 새 컨텍스트와 같은 태그.
    #[test]
    fn init_in_place_reinit_matches_fresh_context() {
        for (k1, k2) in [(20usize, 131usize), (131, 64), (64, 65), (128, 129)] {
            let key1 = boundary_key(k1);
            let key2 = boundary_key(k2);

            let mut h = HmacSha256::blank();
            h.init_in_place(&key1).unwrap();
            h.update(b"first message, discarded");
            h.init_in_place(&key2).unwrap();
            h.update(BOUNDARY_MSG);
            assert_eq!(h.finalize(), hmac_sha256(&key2, BOUNDARY_MSG).unwrap());

            let mut h = HmacSha512::blank();
            h.init_in_place(&key1).unwrap();
            h.update(b"first message, discarded");
            h.init_in_place(&key2).unwrap();
            h.update(BOUNDARY_MSG);
            assert_eq!(h.finalize(), hmac_sha512(&key2, BOUNDARY_MSG).unwrap());
        }
    }

    /// 짧은 키는 키 바이트를 복사하기 전에 거부 — 패드는 0 그대로.
    #[test]
    fn init_in_place_short_key_leaves_pad_untouched() {
        let mut h = HmacSha256::blank();
        assert_eq!(h.init_in_place(&[0xffu8; 13]), Err("HMAC_KEY_TOO_SHORT"));
        assert_eq!(h.outer_key_pad, [0u8; SHA256_BLOCK_BYTES]);

        let mut h = HmacSha512::blank();
        assert_eq!(h.init_in_place(&[0xffu8; 13]), Err("HMAC_KEY_TOO_SHORT"));
        assert_eq!(h.outer_key_pad, [0u8; SHA512_BLOCK_BYTES]);
    }

    /// 키 설정 후 패드는 K' ^ opad (RFC 2104) — 단일 버퍼 변환의 최종 상태 고정.
    #[test]
    fn init_in_place_leaves_k_prime_xor_opad() {
        let key = boundary_key(20);
        let h = HmacSha256::new(&key).unwrap();
        for i in 0..SHA256_BLOCK_BYTES {
            let k = if i < 20 { key[i] } else { 0 };
            assert_eq!(h.outer_key_pad[i], k ^ 0x5c, "byte {}", i);
        }
        let h = HmacSha512::new(&key).unwrap();
        for i in 0..SHA512_BLOCK_BYTES {
            let k = if i < 20 { key[i] } else { 0 };
            assert_eq!(h.outer_key_pad[i], k ^ 0x5c, "byte {}", i);
        }
    }

    // -------------------------------------------------------------------------
    // finalize_in_place — 제자리 종료 (HMK-2)
    // -------------------------------------------------------------------------

    #[test]
    fn finalize_in_place_matches_finalize() {
        for klen in [14usize, 20, 63, 64, 65, 127, 128, 129, 131] {
            let key = boundary_key(klen);
            for mlen in [0usize, 1, 55, 56, 64, 111, 112, 128, 200] {
                let msg: Vec<u8> = (0..mlen).map(|i| (i * 3 + 1) as u8).collect();

                let mut a = HmacSha256::new(&key).unwrap();
                let mut b = HmacSha256::new(&key).unwrap();
                a.update(&msg);
                b.update(&msg);
                let t = a.finalize();
                assert_eq!(b.finalize_in_place(), t, "sha256 klen={} mlen={}", klen, mlen);
                assert_eq!(hmac_sha256(&key, &msg).unwrap(), t);

                let mut a = HmacSha512::new(&key).unwrap();
                let mut b = HmacSha512::new(&key).unwrap();
                a.update(&msg);
                b.update(&msg);
                let t = a.finalize();
                assert_eq!(b.finalize_in_place(), t, "sha512 klen={} mlen={}", klen, mlen);
                assert_eq!(hmac_sha512(&key, &msg).unwrap(), t);
            }
        }
    }

    /// finalize_in_place 이후 패드는 0 — K'^opad 가 컨텍스트에 남지 않는다.
    /// 재사용하려면 init_in_place 로 키를 다시 설정.
    #[test]
    fn finalize_in_place_wipes_pad_and_allows_reinit() {
        let key = boundary_key(32);

        let mut h = HmacSha256::new(&key).unwrap();
        h.update(b"m");
        let t1 = h.finalize_in_place();
        assert_eq!(h.outer_key_pad, [0u8; SHA256_BLOCK_BYTES]);
        h.init_in_place(&key).unwrap();
        h.update(b"m");
        assert_eq!(h.finalize_in_place(), t1);

        let mut h = HmacSha512::new(&key).unwrap();
        h.update(b"m");
        let t1 = h.finalize_in_place();
        assert_eq!(h.outer_key_pad, [0u8; SHA512_BLOCK_BYTES]);
        h.init_in_place(&key).unwrap();
        h.update(b"m");
        assert_eq!(h.finalize_in_place(), t1);
    }

    // -------------------------------------------------------------------------
    // 스트리밍 동치성
    // -------------------------------------------------------------------------

    #[test]
    fn streaming_matches_one_shot_sha256() {
        let key = [0xaau8; 32];
        let data: Vec<u8> = (0u8..200).collect();
        let one_shot = hmac_sha256(&key, &data).unwrap();

        let mut h = HmacSha256::new(&key).unwrap();
        for chunk in data.chunks(7) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), one_shot);
    }

    #[test]
    fn streaming_matches_one_shot_sha512() {
        let key = [0x5au8; 64];
        let data: Vec<u8> = (0u8..255).cycle().take(513).collect();
        let one_shot = hmac_sha512(&key, &data).unwrap();

        let mut h = HmacSha512::new(&key).unwrap();
        for chunk in data.chunks(13) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), one_shot);
    }

    // -------------------------------------------------------------------------
    // 키 길이 강제 (KCMVP ≥ 112 bit)
    // -------------------------------------------------------------------------

    #[test]
    fn rejects_short_key_sha256() {
        let key = [0u8; 13]; // 104 bit < 112 bit
        assert!(matches!(HmacSha256::new(&key), Err("HMAC_KEY_TOO_SHORT")));
        assert!(matches!(hmac_sha256(&key, b"x"), Err("HMAC_KEY_TOO_SHORT")));
    }

    #[test]
    fn accepts_minimum_key_sha256() {
        let key = [0u8; 14]; // 112 bit 정확히
        assert!(HmacSha256::new(&key).is_ok());
    }

    #[test]
    fn rejects_short_key_sha512() {
        let key = [0u8; 13];
        assert!(matches!(HmacSha512::new(&key), Err("HMAC_KEY_TOO_SHORT")));
        assert!(matches!(hmac_sha512(&key, b"x"), Err("HMAC_KEY_TOO_SHORT")));
    }

    #[test]
    fn rejects_empty_key() {
        assert!(matches!(HmacSha256::new(&[]), Err("HMAC_KEY_TOO_SHORT")));
        assert!(matches!(HmacSha512::new(&[]), Err("HMAC_KEY_TOO_SHORT")));
    }

    // -------------------------------------------------------------------------
    // verify() — 상수시간 + 길이 검증
    // -------------------------------------------------------------------------

    #[test]
    fn verify_accepts_correct_tag_sha256() {
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let tag = hmac_sha256(&key, data).unwrap();
        let h = HmacSha256::new(&key).unwrap();
        let mut h = h;
        h.update(data);
        assert!(h.verify(&tag).is_ok());
    }

    #[test]
    fn verify_rejects_wrong_tag_sha256() {
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let mut tag = hmac_sha256(&key, data).unwrap();
        tag[0] ^= 0x01; // 1 비트 변조
        let mut h = HmacSha256::new(&key).unwrap();
        h.update(data);
        assert!(matches!(h.verify(&tag), Err("HMAC_VERIFY_FAILED")));
    }

    /// XOR-fold 의 반대쪽 끝 — 마지막 바이트만 다른 태그도 거절.
    #[test]
    fn verify_rejects_wrong_tag_last_byte_sha256() {
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let mut tag = hmac_sha256(&key, data).unwrap();
        tag[31] ^= 0x80;
        let mut h = HmacSha256::new(&key).unwrap();
        h.update(data);
        assert!(matches!(h.verify(&tag), Err("HMAC_VERIFY_FAILED")));
    }

    #[test]
    fn verify_rejects_truncated_tag() {
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let tag = hmac_sha256(&key, data).unwrap();
        let mut h = HmacSha256::new(&key).unwrap();
        h.update(data);
        assert!(matches!(h.verify(&tag[..16]), Err("HMAC_TAG_LEN_MISMATCH")));
    }

    #[test]
    fn verify_accepts_correct_tag_sha512() {
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let tag = hmac_sha512(&key, data).unwrap();
        let mut h = HmacSha512::new(&key).unwrap();
        h.update(data);
        assert!(h.verify(&tag).is_ok());
    }

    #[test]
    fn verify_rejects_wrong_tag_sha512() {
        let key = [0xaau8; 20];
        let data = [0xddu8; 50];
        let mut tag = hmac_sha512(&key, &data).unwrap();
        tag[63] ^= 0x80; // 마지막 바이트 변조
        let mut h = HmacSha512::new(&key).unwrap();
        h.update(&data);
        assert!(matches!(h.verify(&tag), Err("HMAC_VERIFY_FAILED")));
    }

    // -------------------------------------------------------------------------
    // ct_eq 자체 동작
    // -------------------------------------------------------------------------

    #[test]
    fn ct_eq_basic() {
        assert!(ct_eq(b"hello", b"hello"));
        assert!(!ct_eq(b"hello", b"hellp"));
        assert!(!ct_eq(&[0u8; 32], &[1u8; 32]));
        assert!(ct_eq(&[0u8; 32], &[0u8; 32]));
    }

    /// F8: 길이 불일치는 (릴리스 포함) false — prefix-절단 비교 방지.
    #[test]
    fn ct_eq_rejects_length_mismatch() {
        assert!(!ct_eq(b"hello", b"hell"), "짧은 쪽 prefix 만 비교하면 안 됨");
        assert!(!ct_eq(b"hell", b"hello"));
        assert!(!ct_eq(&[0xABu8; 32], &[0xAB; 1]), "1-byte prefix 매칭으로 통과 금지");
        assert!(!ct_eq(&[0xABu8; 1], &[]));
    }

    // -------------------------------------------------------------------------
    // hex helpers
    // -------------------------------------------------------------------------

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        decode_hex(s, &mut out);
        out
    }

    fn hex64(s: &str) -> [u8; 64] {
        let mut out = [0u8; 64];
        decode_hex(s, &mut out);
        out
    }

    fn decode_hex(s: &str, out: &mut [u8]) {
        let bytes = s.as_bytes();
        assert_eq!(bytes.len(), out.len() * 2, "hex length mismatch");
        for (i, b) in out.iter_mut().enumerate() {
            *b = (nibble(bytes[2 * i]) << 4) | nibble(bytes[2 * i + 1]);
        }
    }

    fn nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("invalid hex char {}", b as char),
        }
    }

    /// by-value HMAC API 는 기본 빌드에 호출자가 없다 — 기본(제출) 빌드에 컴파일되면 안 된다.
    #[test]
    fn by_value_hmac_api_not_compiled_into_shipped_module() {
        const GATE: &str = "#[cfg(any(test, feature = \"kcavp\"))]";
        let src = include_str!("mac.rs");
        let production = src.split("#[cfg(test)]\nmod tests {").next().unwrap();
        let lines: Vec<&str> = production.lines().map(str::trim).collect();
        let mut seen = 0;
        for (i, line) in lines.iter().enumerate() {
            if ["pub fn new(", "pub fn finalize(", "pub fn verify(", "fn ct_eq("].iter().any(|p| line.starts_with(p)) {
                seen += 1;
                assert_eq!(lines[i - 1], GATE, "게이트 없음: {line}");
            }
        }
        assert!(seen > 0, "대상 항목을 찾지 못함 — 가드 갱신 필요");
    }
}
