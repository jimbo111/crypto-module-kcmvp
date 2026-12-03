//! RFC 6979 — DSA/ECDSA용 결정적 k 생성. 본 모듈은 P-256 + SHA-256 변종만 제공.
//! HMAC_DRBG (RFC 6979 §3.2) 기반.

use zeroize::Zeroize;

use crate::core::mac::hmac_sha256;
use crate::core::ecdsa::p256::scalar::{
    Sc, sc_from_bytes_be_reduce, sc_from_bytes_be_strict, sc_is_zero, sc_to_bytes_be,
};

const HOLEN: usize = 32; // SHA-256 출력
const ROLEN: usize = 32; // ceil(qlen/8) = ceil(256/8) = 32

/// out ← HMAC_key(data). 값으로 돌아온 임시 태그는 복사 직후 소거한다.
/// 키는 항상 32 byte 라 `hmac_sha256` 은 실패하지 않지만, 패닉(= 소거 없는 unwind) 대신
/// 오류를 전파해 호출자가 모든 경로에서 상태를 소거하게 한다.
#[inline]
fn hmac_to(key: &[u8; 32], data: &[u8], out: &mut [u8; 32]) -> Result<(), &'static str> {
    let mut t = hmac_sha256(key, data)?;
    out.copy_from_slice(&t);
    t.zeroize();
    Ok(())
}

/// h1 (해시 출력 BE 32 bytes) → (정수 mod n) → rolen=32 bytes BE.
/// qlen == hlen == 256 이므로 bits2int 단계에서 truncation 없음, 단 mod n 필요.
fn bits2octets(h1: &[u8; 32]) -> [u8; 32] {
    let s = sc_from_bytes_be_reduce(h1);
    sc_to_bytes_be(&s)
}

/// RFC 6979 §3.2 — P-256(qlen=256) + SHA-256(hlen=256) 변종.
///
/// 입력:
///  - `x_be`: 비밀키 d (BE 32 bytes, 1 ≤ d < n — 호출자 책임)
///  - `h1`: 메시지 해시 H(m) (BE 32 bytes, SHA-256 출력)
///
/// 출력: k ∈ [1, n). `Err` 는 HMAC 실패(32-byte 키로는 도달 불가)뿐 — 패닉하지 않는다.
///
/// # Examples
///
/// ```rust,ignore
/// use crate::core::ecdsa::rfc6979::generate_k_p256_sha256;
/// use crate::core::hash::sha256;
/// let k = generate_k_p256_sha256(&private_key_be, &sha256(b"sample"))?;
/// ```
pub fn generate_k_p256_sha256(x_be: &[u8; 32], h1: &[u8; 32]) -> Result<Sc, &'static str> {
    let out = generate_k_inner(x_be, h1);
    // 본문 프레임(값으로 돌아온 HMAC 태그의 이름 없는 임시 슬롯 — 마지막 것은 k 자체)과
    // 그 아래 HMAC/SHA-256 프레임을 덮는다.
    crate::core::ecdsa::p256::scrub_dead_stack();
    out
}

/// `generate_k_p256_sha256` 본문. `#[inline(never)]` — 래퍼에 합쳐지면 이 프레임이 래퍼의
/// 살아 있는 프레임이 되어 스택 소거가 닿지 않는다.
#[inline(never)]
fn generate_k_inner(x_be: &[u8; 32], h1: &[u8; 32]) -> Result<Sc, &'static str> {
    let mut h1_oct = bits2octets(h1);
    // Step b: V = 0x01 × 32,  Step c: K = 0x00 × 32
    let mut v = [0x01u8; HOLEN];
    let mut k = [0x00u8; HOLEN];
    let mut buf = [0u8; HOLEN + 1 + ROLEN + ROLEN];
    let mut t = [0u8; HOLEN];

    let out = drbg_candidate(x_be, &h1_oct, &mut v, &mut k, &mut buf, &mut t);

    // 비밀 중간값 소거 — 성공·오류 모든 경로 (x_be 사본을 담은 buf + HMAC_DRBG 상태 K, V).
    // 후보 k 는 `out` 으로 이미 나갔고, 호출자가 쓰고 나서 소거한다.
    v.zeroize();
    k.zeroize();
    buf.zeroize();
    t.zeroize();
    h1_oct.zeroize();
    out
}

/// RFC 6979 §3.2 step d–h. 상태(V, K, buf, t)는 호출자 소유 — 여기서는 소거하지 않는다.
#[inline(always)]
fn drbg_candidate(
    x_be: &[u8; 32],
    h1_oct: &[u8; 32],
    v: &mut [u8; HOLEN],
    k: &mut [u8; HOLEN],
    buf: &mut [u8; HOLEN + 1 + ROLEN + ROLEN],
    t: &mut [u8; HOLEN],
) -> Result<Sc, &'static str> {
    // Step d: K = HMAC_K(V || 0x00 || int2octets(x) || bits2octets(h1))
    buf[..HOLEN].copy_from_slice(v);
    buf[HOLEN] = 0x00;
    buf[HOLEN + 1..HOLEN + 1 + ROLEN].copy_from_slice(x_be);
    buf[HOLEN + 1 + ROLEN..].copy_from_slice(h1_oct);
    hmac_to(k, &buf[..], t)?;
    k.copy_from_slice(t);

    // Step e: V = HMAC_K(V)
    hmac_to(k, &v[..], t)?;
    v.copy_from_slice(t);

    // Step f: K = HMAC_K(V || 0x01 || int2octets(x) || bits2octets(h1))
    buf[..HOLEN].copy_from_slice(v);
    buf[HOLEN] = 0x01;
    // x_be, h1_oct 부분은 동일 (buf[HOLEN+1..] 재사용)
    hmac_to(k, &buf[..], t)?;
    k.copy_from_slice(t);

    // Step g: V = HMAC_K(V)
    hmac_to(k, &v[..], t)?;
    v.copy_from_slice(t);

    // Step h: 후보 k 생성 루프
    loop {
        // T = HMAC_K(V) — qlen == hlen 이라 한 번이면 T 가 32 bytes 충족
        hmac_to(k, &v[..], t)?;
        v.copy_from_slice(t);

        // k = bits2int(T): T 를 BE 정수로. sc_from_bytes_be_strict 는 값이 n 미만이면 Some
        if let Some(cand) = sc_from_bytes_be_strict(v) {
            if !sc_is_zero(&cand) {
                return Ok(cand);
            }
        }

        // 후보 실패 시 K = HMAC_K(V || 0x00), V = HMAC_K(V) 후 재시도 (buf 앞 33 byte 재사용)
        buf[..HOLEN].copy_from_slice(v);
        buf[HOLEN] = 0x00;
        hmac_to(k, &buf[..HOLEN + 1], t)?;
        k.copy_from_slice(t);
        hmac_to(k, &v[..], t)?;
        v.copy_from_slice(t);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::hash::sha256;

    /// RFC 6979 A.2.5 P-256 비밀키
    const PRIVATE_KEY_BE: [u8; 32] = [
        0xC9, 0xAF, 0xA9, 0xD8, 0x45, 0xBA, 0x75, 0x16, 0x6B, 0x5C, 0x21, 0x57, 0x67, 0xB1,
        0xD6, 0x93, 0x4E, 0x50, 0xC3, 0xDB, 0x36, 0xE8, 0x9B, 0x12, 0x7B, 0x8A, 0x62, 0x2B,
        0x12, 0x0F, 0x67, 0x21,
    ];

    #[test]
    fn rfc6979_a25_sample() {
        // 메시지 "sample" — RFC 6979 A.2.5
        let msg = b"sample";
        let h = sha256(msg);
        let k = generate_k_p256_sha256(&PRIVATE_KEY_BE, &h).unwrap();
        let expected_k_be: [u8; 32] = [
            0xA6, 0xE3, 0xC5, 0x7D, 0xD0, 0x1A, 0xBE, 0x90, 0x08, 0x65, 0x38, 0x39, 0x83, 0x55,
            0xDD, 0x4C, 0x3B, 0x17, 0xAA, 0x87, 0x33, 0x82, 0xB0, 0xF2, 0x4D, 0x61, 0x29, 0x49,
            0x3D, 0x8A, 0xAD, 0x60,
        ];
        assert_eq!(sc_to_bytes_be(&k), expected_k_be);
    }

    #[test]
    fn rfc6979_a25_test() {
        // 메시지 "test" — RFC 6979 A.2.5
        let msg = b"test";
        let h = sha256(msg);
        let k = generate_k_p256_sha256(&PRIVATE_KEY_BE, &h).unwrap();
        let expected_k_be: [u8; 32] = [
            0xD1, 0x6B, 0x6A, 0xE8, 0x27, 0xF1, 0x71, 0x75, 0xE0, 0x40, 0x87, 0x1A, 0x1C, 0x7E,
            0xC3, 0x50, 0x01, 0x92, 0xC4, 0xC9, 0x26, 0x77, 0x33, 0x6E, 0xC2, 0x53, 0x7A, 0xCA,
            0xEE, 0x00, 0x08, 0xE0,
        ];
        assert_eq!(sc_to_bytes_be(&k), expected_k_be);
    }
}
