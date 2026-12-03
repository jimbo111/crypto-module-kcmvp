//! SP 800-90A §10.3.2 Block_Cipher_df — generic over `DrbgBlockCipher`.
//!
//! 가변 길이 입력 → seedlen(=KEYLEN+BLOCKLEN) 바이트로 축약.
//! 내부적으로 §10.3.3 BCC(Block Cipher Chaining, CBC-MAC with IV=0)를 사용.

use super::trait_def::DrbgBlockCipher;
use zeroize::Zeroize;

/// 일반화된 SP 800-90A §10.3.2 Block_Cipher_df.
///
/// 알고리즘 (seedlen = B::KEYLEN + B::BLOCKLEN):
/// ```text
/// L = len(input) (BE u32)
/// N = seedlen   (BE u32)
/// S = L || N || input || 0x80 || 0x00*  (BLOCKLEN 배수 패딩)
///
/// K_df = 0x00 0x01 ... (KEYLEN 바이트, 고정)
/// temp = []
/// for i = 0..ceil(seedlen / BLOCKLEN):
///     IV = BE32(i) || 0x00 * (BLOCKLEN-4)
///     temp ||= BCC(K_df, IV || S)
/// K' = temp[0..KEYLEN]
/// X  = temp[KEYLEN..KEYLEN+BLOCKLEN]
/// out = []
/// for j = 0..ceil(seedlen / BLOCKLEN):
///     X = B_encrypt(K', X)
///     out ||= X
/// ```
///
/// `out` 길이는 정확히 `B::KEYLEN + B::BLOCKLEN` (= seedlen)이어야 함.
pub fn block_cipher_df<B: DrbgBlockCipher>(input: &[u8], out: &mut [u8]) {
    let keylen = B::KEYLEN;
    let blocklen = B::BLOCKLEN;
    let seedlen = keylen + blocklen;
    debug_assert_eq!(out.len(), seedlen, "out 길이는 seedlen(=KEYLEN+BLOCKLEN)이어야 함");

    // 1. S = BE32(L) || BE32(N) || input || 0x80 || zero-pad (blocklen 배수)
    //
    // S36: L 은 32bit 필드다. 4 GiB 이상 입력은 아래 캐스트에서 길이가 접혀, 길이가 2^32
    // 차이 나는 두 입력이 같은 L 을 갖게 된다. **이 함수 자체는 입력 길이를 제한하지
    // 않는다** — 상한은 `Drbg` 진입점(instantiate_with_entropy / reseed_with_entropy /
    // generate) 이 `Drbg::MAX_DF_INPUT_BYTES` (64 KiB) 로 강제한다. 본 함수는 `pub` 이라
    // kcavp feature 에서 직접 호출될 수 있으며, 그 경우 길이 상한은 호출자 책임이다.
    debug_assert!(input.len() <= u32::MAX as usize, "df 입력 길이는 32bit L 필드에 들어가야 함");
    let l = input.len() as u32;
    let n = seedlen as u32;
    let mut s: Vec<u8> = Vec::with_capacity(8 + input.len() + blocklen);
    s.extend_from_slice(&l.to_be_bytes());
    s.extend_from_slice(&n.to_be_bytes());
    s.extend_from_slice(input);
    s.push(0x80);
    while s.len() % blocklen != 0 {
        s.push(0x00);
    }

    // 2. 고정 파생 키 K_df = 0x00 0x01 ... (KEYLEN 바이트, SP 800-90A §10.3.2 규정)
    let mut k_df = vec![0u8; keylen];
    for i in 0..keylen {
        k_df[i] = i as u8;
    }
    // 키 객체는 `Result` 슬롯에서 빌려 쓴다 — 꺼내면(move) 스케줄 사본이 소거 없이 남는다.
    let keyed_df = B::new(&k_df);
    let cipher_df = keyed_df.as_ref().expect("K_df 길이는 KEYLEN과 일치");

    // 3. 첫 루프: BCC(IV=[i, 0..]) 반복으로 seedlen 바이트 수집
    let iterations = (seedlen + blocklen - 1) / blocklen;
    let mut temp = vec![0u8; iterations * blocklen];
    let mut cv = vec![0u8; blocklen];
    let mut xored = vec![0u8; blocklen];
    let mut next_cv = vec![0u8; blocklen];
    for i in 0..iterations {
        // IV = BE32(i) || 0..
        let mut iv = vec![0u8; blocklen];
        iv[..4].copy_from_slice(&(i as u32).to_be_bytes());

        // BCC: chaining=0, 첫 입력=IV → cv = E(K_df, 0 XOR IV) = E(K_df, IV)
        cipher_df.encrypt_block(&iv, &mut cv);
        // 이후 S를 blocklen 단위로 이어 처리
        for chunk in s.chunks(blocklen) {
            for j in 0..blocklen {
                xored[j] = cv[j] ^ chunk[j];
            }
            cipher_df.encrypt_block(&xored, &mut next_cv);
            cv.copy_from_slice(&next_cv);
        }

        let start = i * blocklen;
        temp[start..start + blocklen].copy_from_slice(&cv);

        iv.zeroize();
    }

    // 4. K' = temp[0..keylen], X = temp[keylen..keylen+blocklen]
    let mut k_prime = vec![0u8; keylen];
    k_prime.copy_from_slice(&temp[..keylen]);
    let mut x = vec![0u8; blocklen];
    x.copy_from_slice(&temp[keylen..keylen + blocklen]);
    let keyed_out = B::new(&k_prime);
    let cipher_out = keyed_out.as_ref().expect("K' 길이는 KEYLEN과 일치");

    // 5. 두 번째 루프: X = E(K', X) 반복하여 seedlen 바이트 출력
    let out_iters = (seedlen + blocklen - 1) / blocklen;
    let mut next_x = vec![0u8; blocklen];
    let mut written = 0;
    for _ in 0..out_iters {
        cipher_out.encrypt_block(&x, &mut next_x);
        x.copy_from_slice(&next_x);
        let take = core::cmp::min(blocklen, seedlen - written);
        out[written..written + take].copy_from_slice(&x[..take]);
        written += take;
    }

    // 6. CSP 위생 — 중간 버퍼 zeroize
    s.zeroize();
    temp.zeroize();
    cv.zeroize();
    xored.zeroize();
    next_cv.zeroize();
    next_x.zeroize();
    k_df.zeroize();
    k_prime.zeroize();
    x.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::aes::AesKey256;

    /// Task 3 회귀 앵커 — Task 0/2 시점의 legacy `entropy::block_cipher_df`
    /// (AES-256 하드코딩 버전) 가 `b"some entropy material"` 에 대해 만든 출력.
    /// 신규 generic 구현은 이와 바이트 단위로 일치해야 함.
    const LEGACY_AES256_HEX: &str =
        "972488d137218f6a16c921fcf706ad55a231d914eb7c55e76466c6aebf678902156bac809c6c1f9ba2dc56bf0d9d8963";

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn df_aes256_matches_legacy_output() {
        let mut out = [0u8; 48];
        block_cipher_df::<AesKey256>(b"some entropy material", &mut out);
        assert_eq!(hex_encode(&out), LEGACY_AES256_HEX,
            "generic df<AesKey256> 가 legacy entropy::block_cipher_df 와 일치해야 함");
    }

    /// HIGHT 는 df 구조가 유일하게 다른 백엔드: BLOCKLEN=8, seedlen=24, 8바이트 IV 안의
    /// 4바이트 카운터, BCC/출력 루프 각 3회. `DrbgBlockCipher` 어댑터를 거치지 않고
    /// `HightKey128::encrypt_block` 만으로 §10.3.2 를 다시 계산한 값과 비교한다.
    fn df_hight_reference(input: &[u8]) -> [u8; 24] {
        use crate::core::hight::HightKey128;
        let mut s = Vec::new();
        s.extend_from_slice(&(input.len() as u32).to_be_bytes());
        s.extend_from_slice(&24u32.to_be_bytes());
        s.extend_from_slice(input);
        s.push(0x80);
        while s.len() % 8 != 0 {
            s.push(0);
        }
        let mut k = [0u8; 16];
        for (i, b) in k.iter_mut().enumerate() {
            *b = i as u8;
        }
        let bcc_key = HightKey128::new(&k);
        let mut temp = [0u8; 24];
        for i in 0..3u32 {
            let mut iv = [0u8; 8];
            iv[..4].copy_from_slice(&i.to_be_bytes());
            let mut cv = bcc_key.encrypt_block(&iv);
            for chunk in s.chunks(8) {
                let mut x = [0u8; 8];
                for j in 0..8 {
                    x[j] = cv[j] ^ chunk[j];
                }
                cv = bcc_key.encrypt_block(&x);
            }
            temp[i as usize * 8..(i as usize + 1) * 8].copy_from_slice(&cv);
        }
        let k_prime: [u8; 16] = temp[..16].try_into().unwrap();
        let mut x: [u8; 8] = temp[16..24].try_into().unwrap();
        let out_key = HightKey128::new(&k_prime);
        let mut out = [0u8; 24];
        for i in 0..3 {
            x = out_key.encrypt_block(&x);
            out[i * 8..(i + 1) * 8].copy_from_slice(&x);
        }
        out
    }

    #[test]
    fn df_hight_output_is_seedlen_and_deterministic() {
        use crate::core::hight::HightKey128;
        // 빈 입력, 블록 경계(8의 배수 - 패딩이 새 블록을 만든다), 경계를 넘는 길이.
        for input in [&b""[..], &[0x5Au8; 8][..], &[0xC3u8; 24][..], b"some entropy material"] {
            let mut a = [0u8; 24];
            let mut b = [0u8; 24];
            block_cipher_df::<HightKey128>(input, &mut a);
            block_cipher_df::<HightKey128>(input, &mut b);
            assert_eq!(a, b, "결정적");
            assert_eq!(a, df_hight_reference(input), "독립 재계산과 일치 (len={})", input.len());
            assert_ne!(a[..8], a[8..16], "출력 블록은 서로 달라야");
        }
        let mut x = [0u8; 24];
        let mut y = [0u8; 24];
        block_cipher_df::<HightKey128>(b"input A", &mut x);
        block_cipher_df::<HightKey128>(b"input B", &mut y);
        assert_ne!(x, y);
        // 길이 필드 L 이 반영된다: 같은 접두부라도 길이가 다르면 다른 출력.
        block_cipher_df::<HightKey128>(&[0u8; 7], &mut x);
        block_cipher_df::<HightKey128>(&[0u8; 8], &mut y);
        assert_ne!(x, y);
    }

    #[test]
    fn df_lea128_smoke() {
        use crate::core::lea::LeaKey128;
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        block_cipher_df::<LeaKey128>(b"some entropy material", &mut a);
        block_cipher_df::<LeaKey128>(b"some entropy material", &mut b);
        assert_eq!(a, b);
        assert_ne!(a[..16], a[16..]);
        block_cipher_df::<LeaKey128>(b"some entropy materiaL", &mut b);
        assert_ne!(a, b);
    }
}
