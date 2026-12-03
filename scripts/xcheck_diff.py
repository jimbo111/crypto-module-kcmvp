#!/usr/bin/env python3
"""무작위 차분(differential) 교차검증 — 우리 모듈 출력 vs 신뢰 외부 라이브러리.

`src/tests/external_xcheck_diff.rs` 가 무작위 테스트 케이스와 우리 구현의 출력을
JSONL 로 기록한 뒤 본 스크립트를 호출한다. 본 스크립트는 각 케이스를 외부
oracle (Python `cryptography`, OpenSSL CLI, python-`ecdsa`) 로 독립 재계산하여
byte-exact 비교한다. 불일치 발견 시 상세 출력 + exit 1.

oracle 매핑:
  - AES 전 모드/GCM, SEED 전 모드, SHA-2, HMAC, KBKDF, ECDH P-256/P-224,
    ECDSA 서명 검증  → Python cryptography (>= 43: SEED 는 decrepit)
  - ARIA 전 모드     → OpenSSL CLI (aria-*), ARIA-GCM 은 OpenSSL ECB + 순수
    파이썬 GHASH/GCM 재조립
  - SEED CFB1        → cryptography SEED-ECB + 순수 파이썬 CFB1 재조립
  - ECDSA RFC 6979 결정적 서명 byte-exact → python-ecdsa (미설치 시 검증만 skip)
  - CTR_DRBG AES-256 (df/no-df) → 순수 파이썬 SP 800-90A 재구현 (AES 는
    cryptography ECB)
  - FFDH → 파이썬 pow(g, x, p)

사용: python3 scripts/xcheck_diff.py <cases.jsonl>
"""
import json
import subprocess
import sys

from cryptography.hazmat.primitives import hashes, hmac as chmac
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.kbkdf import (
    KBKDFHMAC, CounterLocation, Mode,
)
from cryptography.exceptions import InvalidSignature

try:
    from cryptography.hazmat.decrepit.ciphers import algorithms as decrepit_algs
    SEED_ALG = decrepit_algs.SEED
except ImportError:  # cryptography < 43: SEED 가 primitives.ciphers 에 있음
    SEED_ALG = getattr(algorithms, "SEED", None)

try:
    import ecdsa as py_ecdsa
    import hashlib
    HAVE_PY_ECDSA = True
except ImportError:
    HAVE_PY_ECDSA = False

FAILURES = []
COUNTS = {}
SKIPPED = {}


def fail(case, msg):
    FAILURES.append((case.get("t"), msg, case))
    print(f"FAIL [{case.get('t')}] {msg}", file=sys.stderr)
    print(f"  case: {json.dumps(case)[:1200]}", file=sys.stderr)


def note(case):
    COUNTS[case["t"]] = COUNTS.get(case["t"], 0) + 1


def seed_oracle_missing(case):
    """SEED oracle (cryptography 의 SEED) 이 없어 검사할 수 없는 케이스인가.

    조건은 정확히 `alg == "seed"` 이고 SEED_ALG 가 없을 때뿐이다. `cipher_alg()` 는
    ARIA 에도 None 을 돌려주므로 (ARIA 는 OpenSSL CLI 경로) "algobj is None" 으로
    판단하면 ARIA 케이스 전부를 건너뛰게 된다.
    SEED 를 쓰는 모든 경로 (blk 전 모드 · CFB1 재조립 · manual_mode · GCM 재조립) 가
    ecb_oracle → Cipher(None, …) 로 죽거나 조용히 통과하지 않도록 main() 에서 먼저 거른다.
    """
    return case.get("alg") == "seed" and SEED_ALG is None


def skip(case):
    SKIPPED[case["t"]] = SKIPPED.get(case["t"], 0) + 1


def hx(case, key):
    return bytes.fromhex(case[key])


# ---------------------------------------------------------------------------
# 블록암호 모드 oracle
# ---------------------------------------------------------------------------

def cipher_alg(alg, key):
    if alg == "aes":
        return algorithms.AES(key)
    if alg == "seed":
        if SEED_ALG is None:
            return None
        return SEED_ALG(key)
    return None  # aria → OpenSSL CLI


def crypt_via_cryptography(algobj, mode, data):
    enc = Cipher(algobj, mode).encryptor()
    return enc.update(data) + enc.finalize()


def openssl_enc(cipher_name, key, iv, data):
    args = ["openssl", "enc", f"-{cipher_name}", "-K", key.hex(),
            "-nopad", "-nosalt"]
    if iv is not None:
        args += ["-iv", iv.hex()]
    r = subprocess.run(args, input=data, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f"openssl {cipher_name}: {r.stderr.decode()}")
    return r.stdout


def ecb_oracle(alg, key):
    """단일 블록 단위 ECB 암호화 oracle (16B in → 16B out)."""
    if alg == "aria":
        name = f"aria-{len(key)*8}-ecb"
        return lambda blocks: openssl_enc(name, key, None, blocks)
    algobj = cipher_alg(alg, key)
    if algobj is None:
        # main() 의 seed_oracle_missing 가 걸러야 하는 경로 — 여기 오면 호출자 버그.
        raise RuntimeError(f"ecb_oracle: {alg} oracle 없음")
    return lambda blocks: crypt_via_cryptography(algobj, modes.ECB(), blocks)


def manual_mode(alg, key, iv, mode, data):
    """cryptography 백엔드 미지원 모드 fallback — ECB oracle 로 스펙 재조립."""
    ecb = ecb_oracle(alg, key)
    if mode == "ctr":
        out = b""
        ctr = bytearray(iv)
        counters = []
        for _ in range((len(data) + 15) // 16):
            counters.append(bytes(ctr))
            for j in range(15, -1, -1):
                ctr[j] = (ctr[j] + 1) & 0xFF
                if ctr[j]:
                    break
        ks = ecb(b"".join(counters)) if counters else b""
        return bytes(a ^ b for a, b in zip(data, ks))
    if mode == "ofb":
        out, reg = b"", bytes(iv)
        for i in range(0, len(data), 16):
            reg = ecb(reg)
            out += bytes(a ^ b for a, b in zip(data[i:i + 16], reg))
        return out
    if mode == "cfb8":
        out, reg = b"", bytearray(iv)
        for b in data:
            c = b ^ ecb(bytes(reg))[0]
            reg = reg[1:] + bytes([c])
            out += bytes([c])
        return out
    if mode == "cfb128":
        out, reg = b"", bytes(iv)
        for i in range(0, len(data), 16):
            ks = ecb(reg)
            seg = bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
            reg = (reg[len(seg):] + seg)
            out += seg
        return out
    if mode in ("cbc", "cbc_pkcs7"):
        out, prev = b"", bytes(iv)
        for i in range(0, len(data), 16):
            blk = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
            prev = ecb(blk)
            out += prev
        return out
    if mode == "ecb":
        return ecb(data)
    raise RuntimeError(f"manual_mode: {mode}")


def manual_cfb1(alg, key, iv, input_bits, bit_count, decrypt):
    """CFB-1 재조립 — ECB oracle 위에서 1 비트씩. MSB-first 패킹."""
    ecb = ecb_oracle(alg, key)
    reg = bytearray(iv)
    out = bytearray((bit_count + 7) // 8)
    for i in range(bit_count):
        keystream_bit = ecb(bytes(reg))[0] >> 7
        in_bit = (input_bits[i // 8] >> (7 - i % 8)) & 1
        out_bit = in_bit ^ keystream_bit
        # 시프트 레지스터에 들어가는 것은 암호문 비트
        fb_bit = in_bit if decrypt else out_bit
        for j in range(len(reg) - 1):
            reg[j] = ((reg[j] << 1) | (reg[j + 1] >> 7)) & 0xFF
        reg[-1] = ((reg[-1] << 1) | fb_bit) & 0xFF
        out[i // 8] |= out_bit << (7 - i % 8)
    return bytes(out)


def pkcs7_pad(data, bs=16):
    n = bs - len(data) % bs
    return data + bytes([n]) * n


def check_blk(case):
    alg, ks = case["alg"], case["ks"]
    key, pt = hx(case, "key"), hx(case, "pt")
    iv = hx(case, "iv") if "iv" in case else None
    mode, ours = case["mode"], hx(case, "ct")

    if mode == "cfb1":
        expected = manual_cfb1(alg, key, iv, pt, case["bits"], False)
        if expected != ours:
            fail(case, f"CFB1 expected {expected.hex()}")
        return

    if alg == "aria":
        name_mode = {"ecb": "ecb", "cbc": "cbc", "cbc_pkcs7": "cbc",
                     "ctr": "ctr", "ofb": "ofb", "cfb8": "cfb8",
                     "cfb128": "cfb"}[mode]
        data = pkcs7_pad(pt) if mode == "cbc_pkcs7" else pt
        expected = openssl_enc(f"aria-{ks*8}-{name_mode}", key,
                               None if mode == "ecb" else iv, data)
    else:
        algobj = cipher_alg(alg, key)
        if algobj is None:
            # SEED oracle 부재는 main() 에서 skip 처리됨. 그 외 (모르는 alg) 는
            # 조용히 통과시키지 않고 실패로 보고한다.
            fail(case, f"oracle 없음: alg={alg}")
            return
        m = {"ecb": lambda: modes.ECB(), "cbc": lambda: modes.CBC(iv),
             "cbc_pkcs7": lambda: modes.CBC(iv), "ctr": lambda: modes.CTR(iv),
             "ofb": lambda: modes.OFB(iv), "cfb8": lambda: modes.CFB8(iv),
             "cfb128": lambda: modes.CFB(iv)}[mode]()
        data = pkcs7_pad(pt) if mode == "cbc_pkcs7" else pt
        try:
            expected = crypt_via_cryptography(algobj, m, data)
        except Exception:
            # 백엔드 미지원 (예: SEED-CTR) → ECB oracle 재조립 fallback
            expected = manual_mode(alg, key, iv, mode, data)

    if expected != ours:
        fail(case, f"expected {expected.hex()}")


# ---------------------------------------------------------------------------
# GCM
# ---------------------------------------------------------------------------

def gf128_mul(x, y):
    """GF(2^128) 곱 — SP 800-38D 비트 순서 (MSB = x^0 계수)."""
    R = 0xE1000000000000000000000000000000
    z, v = 0, x
    for i in range(127, -1, -1):
        if (y >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ R
        else:
            v >>= 1
    return z


def ghash(h_int, data):
    y = 0
    for i in range(0, len(data), 16):
        block = int.from_bytes(data[i:i + 16].ljust(16, b"\0"), "big")
        y = gf128_mul(y ^ block, h_int)
    return y


def manual_gcm_encrypt(ecb, pt, aad, iv):
    """generic GCM 재조립 — ECB oracle 위에서 (ARIA 용)."""
    h = int.from_bytes(ecb(b"\0" * 16), "big")
    if len(iv) == 12:
        j0 = iv + b"\x00\x00\x00\x01"
    else:
        pad = (16 - len(iv) % 16) % 16
        lens = (len(iv) * 8).to_bytes(16, "big")
        j0 = ghash(h, iv + b"\0" * pad + lens).to_bytes(16, "big")

    def inc32(block):
        c = (int.from_bytes(block[12:], "big") + 1) & 0xFFFFFFFF
        return block[:12] + c.to_bytes(4, "big")

    nblocks = (len(pt) + 15) // 16
    ctr = j0
    counters = []
    for _ in range(nblocks):
        ctr = inc32(ctr)
        counters.append(ctr)
    keystream = ecb(b"".join(counters)) if counters else b""
    ct = bytes(p ^ k for p, k in zip(pt, keystream))

    apad = b"\0" * ((16 - len(aad) % 16) % 16)
    cpad = b"\0" * ((16 - len(ct) % 16) % 16)
    lenblock = (len(aad) * 8).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big")
    s = ghash(h, aad + apad + ct + cpad + lenblock)
    tag = bytes(a ^ b for a, b in zip(s.to_bytes(16, "big"), ecb(j0)))
    return ct, tag


def check_gcm(case):
    alg, key = case["alg"], hx(case, "key")
    iv, aad, pt = hx(case, "iv"), hx(case, "aad"), hx(case, "pt")
    ours_ct, ours_tag = hx(case, "ct"), hx(case, "tag")
    tag_len = case["tag_bits"] // 8

    if alg == "aes" and 8 <= len(iv) <= 128:
        e = Cipher(algorithms.AES(key), modes.GCM(iv)).encryptor()
        e.authenticate_additional_data(aad)
        exp_ct = e.update(pt) + e.finalize()
        exp_tag = e.tag[:tag_len]
    else:
        # AES 라도 cryptography 가 거부하는 IV 길이 (< 8B) 는 manual GCM 재조립
        exp_ct, full = manual_gcm_encrypt(ecb_oracle(alg, key), pt, aad, iv)
        exp_tag = full[:tag_len]

    if exp_ct != ours_ct:
        fail(case, f"GCM ct expected {exp_ct.hex()}")
    if exp_tag != ours_tag:
        fail(case, f"GCM tag expected {exp_tag.hex()}")

    # 복호 방향: 외부 oracle 이 우리 (ct, tag) 를 수락하고 원문 복원하는지 (AES 만)
    if alg == "aes" and tag_len >= 8 and 8 <= len(iv) <= 128:
        d = Cipher(algorithms.AES(key),
                   modes.GCM(iv, tag=ours_tag, min_tag_length=8)).decryptor()
        d.authenticate_additional_data(aad)
        try:
            rec = d.update(ours_ct) + d.finalize()
            if rec != pt:
                fail(case, "GCM decrypt roundtrip mismatch")
        except Exception as e:  # noqa
            fail(case, f"external oracle rejected our GCM output: {e}")


# ---------------------------------------------------------------------------
# 해시 / HMAC / KBKDF
# ---------------------------------------------------------------------------

HASHES = {"sha224": hashes.SHA224, "sha256": hashes.SHA256,
          "sha384": hashes.SHA384, "sha512": hashes.SHA512}


def check_hash(case):
    h = hashes.Hash(HASHES[case["alg"]]())
    h.update(hx(case, "msg"))
    if h.finalize() != hx(case, "digest"):
        fail(case, "digest mismatch")


def check_hmac(case):
    m = chmac.HMAC(hx(case, "key"), HASHES[case["alg"]]())
    m.update(hx(case, "msg"))
    if m.finalize() != hx(case, "tag"):
        fail(case, "hmac mismatch")


def check_kbkdf(case):
    kdf = KBKDFHMAC(algorithm=hashes.SHA256(), mode=Mode.CounterMode,
                    length=case["outlen"], rlen=4, llen=4,
                    location=CounterLocation.BeforeFixed,
                    label=hx(case, "label"), context=hx(case, "context"),
                    fixed=None)
    if kdf.derive(hx(case, "ki")) != hx(case, "okm"):
        fail(case, "kbkdf mismatch")


# ---------------------------------------------------------------------------
# ECDSA / ECDH / FFDH
# ---------------------------------------------------------------------------

P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def check_ecdsa_sign(case):
    d = int(case["d"], 16)
    msg = hx(case, "msg")
    r, s = int(case["r"], 16), int(case["s"], 16)

    # 1) cryptography 로 서명 검증 (수학적 유효성)
    sk = ec.derive_private_key(d, ec.SECP256R1())
    pub = sk.public_key()
    nums = pub.public_numbers()
    if nums.x != int(case["qx"], 16) or nums.y != int(case["qy"], 16):
        fail(case, f"public key mismatch: oracle x={nums.x:064x} y={nums.y:064x}")
        return
    try:
        pub.verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        fail(case, "cryptography rejected our signature")
        return

    # 2) python-ecdsa 로 RFC 6979 결정적 (r, s) byte-exact 재계산
    if HAVE_PY_ECDSA:
        psk = py_ecdsa.SigningKey.from_secret_exponent(
            d, curve=py_ecdsa.NIST256p, hashfunc=hashlib.sha256)
        sig = psk.sign_deterministic(
            msg, hashfunc=hashlib.sha256,
            sigencode=py_ecdsa.util.sigencode_strings)
        er, es = int.from_bytes(sig[0], "big"), int.from_bytes(sig[1], "big")
        if er != r or (es != s and P256_N - es != s):
            fail(case, f"RFC6979 sig mismatch: oracle r={er:064x} s={es:064x}")
        if es != s and P256_N - es == s:
            # low-s 정규화 여부만 다른 경우 — 참고 출력 (불일치 아님, FIPS 는 양쪽 허용)
            print(f"note: s normalized (ours={s:064x})", file=sys.stderr)


def check_ecdh(case):
    curve = {"p256": ec.SECP256R1, "p224": ec.SECP224R1}[case["curve"]]()
    d_a, d_b = int(case["d_a"], 16), int(case["d_b"], 16)
    sk_a = ec.derive_private_key(d_a, curve)
    sk_b = ec.derive_private_key(d_b, curve)
    na = sk_a.public_key().public_numbers()
    if na.x != int(case["qx_a"], 16) or na.y != int(case["qy_a"], 16):
        fail(case, "party A public key mismatch")
        return
    z = sk_a.exchange(ec.ECDH(), sk_b.public_key())
    if z != hx(case, "z"):
        fail(case, f"shared secret mismatch: oracle {z.hex()}")


def check_dh(case):
    p, g = int(case["p"], 16), int(case["g"], 16)
    x = int(case["x"], 16)
    y = pow(g, x, p)
    if y != int(case["y"], 16):
        fail(case, f"DH public mismatch: oracle {y:x}")
    z = pow(int(case["peer_y"], 16), x, p)
    if z != int(case["z"], 16):
        fail(case, f"DH shared mismatch: oracle {z:x}")


# ---------------------------------------------------------------------------
# CTR_DRBG (AES-256) — SP 800-90A §10.2 순수 파이썬 재구현
# ---------------------------------------------------------------------------

KEYLEN, BLOCKLEN = 32, 16
SEEDLEN = KEYLEN + BLOCKLEN


def aes_ecb(key, data):
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return e.update(data) + e.finalize()


def drbg_update(provided, key, v):
    temp = b""
    while len(temp) < SEEDLEN:
        v = ((int.from_bytes(v, "big") + 1) % (1 << 128)).to_bytes(16, "big")
        temp += aes_ecb(key, v)
    temp = bytes(a ^ b for a, b in zip(temp[:SEEDLEN], provided))
    return temp[:KEYLEN], temp[KEYLEN:]


def bcc(key, data):
    chain = b"\0" * 16
    for i in range(0, len(data), 16):
        chain = aes_ecb(key, bytes(a ^ b for a, b in zip(chain, data[i:i + 16])))
    return chain


def block_cipher_df(input_string, nbytes):
    L = len(input_string).to_bytes(4, "big")
    N = nbytes.to_bytes(4, "big")
    s = L + N + input_string + b"\x80"
    s += b"\0" * ((16 - len(s) % 16) % 16)
    k = bytes(range(32))
    temp = b""
    i = 0
    while len(temp) < KEYLEN + BLOCKLEN:
        iv = i.to_bytes(4, "big") + b"\0" * 12
        temp += bcc(k, iv + s)
        i += 1
    k2, x = temp[:KEYLEN], temp[KEYLEN:KEYLEN + BLOCKLEN]
    out = b""
    while len(out) < nbytes:
        x = aes_ecb(k2, x)
        out += x
    return out[:nbytes]


class PyCtrDrbg:
    def __init__(self, entropy, nonce, pers, use_df):
        self.use_df = use_df
        key, v = b"\0" * KEYLEN, b"\0" * BLOCKLEN
        if use_df:
            seed = block_cipher_df(entropy + nonce + pers, SEEDLEN)
        else:
            assert len(entropy) == SEEDLEN
            seed = bytearray(entropy)
            for i, b in enumerate(pers[:SEEDLEN]):
                seed[i] ^= b
            seed = bytes(seed)
        self.key, self.v = drbg_update(seed, key, v)
        self.reseed_counter = 1

    def generate(self, nbytes, addl):
        if addl:
            addl_p = (block_cipher_df(addl, SEEDLEN) if self.use_df
                      else addl.ljust(SEEDLEN, b"\0"))
            self.key, self.v = drbg_update(addl_p, self.key, self.v)
        else:
            addl_p = b"\0" * SEEDLEN
        temp = b""
        while len(temp) < nbytes:
            self.v = ((int.from_bytes(self.v, "big") + 1)
                      % (1 << 128)).to_bytes(16, "big")
            temp += aes_ecb(self.key, self.v)
        self.key, self.v = drbg_update(addl_p, self.key, self.v)
        self.reseed_counter += 1
        return temp[:nbytes]


def check_ctr_drbg(case):
    drbg = PyCtrDrbg(hx(case, "entropy"), hx(case, "nonce"),
                     hx(case, "pers"), case["df"])
    out1 = drbg.generate(case["outlen"], hx(case, "addl1"))
    out2 = drbg.generate(case["outlen"], hx(case, "addl2"))
    if out1 != hx(case, "out1"):
        fail(case, f"DRBG out1 expected {out1.hex()}")
    if out2 != hx(case, "out2"):
        fail(case, f"DRBG out2 expected {out2.hex()}")


# ---------------------------------------------------------------------------
# 메인
# ---------------------------------------------------------------------------

DISPATCH = {
    "blk": check_blk, "gcm": check_gcm, "hash": check_hash,
    "hmac": check_hmac, "kbkdf": check_kbkdf, "ecdsa_sign": check_ecdsa_sign,
    "ecdh": check_ecdh, "dh": check_dh, "ctr_drbg": check_ctr_drbg,
}


def main():
    path = sys.argv[1]
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            case = json.loads(line)
            if seed_oracle_missing(case):
                skip(case)   # 검사하지 않은 케이스는 checked 에 세지 않는다
                continue
            note(case)
            DISPATCH[case["t"]](case)
    total = sum(COUNTS.values())
    skipped = sum(SKIPPED.values())
    print(f"checked {total} cases: " +
          ", ".join(f"{k}={v}" for k, v in sorted(COUNTS.items())) +
          f" | skipped={skipped}")
    if skipped:
        print(f"note: SEED oracle 없음 (cryptography 의 SEED 미지원) — {skipped} 케이스 미검사")
    if not HAVE_PY_ECDSA and COUNTS.get("ecdsa_sign"):
        print("note: python-ecdsa 미설치 — RFC6979 byte-exact 비교 skip")
    if FAILURES:
        print(f"{len(FAILURES)} FAILURES", file=sys.stderr)
        sys.exit(1)
    if total == 0 and skipped == 0:
        # 빈 입력 — 아무것도 검사하지 않았는데 "ALL OK" 는 거짓 증거.
        print("케이스 0 건 — 검사한 것이 없음", file=sys.stderr)
        sys.exit(1)
    if total == 0:
        # oracle 부재로 전부 skip — harness 는 계속 진행해야 하므로 종료 0 이지만
        # "ALL OK" 라고는 하지 않는다.
        print("NOTHING CHECKED (all cases skipped)")
        return
    print("ALL OK")


if __name__ == "__main__":
    main()
