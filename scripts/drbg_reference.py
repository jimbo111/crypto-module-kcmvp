"""
SP 800-90A AES-256 CTR_DRBG independent reference (Python).
Used for cross-checking our Rust impl in src/rng/drbg/core.rs (Task 14).

Implements §10.2.1 (CTR_DRBG) and §10.3.2 (Block Cipher DF) by hand,
using ONLY the AES-ECB primitive from pycryptodome. No DRBG library.

Run: python3 scripts/drbg_reference.py
"""
from Crypto.Cipher import AES

KEYLEN = 32
BLOCKLEN = 16
SEEDLEN = KEYLEN + BLOCKLEN  # 48


def aes_encrypt_block(key: bytes, block: bytes) -> bytes:
    assert len(key) == KEYLEN
    assert len(block) == BLOCKLEN
    return AES.new(key, AES.MODE_ECB).encrypt(block)


def increment_counter(v: bytearray) -> None:
    for i in range(len(v) - 1, -1, -1):
        v[i] = (v[i] + 1) & 0xFF
        if v[i] != 0:
            return


def block_cipher_df(input_bytes: bytes, seedlen: int = SEEDLEN) -> bytes:
    L = len(input_bytes).to_bytes(4, 'big')
    N = seedlen.to_bytes(4, 'big')
    S = L + N + input_bytes + b'\x80'
    while len(S) % BLOCKLEN != 0:
        S += b'\x00'

    K_df = bytes(range(KEYLEN))

    iterations = (seedlen + BLOCKLEN - 1) // BLOCKLEN
    temp = b''
    for i in range(iterations):
        IV = i.to_bytes(4, 'big') + b'\x00' * (BLOCKLEN - 4)
        cv = aes_encrypt_block(K_df, IV)
        for ofs in range(0, len(S), BLOCKLEN):
            xored = bytes(a ^ b for a, b in zip(cv, S[ofs:ofs + BLOCKLEN]))
            cv = aes_encrypt_block(K_df, xored)
        temp += cv

    K_prime = temp[:KEYLEN]
    X = bytearray(temp[KEYLEN:KEYLEN + BLOCKLEN])

    out = b''
    blocks = seedlen // BLOCKLEN
    tail = seedlen % BLOCKLEN
    for _ in range(blocks):
        X = bytearray(aes_encrypt_block(K_prime, bytes(X)))
        out += bytes(X)
    if tail > 0:
        X = bytearray(aes_encrypt_block(K_prime, bytes(X)))
        out += bytes(X)[:tail]
    return out


def ctr_drbg_update(provided: bytes, key: bytes, V: bytearray):
    assert len(provided) == SEEDLEN
    blocks = (SEEDLEN + BLOCKLEN - 1) // BLOCKLEN
    temp = b''
    for _ in range(blocks):
        increment_counter(V)
        temp += aes_encrypt_block(key, bytes(V))
    temp = bytes(a ^ b for a, b in zip(temp, provided))
    return temp[:KEYLEN], bytearray(temp[KEYLEN:SEEDLEN])


def instantiate(entropy, nonce, perso, use_df=True):
    if use_df:
        seed = block_cipher_df(entropy + nonce + perso)
    else:
        assert len(entropy) == SEEDLEN
        seed = bytearray(entropy)
        for i in range(min(len(perso), SEEDLEN)):
            seed[i] ^= perso[i]
        seed = bytes(seed)
    key = b'\x00' * KEYLEN
    V = bytearray(b'\x00' * BLOCKLEN)
    key, V = ctr_drbg_update(seed, key, V)
    return key, V, 1


def reseed(entropy, addl, key, V, use_df=True):
    if use_df:
        seed = block_cipher_df(entropy + addl)
    else:
        assert len(entropy) == SEEDLEN
        seed = bytearray(entropy)
        for i in range(min(len(addl), SEEDLEN)):
            seed[i] ^= addl[i]
        seed = bytes(seed)
    key, V = ctr_drbg_update(seed, key, V)
    return key, V, 1


def generate(out_bits, addl, key, V, use_df=True):
    addl_seed = b'\x00' * SEEDLEN
    if addl:
        if use_df:
            addl_seed = block_cipher_df(addl)
        else:
            n = min(len(addl), SEEDLEN)
            addl_seed = addl[:n] + b'\x00' * (SEEDLEN - n)
        key, V = ctr_drbg_update(addl_seed, key, V)
    out = b''
    bytes_needed = out_bits // 8
    while len(out) < bytes_needed:
        increment_counter(V)
        out += aes_encrypt_block(key, bytes(V))
    out = out[:bytes_needed]
    key, V = ctr_drbg_update(addl_seed, key, V)
    return out, key, V


TRIPLES = [
    (b'\x00' * 32, b'\x00' * 16, b'',         b'',         b'\x00' * 32, b'',         b'',         512),
    (b'\x11' * 32, b'\x22' * 16, b'',         b'',         b'\x33' * 32, b'',         b'',         256),
    (b'\xAA' * 32, b'\xBB' * 16, b'persona1', b'addl-one', b'\xCC' * 32, b'rsd-addl', b'addl-two', 512),
    (bytes(range(32)), bytes(range(16, 32)), b'', b'', bytes(range(32, 64)), b'', b'', 256),
    (b'\xFF' * 32, b'\xEE' * 16, b'\x01' * 16, b'\x02' * 8, b'\xDD' * 32, b'\x03' * 4, b'\x04' * 16, 384),
]

if __name__ == '__main__':
    for idx, (e, n, p, a0, re, ra, a1, ob) in enumerate(TRIPLES):
        key, V, _ = instantiate(e, n, p, use_df=True)
        _, key, V = generate(ob, a0, key, V, use_df=True)
        key, V, _ = reseed(re, ra, key, V, use_df=True)
        out, key, V = generate(ob, a1, key, V, use_df=True)
        print(f"TRIPLE {idx}: {out.hex()}")
