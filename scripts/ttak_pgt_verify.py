#!/usr/bin/env python3
"""Verify a Python reimplementation of TTAK.KO-12.0001 KCDSA domain-parameter
generation against the standard's official worked examples (parsed from
RyuaNerin/go-krypto kcdsa/testcases_ttak_test.go).

If J, Q, P regenerate byte-exact from (Seed, Count) for all sizes, we have the
exact KCAVP DH PGT convention and can port it to Rust with confidence.

Usage:
    python3 scripts/ttak_pgt_verify.py <path/to/testcases_ttak_test.go>

The vector file is NOT part of this repository. Obtain
`kcdsa/testcases_ttak_test.go` from RyuaNerin/go-krypto and pass its path.

TODO(provenance): record the upstream commit and the SHA-256 of the exact
vector file used for the submission evidence here. They must be computed from
the real file; it was not available when this script was last edited, so no
value is written rather than an unverified one. Until then, note the hash
(`sha256sum <file>`) next to the run log.

Exit codes: 0 = all parsed vectors match / 1 = mismatch / 2 = usage error,
unreadable file, or no checkable vector parsed (zero coverage is not a pass).
"""
import re, sys, hashlib

# (A, B, hashname) per Sizes enum
SIZES = {
    "A2048B224SHA224": (2048, 224, "sha224"),
    "A2048B224SHA256": (2048, 224, "sha256"),
    "A2048B256SHA256": (2048, 256, "sha256"),
    "A3072B256SHA256": (3072, 256, "sha256"),
    "A1024B160HAS160": (1024, 160, "has160"),  # legacy, skipped (no hashlib has160)
}

def H(name):
    return lambda b: hashlib.new(name, b).digest()

HSIZE = {"sha224": 28, "sha256": 32}

def ppgf(prefix: bytes, nbits: int, hname: str) -> bytes:
    """PPGF: dst filled from the end; block ctr = Hash(prefix || bytes([ctr]))."""
    lh = HSIZE[hname]
    nbytes = (nbits + 7) // 8
    dst = bytearray(nbytes)
    i = nbytes
    ctr = 0
    while True:
        hbuf = H(hname)(prefix + bytes([ctr]))
        if i >= lh:
            i -= lh
            dst[i:i + lh] = hbuf
            if i == 0:
                break
        else:
            dst[0:i] = hbuf[lh - i:lh]
            break
        ctr += 1
    # RightMost(dst, nbits): mask top byte to nbits%8 bits
    rem = nbits % 8
    if rem:
        dst[0] &= (1 << rem) - 1
    return bytes(dst)

def generate_j(seed: bytes, A: int, B: int, hname: str) -> int:
    n = A - B - 4
    buf = bytearray(ppgf(seed, n, hname))
    buf[-1] |= 1
    J = int.from_bytes(buf, "big")
    J |= (1 << (A - B - 1))
    return J

def regen_q(seed: bytes, count: int, B: int, hname: str) -> int:
    countb = count.to_bytes(4, "big")
    buf = bytearray(ppgf(seed + countb, B, hname))
    buf[-1] |= 1
    q = int.from_bytes(buf, "big")
    q |= (1 << (B - 1))
    return q

def parse_vectors(path):
    txt = open(path).read()
    # split into testcase blocks by "Sizes:"
    blocks = re.split(r"\bSizes:\s*", txt)[1:]
    out = []
    for blk in blocks:
        size = re.match(r"(A\d+B\d+\w+)", blk)
        if not size:
            continue
        size = size.group(1)
        def field(name):
            m = re.search(name + r":\s*internal\.H[BI]\(`([^`]*)`\)", blk)
            if not m:
                return None
            return re.sub(r"\s+", "", m.group(1))
        seed = field("Seedb")
        J = field("J")
        P = field("P")
        Q = field("Q")
        cm = re.search(r"Count:\s*(\d+)", blk)
        count = int(cm.group(1)) if cm else None
        if seed and J and P and Q and count is not None:
            out.append((size, seed, J, P, Q, count))
    return out

def main():
    if len(sys.argv) != 2:
        print(f"사용법: {sys.argv[0]} <testcases_ttak_test.go 경로>\n"
              "  (RyuaNerin/go-krypto 의 kcdsa/testcases_ttak_test.go — 저장소에 포함되지 않음)",
              file=sys.stderr)
        sys.exit(2)
    path = sys.argv[1]
    try:
        v = parse_vectors(path)
    except OSError as e:
        print(f"벡터 파일을 읽을 수 없음: {path} ({e})", file=sys.stderr)
        sys.exit(2)
    if not v:
        print("no vectors parsed"); sys.exit(2)
    allok = True
    checked = 0
    for size, seed_h, J_h, P_h, Q_h, count in v:
        if size not in SIZES or size.endswith("HAS160"):
            print(f"skip {size}"); continue
        A, B, hname = SIZES[size]
        seed = bytes.fromhex(seed_h)
        J_exp = int(J_h, 16); Q_exp = int(Q_h, 16); P_exp = int(P_h, 16)

        J = generate_j(seed, A, B, hname)
        q = regen_q(seed, count, B, hname)
        p = 2 * J * q + 1

        jm, qm, pm = (J == J_exp), (q == Q_exp), (p == P_exp)
        checked += 1
        allok &= (jm and qm and pm)
        print(f"{size}: seedlen={len(seed)*8} Count={count} "
              f"J={'OK' if jm else 'FAIL'} Q={'OK' if qm else 'FAIL'} P={'OK' if pm else 'FAIL'}")
        if not jm:
            print(f"   J exp {J_exp:#x}\n   J got {J:#x}")
        if not qm:
            print(f"   Q exp {Q_exp:#x}\n   Q got {q:#x}")
    if checked == 0:
        # 전부 skip (예: HAS160 뿐) 이면 "ALL MATCH" 가 아니다.
        print("\n=== no checkable vector (all skipped) ===")
        sys.exit(2)
    print(f"\n=== ALL MATCH ({checked} vectors) ===" if allok else "\n=== MISMATCH ===")
    sys.exit(0 if allok else 1)

if __name__ == "__main__":
    main()
