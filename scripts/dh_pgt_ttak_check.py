#!/usr/bin/env python3
"""TTAK.KO-12.0001 PGT self-consistency cross-check for generated .rsp.

For each PGT record, regenerate (J, Q, P) from its own (Seed, Count) via the
TTAK PPGF method and verify byte-exact, then check P/Q prime, P = 2JQ+1, and
g = h^(2J) mod p. This replaces the old FIPS-186-4 dh_pgt_regen_check.py.

Hash per size: (2048,224) -> SHA-224 ; (2048,256)/(3072,256) -> SHA-256.
Independent reimplementation; validated against the official TTAK standard
vectors by scripts/ttak_pgt_verify.py.

Exit codes: 0 = at least one record checked and all OK / 1 = a record failed, or
no PGT file / no record was found (zero coverage is not a pass) / 3 = PGT files
exist but no primality oracle (sympy or pycryptodome) is installed.
"""
import re, sys, hashlib
from pathlib import Path

HSIZE = {"sha224": 28, "sha256": 32}

def hpick(L, N):
    return "sha224" if (L, N) == (2048, 224) else "sha256"

def ppgf(prefix: bytes, nbits: int, hname: str) -> bytes:
    lh = HSIZE[hname]
    nbytes = (nbits + 7) // 8
    dst = bytearray(nbytes)
    i = nbytes
    ctr = 0
    while True:
        hbuf = hashlib.new(hname, prefix + bytes([ctr])).digest()
        if i >= lh:
            i -= lh
            dst[i:i + lh] = hbuf
            if i == 0:
                break
        else:
            dst[0:i] = hbuf[lh - i:lh]
            break
        ctr += 1
    rem = nbits % 8
    if rem:
        dst[0] &= (1 << rem) - 1
    return bytes(dst)

def gen_j(seed, A, B, hname):
    buf = bytearray(ppgf(seed, A - B - 4, hname))
    buf[-1] |= 1
    return int.from_bytes(buf, "big") | (1 << (A - B - 1))

def gen_q(seed, count, B, hname):
    buf = bytearray(ppgf(seed + count.to_bytes(4, "big"), B, hname))
    buf[-1] |= 1
    return int.from_bytes(buf, "big") | (1 << (B - 1))

def parse_pgt(text):
    recs, cur = [], {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            if cur: recs.append(cur); cur = {}
            continue
        m = re.match(r"^([A-Za-z0-9_]+)\s*=\s*(.+)$", line)
        if not m: continue
        k, val = m.group(1), m.group(2).strip()
        if k in ("|P|", "|Q|"): continue
        cur[k] = val
        if k == "G": recs.append(cur); cur = {}
    if cur: recs.append(cur)
    return recs

def load_isprime():
    """소수 판정 oracle. sympy 우선, 없으면 pycryptodome, 둘 다 없으면 None."""
    try:
        from sympy import isprime as _ip
        return _ip
    except ImportError:
        pass
    try:
        from Crypto.Util.number import isPrime as _ip
        return _ip
    except ImportError:
        return None

isprime = None  # main() 에서 설정

def check_file(path):
    mm = re.search(r"P(\d+).*?Q(\d+)", path.name)
    L, N = int(mm.group(1)), int(mm.group(2))
    hname = hpick(L, N)
    recs = parse_pgt(path.read_text())
    fails = 0
    for i, r in enumerate(recs):
        seed = bytes.fromhex(r["Seed"])
        count = int(r["Count"])
        J, P, Q = int(r["J"], 16), int(r["P"], 16), int(r["Q"], 16)
        h = int(r["h"], 16)   # KCAVP h = hexInt(H, α) — 큰 무작위 H (hex)
        G = int(r["G"], 16)
        errs = []
        if gen_j(seed, L, N, hname) != J:       errs.append("J-regen")
        if gen_q(seed, count, N, hname) != Q:    errs.append("Q-regen")
        if 2 * J * Q + 1 != P:                   errs.append("P=2JQ+1")
        if not isprime(P):                       errs.append("P-composite")
        if not isprime(Q):                       errs.append("Q-composite")
        if pow(h, 2 * J, P) != G:                errs.append("G=h^2J")
        if not (1 < G < P):                      errs.append("G-range")
        if errs:
            fails += 1
            print(f"  rec#{i} ({hname}) FAIL: {', '.join(errs)}")
    if not recs:
        # record 가 하나도 파싱되지 않은 파일은 통과가 아니다.
        print(f"{path.name}: 0 records [{hname}] => FAIL (파싱된 record 없음)")
        return 0, 1
    status = "OK" if fails == 0 else f"{fails} FAIL"
    print(f"{path.name}: {len(recs)} records [{hname}] => {status}")
    return len(recs), fails

def main():
    d = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("target/kcavp_output")
    global isprime
    files = sorted(d.rglob("DH_*PGT.rsp"))
    if not files:
        print(f"DH_*PGT.rsp 파일 없음: {d} — 검사 0 건은 통과가 아님. 종료 1")
        sys.exit(1)
    isprime = load_isprime()
    if isprime is None:
        print("소수 판정 oracle(sympy/pycryptodome) 없음 — 검사 불가 (pip install sympy). 종료 3")
        sys.exit(3)
    tot = fails = 0
    for p in files:
        n, f = check_file(p)
        tot += n; fails += f
    ok = max(tot - fails, 0)
    print(f"\n=== TTAK PGT self-consistency: {ok}/{tot} records OK ===")
    if fails or tot == 0:
        sys.exit(1)
    sys.exit(0)

if __name__ == "__main__":
    main()
