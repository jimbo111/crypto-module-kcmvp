#!/usr/bin/env python3
"""FFDH cross-check vs Python 내장 `pow()` + sympy/pycryptodome 소수 판정.

우리 dh_runner 가 생성한 .rsp 를 독립 계산과 비교한다. 실제로 쓰는 oracle 은 아래뿐이다
(예전 설명에 있던 Python `cryptography` / OpenSSL `bn_mod_exp` 는 사용하지 않는다):

  - KAT: record 별 (P, Q, G, rB, KTA1) →
        expected_KTB1 = pow(G, rB, P),  expected_KAB = pow(KTA1, rB, P)
    우리 KTB1/KAB 와 정수 비교 + q | (p-1), G^q ≡ 1 확인. 외부 라이브러리 불필요.
  - PVT: IsPrime(P)/IsPrime(Q)/IsValid(G) 를 sympy.isprime (없으면 pycryptodome) 과 비교.
  - PGT: 생성된 P, Q 의 소수성, q | (p-1), G 의 위수 = q 확인 (같은 소수 판정 oracle).

사용법:
    python3 scripts/dh_cross_check.py <our_rsp_dir>      # 하위 디렉터리 재귀 탐색

종료 코드:
    0 = 1개 이상의 record 를 검사했고 모두 일치
    1 = 불일치가 있거나, 검사한 파일/record 가 0 건 (검사 0 건은 통과가 아님)
    2 = 인자 오류
    3 = PVT/PGT 파일이 있는데 소수 판정 oracle(sympy/pycryptodome)이 없음 — 검사 불가
"""

import sys
import re
from pathlib import Path


def load_isprime():
    """소수 판정 oracle. sympy 우선, 없으면 pycryptodome, 둘 다 없으면 None."""
    try:
        from sympy import isprime
        return isprime
    except ImportError:
        pass
    try:
        from Crypto.Util.number import isPrime
        return isPrime
    except ImportError:
        return None


def hex_to_int(s: str) -> int:
    return int(s.strip(), 16)


def int_to_hex_padded(n: int, byte_len: int) -> str:
    return f"{n:0{byte_len * 2}X}"


def parse_kat_rsp(text: str):
    """우리 .rsp KAT 파일 파싱 → list of (P, Q, G, rB, KTA1, KTB1, KAB) 6-tuples."""
    records = []
    cur = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^([A-Za-z0-9_]+)\s*=\s*(.+)$", line)
        if not m:
            continue
        k, v = m.group(1), m.group(2).strip()
        if k in ("PLen", "QLen"):
            continue
        cur[k] = v
        if k == "KAB":
            records.append(cur)
            cur = {}
    return records


def cross_check_kat(rsp_path: Path) -> tuple[int, int]:
    """Return (records_checked, records_failed)."""
    text = rsp_path.read_text()
    records = parse_kat_rsp(text)
    failed = 0
    for i, r in enumerate(records):
        p = hex_to_int(r["P"])
        q = hex_to_int(r["Q"])
        g = hex_to_int(r["G"])
        rb = hex_to_int(r["rB"])
        kta1 = hex_to_int(r["KTA1"])
        ktb1_ours = hex_to_int(r["KTB1"])
        kab_ours = hex_to_int(r["KAB"])

        # Independent computation via Python's pow (3-arg form = modular exponentiation)
        ktb1_py = pow(g, rb, p)
        kab_py = pow(kta1, rb, p)

        if ktb1_py != ktb1_ours:
            print(f"  ❌ {rsp_path.name} record #{i}: KTB1 mismatch")
            print(f"     ours: {hex(ktb1_ours)[:80]}…")
            print(f"     py:   {hex(ktb1_py)[:80]}…")
            failed += 1
            continue
        if kab_py != kab_ours:
            print(f"  ❌ {rsp_path.name} record #{i}: KAB mismatch")
            print(f"     ours: {hex(kab_ours)[:80]}…")
            print(f"     py:   {hex(kab_py)[:80]}…")
            failed += 1
            continue

        # 추가: q | (p-1) sanity
        if (p - 1) % q != 0:
            print(f"  ⚠️  {rsp_path.name} record #{i}: q does not divide p-1")
            failed += 1
            continue

        # 추가: G^q ≡ 1 mod P (subgroup membership)
        if pow(g, q, p) != 1:
            print(f"  ⚠️  {rsp_path.name} record #{i}: g not in subgroup of order q")
            failed += 1
            continue

    return len(records), failed


def parse_pvt_rsp(text: str):
    records = []
    cur = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^([A-Za-z0-9_()]+)\s*=\s*(.+)$", line)
        if not m:
            continue
        k, v = m.group(1), m.group(2).strip()
        if k in ("|P|", "|Q|"):
            continue
        cur[k] = v
        if k == "IsValid(G)":
            records.append(cur)
            cur = {}
    return records


def cross_check_pvt(rsp_path: Path, isprime) -> tuple[int, int]:
    """Return (records_checked, records_failed). `isprime` = load_isprime() 결과 (None 불가)."""
    text = rsp_path.read_text()
    records = parse_pvt_rsp(text)
    failed = 0
    for i, r in enumerate(records):
        p = hex_to_int(r["P"])
        q = hex_to_int(r["Q"])
        g = hex_to_int(r["G"])
        ours_p_prime = r["IsPrime(P)"] == "PRIME"
        ours_q_prime = r["IsPrime(Q)"] == "PRIME"
        ours_g_valid = r["IsValid(G)"] == "SUCCESS"

        py_p_prime = isprime(p)
        py_q_prime = isprime(q)
        py_g_valid = (
            2 <= g <= p - 2 and pow(g, q, p) == 1
        )

        if ours_p_prime != py_p_prime:
            print(f"  ❌ {rsp_path.name} record #{i}: P prime mismatch (ours={ours_p_prime}, py={py_p_prime})")
            failed += 1
        if ours_q_prime != py_q_prime:
            print(f"  ❌ {rsp_path.name} record #{i}: Q prime mismatch (ours={ours_q_prime}, py={py_q_prime})")
            failed += 1
        if ours_g_valid != py_g_valid:
            print(f"  ❌ {rsp_path.name} record #{i}: G valid mismatch (ours={ours_g_valid}, py={py_g_valid})")
            failed += 1

    return len(records), failed


def parse_pgt_rsp(text: str):
    """PGT records: blank-line separated, fields Seed/J/Count/h/P/Q/G."""
    records = []
    cur = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            if cur:
                records.append(cur)
                cur = {}
            continue
        m = re.match(r"^([A-Za-z0-9_]+)\s*=\s*(.+)$", line)
        if not m:
            continue
        k, v = m.group(1), m.group(2).strip()
        if k in ("|P|", "|Q|"):
            continue
        cur[k] = v
        if k == "G":
            records.append(cur)
            cur = {}
    if cur:
        records.append(cur)
    return records


def cross_check_pgt(rsp_path: Path, isprime) -> tuple[int, int]:
    """Verify each generated (P, Q, G) is internally consistent.
    Note: We can't byte-exact check Seed/Count because PGT generates fresh randomness.
    But we CAN verify P prime, Q prime, q | p-1, and G is generator of order q."""
    text = rsp_path.read_text()
    records = parse_pgt_rsp(text)
    failed = 0
    for i, r in enumerate(records):
        if not all(k in r for k in ("P", "Q", "G", "Seed", "Count")):
            print(f"  ⚠️  {rsp_path.name} record #{i}: incomplete fields")
            failed += 1
            continue
        p = hex_to_int(r["P"])
        q = hex_to_int(r["Q"])
        g = hex_to_int(r["G"])
        if not isprime(p):
            print(f"  ❌ {rsp_path.name} record #{i}: P generated NOT prime")
            failed += 1
            continue
        if not isprime(q):
            print(f"  ❌ {rsp_path.name} record #{i}: Q generated NOT prime")
            failed += 1
            continue
        if (p - 1) % q != 0:
            print(f"  ❌ {rsp_path.name} record #{i}: q ∤ (p-1)")
            failed += 1
            continue
        if not (2 <= g <= p - 2 and pow(g, q, p) == 1):
            print(f"  ❌ {rsp_path.name} record #{i}: G NOT in subgroup of order q")
            failed += 1
            continue
        # G ≠ 1
        if g == 1:
            print(f"  ❌ {rsp_path.name} record #{i}: G == 1 (degenerate)")
            failed += 1

    return len(records), failed


def main():
    if len(sys.argv) < 2:
        print(f"사용법: {sys.argv[0]} <our_rsp_dir>")
        sys.exit(2)
    rsp_dir = Path(sys.argv[1])
    if not rsp_dir.is_dir():
        print(f"디렉터리 아님: {rsp_dir}")
        sys.exit(2)

    total_records = 0
    total_failed = 0
    files_processed = 0
    files_unchecked = 0   # 소수 판정 oracle 이 없어 검사하지 못한 PVT/PGT 파일
    files_empty = 0       # record 가 하나도 파싱되지 않은 파일

    isprime = load_isprime()

    for rsp_path in sorted(rsp_dir.rglob("DH_*.rsp")):
        name = rsp_path.name
        if "_KAT.rsp" in name:
            kind, check = "KAT", cross_check_kat
        elif "_PVT.rsp" in name:
            kind, check = "PVT", cross_check_pvt
        elif "_PGT.rsp" in name:
            kind, check = "PGT", cross_check_pgt
        else:
            continue
        if kind == "KAT":
            n, f = check(rsp_path)          # pow() 만 사용 — oracle 불필요
        elif isprime is None:
            print(f"{kind}  {name}: ⚠️  sympy/pycryptodome 둘 다 없음 — 검사 불가")
            files_unchecked += 1
            continue
        else:
            n, f = check(rsp_path, isprime)
        print(f"{kind}  {name}: {n} records, {f} failed")
        if n == 0:
            print(f"  ❌ {name}: 파싱된 record 0 개")
            files_empty += 1
        total_records += n
        total_failed += f
        files_processed += 1

    print()
    print(f"=== Summary ===")
    print(f"Files: {files_processed}, Records: {total_records}, Failed: {total_failed}")
    if total_failed > 0 or files_empty > 0:
        sys.exit(1)
    if files_unchecked > 0:
        print(f"소수 판정 oracle 없음 — PVT/PGT {files_unchecked} 파일 미검사 "
              f"(pip install sympy). 종료 3")
        sys.exit(3)
    if files_processed == 0 or total_records == 0:
        print("검사한 DH_*.rsp record 가 0 건 — 통과가 아님 (경로 확인). 종료 1")
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
