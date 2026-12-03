#!/bin/bash
# OpenSSL CLI cross-check for FFDH PGT outputs (DSA-style FFC parameters).
#
# 우리 PGT 가 생성한 (P, Q, G) 를 DSA-Parameters DER 로 직렬화해 OpenSSL
# `dsaparam -noout -text` 가 받아들이는지 확인한다.
# (KCAVP DH 는 DSA-style FFC — small Q. OpenSSL dhparam 은 safe-prime 만 지원.)
#
# ⚠️ 이 검사가 증명하는 것: (P, Q, G) 가 **well-formed** DSA-style 파라미터로서
#    OpenSSL 파서를 통과한다는 것뿐이다. P/Q 의 소수성이나 G 의 위수(= Q)는
#    검사하지 **않는다** — 그것은 `dh_cross_check.py` (sympy) 와
#    `dh_pgt_ttak_check.py` (TTAK p = 2Jq+1, g = h^(2J)) 가 담당한다.
#
# 사용법: ./scripts/dh_openssl_cross_check.sh <rsp_dir>
#   <rsp_dir> 아래를 재귀 탐색한다 (예: target/kcavp_output 또는 그 하위
#   <vendor>_kex_I_0 어느 쪽을 줘도 됨).
#
# 종료 코드:
#   0 = PGT 파일 1개 이상, 모든 파일의 모든 record 가 통과
#   1 = 실패한 파일이 있거나, PGT 파일/record 가 하나도 없음 (검사 0 건은 실패)
#   2 = 인자 오류
#   3 = openssl 또는 python3 없음 (검사 불가 — "통과" 가 아님)

set -uo pipefail

if [ $# -ne 1 ]; then
    echo "사용법: $0 <rsp_dir>"
    exit 2
fi

RSP_DIR="$1"

if [ ! -d "$RSP_DIR" ]; then
    echo "디렉터리 아님: $RSP_DIR"
    exit 2
fi

for tool in openssl python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "$tool 없음 — 검사 불가 (종료 3)"
        exit 3
    fi
done

echo "OpenSSL: $(openssl version)"
echo ""

TOTAL_OK=0
TOTAL_FAIL=0

# 파일명에 괄호·공백이 있으므로 NUL 구분 + 정렬(결정적 순서).
# 프로세스 치환을 fd 3 으로 읽어 카운터가 서브셸에 갇히지 않게 하고,
# python 의 stdin(heredoc)과도 겹치지 않게 한다.
while IFS= read -r -d '' rsp <&3; do
    echo "=== ${rsp#"$RSP_DIR"/} ==="

    if python3 - "$rsp" <<'PYEOF'
import sys, re, subprocess, base64
from pathlib import Path

rsp = Path(sys.argv[1])
text = rsp.read_text(errors="replace")
records = []
cur = {}
for line in text.splitlines():
    line = line.strip()
    if not line: continue
    m = re.match(r"^([A-Za-z0-9_]+)\s*=\s*(.+)$", line)
    if not m: continue
    k, v = m.group(1), m.group(2).strip()
    cur[k] = v
    if k == "G":
        records.append(cur)
        cur = {}

def to_der_int(n):
    b = n.to_bytes((n.bit_length() + 7) // 8 or 1, 'big')
    if b[0] & 0x80: b = b'\x00' + b
    return tag_len(0x02, b)
def tag_len(tag, c): return bytes([tag]) + el(len(c)) + c
def el(n):
    if n < 128: return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(body)]) + body

ok = fail = 0
for i, r in enumerate(records):
    try:
        p = int(r["P"], 16); q = int(r["Q"], 16); g = int(r["G"], 16)
    except (KeyError, ValueError) as e:
        print(f"  ❌ record #{i}: P/Q/G 누락 또는 hex 아님 ({e})")
        fail += 1
        continue
    body = to_der_int(p) + to_der_int(q) + to_der_int(g)
    der = tag_len(0x30, body)
    b64 = base64.encodebytes(der).decode().strip()
    pem = f"-----BEGIN DSA PARAMETERS-----\n{b64}\n-----END DSA PARAMETERS-----\n"
    res = subprocess.run(
        ["openssl", "dsaparam", "-noout", "-text"],
        input=pem.encode(), capture_output=True
    )
    if res.returncode == 0 and b"DSA-Parameters:" in res.stdout:
        ok += 1
    else:
        msg = (res.stdout + res.stderr).decode(errors='replace')[:200]
        print(f"  ❌ record #{i}: {msg}")
        fail += 1

print(f"  OK={ok}, FAIL={fail}")
if ok == 0 and fail == 0:
    # record 가 하나도 파싱되지 않은 파일은 "통과" 가 아니다.
    print("  ❌ 파싱된 record 0 개")
    sys.exit(1)
sys.exit(0 if fail == 0 else 1)
PYEOF
    then
        TOTAL_OK=$((TOTAL_OK + 1))
    else
        TOTAL_FAIL=$((TOTAL_FAIL + 1))
    fi
done 3< <(find "$RSP_DIR" -type f -name 'DH_*PGT.rsp' -print0 | sort -z)

echo ""
echo "=== Summary (OpenSSL 파서 수용 여부만 — 소수성/위수 검사는 아님) ==="
echo "Files OK: $TOTAL_OK, Files FAIL: $TOTAL_FAIL"

if [ "$TOTAL_FAIL" -gt 0 ]; then
    exit 1
fi
if [ "$TOTAL_OK" -eq 0 ]; then
    echo "DH_*PGT.rsp 파일이 하나도 없음 — 검사 0 건은 실패로 처리 (경로 확인)"
    exit 1
fi
exit 0
