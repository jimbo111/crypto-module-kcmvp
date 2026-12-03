#!/usr/bin/env bash
# C ABI (`--features capi`) 가드 — 빌드 산출물(공유객체) 수준.
#
# 검사 항목
#   (a) 기본 feature release 빌드: cdylib/rlib 에 `cm_` 심볼 0, `src/capi.rs` 는 feature 뒤에만
#       연결되고, `unsafe` **코드 토큰** 은 기존 세 파일(aes.rs / integrity.rs / entropy.rs)
#       과 src/capi.rs 밖에 없다 (주석·문자열 속 낱말은 세지 않는다).
#   (b) `--features capi` cdylib: 동적 export = 헤더(`include/crypto_module.h`)의 선언과
#       **정확히** 일치 (양방향), `cm_` 가 아닌 export 0, 전부 함수(T).
#       그리고 헤더의 상수 값·원형 시그니처가 구현과 같다 (src/capi.rs 단위 시험
#       `capi::tests::header_*` 를 실행 — 이름만이 아니라 매개변수 순서·const·정수 폭까지).
#   (c) 바이너리 이미지 무결성(KCMVP §10.6)을 **실제 공유객체**로 끝까지 실행:
#       C 스모크 프로그램(tests/capi_smoke/smoke.c)을 납품 이름의 .so 사본에 링크해서
#         c1 sidecar 없음            → INTEGRITY_SIDECAR_REQUIRED
#         c2 `integrity_stamp` 후    → power_on 성공 + 서비스 가족별 왕복
#         c3 .so 1 byte 변조(.comment)→ INTEGRITY_BINARY_FAILURE
#         c4 .so 코드 1 byte 변조     → INTEGRITY_BINARY_FAILURE (실행되지 않는 export 본문)
#         c5 sidecar 1 bit 변조 / 31 byte → INTEGRITY_BINARY_FAILURE
#         c6 상대경로 로드 (LD_LIBRARY_PATH=.) → INTEGRITY_MODULE_PATH_RELATIVE
#         c7 **이름을 바꾼** 사본 (libcmx.so): sidecar 없음 → INTEGRITY_SIDECAR_REQUIRED
#            (1 byte 변조해도 같다), 새 이름으로 스탬프 → OK, 스탬프 뒤 변조 →
#            INTEGRITY_BINARY_FAILURE, 상대경로 로드 → INTEGRITY_MODULE_PATH_RELATIVE.
#            capi 빌드의 sidecar 필수 여부는 파일 이름이 아니라 "주 실행파일인가" 로 정한다.
#         c8 심볼릭 링크 설치: 실제 파일만 스탬프 → INTEGRITY_SIDECAR_REQUIRED,
#            링크 경로 옆에 sidecar → OK (sidecar 는 로더가 쓴 경로 옆에서 찾는다).
#       어느 경우든 엔진은 ErrorCritical 로 잠기고 서비스를 거부해야 한다 (스모크가 확인).
#
# 이 스크립트가 **검사하지 않는 것**:
#   - Linux/ELF 이외 (dylib/dll), 정적 링크 호스트의 sidecar 흐름 (cargo test 가 다룸)
#   - 자기 위치 조회 실패 (dladdr 가 실패한 경우) 와 비-Unix 빌드 — 이미지 측정 없이 소스
#     검사만 하는 남은 fail-open 경로 (integrity.rs 에 문서화)
#   - C ABI 의 기능 시험 전체 (tests/capi.rs), capi.rs 의 기계어 (잔류물 가드 대상 아님)
#
# 사용: ./scripts/check_capi.sh        (CARGO_TARGET_DIR 을 따른다)
# capi 빌드는 `$CARGO_TARGET_DIR/capi-check` 에 따로 둔다 — 다른 가드가 보는
# `release/` 산출물(기본 feature)을 capi 빌드로 덮어쓰지 않기 위해서다.
# 종료코드 0 = 통과, 1 = 위반 또는 검사 불가 (도구 없음 포함).

set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
ROOT="$(pwd)"

TARGET_BASE="${CARGO_TARGET_DIR:-$ROOT/target}"
CAPI_TARGET="$TARGET_BASE/capi-check"
WORK="$CAPI_TARGET/work"
HEADER="include/crypto_module.h"
# `unsafe` 코드가 허용되는 파일 (기존 셋 + C ABI).
UNSAFE_ALLOW_FILES='src/core/aes.rs src/core/integrity.rs src/rng/entropy.rs src/capi.rs'

# 호출자의 LD_LIBRARY_PATH 는 RUNPATH 보다 먼저 검색된다 — 남겨 두면 (c) 가 사본이 아닌 다른 .so 를 로드할 수 있다.
unset LD_LIBRARY_PATH

FAILS=0
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
ok() { echo "  ok: $*"; }

case "$(uname -s)" in
  Linux) ;;
  *) echo "FAIL: Linux/ELF 전용 가드 ($(uname -s) 는 검증할 수 없다)"; exit 1 ;;
esac
for tool in cargo cc nm readelf od dd python3; do
  command -v "$tool" >/dev/null 2>&1 || { echo "FAIL: '$tool' 없음 — 검사 불가"; exit 1; }
done

mkdir -p "$CAPI_TARGET" || { echo "FAIL: $CAPI_TARGET 생성 실패"; exit 1; }

# ---------------------------------------------------------------------------
echo "== (a) 기본 빌드에는 C ABI 가 없다"
if ! cargo build --release --locked >/dev/null 2>"$TARGET_BASE/.check_capi_default.log"; then
  cat "$TARGET_BASE/.check_capi_default.log"; echo "FAIL: 기본 release 빌드 실패"; exit 1
fi
DEFAULT_SO="$TARGET_BASE/release/libcrypto_module.so"
DEFAULT_RLIB="$TARGET_BASE/release/libcrypto_module.rlib"
[ -f "$DEFAULT_SO" ] && [ -f "$DEFAULT_RLIB" ] || { echo "FAIL: 기본 빌드 산출물 없음 ($DEFAULT_SO)"; exit 1; }

n=$(nm -D --defined-only "$DEFAULT_SO" | grep -c ' cm_')
[ "$n" -eq 0 ] && ok "기본 cdylib: cm_ export 0" || fail "기본 cdylib 이 cm_ 심볼 $n 개를 export"
n=$(nm -g --defined-only "$DEFAULT_RLIB" 2>/dev/null | grep -c ' cm_')
[ "$n" -eq 0 ] && ok "기본 rlib: cm_ 심볼 0" || fail "기본 rlib 에 cm_ 심볼 $n 개"

# capi.rs 는 feature 뒤에서만 연결된다.
if grep -B1 -E '^mod capi;' src/lib.rs | grep -q '#\[cfg(feature = "capi")\]' \
   && [ "$(grep -cE '^\s*(pub\s+)?mod capi\s*;' src/lib.rs)" -eq 1 ]; then
  ok "src/lib.rs: \`mod capi\` 는 #[cfg(feature = \"capi\")] 뒤 한 곳"
else
  fail "src/lib.rs 의 \`mod capi;\` 가 #[cfg(feature = \"capi\")] 바로 아래 한 줄이 아니다"
fi
grep -qE '^capi = \[\]$' Cargo.toml || fail "Cargo.toml: \`capi = []\` (의존성 없는 feature) 가 아니다"
grep -qE '^default\s*=' Cargo.toml && fail "Cargo.toml 에 default feature 가 생겼다 — capi 가 기본으로 켜지지 않는지 확인"

# unsafe: **코드 토큰** 만 센다 — 주석(줄/블록, 중첩)·문자열(일반/raw/byte)·문자 리터럴 속의
# 낱말은 무시한다. 허용 파일 밖에 `unsafe` 토큰(블록·fn·impl·trait·extern)이 하나라도 있으면 FAIL.
code_unsafe=$(python3 - "$UNSAFE_ALLOW_FILES" <<'PYEOF'
import os, re, sys

allow = set(sys.argv[1].split())
CHAR = re.compile(r"'(\\x[0-9a-fA-F]{2}|\\u\{[0-9a-fA-F_]+\}|\\.|[^\\'\n])'")
RAW = re.compile(r'b?r(#*)"')
WORD = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')

def unsafe_lines(src):
    """주석·문자열·문자 리터럴을 건너뛰며 `unsafe` 토큰이 있는 줄 번호를 모은다."""
    out, i, n, line = [], 0, len(src), 1
    while i < n:
        c = src[i]
        if c == '\n':
            line += 1; i += 1
        elif src.startswith('//', i):
            j = src.find('\n', i); i = n if j < 0 else j
        elif src.startswith('/*', i):
            depth, i = 1, i + 2
            while i < n and depth:
                if src.startswith('/*', i): depth += 1; i += 2
                elif src.startswith('*/', i): depth -= 1; i += 2
                else:
                    if src[i] == '\n': line += 1
                    i += 1
        elif c == '"' or src.startswith('b"', i):
            i += 1 if c == '"' else 2
            while i < n and src[i] != '"':
                if src[i] == '\\': i += 1
                if i < n and src[i] == '\n': line += 1
                i += 1
            i += 1
        elif (m := RAW.match(src, i)):
            end = '"' + m.group(1)
            j = src.find(end, m.end())
            j = n if j < 0 else j + len(end)
            line += src.count('\n', i, j); i = j
        elif c == "'" or src.startswith("b'", i):
            k = i + (1 if c == 'b' else 0)
            m = CHAR.match(src, k)
            i = m.end() if m else k + 1          # 리터럴이 아니면 lifetime 의 따옴표
        elif (m := WORD.match(src, i)):
            if m.group(0) == 'unsafe': out.append(line)
            i = m.end()
        else:
            i += 1
    return out

# 자기 점검: 어휘 분석기가 주석·문자열을 건너뛰고 실제 토큰은 잡는가.
probe = 'a /* unsafe /* x */ unsafe */ "unsafe \\" unsafe" r#"unsafe"# // unsafe\n\'u\' \'a b"unsafe" unsafe_fn unsafe { }\n'
assert unsafe_lines(probe) == [2], unsafe_lines(probe)

files = ['build.rs'] + sorted(
    os.path.join(d, f) for d, _, fs in os.walk('src') for f in fs if f.endswith('.rs'))
for path in files:
    lines = unsafe_lines(open(path, encoding='utf-8').read())
    if path not in allow:
        for ln in lines:
            print(f'{path}:{ln}')
    elif path != 'src/capi.rs' and not lines:
        print(f'{path}: (허용 파일인데 unsafe 토큰 0 — 어휘 분석 실패 의심)')
PYEOF
) || { echo "FAIL: unsafe 토큰 검사(python3) 실행 실패"; exit 1; }
if [ -z "$code_unsafe" ]; then
  ok "unsafe 코드 토큰: 허용 파일(aes/integrity/entropy + capi) 밖 0 (주석·문자열 속 언급은 세지 않는다)"
else
  fail "허용 파일 밖의 unsafe 코드 토큰 (또는 검사 이상):"; echo "$code_unsafe"
fi

# ---------------------------------------------------------------------------
echo "== (b) capi cdylib 의 export = 헤더 선언"
if ! CARGO_TARGET_DIR="$CAPI_TARGET" cargo build --release --locked --features capi >/dev/null 2>"$CAPI_TARGET.log"; then
  cat "$CAPI_TARGET.log"; echo "FAIL: --features capi release 빌드 실패"; exit 1
fi
CAPI_SO="$CAPI_TARGET/release/libcrypto_module.so"
[ -f "$CAPI_SO" ] || { echo "FAIL: $CAPI_SO 없음"; exit 1; }

exported=$(nm -D --defined-only "$CAPI_SO" | awk '{print $3}' | sort -u)
non_function=$(nm -D --defined-only "$CAPI_SO" | awk '$2 != "T"')
foreign=$(echo "$exported" | grep -v '^cm_' || true)
# 전처리기로 주석을 지운 뒤 `cm_xxx(` 꼴의 선언 이름을 뽑는다.
declared=$(cc -E -P -x c "$HEADER" 2>/dev/null | grep -oE '\bcm_[a-z0-9_]+[[:space:]]*\(' | tr -d ' (\t' | sort -u)
[ -n "$declared" ] || fail "헤더에서 선언을 하나도 찾지 못했다 (cc -E 실패?)"
[ -z "$non_function" ] || { fail "함수(T)가 아닌 동적 export:"; echo "$non_function"; }
[ -z "$foreign" ] || { fail "cm_ 가 아닌 동적 export:"; echo "$foreign"; }
only_so=$(comm -23 <(echo "$exported") <(echo "$declared"))
only_h=$(comm -13 <(echo "$exported") <(echo "$declared"))
[ -z "$only_so" ] || { fail "export 됐지만 헤더에 없는 심볼:"; echo "$only_so"; }
[ -z "$only_h" ] || { fail "헤더에 선언됐지만 export 되지 않은 심볼:"; echo "$only_h"; }
count=$(echo "$exported" | grep -c '^cm_')
[ -z "$only_so$only_h$foreign$non_function" ] && [ "$count" -gt 0 ] && ok "export $count 개 = 헤더 선언 $(echo "$declared" | wc -l) 개"
# 헤더의 CM_ABI_VERSION 과 capi.rs 의 상수가 같은가.
hv=$(grep -oE '#define CM_ABI_VERSION [0-9]+' "$HEADER" | awk '{print $3}')
rv=$(grep -oE '^const CM_ABI_VERSION: u32 = [0-9]+' src/capi.rs | awk '{print $NF}')
[ -n "$hv" ] && [ "$hv" = "$rv" ] && ok "CM_ABI_VERSION $hv (헤더 = capi.rs)" || fail "CM_ABI_VERSION 불일치: 헤더 '$hv' / capi.rs '$rv'"

# (b2) 이름뿐 아니라 내용: 헤더의 모든 `#define` 값과 모든 원형(매개변수 수·순서·const·정수 폭)을
# 컴파일러가 본 실제 시그니처와 대조한다 — src/capi.rs 의 단위 시험 두 개 (변이 시험 포함).
if out=$(CARGO_TARGET_DIR="$CAPI_TARGET" cargo test --lib --locked --features capi capi::tests::header_ 2>&1) \
   && echo "$out" | grep -q 'test result: ok. 2 passed'; then
  ok "헤더 상수·원형 = 구현 (capi::tests::header_* 2 개 통과)"
else
  fail "헤더 ↔ 구현 대조 시험 실패:"; echo "$out" | grep -vE '^(warning|\s|$)' | tail -n 30
fi

# ---------------------------------------------------------------------------
echo "== (c) 바이너리 이미지 무결성 — 실제 공유객체로"
rm -rf "$WORK" && mkdir -p "$WORK" || { echo "FAIL: 작업 디렉터리 생성 실패"; exit 1; }
PRISTINE="$WORK/pristine.so"
SO="$WORK/libcrypto_module.so"          # 납품 이름 그대로 (이름 기반 판정)
cp "$CAPI_SO" "$PRISTINE" && cp "$PRISTINE" "$SO" || { echo "FAIL: .so 복사 실패"; exit 1; }

# 스탬프 도구는 kcavp 빌드 — lib 를 다시 빌드해 capi .so 를 덮으므로 사본을 뜬 **뒤에** 빌드한다.
if ! CARGO_TARGET_DIR="$CAPI_TARGET" cargo build --release --locked --features kcavp --bin integrity_stamp >/dev/null 2>"$CAPI_TARGET.log"; then
  cat "$CAPI_TARGET.log"; echo "FAIL: integrity_stamp 빌드 실패"; exit 1
fi
STAMP="$CAPI_TARGET/release/integrity_stamp"

CFLAGS="-std=c99 -Wall -Wextra -Werror -pedantic -O1 -I include"
cc $CFLAGS tests/capi_smoke/smoke.c -o "$WORK/smoke" -L "$WORK" -lcrypto_module "-Wl,-rpath,$WORK" \
  || { echo "FAIL: C 스모크 컴파일 실패 (헤더가 C99 로 깨끗하게 컴파일되지 않는다)"; exit 1; }
cc $CFLAGS tests/capi_smoke/smoke.c -o "$WORK/smoke_norpath" -L "$WORK" -lcrypto_module \
  || { echo "FAIL: C 스모크(rpath 없음) 컴파일 실패"; exit 1; }

# expect <설명> <기대값> [실행파일] — 스모크가 기대(OK 또는 power_on 오류 코드)를 확인하고 0 을 낸다.
expect() {
  local what="$1" want="$2" bin="${3:-$WORK/smoke}" out
  if out=$("$bin" "$want" 2>&1); then
    ok "$what → $want"
  else
    fail "$what: 기대 '$want' 와 다르다"; echo "$out" | sed 's/^/      /'
  fi
}
restore() { cp "$PRISTINE" "$SO" && "$STAMP" "$SO" >/dev/null || { echo "FAIL: 복원/스탬프 실패"; exit 1; }; }
# flip <파일> <오프셋> — 그 byte 의 최하위 bit 를 뒤집는다.
flip() {
  local byte
  byte=$(od -An -tu1 -j "$2" -N 1 "$1" | tr -d ' ')
  printf "$(printf '\\%03o' $((byte ^ 1)))" | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
}
# section_field <섹션> <addr|off|size> — readelf 의 16진 값.
section_field() {
  readelf -SW "$SO" | awk -v s="$1" -v f="$2" '{ for (i = 1; i <= NF; i++) if ($i == s) {
      if (f == "addr") print $(i+2); if (f == "off") print $(i+3); if (f == "size") print $(i+4); exit } }'
}

rm -f "$SO.hmac"
expect "c1 sidecar 없는 모듈 공유객체" INTEGRITY_SIDECAR_REQUIRED

restore
[ "$(wc -c < "$SO.hmac")" -eq 32 ] || fail "sidecar 가 32 byte 가 아니다"
expect "c2 스탬프된 공유객체: power_on + 서비스 왕복" OK

# c3: 로더가 읽지 않는 .comment 의 1 byte (없으면 파일 마지막 byte = 섹션 헤더 표).
off=$(section_field .comment off)
if [ -n "$off" ]; then off=$((16#$off)); else off=$(( $(wc -c < "$SO") - 1 )); fi
flip "$SO" "$off"
cmp -s "$SO" "$PRISTINE" && fail "c3: 변조가 적용되지 않았다"
expect "c3 .so 1 byte 변조 (오프셋 $off, 비실행 영역)" INTEGRITY_BINARY_FAILURE

# c4: 실제 코드 패치 — power_on 실패 경로에서 실행되지 않는 export 함수 본문 한가운데.
restore
sym_addr=$(nm -D --defined-only "$SO" | awk '$3 == "cm_hybrid_kex_initiator_encapsulate" {print $1}')
text_addr=$(section_field .text addr); text_off=$(section_field .text off)
if [ -n "$sym_addr" ] && [ -n "$text_addr" ] && [ -n "$text_off" ]; then
  off=$(( 16#$sym_addr - 16#$text_addr + 16#$text_off + 24 ))
  flip "$SO" "$off"
  expect "c4 .text 1 byte 패치 (cm_hybrid_kex_initiator_encapsulate+24, 오프셋 $off)" INTEGRITY_BINARY_FAILURE
else
  fail "c4: .text / 심볼 주소를 찾지 못했다 — 코드 패치 시험 불가"
fi

# c5: sidecar 변조.
restore
flip "$SO.hmac" 0
expect "c5 sidecar 1 bit 변조" INTEGRITY_BINARY_FAILURE
restore
head -c 31 "$SO.hmac" > "$SO.hmac.tmp" && mv "$SO.hmac.tmp" "$SO.hmac"
expect "c5 sidecar 31 byte" INTEGRITY_BINARY_FAILURE

# c6: 상대경로로 로드된 모듈 — 유효한 sidecar 가 있어도 측정하지 않고 거부.
restore
if out=$(cd "$WORK" && LD_LIBRARY_PATH=. ./smoke_norpath INTEGRITY_MODULE_PATH_RELATIVE 2>&1); then
  ok "c6 상대경로 로드 (LD_LIBRARY_PATH=.) → INTEGRITY_MODULE_PATH_RELATIVE"
else
  fail "c6 상대경로 로드: 기대 'INTEGRITY_MODULE_PATH_RELATIVE' 와 다르다"; echo "$out" | sed 's/^/      /'
fi
# 같은 실행파일을 절대경로 LD_LIBRARY_PATH 로 돌리면 통과해야 한다 (거부 사유가 상대경로뿐임을 확인).
if out=$(cd "$WORK" && LD_LIBRARY_PATH="$WORK" ./smoke_norpath OK 2>&1); then
  ok "c6 절대경로 LD_LIBRARY_PATH → OK"
else
  fail "c6 절대경로 LD_LIBRARY_PATH: power_on 실패"; echo "$out" | sed 's/^/      /'
fi

# c7: 이름을 바꾼 납품 이미지. 예전의 이름 기반 규칙에서는 sidecar 없이 (변조돼도) 통과했다.
REN="$WORK/renamed"; mkdir -p "$REN" || { echo "FAIL: $REN 생성 실패"; exit 1; }
CMX="$REN/libcmx.so"
cp "$PRISTINE" "$CMX" || { echo "FAIL: 이름 바꾼 사본 생성 실패"; exit 1; }
cc $CFLAGS tests/capi_smoke/smoke.c -o "$REN/smoke" -L "$REN" -lcmx "-Wl,-rpath,$REN" \
  && cc $CFLAGS tests/capi_smoke/smoke.c -o "$REN/smoke_norpath" -L "$REN" -lcmx \
  || { echo "FAIL: 이름 바꾼 사본용 C 스모크 컴파일 실패"; exit 1; }
expect "c7 이름을 바꾼 사본 (libcmx.so), sidecar 없음" INTEGRITY_SIDECAR_REQUIRED "$REN/smoke"
off=$(section_field .comment off)
if [ -n "$off" ]; then off=$((16#$off)); else off=$(( $(wc -c < "$CMX") - 1 )); fi
flip "$CMX" "$off"
cmp -s "$CMX" "$PRISTINE" && fail "c7: 변조가 적용되지 않았다"
expect "c7 이름을 바꾼 사본, sidecar 없음 + 1 byte 변조" INTEGRITY_SIDECAR_REQUIRED "$REN/smoke"
cp "$PRISTINE" "$CMX" && "$STAMP" "$CMX" >/dev/null || { echo "FAIL: 이름 바꾼 사본 스탬프 실패"; exit 1; }
expect "c7 이름을 바꾼 사본, 새 이름으로 스탬프 (libcmx.so.hmac)" OK "$REN/smoke"
if out=$(cd "$REN" && LD_LIBRARY_PATH=. ./smoke_norpath INTEGRITY_MODULE_PATH_RELATIVE 2>&1); then
  ok "c7 이름을 바꾼 사본, 상대경로 로드 (유효한 sidecar 있음) → INTEGRITY_MODULE_PATH_RELATIVE"
else
  fail "c7 이름을 바꾼 사본의 상대경로 로드: 기대 'INTEGRITY_MODULE_PATH_RELATIVE' 와 다르다"; echo "$out" | sed 's/^/      /'
fi
flip "$CMX" "$off"
expect "c7 이름을 바꾼 사본, 스탬프 뒤 1 byte 변조" INTEGRITY_BINARY_FAILURE "$REN/smoke"

# c8: 심볼릭 링크 설치 — sidecar 는 로더가 쓴 경로 (링크) 옆에서 찾는다.
SYM="$WORK/symlinked"; mkdir -p "$SYM" || { echo "FAIL: $SYM 생성 실패"; exit 1; }
cp "$PRISTINE" "$SYM/libcrypto_module.so.1.0.0" && "$STAMP" "$SYM/libcrypto_module.so.1.0.0" >/dev/null \
  && ln -s libcrypto_module.so.1.0.0 "$SYM/libcrypto_module.so" \
  && cc $CFLAGS tests/capi_smoke/smoke.c -o "$SYM/smoke" -L "$SYM" -lcrypto_module "-Wl,-rpath,$SYM" \
  || { echo "FAIL: 심볼릭 링크 설치 준비 실패"; exit 1; }
expect "c8 심볼릭 링크 설치, 실제 파일만 스탬프" INTEGRITY_SIDECAR_REQUIRED "$SYM/smoke"
cp "$SYM/libcrypto_module.so.1.0.0.hmac" "$SYM/libcrypto_module.so.hmac"
expect "c8 심볼릭 링크 설치, 링크 경로 옆에 sidecar" OK "$SYM/smoke"

# ---------------------------------------------------------------------------
if [ "$FAILS" -ne 0 ]; then
  echo "check_capi: FAIL ($FAILS 건)"
  exit 1
fi
echo "check_capi: OK"
