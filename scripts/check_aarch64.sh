#!/usr/bin/env bash
# AArch64 기계어 검사 — x86-64 가드 (ct_scalar_mul, key_schedule_residue, lea_hight_wipe, hmac_residue, kex_residue) 가 보는 속성을 **교차 컴파일한 aarch64 rlib** 에서 다시 본다.
#
# 배경: check_{ct_scalar_mul,key_schedule_residue,lea_hight_wipe,hmac_residue,kex_residue}.sh 는
# 전부 x86-64 AT&T disassembly 만 읽는다. 그런데 본 모듈은 ARMv8 AES 백엔드를 싣고
# (src/core/aes.rs, `is_aarch64_feature_detected!`) aarch64 빌드(macOS/Apple silicon,
# aarch64-linux)를 문서에 적는다. 상수시간·소거 속성의 상당수는 `core::hint::black_box`
# 배리어에 기대는데, 이 배리어는 best-effort 이고 아키텍처마다 결과가 다르다 —
# "x86-64 에서 통과" 는 aarch64 에 대해 아무것도 말해 주지 않는다.
#
# 하는 일
#   1. `cargo rustc --release --lib --target <aarch64> --crate-type rlib` 로 rlib 만 빌드한다
#      (cdylib 링크 단계가 없으므로 교차 링커가 필요 없다. Cargo.toml 은 건드리지 않는다).
#      기본 feature 와 `--features kcavp` 두 번 (HMAC `new`/`verify` 는 kcavp 빌드에만 독립 심볼).
#   2. `llvm-objdump -d -r -C` + 심볼 표를 scripts/check_aarch64.py 에 넘겨 속성마다 한 줄씩
#      `[OK]` / `FAIL:` 을 찍는다.
#        (1) 상수시간: scalar_mul_body·점 산술·mod-n/mod-p 산술·sign_inner·GHASH·PKCS#7 unpad·
#            sub_word_ct 의 조건 분기(`b.cond`/`cbz`/`cbnz`/`tbz`/`tbnz`)를 **공개 계수기에 대한
#            것과 그 밖의 것**으로 나눠 세고, 비공개 레지스터로 색인한 적재(표 조회)를 찾는다.
#            ARMv8 AES 라운드 함수가 aese/aesmc/aesd/aesimc 를 쓰고 표 주소가 없는지.
#        (2) 죽은 스택 소거: scrub_dead_stack 두 개의 길이, 진입점·래퍼의
#            `inner → scrub → 반환` 모양, 소거 길이 ≥ 경로 프레임 합 (AArch64 프레임으로 재계산).
#            (2c) 소거 길이 ≥ 래퍼 아래 **호출 사슬의 정적 깊이** — 모듈 rlib 과 의존 crate rlib 의
#            호출 그래프를 따라간다 (ELF 대상만. x86-64 가드에는 없는 검사).
#        (3) 키 스케줄 잔류물: ARIA/SEED/LEA/HIGHT `::new` 의 반환 슬롯 복사 뒤 소거
#            (외곽 Drop/drop_glue/zeroize 호출은 그 본문까지 따라가 0 저장을 확인), 호출부 재복사.
#        (4) HIGHT: PKCS#7 unpad 단일 분기, ECB/CBC-nopad 블록 슬롯 소거.
#        (5) HMAC/KBKDF/SHA-2: 키 설정 spill, 컨텍스트 by-value 이동, finalize_in_place 소거,
#            verify 의 분기 없는 비교.
#
# 이 스크립트가 **검사하지 않는 것** (OK 가 아래 항목의 부재를 뜻하지 않는다)
#   - **실제 aarch64 하드웨어에서의 실행**: 시험 스위트·KAT·타이밍 측정은 돌리지 않는다.
#     기계어의 모양만 본다. 스택 깊이(특히 KEX 경로)는 정적 프레임 합으로만 추정한다.
#   - macOS/Mach-O: 기본 대상은 aarch64-unknown-linux-gnu 뿐이다. `AARCH64_TARGETS` 에
#     aarch64-apple-darwin 을 더하면 그 rlib 도 같은 검사를 받지만 (2026-12 실측: 통과), 기본으로는
#     돌지 않으며 Apple 링커·`-C target-cpu`·LTO 뒤의 코드는 어느 쪽이든 보지 않는다.
#   - 레지스터(범용·NEON) 잔류값, 래퍼의 프레임 레코드(x29/x30) 자체.
#   - debug 빌드, cdylib 이미지(`libcrypto_module.so`/`.dylib`) — release rlib 오브젝트만 본다.
#   - `-C target-feature=+aes` / `target-cpu=native` 같은 다른 코드 생성 옵션으로 만든 빌드.
#   - ARMv8 AES 확장이 **없는** CPU 가 타는 소프트웨어 AES·ARIA·SEED 의 S-box 표 조회
#     (소스 수준 설계 — x86-64 도 같다. 본 스크립트의 대상이 아니다).
#   - kcavp 러너 바이너리, `crypto-module-pqc-pending` crate.
#   - 제어 흐름: "이후/이전" 은 주소 순서로 근사한다 (x86-64 가드와 같은 한계).
#
# 사용: ./scripts/check_aarch64.sh
#   AARCH64_TARGETS="aarch64-unknown-linux-gnu aarch64-apple-darwin" 로 대상 목록을 바꾼다.
#   AARCH64_DUMP_DIR=<디렉터리> 를 주면 disassembly·심볼 표를 지우지 않고 거기에 남긴다.
# 종료코드
#   0 = 전부 OK
#   1 = FAIL (회귀 감지, 심볼/앵커를 찾지 못함, 빌드 실패, 오래된 산출물)
#   2 = **교차 도구가 설치되지 않아 검사하지 못함** — 통과가 아니다.
#       (aarch64 rust-std, aarch64 를 아는 llvm-objdump, python3 중 하나가 없음)
# 툴체인(`rustc --version`)이 바뀌면 반드시 재실행. x86-64 가드를 대신하지 않는다 — 둘 다 돌릴 것.
#
# 가드 자체의 회귀 시험 (셸 테스트 하네스가 없어 수동 실행 — 2026-12, rustc 1.97.0, 버릴 사본에서
# `CARGO_TARGET_DIR=<다른 디렉터리>` 로 aarch64-unknown-linux-gnu 에 대해 확인한 결과):
#   - scalar_mul.rs ct_table_select 의 black_box 2 개 제거   → exit 1 ((1) scalar_mul_body: 계수기 밖
#     분기 31 개 + 16-항목 스캔 루프 소실 — aarch64 에서도 16-way dispatch 로 되돌아간다)
#   - scalar.rs sub_n_if_ge / reduce 의 black_box 제거       → exit 1 ((1) sc_add 1, sc_mul 2,
#     sc_from_bytes_be_reduce 1, sign_inner 7 개)
#   - p256/mod.rs SCRUB_WORDS 를 1024 로                     → exit 1 ((2) 프레임 합 8912 / 14896 > 8192)
#   - ecdh.rs key_agreement 의 scrub_dead_stack() 제거        → exit 1 ((2) 래퍼 모양)
#   - ml_kem.rs SCRUB_BYTES 를 0x8000 으로                    → exit 1 ((2c) 호출 사슬 40352 > 32768)
#   - 설치되지 않은 대상 (AARCH64_TARGETS=aarch64-unknown-none) → exit 2
#   - field.rs sub_p_if_ge (44 행) 의 black_box 제거          → **exit 0**. aarch64 에서는 배리어가 없어도
#     LLVM 이 그 마스크 감산을 csel 로 낸다 (x86-64 가드는 같은 변경에 FAIL). 즉 이 가드는 "지금의
#     기계어에 분기가 없다" 를 볼 뿐, 소스의 배리어가 남아 있는지는 보지 않는다 — x86-64 가드와 함께 쓸 것.

set -uo pipefail
cd "$(dirname "$0")/.."

TARGETS="${AARCH64_TARGETS:-aarch64-unknown-linux-gnu}"
HELPER="scripts/check_aarch64.py"

missing() { echo "검사 불가 (exit 2 — 통과 아님): $*"; exit 2; }

command -v cargo >/dev/null 2>&1 && command -v rustc >/dev/null 2>&1 || missing "cargo/rustc 가 없다."
command -v python3 >/dev/null 2>&1 || missing "python3 이 없다 (${HELPER} 실행에 필요)."
[ -f "$HELPER" ] || { echo "FAIL: ${HELPER} 가 없다"; exit 1; }

HOST="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
SYSROOT="$(rustc --print sysroot 2>/dev/null)"

# disassembler: rustup 의 llvm-tools (rustc 와 같은 LLVM) 를 우선, 없으면 PATH 의 llvm-objdump.
# binutils objdump 는 출력 형식(즉치값 표기·재배치 줄)이 달라 쓰지 않는다.
OBJDUMP=""
for c in "$SYSROOT/lib/rustlib/$HOST/bin/llvm-objdump" "$(command -v llvm-objdump 2>/dev/null || true)"; do
  if [ -n "$c" ] && [ -x "$c" ] && "$c" --version 2>/dev/null | grep -qiE '^\s*aarch64\s'; then OBJDUMP="$c"; break; fi
done
[ -n "$OBJDUMP" ] || missing "aarch64 를 지원하는 llvm-objdump 가 없다 — \`rustup component add llvm-tools\`."

for T in $TARGETS; do
  case "$T" in aarch64-*) ;; *) echo "FAIL: '${T}' 는 aarch64 대상이 아니다"; exit 1 ;; esac
  LIBDIR="$(rustc --print target-libdir --target "$T" 2>/dev/null || true)"
  if [ -z "$LIBDIR" ] || ! ls "$LIBDIR"/libcore-*.rlib >/dev/null 2>&1; then
    missing "대상 ${T} 의 rust-std 가 설치되지 않았다 — \`rustup target add ${T}\`."
  fi
done

TD="$(cargo metadata --format-version 1 --no-deps 2>/dev/null \
      | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
[ -n "$TD" ] || { echo "FAIL: cargo metadata 에서 target_directory 를 얻지 못함"; exit 1; }

SCRUB_BYTES="$(sed -n 's/^const SCRUB_BYTES: usize = \(0x[0-9A-Fa-f]*\);.*/\1/p' src/core/ml_kem.rs | head -1)"
[ -n "$SCRUB_BYTES" ] || { echo "FAIL: src/core/ml_kem.rs 에서 SCRUB_BYTES 를 찾지 못함"; exit 1; }

# AARCH64_DUMP_DIR 를 주면 disassembly·심볼 표를 거기에 남긴다 (FAIL 조사용). 없으면 임시 디렉터리.
if [ -n "${AARCH64_DUMP_DIR:-}" ]; then
  TMPD="$AARCH64_DUMP_DIR"; mkdir -p "$TMPD" || { echo "FAIL: ${TMPD} 를 만들지 못함"; exit 1; }
else
  TMPD="$(mktemp -d)"; trap 'rm -rf "$TMPD"' EXIT
fi
echo "[*] $(rustc --version) / $("$OBJDUMP" --version | grep -m1 -i 'version' | sed 's/^ *//')"

rc=0
for T in $TARGETS; do
  LIB="$TD/$T/release/libcrypto_module.rlib"
  # kcavp 빌드를 먼저, 기본 빌드를 나중에 — target 디렉터리에 남는 rlib 이 기본 feature 가 되도록.
  for variant in kcavp default; do
    feat=(); [ "$variant" = kcavp ] && feat=(--features kcavp)
    echo "[*] ${T}: release rlib 빌드 (${variant}) ..."
    if ! cargo rustc --release --lib --locked --quiet --target "$T" "${feat[@]}" --crate-type rlib 2>"$TMPD/build.err"; then
      echo "FAIL: ${T} (${variant}) 빌드 실패:"; sed 's/^/    /' "$TMPD/build.err" | tail -20; exit 1
    fi
    [ -f "$LIB" ] || { echo "FAIL: 산출물 없음: $LIB"; exit 1; }
    STALE="$(find src build.rs Cargo.toml -newer "$LIB" \( -name '*.rs' -o -name Cargo.toml \) | head -1)"
    [ -z "$STALE" ] || { echo "FAIL: 오래된 rlib — ${STALE} 가 ${LIB} 보다 새롭다"; exit 1; }
    "$OBJDUMP" -d -r -C --no-show-raw-insn "$LIB" 2>/dev/null > "$TMPD/$T.$variant.asm"
    "$OBJDUMP" -t -C "$LIB" 2>/dev/null > "$TMPD/$T.$variant.sym"
    [ -s "$TMPD/$T.$variant.asm" ] && [ -s "$TMPD/$T.$variant.sym" ] \
      || { echo "FAIL: llvm-objdump 출력 없음 ($LIB)"; exit 1; }
  done
  # 의존 crate rlib (ml-kem, sha3, keccak, p224, crypto-bigint …) — (2c) 호출 그래프 깊이 계산용.
  mkdir -p "$TMPD/deps-$T"; rm -f "$TMPD/deps-$T"/*.asm "$TMPD/deps-$T"/*.sym
  for r in "$TD/$T/release/deps"/lib*.rlib; do
    b="$(basename "$r" .rlib)"
    case "$b" in libcrypto_module-*) continue ;; esac
    "$OBJDUMP" -d -r -C --no-show-raw-insn "$r" 2>/dev/null > "$TMPD/deps-$T/$b.asm"
    "$OBJDUMP" -t -C "$r" 2>/dev/null > "$TMPD/deps-$T/$b.sym"
  done
  echo "[*] 검사 대상: $LIB (+ 의존 rlib $(ls "$TMPD/deps-$T"/*.asm 2>/dev/null | wc -l | tr -d ' ') 개)"
  python3 "$HELPER" --default="$TMPD/$T.default.asm" --sym-default="$TMPD/$T.default.sym" \
                    --kcavp="$TMPD/$T.kcavp.asm" --sym-kcavp="$TMPD/$T.kcavp.sym" \
                    --deps-dir="$TMPD/deps-$T" --scrub-bytes="$SCRUB_BYTES"
  r=$?
  if [ "$r" -eq 0 ]; then
    echo "[OK] ${T}: aarch64 기계어 검사 통과 (검사하지 않는 범위는 스크립트 머리말 참조)."
  else
    echo "FAIL: ${T}: 위 FAIL 줄 참조 — disassembly 로 먼저 확인할 것."
    rc=1
  fi
done
exit "$rc"
