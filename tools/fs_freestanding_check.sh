#!/usr/bin/env bash
#
# **ファイル側が移植できることを機械的に確かめる**(PLAN.md 4.4)。
#
#   1. src/fs/ src/vfs/ src/proto/ src/klib/ の全部の .c を
#      -ffreestanding -fno-builtin -nostdinc(コンパイラ自身の stdint / stddef / stdarg だけが見える)で
#      コンパイルする。libc のヘッダを include していればここで落ちる。
#   2. ld -r で 1 つにまとめ、nm -u の未解決のシンボルが tools/fs_freestanding_allow.txt の
#      一覧(osal / timer / job / tcp と、コンパイラが暗黙に呼ぶ memcpy など 4 つ)だけかを見る。
#   3. include/osal.h と include/blk_api.h が単独で freestanding にコンパイルできるかを見る。
#   4. 陰性対照(--selftest、既定で行う): tools/fs_freestanding_neg/ の 3 つ
#      (libc のヘッダ / libc の関数 / 許していない src/ の部品)が、それぞれ 1 / 2 / 2 の段で落ちること。
#      **陰性対照が落ちなければ検査そのものが壊れているので失敗にする。**
#
# 使い方: tools/fs_freestanding_check.sh [-v] [--no-selftest]
#   CC=gcc(既定)、LD=ld、NM=nm で差し替えられる。
# 終了コード: 0 = 合格、1 = 不合格。
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CC="${CC:-gcc}"
LD="${LD:-ld}"
NM="${NM:-nm}"
VERBOSE=0
SELFTEST=1
for a in "$@"; do
    case "$a" in
        -v) VERBOSE=1 ;;
        --no-selftest) SELFTEST=0 ;;
        *) echo "usage: $0 [-v] [--no-selftest]" >&2; exit 2 ;;
    esac
done

CCINC="$("$CC" -print-file-name=include)"
CFLAGS=(-std=gnu11 -O2 -Wall -Wextra -Werror
        -ffreestanding -fno-builtin -nostdinc -isystem "$CCINC"
        -fno-stack-protector -fno-pic -fno-asynchronous-unwind-tables
        -I"$ROOT/include" -I"$ROOT/src/klib" -I"$ROOT/src/proto/rpc" -I"$ROOT/src/proto/nfs3" -I"$ROOT/src/proto/nfs4" -I"$ROOT/src/fs" -I"$ROOT/src/vfs" -I"$ROOT/src")
ALLOW="$ROOT/tools/fs_freestanding_allow.txt"
DIRS=(src/fs src/vfs src/proto src/klib)

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# 許すシンボルの正規表現を 1 本にする(コメントと空行を除き、行全体に一致させる)
ALLOW_RE="^($(grep -vE '^[[:space:]]*(#|$)' "$ALLOW" | paste -sd'|' -))\$"

# 引数: 出力の .o の置き場、.c の一覧。戻り値: 0 = 合格、1 = コンパイルで落ちた、2 = 未解決のシンボルで落ちた
check_set() {
    local out="$1"; shift
    local objs=()
    mkdir -p "$out"
    local i=0 f
    for f in "$@"; do
        local o="$out/$i.o"
        i=$((i + 1))
        if ! "$CC" "${CFLAGS[@]}" -c "$f" -o "$o" 2>"$out/cc.err"; then
            echo "  NG(コンパイル): ${f#$ROOT/}"
            sed 's/^/    /' "$out/cc.err" | head -8
            return 1
        fi
        objs+=("$o")
    done
    [ ${#objs[@]} -eq 0 ] && return 0
    "$LD" -r -o "$out/all.o" "${objs[@]}"
    local undef
    undef="$("$NM" -u "$out/all.o" | awk '{print $NF}' | sort -u)"
    local bad
    bad="$(printf '%s\n' "$undef" | grep -vE "$ALLOW_RE" | grep -v '^$' || true)"
    if [ "$VERBOSE" = 1 ]; then
        echo "  未解決のシンボル: $(printf '%s ' $undef)"
    fi
    if [ -n "$bad" ]; then
        echo "  NG(許していないシンボル): $(printf '%s ' $bad)"
        return 2
    fi
    return 0
}

rc=0

# ---- 3. ヘッダが単独で通るか ----
echo "[freestanding] ヘッダ(osal.h / blk_api.h)"
cat > "$TMP/hdr.c" <<'EOF'
#include "osal.h"
#include "blk_api.h"
#include "klib.h"
int fs_freestanding_hdr_probe(const blk_ops_t *ops) { return ops->self_id(); }
EOF
if check_set "$TMP/hdr" "$TMP/hdr.c"; then echo "  OK"; else rc=1; fi

# ---- 1 / 2. 対象のディレクトリ ----
mapfile -t FILES < <(cd "$ROOT" && for d in "${DIRS[@]}"; do [ -d "$d" ] && find "$d" -name '*.c'; done | sort)
echo "[freestanding] ${DIRS[*]}: ${#FILES[@]} ファイル"
if [ "$VERBOSE" = 1 ]; then printf '  %s\n' "${FILES[@]}"; fi
ABS=()
for f in "${FILES[@]}"; do ABS+=("$ROOT/$f"); done
if [ ${#ABS[@]} -eq 0 ]; then
    echo "  NG: 対象のファイルが無い"
    rc=1
elif check_set "$TMP/main" "${ABS[@]}"; then
    echo "  OK"
else
    rc=1
fi

# ---- 4. 陰性対照 ----
if [ "$SELFTEST" = 1 ]; then
    echo "[freestanding] 陰性対照(落ちるべきもの)"
    for pair in "bad_include.c:1" "bad_symbol.c:2" "bad_platform.c:2"; do
        f="${pair%%:*}"; want="${pair##*:}"
        set +e
        check_set "$TMP/neg_$f" "$ROOT/tools/fs_freestanding_neg/$f" >"$TMP/neg.log" 2>&1
        got=$?
        set -e
        if [ "$got" = "$want" ]; then
            echo "  OK: $f は段 $got で落ちた($(grep -m1 NG "$TMP/neg.log" | sed 's/^ *//'))"
        else
            echo "  NG: $f は段 $want で落ちるはずが $got(検査が壊れている)"
            sed 's/^/    /' "$TMP/neg.log"
            rc=1
        fi
    done
fi

if [ "$rc" = 0 ]; then echo "[freestanding] 合格"; else echo "[freestanding] 不合格"; fi
exit "$rc"
