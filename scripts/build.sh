#!/usr/bin/env bash
# 交叉编译 Printer Share Fix（Linux 上编出 32 位 Windows 单文件 exe）
# 依赖: g++-mingw-w64-i686-win32, mingw-w64-tools(pkg-config 可选)
set -e

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/src"
OUT="$ROOT/build"
CXX="${CXX:-i686-w64-mingw32-g++-win32}"
WINDRES="${WINDRES:-i686-w64-mingw32-windres}"

command -v "$CXX" >/dev/null || { echo "找不到 $CXX，先装 g++-mingw-w64-i686-win32"; exit 1; }
command -v "$WINDRES" >/dev/null || { echo "找不到 $WINDRES，先装 mingw-w64-tools"; exit 1; }

mkdir -p "$OUT"
cd "$OUT"

FLAGS="-std=gnu++11 -O2 -municode -Wall -DUNICODE -D_UNICODE"

for f in pf_core pf_core2 pf_ui pf_lx; do
    echo "编译 $f.cpp ..."
    "$CXX" $FLAGS -c "$SRC/$f.cpp" -o "$f.o"
done

echo "编译资源 app.rc ..."
# app.rc 里用相对路径引 app.ico，必须在 src 目录下执行 windres
( cd "$SRC" && "$WINDRES" -i app.rc -o "$OUT/res.o" )

echo "链接 ..."
"$CXX" -municode -O2 -static -static-libgcc -static-libstdc++ -mwindows \
    -o PrinterShareFix.exe pf_core.o pf_core2.o pf_ui.o pf_lx.o res.o \
    -lws2_32 -lnetapi32 -lwinspool -liphlpapi -lmpr -ladvapi32 -lshell32 \
    -luser32 -lgdi32 -lcomctl32 \
    -Wl,--major-subsystem-version=5 -Wl,--minor-subsystem-version=1

echo "完成: $OUT/PrinterShareFix.exe"
ls -l "$OUT/PrinterShareFix.exe"
