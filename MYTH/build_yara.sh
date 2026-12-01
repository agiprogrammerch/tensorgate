#!/bin/sh
set -eu
BASE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC="$BASE/vendor/yara-4.5.8"
BIN="$BASE/bin"
if [ ! -d "$SRC" ]; then
  echo "[!] YARA source tree missing: $SRC" >&2
  exit 1
fi
mkdir -p "$BIN"
cd "$SRC"
if [ ! -x ./configure ]; then
  ./bootstrap.sh
fi
./configure --disable-shared --enable-static
make -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"
cp -f ./yara "$BIN/yara"
cp -f ./yarac "$BIN/yarac"
chmod +x "$BIN/yara" "$BIN/yarac"
"$BIN/yara" --version
"$BIN/yarac" --version
