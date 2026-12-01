#!/usr/bin/env bash
set -euo pipefail

ENTITY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$ENTITY_DIR/vendor/bulk_extractor-2.2.0"
PREFIX="$ENTITY_DIR/runtime"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 2)}"

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || {
        echo "[!] Missing build dependency: $1" >&2
        exit 2
    }
}

for c in autoconf automake libtoolize flex g++ make pkg-config; do
    need_cmd "$c"
done

if [[ ! -f "$SRC_DIR/configure" ]]; then
    echo "[*] Generating Autotools files..."
    (
        cd "$SRC_DIR"
        ./bootstrap.sh
    )
fi

mkdir -p "$PREFIX"

echo "[*] Configuring Bulk Extractor 2.2.0..."
(
    cd "$SRC_DIR"
    ./configure \
        --prefix="$PREFIX" \
        --disable-shared \
        --disable-libewf
)

echo "[*] Building with $JOBS job(s)..."
(
    cd "$SRC_DIR"
    make -j"$JOBS"
)

echo "[*] Installing into EntitySieve/runtime..."
(
    cd "$SRC_DIR"
    make install
)

BIN="$PREFIX/bin/bulk_extractor"
if [[ ! -x "$BIN" ]]; then
    echo "[!] Build completed but bulk_extractor was not installed at: $BIN" >&2
    exit 3
fi

echo "[+] EntitySieve engine ready:"
"$BIN" -V 2>/dev/null || "$BIN" --version 2>/dev/null || "$BIN" -h | head -n 2

if [[ -d "$PREFIX/lib/bulk_extractor" ]]; then
    echo "[+] Scanner modules: $PREFIX/lib/bulk_extractor"
else
    echo "[i] Scanner directory not separately installed; the executable will use its configured defaults."
fi
