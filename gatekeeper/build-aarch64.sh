#!/usr/bin/env bash
# Offline aarch64 cross-build script for Redmi K30 4G (phoenix, SM7150)
# QSEECOM Gatekeeper, secure storage listener, and keymaster64 read-only probe.
#
# Prerequisites on build host:
#   - gcc-aarch64-linux-gnu & libc6-dev-arm64-cross (e.g. Ubuntu:
#     sudo apt-get install gcc-aarch64-linux-gnu libc6-dev-arm64-cross)
#   - For qseecom-secure-storage: Qualcomm minkipc checkout at $MINKIPC_DIR
#     (commit 6ab4aedfbbacd366f0e064c1c72b09ad54b31761) providing gpfs_msg.h
#   - Optional: $SYSROOT pointing at target Denial aarch64 sysroot so
#     qseecom-gatekeeper-worker links against the phone's glibc for op=4 PAM dlopen.
set -euo pipefail

STAGE="$(cd "$(dirname "$0")" && pwd)"
OUT="$STAGE/out-aarch64"
CC="${CROSS_CC:-aarch64-linux-gnu-gcc}"
READELF="${CROSS_READELF:-llvm-readelf}"
MINKIPC_DIR="${MINKIPC_DIR:-}"
SYSROOT="${SYSROOT:-}"

command -v "$CC" >/dev/null || { echo "ERROR: $CC not found" >&2; exit 1; }
mkdir -p "$OUT"

# 1. Static read-only keymaster64 probe (zero external deps)
"$CC" -std=gnu11 -Wall -Wextra -Werror -O2 -g -static \
  -I"$STAGE/include" \
  "$STAGE/src/keymaster64-qseecom-probe.c" \
  -o "$OUT/keymaster64-qseecom-probe"

# 2. qseecom-gatekeeper-worker (dynamic for op=4 dlopen("libpam.so.0"))
GK_FLAGS=(-std=gnu11 -Wall -Wextra -Werror -O2 -g -DGATEKEEPER_PAM
  -DGATEKEEPER_STATE_DIRECTORY='"/var/lib/qseecom-gatekeeper"'
  -I"$STAGE/include")
if [[ -n "$SYSROOT" ]]; then
  GK_FLAGS+=(--sysroot="$SYSROOT" -B"$SYSROOT/usr/lib" -Wl,-rpath-link,"$SYSROOT/usr/lib")
fi
"$CC" "${GK_FLAGS[@]}" \
  "$STAGE/src/gatekeeper-worker.c" \
  "$STAGE/src/gatekeeper-qseecom.c" \
  -ldl -o "$OUT/qseecom-gatekeeper-worker"

# 3. qseecom-secure-storage (static, requires minkipc gpfs_msg.h)
if [[ -n "$MINKIPC_DIR" && -d "$MINKIPC_DIR/listeners/libfsservice/gpfs" ]]; then
  "$CC" -std=gnu11 -Wall -Wextra -Werror -Wno-unused-function -O2 -g -static -pthread \
    -I"$STAGE/include" -I"$STAGE/src" \
    -I"$MINKIPC_DIR/listeners/libfsservice/fs" \
    -I"$MINKIPC_DIR/listeners/libfsservice/gpfs" \
    -I"$MINKIPC_DIR/listeners/libfsservice/cmn" \
    "$STAGE/src/qseecom-secure-storage.c" \
    "$STAGE/src/secure-storage.c" \
    -o "$OUT/qseecom-secure-storage"
else
  echo "SKIP: qseecom-secure-storage (set MINKIPC_DIR to minkipc checkout for gpfs_msg.h)" >&2
fi

echo "=== ELF Verification ==="
for b in "$OUT"/*; do
  [[ "$b" = "$OUT/SHA256SUMS" ]] && continue
  echo "--- $b ---"
  file "$b"
  "$READELF" -h "$b" | grep -E 'Class:|Machine:|Type:'
  "$READELF" -d "$b" 2>/dev/null | grep -E 'NEEDED|INTERP' || echo "(static)"
done
(cd "$OUT" && find . -maxdepth 1 -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum) > "$OUT/SHA256SUMS"
cat "$OUT/SHA256SUMS"
