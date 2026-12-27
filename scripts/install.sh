#!/usr/bin/env bash
# Offline-staged installer for Redmi K30 4G (phoenix) userspace fingerprint stack.
# Default mode is --dry-run. Pass --apply to modify the target system.
# Password/PIN unlock and /etc/pam.d/system-auth are NEVER modified by this script.
set -euo pipefail

STAGE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APPLY=0
WITH_WORKER=""
WITH_QSEECOM_GK=0
DENIAL_USER="denial"
KVER="7.4.0+"
BACKUP_ROOT="/var/backups/k30-fp-userspace"

usage() {
  cat <<USAGE
Usage: $0 [--apply | --dry-run] [--with-worker /path/to/gf3626-qseecom-worker]
          [--with-qseecom-gatekeeper] [--user denial] [--kver 7.4.0+]
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1; shift ;;
    --dry-run) APPLY=0; shift ;;
    --with-worker) [ $# -ge 2 ] || { usage; exit 2; }; WITH_WORKER="$2"; shift 2 ;;
    --with-qseecom-gatekeeper) WITH_QSEECOM_GK=1; shift ;;
    --user) [ $# -ge 2 ] || { usage; exit 2; }; DENIAL_USER="$2"; shift 2 ;;
    --kver) [ $# -ge 2 ] || { usage; exit 2; }; KVER="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

run() {
  if [ "$APPLY" = 1 ]; then
    "$@"
  else
    printf '[dry-run] %q' "$1"; shift
    for a in "$@"; do printf ' %q' "$a"; done
    printf '\n'
  fi
}

echo "=== K30 4G (phoenix) userspace fingerprint installer (mode=$([ "$APPLY" = 1 ] && echo APPLY || echo DRY-RUN)) ==="
echo "Stage dir : $STAGE_DIR"
echo "Kernel dir: /usr/lib/modules/$KVER"
echo "User      : $DENIAL_USER"

if [ "$APPLY" = 1 ] && [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: --apply requires root" >&2
  exit 1
fi

# Verify staged package checksums before touching anything
(cd "$STAGE_DIR" && sha256sum -c SHA256SUMS --ignore-missing >/dev/null)
echo "OK: staged SHA256SUMS verified"

if [ -n "$WITH_WORKER" ] && [ ! -f "$WITH_WORKER" ]; then
  echo "ERROR: worker binary not found: $WITH_WORKER" >&2
  exit 1
fi

# 1. Backup pre-install state (once per run)
TS="$(date -u +%Y%m%dT%H%M%SZ)"
BK="$BACKUP_ROOT/$TS"
echo "Backup dir: $BK"
run mkdir -p "$BK"
if [ "$APPLY" = 1 ]; then
  ln -sfn "$BK" "$BACKUP_ROOT/latest"
  pacman -Q > "$BK/pacman-Q.before.txt"
  id "$DENIAL_USER" > "$BK/user-id.before.txt" 2>&1 || true
  cp -a /etc/pam.d "$BK/pam.d.before"
  cp -a /etc/sudoers.d "$BK/sudoers.d.before"
  [ -e /etc/denial/fingerprint.json ] && cp -a /etc/denial/fingerprint.json "$BK/fingerprint.json.before" || true
  for p in \
    "/usr/lib/modules/$KVER/fingerprint/sensor.conf" \
    "/usr/lib/systemd/system/gf3626-qseecom-resident.service" \
    "/usr/lib/systemd/system/fprintd.service.d/60-phoenix-gf3626.conf" \
    "/etc/sudoers.d/20-phone-fingerprint" \
    "/usr/lib/sysusers.d/gatekeeper.conf" \
    "/usr/lib/phonewave-fingerprint/gf3626-qseecom-worker"
  do
    if [ -e "$p" ]; then
      mkdir -p "$BK/files$(dirname "$p")"
      cp -a "$p" "$BK/files$p"
    else
      echo "$p" >> "$BK/created-files.txt"
    fi
  done
  for u in gf3626-qseecom-resident.service qseecom-secure-storage.service qseecom-gatekeeper.socket; do
    systemctl is-enabled "$u" >/dev/null 2>&1 && echo "$u" >> "$BK/enabled-units.before.txt" || true
  done
  getent group gatekeeper >/dev/null 2>&1 && echo "existed" > "$BK/gatekeeper-group.before" || echo "missing" > "$BK/gatekeeper-group.before"
  echo "$DENIAL_USER" > "$BK/denial-user.txt"
  echo "$KVER" > "$BK/kver.txt"
fi

# 2. Install verified local signed aarch64 packages (keeps pacman signatures checked if keyring present)
PKGS=(
  "$STAGE_DIR/packages/libgusb-0.4.9-2-aarch64.pkg.tar.xz"
  "$STAGE_DIR/packages/libfprint-phonewave-2026.12.25.r60-2-aarch64.pkg.tar.zst"
  "$STAGE_DIR/packages/fprintd-1.94.5-2-aarch64.pkg.tar.xz"
  "$STAGE_DIR/packages/fingerprint-phonewave-2026.12.25.r60-2-aarch64.pkg.tar.zst"
)
run pacman -U --needed --noconfirm "${PKGS[@]}"

# 3. Deploy phoenix overlay files with strict root:root ownership required by helper's protected()
run install -d -o root -g root -m 0755 "/usr/lib/modules/$KVER/fingerprint"
run install -o root -g root -m 0644 \
  "$STAGE_DIR/overlay/usr/lib/modules/7.4.0+/fingerprint/sensor.conf" \
  "/usr/lib/modules/$KVER/fingerprint/sensor.conf"
run install -o root -g root -m 0644 \
  "$STAGE_DIR/overlay/usr/lib/systemd/system/gf3626-qseecom-resident.service" \
  "/usr/lib/systemd/system/gf3626-qseecom-resident.service"
run install -d -o root -g root -m 0755 "/usr/lib/systemd/system/fprintd.service.d"
run install -o root -g root -m 0644 \
  "$STAGE_DIR/overlay/usr/lib/systemd/system/fprintd.service.d/60-phoenix-gf3626.conf" \
  "/usr/lib/systemd/system/fprintd.service.d/60-phoenix-gf3626.conf"
run install -o root -g root -m 0440 \
  "$STAGE_DIR/overlay/etc/sudoers.d/20-phone-fingerprint" \
  "/etc/sudoers.d/20-phone-fingerprint"
run install -o root -g root -m 0644 \
  "$STAGE_DIR/overlay/usr/lib/sysusers.d/gatekeeper.conf" \
  "/usr/lib/sysusers.d/gatekeeper.conf"

# Validate sudoers immediately before proceeding
if [ "$APPLY" = 1 ]; then
  visudo -cf /etc/sudoers.d/20-phone-fingerprint
fi

# 4. Optionally install Worker 1's ported QSEECOM GF3626ZS1 binary
if [ -n "$WITH_WORKER" ]; then
  run install -o root -g root -m 0755 "$WITH_WORKER" "/usr/lib/phonewave-fingerprint/gf3626-qseecom-worker"
fi

# 5. Create gatekeeper group and add denial user; create /run/phonewave-fingerprint
run systemd-sysusers
if [ "$APPLY" = 1 ]; then
  if id "$DENIAL_USER" >/dev/null 2>&1; then
    if ! id -nG "$DENIAL_USER" | tr ' ' '\n' | grep -qx gatekeeper; then
      gpasswd -a "$DENIAL_USER" gatekeeper
      echo "NOTE: $DENIAL_USER added to gatekeeper group (takes effect on next session login)."
    fi
  fi
fi
run systemd-tmpfiles --create /usr/lib/tmpfiles.d/phonewave-fingerprint.conf

# 6. Reload systemd and enable units cleanly (explicit because V25 lacks phonewave-tail generator)
run systemctl daemon-reload
if [ "$APPLY" = 1 ] && [ -x /usr/lib/phonewave-fingerprint/gf3626-qseecom-worker ]; then
  systemctl enable gf3626-qseecom-resident.service
  echo "OK: enabled gf3626-qseecom-resident.service"
else
  echo "NOTE: gf3626-qseecom-worker not installed yet; enable gf3626-qseecom-resident.service after Worker 1 binary is dropped in."
fi

if [ "$WITH_QSEECOM_GK" = 1 ]; then
  run systemctl enable qseecom-secure-storage.service qseecom-gatekeeper.socket
else
  echo "NOTE: qseecom-secure-storage.service and qseecom-gatekeeper.socket left disabled (pass --with-qseecom-gatekeeper once coordinated with Worker 2)."
fi

echo "=== Done. Run scripts/verify.sh to verify offline/live state. ==="
echo "=== /etc/pam.d/system-auth was NOT modified; password/PIN unlock remains intact. ==="
