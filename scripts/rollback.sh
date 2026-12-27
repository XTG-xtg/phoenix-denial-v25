#!/usr/bin/env bash
# One-command rollback for Redmi K30 4G (phoenix) userspace fingerprint stack.
# Restores pre-install files, stops/disables fingerprint units, preserves user
# data and password/PIN authentication. Pass --remove-packages to also uninstall
# fingerprint-phonewave, fprintd, and libfprint-phonewave.
set -euo pipefail

BACKUP_ROOT="/var/backups/k30-fp-userspace"
BK="${1:-$BACKUP_ROOT/latest}"
REMOVE_PKGS=0
if [ "${1:-}" = "--remove-packages" ]; then
  BK="$BACKUP_ROOT/latest"
  REMOVE_PKGS=1
elif [ "${2:-}" = "--remove-packages" ]; then
  REMOVE_PKGS=1
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: rollback requires root" >&2
  exit 1
fi
[ -d "$BK" ] || { echo "ERROR: backup directory not found: $BK" >&2; exit 1; }
BK="$(readlink -f "$BK")"
echo "=== Rolling back from $BK ==="

# 1. Stop and disable units
for u in fprintd.service gf3626-qseecom-resident.service qseecom-gatekeeper.socket qseecom-secure-storage.service; do
  systemctl stop "$u" >/dev/null 2>&1 || true
  if [ -f "$BK/enabled-units.before.txt" ] && grep -qxF "$u" "$BK/enabled-units.before.txt"; then
    systemctl enable "$u" >/dev/null 2>&1 || true
  else
    systemctl disable "$u" >/dev/null 2>&1 || true
  fi
done

# 2. Remove newly created files
if [ -f "$BK/created-files.txt" ]; then
  while IFS= read -r p; do
    [ -n "$p" ] && rm -f "$p"
  done < "$BK/created-files.txt"
fi

# 3. Restore backed-up files
if [ -d "$BK/files" ]; then
  cp -a "$BK/files/." /
fi
[ -d "$BK/pam.d.before" ] && cp -a "$BK/pam.d.before/." /etc/pam.d/
[ -d "$BK/sudoers.d.before" ] && rm -f /etc/sudoers.d/20-phone-fingerprint && cp -a "$BK/sudoers.d.before/." /etc/sudoers.d/
[ -f "$BK/fingerprint.json.before" ] && cp -a "$BK/fingerprint.json.before" /etc/denial/fingerprint.json || true

# 4. Optionally remove packages (never removes libgusb unless orphaned/safe)
if [ "$REMOVE_PKGS" = 1 ]; then
  pacman -Rns --noconfirm fingerprint-phonewave fprintd libfprint-phonewave >/dev/null 2>&1 || \
    pacman -R --noconfirm fingerprint-phonewave fprintd libfprint-phonewave >/dev/null 2>&1 || true
fi

# 5. Clean empty runtime/module dirs left behind
KVER="$(cat "$BK/kver.txt" 2>/dev/null || uname -r)"
rmdir "/usr/lib/modules/$KVER/fingerprint" >/dev/null 2>&1 || true
rmdir /run/phonewave-fingerprint >/dev/null 2>&1 || true

# 6. Restore gatekeeper group membership if group was newly created
DENIAL_USER="$(cat "$BK/denial-user.txt" 2>/dev/null || echo denial)"
if [ -f "$BK/gatekeeper-group.before" ] && [ "$(cat "$BK/gatekeeper-group.before")" = "missing" ]; then
  gpasswd -d "$DENIAL_USER" gatekeeper >/dev/null 2>&1 || true
  groupdel gatekeeper >/dev/null 2>&1 || true
fi

systemctl daemon-reload
echo "=== Rollback complete. Verify password/PIN unlock and visudo -c. ==="
visudo -c
