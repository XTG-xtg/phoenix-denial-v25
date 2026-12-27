#!/usr/bin/env bash
# Read-only verification checks for Redmi K30 4G (phoenix) userspace fingerprint stack.
set -uo pipefail

KVER="${1:-$(uname -r)}"
FAIL=0
pass() { echo "[PASS] $*"; }
warn() { echo "[WARN] $*"; }
fail() { echo "[FAIL] $*"; FAIL=1; }

echo "=== K30 4G (phoenix) fingerprint userspace verification (kver=$KVER) ==="

for pkg in libgusb libfprint-phonewave fprintd fingerprint-phonewave; do
  if pacman -Q "$pkg" >/dev/null 2>&1; then
    pass "package installed: $(pacman -Q "$pkg")"
  else
    fail "package missing: $pkg"
  fi
done

for p in \
  "/usr/lib/modules/$KVER/fingerprint/sensor.conf" \
  "/usr/lib/phonewave-fingerprint/helper" \
  "/usr/lib/systemd/system/gf3626-qseecom-resident.service" \
  "/usr/lib/systemd/system/fprintd.service.d/50-phonewave-fingerprint.conf" \
  "/usr/lib/systemd/system/fprintd.service.d/60-phoenix-gf3626.conf" \
  "/etc/sudoers.d/20-phone-fingerprint"
do
  if [ -f "$p" ]; then
    uid=$(stat -c '%u' "$p")
    mode=$(stat -c '%a' "$p")
    nlink=$(stat -c '%h' "$p")
    if [ "$uid" = 0 ] && [ "$nlink" = 1 ]; then
      pass "file ok ($mode root nlink=1): $p"
    else
      fail "file fails helper protected() rules (uid=$uid mode=$mode nlink=$nlink): $p"
    fi
  else
    fail "missing file: $p"
  fi
done

if [ -x /usr/lib/phonewave-fingerprint/gf3626-qseecom-worker ]; then
  pass "worker binary present: /usr/lib/phonewave-fingerprint/gf3626-qseecom-worker"
else
  warn "worker binary pending from Worker 1: /usr/lib/phonewave-fingerprint/gf3626-qseecom-worker"
fi

[ ! -e /etc/denial/fingerprint.json ] \
  && pass "/etc/denial/fingerprint.json absent (correct for side-capacitive Contact=sensor)" \
  || warn "/etc/denial/fingerprint.json exists; verify Denial does not reject it"

visudo -cf /etc/sudoers.d/20-phone-fingerprint >/dev/null 2>&1 \
  && pass "sudoers syntax valid: 20-phone-fingerprint" \
  || fail "sudoers syntax invalid: 20-phone-fingerprint"

getent group gatekeeper >/dev/null 2>&1 \
  && pass "group exists: gatekeeper ($(getent group gatekeeper))" \
  || fail "group missing: gatekeeper"

grep -q 'pam_unix.so' /etc/pam.d/system-auth \
  && pass "PAM password fallback intact (pam_unix.so present in /etc/pam.d/system-auth)" \
  || fail "pam_unix.so missing in /etc/pam.d/system-auth!"

grep -q 'pam_fprintd.so' /etc/pam.d/system-auth \
  && warn "pam_fprintd.so active in /etc/pam.d/system-auth (ensure sufficient + password fallback)" \
  || pass "PAM untouched (Denial uses D-Bus fprintd directly)"

if command -v ldd >/dev/null 2>&1; then
  for b in /usr/lib/fprintd /usr/lib/libfprint-2.so.2.0.0 /usr/lib/phonewave-fingerprint/helper; do
    if [ -e "$b" ]; then
      if ldd "$b" | grep -q 'not found'; then
        fail "unresolved shared lib in $b: $(ldd "$b" | grep 'not found')"
      else
        pass "ldd clean: $b"
      fi
    fi
  done
fi

for dev in /dev/qseecom_app /dev/tee_fp; do
  [ -c "$dev" ] && pass "kernel device present: $dev" || warn "kernel device absent (expected on stock V25 kernel): $dev"
done

[ -S /run/gatekeeper/worker.sock ] \
  && pass "gatekeeper socket active: /run/gatekeeper/worker.sock" \
  || warn "gatekeeper socket absent (pending Worker 2 / qseecom-gatekeeper.socket)"

systemctl is-active --quiet gf3626-qseecom-resident.service \
  && pass "gf3626-qseecom-resident.service active" \
  || warn "gf3626-qseecom-resident.service not active"

busctl --system introspect net.reactivated.Fprint /net/reactivated/Fprint/Manager >/dev/null 2>&1 \
  && pass "D-Bus net.reactivated.Fprint reachable" \
  || warn "D-Bus net.reactivated.Fprint not yet active"

exit "$FAIL"
