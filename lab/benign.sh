#!/usr/bin/env bash
# Lalu lintas NORMAL dari komputer analis/Kali ke target: akses web + login SSH yang BENAR.
# Dipakai untuk baseline dan untuk data latih kelas "normal".
set -euo pipefail
TARGET="${1:-192.168.56.10}"
PUTARAN="${2:-40}"
SANDI_BENAR="${EGR_SSH_SANDI:-}"      # sandi akun lab yang sah, lewat variabel lingkungan
for i in $(seq 1 "$PUTARAN"); do
  curl -s -o /dev/null "http://$TARGET/" || true
  curl -s -o /dev/null "http://$TARGET/index.html" || true
  if [[ -n "$SANDI_BENAR" ]]; then
    sshpass -p "$SANDI_BENAR" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 \
      labuser@"$TARGET" "uptime" >/dev/null 2>&1 || true
  fi
  sleep "$(awk "BEGIN{print 0.3+rand()*1.5}")"
done
echo "[*] selesai $PUTARAN putaran lalu lintas normal"
