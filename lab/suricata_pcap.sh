#!/usr/bin/env bash
# Hasilkan alert Suricata (eve.json) dari sebuah PCAP, untuk dipakai evaluasi mode A dan D.
set -euo pipefail
PCAP="$1"
OUT="$(dirname "$PCAP")/tmp_suri_$$"
mkdir -p "$OUT"
suricata -r "$PCAP" -S deploy/suricata/egr.rules -l "$OUT" \
  --set default-rule-path=deploy/suricata >/dev/null 2>&1 || true
[[ -f "$OUT/eve.json" ]] && cp "$OUT/eve.json" "$PCAP.eve.json"
rm -rf "$OUT"
echo "alert -> $PCAP.eve.json"
