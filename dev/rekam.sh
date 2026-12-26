#!/usr/bin/env bash
# Rekam satu sesi di lab netns: mulai tcpdump di korban, hasilkan lalu lintas, simpan pcap + manifes.
set -euo pipefail
export SSHPASS="${EGR_SSH_SANDI:?isi dulu: export EGR_SSH_SANDI=...}"
NAMA="$1"; PERAN="$2"; SKENARIO="$3"; PENYERANG="$4"; NORMAL="$5"
DATA=~/egr/data; mkdir -p "$DATA/pcap"
PCAP="$DATA/pcap/$NAMA.pcap"
ip netns exec egr_tgt tcpdump -i veth_t -U -w "$PCAP" "tcp and not port 443 and not port 8088" 2>/dev/null &
TD=$!; sleep 1
SERANGAN_MULAI=""
# lalu lintas normal (paralel) dari IP normal
for ip in ${NORMAL//,/ }; do
  ip netns exec egr_atk bash -c '
    for i in $(seq 1 25); do
      curl -s --interface '"$ip"' -o /dev/null http://192.168.56.10/ || true
      curl -s --interface '"$ip"' -o /dev/null http://192.168.56.10/index.html || true
      sshpass -e ssh -b '"$ip"' -o StrictHostKeyChecking=no -o ConnectTimeout=4 labuser@192.168.56.10 true 2>/dev/null || true
      sleep 0.2
    done' &
done
# jeda sebentar lalu mulai serangan
if [[ "$SKENARIO" != "normal" ]]; then
  sleep 3; SERANGAN_MULAI=$(date +%s.%N)
  case "$SKENARIO" in
    port_scan)        ip netns exec egr_atk nmap -T4 -n -Pn --top-ports 300 -S "$PENYERANG" 192.168.56.10 >/dev/null 2>&1 || ip netns exec egr_atk nmap -T4 -n -Pn --top-ports 300 192.168.56.10 >/dev/null 2>&1 ;;
    port_scan_lambat) ip netns exec egr_atk nmap -T2 -n -Pn --scan-delay 300ms -p 1-120 192.168.56.10 >/dev/null 2>&1 ;;
    brute_force)      ip netns exec egr_atk hydra -L ~/egr/lab/daftar/pengguna.txt -P ~/egr/lab/daftar/sandi.txt -t 4 -f -I ssh://192.168.56.10 >/dev/null 2>&1 || true ;;
    brute_force_lambat) ip netns exec egr_atk hydra -L ~/egr/lab/daftar/pengguna.txt -P ~/egr/lab/daftar/sandi.txt -t 1 -W 3 -f -I ssh://192.168.56.10 >/dev/null 2>&1 || true ;;
  esac
fi
wait $(jobs -p | grep -v $TD) 2>/dev/null || true
sleep 2; kill -INT $TD 2>/dev/null || true; wait $TD 2>/dev/null || true
python3 -c "
import json,sys
d=dict(sesi='$NAMA',peran='$PERAN',skenario='$SKENARIO',
 penyerang='$PENYERANG'.split(',') if '$PENYERANG' else [],
 normal='$NORMAL'.split(',') if '$NORMAL' else [],
 serangan_mulai=float('$SERANGAN_MULAI') if '$SERANGAN_MULAI' else None)
open('$DATA/sesi.jsonl','a').write(json.dumps(d)+'\n')
print('rekam',d['sesi'],d['skenario'],'->','$PCAP')
"
ls -la "$PCAP"
