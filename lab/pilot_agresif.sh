#!/usr/bin/env bash
# Uji pendek "pengguna sah tapi agresif". Jalankan DI VM TARGET: sudo bash pilot_agresif.sh
# Lab host-only milik sendiri. Sumber .22 SAH (bukan penyerang), jadi tidak boleh diblokir.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "Jalankan dengan sudo."; exit 1; }
T=192.168.56.10; A=192.168.56.20; S=192.168.56.22; IFACE=enp0s8
DATA=/home/labuser/data_pilot
jauh() { runuser -u labuser -- ssh -o BatchMode=yes -o ConnectTimeout=8 labuser@$A "$@"; }

jauh "ssh -n -b $S -o BatchMode=yes -o ConnectTimeout=8 labuser@$T true" \
  || { echo "GAGAL: penyerang tidak bisa SSH dari $S (sudah 'ip addr add'?)"; exit 1; }
rm -rf "$DATA"; mkdir -p "$DATA/pcap"
systemctl stop egr-pipeline
ipset flush egr_blokir 2>/dev/null
beres() { kill "${TD:-0}" 2>/dev/null; jauh "rm -f /tmp/egr_pilot" 2>/dev/null; systemctl start egr-pipeline; }
trap beres EXIT
trap 'exit 130' INT TERM

rekam() {  # <nama> <isi loop di penyerang>
  local nama=$1 isi=$2 pcap=$DATA/pcap/$1.pcap
  echo "rekam $nama (2 menit) ..."
  tcpdump -i $IFACE -U -Z root -w "$pcap" \
    "tcp and not port 443 and not port 8088 and not port 9000 and not (src host $T and dst port 22) and not (dst host $T and src port 22)" 2>/dev/null &
  TD=$!; sleep 2
  jauh "touch /tmp/egr_pilot"
  jauh "bash -s" <<ISI &
while [ -f /tmp/egr_pilot ]; do
$isi
done
ISI
  local P=$!
  sleep 120
  jauh "rm -f /tmp/egr_pilot"; wait $P
  sleep 7; kill -INT $TD; wait $TD 2>/dev/null
  echo "{\"sesi\": \"$nama\", \"peran\": \"uji\", \"skenario\": \"$nama\", \"penyerang\": [], \"normal\": [\"$S\"], \"serangan_mulai\": null}" >> "$DATA/sesi.jsonl"
}

# Skrip otomatis (mis. backup) yang login SSH berkali-kali, selalu berhasil
rekam agresif_ssh "ssh -n -b $S -o BatchMode=yes -o ConnectTimeout=5 labuser@$T uptime >/dev/null 2>&1; sleep 1"
# Server pemantau yang mengecek daftar layanan tiap 10 detik
rekam agresif_monitor "for p in 22 80 3306 5432 6379 8080 8443 9090 9100 5000; do curl -s -m 2 --interface $S -o /dev/null http://$T:\$p/; done; sleep 10"

cd /opt/egr
for p in "$DATA"/pcap/*.pcap; do bash lab/suricata_pcap.sh "$p" >/dev/null; done
venv/bin/python - <<'PY'
import json
from pathlib import Path
from ml import evaluasi as e
from egr import konfig
from egr.bukti import Ambang
from egr.model import Penilai
d = '/home/labuser/data_pilot'
m = konfig.folder_model(); cfg = konfig.muat(); pen = Penilai(m)
a = Ambang.dari_dict(json.loads((m / 'ambang.json').read_text())); e.cfg_sedang = a.skor_sedang
print("\n=== HASIL: level tertinggi IP sah (L0/L1 aman, L2/L3 = salah tindak) ===")
for n, s in e.muat_sesi(d).items():
    ev = e.kejadian_dari_pcap(Path(d, 'pcap', n + '.pcap'), cfg, pen, s)
    for mode in "ABCD":
        aksi = e.jalankan_mode(ev, a, mode, cfg, s)[0]
        print(n, mode, "L%d" % aksi.get(s['normal'][0], 0))
PY
