#!/usr/bin/env bash
# Rekam seluruh sesi data lab secara otomatis. Jalankan DI VM TARGET: sudo bash rekam_semua.sh
# HANYA untuk lab host-only milik sendiri (penyerang .20 -> target .10).
# Syarat: SSH tanpa sandi labuser dua arah (target->penyerang, penyerang->target),
# dan alamat tambahan .21/.22 di penyerang untuk lalu lintas normal.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "Jalankan dengan sudo."; exit 1; }
T=192.168.56.10; A=192.168.56.20; IFACE=enp0s8
RONDE=${RONDE:-2}
RUMAH=/home/labuser
DATA=$RUMAH/data_vm
jauh() { runuser -u labuser -- ssh -o BatchMode=yes -o ConnectTimeout=8 labuser@$A "$@"; }

echo "[cek] sambungan ke penyerang..."
jauh true || { echo "GAGAL: target belum bisa SSH tanpa sandi ke $A"; exit 1; }
for ip in 192.168.56.21 192.168.56.22; do
  jauh "ssh -b $ip -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8 labuser@$T true" \
    || { echo "GAGAL: penyerang belum bisa SSH tanpa sandi ke target dari $ip"; exit 1; }
done
jauh "command -v nmap hydra curl >/dev/null" || { echo "GAGAL: alat belum lengkap di penyerang"; exit 1; }
curl -s -m 5 -o /dev/null http://$T/ || { echo "GAGAL: web server (nginx) di target tidak jalan"; exit 1; }
runuser -u labuser -- scp -q -r $RUMAH/egr/lab/daftar labuser@$A:~/ || { echo "GAGAL menyalin daftar kata"; exit 1; }

[[ -d $DATA ]] && mv "$DATA" "$DATA.lama.$(date +%s)"
mkdir -p "$DATA/pcap"
# Matikan respons otomatis selama merekam agar penyerang tidak diblokir di tengah sesi
systemctl stop egr-pipeline
ipset flush egr_blokir 2>/dev/null; ipset flush egr_batasi 2>/dev/null
beres() { kill "${TD:-0}" 2>/dev/null; jauh "rm -f /tmp/egr_jalan" 2>/dev/null
          chown -R labuser:labuser "$DATA"; systemctl start egr-pipeline; }
trap beres EXIT
trap 'exit 130' INT TERM

normal_mulai() {
  jauh "touch /tmp/egr_jalan"
  for ip in 192.168.56.21 192.168.56.22; do
    jauh "bash -s" <<ISI &
i=0
while [ -f /tmp/egr_jalan ]; do
  curl -s -m 5 --interface $ip -o /dev/null http://$T/
  curl -s -m 5 --interface $ip -o /dev/null http://$T/index.html
  if [ \$((i % 4)) -eq 0 ]; then ssh -n -b $ip -o BatchMode=yes -o ConnectTimeout=5 labuser@$T uptime >/dev/null 2>&1; fi
  i=\$((i+1)); sleep \$((1 + RANDOM % 3))
done
ISI
  done
}

# rekam <nama> <peran> <skenario> <perintah serangan di penyerang | kosong>
rekam() {
  local nama=$1 peran=$2 sken=$3 cmd=$4 mulai=null penyerang=""
  local pcap=$DATA/pcap/$nama.pcap
  echo "[$(date +%T)] rekam $nama ($sken) ..."
  tcpdump -i $IFACE -U -Z root -w "$pcap" \
    "tcp and not port 443 and not port 8088 and not port 9000 and not (src host $T and dst port 22) and not (dst host $T and src port 22)" 2>/dev/null &
  TD=$!; sleep 2
  normal_mulai
  if [[ -n $cmd ]]; then
    sleep 10; mulai=$(date +%s.%N); penyerang="\"$A\""
    jauh "$cmd >/dev/null 2>&1; true" </dev/null
    sleep 5
  else
    sleep 120
  fi
  jauh "rm -f /tmp/egr_jalan"; wait $(jobs -p | grep -v "^$TD\$") 2>/dev/null
  sleep 7; kill -INT $TD; wait $TD 2>/dev/null
  echo "{\"sesi\": \"$nama\", \"peran\": \"$peran\", \"skenario\": \"$sken\", \"penyerang\": [$penyerang], \"normal\": [\"192.168.56.21\", \"192.168.56.22\"], \"serangan_mulai\": $mulai}" >> "$DATA/sesi.jsonl"
  echo "    ukuran: $(du -h "$pcap" | cut -f1)"
  sleep 5
}

SCAN="nmap -T4 -n -Pn --top-ports 300 $T"
SCAN_LAMBAT="nmap -T1 -n -Pn --scan-delay 2s --max-retries 1 -p 1-150 $T"
BRUTE="hydra -L daftar/pengguna.txt -P daftar/sandi.txt -t 4 -I ssh://$T"
BRUTE_LAMBAT="hydra -L daftar/pengguna.txt -P daftar/sandi.txt -t 1 -W 6 -I ssh://$T"

rekam latih_normal latih normal ""
for n in 1 2; do
  rekam latih_scan$n latih port_scan "$SCAN"
  rekam latih_brute$n latih brute_force "$BRUTE"
done
for n in $(seq 1 "$RONDE"); do
  rekam uji_normal$n uji normal ""
  rekam uji_scan$n uji port_scan "$SCAN"
  rekam uji_scan_lambat$n uji port_scan_lambat "$SCAN_LAMBAT"
  rekam uji_brute$n uji brute_force "$BRUTE"
  rekam uji_brute_lambat$n uji brute_force_lambat "$BRUTE_LAMBAT"
done
echo "SELESAI. $(wc -l < "$DATA/sesi.jsonl") sesi di $DATA"
