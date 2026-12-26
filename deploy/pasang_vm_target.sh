#!/usr/bin/env bash
# Pemasangan SEMUA komponen EGR-IDS di VM target (Ubuntu Server 24.04).
# Jalankan dengan sudo. Idempoten (aman dijalankan ulang).
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Jalankan dengan sudo."; exit 1; }
AKAR="$(cd "$(dirname "$0")/.." && pwd)"

echo "[1/6] Paket sistem..."
apt-get update
apt-get install -y python3-venv suricata nginx-light openssh-server ipset iptables \
  tcpdump jq curl

echo "[2/6] Pengguna & folder..."
id egr &>/dev/null || useradd -r -s /usr/sbin/nologin egr
install -d -o egr -g egr /var/log/egr
mkdir -p /etc/egr
[[ -f /etc/egr/kunci ]] || { head -c16 /dev/urandom | od -An -tx1 | tr -d ' \n' > /etc/egr/kunci; chmod 600 /etc/egr/kunci; }

echo "[3/6] Salin aplikasi ke /opt/egr..."
mkdir -p /opt/egr
(cd "$AKAR" && tar --exclude=data --exclude=.git --exclude=__pycache__ --exclude=venv -cf - .) | tar -xf - -C /opt/egr
python3 -m venv /opt/egr/venv
/opt/egr/venv/bin/pip install -q -r /opt/egr/requirements.txt
chown -R egr:egr /opt/egr/models 2>/dev/null || true

echo "[4/6] Suricata..."
cp "$AKAR/deploy/suricata/egr.rules" /etc/suricata/rules/egr.rules
echo "  -> Sunting /etc/suricata/suricata.yaml sesuai deploy/suricata/suricata-snippet.yaml"

echo "[5/6] systemd..."
cp "$AKAR"/deploy/systemd/*.service /etc/systemd/system/
systemctl daemon-reload

echo "[6/6] Selesai. Langkah manual berikutnya ada di README (bagian 'Menjalankan')."
echo "Kunci SOAR tersimpan di /etc/egr/kunci (dipakai dasbor analis & webhook)."
