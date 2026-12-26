#!/usr/bin/env bash
# Membuat lab tiruan di satu komputer memakai network namespace (bukan VM).
# Hanya untuk pengujian internal kode EGR-IDS. target=192.168.56.10 korban=10, penyerang=11.
set -euo pipefail
# Sandi akun lab sekali pakai, tentukan sendiri: export EGR_SSH_SANDI=...
if [[ "${1:-up}" == up ]]; then : "${EGR_SSH_SANDI:?isi dulu: export EGR_SSH_SANDI=...}"; fi
A=egr_atk; T=egr_tgt
case "${1:-up}" in
up)
  ip netns add $T; ip netns add $A
  ip link add veth_t type veth peer name veth_a
  ip link set veth_t netns $T; ip link set veth_a netns $A
  ip -n $T addr add 192.168.56.10/24 dev veth_t; ip -n $T link set veth_t up; ip -n $T link set lo up
  ip -n $A addr add 192.168.56.11/24 dev veth_a; ip -n $A link set veth_a up; ip -n $A link set lo up
  # Layanan di korban
  ip netns exec $T mkdir -p /run/sshd
  printf 'labuser:x:2000:2000::/home/labuser:/bin/bash\n' ; useradd -M -s /bin/bash labuser 2>/dev/null || true
  echo "labuser:$EGR_SSH_SANDI" | chpasswd
  ip netns exec $T /usr/sbin/sshd -o PidFile=/run/egr_sshd.pid -o PasswordAuthentication=yes \
     -o UsePAM=no -o ListenAddress=192.168.56.10 2>/dev/null || ip netns exec $T /usr/sbin/sshd 2>/dev/null || true
  mkdir -p /var/www/egr; echo '<h1>Lab target</h1>' >/var/www/egr/index.html
  ip netns exec $T bash -c 'cd /var/www/egr && python3 -m http.server 80 --bind 192.168.56.10 >/tmp/egr_web.log 2>&1 &'
  sleep 1
  echo "up"; ip netns exec $A ping -c1 -W2 192.168.56.10 >/dev/null && echo "ping OK"
  ip netns exec $A bash -c 'curl -s -o /dev/null -w "web %{http_code}\n" http://192.168.56.10/'
  ;;
down)
  ip netns pids $T 2>/dev/null | xargs -r kill 2>/dev/null || true
  ip netns pids $A 2>/dev/null | xargs -r kill 2>/dev/null || true
  ip netns del $T 2>/dev/null || true; ip netns del $A 2>/dev/null || true
  echo "down" ;;
esac
