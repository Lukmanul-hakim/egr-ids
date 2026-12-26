#!/bin/bash
# Active Response Wazuh -> teruskan ke SOAR EGR. Dipakai bila respons.pemicu: wazuh.
# Pasang di agen target: /var/ossec/active-response/bin/egr-soar.sh  (chmod 750, milik root:wazuh)
read -r INPUT
echo "$(date) egr-soar dipanggil" >> /var/ossec/logs/active-responses.log
SOAR_URL="${EGR_SOAR_URL:-http://127.0.0.1:8088}"
KUNCI="$(cat /etc/egr/kunci)"
# Wazuh mengirim seluruh alert sebagai JSON; teruskan apa adanya ke webhook SOAR.
PARAMS=$(echo "$INPUT" | /var/ossec/framework/python/bin/python3 -c \
  'import sys,json; a=json.load(sys.stdin)["parameters"]["alert"]; d=a["data"]; d.setdefault("timestamp", a["timestamp"]); print(json.dumps(d))' 2>/dev/null)
[ -z "$PARAMS" ] && exit 0
curl -s -m 5 -H "X-EGR-Kunci: $KUNCI" -H "Content-Type: application/json" \
  -d "$PARAMS" "$SOAR_URL/webhook" >/dev/null 2>&1
exit 0
