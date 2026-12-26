#!/usr/bin/env bash
# Menghubungkan EGR-IDS ke Wazuh manager (all-in-one) di VM target. Jalankan: sudo bash pasang_wazuh.sh
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Jalankan dengan sudo."; exit 1; }

cat > /var/ossec/etc/rules/egr_rules.xml <<'ATURAN'
<!-- Aturan Wazuh untuk alert EGR-IDS (dibaca dari /var/log/egr/alerts.json).
     Wazuh otomatis mengurai JSON; field tersedia sebagai egr.level, egr.serangan, dst.
     Pasang: salin ke /var/ossec/etc/rules/egr_rules.xml di Wazuh manager, lalu restart.
     Grup aturan lokal mulai 100100. -->
<group name="egr,ids,">
  <rule id="100100" level="0">
    <decoded_as>json</decoded_as>
    <field name="egr.jenis">keputusan</field>
    <description>EGR-IDS: kejadian keputusan</description>
  </rule>

  <rule id="100101" level="4">
    <if_sid>100100</if_sid>
    <field name="egr.level">1</field>
    <description>EGR-IDS L1: alert untuk analis - $(egr.serangan) dari $(srcip)</description>
    <group>egr_l1,</group>
  </rule>

  <rule id="100102" level="8">
    <if_sid>100100</if_sid>
    <field name="egr.level">2</field>
    <description>EGR-IDS L2: pembatasan laju - $(egr.serangan) dari $(srcip)</description>
    <group>egr_l2,</group>
  </rule>

  <rule id="100103" level="12">
    <if_sid>100100</if_sid>
    <field name="egr.level">3</field>
    <description>EGR-IDS L3: blokir sementara - $(egr.serangan) dari $(srcip)</description>
    <group>egr_l3,</group>
  </rule>

  <rule id="100104" level="12">
    <if_sid>100103</if_sid>
    <field name="egr.serangan">port_scan</field>
    <description>EGR-IDS L3: blokir sementara - $(egr.serangan) dari $(srcip)</description>
    <group>egr_l3,</group>
    <mitre>
      <id>T1046</id>
    </mitre>
  </rule>

  <rule id="100105" level="12">
    <if_sid>100103</if_sid>
    <field name="egr.serangan">brute_force</field>
    <description>EGR-IDS L3: blokir sementara - $(egr.serangan) dari $(srcip)</description>
    <group>egr_l3,</group>
    <mitre>
      <id>T1110</id>
    </mitre>
  </rule>
</group>
ATURAN
chown wazuh:wazuh /var/ossec/etc/rules/egr_rules.xml
chmod 660 /var/ossec/etc/rules/egr_rules.xml

cat > /var/ossec/active-response/bin/egr-soar.sh <<'RESPONS'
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
RESPONS
chown root:wazuh /var/ossec/active-response/bin/egr-soar.sh
chmod 750 /var/ossec/active-response/bin/egr-soar.sh

if ! grep -q 'EGR-IDS-MULAI' /var/ossec/etc/ossec.conf; then
  cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.sebelum-egr
  cat >> /var/ossec/etc/ossec.conf <<'KONF'

<!-- EGR-IDS-MULAI -->
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/egr/alerts.json</location>
  </localfile>
  <command>
    <name>egr-soar</name>
    <executable>egr-soar.sh</executable>
    <timeout_allowed>no</timeout_allowed>
  </command>
  <active-response>
    <command>egr-soar</command>
    <location>local</location>
    <rules_id>100102,100103,100104,100105</rules_id>
  </active-response>
</ossec_config>
KONF
fi

systemctl restart wazuh-manager
sleep 20
echo "wazuh-manager: $(systemctl is-active wazuh-manager)"
grep -iE 'egr.*(error|warn)|(error|critical).*egr' /var/ossec/logs/ossec.log | tail -n 5 || true
echo "SELESAI"
