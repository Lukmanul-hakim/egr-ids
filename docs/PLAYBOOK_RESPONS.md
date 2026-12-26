# Playbook respons bertingkat

Aturan ini dijalankan oleh `egr/bukti.py` (memilih level) dan `egr/soar.py` (menjalankan tindakan).

| Level | Syarat pada mode D | Tindakan otomatis | Berakhir |
|---|---|---|---|
| L0 | Tidak ada bukti kuat | Dicatat di `flows.jsonl` | - |
| L1 | Hanya skor tinggi, atau hanya aturan Suricata | Alert masuk antrean analis | - |
| L2 | Skor + ketekunan | Koneksi TCP baru dibatasi 6 per menit | Otomatis, 5 menit |
| L3 | Skor + ketekunan + (penjelasan cocok atau Suricata) | IP diblokir dengan ipset/iptables | Otomatis, 10 menit |

## Pengaman

- IP di `respons.whitelist` (`config/config.yaml`) tidak pernah dibatasi atau diblokir.
- Alert dengan level sama dari IP sama tidak diulang dalam 60 detik.
- Semua tindakan ditulis ke `/var/log/egr/soar.json` agar bisa diaudit.

## Pilihan analis di dasbor (Human-in-the-Loop)

| Tombol | Akibat |
|---|---|
| Setujui | IP diblokir atas nama analis |
| Batalkan | Blokir atau pembatasan dilepas |
| Salah deteksi | Blokir dilepas dan IP masuk whitelist sementara |

## Bentuk alert JSON

Satu baris per alert di `/var/log/egr/alerts.json`. Ini bentuknya, bukan data hasil uji:

```json
{
  "timestamp": "<waktu ISO 8601>",
  "egr": {
    "jenis": "keputusan",
    "id": "<12 karakter acak>",
    "mode": "D",
    "level": 3,
    "tindakan": "blokir_sementara",
    "serangan": "port_scan",
    "alasan": "<kalimat alasan>",
    "bukti": {"...": "..."},
    "waktu_kejadian": "<waktu ISO 8601>",
    "mitre": {"id": "T1046", "nama": "Network Service Discovery", "taktik": "Discovery"},
    "flow_mulai": "<waktu ISO 8601>",
    "kontributor": ["<fitur>=<nilai> (SHAP +<nilai>)"]
  },
  "srcip": "<IP sumber>",
  "dstip": "192.168.56.10",
  "dstport": "<port>"
}
```

Wazuh membaca berkas ini. Aturan 100101 sampai 100105 (`deploy/wazuh/egr_rules.xml`) memberi level
dan teknik MITRE ATT&CK (T1046 untuk port scan, T1110 untuk brute force), lalu active response
meneruskan alert L2 dan L3 ke SOAR.
