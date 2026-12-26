# Hasil evaluasi di VM, 26 Des 2026 16:10 WIB (50 sesi uji, 10 per skenario)
Disalin dari output terminal di VM target. CSV asli: egr-target:/opt/egr/data/hasil_evaluasi.csv
Ambang: skor_tinggi 0.5, skor_sedang 0.3 (batas bawah kode), kecocokan port_scan 1.0, brute_force 0.956.
Latih: 1132 flow (normal 494, port_scan 596, brute_force 42). Alert Suricata uji: 518 (egr.rules saja).
"Diblokir" = level >= L2 (batasi laju dan blokir tidak dibedakan).

| skenario | mode | precision | recall | f1 | fpr | mttd_detik | tindakan_buta |
|---|---|---|---|---|---|---|---|
| brute_force | A | 0.78 | 1.0 | 0.85 | 0.25 | 6.22 | 0 |
| brute_force | B | 0.85 | 1.0 | 0.90 | 0.15 | 0.74 | 1.9 |
| brute_force | C/D | 1.00 | 1.0 | 1.00 | 0.00 | 6.97 | 0 |
| brute_force_lambat | A | 0.00 | 0.0 | 0.00 | 1.00 | - | 0 |
| brute_force_lambat | B | 0.57 | 1.0 | 0.70 | 0.50 | 0.85 | 1.6 |
| brute_force_lambat | C/D | 1.00 | 1.0 | 1.00 | 0.00 | 244.18 | 0 |
| normal (hanya FPR bermakna) | A | | | | 0.60 | - | 0 |
| normal | B | | | | 0.15 | - | 0.3 |
| normal | C/D | | | | 0.00 | - | 0 |
| port_scan | A | 0.00 | 0.0 | 0.00 | 0.00 | - | 0 |
| port_scan | B | 0.95 | 1.0 | 0.97 | 0.05 | 0.51 | 0.1 |
| port_scan | C/D | 1.00 | 1.0 | 1.00 | 0.00 | 0.51 | 0 |
| port_scan_lambat | A | 0.00 | 0.0 | 0.00 | 1.00 | - | 0 |
| port_scan_lambat | B | 0.75 | 1.0 | 0.83 | 0.25 | 3.19 | 0 |
| port_scan_lambat | C/D | 1.00 | 1.0 | 1.00 | 0.00 | 18.87 | 0 |

## Level tertinggi per IP-sesi, C vs D (16:12 WIB)
Penyerang: L3 di C dan D pada 40/40 sesi serangan.
IP normal kena L1 (alert saja, tidak diblokir), dari 20 IP-sesi per skenario:
brute C 3 / D 8; brute lambat C 10 / D 20; normal C 3 / D 14; scan C 1 / D 1; scan lambat C 5 / D 20. Total C 22/100, D 63/100.

## Aturan Suricata v2 (26 Des, sore)
Alert pada data uji lama: penyerang 79, IP sah 2 (v1: 82 vs 436). Aturan diubah setelah melihat data ini -> angka akhir harus dari rekaman uji BARU.

## Pilot "sah tapi agresif" (1 sesi per kasus, 2 menit; level tertinggi IP sah .22)
| kasus | A | B | C | D |
|---|---|---|---|---|
| agresif_ssh (login SSH berulang, berhasil) | L3 | L0 | L0 | L1 |
| agresif_monitor (cek 10 port tiap 10 dtk) | L0 | L3 | L3 | L3 |
D tidak lebih baik dari C pada kedua kasus. Pemantau sah perlu whitelist.

## HASIL FINAL (26 Des 20:38 WIB; rekaman uji BARU, aturan Suricata v2, model & ambang lama)
Sumber: egr-target:/opt/egr/data/hasil_final.csv (angka di bawah disalin dari terminal). Data lama di data_vm.lama.*
Total: serangan tertangkap dari 40 | IP-sesi sah salah diblokir dari 100:
A 10/40 | 3 ; B 40/40 | 25 ; C 40/40 | 0 ; D 40/40 | 0.
| skenario | mode | precision | recall | f1 | fpr | mttd_detik |
|---|---|---|---|---|---|---|
| brute_force | A | 1.00 | 1 | 1.00 | 0.00 | 9.01 |
| brute_force | B | 0.83 | 1 | 0.88 | 0.20 | 1.01 |
| brute_force | C,D | 1.00 | 1 | 1.00 | 0.00 | 8.00 |
| brute_force_lambat | A | 0 | 0 | 0 | 0.05 | - |
| brute_force_lambat | B | 0.62 | 1 | 0.73 | 0.45 | 0.87 |
| brute_force_lambat | C,D | 1.00 | 1 | 1.00 | 0.00 | 245.85 |
| normal | A,C,D | - | - | - | 0.00 | - |
| normal | B | - | - | - | 0.10 | - |
| port_scan | A | 0 | 0 | 0 | 0.00 | - |
| port_scan | B | 0.88 | 1 | 0.92 | 0.15 | 1.04 |
| port_scan | C,D | 1.00 | 1 | 1.00 | 0.00 | 1.04 |
| port_scan_lambat | A | 0 | 0 | 0 | 0.10 | - |
| port_scan_lambat | B | 0.72 | 1 | 0.80 | 0.35 | 3.31 |
| port_scan_lambat | C,D | 1.00 | 1 | 1.00 | 0.00 | 18.58 |

## Koreksi mode A (27 Des 2026)
Penyaring di egr/pipeline.py membuang alert port scan (prioritas 3). Setelah diperbaiki dan dihitung ulang
dari rekaman final yang sama, mode A menjadi 30/40 serangan dan tetap 3/100 salah tindak. Port scan 10/10
(MTTD 1,04 detik), port scan lambat 10/10 (MTTD 30,51 detik), brute force lambat tetap 0/10.
Angka mode A sebelum bagian ini memakai penyaring lama. Mode B, C, dan D identik.
