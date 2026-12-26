# Hasil uji internal (jaringan tiruan netns, BUKAN VM) — 25 Des 2026

Diuji di komputer pembangun memakai 2 network namespace terisolasi (penyerang 192.168.56.11,
klien normal .12/.13, target .10) dengan alat yang sama seperti nanti di VM (nmap, hydra,
Suricata, ipset/iptables). Tujuannya **membuktikan kode berjalan utuh**, bukan angka final paper.

## Yang terbukti jalan (end-to-end)
- Tangkap paket -> flow (NFStream) -> skor XGBoost + TreeSHAP -> mesin bukti -> alert JSON -> SOAR.
- Blokir NYATA: saat port scan dari .11, SOAR memasang ipset/iptables dan memblokir .11
  dalam ~1 detik (tunda respons 4-6 ms). Eskalasi L1 -> L3 sesuai bukti.
- Lepas-otomatis (rollback) setelah masa blokir habis: terbukti.
- Whitelist: alert L3 untuk IP whitelist ditolak ("ditolak_whitelist"). Klien normal .12/.13
  tidak pernah diblokir.
- 9 uji unit mesin bukti: lulus semua.

## Evaluasi 4 mode (total "blokir salah" = IP normal yang diblokir, 4 sesi uji)
| Mode | Blokir salah | Recall rata-rata |
|---|---|---|
| A (Suricata saja) | 8 | 0,25 |
| B (ML + ambang)   | 0 | 1,00 |
| C (ML + ketekunan)| 0 | 0,75 |
| D (lengkap)       | 0 | 0,75 |

## Bacaan jujur
- Mode A (hanya tanda tangan) memblokir klien SSH normal dan sering gagal menangkap scan
  -> menegaskan kelemahan IDS konvensional.
- Di lab netns yang SANGAT bersih ini, mode B sudah nyaris sempurna, jadi keunggulan "berbasis
  bukti" (D) atas ambang (B) BELUM tampak di sini. D sedikit lebih konservatif (melewatkan 1
  brute-force lambat karena jumlah flow di bawah ambang ketekunan).
- Keunggulan D dalam menekan blokir salah diperkirakan baru muncul pada lalu lintas VM nyata
  yang lebih berisik. **Angka untuk paper harus diambil dari uji VM, apa adanya** — jangan
  pakai angka netns ini sebagai hasil akhir.
