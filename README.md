# EGR-IDS: Respons Bertingkat Berbasis Bukti untuk IDS/IPS Berbasis AI

Prototipe Tugas 4 mata kuliah Cyber Security, S2 Informatika, Universitas Amikom Yogyakarta.

**Penulis:** Lukmanul Hakim dan Sultan Ahmad Haidir. **Dosen:** Dr. Melwin Syafrizal, S.Kom., M.Eng., Ph.D.

Sistem ini mendeteksi port scan dan brute force SSH, termasuk versi lambatnya, lalu memilih respons
bertingkat. IP tidak langsung diblokir hanya karena skor model AI tinggi.

> **Hanya untuk lab terisolasi milik sendiri.** Jangan menjalankan skrip serangan ke jaringan atau
> komputer orang lain.

**Video demo:** https://youtu.be/C2xx6eUwwos

**Isi:** [Cara kerja](#cara-kerja) · [Hasil uji](#hasil-uji) · [Keterbatasan](#keterbatasan) · [Mengulang lab](#mengulang-lab-dengan-2-vm) · [Privasi](#privasi-dan-keamanan) · [Struktur](#struktur-repo)

## Cara kerja

```mermaid
flowchart LR
  A[VM penyerang] -->|lalu lintas| B[Lapisan 1<br>Suricata + penangkap paket]
  B --> C[Lapisan 2<br>NFStream: fitur per koneksi]
  C --> D[Lapisan 3<br>FastAPI + XGBoost + SHAP]
  D --> E[Mesin bukti<br>level L0 sampai L3]
  B -->|alert Suricata| E
  E -->|alerts.json| F[Lapisan 4<br>Wazuh + MITRE ATT&CK]
  F -->|active response| G[Lapisan 5<br>SOAR: ipset/iptables]
  G <--> H[Dasbor analis]
```

| Bukti | Arti |
|---|---|
| B1 Skor model | Seberapa mencurigakan satu koneksi menurut XGBoost |
| B2 Ketekunan | Seberapa sering IP itu mencurigakan dalam 30 detik dan 10 menit |
| B3 Kecocokan penjelasan | Apakah fitur utama SHAP cocok dengan ciri serangannya |
| B4 Suricata | Apakah aturan Suricata ikut memicu |

| Level | Syarat | Tindakan |
|---|---|---|
| L0 | Tidak ada bukti kuat | Catat |
| L1 | Hanya skor, atau hanya Suricata | Alert ke analis |
| L2 | Skor + ketekunan | Batasi laju 5 menit |
| L3 | Skor + ketekunan + (B3 atau B4) | Blokir 10 menit, lalu lepas otomatis |

Whitelist, keputusan analis, dan bentuk alert JSON dijelaskan di
[docs/PLAYBOOK_RESPONS.md](docs/PLAYBOOK_RESPONS.md).

Empat mode dibandingkan pada rekaman yang sama: **A** Suricata saja, **B** AI + ambang skor,
**C** AI + ketekunan, **D** lengkap (empat bukti).

## Hasil uji

Diuji di 2 VM pada 26 Desember 2026: 50 sesi (10 per skenario), terdiri dari 40 sesi serangan dan
100 pengamatan IP sah (2 IP sah × 50 sesi). "Ditindak" berarti mencapai L2 atau L3.

| Mode | Serangan ditindak | IP sah salah ditindak |
|---|---|---|
| A: Suricata saja | 30 dari 40 | 3 dari 100 |
| B: AI + ambang | 40 dari 40 | 25 dari 100 |
| C: AI + ketekunan | 40 dari 40 | 0 dari 100 |
| D: lengkap | 40 dari 40 | 0 dari 100 |

Rata-rata per skenario. MTTD adalah detik dari awal serangan sampai tindakan pertama.

| Skenario | Mode | Precision | Recall | F1 | FPR | MTTD (detik) |
|---|---|---|---|---|---|---|
| Brute force | A | 1,00 | 1,00 | 1,00 | 0,00 | 9,01 |
| | B | 0,83 | 1,00 | 0,88 | 0,20 | 1,01 |
| | C dan D | 1,00 | 1,00 | 1,00 | 0,00 | 8,00 |
| Brute force lambat | A | 0,00 | 0,00 | 0,00 | 0,05 | - |
| | B | 0,62 | 1,00 | 0,73 | 0,45 | 0,87 |
| | C dan D | 1,00 | 1,00 | 1,00 | 0,00 | 245,85 |
| Port scan | A | 1,00 | 1,00 | 1,00 | 0,00 | 1,04 |
| | B | 0,88 | 1,00 | 0,92 | 0,15 | 1,04 |
| | C dan D | 1,00 | 1,00 | 1,00 | 0,00 | 1,04 |
| Port scan lambat | A | 0,93 | 1,00 | 0,95 | 0,10 | 30,51 |
| | B | 0,72 | 1,00 | 0,80 | 0,35 | 3,31 |
| | C dan D | 1,00 | 1,00 | 1,00 | 0,00 | 18,58 |
| Normal saja | A, C, D | - | - | - | 0,00 | - |
| | B | - | - | - | 0,10 | - |

> **Koreksi 27 Desember 2026:** versi awal menulis 10 dari 40 untuk mode A. Alert port scan Suricata
> terbuang oleh penyaring prioritas di `egr/pipeline.py`. Setelah diperbaiki dan dihitung ulang dari
> rekaman yang sama, mode A menjadi 30 dari 40. Mode B, C, dan D tidak berubah. Video demo dibuat
> sebelum koreksi ini.

Data per sesi ada di [hasil/hasil_final.csv](hasil/hasil_final.csv). Catatan lengkap, termasuk hasil
sebelum aturan Suricata diubah, ada di [hasil/hasil_evaluasi_vm.md](hasil/hasil_evaluasi_vm.md).

### MTTR (waktu respons)

MTTR di sini adalah jeda dari alert dibuat sampai SOAR membatasi atau memblokir IP, lewat Wazuh. Datanya
dari log percobaan langsung di VM, terpisah dari 50 sesi di atas.

| Serangan | Jumlah tindakan | Rata-rata | Median | Rentang |
|---|---|---|---|---|
| Port scan | 5 | 1,19 detik | 1,22 detik | 0,24 sampai 2,03 detik |
| Brute force | 2 (dari 1 serangan) | 0,37 detik | 0,37 detik | 0,20 sampai 0,54 detik |
| Semua | 7 | 0,96 detik | 1,11 detik | 0,20 sampai 2,03 detik |

Satu tindakan lain (207,08 detik) **tidak dihitung**, karena terjadi saat sambungan Wazuh ke SOAR masih
diperbaiki. Semua baris, termasuk yang dikeluarkan, ada di [hasil/mttr_langsung.csv](hasil/mttr_langsung.csv).

Rantai otomatis dari deteksi sampai Wazuh juga dicoba langsung di VM. Tangkapan layar ini diambil
sebelum model dilatih ulang. IP `.1` di dalamnya adalah komputer analis yang sah, jadi alert L1
untuk IP itu adalah alarm palsu.

![Kejadian EGR-IDS di Wazuh](hasil/gambar/wazuh-events.png)

## Keterbatasan

- **D tidak terbukti lebih baik dari C.** Pada metrik ini hasil keduanya pasti sama, karena C dan D
  sama-sama bertindak saat skor dan ketekunan terpenuhi. B3 dan B4 hanya membedakan L2 dari L3 dan
  menambah alert L1. Pada evaluasi awal, D lebih berisik: 63 dari 100 pengamatan IP sah mendapat
  alert L1, sedangkan pada C 22 dari 100.
- **Suricata hanya memakai 3 aturan lokal** (`egr.rules`), tanpa ET Open. Hasil mode A tidak mewakili
  kemampuan Suricata secara umum.
- **Aturan Suricata diubah dari v1 ke v2** setelah hasil awal terlihat, karena v1 sering memicu pada
  IP sah. Data uji lalu direkam ulang. Model dan ambang tidak dilatih ulang.
- **Pengguna sah yang agresif masih bisa salah diblokir.** Dalam uji kecil (1 sesi per kasus), server
  pemantau yang mengecek 10 port tiap 10 detik mencapai L3 pada mode B, C, dan D. IP seperti ini
  perlu masuk whitelist.
- **Serangan lambat terdeteksi lambat.** Brute force lambat baru ditindak setelah rata-rata 245,85 detik.
- **Metrik deteksi dan MTTD berasal dari pemutaran ulang rekaman**, bukan dari blokir langsung.
- **Data MTTR sedikit:** hanya 7 tindakan dari percobaan langsung, dan hanya satu serangan brute force.
- **Data latih kecil dan dari lab yang sama:** 1.132 koneksi, hanya 42 di antaranya brute force.
  Hasil ini tidak berlaku otomatis untuk jaringan lain.
- **Ambang skor dan kecocokan SHAP dihitung dari sesi latih yang sama,** tanpa data validasi terpisah.
  Skor memakai batas minimal 0,5 dan 0,3. Ambang ketekunan ditentukan penulis, bukan dihitung.
- **Dasbor SOAR memakai HTTP tanpa TLS.** Firewall membatasinya ke IP komputer analis, tetapi sandi
  tetap lewat tanpa enkripsi. Jangan dipakai di luar jaringan host-only.
- **Slowloris belum dievaluasi,** walaupun skrip dan aturannya tersedia.

## Mengulang lab dengan 2 VM

Kode ditulis untuk alamat IP, nama pengguna, dan nama antarmuka di bawah ini. Pakai nilai yang sama
agar tidak perlu mengubah skrip. Hasil Anda bisa sedikit berbeda karena lalu lintasnya direkam ulang.

### 1. Siapkan VM

Laptop yang dipakai: Windows, Intel i5-1135G7, RAM 24 GB, VirtualBox.

| | egr-target | egr-attacker |
|---|---|---|
| Sistem | Ubuntu Server 24.04 | Ubuntu Server 24.04 |
| Pengguna | `labuser` | `labuser` |
| RAM / CPU / disk | 12 GB / 4 / 50 GB | 3 GB / 2 / 50 GB |
| Adaptor 1 (`enp0s3`) | NAT | NAT |
| Adaptor 2 (`enp0s8`) | Host-only | Host-only |
| IP host-only | 192.168.56.10 | 192.168.56.20, .21, .22 |

Komputer Windows memakai 192.168.56.1. IP `.20` adalah penyerang, sedangkan `.21` dan `.22` menjadi
pengguna sah. Jika target macet, turunkan CPU ke 2.

Pasang OpenSSH server saat instalasi Ubuntu. Lalu atur IP tetap di `/etc/netplan/` pada tiap VM.
Contoh bagian `enp0s8` untuk **egr-attacker**:

```yaml
    enp0s8:
      dhcp4: false
      addresses: [192.168.56.20/24, 192.168.56.21/24, 192.168.56.22/24]
```

Di **egr-target**, isi `addresses` cukup `[192.168.56.10/24]`. Terapkan dengan `sudo netplan apply`.

### 2. Pasang alat di egr-attacker

```bash
sudo apt update
sudo apt install -y nmap hydra curl openssh-server
ping -c 3 192.168.56.10
```

### 3. Pasang sistem di egr-target

Folder harus bernama `egr` di `/home/labuser`, karena skrip rekam mencarinya di sana.

```bash
sudo apt update && sudo apt install -y git
cd ~
git clone https://github.com/Lukmanul-hakim/egr-ids.git egr
cd egr
sudo bash deploy/pasang_vm_target.sh
```

Buka `/etc/suricata/suricata.yaml`, lalu samakan empat bagian yang ada di
[deploy/suricata/suricata-snippet.yaml](deploy/suricata/suricata-snippet.yaml). Setelah itu:

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo systemctl enable --now nginx
sudo systemctl enable suricata && sudo systemctl restart suricata
```

Baris terakhir `suricata -T` harus berisi "successfully loaded".

### 4. Buat SSH tanpa sandi dua arah

Skrip rekam membutuhkannya. Di **egr-target**:

```bash
ssh-keygen -t ed25519
ssh-copy-id labuser@192.168.56.20
```

Di **egr-attacker**:

```bash
ssh-keygen -t ed25519
ssh-copy-id labuser@192.168.56.10
```

Kosongkan *passphrase* (tekan Enter). Kunci ini hanya untuk lab.

### 5. Rekam data

Di **egr-target**. Dengan `RONDE=10`, skrip merekam 55 sesi (5 latih dan 50 uji) selama sekitar
2,5 jam. Tanpa `RONDE`, skrip hanya merekam 2 ronde.

```bash
cd ~/egr
sudo RONDE=10 bash lab/rekam_semua.sh
```

Tunggu tulisan `SELESAI`. Hasilnya ada di `/home/labuser/data_vm`.

### 6. Latih model dan evaluasi

Model tidak disertakan di repo, jadi langkah ini wajib sebelum sistem dijalankan. Di **egr-target**:

```bash
cd /opt/egr
sudo venv/bin/python -m ml.siapkan_data --data /home/labuser/data_vm
sudo venv/bin/python -m ml.latih
sudo venv/bin/python -m ml.kalibrasi
for p in /home/labuser/data_vm/pcap/uji_*.pcap; do sudo bash lab/suricata_pcap.sh "$p"; done
sudo venv/bin/python -m ml.evaluasi --data /home/labuser/data_vm
sudo venv/bin/python -m ml.grafik
```

Hasil per sesi ada di `/opt/egr/data/hasil_evaluasi.csv` dan grafik di `/opt/egr/data/grafik/`.

Untuk meniru urutan hasil final kami, jalankan langkah 5 sekali lagi. Lalu ulangi hanya perintah
`suricata_pcap.sh` dan `ml.evaluasi`, tanpa melatih ulang.

### 7. Pasang Wazuh

Kami memakai Wazuh 4.14.12, dengan semua komponen di egr-target:

```bash
cd ~
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash wazuh-install.sh -a
sudo bash ~/egr/deploy/wazuh/pasang_wazuh.sh
```

Pemasang menampilkan sandi admin Wazuh. Simpan sendiri dan jangan masukkan ke repo.

Jika `wazuh-indexer` atau `wazuh-manager` gagal hidup karena waktu habis, jalankan
`sudo systemctl edit <nama-layanan>`, isi dua baris berikut, lalu hidupkan lagi:

```ini
[Service]
TimeoutStartSec=900
```

### 8. Jalankan dan coba

Di **egr-target**:

```bash
sudo systemctl enable egr-ai egr-soar egr-pipeline
sudo systemctl restart egr-ai egr-soar egr-pipeline
systemctl is-active suricata egr-ai egr-soar egr-pipeline wazuh-manager
sudo cat /etc/egr/kunci
```

Buka dari Windows:

- Dasbor SOAR: `http://192.168.56.10:8088`. Nama pengguna bebas, sandinya isi `/etc/egr/kunci`.
- Wazuh: `https://192.168.56.10`. Cari `rule.groups:egr` di Threat Hunting > Events.

Jalankan serangan dari **egr-attacker**:

```bash
nmap -T4 -n -Pn --top-ports 300 192.168.56.10
```

Periksa di **egr-target** bahwa `192.168.56.20` ada di daftar blokir:

```bash
sudo ipset list egr_blokir
```

Skenario lain ada di `lab/serangan.sh`. Sebelum mencoba serangan berikutnya, kosongkan keadaan:

```bash
curl -s -X POST -H "X-Egr-Kunci: $(sudo cat /etc/egr/kunci)" http://127.0.0.1:8088/reset
```

### Uji unit

Bisa dijalankan tanpa VM. Uji ini memeriksa logika bukti dan level respons.

```bash
python3 -m venv venv && venv/bin/pip install -r requirements.txt pytest
venv/bin/python -m pytest tests/
```

## Privasi dan keamanan

- Semua lalu lintas dibuat di lab. Tidak ada data pengguna sungguhan, dan IP di repo adalah IP privat lab.
- Rekaman PCAP, log, model, kunci, dan sandi tidak disertakan. `.gitignore` ikut mencegahnya terunggah.
- `lab/daftar/` berisi daftar kata umum untuk simulasi, bukan sandi akun kami.
- Jika sistem dipakai dengan data nyata, alamat IP dan nama pengguna dapat termasuk data pribadi menurut
  UU PDP No. 27/2022. Log perlu disamarkan sebelum dibagikan. Prototipe ini belum menyamarkannya otomatis.

## Struktur repo

```
config/     pengaturan (IP, mode, whitelist, lama blokir)
egr/        kode inti: fitur, model, mesin bukti, pipeline, SOAR, dasbor
ml/         siapkan data, latih, kalibrasi, evaluasi, grafik
lab/        rekam data, simulasi serangan, lalu lintas normal
deploy/     pemasangan, Suricata, Wazuh, systemd
docs/       playbook respons bertingkat
hasil/      hasil uji di VM dan uji awal di container
tests/      uji unit
dev/        lab tiruan satu komputer untuk pengembangan
```

`hasil/uji_awal_container.md` hanya membuktikan kode berjalan. Angkanya bukan hasil akhir.

Pada `dev/`, sandi akun lab sekali pakai diisi lewat variabel `EGR_SSH_SANDI`.

## Video demo

[Tonton video demo di YouTube](https://youtu.be/C2xx6eUwwos)
