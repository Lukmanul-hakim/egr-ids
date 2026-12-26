"""Inti kebaruan: mengumpulkan 4 bukti per IP sumber lalu memilih tindakan bertingkat.

B1 skor model, B2 ketekunan, B3 kecocokan penjelasan SHAP + konteks, B4 aturan Suricata.
Modul ini murni logika (tanpa jaringan/berkas), dan memakai waktu kejadian, bukan jam
komputer. Karena itu kode yang sama dipakai saat live dan saat evaluasi rekaman.
"""
from collections import defaultdict, deque
from dataclasses import dataclass, field

# Mode pembanding untuk penelitian
MODE = {
    "A": "Suricata saja",
    "B": "ML + ambang skor",
    "C": "ML + ketekunan",
    "D": "Lengkap (berbasis bukti)",
}
TINDAKAN = {0: "catat", 1: "alert_analis", 2: "batasi_laju", 3: "blokir_sementara"}


@dataclass
class Ambang:
    skor_tinggi: float
    skor_sedang: float
    kecocokan: dict            # per kelas: porsi SHAP minimal pada fitur yang diharapkan
    tekun_pendek: dict         # per kelas: jumlah minimal dalam jendela pendek
    tekun_panjang: dict        # per kelas: jumlah minimal dalam jendela panjang

    @classmethod
    def dari_dict(cls, d):
        return cls(**{k: d[k] for k in cls.__dataclass_fields__})


@dataclass
class Keputusan:
    waktu: float
    ip_sumber: str
    level: int
    kelas: str
    alasan: str
    bukti: dict = field(default_factory=dict)

    @property
    def tindakan(self):
        return TINDAKAN[self.level]


class MesinBukti:
    def __init__(self, ambang, mode="D", pendek=30, panjang=600):
        if mode not in MODE:
            raise ValueError(f"mode harus salah satu dari {list(MODE)}")
        self.a, self.mode, self.pendek, self.panjang = ambang, mode, pendek, panjang
        self.curiga = defaultdict(deque)     # ip -> (waktu, kelas, port, skor)
        self.suricata = defaultdict(deque)   # ip -> (waktu, sid, pesan)

    def reset(self, ip=None):
        for d in (self.curiga, self.suricata):
            d.clear() if ip is None else d.pop(ip, None)

    def _buang_lama(self, antrean, t):
        while antrean and antrean[0][0] < t - self.panjang:
            antrean.popleft()

    def _hitung(self, ip, kelas, sejak):
        """Port scan: jumlah PORT BERBEDA. Brute force: jumlah KONEKSI ke layanan.

        Aplikasi yang terus mencoba satu port mati bukan pemindai, jadi menghitung
        port berbeda memisahkan keduanya.
        """
        cocok = [p for (w, k, p, _) in self.curiga[ip] if k == kelas and w >= sejak]
        return len(set(cocok)) if kelas == "port_scan" else len(cocok)

    def alert_suricata(self, t, ip, sid, pesan):
        q = self.suricata[ip]
        q.append((t, sid, pesan))
        self._buang_lama(q, t)
        if self.mode == "A":
            return Keputusan(t, ip, 3, "suricata", f"aturan Suricata {sid}: {pesan}",
                             {"b4_suricata": True, "sid": sid})
        if self.mode in "BC":
            return None
        return Keputusan(t, ip, 1, "suricata", f"hanya aturan Suricata {sid}: {pesan}",
                         {"b4_suricata": True, "sid": sid})

    def flow(self, t, ip, port, skor, kelas, kecocokan=0.0, konteks=True):
        """Nilai satu flow. `kelas` = jenis serangan yang paling mungkin."""
        if self.mode == "A":
            return Keputusan(t, ip, 0, kelas, "mode A tidak memakai ML")
        if skor >= self.a.skor_sedang:
            self.curiga[ip].append((t, kelas, port, skor))
        self._buang_lama(self.curiga[ip], t)

        n_pendek = self._hitung(ip, kelas, t - self.pendek)
        n_panjang = self._hitung(ip, kelas, t - self.panjang)
        tekun_panjang = n_panjang >= self.a.tekun_panjang[kelas]
        b2 = tekun_panjang or n_pendek >= self.a.tekun_pendek[kelas]
        sedang = skor >= self.a.skor_sedang
        tinggi = skor >= self.a.skor_tinggi
        # Skor sedang ikut dihitung bila sudah tekun di jendela panjang (serangan lambat)
        b1 = tinggi or (sedang and tekun_panjang)
        b2 = b2 and sedang
        b3 = kecocokan >= self.a.kecocokan[kelas] and konteks
        self._buang_lama(self.suricata[ip], t)
        b4 = bool(self.suricata[ip])

        if self.mode == "B":
            level = 3 if tinggi else 0
        elif self.mode == "C":
            level = 3 if b1 and b2 else 1 if b1 else 0
        elif b1 and b2:
            level = 3 if (b3 or b4) else 2
        else:
            level = 1 if b1 else 0

        ada = [n for n, v in (("skor ML", b1), ("ketekunan", b2),
                              ("penjelasan cocok", b3 and b1), ("Suricata", b4)) if v]
        return Keputusan(
            t, ip, level, kelas, " + ".join(ada) or "tidak ada bukti kuat",
            {"b1_skor": b1, "b2_ketekunan": b2, "b3_penjelasan": b3, "b4_suricata": b4,
             "skor": round(float(skor), 4), "n_30dtk": n_pendek, "n_10mnt": n_panjang,
             "kecocokan_shap": round(float(kecocokan), 3), "konteks_layanan": konteks})


class PenyaringAlert:
    """Kurangi alert kembar: kirim bila level naik, atau jeda sudah lewat."""

    def __init__(self, jeda):
        self.jeda, self.terakhir = jeda, {}

    def perlu(self, k):
        if k is None or k.level == 0:
            return False
        lama = self.terakhir.get(k.ip_sumber)
        if lama and k.waktu - lama[0] < self.jeda and k.level <= lama[1]:
            return False
        self.terakhir[k.ip_sumber] = (k.waktu, k.level)
        return True

    def reset(self):
        self.terakhir.clear()
