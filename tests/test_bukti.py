"""Uji logika mesin bukti dan respons bertingkat (tanpa jaringan)."""
from egr.bukti import Ambang, MesinBukti, PenyaringAlert

A = Ambang(
    skor_tinggi=0.8, skor_sedang=0.4,
    kecocokan={"port_scan": 0.5, "brute_force": 0.5},
    tekun_pendek={"port_scan": 3, "brute_force": 3},
    tekun_panjang={"port_scan": 5, "brute_force": 5},
)


def m(mode):
    return MesinBukti(A, mode, pendek=30, panjang=600)


def test_satu_skor_tinggi_tanpa_ketekunan_tidak_blokir_di_D():
    # Satu koneksi berskor tinggi saja -> hanya alert (L1), bukan blokir.
    k = m("D").flow(100.0, "10.0.0.9", 80, skor=0.95, kelas="port_scan", kecocokan=0.9)
    assert k.level == 1


def test_mode_B_blokir_pada_skor_tinggi_saja():
    k = m("B").flow(100.0, "10.0.0.9", 80, skor=0.95, kelas="port_scan", kecocokan=0.0)
    assert k.level == 3


def test_port_scan_tekun_naik_ke_L3():
    mesin = m("D")
    last = None
    for i in range(6):  # 6 port berbeda dalam jendela pendek
        last = mesin.flow(100.0 + i, "10.0.0.9", 1000 + i, skor=0.9,
                          kelas="port_scan", kecocokan=0.9)
    assert last.level == 3 and last.bukti["b3_penjelasan"]


def test_penjelasan_tidak_cocok_turun_ke_L2():
    mesin = m("D")
    k = None
    for i in range(6):
        k = mesin.flow(100.0 + i, "10.0.0.9", 1000 + i, skor=0.9,
                       kelas="port_scan", kecocokan=0.1)  # SHAP tak cocok
    assert k.level == 2  # ada skor+ketekunan, tapi tanpa B3/B4 -> batasi saja


def test_serangan_lambat_skor_sedang_jendela_panjang():
    mesin = m("D")
    k = None
    for i in range(6):  # tersebar 60 detik: lolos jendela pendek, kena jendela panjang
        k = mesin.flow(100.0 + i * 10, "10.0.0.9", 22, skor=0.5,  # skor SEDANG
                       kelas="brute_force", kecocokan=0.9, konteks=True)
    assert k.level == 3, k.bukti


def test_brute_force_konteks_port_salah_tidak_cocok_B3():
    mesin = m("D")
    k = None
    for i in range(6):
        k = mesin.flow(100.0 + i, "10.0.0.9", 8080, skor=0.9,
                       kelas="brute_force", kecocokan=0.9, konteks=False)  # bukan port login
    assert k.bukti["b3_penjelasan"] is False and k.level == 2


def test_whitelist_level_nol_tidak_memicu_alert():
    s = PenyaringAlert(jeda=60)
    k = m("D").flow(100.0, "10.0.0.9", 80, skor=0.1, kelas="port_scan")
    assert k.level == 0 and not s.perlu(k)


def test_penyaring_tahan_banjir_tapi_lolos_eskalasi():
    s = PenyaringAlert(jeda=60)
    mesin = m("B")
    k1 = mesin.flow(100.0, "10.0.0.9", 80, skor=0.95, kelas="port_scan")
    assert s.perlu(k1)                       # pertama lolos
    assert not s.perlu(k1)                   # kembar langsung ditahan
    k2 = mesin.flow(100.0, "10.0.0.9", 80, skor=0.95, kelas="port_scan")
    assert not s.perlu(k2)                   # dalam jeda, level sama -> tahan


def test_mode_A_abaikan_ml_hanya_suricata():
    mesin = m("A")
    assert mesin.flow(100.0, "10.0.0.9", 80, skor=0.99, kelas="port_scan").level == 0
    assert mesin.alert_suricata(100.0, "10.0.0.9", 1000002, "scan").level == 3


def test_alert_port_scan_lokal_tidak_dibuang():
    """Aturan port scan lokal berprioritas 3, tetapi harus tetap sampai ke mesin bukti."""
    import json

    from egr.pipeline import baca_alert_suricata

    def baris(sid):
        return json.dumps({"timestamp": "2026-12-26T10:54:38.589567+0000", "event_type": "alert",
                           "src_ip": "192.168.56.20", "dest_ip": "192.168.56.10",
                           "alert": {"signature_id": sid, "signature": "x", "severity": 3}},
                          separators=(",", ":"))

    assert baca_alert_suricata(baris(1000002), "192.168.56.10")["ip"] == "192.168.56.20"
    assert baca_alert_suricata(baris(2210000), "192.168.56.10") is None
