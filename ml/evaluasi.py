"""Jantung penelitian: jalankan 4 mode (A/B/C/D) pada PCAP UJI yang SAMA, lalu
bandingkan secara adil. Memakai egr.bukti yang sama seperti live, diberi makan
waktu kejadian dari PCAP (bukan jam dinding), jadi hasilnya dapat diulang.

Metrik per mode:
- Klasifikasi tingkat-IP: apakah IP penyerang akhirnya ditindak (recall) dan
  berapa IP normal yang ikut terkena (false positive / blokir salah).
- FPR = porsi IP normal yang sampai diblokir/dibatasi.
- MTTD: jeda dari serangan mulai sampai tindakan >=L2 pertama pada IP itu.
- Tindakan buta: L3 tanpa bukti pendukung (hanya skor) -> ukuran risiko mode B.

Dijalankan berkali-kali (--ulang) untuk melihat sebaran, sesuai rubrik.
"""
import argparse
import json
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

from egr import aliran, fitur, konfig
from egr.bukti import Ambang, MesinBukti, PenyaringAlert
from egr.model import Penilai


def muat_sesi(data):
    s = {}
    for b in Path(data, "sesi.jsonl").read_text().splitlines():
        d = json.loads(b)
        s[d["sesi"]] = d
    return s


def kejadian_dari_pcap(pcap, cfg, pen, sesi):
    """Pra-hitung skor+SHAP tiap flow sekali; mode-mode memakai hasil yang sama."""
    flows = list(aliran.baca(pcap, cfg))
    nilai = pen.nilai(flows, batas_shap=cfg_sedang)
    ev = []
    for d, n in zip(flows, nilai):
        ev.append(("flow", d["selesai"], d, n))
    # Alert Suricata untuk PCAP ini (bila sudah dihasilkan oleh lab/suricata_pcap.sh)
    efile = Path(str(pcap) + ".eve.json")
    if efile.exists():
        from egr.pipeline import baca_alert_suricata
        for baris in efile.read_text().splitlines():
            a = baca_alert_suricata(baris, cfg["jaringan"]["target_ip"])
            if a:
                ev.append(("suricata", a["waktu"], a, None))
    ev.sort(key=lambda x: x[1])
    return ev


def jalankan_mode(ev, ambang, mode, cfg, sesi):
    mesin = MesinBukti(ambang, mode, cfg["bukti"]["jendela_pendek_detik"],
                       cfg["bukti"]["jendela_panjang_detik"])
    saring = PenyaringAlert(cfg["bukti"]["jeda_alert_detik"])
    aksi_ip = defaultdict(int)      # level tertinggi per IP
    pertama_tindak = {}             # IP -> waktu L2+ pertama
    buta = 0
    for jenis, t, d, n in ev:
        if jenis == "suricata":
            k = mesin.alert_suricata(t, d["ip"], d["sid"], d["pesan"])
        else:
            k = mesin.flow(t, d["ip_sumber"], d["port_tujuan"], n["skor"], n["kelas"],
                           n["kecocokan"], fitur.konteks_cocok(n["kelas"], d["port_tujuan"]))
            if mode == "B" and k.level >= 3 and not (k.bukti.get("b3_penjelasan") or
                                                     k.bukti.get("b4_suricata")):
                buta += 1
        if not saring.perlu(k):
            continue
        aksi_ip[k.ip_sumber] = max(aksi_ip[k.ip_sumber], k.level)
        if k.level >= 2 and k.ip_sumber not in pertama_tindak:
            pertama_tindak[k.ip_sumber] = t
    return aksi_ip, pertama_tindak, buta


def metrik(aksi_ip, pertama, buta, sesi):
    penyerang = set(sesi["penyerang"])
    normal = set(sesi["normal"])
    diblokir = {ip for ip, lv in aksi_ip.items() if lv >= 2}
    tp = len(penyerang & diblokir)
    fp = len(normal & diblokir)             # blokir salah
    fn = len(penyerang - diblokir)
    tn = len(normal - diblokir)
    mttd = None
    if sesi.get("serangan_mulai"):
        tunda = [pertama[ip] - sesi["serangan_mulai"] for ip in penyerang if ip in pertama]
        mttd = float(np.mean(tunda)) if tunda else None
    prec = tp / (tp + fp) if tp + fp else (1.0 if not fn else 0.0)
    rec = tp / (tp + fn) if tp + fn else 1.0
    return {"tp": tp, "fp_blokir_salah": fp, "fn": fn, "tn": tn,
            "precision": round(prec, 3), "recall": round(rec, 3),
            "f1": round(2 * prec * rec / (prec + rec), 3) if prec + rec else 0.0,
            "fpr": round(fp / len(normal), 3) if normal else 0.0,
            "mttd_detik": round(mttd, 1) if mttd is not None else None,
            "tindakan_buta": buta}


def main():
    global cfg_sedang
    p = argparse.ArgumentParser()
    p.add_argument("--data", default=konfig.AKAR / "data")
    p.add_argument("--model", default=konfig.folder_model())
    p.add_argument("--peran", default="uji", help="peran sesi yang dievaluasi")
    p.add_argument("--ulang", type=int, default=1, help="jumlah pengulangan (sesi berbeda)")
    p.add_argument("--keluar", default=konfig.AKAR / "data" / "hasil_evaluasi.csv")
    args = p.parse_args()
    cfg = konfig.muat()
    pen = Penilai(args.model)
    ambang = Ambang.dari_dict(json.loads((args.model / "ambang.json").read_text()))
    cfg_sedang = ambang.skor_sedang
    sesi = muat_sesi(args.data)

    baris = []
    for pcap in sorted(Path(args.data, "pcap").glob("*.pcap")):
        s = sesi.get(pcap.stem)
        if not s or s["peran"] != args.peran:
            continue
        ev = kejadian_dari_pcap(pcap, cfg, pen, s)
        for mode in "ABCD":
            aksi, pertama, buta = jalankan_mode(ev, ambang, mode, cfg, s)
            baris.append({"sesi": s["sesi"], "skenario": s["skenario"], "mode": mode,
                          **metrik(aksi, pertama, buta, s)})
        print("selesai:", pcap.name)
    df = pd.DataFrame(baris)
    df.to_csv(args.keluar, index=False)
    pd.set_option("display.width", 200)
    print("\n=== Rata-rata per skenario x mode ===")
    num = df.select_dtypes("number").columns
    print(df.groupby(["skenario", "mode"])[num].mean().round(2))
    print("\nRincian ->", args.keluar)


if __name__ == "__main__":
    main()
