"""Hitung ambang dari sesi berperan "latih" (sesi yang SAMA dengan data pelatihan model).

Tidak ada sesi validasi terpisah; ini keterbatasan yang ditulis di README.

- skor_tinggi: skor terkecil yang menjaga false positive rate normal <= target (minimal 0.5).
- skor_sedang: persentil ke-90 skor normal (lampu kuning, minimal 0.3).
- kecocokan[kelas]: persentil ke-10 kecocokan SHAP pada serangan ASLI kelas itu.
- tekun_pendek/panjang: angka TETAP yang ditentukan penulis, tidak dihitung dari data.
Hasil -> models/ambang.json. Jika data tak cukup, pakai nilai aman + beri peringatan.
"""
import argparse
import json

import numpy as np
import pandas as pd

from egr import konfig
from egr.fitur import FITUR_DIHARAPKAN, KELAS
from egr.model import Penilai


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--fitur", default=konfig.AKAR / "data" / "fitur.csv")
    p.add_argument("--fpr", type=float, default=0.01, help="target FPR maksimum pada validasi")
    p.add_argument("--model", default=konfig.folder_model())
    a = p.parse_args()
    df = pd.read_csv(a.fitur)
    val = df[df["peran"] == "latih"].reset_index(drop=True)
    pen = Penilai(a.model)
    hasil = pen.nilai(val.to_dict("records"), batas_shap=0.0)
    skor = np.array([h["skor"] for h in hasil])
    cocok = np.array([h["kecocokan"] for h in hasil])
    pred = np.array([h["kelas"] for h in hasil])
    y = val["label"].to_numpy()

    s_normal = skor[y == "normal"]
    tinggi = float(np.quantile(s_normal, 1 - a.fpr)) if len(s_normal) else 0.9
    tinggi = min(max(tinggi, 0.5), 0.995)
    sedang = float(np.quantile(s_normal, 0.90)) if len(s_normal) else 0.5
    sedang = min(max(sedang, 0.3), tinggi - 0.05)

    kecocokan, peringatan = {}, []
    for kelas in KELAS:
        if kelas == "normal":
            continue
        m = (y == kelas) & (pred == kelas) & (skor >= sedang)
        if m.sum() >= 20:
            kecocokan[kelas] = float(np.quantile(cocok[m], 0.10))
        else:
            kecocokan[kelas] = 0.5
            peringatan.append(f"kecocokan[{kelas}] default 0.5 (hanya {int(m.sum())} contoh)")

    # Ketekunan: default konservatif; bisa ditimpa manual bila perlu
    ambang = {
        "skor_tinggi": round(tinggi, 4), "skor_sedang": round(sedang, 4),
        "kecocokan": {k: round(v, 3) for k, v in kecocokan.items()},
        "tekun_pendek": {"port_scan": 8, "brute_force": 5},
        "tekun_panjang": {"port_scan": 15, "brute_force": 10},
        "catatan_fpr_validasi": a.fpr, "peringatan": peringatan}
    (a.model / "ambang.json").write_text(json.dumps(ambang, ensure_ascii=False, indent=2))
    print(json.dumps(ambang, ensure_ascii=False, indent=2))
    for w in peringatan:
        print("PERINGATAN:", w)


if __name__ == "__main__":
    main()
