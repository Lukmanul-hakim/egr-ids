"""Grafik perbandingan mode untuk paper (dari data/hasil_evaluasi.csv)."""
import argparse
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

NAMA = {"A": "A: Suricata", "B": "B: ML+ambang", "C": "C: ML+tekun", "D": "D: Lengkap"}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--csv", default="data/hasil_evaluasi.csv")
    p.add_argument("--keluar", default="data/grafik")
    a = p.parse_args()
    df = pd.read_csv(a.csv)
    df["mode"] = df["mode"].map(NAMA)
    Path(a.keluar).mkdir(parents=True, exist_ok=True)
    for kolom, judul in [("f1", "F1-Score"), ("fp_blokir_salah", "Jumlah IP normal diblokir (blokir salah)"),
                         ("recall", "Recall deteksi"), ("mttd_detik", "MTTD (detik)")]:
        g = df.groupby("mode")[kolom].agg(["mean", "std"]).reindex(NAMA.values())
        fig, ax = plt.subplots(figsize=(6, 3.5))
        ax.bar(g.index, g["mean"], yerr=g["std"].fillna(0), capsize=4, color="#4062a8")
        ax.set_title(judul)
        ax.set_ylabel(judul)
        ax.grid(axis="y", alpha=0.3)
        fig.tight_layout()
        fig.savefig(Path(a.keluar, f"{kolom}.png"), dpi=150)
    print("Grafik ->", a.keluar)


if __name__ == "__main__":
    main()
