"""Latih XGBoost. Pemisahan latih/uji berdasarkan SESI, bukan acak per baris.

Memisahkan per sesi mencegah kebocoran: flow dari satu serangan yang sama tidak
boleh ada di latih sekaligus uji (Arp dkk. 2022). Peran sesi diatur di manifes:
'latih' untuk melatih+mengkalibrasi, 'uji'/'live' disimpan untuk evaluasi.
"""
import argparse
import json
from datetime import datetime, timezone

import pandas as pd
import xgboost as xgb

from egr import konfig
from egr.fitur import FITUR, KELAS


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--fitur", default=konfig.AKAR / "data" / "fitur.csv")
    p.add_argument("--keluar", default=konfig.folder_model())
    a = p.parse_args()
    df = pd.read_csv(a.fitur)
    latih = df[df["peran"] == "latih"]
    if latih.empty:
        raise SystemExit("Tidak ada sesi berperan 'latih'. Rekam dulu sesi pelatihan.")
    y = latih["label"].map(KELAS.index)
    kelas_ada = sorted(y.unique())
    if len(kelas_ada) < len(KELAS):
        kurang = [KELAS[i] for i in range(len(KELAS)) if i not in kelas_ada]
        raise SystemExit(f"Data latih belum punya semua kelas. Kurang: {kurang}")

    # Bobot menyeimbangkan kelas (biasanya normal jauh lebih banyak)
    frek = y.value_counts()
    bobot = y.map(len(y) / (len(KELAS) * frek)).to_numpy()
    d = xgb.DMatrix(latih[FITUR].to_numpy("float32"), label=y.to_numpy(), weight=bobot,
                    feature_names=FITUR)
    params = {"objective": "multi:softprob", "num_class": len(KELAS), "max_depth": 5,
              "eta": 0.3, "subsample": 0.9, "colsample_bytree": 0.8, "min_child_weight": 3,
              "eval_metric": "mlogloss", "nthread": 4, "seed": 42}
    booster = xgb.train(params, d, num_boost_round=120)

    a.keluar.mkdir(parents=True, exist_ok=True)
    booster.save_model(a.keluar / "model.json")
    (a.keluar / "meta.json").write_text(json.dumps({
        "dibuat": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "fitur": FITUR, "kelas": KELAS,
        "sesi_latih": sorted(latih["sesi"].unique().tolist()),
        "jumlah_latih": int(len(latih))}, indent=2))
    print("Model disimpan ke", a.keluar)
    print("Pentingnya fitur (gain):")
    for f, v in sorted(booster.get_score(importance_type="gain").items(),
                       key=lambda x: -x[1])[:10]:
        print(f"  {f:16} {v:8.1f}")


if __name__ == "__main__":
    main()
