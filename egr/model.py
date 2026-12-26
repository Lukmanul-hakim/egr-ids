"""Memuat model dan menghitung skor + SHAP."""
import json

import numpy as np
import xgboost as xgb


from .fitur import FITUR, FITUR_DIHARAPKAN, KELAS

_IDX_HARAP = {k: [FITUR.index(f) for f in sorted(v)] for k, v in FITUR_DIHARAPKAN.items()}


class Penilai:
    def __init__(self, folder):
        self.booster = xgb.Booster()
        self.booster.load_model(folder / "model.json")
        self.booster.set_param({"nthread": 1})  # batch kecil: 1 thread lebih cepat
        self.meta = json.loads((folder / "meta.json").read_text())
        if self.meta["fitur"] != FITUR or self.meta["kelas"] != KELAS:
            raise RuntimeError("Model dilatih dengan fitur/kelas berbeda. Latih ulang.")
        p = folder / "ambang.json"
        self.ambang = json.loads(p.read_text()) if p.exists() else None

    @staticmethod
    def matriks(daftar):
        return np.array([[float(d[f]) for f in FITUR] for d in daftar], dtype=np.float32)

    def probabilitas(self, X):
        return self.booster.inplace_predict(X)

    def shap(self, X):
        """TreeSHAP bawaan XGBoost: bentuk (n, kelas, fitur+1)."""
        return self.booster.predict(
            xgb.DMatrix(X, feature_names=FITUR), pred_contribs=True, strict_shape=True)

    def nilai(self, daftar, batas_shap=0.0):
        """Skor tiap flow. SHAP hanya dihitung bila skor >= batas_shap (hemat latensi)."""
        if not daftar:
            return []
        X = self.matriks(daftar)
        P = self.probabilitas(X)
        skor = 1.0 - P[:, 0]
        jenis = 1 + P[:, 1:].argmax(axis=1)
        hasil = [{"skor": float(s), "kelas": KELAS[k], "kecocokan": 0.0, "kontributor": []}
                 for s, k in zip(skor, jenis)]
        pilih = np.flatnonzero(skor >= batas_shap)
        if len(pilih):
            S = self.shap(X[pilih])
            for baris, i in enumerate(pilih):
                kelas = KELAS[jenis[i]]
                positif = np.clip(S[baris, jenis[i], :-1], 0, None)
                total = positif.sum()
                if total > 0:
                    hasil[i]["kecocokan"] = float(positif[_IDX_HARAP[kelas]].sum() / total)
                hasil[i]["kontributor"] = [
                    {"fitur": FITUR[j], "nilai": float(X[i, j]), "shap": round(float(positif[j]), 4)}
                    for j in positif.argsort()[::-1][:3] if positif[j] > 0]
        return hasil
