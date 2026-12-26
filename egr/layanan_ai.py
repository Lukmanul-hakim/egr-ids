"""Lapisan 3: layanan inferensi AI (FastAPI) dengan penjelasan SHAP.

Jalankan: uvicorn egr.layanan_ai:app --host 127.0.0.1 --port 8001
"""
import time

from fastapi import FastAPI
from pydantic import BaseModel

from .konfig import folder_model
from .model import Penilai

app = FastAPI(title="EGR-IDS AI Engine")
penilai = Penilai(folder_model())
BATAS_SHAP = penilai.ambang["skor_sedang"] if penilai.ambang else 0.0


class Permintaan(BaseModel):
    flows: list[dict[str, float]]


@app.get("/sehat")
def sehat():
    return {"status": "ok", "model": penilai.meta["dibuat"], "kelas": penilai.meta["kelas"]}


@app.post("/skor")
def skor(p: Permintaan):
    mulai = time.perf_counter()
    hasil = penilai.nilai(p.flows, BATAS_SHAP)
    return {"hasil": hasil, "latensi_ms": round((time.perf_counter() - mulai) * 1000, 3)}
