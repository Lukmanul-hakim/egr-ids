"""Ubah PCAP lab + manifes sesi menjadi tabel fitur berlabel.

Label diambil dari KEBENARAN LAPANGAN lab (IP penyerang dan waktu mulai serangan),
bukan dari tebakan. PCAP diproses dengan egr.aliran -> fitur yang SAMA PERSIS seperti
saat live, agar tidak ada perbedaan pelatihan vs penerapan.
"""
import argparse
import json
from pathlib import Path

import pandas as pd

from egr import aliran, fitur, konfig


def label(d, sesi):
    """normal / port_scan / brute_force untuk satu flow."""
    if d["ip_sumber"] in sesi["normal"]:
        return "normal"
    if d["ip_sumber"] in sesi["penyerang"]:
        mulai = sesi.get("serangan_mulai")
        if mulai and d["selesai"] < mulai:
            return "normal"   # lalu lintas sebelum serangan dimulai = normal
        return sesi["skenario"]
    return None               # IP tak dikenal: dibuang agar label bersih


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data", default=konfig.AKAR / "data")
    p.add_argument("--keluar", default=konfig.AKAR / "data" / "fitur.csv")
    a = p.parse_args()
    cfg = konfig.muat()
    sesi = {}
    for baris in Path(a.data, "sesi.jsonl").read_text().splitlines():
        s = json.loads(baris)
        sesi[s["sesi"]] = s

    baris = []
    for pcap in sorted(Path(a.data, "pcap").glob("*.pcap")):
        s = sesi.get(pcap.stem)
        if not s:
            print("lewati (tak ada di manifes):", pcap.name)
            continue
        n = 0
        for d in aliran.baca(pcap, cfg):
            y = label(d, s)
            if y is None:
                continue
            baris.append({**{f: d[f] for f in fitur.FITUR}, "label": y,
                          "sesi": s["sesi"], "peran": s["peran"], "port": d["port_tujuan"]})
            n += 1
        print(f"{pcap.name}: {n} flow ({s['skenario']}, peran {s['peran']})")
    df = pd.DataFrame(baris)
    Path(a.keluar).parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(a.keluar, index=False)
    print("\nTotal:", len(df), "flow ->", a.keluar)
    print(df.groupby(["peran", "label"]).size())


if __name__ == "__main__":
    main()
