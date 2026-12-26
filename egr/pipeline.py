"""Lapisan 1-2 + mesin bukti: jalan terus sebagai layanan di VM target.

paket -> flow -> skor AI -> bukti -> alert JSON (dibaca Wazuh)
"""
import json
import queue
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path

import requests

from . import aliran, fitur, konfig
from .bukti import Ambang, MesinBukti, PenyaringAlert


def ikuti_suricata(cfg, antre, path="/var/log/suricata/eve.json"):
    """Seperti `tail -F` untuk alert Suricata."""
    f, inode = None, None
    while True:
        try:
            st = Path(path).stat()
            if f is None or st.st_ino != inode or st.st_size < f.tell():
                baru = f is None
                f = open(path)
                inode = st.st_ino
                if baru:
                    f.seek(0, 2)
        except FileNotFoundError:
            time.sleep(1)
            continue
        posisi = f.tell()
        baris = f.readline()
        if not baris.endswith("\n"):
            f.seek(posisi)
            time.sleep(0.2)
            continue
        kejadian = baca_alert_suricata(baris, cfg["jaringan"]["target_ip"])
        if kejadian:
            antre.put(("suricata", kejadian))


def baca_alert_suricata(baris, target_ip):
    if '"event_type":"alert"' not in baris:
        return None
    e = json.loads(baris)
    # Aturan lokal proyek (SID 1000000-1999999) selalu dipakai; aturan port scan berprioritas 3.
    # Aturan bawaan "stream/decoder" yang juga berprioritas 3 terlalu berisik, jadi dibuang.
    if e["alert"]["severity"] > 2 and not 1000000 <= e["alert"]["signature_id"] < 2000000:
        return None
    ip = e["src_ip"] if e["src_ip"] != target_ip else e["dest_ip"]
    return {"waktu": datetime.fromisoformat(e["timestamp"]).timestamp(), "ip": ip,
            "sid": e["alert"]["signature_id"], "pesan": e["alert"]["signature"]}


class Pipeline:
    def __init__(self, cfg):
        self.cfg = cfg
        ambang = Ambang.dari_dict(json.loads((konfig.folder_model() / "ambang.json").read_text()))
        self.mesin = MesinBukti(ambang, cfg["respons"]["mode"],
                                cfg["bukti"]["jendela_pendek_detik"],
                                cfg["bukti"]["jendela_panjang_detik"])
        self.saring = PenyaringAlert(cfg["bukti"]["jeda_alert_detik"])
        self.antre = queue.Queue()
        self.http = requests.Session()
        self.diblokir, self.generasi = set(), None
        self.kunci = threading.Lock()

    def pantau_soar(self):
        """Paket dari IP yang diblokir tetap terlihat oleh perekam (sebelum firewall) dan
        mirip port scan karena tidak dibalas. Jangan dinilai, dan mulai dari nol saat dilepas."""
        kepala = {"X-EGR-Kunci": konfig.kunci_rahasia()}
        url = self.cfg["respons"]["soar_url"] + "/aktif"
        while True:
            try:
                r = requests.get(url, headers=kepala, timeout=3)
                r.raise_for_status()
                s = r.json()
                with self.kunci:
                    baru = set(s["diblokir"])
                    for ip in self.diblokir - baru:
                        self.mesin.reset(ip)
                        self.saring.terakhir.pop(ip, None)
                    self.diblokir = baru
                    if self.generasi not in (None, s["generasi"]):
                        self.mesin.reset()
                        self.saring.reset()
                    self.generasi = s["generasi"]
            except requests.RequestException:
                pass
            time.sleep(0.5)

    def alert(self, k, flow=None, nilai=None):
        a = {
            "timestamp": konfig.iso(time.time()),
            "egr": {
                "jenis": "keputusan", "id": uuid.uuid4().hex[:12],
                "mode": self.cfg["respons"]["mode"],
                "level": k.level, "tindakan": k.tindakan, "serangan": k.kelas,
                "alasan": k.alasan, "bukti": k.bukti,
                "waktu_kejadian": konfig.iso(k.waktu),
            },
            "srcip": k.ip_sumber,
            "dstip": self.cfg["jaringan"]["target_ip"],
        }
        if k.kelas in fitur.MITRE:
            a["egr"]["mitre"] = fitur.MITRE[k.kelas]
        if flow:
            a["dstport"] = str(flow["port_tujuan"])
            a["egr"]["flow_mulai"] = konfig.iso(flow["mulai"])
        if nilai:
            a["egr"]["kontributor"] = [f"{c['fitur']}={c['nilai']:g} (SHAP {c['shap']:+.2f})"
                                       for c in nilai["kontributor"]]
        konfig.tulis_log(self.cfg, "alerts.json", a)
        print(f"[L{k.level}] {k.ip_sumber} {k.kelas}: {k.alasan}", flush=True)
        if self.cfg["respons"]["pemicu"] == "langsung":
            try:
                self.http.post(self.cfg["respons"]["soar_url"] + "/webhook", json=a, timeout=5,
                               headers={"X-EGR-Kunci": konfig.kunci_rahasia()}).raise_for_status()
            except requests.RequestException as e:
                print("SOAR tidak bisa dihubungi:", e, flush=True)

    def nilai_flow(self, flows):
        muatan = [{f: d[f] for f in fitur.FITUR} for d in flows]
        while True:
            try:
                r = self.http.post(self.cfg["ai"]["url"] + "/skor", json={"flows": muatan}, timeout=30)
                r.raise_for_status()
                return r.json()["hasil"]
            except requests.RequestException as e:
                print("Layanan AI belum siap, dicoba lagi:", e, flush=True)
                time.sleep(2)

    def pekerja(self):
        while True:
            paket = [self.antre.get()]
            batas = time.time() + 0.25  # kumpulkan sebentar agar inferensi per batch
            while len(paket) < 1000 and (sisa := batas - time.time()) > 0:
                try:
                    paket.append(self.antre.get(timeout=sisa))
                except queue.Empty:
                    break
            self.proses(paket)

    def proses(self, paket):
        with self.kunci:
            diblokir = set(self.diblokir)
        paket = [(j, d) for j, d in paket if (d.get("ip") or d.get("ip_sumber")) not in diblokir]
        flows = [d for j, d in paket if j == "flow"]
        nilai = self.nilai_flow(flows) if flows else []
        with self.kunci:
            for jenis, d in paket:
                if jenis == "suricata":
                    k = self.mesin.alert_suricata(d["waktu"], d["ip"], d["sid"], d["pesan"])
                    if self.saring.perlu(k):
                        self.alert(k)
            for d, n in zip(flows, nilai):
                k = self.mesin.flow(d["selesai"], d["ip_sumber"], d["port_tujuan"], n["skor"],
                                    n["kelas"], n["kecocokan"],
                                    fitur.konteks_cocok(n["kelas"], d["port_tujuan"]))
                konfig.tulis_log(self.cfg, "flows.jsonl", {
                    "waktu": konfig.iso(d["selesai"]), "ip": d["ip_sumber"],
                    "port": d["port_tujuan"], "skor": round(n["skor"], 4),
                    "kelas": n["kelas"], "level": k.level})
                if self.saring.perlu(k):
                    self.alert(k, d, n)

    def jalan(self):
        iface = konfig.cari_antarmuka(self.cfg)
        print(f"Mode {self.mesin.mode}, memantau {iface}", flush=True)
        threading.Thread(target=self.pekerja, daemon=True).start()
        threading.Thread(target=self.pantau_soar, daemon=True).start()
        threading.Thread(target=ikuti_suricata, args=(self.cfg, self.antre), daemon=True).start()
        for d in aliran.baca(iface, self.cfg):
            self.antre.put(("flow", d))


if __name__ == "__main__":
    Pipeline(konfig.muat()).jalan()
