"""Lapisan 5: SOAR mini. Menerima alert dari Wazuh, menjalankan respons bertingkat.

- L1 antre ke analis, L2 batasi laju, L3 blokir sementara (lepas otomatis).
- Whitelist tidak pernah disentuh.
- Analis (manusia) bisa menyetujui, membatalkan, atau menandai salah deteksi.

Harus dijalankan sebagai root (butuh ipset/iptables).
Jalankan: uvicorn egr.soar:app --host 0.0.0.0 --port 8088
"""
import ipaddress
import os
import secrets
import subprocess
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from . import konfig
from .halaman import HALAMAN

cfg = konfig.muat()
KUNCI = konfig.kunci_rahasia()
WHITELIST = [ipaddress.ip_network(w) for w in cfg["respons"]["whitelist"]]
ANALIS = os.environ.get("EGR_IP_ANALIS", "192.168.56.1")
BLOKIR, BATASI = "egr_blokir", "egr_batasi"


def jalankan(*cmd, wajib=True):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if wajib and r.returncode:
        raise RuntimeError(f"{' '.join(cmd)}: {r.stderr.strip()}")
    return r


def pasang_firewall():
    for nama in (BLOKIR, BATASI):
        jalankan("ipset", "create", nama, "hash:ip", "timeout", "600", "-exist")
        jalankan("ipset", "flush", nama)
    jalankan("iptables", "-N", "EGR", wajib=False)
    jalankan("iptables", "-F", "EGR")
    aturan = [
        "-i lo -j RETURN",
        # Dasbor SOAR dan Wazuh hanya untuk komputer analis, bukan untuk VM penyerang
        f"-p tcp -m multiport --dports 443,8088 ! -s {ANALIS} -j DROP",
        *[f"-s {w} -j RETURN" for w in cfg["respons"]["whitelist"]],
        f"-m set --match-set {BLOKIR} src -j DROP",
        f"-p tcp --syn -m set --match-set {BATASI} src -m hashlimit --hashlimit-name egr "
        "--hashlimit-mode srcip --hashlimit-upto 6/min --hashlimit-burst 3 -j RETURN",
        f"-p tcp --syn -m set --match-set {BATASI} src -j DROP",
    ]
    for a in aturan:
        jalankan("iptables", "-A", "EGR", *a.split())
    if jalankan("iptables", "-C", "INPUT", "-j", "EGR", wajib=False).returncode:
        jalankan("iptables", "-I", "INPUT", "1", "-j", "EGR")


class Soar:
    def __init__(self):
        self.kunci = threading.RLock()
        self.aktif = {}          # ip -> {aksi, sampai, ...}
        self.antrean = {}        # id alert -> data untuk analis
        self.putih_sementara = set()
        self.generasi = 0        # naik saat reset; pipeline ikut mengosongkan bukti

    def catat(self, aksi, ip, **lain):
        konfig.tulis_log(cfg, "soar.json", {
            "timestamp": konfig.iso(time.time()), "srcip": ip,
            "egr_soar": {"jenis": "respons", "aksi": aksi, **lain}})

    def dilindungi(self, ip):
        a = ipaddress.ip_address(ip)
        return ip in self.putih_sementara or any(a in w for w in WHITELIST)

    def terapkan(self, ip, aksi, oleh, id_alert="", waktu_alert=None):
        durasi = cfg["respons"]["durasi_blokir_detik" if aksi == "blokir" else "durasi_batasi_detik"]
        with self.kunci:
            if self.dilindungi(ip):
                self.catat("ditolak_whitelist", ip, diminta=aksi, id_alert=id_alert)
                return "ditolak_whitelist"
            lama = self.aktif.get(ip)
            if lama and (lama["aksi"] == "blokir" or lama["aksi"] == aksi):
                return "sudah_aktif"
            if lama:
                jalankan("ipset", "del", BATASI, ip, "-exist")
            jalankan("ipset", "add", BLOKIR if aksi == "blokir" else BATASI, ip,
                     "timeout", str(durasi), "-exist")
            t = time.time()
            self.aktif[ip] = {"aksi": aksi, "sejak": t, "sampai": t + durasi, "oleh": oleh,
                              "id_alert": id_alert}
            tunda = round((t - waktu_alert) * 1000) if waktu_alert else None
            self.catat(aksi, ip, oleh=oleh, durasi_detik=durasi, id_alert=id_alert, tunda_ms=tunda)
            return aksi

    def lepas(self, ip, oleh):
        with self.kunci:
            if not self.aktif.pop(ip, None):
                return False
            for s in (BLOKIR, BATASI):
                jalankan("ipset", "del", s, ip, "-exist")
            self.catat("lepas", ip, oleh=oleh)
            return True

    def penjaga_waktu(self):
        """Rollback otomatis: catat dan bersihkan saat masa blokir habis."""
        while True:
            time.sleep(1)
            with self.kunci:
                for ip in [i for i, a in self.aktif.items() if a["sampai"] <= time.time()]:
                    self.lepas(ip, "otomatis (waktu habis)")

    def terima(self, alert):
        e = alert["egr"]
        ip = str(ipaddress.IPv4Address(alert["srcip"]))
        level, id_alert = int(e["level"]), str(e["id"])
        waktu = datetime.fromisoformat(alert["timestamp"]).timestamp()
        with self.kunci:
            if id_alert in self.antrean:
                return "kembar"
            hasil = "alert_analis"
            if level == 2:
                hasil = self.terapkan(ip, "batasi", "otomatis", id_alert, waktu)
            elif level >= 3:
                hasil = self.terapkan(ip, "blokir", "otomatis", id_alert, waktu)
            else:
                self.catat("alert_analis", ip, id_alert=id_alert,
                           tunda_ms=round((time.time() - waktu) * 1000))
            self.antrean[id_alert] = {
                "id": id_alert, "ip": ip, "level": level, "serangan": e.get("serangan"),
                "mitre": (e.get("mitre") or {}).get("id"), "alasan": e.get("alasan"),
                "kontributor": e.get("kontributor", []), "waktu": alert["timestamp"],
                "hasil": hasil, "keputusan": None}
            while len(self.antrean) > 200:
                self.antrean.pop(next(iter(self.antrean)))
            return hasil

    def putuskan(self, id_alert, pilihan):
        with self.kunci:
            a = self.antrean.get(id_alert)
            if not a:
                raise HTTPException(404, "alert tidak ditemukan")
            if pilihan == "setujui":
                hasil = self.terapkan(a["ip"], "blokir", "analis", id_alert)
            elif pilihan == "batalkan":
                hasil = "dilepas" if self.lepas(a["ip"], "analis") else "tidak_ada_blokir"
            elif pilihan == "salah_deteksi":
                self.lepas(a["ip"], "analis")
                self.putih_sementara.add(a["ip"])
                self.catat("salah_deteksi", a["ip"], oleh="analis", id_alert=id_alert)
                hasil = "masuk_whitelist_sementara"
            else:
                raise HTTPException(400, "pilihan tidak dikenal")
            a["keputusan"] = pilihan
            return hasil

    def reset(self):
        with self.kunci:
            for ip in list(self.aktif):
                self.lepas(ip, "reset pengujian")
            self.antrean.clear()
            self.putih_sementara.clear()
            self.generasi += 1


soar = Soar()


@asynccontextmanager
async def hidup(_):
    pasang_firewall()
    threading.Thread(target=soar.penjaga_waktu, daemon=True).start()
    yield


app = FastAPI(title="EGR-IDS SOAR", lifespan=hidup, docs_url=None, redoc_url=None, openapi_url=None)
basic = HTTPBasic(auto_error=False)


def mesin(x_egr_kunci: str = Header("")):
    if not secrets.compare_digest(x_egr_kunci.encode(), KUNCI.encode()):
        raise HTTPException(401, "kunci salah")


def analis(request: Request, c: HTTPBasicCredentials | None = Depends(basic)):
    if not c or not secrets.compare_digest(c.password.encode(), KUNCI.encode()):
        raise HTTPException(401, "login dulu", {"WWW-Authenticate": "Basic"})
    # Header khusus mencegah situs lain mengirim perintah lewat browser analis (CSRF)
    if request.method == "POST" and request.headers.get("x-egr") != "1":
        raise HTTPException(403, "header x-egr tidak ada")


@app.post("/webhook", dependencies=[Depends(mesin)])
def webhook(alert: dict):
    try:
        return {"hasil": soar.terima(alert)}
    except (KeyError, ValueError, TypeError) as e:
        raise HTTPException(422, f"format alert salah: {e}")


@app.get("/aktif", dependencies=[Depends(mesin)])
def aktif():
    with soar.kunci:
        return {"diblokir": [i for i, a in soar.aktif.items() if a["aksi"] == "blokir"],
                "generasi": soar.generasi}


@app.post("/reset", dependencies=[Depends(mesin)])
def reset():
    soar.reset()
    return {"hasil": "bersih"}


@app.get("/", response_class=HTMLResponse, dependencies=[Depends(analis)])
def beranda():
    return HALAMAN


@app.get("/status", dependencies=[Depends(analis)])
def status():
    with soar.kunci:
        t = time.time()
        return {
            "mode": cfg["respons"]["mode"],
            "aktif": [{"ip": i, **a, "sisa_detik": max(0, round(a["sampai"] - t))}
                      for i, a in soar.aktif.items()],
            "alert": list(soar.antrean.values())[::-1][:50],
            "whitelist": [str(w) for w in WHITELIST] + sorted(soar.putih_sementara)}


@app.post("/putuskan/{id_alert}/{pilihan}", dependencies=[Depends(analis)])
def putuskan(id_alert: str, pilihan: str):
    return {"hasil": soar.putuskan(id_alert, pilihan)}
