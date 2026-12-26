"""Membaca konfigurasi dan menulis log JSON (satu baris = satu kejadian)."""
import json
import os
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path

import yaml

AKAR = Path(__file__).resolve().parent.parent
_kunci = threading.Lock()


def muat(path=None):
    path = path or os.environ.get("EGR_CONFIG") or AKAR / "config" / "config.yaml"
    with open(path) as f:
        return yaml.safe_load(f)


def folder_model():
    return Path(os.environ.get("EGR_MODEL") or AKAR / "models")


def kunci_rahasia():
    """Kunci webhook/dasbor SOAR, dibuat acak oleh skrip pemasangan."""
    if os.environ.get("EGR_KUNCI"):
        return os.environ["EGR_KUNCI"]
    return Path("/etc/egr/kunci").read_text().strip()


def cari_antarmuka(cfg):
    if cfg["jaringan"]["antarmuka"] != "auto":
        return cfg["jaringan"]["antarmuka"]
    out = subprocess.run(["ip", "-j", "-4", "addr"], capture_output=True, text=True, check=True)
    for iface in json.loads(out.stdout):
        for a in iface.get("addr_info", []):
            if a.get("local") == cfg["jaringan"]["target_ip"]:
                return iface["ifname"]
    raise SystemExit(f"Tidak ada antarmuka dengan IP {cfg['jaringan']['target_ip']}. Cek netplan.")


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="milliseconds")


def tulis_log(cfg, nama, data):
    folder = Path(cfg["log"]["folder"])
    folder.mkdir(parents=True, exist_ok=True)
    baris = json.dumps(data, ensure_ascii=False) + "\n"
    with _kunci, open(folder / nama, "a") as f:
        f.write(baris)
