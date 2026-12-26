"""Lapisan 1-2: membaca paket (langsung atau dari PCAP) menjadi flow."""
from nfstream import NFPlugin, NFStreamer

from . import fitur


class TutupTCP(NFPlugin):
    """Selesaikan flow begitu koneksi TCP ditutup, tanpa menunggu timeout.

    Penting untuk MTTD: tanpa ini setiap koneksi baru dinilai setelah idle_timeout.
    """

    def on_init(self, packet, flow):
        flow.udps.fin_kirim = flow.udps.fin_terima = False
        self._cek(packet, flow)

    def on_update(self, packet, flow):
        self._cek(packet, flow)

    def _cek(self, packet, flow):
        if packet.protocol != 6:
            return
        keduanya = flow.udps.fin_kirim and flow.udps.fin_terima
        if packet.rst or (keduanya and packet.ack and not packet.fin):
            flow.expiration_id = -1
        elif packet.fin:
            if packet.direction == 0:
                flow.udps.fin_kirim = True
            else:
                flow.udps.fin_terima = True


def baca(sumber, cfg):
    """Hasilkan dict fitur dari antarmuka jaringan atau berkas PCAP."""
    abaikan = " and ".join(f"not port {p}" for p in cfg["jaringan"]["port_abaikan"])
    aliran = NFStreamer(
        source=str(sumber),
        bpf_filter=f"tcp and {abaikan}" if abaikan else "tcp",
        idle_timeout=cfg["flow"]["idle_timeout_detik"],
        active_timeout=cfg["flow"]["active_timeout_detik"],
        statistical_analysis=True,
        n_dissections=0,
        accounting_mode=1,
        udps=[TutupTCP()],
        n_meters=1,
        performance_report=0,
    )
    for f in aliran:
        d = fitur.dari_flow(f, cfg["jaringan"]["target_ip"])
        if d is not None:
            yield d
