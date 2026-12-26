"""Lapisan 2: dari flow NFStream menjadi fitur untuk model.

IP dan nomor port SENGAJA tidak dijadikan fitur. Di lab kecil, model bisa
"menghafal" IP penyerang atau port 22 dan terlihat hebat padahal curang
(lihat Arp dkk. 2022, spurious correlation).
"""

FITUR = [
    "durasi_ms",
    "paket_kirim", "paket_terima",
    "byte_kirim", "byte_terima",
    "ukuran_rata", "ukuran_std", "ukuran_maks",
    "jeda_rata_ms", "jeda_std_ms", "jeda_maks_ms",
    "syn", "ack", "psh", "fin", "rst_kirim", "rst_terima",
    "rasio_byte",
]

KELAS = ["normal", "port_scan", "brute_force"]
MITRE = {
    "port_scan": {"id": "T1046", "nama": "Network Service Discovery", "taktik": "Discovery"},
    "brute_force": {"id": "T1110", "nama": "Brute Force", "taktik": "Credential Access"},
}

# Bukti B3. Ditulis dari pengetahuan domain SEBELUM melihat hasil SHAP.
# Jangan diubah agar cocok dengan hasil; itu akan membuat pengujian tidak sah.
# - Port scan: koneksi nyaris kosong, ditolak (RST) atau diputus pemindai, sangat singkat.
# - Brute force SSH: sesi berisi pertukaran kunci + login gagal, jadi volume data dua arah
#   kecil dan khas, durasinya dipengaruhi jeda login gagal di server.
FITUR_DIHARAPKAN = {
    "port_scan": {"durasi_ms", "paket_kirim", "paket_terima", "byte_kirim", "byte_terima",
                  "ukuran_maks", "syn", "ack", "psh", "rst_kirim", "rst_terima"},
    "brute_force": {"durasi_ms", "paket_kirim", "paket_terima", "byte_kirim", "byte_terima",
                    "psh", "jeda_rata_ms", "jeda_maks_ms", "rasio_byte"},
}
# Syarat konteks: tebak kata sandi hanya masuk akal di layanan yang punya login.
PORT_LOGIN = {22}


def konteks_cocok(kelas, port_tujuan):
    return port_tujuan in PORT_LOGIN if kelas == "brute_force" else True


def dari_flow(f, target_ip):
    """Ubah flow NFStream menjadi dict, atau None bila tidak relevan."""
    kirim, terima = "src2dst", "dst2src"
    src, dst, sport, dport = f.src_ip, f.dst_ip, f.src_port, f.dst_port
    if src == target_ip:
        if f.src2dst_syn_packets > f.src2dst_ack_packets:
            return None  # koneksi keluar yang dimulai target sendiri
        # potongan koneksi panjang yang kebetulan diawali paket dari server: balik arahnya
        kirim, terima = terima, kirim
        src, dst, sport, dport = dst, src, dport, sport
    if dst != target_ip or f.protocol != 6:
        return None

    g = lambda arah, nama: getattr(f, f"{arah}_{nama}")
    muatan = f.bidirectional_bytes
    if f.bidirectional_syn_packets == 0 and f.bidirectional_psh_packets == 0:
        return None  # sisa ACK/RST setelah koneksi ditutup, bukan koneksi baru
    bk, bt = g(kirim, "bytes"), g(terima, "bytes")
    return {
        "mulai": f.bidirectional_first_seen_ms / 1000,
        "selesai": f.bidirectional_last_seen_ms / 1000,
        "ip_sumber": src, "port_sumber": sport, "ip_tujuan": dst, "port_tujuan": dport,
        "durasi_ms": f.bidirectional_duration_ms,
        "paket_kirim": g(kirim, "packets"), "paket_terima": g(terima, "packets"),
        "byte_kirim": bk, "byte_terima": bt,
        "ukuran_rata": f.bidirectional_mean_ps, "ukuran_std": f.bidirectional_stddev_ps,
        "ukuran_maks": f.bidirectional_max_ps,
        "jeda_rata_ms": f.bidirectional_mean_piat_ms, "jeda_std_ms": f.bidirectional_stddev_piat_ms,
        "jeda_maks_ms": f.bidirectional_max_piat_ms,
        "syn": f.bidirectional_syn_packets, "ack": f.bidirectional_ack_packets,
        "psh": f.bidirectional_psh_packets, "fin": f.bidirectional_fin_packets,
        "rst_kirim": g(kirim, "rst_packets"), "rst_terima": g(terima, "rst_packets"),
        "rasio_byte": bt / muatan if muatan else 0.0,
    }
