"""Agregasi per IP dan ringkasan harian atas hasil analisis log.

Modul ini tidak mendeteksi apa pun — ia merangkum apa yang sudah
ditemukan ``deteksi.py`` dan ``perilaku.py`` menjadi dua tampilan yang
berguna untuk laporan:

- **Profil per IP** — satu IP, satu profil: berapa permintaan, status
  apa saja, pola serangan apa yang kena, perilaku apa yang terdeteksi,
  kapan pertama dan terakhir terlihat.
- **Ringkasan harian** — satu tanggal, satu baris: berapa entri, berapa
  temuan per jenis, berapa IP unik, perilaku apa yang muncul.

Keduanya bekerja di atas data yang sudah ada (entri + temuan), tanpa
membaca berkas lagi, supaya CLI dan ``--json`` bisa memakai struktur
yang sama.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field

__all__ = ["ProfilIP", "agregasi_per_ip", "ringkasan_harian"]


@dataclass
class ProfilIP:
    """Rangkuman seluruh aktivitas satu alamat IP."""

    ip: str
    total_permintaan: int
    per_status: dict = field(default_factory=dict)
    per_metode: dict = field(default_factory=dict)
    temuan_per_jenis: dict = field(default_factory=dict)
    perilaku: list = field(default_factory=list)
    agen_unik: list = field(default_factory=list)
    jalur_unik: int = 0
    pertama: object = None  # datetime entri pertama dari IP ini
    terakhir: object = None  # datetime entri terakhir dari IP ini


def agregasi_per_ip(entri, temuan=(), perilaku=()) -> dict:
    """Kelompokkan entri + temuan + temuan perilaku per IP.

    Mengembalikan dict ``ip -> ProfilIP``. IP yang hanya punya temuan
    perilaku tapi tidak ada entrinya tidak mungkin terjadi (temuan
    perilaku selalu berasal dari entri), jadi semua kunci berasal dari
    entri.
    """
    per_ip: dict = {}
    for e in entri:
        profil = per_ip.get(e.ip)
        if profil is None:
            profil = per_ip[e.ip] = ProfilIP(ip=e.ip, total_permintaan=0)
        profil.total_permintaan += 1
        profil.per_status[e.status] = profil.per_status.get(e.status, 0) + 1
        profil.per_metode[e.metode] = profil.per_metode.get(e.metode, 0) + 1
        if profil.pertama is None or e.waktu < profil.pertama:
            profil.pertama = e.waktu
        if profil.terakhir is None or e.waktu > profil.terakhir:
            profil.terakhir = e.waktu
    jalur_per_ip: dict = defaultdict(set)
    agen_per_ip: dict = defaultdict(set)
    for e in entri:
        jalur_per_ip[e.ip].add(e.jalur_tanpa_query)
        if e.agen:
            agen_per_ip[e.ip].add(e.agen)
    for ip, profil in per_ip.items():
        profil.jalur_unik = len(jalur_per_ip[ip])
        profil.agen_unik = sorted(agen_per_ip[ip])
    for t in temuan:
        profil = per_ip.get(t.entri.ip)
        if profil is not None:
            profil.temuan_per_jenis[t.jenis] = (
                profil.temuan_per_jenis.get(t.jenis, 0) + 1
            )
    for p in perilaku:
        profil = per_ip.get(p.ip)
        if profil is not None and p.jenis not in profil.perilaku:
            profil.perilaku.append(p.jenis)
    return per_ip


def ringkasan_harian(entri, temuan=(), perilaku=()) -> dict:
    """Rangkum entri + temuan + temuan perilaku per tanggal kalender.

    Mengembalikan dict ``tanggal -> dict`` dengan kunci: ``entri``,
    ``temuan``, ``per_jenis``, ``ip_unik``, ``perilaku``. Tanggal
    diambil dari waktu entri/temuan apa adanya (zona waktu log).
    """
    harian: dict = {}
    for e in entri:
        baris = harian.setdefault(
            e.waktu.date(),
            {
                "entri": 0,
                "temuan": 0,
                "per_jenis": Counter(),
                "ip_unik": set(),
                "perilaku": Counter(),
            },
        )
        baris["entri"] += 1
        baris["ip_unik"].add(e.ip)
    for t in temuan:
        baris = harian.setdefault(
            t.entri.waktu.date(),
            {
                "entri": 0,
                "temuan": 0,
                "per_jenis": Counter(),
                "ip_unik": set(),
                "perilaku": Counter(),
            },
        )
        baris["temuan"] += 1
        baris["per_jenis"][t.jenis] += 1
        baris["ip_unik"].add(t.entri.ip)
    for p in perilaku:
        baris = harian.setdefault(
            p.mulai.date(),
            {
                "entri": 0,
                "temuan": 0,
                "per_jenis": Counter(),
                "ip_unik": set(),
                "perilaku": Counter(),
            },
        )
        baris["perilaku"][p.jenis] += 1
        baris["ip_unik"].add(p.ip)
    return {
        tanggal: {
            "entri": baris["entri"],
            "temuan": baris["temuan"],
            "per_jenis": dict(baris["per_jenis"]),
            "ip_unik": len(baris["ip_unik"]),
            "perilaku": dict(baris["perilaku"]),
        }
        for tanggal, baris in sorted(harian.items())
    }
