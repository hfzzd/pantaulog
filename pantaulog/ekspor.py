"""Ekspor hasil analisis ke CSV (untuk spreadsheet / SIEM lain).

Tiga berkas, satu awalan — misal ``--csv laporan`` menghasilkan:

- ``laporan-temuan.csv`` — satu baris per pola serangan;
- ``laporan-perilaku.csv`` — satu baris per perilaku mencurigakan;
- ``laporan-ip.csv`` — satu baris per IP (semua IP, bukan hanya 3
  teratas di layar), digabung dengan skor risikonya.

Selalu ditulis header, bahkan bila tidak ada baris datanya, supaya
berkas kosong tetap bisa dibuka spreadsheet tanpa tebakan kolom.
Fungsi-fungsi di sini bekerja di atas dict terstruktur dari
``cli.ringkasan()`` + profil lengkap + daftar skor, jadi isi CSV
tidak pernah berbeda dari yang tampil di layar.
"""

from __future__ import annotations

import csv

__all__ = [
    "KOLOM_TEMUAN",
    "KOLOM_PERILAKU",
    "KOLOM_IP",
    "tulis_csv",
    "ekspor_semua",
]

KOLOM_TEMUAN = ["waktu", "ip", "jenis", "tingkat", "jalur", "pola", "deskripsi"]

KOLOM_PERILAKU = [
    "mulai",
    "selesai",
    "ip",
    "jenis",
    "tingkat",
    "jumlah",
    "contoh",
    "deskripsi",
]

KOLOM_IP = [
    "ip",
    "total_permintaan",
    "temuan_total",
    "perilaku",
    "agen_unik",
    "jalur_unik",
    "pertama",
    "terakhir",
    "skor_risiko",
    "tingkat_risiko",
]


def tulis_csv(baris, kolom, tujuan) -> None:
    """Tulis ``baris`` (list dict) ke ``tujuan`` dengan header ``kolom``.

    Kunci yang tidak ada di ``kolom`` diabaikan; kunci yang tidak ada
    di baris ditulis kosong. Selalu UTF-8, pemisah koma, quoting
    standar modul ``csv``.
    """
    with open(tujuan, "w", encoding="utf-8", newline="") as berkas:
        penulis = csv.DictWriter(
            berkas, fieldnames=kolom, extrasaction="ignore"
        )
        penulis.writeheader()
        for baris_data in baris:
            penulis.writerow(
                {kunci: baris_data.get(kunci, "") for kunci in kolom}
            )


def ekspor_semua(data, profil, skor_list, awalan) -> list:
    """Tulis ketiga CSV (temuan, perilaku, IP) dengan ``awalan``.

    ``data`` adalah dict dari ``cli.ringkasan()``; ``profil`` dict
    ``ip -> ProfilIP`` lengkap; ``skor_list`` daftar ``SkorRisiko``.
    Mengembalikan daftar jalur berkas yang ditulis.
    """
    jalur_temuan = f"{awalan}-temuan.csv"
    jalur_perilaku = f"{awalan}-perilaku.csv"
    jalur_ip = f"{awalan}-ip.csv"
    tulis_csv(data.get("temuan", []), KOLOM_TEMUAN, jalur_temuan)
    tulis_csv(data.get("perilaku", []), KOLOM_PERILAKU, jalur_perilaku)
    skor_per_ip = {s.ip: s for s in skor_list}
    baris_ip = []
    for profil_ip in sorted(
        profil.values(),
        key=lambda p: p.total_permintaan,
        reverse=True,
    ):
        skor = skor_per_ip.get(profil_ip.ip)
        baris_ip.append(
            {
                "ip": profil_ip.ip,
                "total_permintaan": profil_ip.total_permintaan,
                "temuan_total": sum(
                    profil_ip.temuan_per_jenis.values()
                ),
                "perilaku": "; ".join(sorted(profil_ip.perilaku)),
                "agen_unik": len(profil_ip.agen_unik),
                "jalur_unik": profil_ip.jalur_unik,
                "pertama": (
                    profil_ip.pertama.isoformat()
                    if profil_ip.pertama
                    else ""
                ),
                "terakhir": (
                    profil_ip.terakhir.isoformat()
                    if profil_ip.terakhir
                    else ""
                ),
                "skor_risiko": skor.skor if skor else 0,
                "tingkat_risiko": skor.tingkat if skor else "rendah",
            }
        )
    tulis_csv(baris_ip, KOLOM_IP, jalur_ip)
    return [jalur_temuan, jalur_perilaku, jalur_ip]
