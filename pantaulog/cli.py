"""Antarmuka baris perintah PantauLog.

Penggunaan::

    pantaulog <berkas-log> [--json]
    pantaulog <berkas-log> --laporan
    pantaulog <berkas-log> --laporan-md
    pantaulog --version

``<berkas-log>`` adalah berkas log akses format gabungan Nginx/Apache;
isi ``-`` untuk membaca dari stdin.

Keluaran manusia menampilkan temuan pola serangan, perilaku
mencurigakan, peringatan yang harus ditindaklanjuti, dan skor risiko
per IP (5 teratas). ``--laporan`` mencetak laporan teks lengkap dan
``--laporan-md`` laporan Markdown (keduanya dari dict terstruktur yang
sama dengan ``--json``). ``--ambang-kritis`` dan ``--ambang-tinggi``
menimpa nilai bawaan ambang peringatan (75 dan 50); bila dipakai
bersama ``--laporan`` atau ``--laporan-md``, ``--json`` diabaikan.

Kode keluar:

- ``0`` — log bersih, tidak ada temuan;
- ``1`` — ada temuan pola serangan atau perilaku mencurigakan;
- ``2`` — error pemakaian (argumen salah, berkas tidak bisa dibaca).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import replace
from datetime import date

from . import __version__
from .agregasi import agregasi_per_ip, ringkasan_harian
from .ambang import AMBANG_BAWAAN, Ambang, periksa_ambang
from .deteksi import analisis
from .laporan import render_markdown, render_teks
from .parser import baca_log
from .perilaku import analisis_perilaku
from .risiko import skor_semua_ip

__all__ = ["main", "bangun_parser", "ringkasan"]


def bangun_parser() -> argparse.ArgumentParser:
    """Bangun parser argumen CLI."""
    parser = argparse.ArgumentParser(
        prog="pantaulog",
        description=(
            "Analisis log akses web (Nginx/Apache) untuk mendeteksi pola "
            "serangan (SQLi, XSS, path traversal) dan perilaku mencurigakan "
            "(brute-force login, pemindaian 404 massal, user-agent "
            "mencurigakan), beserta profil per IP dan ringkasan harian."
        ),
    )
    parser.add_argument(
        "berkas_log",
        nargs="?",
        help='berkas log akses format gabungan ("-" untuk stdin)',
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help=(
            "tampilkan hasil sebagai JSON terstruktur (diabaikan bila "
            "dipakai bersama --laporan atau --laporan-md)"
        ),
    )
    parser.add_argument(
        "--laporan",
        action="store_true",
        help="tampilkan laporan teks lengkap (bukan ringkasan biasa)",
    )
    parser.add_argument(
        "--laporan-md",
        action="store_true",
        help="tampilkan laporan dalam format Markdown",
    )
    parser.add_argument(
        "--ambang-kritis",
        type=int,
        default=None,
        metavar="N",
        help="skor minimal untuk peringatan kritis (bawaan 75)",
    )
    parser.add_argument(
        "--ambang-tinggi",
        type=int,
        default=None,
        metavar="N",
        help="skor minimal untuk peringatan tinggi (bawaan 50)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"pantaulog {__version__}",
    )
    return parser


def ringkasan(
    hasil_baca, temuan, perilaku=(), berkas=None, ambang=None
) -> dict:
    """Rangkum hasil baca + temuan + temuan perilaku menjadi dict terstruktur.

    Dipakai bersama oleh keluaran manusia dan ``--json`` supaya kedua
    format tidak pernah berbeda isinya. ``ambang`` adalah ``Ambang``
    dari ``ambang.py``; bila tidak diisi, dipakai nilai bawaan.
    """
    ambang = ambang or AMBANG_BAWAAN
    per_jenis = Counter(t.jenis for t in temuan)
    per_ip = Counter(t.entri.ip for t in temuan)
    per_jenis_perilaku = Counter(p.jenis for p in perilaku)
    profil = agregasi_per_ip(hasil_baca.entri, temuan, perilaku)
    harian = ringkasan_harian(hasil_baca.entri, temuan, perilaku)
    skor_list = skor_semua_ip(profil, temuan, perilaku)
    peringatan = periksa_ambang(skor_list, len(temuan), ambang)
    profil_teratas = sorted(
        profil.values(),
        key=lambda p: (p.total_permintaan, sum(p.temuan_per_jenis.values())),
        reverse=True,
    )[:3]
    return {
        "berkas": berkas,
        "versi": __version__,
        "tanggal_laporan": date.today().isoformat(),
        "total_baris": hasil_baca.total_baris,
        "entri": len(hasil_baca.entri),
        "baris_rusak": hasil_baca.baris_rusak,
        "ip_unik": len(profil),
        "temuan_total": len(temuan),
        "per_jenis": dict(per_jenis),
        "ip_teratas": [
            {"ip": ip, "temuan": jumlah}
            for ip, jumlah in per_ip.most_common(3)
        ],
        "skor_risiko": [
            {
                "ip": s.ip,
                "skor": s.skor,
                "tingkat": s.tingkat,
                "rincian": dict(s.rincian),
                "jumlah_temuan": s.jumlah_temuan,
                "jumlah_perilaku": s.jumlah_perilaku,
            }
            for s in skor_list
        ],
        "peringatan": [
            {
                "ip": p.ip,
                "tingkat": p.tingkat,
                "judul": p.judul,
                "pesan": p.pesan,
                "saran": p.saran,
            }
            for p in peringatan
        ],
        "temuan": [
            {
                "waktu": t.entri.waktu.isoformat(),
                "ip": t.entri.ip,
                "jenis": t.jenis,
                "tingkat": t.tingkat,
                "jalur": t.entri.jalur,
                "pola": t.pola,
                "deskripsi": t.deskripsi,
            }
            for t in temuan
        ],
        "perilaku_total": len(perilaku),
        "per_jenis_perilaku": dict(per_jenis_perilaku),
        "perilaku": [
            {
                "mulai": p.mulai.isoformat(),
                "selesai": p.selesai.isoformat(),
                "ip": p.ip,
                "jenis": p.jenis,
                "tingkat": p.tingkat,
                "jumlah": p.jumlah,
                "contoh": p.contoh,
                "deskripsi": p.deskripsi,
            }
            for p in perilaku
        ],
        "profil_ip_teratas": [
            {
                "ip": p.ip,
                "total_permintaan": p.total_permintaan,
                "per_status": dict(sorted(p.per_status.items())),
                "per_metode": dict(sorted(p.per_metode.items())),
                "temuan_per_jenis": dict(sorted(p.temuan_per_jenis.items())),
                "perilaku": sorted(p.perilaku),
                "agen_unik": p.agen_unik,
                "jalur_unik": p.jalur_unik,
                "pertama": p.pertama.isoformat() if p.pertama else None,
                "terakhir": p.terakhir.isoformat() if p.terakhir else None,
            }
            for p in profil_teratas
        ],
        "ringkasan_harian": [
            {
                "tanggal": str(tanggal),
                "entri": baris["entri"],
                "temuan": baris["temuan"],
                "per_jenis": baris["per_jenis"],
                "ip_unik": baris["ip_unik"],
                "perilaku": baris["perilaku"],
            }
            for tanggal, baris in harian.items()
        ],
    }


def _tampil_manusia(data: dict) -> None:
    """Cetak ringkasan + daftar temuan yang enak dibaca manusia."""
    print(f"PantauLog {__version__} — hasil analisis: {data['berkas']}")
    print(
        f"Total baris: {data['total_baris']} "
        f"({data['entri']} entri, {data['baris_rusak']} baris rusak)"
    )
    if data["per_jenis"]:
        rincian = ", ".join(
            f"{jenis}: {jumlah}"
            for jenis, jumlah in sorted(data["per_jenis"].items())
        )
    else:
        rincian = "tidak ada"
    print(f"Temuan: {data['temuan_total']} ({rincian})")
    if data["ip_teratas"]:
        teratas = ", ".join(
            f"{item['ip']} ({item['temuan']})" for item in data["ip_teratas"]
        )
        print(f"IP paling mencurigakan: {teratas}")
    if data["per_jenis_perilaku"]:
        rincian_perilaku = ", ".join(
            f"{jenis}: {jumlah}"
            for jenis, jumlah in sorted(data["per_jenis_perilaku"].items())
        )
    else:
        rincian_perilaku = "tidak ada"
    print(
        f"Perilaku mencurigakan: {data['perilaku_total']} "
        f"({rincian_perilaku})"
    )
    print()
    if not data["temuan"] and not data["perilaku"]:
        print(
            "Log bersih — tidak ada pola serangan maupun perilaku "
            "mencurigakan yang terdeteksi."
        )
        print()
    if data["temuan"]:
        print("Temuan pola serangan:")
        for nomor, temuan in enumerate(data["temuan"], 1):
            print(
                f"{nomor}. [{temuan['waktu']}] {temuan['ip']} — "
                f"{temuan['jenis']} ({temuan['tingkat']})"
            )
            print(f"   {temuan['jalur']}")
            print(f"   Pola: {temuan['pola']} — {temuan['deskripsi']}")
        print()
    if data["perilaku"]:
        print("Perilaku mencurigakan:")
        for nomor, temuan in enumerate(data["perilaku"], 1):
            print(
                f"{nomor}. [{temuan['mulai'][11:16]}–"
                f"{temuan['selesai'][11:16]}] "
                f"{temuan['ip']} — {temuan['jenis']} ({temuan['tingkat']})"
            )
            print(f"   {temuan['deskripsi']}")
            if temuan["contoh"]:
                print(f"   Contoh: {temuan['contoh']}")
        print()
    if data["peringatan"]:
        print("Peringatan:")
        for peringatan in data["peringatan"]:
            print(f"- [{peringatan['tingkat'].upper()}] {peringatan['judul']}")
            print(f"  Saran: {peringatan['saran']}")
        print()
    skor_berisiko = [s for s in data["skor_risiko"] if s["skor"] > 0]
    if skor_berisiko:
        print("Skor risiko per IP:")
        for skor in skor_berisiko[:5]:
            rincian = ", ".join(
                f"{komponen} +{poin}"
                for komponen, poin in skor["rincian"].items()
            )
            print(
                f"- {skor['ip']}: {skor['skor']}/100 ({skor['tingkat']})"
                + (f" — {rincian}" if rincian else "")
            )
        print()
    if data["profil_ip_teratas"]:
        print("Profil IP teratas:")
        for profil in data["profil_ip_teratas"]:
            temuan_ip = sum(profil["temuan_per_jenis"].values())
            perilaku_ip = (
                ", ".join(profil["perilaku"]) if profil["perilaku"] else "-"
            )
            print(
                f"- {profil['ip']}: {profil['total_permintaan']} permintaan, "
                f"{temuan_ip} temuan pola, perilaku: {perilaku_ip}, "
                f"{profil['jalur_unik']} jalur unik "
                f"({profil['pertama'][11:16]}–{profil['terakhir'][11:16]})"
            )
        print()
    if data["ringkasan_harian"]:
        print("Ringkasan harian:")
        for baris in data["ringkasan_harian"]:
            print(
                f"- {baris['tanggal']}: {baris['entri']} entri, "
                f"{baris['temuan']} temuan pola, "
                f"{baris['ip_unik']} IP unik, "
                f"perilaku: {baris['perilaku'] or '-'}"
            )


def main(argv=None) -> int:
    """Titik masuk CLI. Mengembalikan kode keluar (0/1/2)."""
    parser = bangun_parser()
    argumen = parser.parse_args(argv)
    if argumen.berkas_log is None:
        parser.error("berkas log wajib diisi (atau gunakan --version)")
    try:
        hasil_baca = baca_log(argumen.berkas_log)
    except FileNotFoundError:
        print(
            f"pantaulog: berkas '{argumen.berkas_log}' tidak ditemukan.",
            file=sys.stderr,
        )
        return 2
    except OSError as galat:
        print(
            f"pantaulog: tidak bisa membaca '{argumen.berkas_log}': {galat}.",
            file=sys.stderr,
        )
        return 2
    temuan = analisis(hasil_baca.entri)
    perilaku = analisis_perilaku(hasil_baca.entri)
    ambang = AMBANG_BAWAAN
    if (
        argumen.ambang_kritis is not None
        or argumen.ambang_tinggi is not None
    ):
        ambang = replace(
            AMBANG_BAWAAN,
            skor_kritis=(
                argumen.ambang_kritis
                if argumen.ambang_kritis is not None
                else AMBANG_BAWAAN.skor_kritis
            ),
            skor_tinggi=(
                argumen.ambang_tinggi
                if argumen.ambang_tinggi is not None
                else AMBANG_BAWAAN.skor_tinggi
            ),
        )
    data = ringkasan(
        hasil_baca, temuan, perilaku, berkas=argumen.berkas_log, ambang=ambang
    )
    if argumen.laporan:
        print(render_teks(data))
    elif argumen.laporan_md:
        print(render_markdown(data))
    elif argumen.json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    else:
        _tampil_manusia(data)
    return 1 if (temuan or perilaku) else 0


if __name__ == "__main__":
    sys.exit(main())
