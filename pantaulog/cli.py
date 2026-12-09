"""Antarmuka baris perintah PantauLog.

Penggunaan::

    pantaulog <berkas-log> [--json]
    pantaulog --version

``<berkas-log>`` adalah berkas log akses format gabungan Nginx/Apache;
isi ``-`` untuk membaca dari stdin.

Kode keluar:

- ``0`` — log bersih, tidak ada temuan;
- ``1`` — ada temuan pola serangan;
- ``2`` — error pemakaian (argumen salah, berkas tidak bisa dibaca).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter

from . import __version__
from .deteksi import analisis
from .parser import baca_log

__all__ = ["main", "bangun_parser", "ringkasan"]


def bangun_parser() -> argparse.ArgumentParser:
    """Bangun parser argumen CLI."""
    parser = argparse.ArgumentParser(
        prog="pantaulog",
        description=(
            "Analisis log akses web (Nginx/Apache) untuk mendeteksi pola "
            "serangan: SQLi, XSS, dan path traversal."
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
        help="tampilkan hasil sebagai JSON terstruktur",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"pantaulog {__version__}",
    )
    return parser


def ringkasan(hasil_baca, temuan, berkas=None) -> dict:
    """Rangkum hasil baca + temuan menjadi dict terstruktur.

    Dipakai bersama oleh keluaran manusia dan ``--json`` supaya kedua
    format tidak pernah berbeda isinya.
    """
    per_jenis = Counter(t.jenis for t in temuan)
    per_ip = Counter(t.entri.ip for t in temuan)
    return {
        "berkas": berkas,
        "total_baris": hasil_baca.total_baris,
        "entri": len(hasil_baca.entri),
        "baris_rusak": hasil_baca.baris_rusak,
        "temuan_total": len(temuan),
        "per_jenis": dict(per_jenis),
        "ip_teratas": [
            {"ip": ip, "temuan": jumlah}
            for ip, jumlah in per_ip.most_common(3)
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
    print()
    if not data["temuan"]:
        print("Log bersih — tidak ada pola serangan yang terdeteksi.")
        return
    print("Temuan:")
    for nomor, temuan in enumerate(data["temuan"], 1):
        print(
            f"{nomor}. [{temuan['waktu']}] {temuan['ip']} — "
            f"{temuan['jenis']} ({temuan['tingkat']})"
        )
        print(f"   {temuan['jalur']}")
        print(f"   Pola: {temuan['pola']} — {temuan['deskripsi']}")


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
    data = ringkasan(hasil_baca, temuan, berkas=argumen.berkas_log)
    if argumen.json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    else:
        _tampil_manusia(data)
    return 1 if temuan else 0


if __name__ == "__main__":
    sys.exit(main())
