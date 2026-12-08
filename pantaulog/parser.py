"""Parser log akses web format gabungan (combined log format).

Dipakai Nginx (``log_format combined`` bawaan) dan Apache (``LogFormat
combined`` bawaan), sehingga satu parser melayani keduanya:

    203.0.113.7 - - [09/Dec/2026:07:12:44 +0700] "GET /produk?id=3 HTTP/1.1" 200 1842 "-" "Mozilla/5.0"

Baris yang tidak cocok dengan format dilewati dan dihitung sebagai
baris rusak, supaya satu baris aneh tidak menggagalkan seluruh analisis.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

__all__ = ["EntriLog", "parse_baris", "baca_log", "HasilBaca"]

# ip - - [waktu] "METODE /jalur?query PROTOKOL" status ukuran "perujuk" "agen"
POLA_LOG = re.compile(
    r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) ([^"]*) (\S+)" (\d{3}) (\S+) "([^"]*)" "([^"]*)"$'
)

FORMAT_WAKTU = "%d/%b/%Y:%H:%M:%S %z"


@dataclass(frozen=True)
class EntriLog:
    """Satu baris log akses yang berhasil diparse."""

    ip: str
    waktu: datetime
    metode: str
    jalur: str  # path + query string, apa adanya dari log
    protokol: str
    status: int
    ukuran: int  # 0 bila log menulis "-"
    perujuk: str
    agen: str

    @property
    def jalur_tanpa_query(self) -> str:
        """Bagian path saja (sebelum '?'), untuk pencocokan pola."""
        return self.jalur.split("?", 1)[0]


@dataclass
class HasilBaca:
    """Hasil membaca satu berkas log."""

    entri: list
    baris_rusak: int

    @property
    def total_baris(self) -> int:
        return len(self.entri) + self.baris_rusak


def parse_baris(baris: str):
    """Parse satu baris log. Mengembalikan ``EntriLog`` atau ``None``.

    ``None`` berarti baris tidak cocok dengan format gabungan (misalnya
    baris log error yang tercampur, atau baris terpotong).
    """
    cocok = POLA_LOG.match(baris.strip())
    if cocok is None:
        return None
    ip, waktu_teks, metode, jalur, protokol, status, ukuran, perujuk, agen = (
        cocok.groups()
    )
    try:
        waktu = datetime.strptime(waktu_teks, FORMAT_WAKTU)
    except ValueError:
        return None
    return EntriLog(
        ip=ip,
        waktu=waktu,
        metode=metode,
        jalur=jalur,
        protokol=protokol,
        status=int(status),
        ukuran=0 if ukuran == "-" else int(ukuran),
        perujuk="" if perujuk == "-" else perujuk,
        agen="" if agen == "-" else agen,
    )


def baca_log(lokasi: str) -> HasilBaca:
    """Baca berkas log (atau ``-`` untuk stdin).

    Mengembalikan semua entri yang berhasil diparse beserta jumlah
    baris rusak yang dilewati.
    """
    import sys

    entri = []
    rusak = 0
    if lokasi == "-":
        baris_iter = sys.stdin
    else:
        baris_iter = open(lokasi, encoding="utf-8", errors="replace")
    with baris_iter:
        for baris in baris_iter:
            if not baris.strip():
                continue
            hasil = parse_baris(baris)
            if hasil is None:
                rusak += 1
            else:
                entri.append(hasil)
    return HasilBaca(entri=entri, baris_rusak=rusak)
