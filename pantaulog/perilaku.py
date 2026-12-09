"""Deteksi perilaku mencurigakan dari agregasi antar-baris log.

Berbeda dengan ``deteksi.py`` yang menilai satu baris log, modul ini
melihat pola lintas waktu dari satu IP:

- **Brute-force login** — banyak percobaan masuk yang gagal (POST ke
  jalur login dengan status 401/403) dalam jendela waktu singkat.
- **Pemindaian** — banyak respons 404 dari satu IP dalam jendela
  waktu singkat (menyusul di commit berikut).
- **User-Agent mencurigakan** — agen kosong atau menyerupai alat
  pemindai (menyusul di commit berikut).

Ambang dan jendela bisa diubah pemanggil; nilai bawaan dipilih supaya
pengguna normal tidak kena: 5 kali gagal masuk dalam 10 menit.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from .parser import EntriLog

__all__ = [
    "TemuanPerilaku",
    "JALUR_MASUK",
    "deteksi_brute_force",
    "analisis_perilaku",
]


@dataclass(frozen=True)
class TemuanPerilaku:
    """Satu pola perilaku mencurigakan dari satu IP.

    Berbeda dengan ``Temuan`` (satu baris log), temuan perilaku
    merangkum banyak entri: ``jumlah`` dan rentang ``mulai``–``selesai``
    menjelaskan seberapa padat pola itu terjadi.
    """

    ip: str
    jenis: str  # "BruteForce" | "Pemindaian" | "UserAgent"
    deskripsi: str
    tingkat: str  # "tinggi" | "sedang"
    jumlah: int
    mulai: object  # datetime awal jendela terpadat
    selesai: object  # datetime akhir jendela terpadat
    contoh: str = ""  # satu jalur contoh, bila relevan


# Jalur masuk yang umum — percobaan POST ke jalur ini yang dijawab
# 401/403 dihitung sebagai "gagal masuk". Daftar ini sengaja pendek
# dan eksplisit supaya jalur biasa (mis. /produk) tidak ikut terhitung.
JALUR_MASUK = frozenset(
    {
        "/masuk",
        "/login",
        "/wp-login.php",
        "/admin/login",
        "/auth/login",
        "/signin",
        "/sign-in",
    }
)

# Status HTTP yang berarti "gagal masuk": tidak berhak (401) atau
# dilarang (403). POST login yang dijawab 302 biasanya justru berhasil
# (redirect setelah login), jadi tidak dihitung gagal.
STATUS_GAGAL_MASUK = frozenset({401, 403})


def _jendela_terpadat(entri_terurut, jendela: timedelta) -> list:
    """Kembalikan irisan entri terpadat dalam satu ``jendela`` waktu.

    ``entri_terurut`` harus sudah diurutkan menaik menurut waktu.
    Dipakai dua penunjuk (sliding window) sehingga berjalan linear.
    """
    terbaik: list = []
    awal = 0
    for akhir, entri in enumerate(entri_terurut):
        while entri.waktu - entri_terurut[awal].waktu > jendela:
            awal += 1
        if akhir - awal + 1 > len(terbaik):
            terbaik = entri_terurut[awal : akhir + 1]
    return terbaik


def deteksi_brute_force(
    entri, ambang: int = 5, jendela_menit: int = 10
) -> list:
    """Deteksi brute-force login: >= ``ambang`` gagal masuk dari satu IP
    dalam ``jendela_menit`` menit. Mengembalikan satu
    ``TemuanPerilaku`` per IP yang melewati ambang (jendela terpadatnya).
    """
    jendela = timedelta(minutes=jendela_menit)
    per_ip: dict = {}
    for e in entri:
        if (
            e.metode == "POST"
            and e.jalur_tanpa_query.lower() in JALUR_MASUK
            and e.status in STATUS_GAGAL_MASUK
        ):
            per_ip.setdefault(e.ip, []).append(e)
    temuan = []
    for ip, percobaan in per_ip.items():
        percobaan.sort(key=lambda e: e.waktu)
        terpadat = _jendela_terpadat(percobaan, jendela)
        if len(terpadat) >= ambang:
            temuan.append(
                TemuanPerilaku(
                    ip=ip,
                    jenis="BruteForce",
                    deskripsi=(
                        f"{len(terpadat)} kali gagal masuk dalam "
                        f"{jendela_menit} menit "
                        f"({terpadat[0].waktu:%H:%M}–{terpadat[-1].waktu:%H:%M})"
                    ),
                    tingkat="tinggi",
                    jumlah=len(terpadat),
                    mulai=terpadat[0].waktu,
                    selesai=terpadat[-1].waktu,
                    contoh=terpadat[0].jalur_tanpa_query,
                )
            )
    return temuan


def analisis_perilaku(
    entri,
    ambang_brute: int = 5,
    jendela_brute_menit: int = 10,
) -> list:
    """Jalankan semua deteksi perilaku; kembalikan semua temuan.

    Sejauh ini baru brute-force login; pemindaian dan user-agent
    mencurigakan ditambahkan di commit berikut.
    """
    return deteksi_brute_force(
        entri, ambang=ambang_brute, jendela_menit=jendela_brute_menit
    )
