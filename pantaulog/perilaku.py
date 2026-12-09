"""Deteksi perilaku mencurigakan dari agregasi antar-baris log.

Berbeda dengan ``deteksi.py`` yang menilai satu baris log, modul ini
melihat pola lintas waktu dari satu IP:

- **Brute-force login** — banyak percobaan masuk yang gagal (POST ke
  jalur login dengan status 401/403) dalam jendela waktu singkat.
- **Pemindaian** — banyak respons 404 dari satu IP dalam jendela
  waktu singkat (menebak-nebak jalur: /wp-admin, /.git/config, ...).
- **User-Agent mencurigakan** — agen kosong, atau agen yang menyerupai
  alat pemindai (sqlmap, nikto, nmap, ...).

Ambang dan jendela bisa diubah pemanggil; nilai bawaan dipilih supaya
pengguna normal tidak kena: 5 kali gagal masuk dalam 10 menit, atau
10 kali 404 dalam 5 menit.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from .parser import EntriLog

__all__ = [
    "TemuanPerilaku",
    "JALUR_MASUK",
    "AGEN_MENCURIGAKAN",
    "deteksi_brute_force",
    "deteksi_pemindaian",
    "deteksi_agen_mencurigakan",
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
    ambang_pindai: int = 10,
    jendela_pindai_menit: int = 5,
) -> list:
    """Jalankan semua deteksi perilaku; kembalikan semua temuan."""
    return (
        deteksi_brute_force(
            entri, ambang=ambang_brute, jendela_menit=jendela_brute_menit
        )
        + deteksi_pemindaian(
            entri, ambang=ambang_pindai, jendela_menit=jendela_pindai_menit
        )
        + deteksi_agen_mencurigakan(entri)
    )


# Potongan user-agent yang menandakan alat pemindai/serangan yang
# dikenal. Sengaja TIDAK memasukkan curl/wget/python-requests: alat
# itu juga dipakai monitoring dan skrip yang sah, sehingga memasukkan
# mereka akan membanjiri laporan dengan positif palsu.
AGEN_MENCURIGAKAN = (
    "sqlmap",
    "nikto",
    "nmap",
    "dirbuster",
    "gobuster",
    "wfuzz",
    "hydra",
    "metasploit",
    "masscan",
    "zgrab",
    "nuclei",
    "burpsuite",
    "wpscan",
    "dirb",
    "ffuf",
    "acunetix",
    "nessus",
    "openvas",
    "whatweb",
    "zap",
)


def deteksi_pemindaian(
    entri, ambang: int = 10, jendela_menit: int = 5
) -> list:
    """Deteksi pemindaian: >= ``ambang`` respons 404 dari satu IP dalam
    ``jendela_menit`` menit. Mengembalikan satu ``TemuanPerilaku`` per
    IP yang melewati ambang (jendela terpadatnya)."""
    jendela = timedelta(minutes=jendela_menit)
    per_ip: dict = {}
    for e in entri:
        if e.status == 404:
            per_ip.setdefault(e.ip, []).append(e)
    temuan = []
    for ip, gagal in per_ip.items():
        gagal.sort(key=lambda e: e.waktu)
        terpadat = _jendela_terpadat(gagal, jendela)
        if len(terpadat) >= ambang:
            jalur_unik = len({e.jalur_tanpa_query for e in terpadat})
            temuan.append(
                TemuanPerilaku(
                    ip=ip,
                    jenis="Pemindaian",
                    deskripsi=(
                        f"{len(terpadat)} respons 404 dalam "
                        f"{jendela_menit} menit "
                        f"({jalur_unik} jalur berbeda, "
                        f"{terpadat[0].waktu:%H:%M}–{terpadat[-1].waktu:%H:%M})"
                    ),
                    tingkat="tinggi",
                    jumlah=len(terpadat),
                    mulai=terpadat[0].waktu,
                    selesai=terpadat[-1].waktu,
                    contoh=terpadat[0].jalur_tanpa_query,
                )
            )
    return temuan


def deteksi_agen_mencurigakan(entri) -> list:
    """Deteksi user-agent mencurigakan per entri: agen kosong (sedang),
    atau agen yang mengandung nama alat pemindai yang dikenal (tinggi).
    Mengembalikan satu ``TemuanPerilaku`` per entri yang cocok."""
    temuan = []
    for e in entri:
        if not e.agen:
            temuan.append(
                TemuanPerilaku(
                    ip=e.ip,
                    jenis="UserAgent",
                    deskripsi="User-Agent kosong — klien menyembunyikan identitasnya",
                    tingkat="sedang",
                    jumlah=1,
                    mulai=e.waktu,
                    selesai=e.waktu,
                    contoh=e.jalur_tanpa_query,
                )
            )
            continue
        agen_kecil = e.agen.lower()
        for alat in AGEN_MENCURIGAKAN:
            if alat in agen_kecil:
                temuan.append(
                    TemuanPerilaku(
                        ip=e.ip,
                        jenis="UserAgent",
                        deskripsi=(
                            f"User-Agent menyerupai alat pemindai: {alat}"
                        ),
                        tingkat="tinggi",
                        jumlah=1,
                        mulai=e.waktu,
                        selesai=e.waktu,
                        contoh=e.jalur_tanpa_query,
                    )
                )
                break
    return temuan
