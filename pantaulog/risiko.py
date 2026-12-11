"""Skor risiko gabungan per IP.

Modul ini mengubah apa yang sudah ditemukan (temuan pola dari
``deteksi.py``, temuan perilaku dari ``perilaku.py``, profil dari
``agregasi.py``) menjadi satu angka 0–100 per IP, supaya pembaca
laporan langsung tahu IP mana yang paling berbahaya tanpa menelusuri
puluhan baris temuan.

Skor dihitung dari komponen yang dijumlahkan, masing-masing dibatasi
supaya satu jenis bukti tidak mendominasi sendirian:

- **Temuan pola** — tiap pola tingkat "tinggi" +15, "sedang" +8
  (maksimal 45 dari komponen ini).
- **Perilaku** — BruteForce +45, Pemindaian +40, UserAgent tingkat
  "tinggi" +15, UserAgent "sedang" +5 (maksimal 70). Satu serangan
  perilaku yang jelas (satu sesi brute-force, atau satu sesi
  pemindaian) sudah cukup untuk tingkat "tinggi"; "kritis" butuh
  bukti gabungan — misalnya perilaku plus temuan pola.
- **Rasio error** — bila lebih dari separuh permintaan sebuah IP
  dijawab 404 (dan IP itu membuat minimal 5 permintaan), +10: pola
  menebak-nebak jalur yang belum tentu melewati ambang pemindaian.
  Bila lebih dari separuh dijawab 401/403 (minimal 5 permintaan),
  +5: percobaan masuk yang berulang tapi tersebar.

Skor akhir dibatasi 0–100. Tingkatnya:

- 0–24 "rendah" — lalu lintas biasa, tidak ada bukti serangan;
- 25–49 "sedang" — ada sinyal, pantau dulu;
- 50–74 "tinggi" — bukti serangan jelas, tindaklanjuti hari ini;
- 75–100 "kritis" — serangan aktif, segera blokir atau periksa.

Rincian komponen selalu disertakan, supaya skor bisa diaudit: orang
yang membaca laporan melihat *mengapa* sebuah IP mendapat skor itu,
bukan sekadar angkanya.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = [
    "SkorRisiko",
    "BATAS_RENDAH",
    "BATAS_SEDANG",
    "BATAS_TINGGI",
    "tingkat_skor",
    "hitung_skor_risiko",
    "skor_semua_ip",
]

# Batas bawah tiap tingkat (skor >= batas masuk tingkat itu).
BATAS_RENDAH = 0
BATAS_SEDANG = 25
BATAS_TINGGI = 50
BATAS_KRITIS = 75

# Poin per temuan pola, menurut tingkatnya.
POIN_POLAT_TINGGI = 15
POIN_POLAT_SEDANG = 8
BATAS_POLAT = 45  # maksimal poin dari komponen temuan pola

# Poin per jenis temuan perilaku.
POIN_PERILAKU = {
    "BruteForce": 45,
    "Pemindaian": 40,
}
POIN_AGEN_TINGGI = 15
POIN_AGEN_SEDANG = 5
BATAS_PERILAKU = 70  # maksimal poin dari komponen perilaku

# Bonus rasio error (hanya bila IP membuat cukup banyak permintaan).
AMBANG_RASIO_MINIMAL = 5  # permintaan minimal supaya rasio dihitung
RASIO_404_BONUS = 0.5
POIN_404 = 10
RASIO_GAGAL_MASUK_BONUS = 0.5
POIN_GAGAL_MASUK = 5

SKOR_MAKSIMAL = 100


@dataclass(frozen=True)
class SkorRisiko:
    """Skor risiko satu IP beserta alasan per komponennya."""

    ip: str
    skor: int  # 0–100
    tingkat: str  # "rendah" | "sedang" | "tinggi" | "kritis"
    rincian: dict = field(default_factory=dict)  # komponen -> poin
    jumlah_temuan: int = 0
    jumlah_perilaku: int = 0


def tingkat_skor(skor: int) -> str:
    """Kembalikan tingkat untuk sebuah skor 0–100."""
    if skor >= BATAS_KRITIS:
        return "kritis"
    if skor >= BATAS_TINGGI:
        return "tinggi"
    if skor >= BATAS_SEDANG:
        return "sedang"
    return "rendah"


def hitung_skor_risiko(profil, temuan=(), perilaku=()) -> SkorRisiko:
    """Hitung skor risiko satu IP dari profil + temuannya.

    ``profil`` adalah ``ProfilIP`` dari ``agregasi.py``; ``temuan``
    adalah daftar ``Temuan`` untuk IP itu dan ``perilaku`` daftar
    ``TemuanPerilaku`` untuk IP itu.
    """
    rincian: dict = {}

    poin_pola = 0
    for t in temuan:
        if t.tingkat == "tinggi":
            poin_pola += POIN_POLAT_TINGGI
        else:
            poin_pola += POIN_POLAT_SEDANG
    poin_pola = min(poin_pola, BATAS_POLAT)
    if poin_pola:
        rincian["temuan_pola"] = poin_pola

    poin_perilaku = 0
    for p in perilaku:
        if p.jenis in POIN_PERILAKU:
            poin_perilaku += POIN_PERILAKU[p.jenis]
        elif p.jenis == "UserAgent":
            poin_perilaku += (
                POIN_AGEN_TINGGI if p.tingkat == "tinggi" else POIN_AGEN_SEDANG
            )
    poin_perilaku = min(poin_perilaku, BATAS_PERILAKU)
    if poin_perilaku:
        rincian["perilaku"] = poin_perilaku

    total = profil.total_permintaan
    if total >= AMBANG_RASIO_MINIMAL:
        gagal_404 = profil.per_status.get(404, 0)
        if gagal_404 / total > RASIO_404_BONUS:
            rincian["rasio_404"] = POIN_404
        gagal_masuk = profil.per_status.get(401, 0) + profil.per_status.get(
            403, 0
        )
        if gagal_masuk / total > RASIO_GAGAL_MASUK_BONUS:
            rincian["rasio_gagal_masuk"] = POIN_GAGAL_MASUK

    skor = min(sum(rincian.values()), SKOR_MAKSIMAL)
    return SkorRisiko(
        ip=profil.ip,
        skor=skor,
        tingkat=tingkat_skor(skor),
        rincian=rincian,
        jumlah_temuan=len(temuan),
        jumlah_perilaku=len(perilaku),
    )


def skor_semua_ip(per_ip, temuan=(), perilaku=()) -> list:
    """Hitung skor semua IP; kembalikan daftar terurut skor tertinggi.

    ``per_ip`` adalah dict ``ip -> ProfilIP`` dari
    ``agregasi_per_ip``. IP tanpa temuan apa pun tetap masuk daftar
    dengan skor 0 (tingkat "rendah") supaya laporan lengkap.
    """
    temuan_per_ip: dict = {}
    for t in temuan:
        temuan_per_ip.setdefault(t.entri.ip, []).append(t)
    perilaku_per_ip: dict = {}
    for p in perilaku:
        perilaku_per_ip.setdefault(p.ip, []).append(p)
    hasil = [
        hitung_skor_risiko(
            profil,
            temuan_per_ip.get(ip, ()),
            perilaku_per_ip.get(ip, ()),
        )
        for ip, profil in per_ip.items()
    ]
    hasil.sort(key=lambda s: (-s.skor, s.ip))
    return hasil
