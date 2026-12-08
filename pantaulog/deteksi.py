"""Mesin deteksi pola serangan pada satu entri log.

Day-1 mencakup tiga keluarga serangan yang paling sering terlihat di
log akses web:

- **SQLi** — injeksi SQL lewat query string (``UNION SELECT``,
  ``OR 1=1``, ``SLEEP()``, ``information_schema``, ...).
- **XSS** — injeksi skrip lewat parameter (``<script>``, event handler
  ``onerror=``, ``javascript:``, ``document.cookie``, ...).
- **Traversal** — penjelajahan direktori (``../``, ``/etc/passwd``,
  ``..%2f`` yang lolos encode ganda, ...).

Pencocokan dilakukan pada jalur yang sudah di-*decode* sekali
(``urllib.parse.unquote_plus``), supaya ``%2e%2e%2f`` tetap ketahuan
sebagai ``../``. Pola sengaja dibuat spesifik untuk menekan positif
palsu; deteksi perilaku (brute-force, pemindaian massal) menyusul di
Day-2 karena butuh agregasi antar-baris, bukan satu baris.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote_plus

from .parser import EntriLog

__all__ = ["Temuan", "ATURAN", "periksa", "analisis"]


@dataclass(frozen=True)
class Temuan:
    """Satu pola serangan yang cocok pada satu entri log."""

    entri: EntriLog
    jenis: str  # "SQLi" | "XSS" | "Traversal"
    pola: str  # potongan pola yang cocok (untuk penjelasan)
    deskripsi: str
    tingkat: str  # "tinggi" | "sedang"


# (jenis, pola regex, deskripsi, tingkat)
ATURAN: list = [
    # --- SQLi ---
    (
        "SQLi",
        r"union\s+(all\s+)?select",
        "UNION SELECT — mencoba menggabungkan hasil query lain",
        "tinggi",
    ),
    (
        "SQLi",
        r"or\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+",
        "OR 1=1 — kondisi selalu benar untuk melewati filter login",
        "tinggi",
    ),
    (
        "SQLi",
        r"['\"]\s*or\s+['\"]?\w+['\"]?\s*=",
        "' OR 'x'= — injeksi lewat tanda kutip",
        "tinggi",
    ),
    (
        "SQLi",
        r"select\s+.+\s+from\s+[a-z_][a-z0-9_]*",
        "SELECT ... FROM — mencoba membaca tabel lain",
        "tinggi",
    ),
    (
        "SQLi",
        r"(sleep|benchmark)\s*\(\s*\d+",
        "SLEEP()/BENCHMARK() — injeksi buta berbasis waktu",
        "sedang",
    ),
    (
        "SQLi",
        r";\s*(drop|delete|update|insert)\s+",
        "Perintah SQL destruktif setelah titik koma",
        "tinggi",
    ),
    (
        "SQLi",
        r"['\"]\s*(--|#)",
        "Tanda kutip diikuti komentar SQL — memotong sisa query",
        "tinggi",
    ),
    (
        "SQLi",
        r"(information_schema|xp_cmdshell|load_file\s*\()",
        "Akses metadata database / fungsi sistem",
        "tinggi",
    ),
    # --- XSS ---
    (
        "XSS",
        r"<\s*script",
        "Tag <script> — injeksi skrip",
        "tinggi",
    ),
    (
        "XSS",
        r"&lt;\s*script",
        "Tag <script> dalam bentuk entitas HTML",
        "tinggi",
    ),
    (
        "XSS",
        r"on(error|load|click|mouseover|focus|input|submit)\s*=",
        "Event handler HTML — mengeksekusi skrip saat event terjadi",
        "tinggi",
    ),
    (
        "XSS",
        r"javascript\s*:",
        "Skema javascript: — eksekusi skrip dari tautan",
        "tinggi",
    ),
    (
        "XSS",
        r"<\s*(img|svg|iframe|body|input|video)[^>]*\son\w+\s*=",
        "Tag HTML dengan event handler — vektor XSS klasik",
        "tinggi",
    ),
    (
        "XSS",
        r"alert\s*\(",
        "alert() — pemanggilan fungsi khas bukti XSS",
        "sedang",
    ),
    (
        "XSS",
        r"document\.(cookie|domain|location)",
        "Akses document.cookie/domain — pencurian sesi",
        "tinggi",
    ),
    # --- Path traversal ---
    (
        "Traversal",
        r"(\.\./|\.\.\\)",
        "Dot-dot-slash — naik ke direktori di atas web root",
        "tinggi",
    ),
    (
        "Traversal",
        r"(\.\.){2,}/",
        "Rangkaian ../ berulang — variasi traversal",
        "tinggi",
    ),
    (
        "Traversal",
        r"/etc/(passwd|shadow|hosts)",
        "Akses berkas sistem /etc — target traversal klasik",
        "tinggi",
    ),
    (
        "Traversal",
        r"(win\.ini|boot\.ini|windows/win\.ini)",
        "Akses berkas sistem Windows",
        "tinggi",
    ),
    (
        "Traversal",
        r"%2e%2e",
        "Traversal yang masih ter-encode (kemungkinan encode ganda)",
        "sedang",
    ),
]

ATURAN_KOMPILASI = [
    (jenis, re.compile(pola, re.IGNORECASE), deskripsi, tingkat)
    for jenis, pola, deskripsi, tingkat in ATURAN
]


def periksa(entri: EntriLog) -> list:
    """Periksa satu entri log; kembalikan daftar temuan (bisa kosong)."""
    sasaran = unquote_plus(entri.jalur)
    temuan = []
    for jenis, pola, deskripsi, tingkat in ATURAN_KOMPILASI:
        cocok = pola.search(sasaran)
        if cocok is not None:
            temuan.append(
                Temuan(
                    entri=entri,
                    jenis=jenis,
                    pola=cocok.group(0),
                    deskripsi=deskripsi,
                    tingkat=tingkat,
                )
            )
    return temuan


def analisis(daftar_entri) -> list:
    """Jalankan semua aturan pada semua entri; kembalikan semua temuan."""
    hasil = []
    for entri in daftar_entri:
        hasil.extend(periksa(entri))
    return hasil
