"""Unit test laporan (``pantaulog.laporan``).

Ekspektasi atas ``contoh/perilaku.log`` (28 entri, ringkasan harian
2026-12-10): laporan teks dan Markdown memuat judul, 3 peringatan,
4 IP berisiko (skor > 0), dan ringkasan harian 2026-12-10 — dan isi
keduanya sama, diperiksa lewat potongan kunci yang harus muncul di
kedua keluaran.
"""

import os
import unittest
from datetime import datetime, timedelta, timezone

from pantaulog.cli import ringkasan
from pantaulog.deteksi import analisis
from pantaulog.laporan import render_markdown, render_teks
from pantaulog.parser import HasilBaca, baca_log, parse_baris
from pantaulog.perilaku import analisis_perilaku

CONTOH = os.path.join(
    os.path.dirname(__file__), "..", "contoh", "perilaku.log"
)
WIB = timezone(timedelta(hours=7))
DASAR = datetime(2026, 12, 10, 7, 0, tzinfo=WIB)

# Potongan kunci yang wajib sama di laporan teks dan Markdown.
POTONGAN_KUNCI = [
    "203.0.113.7",
    "198.51.100.77",
    "203.0.113.9",
    "198.51.100.23",
    "2026-12-10",
    "Peringatan (3)",
    "IP berisiko teratas (4)",
    "IP 203.0.113.7 berisiko tinggi (skor 60)",
    "IP 198.51.100.77 berisiko tinggi (skor 50)",
    "IP 203.0.113.9 berisiko tinggi (skor 50)",
]


def data_perilaku():
    """Dict terstruktur atas contoh/perilaku.log."""
    hasil_baca = baca_log(CONTOH)
    temuan = analisis(hasil_baca.entri)
    perilaku = analisis_perilaku(hasil_baca.entri)
    return ringkasan(
        hasil_baca, temuan, perilaku, berkas="contoh/perilaku.log"
    )


def data_bersih():
    """Dict terstruktur atas dua permintaan biasa (log bersih)."""
    entri = []
    for menit, jalur in enumerate(("/beranda", "/tentang")):
        waktu = (DASAR + timedelta(minutes=menit)).strftime(
            "%d/%b/%Y:%H:%M:%S %z"
        )
        baris = (
            f'192.168.1.10 - - [{waktu}] "GET {jalur} HTTP/1.1" 200 512 '
            f'"-" "Mozilla/5.0"'
        )
        entri.append(parse_baris(baris))
    hasil_baca = HasilBaca(entri=entri, baris_rusak=0)
    temuan = analisis(hasil_baca.entri)
    perilaku = analisis_perilaku(hasil_baca.entri)
    return ringkasan(hasil_baca, temuan, perilaku, berkas="bersih.log")


class TestLaporanPerilakuLog(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = data_perilaku()
        cls.teks = render_teks(cls.data)
        cls.md = render_markdown(cls.data)

    def test_teks_memuat_judul_peringatan_ip_risiko(self):
        self.assertIn("Laporan Analisis Log", self.teks)
        self.assertIn("Peringatan (3)", self.teks)
        self.assertIn("IP berisiko teratas (4)", self.teks)
        self.assertIn("2026-12-10", self.teks)

    def test_markdown_memuat_judul_peringatan_ip_risiko(self):
        self.assertIn("# Laporan Analisis Log", self.md)
        self.assertIn("## Peringatan (3)", self.md)
        self.assertIn("## IP berisiko teratas (4)", self.md)
        self.assertIn("| 2026-12-10 |", self.md)

    def test_isi_sama_di_kedua_format(self):
        for potongan in POTONGAN_KUNCI:
            with self.subTest(potongan=potongan):
                self.assertIn(potongan, self.teks)
                self.assertIn(potongan, self.md)

    def test_empat_ip_berisiko_tercantum(self):
        for ip in (
            "203.0.113.7",
            "198.51.100.77",
            "203.0.113.9",
            "198.51.100.23",
        ):
            self.assertIn(ip, self.teks)
            self.assertIn(ip, self.md)
        # IP skor 0 tidak masuk daftar IP berisiko.
        self.assertNotIn("192.168.1.10", self.teks.split("IP berisiko")[1])
        self.assertNotIn("192.168.1.10", self.md.split("IP berisiko")[1])

    def test_tanggal_laporan_dan_versi_tercantum(self):
        self.assertIn(self.data["tanggal_laporan"], self.teks)
        self.assertIn(self.data["tanggal_laporan"], self.md)
        self.assertIn("PantauLog 0.1.0", self.teks)
        self.assertIn("PantauLog 0.1.0", self.md)


class TestLaporanLogBersih(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = data_bersih()
        cls.teks = render_teks(cls.data)
        cls.md = render_markdown(cls.data)

    def test_tanpa_bagian_peringatan_dan_ip_berisiko(self):
        self.assertNotIn("Peringatan", self.teks)
        self.assertNotIn("IP berisiko", self.teks)
        self.assertNotIn("Peringatan", self.md)
        self.assertNotIn("IP berisiko", self.md)

    def test_keterangan_log_bersih_di_kedua_format(self):
        self.assertIn("Log bersih", self.teks)
        self.assertIn("Log bersih", self.md)


class TestLaporanDictLama(unittest.TestCase):
    def test_tanpa_kunci_skor_dan_peringatan_tetap_dirender(self):
        # Dict dari versi lama (tanpa skor_risiko/peringatan) tidak
        # boleh membuat render gagal.
        data = data_perilaku()
        del data["skor_risiko"]
        del data["peringatan"]
        self.assertIn("Laporan Analisis Log", render_teks(data))
        self.assertIn("# Laporan Analisis Log", render_markdown(data))


if __name__ == "__main__":
    unittest.main()
