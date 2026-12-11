"""Unit test ambang peringatan (``pantaulog.ambang``).

Ekspektasi dihitung tangan atas ``contoh/perilaku.log`` (28 entri,
skor dari ``risiko.py``: 203.0.113.7 = 60, 198.51.100.77 = 50,
203.0.113.9 = 50, 198.51.100.23 = 5, 192.168.1.10 = 0; temuan pola 2):

- Ambang bawaan (kritis 75, tinggi 50, temuan_total 20) → 3 peringatan,
  semuanya tingkat "tinggi", tanpa peringatan agregat.
- ``temuan_total=2`` → tambah 1 peringatan agregat (ip None).
- ``skor_kritis=60`` → 203.0.113.7 naik menjadi "kritis", dua lainnya
  tetap "tinggi".
- Log bersih (tanpa temuan maupun perilaku) → tidak ada peringatan.
"""

import os
import unittest
from datetime import datetime, timedelta, timezone

from pantaulog.agregasi import agregasi_per_ip
from pantaulog.ambang import AMBANG_BAWAAN, Ambang, periksa_ambang
from pantaulog.deteksi import analisis
from pantaulog.parser import baca_log, parse_baris
from pantaulog.perilaku import analisis_perilaku
from pantaulog.risiko import skor_semua_ip

CONTOH = os.path.join(
    os.path.dirname(__file__), "..", "contoh", "perilaku.log"
)
WIB = timezone(timedelta(hours=7))
DASAR = datetime(2026, 12, 10, 7, 0, tzinfo=WIB)


def skor_dan_temuan_total():
    """Skor + jumlah temuan pola atas contoh/perilaku.log."""
    hasil_baca = baca_log(CONTOH)
    temuan = analisis(hasil_baca.entri)
    perilaku = analisis_perilaku(hasil_baca.entri)
    profil = agregasi_per_ip(hasil_baca.entri, temuan, perilaku)
    return skor_semua_ip(profil, temuan, perilaku), len(temuan)


def entri_bersih():
    """Dua permintaan biasa dari satu IP — log bersih."""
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
    return entri


class TestAmbangBawaan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.skor, cls.temuan_total = skor_dan_temuan_total()

    def test_tiga_peringatan_tinggi(self):
        peringatan = periksa_ambang(self.skor, self.temuan_total)
        self.assertEqual(len(peringatan), 3)
        self.assertTrue(
            all(p.tingkat == "tinggi" for p in peringatan)
        )
        self.assertEqual(
            [p.ip for p in peringatan],
            ["203.0.113.7", "198.51.100.77", "203.0.113.9"],
        )

    def test_peringatan_membawa_judul_pesan_saran(self):
        peringatan = periksa_ambang(self.skor, self.temuan_total)
        for p in peringatan:
            self.assertIn(p.ip, p.judul)
            self.assertIn(str(60 if p.ip == "203.0.113.7" else 50), p.pesan)
            self.assertTrue(p.saran)

    def test_temuan_total_rendah_tidak_pic_agregat(self):
        # 2 temuan pola < ambang bawaan 20: tanpa peringatan agregat.
        self.assertEqual(self.temuan_total, 2)
        peringatan = periksa_ambang(self.skor, self.temuan_total)
        self.assertTrue(all(p.ip is not None for p in peringatan))


class TestAmbangDiubah(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.skor, cls.temuan_total = skor_dan_temuan_total()

    def test_temuan_total_2_tambah_agregat(self):
        peringatan = periksa_ambang(
            self.skor, self.temuan_total, Ambang(temuan_total=2)
        )
        self.assertEqual(len(peringatan), 4)
        agregat = peringatan[-1]
        self.assertIsNone(agregat.ip)
        self.assertEqual(agregat.tingkat, "peringatan")
        self.assertIn("2", agregat.judul)
        self.assertTrue(agregat.saran)

    def test_skor_kritis_60_naikkan_203_0_113_7(self):
        peringatan = periksa_ambang(
            self.skor, self.temuan_total, Ambang(skor_kritis=60)
        )
        self.assertEqual(len(peringatan), 3)
        self.assertEqual(peringatan[0].ip, "203.0.113.7")
        self.assertEqual(peringatan[0].tingkat, "kritis")
        self.assertEqual(peringatan[1].tingkat, "tinggi")
        self.assertEqual(peringatan[2].tingkat, "tinggi")

    def test_skor_tinggi_5_tambah_ip_rendah(self):
        # Ambang tinggi 5: 198.51.100.23 (skor 5) ikut diperingatkan.
        peringatan = periksa_ambang(
            self.skor, self.temuan_total, Ambang(skor_tinggi=5)
        )
        self.assertEqual(len(peringatan), 4)
        self.assertEqual(peringatan[-1].ip, "198.51.100.23")

    def test_kritis_didahulukan_dari_tinggi(self):
        peringatan = periksa_ambang(
            self.skor,
            self.temuan_total,
            Ambang(skor_kritis=50, skor_tinggi=5),
        )
        tingkat = [p.tingkat for p in peringatan]
        self.assertEqual(
            tingkat, ["kritis", "kritis", "kritis", "tinggi"]
        )


class TestLogBersih(unittest.TestCase):
    def test_tanpa_peringatan(self):
        entri = entri_bersih()
        temuan = analisis(entri)
        perilaku = analisis_perilaku(entri)
        profil = agregasi_per_ip(entri, temuan, perilaku)
        skor = skor_semua_ip(profil, temuan, perilaku)
        self.assertEqual(periksa_ambang(skor, len(temuan)), [])
        self.assertEqual(
            periksa_ambang(skor, len(temuan), AMBANG_BAWAAN), []
        )


if __name__ == "__main__":
    unittest.main()
