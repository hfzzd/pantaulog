"""Unit test skor risiko (``pantaulog.risiko``).

Ekspektasi dihitung tangan atas ``contoh/perilaku.log`` (28 entri):

- 203.0.113.7 = 60 "tinggi": temuan_pola +30 (satu baris UNION SELECT
  kena 2 aturan tingkat tinggi, 2 x 15) + perilaku +30 (Nikto +15 dan
  sqlmap +15, keduanya UserAgent tingkat tinggi).
- 198.51.100.77 = 50 "tinggi": Pemindaian +40 + rasio_404 +10
  (12 dari 12 permintaan dijawab 404).
- 203.0.113.9 = 50 "tinggi": BruteForce +45 + rasio_gagal_masuk +5
  (6 dari 6 percobaan masuk dijawab 401/403).
- 198.51.100.23 = 5 "rendah": UserAgent sedang (agen kosong) +5.
- 192.168.1.10 = 0 "rendah": tanpa temuan, rasio error di bawah batas.
"""

import os
import unittest

from pantaulog.agregasi import agregasi_per_ip
from pantaulog.deteksi import analisis
from pantaulog.parser import baca_log
from pantaulog.perilaku import analisis_perilaku
from pantaulog.risiko import hitung_skor_risiko, skor_semua_ip, tingkat_skor

CONTOH = os.path.join(
    os.path.dirname(__file__), "..", "contoh", "perilaku.log"
)


def skor_per_ip():
    """Hitung skor atas contoh/perilaku.log; kembalikan dict ip -> SkorRisiko."""
    hasil_baca = baca_log(CONTOH)
    temuan = analisis(hasil_baca.entri)
    perilaku = analisis_perilaku(hasil_baca.entri)
    profil = agregasi_per_ip(hasil_baca.entri, temuan, perilaku)
    return {
        s.ip: s for s in skor_semua_ip(profil, temuan, perilaku)
    }, temuan, perilaku


class TestSkorPerilakuLog(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.skor, cls.temuan, cls.perilaku = skor_per_ip()

    def test_203_0_113_7_skor_60_tinggi(self):
        skor = self.skor["203.0.113.7"]
        self.assertEqual(skor.skor, 60)
        self.assertEqual(skor.tingkat, "tinggi")
        self.assertEqual(
            skor.rincian, {"temuan_pola": 30, "perilaku": 30}
        )
        self.assertEqual(skor.jumlah_temuan, 2)
        self.assertEqual(skor.jumlah_perilaku, 2)

    def test_198_51_100_77_skor_50_tinggi(self):
        skor = self.skor["198.51.100.77"]
        self.assertEqual(skor.skor, 50)
        self.assertEqual(skor.tingkat, "tinggi")
        self.assertEqual(
            skor.rincian, {"perilaku": 40, "rasio_404": 10}
        )
        self.assertEqual(skor.jumlah_temuan, 0)
        self.assertEqual(skor.jumlah_perilaku, 1)

    def test_203_0_113_9_skor_50_tinggi(self):
        skor = self.skor["203.0.113.9"]
        self.assertEqual(skor.skor, 50)
        self.assertEqual(skor.tingkat, "tinggi")
        self.assertEqual(
            skor.rincian, {"perilaku": 45, "rasio_gagal_masuk": 5}
        )
        self.assertEqual(skor.jumlah_perilaku, 1)

    def test_198_51_100_23_skor_5_rendah(self):
        skor = self.skor["198.51.100.23"]
        self.assertEqual(skor.skor, 5)
        self.assertEqual(skor.tingkat, "rendah")
        self.assertEqual(skor.rincian, {"perilaku": 5})

    def test_192_168_1_10_skor_0_rendah(self):
        skor = self.skor["192.168.1.10"]
        self.assertEqual(skor.skor, 0)
        self.assertEqual(skor.tingkat, "rendah")
        self.assertEqual(skor.rincian, {})
        self.assertEqual(skor.jumlah_temuan, 0)
        self.assertEqual(skor.jumlah_perilaku, 0)

    def test_terurut_skor_tertinggi_dulu(self):
        hasil_baca = baca_log(CONTOH)
        temuan = analisis(hasil_baca.entri)
        perilaku = analisis_perilaku(hasil_baca.entri)
        profil = agregasi_per_ip(hasil_baca.entri, temuan, perilaku)
        urutan = [s.ip for s in skor_semua_ip(profil, temuan, perilaku)]
        self.assertEqual(
            urutan,
            [
                "203.0.113.7",
                "198.51.100.77",
                "203.0.113.9",
                "198.51.100.23",
                "192.168.1.10",
            ],
        )


class TestTingkatSkorBatas(unittest.TestCase):
    def test_batas_bawah_tiap_tingkat(self):
        self.assertEqual(tingkat_skor(0), "rendah")
        self.assertEqual(tingkat_skor(24), "rendah")
        self.assertEqual(tingkat_skor(25), "sedang")
        self.assertEqual(tingkat_skor(49), "sedang")
        self.assertEqual(tingkat_skor(50), "tinggi")
        self.assertEqual(tingkat_skor(74), "tinggi")
        self.assertEqual(tingkat_skor(75), "kritis")
        self.assertEqual(tingkat_skor(100), "kritis")


class TestSkorDibatasi(unittest.TestCase):
    def test_skor_tidak_melebihi_100(self):
        # Profil buatan: banyak bukti sekaligus — skor mentah di atas
        # 100 harus dipotong menjadi 100 (tingkat kritis).
        from pantaulog.agregasi import ProfilIP
        from pantaulog.deteksi import Temuan
        from pantaulog.parser import parse_baris
        from pantaulog.perilaku import TemuanPerilaku

        baris = parse_baris(
            '203.0.113.7 - - [10/Dec/2026:07:20:05 +0700] '
            '"GET /produk?id=1%20UNION%20SELECT%20a%20FROM%20b HTTP/1.1" '
            '200 512 "-" "sqlmap/1.7.2"'
        )
        profil = ProfilIP(
            ip="203.0.113.7", total_permintaan=10, per_status={404: 9}
        )
        temuan = [
            Temuan(
                entri=baris, jenis="SQLi", tingkat="tinggi",
                pola="UNION SELECT", deskripsi="uji",
            )
            for _ in range(5)
        ]
        perilaku = [
            TemuanPerilaku(
                ip="203.0.113.7", jenis="BruteForce", tingkat="tinggi",
                jumlah=6, mulai=baris.waktu, selesai=baris.waktu,
                contoh="/masuk", deskripsi="uji",
            ),
            TemuanPerilaku(
                ip="203.0.113.7", jenis="Pemindaian", tingkat="tinggi",
                jumlah=12, mulai=baris.waktu, selesai=baris.waktu,
                contoh="/wp-admin", deskripsi="uji",
            ),
        ]
        skor = hitung_skor_risiko(profil, temuan, perilaku)
        self.assertEqual(skor.skor, 100)
        self.assertEqual(skor.tingkat, "kritis")


if __name__ == "__main__":
    unittest.main()
