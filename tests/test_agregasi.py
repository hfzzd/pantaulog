"""Unit test agregasi per IP + ringkasan harian (``pantaulog.agregasi``).

Harapan dihitung tangan atas ``contoh/perilaku.log`` (28 entri, 5 IP):

- 192.168.1.10 — 6 entri normal (2x 200, 1x 302, 1x 401, 2x 404).
- 203.0.113.9 — 6x POST /masuk gagal (5x 401, 1x 403), curl.
- 198.51.100.77 — 12x 404, 12 jalur berbeda.
- 203.0.113.7 — 2 entri; satu baris UNION SELECT kena 2 aturan SQLi;
  agen Nikto + sqlmap.
- 198.51.100.23 — 2 entri; satu agen kosong, satu curl.
"""

import unittest
from datetime import date
from pathlib import Path

from pantaulog.agregasi import agregasi_per_ip, ringkasan_harian
from pantaulog.deteksi import analisis
from pantaulog.parser import baca_log
from pantaulog.perilaku import analisis_perilaku

CONTOH = Path(__file__).resolve().parent.parent / "contoh" / "perilaku.log"


def muat():
    """Baca contoh log + jalankan deteksi pola dan perilaku."""
    hasil = baca_log(str(CONTOH))
    temuan = analisis(hasil.entri)
    perilaku = analisis_perilaku(hasil.entri)
    return hasil, temuan, perilaku


class TestAgregasiPerIP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hasil, cls.temuan, cls.perilaku = muat()
        cls.profil = agregasi_per_ip(cls.hasil.entri, cls.temuan, cls.perilaku)

    def test_jumlah_entri_dan_ip(self):
        self.assertEqual(len(self.hasil.entri), 28)
        self.assertEqual(len(self.profil), 5)

    def test_ip_normal_tanpa_temuan(self):
        p = self.profil["192.168.1.10"]
        self.assertEqual(p.total_permintaan, 6)
        self.assertEqual(p.per_status, {200: 2, 302: 1, 401: 1, 404: 2})
        self.assertEqual(p.per_metode, {"GET": 4, "POST": 2})
        self.assertEqual(p.jalur_unik, 5)
        self.assertEqual(
            p.agen_unik, ["Mozilla/5.0 (Windows NT 10.0; Win64; x64)"]
        )
        self.assertEqual(p.temuan_per_jenis, {})
        self.assertEqual(p.perilaku, [])
        self.assertEqual((p.pertama.hour, p.pertama.minute), (7, 10))
        self.assertEqual((p.terakhir.hour, p.terakhir.minute), (7, 45))

    def test_ip_brute_force(self):
        p = self.profil["203.0.113.9"]
        self.assertEqual(p.total_permintaan, 6)
        self.assertEqual(p.per_status, {401: 5, 403: 1})
        self.assertEqual(p.per_metode, {"POST": 6})
        self.assertEqual(p.jalur_unik, 1)
        self.assertEqual(p.agen_unik, ["curl/8.5.0"])
        self.assertEqual(p.temuan_per_jenis, {})
        self.assertEqual(p.perilaku, ["BruteForce"])

    def test_ip_pemindai(self):
        p = self.profil["198.51.100.77"]
        self.assertEqual(p.total_permintaan, 12)
        self.assertEqual(p.per_status, {404: 12})
        self.assertEqual(p.per_metode, {"GET": 12})
        self.assertEqual(p.jalur_unik, 12)
        self.assertEqual(p.perilaku, ["Pemindaian"])

    def test_ip_sqlmap_dan_nikto(self):
        p = self.profil["203.0.113.7"]
        self.assertEqual(p.total_permintaan, 2)
        # Satu baris UNION SELECT kena 2 aturan SQLi (Day-1).
        self.assertEqual(p.temuan_per_jenis, {"SQLi": 2})
        # Dua temuan UserAgent (Nikto + sqlmap) diringkas jadi satu jenis.
        self.assertEqual(p.perilaku, ["UserAgent"])
        self.assertEqual(p.agen_unik, ["Nikto/2.5.0", "sqlmap/1.7.2"])

    def test_ip_agen_kosong(self):
        p = self.profil["198.51.100.23"]
        self.assertEqual(p.total_permintaan, 2)
        self.assertEqual(p.jalur_unik, 2)
        # Agen kosong tidak masuk daftar agen unik.
        self.assertEqual(p.agen_unik, ["curl/8.5.0"])
        self.assertEqual(p.perilaku, ["UserAgent"])

    def test_kosong_tanpa_profil(self):
        self.assertEqual(agregasi_per_ip([]), {})


class TestRingkasanHarian(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hasil, cls.temuan, cls.perilaku = muat()
        cls.harian = ringkasan_harian(
            cls.hasil.entri, cls.temuan, cls.perilaku
        )

    def test_satu_tanggal_sesuai_hitungan_tangan(self):
        self.assertEqual(list(self.harian), [date(2026, 12, 10)])
        baris = self.harian[date(2026, 12, 10)]
        self.assertEqual(baris["entri"], 28)
        self.assertEqual(baris["temuan"], 2)
        self.assertEqual(baris["per_jenis"], {"SQLi": 2})
        self.assertEqual(baris["ip_unik"], 5)
        self.assertEqual(
            baris["perilaku"],
            {"BruteForce": 1, "Pemindaian": 1, "UserAgent": 3},
        )

    def test_kosong_tanpa_baris(self):
        self.assertEqual(ringkasan_harian([]), {})


if __name__ == "__main__":
    unittest.main()
