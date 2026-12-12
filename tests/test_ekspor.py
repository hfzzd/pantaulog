"""Unit test ekspor CSV (``pantaulog.ekspor``).

Ekspektasi dihitung tangan atas ``contoh/perilaku.log`` (28 entri)
dan diverifikasi terhadap modul analisis yang sama:

- temuan pola: 2, keduanya SQLi tingkat tinggi dari 203.0.113.7
  (satu baris UNION SELECT kena 2 aturan: "UNION SELECT" dan
  "SELECT username,password FROM users");
- perilaku: 5 — BruteForce 203.0.113.9 (6 percobaan), Pemindaian
  198.51.100.77 (12 jalur 404), UserAgent 203.0.113.7 x2 (Nikto dan
  sqlmap), UserAgent 198.51.100.23 x1 (agen kosong, sedang);
- profil IP: 5, diurutkan total permintaan menurun: 198.51.100.77
  (12), 192.168.1.10 (6), 203.0.113.9 (6), 203.0.113.7 (2),
  198.51.100.23 (2). 203.0.113.7 skor 60 "tinggi" + 2 temuan.
"""

import csv
import os
import shutil
import tempfile
import unittest

from pantaulog.agregasi import agregasi_per_ip
from pantaulog.cli import ringkasan
from pantaulog.deteksi import analisis
from pantaulog.ekspor import (
    KOLOM_IP,
    KOLOM_PERILAKU,
    KOLOM_TEMUAN,
    ekspor_semua,
    tulis_csv,
)
from pantaulog.parser import HasilBaca, baca_log
from pantaulog.perilaku import analisis_perilaku
from pantaulog.risiko import skor_semua_ip

CONTOH = os.path.join(
    os.path.dirname(__file__), "..", "contoh", "perilaku.log"
)


def baca_csv(jalur):
    """Baca CSV sebagai list dict (header dari baris pertama)."""
    with open(jalur, encoding="utf-8", newline="") as berkas:
        return list(csv.DictReader(berkas))


def header_csv(jalur):
    """Baca baris header mentah sebuah CSV."""
    with open(jalur, encoding="utf-8", newline="") as berkas:
        return next(csv.reader(berkas))


class TestEksporPerilakuLog(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp()
        hasil_baca = baca_log(CONTOH)
        temuan = analisis(hasil_baca.entri)
        perilaku = analisis_perilaku(hasil_baca.entri)
        profil = agregasi_per_ip(hasil_baca.entri, temuan, perilaku)
        skor_list = skor_semua_ip(profil, temuan, perilaku)
        data = ringkasan(hasil_baca, temuan, perilaku, profil=profil,
                          skor_list=skor_list)
        cls.awalan = os.path.join(cls.tmpdir, "laporan")
        cls.ditulis = ekspor_semua(data, profil, skor_list, cls.awalan)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmpdir)

    def test_mengembalikan_tiga_jalur(self):
        self.assertEqual(
            self.ditulis,
            [
                f"{self.awalan}-temuan.csv",
                f"{self.awalan}-perilaku.csv",
                f"{self.awalan}-ip.csv",
            ],
        )
        for jalur in self.ditulis:
            self.assertTrue(os.path.isfile(jalur))

    def test_csv_temuan_dua_baris_sql(self):
        jalur = f"{self.awalan}-temuan.csv"
        self.assertEqual(header_csv(jalur), KOLOM_TEMUAN)
        baris = baca_csv(jalur)
        self.assertEqual(len(baris), 2)
        for row in baris:
            self.assertEqual(row["ip"], "203.0.113.7")
            self.assertEqual(row["jenis"], "SQLi")
            self.assertEqual(row["tingkat"], "tinggi")
            self.assertEqual(
                row["jalur"],
                "/produk?id=1%20UNION%20SELECT%20username,password"
                "%20FROM%20users",
            )
            self.assertTrue(row["waktu"].startswith("2026-12-10T07:20:05"))
        self.assertEqual(
            sorted(row["pola"] for row in baris),
            [
                "SELECT username,password FROM users",
                "UNION SELECT",
            ],
        )

    def test_csv_perilaku_lima_baris(self):
        jalur = f"{self.awalan}-perilaku.csv"
        self.assertEqual(header_csv(jalur), KOLOM_PERILAKU)
        baris = baca_csv(jalur)
        self.assertEqual(len(baris), 5)
        self.assertEqual(
            sorted(row["jenis"] for row in baris),
            ["BruteForce", "Pemindaian", "UserAgent", "UserAgent",
             "UserAgent"],
        )
        bruteforce = next(
            row for row in baris if row["jenis"] == "BruteForce"
        )
        self.assertEqual(bruteforce["ip"], "203.0.113.9")
        self.assertEqual(bruteforce["jumlah"], "6")
        self.assertEqual(bruteforce["contoh"], "/masuk")
        self.assertEqual(bruteforce["tingkat"], "tinggi")
        self.assertTrue(bruteforce["mulai"].startswith("2026-12-10T07:11"))
        pemindaian = next(
            row for row in baris if row["jenis"] == "Pemindaian"
        )
        self.assertEqual(pemindaian["ip"], "198.51.100.77")
        self.assertEqual(pemindaian["jumlah"], "12")
        self.assertEqual(pemindaian["contoh"], "/wp-admin")
        ua_77 = [
            row for row in baris
            if row["jenis"] == "UserAgent" and row["ip"] == "203.0.113.7"
        ]
        self.assertEqual(len(ua_77), 2)
        self.assertEqual(
            sorted(row["contoh"] for row in ua_77), ["/", "/produk"]
        )
        ua_23 = next(
            row for row in baris
            if row["jenis"] == "UserAgent" and row["ip"] == "198.51.100.23"
        )
        self.assertEqual(ua_23["tingkat"], "sedang")

    def test_csv_ip_lima_baris_urut_total_menurun(self):
        jalur = f"{self.awalan}-ip.csv"
        self.assertEqual(header_csv(jalur), KOLOM_IP)
        baris = baca_csv(jalur)
        self.assertEqual(len(baris), 5)
        self.assertEqual(
            [row["ip"] for row in baris],
            [
                "198.51.100.77",
                "192.168.1.10",
                "203.0.113.9",
                "203.0.113.7",
                "198.51.100.23",
            ],
        )
        self.assertEqual(
            [row["total_permintaan"] for row in baris],
            ["12", "6", "6", "2", "2"],
        )

    def test_csv_ip_203_0_113_7_skor_60_tinggi(self):
        baris = baca_csv(f"{self.awalan}-ip.csv")
        row = next(r for r in baris if r["ip"] == "203.0.113.7")
        self.assertEqual(row["total_permintaan"], "2")
        self.assertEqual(row["temuan_total"], "2")
        self.assertEqual(row["perilaku"], "UserAgent")
        self.assertEqual(row["agen_unik"], "2")
        self.assertEqual(row["jalur_unik"], "2")
        self.assertEqual(row["skor_risiko"], "60")
        self.assertEqual(row["tingkat_risiko"], "tinggi")

    def test_csv_ip_lainnya_skor_cocok(self):
        baris = {
            row["ip"]: row for row in baca_csv(f"{self.awalan}-ip.csv")
        }
        self.assertEqual(baris["198.51.100.77"]["skor_risiko"], "50")
        self.assertEqual(baris["198.51.100.77"]["tingkat_risiko"], "tinggi")
        self.assertEqual(baris["198.51.100.77"]["perilaku"], "Pemindaian")
        self.assertEqual(baris["203.0.113.9"]["skor_risiko"], "50")
        self.assertEqual(baris["203.0.113.9"]["perilaku"], "BruteForce")
        self.assertEqual(baris["198.51.100.23"]["skor_risiko"], "5")
        self.assertEqual(baris["198.51.100.23"]["tingkat_risiko"], "rendah")
        self.assertEqual(baris["192.168.1.10"]["skor_risiko"], "0")
        self.assertEqual(baris["192.168.1.10"]["tingkat_risiko"], "rendah")
        self.assertEqual(baris["192.168.1.10"]["perilaku"], "")


class TestEksporKosong(unittest.TestCase):
    def test_csv_kosong_tetap_berheader(self):
        tmpdir = tempfile.mkdtemp()
        try:
            awalan = os.path.join(tmpdir, "kosong")
            data = {"temuan": [], "perilaku": []}
            ditulis = ekspor_semua(data, {}, [], awalan)
            self.assertEqual(len(ditulis), 3)
            self.assertEqual(header_csv(ditulis[0]), KOLOM_TEMUAN)
            self.assertEqual(header_csv(ditulis[1]), KOLOM_PERILAKU)
            self.assertEqual(header_csv(ditulis[2]), KOLOM_IP)
            for jalur in ditulis:
                self.assertEqual(baca_csv(jalur), [])
        finally:
            shutil.rmtree(tmpdir)


class TestTulisCsv(unittest.TestCase):
    def test_kunci_hilang_kosong_dan_kunci_lebih_diabaikan(self):
        tmpdir = tempfile.mkdtemp()
        try:
            jalur = os.path.join(tmpdir, "uji.csv")
            tulis_csv(
                [
                    {"ip": "203.0.113.7", "skor_risiko": 60,
                     "tidak_ada_di_kolom": "abaikan"},
                    {"ip": "192.168.1.10"},
                ],
                ["ip", "skor_risiko"],
                jalur,
            )
            baris = baca_csv(jalur)
            self.assertEqual(len(baris), 2)
            self.assertEqual(baris[0]["ip"], "203.0.113.7")
            self.assertEqual(baris[0]["skor_risiko"], "60")
            self.assertNotIn("tidak_ada_di_kolom", baris[0])
            self.assertEqual(baris[1]["skor_risiko"], "")
        finally:
            shutil.rmtree(tmpdir)


if __name__ == "__main__":
    unittest.main()
