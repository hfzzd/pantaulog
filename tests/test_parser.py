"""Unit test parser log format gabungan (``pantaulog.parser``)."""

import io
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from pantaulog.parser import EntriLog, baca_log, parse_baris

BARIS_VALID = (
    '192.168.1.10 - - [09/Dec/2026:07:01:12 +0700] '
    '"GET /produk?id=12 HTTP/1.1" 200 1842 '
    '"http://toko.example/" "Mozilla/5.0"'
)


class TestParseBaris(unittest.TestCase):
    def test_baris_valid_field_benar(self):
        entri = parse_baris(BARIS_VALID)
        self.assertIsInstance(entri, EntriLog)
        self.assertEqual(entri.ip, "192.168.1.10")
        self.assertEqual(entri.metode, "GET")
        self.assertEqual(entri.jalur, "/produk?id=12")
        self.assertEqual(entri.protokol, "HTTP/1.1")
        self.assertEqual(entri.status, 200)
        self.assertEqual(entri.ukuran, 1842)
        self.assertEqual(entri.perujuk, "http://toko.example/")
        self.assertEqual(entri.agen, "Mozilla/5.0")

    def test_baris_valid_waktu_dan_zona(self):
        entri = parse_baris(BARIS_VALID)
        self.assertEqual(
            entri.waktu,
            datetime(2026, 12, 9, 7, 1, 12, tzinfo=timezone(timedelta(hours=7))),
        )
        self.assertEqual(entri.waktu.utcoffset(), timedelta(hours=7))

    def test_zona_lain_dibaca_benar(self):
        baris = BARIS_VALID.replace("+0700", "-0500")
        entri = parse_baris(baris)
        self.assertEqual(entri.waktu.utcoffset(), timedelta(hours=-5))
        # 07:01:12 pada UTC-5 sama dengan 12:01:12 UTC.
        self.assertEqual(
            entri.waktu.astimezone(timezone.utc),
            datetime(2026, 12, 9, 12, 1, 12, tzinfo=timezone.utc),
        )

    def test_baris_rusak_mengembalikan_none(self):
        for baris in (
            "baris ini sengaja rusak dan harus dilewati parser",
            "",
            "192.168.1.10 - - [09/Dec/2026:07:01:12 +0700]",
            '192.168.1.10 - - [bukan-waktu] "GET / HTTP/1.1" 200 1 "-" "-"',
        ):
            with self.subTest(baris=baris):
                self.assertIsNone(parse_baris(baris))

    def test_ukuran_strip_jadi_nol(self):
        baris = BARIS_VALID.replace("1842", "-")
        entri = parse_baris(baris)
        self.assertEqual(entri.ukuran, 0)

    def test_perujuk_dan_agen_strip_jadi_kosong(self):
        baris = (
            '192.168.1.10 - - [09/Dec/2026:07:01:12 +0700] '
            '"GET / HTTP/1.1" 200 4312 "-" "-"'
        )
        entri = parse_baris(baris)
        self.assertEqual(entri.perujuk, "")
        self.assertEqual(entri.agen, "")

    def test_jalur_tanpa_query(self):
        entri = parse_baris(BARIS_VALID)
        self.assertEqual(entri.jalur_tanpa_query, "/produk")


class TestBacaLog(unittest.TestCase):
    def _tulis_log(self, isi: str) -> str:
        berkas = tempfile.NamedTemporaryFile(
            "w", suffix=".log", delete=False, encoding="utf-8"
        )
        berkas.write(isi)
        berkas.close()
        self.addCleanup(os.unlink, berkas.name)
        return berkas.name

    def test_menghitung_baris_rusak(self):
        lokasi = self._tulis_log(
            BARIS_VALID + "\n"
            "baris rusak satu\n"
            + BARIS_VALID.replace("192.168.1.10", "10.0.0.1")
            + "\n"
            "baris rusak dua\n"
        )
        hasil = baca_log(lokasi)
        self.assertEqual(len(hasil.entri), 2)
        self.assertEqual(hasil.baris_rusak, 2)
        self.assertEqual(hasil.total_baris, 4)
        self.assertEqual(hasil.entri[1].ip, "10.0.0.1")

    def test_baris_kosong_dilewati_tanpa_dihitung_rusak(self):
        lokasi = self._tulis_log(BARIS_VALID + "\n\n\n")
        hasil = baca_log(lokasi)
        self.assertEqual(len(hasil.entri), 1)
        self.assertEqual(hasil.baris_rusak, 0)

    def test_berkas_kosong(self):
        lokasi = self._tulis_log("")
        hasil = baca_log(lokasi)
        self.assertEqual(hasil.entri, [])
        self.assertEqual(hasil.baris_rusak, 0)


if __name__ == "__main__":
    unittest.main()
