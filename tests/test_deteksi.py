"""Unit test mesin deteksi pola serangan (``pantaulog.deteksi``)."""

import unittest

from pantaulog.deteksi import analisis, periksa
from pantaulog.parser import parse_baris

WAKTU = "[09/Dec/2026:07:02:03 +0700]"


def entri_dari_jalur(jalur: str, ip: str = "203.0.113.7"):
    """Bangun satu entri log dari jalur yang diberikan."""
    baris = (
        f'{ip} - - {WAKTU} "GET {jalur} HTTP/1.1" 200 2210 "-" "sqlmap/1.7.2"'
    )
    entri = parse_baris(baris)
    assert entri is not None, baris
    return entri


def jenis_temuan(jalur: str) -> set:
    return {t.jenis for t in periksa(entri_dari_jalur(jalur))}


class TestDeteksiSQLi(unittest.TestCase):
    def test_union_select(self):
        self.assertIn(
            "SQLi",
            jenis_temuan("/produk?id=1%20UNION%20SELECT%20username,password%20FROM%20users"),
        )

    def test_or_satu_sama_dengan_satu(self):
        self.assertIn(
            "SQLi",
            jenis_temuan("/produk?id=1%27%20OR%20%271%27=%271"),
        )

    def test_sleep_buta(self):
        self.assertIn("SQLi", jenis_temuan("/cari?q=1%20AND%20SLEEP(5)"))

    def test_komentar_sql(self):
        self.assertIn("SQLi", jenis_temuan("/masuk?user=admin%27--"))


class TestDeteksiXSS(unittest.TestCase):
    def test_script_terencode(self):
        # %3Cscript%3E harus ter-decode dulu sebelum dicocokkan.
        self.assertIn(
            "XSS",
            jenis_temuan("/cari?q=%3Cscript%3Ealert(1)%3C/script%3E"),
        )

    def test_script_polosan(self):
        self.assertIn("XSS", jenis_temuan("/cari?q=<script>alert(1)</script>"))

    def test_event_handler_onerror(self):
        self.assertIn(
            "XSS",
            jenis_temuan('/cari?q=<img%20src=x%20onerror=alert(1)>'),
        )

    def test_javascript_uri(self):
        self.assertIn("XSS", jenis_temuan("/cari?q=javascript:alert(1)"))


class TestDeteksiTraversal(unittest.TestCase):
    def test_dot_dot_slash_terencode(self):
        # %2e%2e%2f harus ter-decode menjadi ../ sebelum dicocokkan.
        self.assertIn("Traversal", jenis_temuan("/%2e%2e%2f%2e%2e%2fetc/passwd"))

    def test_dot_dot_slash_polosan(self):
        self.assertIn("Traversal", jenis_temuan("/../../../../etc/passwd"))

    def test_etc_passwd(self):
        self.assertIn("Traversal", jenis_temuan("/unduh?berkas=/etc/passwd"))

    def test_win_ini(self):
        self.assertIn("Traversal", jenis_temuan("/..%5c..%5cwindows/win.ini"))


class TestLaluLintasNormal(unittest.TestCase):
    def test_tidak_ada_temuan(self):
        jalur_normal = [
            "/",
            "/produk?id=12",
            "/cari?q=buku+python",
            "/tentang",
            "/keranjang",
            "/produk?kategori=elektronik&urut=harga",
        ]
        for jalur in jalur_normal:
            with self.subTest(jalur=jalur):
                self.assertEqual(periksa(entri_dari_jalur(jalur)), [])

    def test_kata_biasa_tidak_memicu(self):
        # "select" sebagai kata biasa tanpa pola injeksi bukan SQLi.
        self.assertEqual(periksa(entri_dari_jalur("/cari?q=select+warna")), [])


class TestAnalisis(unittest.TestCase):
    def test_gabungan_beberapa_entri(self):
        entri = [
            entri_dari_jalur("/produk?id=1%20UNION%20SELECT%20x%20FROM%20y"),
            entri_dari_jalur("/"),
            entri_dari_jalur("/%2e%2e%2fetc/passwd"),
        ]
        temuan = analisis(entri)
        # UNION SELECT memicu 2 aturan SQLi; traversal memicu 2 aturan.
        self.assertEqual(len(temuan), 4)
        self.assertEqual({t.jenis for t in temuan}, {"SQLi", "Traversal"})

    def test_kosong_tanpa_temuan(self):
        self.assertEqual(analisis([entri_dari_jalur("/"), entri_dari_jalur("/tentang")]), [])


if __name__ == "__main__":
    unittest.main()
