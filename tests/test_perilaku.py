"""Unit test deteksi perilaku (``pantaulog.perilaku``)."""

import unittest
from datetime import datetime, timedelta, timezone

from pantaulog.parser import parse_baris
from pantaulog.perilaku import (
    analisis_perilaku,
    deteksi_agen_mencurigakan,
    deteksi_brute_force,
    deteksi_pemindaian,
)

WIB = timezone(timedelta(hours=7))
DASAR = datetime(2026, 12, 10, 7, 0, tzinfo=WIB)


def baris_log(ip, menit, metode="GET", jalur="/", status=200, agen="Mozilla/5.0"):
    """Bangun satu baris log; ``menit`` dihitung dari 07:00 WIB."""
    waktu = (DASAR + timedelta(minutes=menit)).strftime("%d/%b/%Y:%H:%M:%S %z")
    baris = (
        f'{ip} - - [{waktu}] "{metode} {jalur} HTTP/1.1" {status} 512 '
        f'"-" "{agen}"'
    )
    entri = parse_baris(baris)
    assert entri is not None, baris
    return entri


def gagal_masuk(ip, menit_list, status=401):
    """Daftar entri POST /masuk gagal pada menit-menit yang diberikan."""
    return [
        baris_log(ip, m, metode="POST", jalur="/masuk", status=status)
        for m in menit_list
    ]


class TestBruteForce(unittest.TestCase):
    def test_enam_gagal_dalam_jendela_kena(self):
        entri = gagal_masuk("203.0.113.9", [0, 1, 2, 3, 4, 5])
        temuan = deteksi_brute_force(entri)
        self.assertEqual(len(temuan), 1)
        self.assertEqual(temuan[0].jenis, "BruteForce")
        self.assertEqual(temuan[0].ip, "203.0.113.9")
        self.assertEqual(temuan[0].jumlah, 6)
        self.assertEqual(temuan[0].tingkat, "tinggi")

    def test_dua_gagal_berjauhan_tidak_kena(self):
        # Dua kali gagal, 30 menit berselang — jauh di bawah ambang 5.
        entri = gagal_masuk("203.0.113.9", [0, 30])
        self.assertEqual(deteksi_brute_force(entri), [])

    def test_empat_gagal_tersebar_tidak_kena(self):
        # Empat kali gagal tersebar 40 menit: jendela 10 menit mana pun
        # paling banyak berisi 2, di bawah ambang 5.
        entri = gagal_masuk("203.0.113.9", [0, 12, 25, 38])
        self.assertEqual(deteksi_brute_force(entri), [])

    def test_get_ke_login_tidak_dihitung(self):
        # GET /login 401 enam kali: bukan percobaan masuk (harus POST).
        entri = [
            baris_log("203.0.113.9", m, metode="GET", jalur="/login", status=401)
            for m in range(6)
        ]
        self.assertEqual(deteksi_brute_force(entri), [])

    def test_post_302_tidak_dihitung(self):
        # POST /masuk dijawab 302 enam kali: login berhasil (redirect),
        # bukan gagal masuk.
        entri = gagal_masuk("203.0.113.9", list(range(6)), status=302)
        self.assertEqual(deteksi_brute_force(entri), [])

    def test_status_403_juga_gagal(self):
        entri = gagal_masuk("203.0.113.9", [0, 1, 2, 3, 4], status=403)
        temuan = deteksi_brute_force(entri)
        self.assertEqual(len(temuan), 1)
        self.assertEqual(temuan[0].jumlah, 5)


class TestPemindaian(unittest.TestCase):
    def test_dua_belas_404_dalam_jendela_kena(self):
        # 12x 404 dalam 3 menit — di atas ambang 10 dalam 5 menit.
        entri = [
            baris_log("198.51.100.77", m, jalur=f"/coba{i}", status=404)
            for i, m in enumerate([0, 0, 0, 1, 1, 1, 2, 2, 2, 3, 3, 3])
        ]
        temuan = deteksi_pemindaian(entri)
        self.assertEqual(len(temuan), 1)
        self.assertEqual(temuan[0].jenis, "Pemindaian")
        self.assertEqual(temuan[0].jumlah, 12)
        self.assertEqual(temuan[0].tingkat, "tinggi")

    def test_tiga_404_berjauhan_tidak_kena(self):
        entri = [
            baris_log("198.51.100.77", m, jalur=f"/lama{m}", status=404)
            for m in (0, 20, 40)
        ]
        self.assertEqual(deteksi_pemindaian(entri), [])

    def test_404_sedikit_dalam_jendela_tidak_kena(self):
        # 9x 404 dalam 5 menit: di bawah ambang 10.
        entri = [
            baris_log("198.51.100.77", 0, jalur=f"/coba{m}", status=404)
            for m in range(9)
        ]
        self.assertEqual(deteksi_pemindaian(entri), [])


class TestUserAgent(unittest.TestCase):
    def test_nikto_kena_tinggi(self):
        entri = [baris_log("203.0.113.7", 0, agen="Nikto/2.5.0")]
        temuan = deteksi_agen_mencurigakan(entri)
        self.assertEqual(len(temuan), 1)
        self.assertEqual(temuan[0].jenis, "UserAgent")
        self.assertEqual(temuan[0].tingkat, "tinggi")

    def test_sqlmap_kena_tinggi(self):
        entri = [baris_log("203.0.113.7", 0, agen="sqlmap/1.7.2")]
        temuan = deteksi_agen_mencurigakan(entri)
        self.assertEqual(len(temuan), 1)
        self.assertEqual(temuan[0].tingkat, "tinggi")

    def test_agen_kosong_sedang(self):
        entri = [baris_log("198.51.100.23", 0, agen="-")]
        temuan = deteksi_agen_mencurigakan(entri)
        self.assertEqual(len(temuan), 1)
        self.assertEqual(temuan[0].tingkat, "sedang")

    def test_curl_tidak_kena(self):
        # curl sengaja tidak dimasukkan: dipakai monitoring/skrip sah.
        entri = [baris_log("203.0.113.9", 0, agen="curl/8.5.0")]
        self.assertEqual(deteksi_agen_mencurigakan(entri), [])

    def test_browser_normal_tidak_kena(self):
        entri = [baris_log("192.168.1.10", 0, agen="Mozilla/5.0")]
        self.assertEqual(deteksi_agen_mencurigakan(entri), [])


class TestAnalisisPerilaku(unittest.TestCase):
    def test_gabungan_ketiga_jenis(self):
        entri = (
            gagal_masuk("203.0.113.9", [0, 1, 2, 3, 4])
            + [
                baris_log("198.51.100.77", m, jalur=f"/coba{i}", status=404)
                for i, m in enumerate([0, 0, 1, 1, 2, 2, 3, 3, 4, 4])
            ]
            + [baris_log("203.0.113.7", 0, agen="Nikto/2.5.0")]
        )
        temuan = analisis_perilaku(entri)
        self.assertEqual(
            sorted(t.jenis for t in temuan),
            ["BruteForce", "Pemindaian", "UserAgent"],
        )

    def test_lalu_lintas_normal_tanpa_temuan(self):
        entri = [
            baris_log("192.168.1.10", 0, jalur="/"),
            baris_log("192.168.1.10", 1, jalur="/produk?id=12"),
            baris_log("192.168.1.10", 2, metode="POST", jalur="/masuk", status=302),
        ]
        self.assertEqual(analisis_perilaku(entri), [])


if __name__ == "__main__":
    unittest.main()
