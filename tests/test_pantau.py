"""Unit test mode pantau berkala (``pantaulog.pantau``).

Baris log contoh dipakai dari ``contoh/perilaku.log`` (28 entri) dan
dari berkas sementara yang ditulis di dalam test, supaya rotasi dan
penambahan baris bisa dikendalikan baris demi baris.
"""

import os
import shutil
import tempfile
import unittest

from pantaulog.pantau import PelacakBerkas, pantau
from pantaulog.parser import baca_log

CONTOH = os.path.join(
    os.path.dirname(__file__), "..", "contoh", "perilaku.log"
)

BARIS_A = (
    '192.168.1.10 - - [10/Dec/2026:07:10:00 +0700] '
    '"GET / HTTP/1.1" 200 4312 "-" "Mozilla/5.0"\n'
)
BARIS_B = (
    '192.168.1.10 - - [10/Dec/2026:07:10:05 +0700] '
    '"GET /produk?id=12 HTTP/1.1" 200 1842 "-" "Mozilla/5.0"\n'
)
BARIS_C = (
    '203.0.113.9 - - [10/Dec/2026:07:11:00 +0700] '
    '"POST /masuk HTTP/1.1" 401 512 "-" "curl/8.5.0"\n'
)
BARIS_RUSAK = "ini bukan baris log akses\n"


def tulis(lokasi, baris):
    """Tulis ulang berkas ``lokasi`` dengan daftar ``baris``."""
    with open(lokasi, "w", encoding="utf-8") as berkas:
        berkas.writelines(baris)


def tambah(lokasi, baris):
    """Tambah daftar ``baris`` ke ujung berkas ``lokasi``."""
    with open(lokasi, "a", encoding="utf-8") as berkas:
        berkas.writelines(baris)


class TestPelacakBerkas(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.lokasi = os.path.join(self.tmpdir, "uji.log")

    def tearDown(self):
        shutil.rmtree(self.tmpdir)

    def test_dari_awal_membaca_seluruh_isi(self):
        tulis(self.lokasi, [BARIS_A, BARIS_B])
        pelacak = PelacakBerkas(self.lokasi, dari_awal=True)
        entri, rusak, rotasi = pelacak.baca_baru()
        self.assertEqual(len(entri), 2)
        self.assertEqual(rusak, 0)
        self.assertFalse(rotasi)
        self.assertEqual(entri[0].ip, "192.168.1.10")
        self.assertEqual(entri[1].jalur, "/produk?id=12")

    def test_bawaan_mulai_dari_ujung(self):
        tulis(self.lokasi, [BARIS_A, BARIS_B])
        pelacak = PelacakBerkas(self.lokasi)
        entri, rusak, rotasi = pelacak.baca_baru()
        self.assertEqual(entri, [])
        self.assertEqual(rusak, 0)
        self.assertFalse(rotasi)

    def test_baris_baru_antar_panggilan_hanya_sekali(self):
        tulis(self.lokasi, [BARIS_A])
        pelacak = PelacakBerkas(self.lokasi, dari_awal=True)
        entri, _, _ = pelacak.baca_baru()
        self.assertEqual(len(entri), 1)
        tambah(self.lokasi, [BARIS_B, BARIS_C])
        entri, rusak, rotasi = pelacak.baca_baru()
        self.assertEqual(len(entri), 2)
        self.assertEqual(rusak, 0)
        self.assertFalse(rotasi)
        self.assertEqual(entri[0].jalur, "/produk?id=12")
        self.assertEqual(entri[1].ip, "203.0.113.9")
        # Panggilan berikutnya tanpa baris baru: kosong.
        entri, _, _ = pelacak.baca_baru()
        self.assertEqual(entri, [])

    def test_baris_rusak_dihitung_bukan_entri(self):
        tulis(self.lokasi, [BARIS_A, BARIS_RUSAK, BARIS_B])
        pelacak = PelacakBerkas(self.lokasi, dari_awal=True)
        entri, rusak, rotasi = pelacak.baca_baru()
        self.assertEqual(len(entri), 2)
        self.assertEqual(rusak, 1)
        self.assertFalse(rotasi)
        # Baris kosong diabaikan (bukan rusak, bukan entri).
        tambah(self.lokasi, ["\n", BARIS_RUSAK])
        entri, rusak, _ = pelacak.baca_baru()
        self.assertEqual(entri, [])
        self.assertEqual(rusak, 1)

    def test_rotasi_inode_mulai_dari_awal(self):
        tulis(self.lokasi, [BARIS_A, BARIS_B])
        pelacak = PelacakBerkas(self.lokasi, dari_awal=True)
        entri, _, _ = pelacak.baca_baru()
        self.assertEqual(len(entri), 2)
        # Simulasi logrotate: berkas lama diganti berkas baru.
        baru = os.path.join(self.tmpdir, "uji.log.baru")
        tulis(baru, [BARIS_C])
        os.replace(baru, self.lokasi)
        entri, rusak, rotasi = pelacak.baca_baru()
        self.assertTrue(rotasi)
        self.assertEqual(len(entri), 1)
        self.assertEqual(rusak, 0)
        self.assertEqual(entri[0].ip, "203.0.113.9")
        # Panggilan berikutnya lanjut dari posisi berkas baru.
        tambah(self.lokasi, [BARIS_A])
        entri, _, rotasi = pelacak.baca_baru()
        self.assertFalse(rotasi)
        self.assertEqual(len(entri), 1)

    def test_rotasi_ukuran_mengecil(self):
        tulis(self.lokasi, [BARIS_A, BARIS_B, BARIS_C])
        pelacak = PelacakBerkas(self.lokasi, dari_awal=True)
        entri, _, _ = pelacak.baca_baru()
        self.assertEqual(len(entri), 3)
        # Berkas ditimpa dengan isi lebih pendek (inode sama).
        tulis(self.lokasi, [BARIS_C])
        entri, rusak, rotasi = pelacak.baca_baru()
        self.assertTrue(rotasi)
        self.assertEqual(len(entri), 1)
        self.assertEqual(entri[0].ip, "203.0.113.9")


class TestPantau(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.lokasi = os.path.join(self.tmpdir, "uji.log")

    def tearDown(self):
        shutil.rmtree(self.tmpdir)

    def test_callback_per_putaran_dan_akumulasi(self):
        tulis(self.lokasi, [BARIS_A, BARIS_B])
        panggilan = []
        tidur = []

        def callback(putaran, entri_baru, rusak, semua, rotasi):
            panggilan.append(
                (putaran, len(entri_baru), len(semua), rusak, rotasi)
            )
            if putaran == 1:
                tambah(self.lokasi, [BARIS_C])

        jumlah = pantau(
            self.lokasi,
            60,
            callback,
            maks_putaran=3,
            dari_awal=True,
            tidur=tidur.append,
        )
        self.assertEqual(jumlah, 3)
        # Tidur palsu dipanggil antar putaran (2 kali, bukan 3).
        self.assertEqual(tidur, [60, 60])
        self.assertEqual(
            panggilan,
            [
                (1, 2, 2, 0, False),
                (2, 1, 3, 0, False),
                (3, 0, 3, 0, False),
            ],
        )

    def test_rotasi_mereset_semua_entri(self):
        tulis(self.lokasi, [BARIS_A, BARIS_B])
        panggilan = []

        def callback(putaran, entri_baru, rusak, semua, rotasi):
            panggilan.append(
                (putaran, len(entri_baru), len(semua), rotasi)
            )
            if putaran == 1:
                baru = os.path.join(self.tmpdir, "uji.log.baru")
                tulis(baru, [BARIS_C])
                os.replace(baru, self.lokasi)

        jumlah = pantau(
            self.lokasi,
            60,
            callback,
            maks_putaran=2,
            dari_awal=True,
            tidur=lambda detik: None,
        )
        self.assertEqual(jumlah, 2)
        self.assertEqual(
            panggilan,
            [(1, 2, 2, False), (2, 1, 1, True)],
        )

    def test_ctrl_c_berhenti_tenang(self):
        tulis(self.lokasi, [BARIS_A])
        panggilan = []

        def tidur_ganggu(detik):
            raise KeyboardInterrupt

        jumlah = pantau(
            self.lokasi,
            60,
            lambda *args: panggilan.append(args[0]),
            maks_putaran=5,
            dari_awal=True,
            tidur=tidur_ganggu,
        )
        # Satu putaran selesai, lalu Ctrl-C saat tidur: berhenti
        # tanpa exception dan mengembalikan jumlah putaran jalan.
        self.assertEqual(jumlah, 1)
        self.assertEqual(panggilan, [1])

    def test_pantau_contoh_perilaku_dua_putaran(self):
        panggilan = []
        jumlah = pantau(
            CONTOH,
            0,
            lambda p, b, r, s, rot: panggilan.append((p, len(b), len(s))),
            maks_putaran=2,
            dari_awal=True,
            tidur=lambda detik: None,
        )
        self.assertEqual(jumlah, 2)
        total = len(baca_log(CONTOH).entri)
        self.assertEqual(panggilan, [(1, total, total), (2, 0, total)])


if __name__ == "__main__":
    unittest.main()
