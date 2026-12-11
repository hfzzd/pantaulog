"""Mode pantau berkala: ikuti berkas log yang terus bertambah.

Seperti ``tail -f`` dengan otak: setiap putaran, hanya baris baru yang
dibaca, lalu analisis lengkap (pola + perilaku + skor + ambang) dijalankan
atas seluruh entri yang terkumpul sejak pemantauan dimulai — supaya
deteksi perilaku lintas waktu (mis. brute-force dalam 10 menit) tetap
bekerja meski percobaannya tersebar di beberapa putaran.

Bila log dirotasi (logrotate: berkas diganti, inode berubah, atau ukuran
mengecil), pelacak mulai lagi dari awal berkas baru dan entri lama
dibuang — entri dari berkas lama sudah tidak relevan untuk jendela
waktu yang sedang berjalan.

Bawaan: putaran pertama mulai dari ujung berkas, jadi hanya lalu lintas
baru yang dilaporkan (bukan mengulang seluruh isi log lama). Pakai
``dari_awal=True`` bila ingin menganalisis isi lama dulu.
"""

from __future__ import annotations

import os
import time

from .parser import parse_baris

__all__ = ["PelacakBerkas", "pantau"]


class PelacakBerkas:
    """Melacak posisi baca dalam satu berkas log yang terus bertambah.

    Menyimpan offset byte + inode terakhir. ``baca_baru()`` hanya
    mengembalikan entri dari baris yang belum dibaca. Bila berkas
    dirotasi (inode berubah, atau ukuran mengecil karena logrotate),
    pelacak mulai lagi dari awal dan melaporkan ``rotasi=True``.
    """

    def __init__(self, lokasi: str, dari_awal: bool = False):
        self.lokasi = lokasi
        self._dari_awal = dari_awal
        self._offset = 0
        self._inode = None

    def baca_baru(self):
        """Baca baris baru sejak panggilan terakhir.

        Mengembalikan ``(entri, baris_rusak, rotasi)``. Pada panggilan
        pertama, posisi awal di ujung berkas (kecuali ``dari_awal``),
        supaya pemantauan hanya melaporkan lalu lintas yang baru.
        """
        stat = os.stat(self.lokasi)
        rotasi = False
        if self._inode is None:
            self._inode = stat.st_ino
            if not self._dari_awal:
                self._offset = stat.st_size
        elif stat.st_ino != self._inode or stat.st_size < self._offset:
            # Rotasi log (logrotate): mulai lagi dari awal berkas baru.
            self._inode = stat.st_ino
            self._offset = 0
            rotasi = True
        entri = []
        rusak = 0
        with open(self.lokasi, encoding="utf-8", errors="replace") as berkas:
            berkas.seek(self._offset)
            for baris in berkas:
                if not baris.strip():
                    continue
                hasil = parse_baris(baris)
                if hasil is None:
                    rusak += 1
                else:
                    entri.append(hasil)
            self._offset = berkas.tell()
        return entri, rusak, rotasi


def pantau(
    lokasi,
    interval_detik,
    callback,
    maks_putaran=None,
    dari_awal=False,
    tidur=time.sleep,
):
    """Pantau berkas log selamanya (atau sampai ``maks_putaran``).

    Setiap putaran membaca baris baru, lalu memanggil
    ``callback(putaran, entri_baru, rusak_baru, semua_entri, rotasi)``.
    ``semua_entri`` adalah seluruh entri yang terkumpul sejak
    pemantauan dimulai (direset bila log dirotasi). Mengembalikan
    jumlah putaran yang dijalankan. Ctrl-C menghentikan dengan tenang
    (bukan error) setelah putaran yang sedang berjalan selesai.
    """
    pelacak = PelacakBerkas(lokasi, dari_awal=dari_awal)
    semua_entri = []
    putaran = 0
    try:
        while maks_putaran is None or putaran < maks_putaran:
            putaran += 1
            entri_baru, rusak_baru, rotasi = pelacak.baca_baru()
            if rotasi:
                semua_entri = []
            semua_entri.extend(entri_baru)
            callback(putaran, entri_baru, rusak_baru, semua_entri, rotasi)
            if maks_putaran is not None and putaran >= maks_putaran:
                break
            tidur(interval_detik)
    except KeyboardInterrupt:
        pass
    return putaran
