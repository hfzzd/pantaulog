"""Ambang peringatan atas skor risiko dan jumlah temuan.

Skor risiko saja belum cukup: operator butuh tahu kapan harus bertindak
*sekarang* dan kapan cukup memantau. Modul ini mengubah skor (dari
``risiko.py``) menjadi daftar peringatan yang bisa dibaca sekilas,
dengan saran tindakan untuk tiap tingkat.

Ambang bisa diubah pemanggil — nilai bawaan dipilih supaya laporan
contoh memberi sinyal yang masuk akal, bukan supaya semua IP terlihat
berbahaya:

- IP berskor >= ``skor_kritis`` (bawaan 75) → peringatan "kritis":
  serangan aktif dengan bukti gabungan, segera blokir.
- IP berskor >= ``skor_tinggi`` (bawaan 50) → peringatan "tinggi":
  satu serangan perilaku yang jelas atau beberapa bukti pola,
  tindaklanjuti hari ini.
- Total temuan pola >= ``temuan_total`` (bawaan 20) → peringatan
  agregat: volume serangan sedang tinggi, walau tersebar di banyak IP.

Peringatan selalu membawa saran tindakan dalam Bahasa Indonesia, supaya
laporan bisa langsung dipakai — bukan sekadar angka yang membingungkan.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["Ambang", "Peringatan", "AMBANG_BAWAAN", "periksa_ambang"]

SARAN_KRITIS = (
    "Blokir IP di firewall/WAF, periksa log beberapa hari ke belakang "
    "apakah ada data yang bocor, dan ganti kredensial yang mungkin "
    "terekspos."
)
SARAN_TINGGI = (
    "Pantau IP ini, aktifkan rate limiting di jalur yang diserang, dan "
    "periksa log beberapa hari ke belakang."
)
SARAN_AGREGAT = (
    "Periksa apakah temuan berasal dari sedikit IP (blokir) atau banyak "
    "IP (kemungkinan serangan terdistribusi — naikkan ambang WAF)."
)


@dataclass(frozen=True)
class Ambang:
    """Nilai ambang yang memicu peringatan (semua bisa diubah)."""

    skor_kritis: int = 75
    skor_tinggi: int = 50
    temuan_total: int = 20


@dataclass(frozen=True)
class Peringatan:
    """Satu peringatan yang layak ditindaklanjuti operator."""

    ip: str | None  # None = peringatan agregat, bukan satu IP
    tingkat: str  # "kritis" | "tinggi" | "peringatan"
    judul: str
    pesan: str
    saran: str


AMBANG_BAWAAN = Ambang()


def periksa_ambang(
    skor_list, temuan_total: int = 0, ambang: Ambang = AMBANG_BAWAAN
) -> list:
    """Periksa skor semua IP terhadap ambang; kembalikan peringatan.

    ``skor_list`` adalah daftar ``SkorRisiko`` dari ``risiko.py``.
    Peringatan kritis dulu, lalu tinggi, lalu agregat — supaya yang
    paling mendesak selalu terbaca pertama.
    """
    peringatan = []
    for skor in skor_list:
        if skor.skor >= ambang.skor_kritis:
            peringatan.append(
                Peringatan(
                    ip=skor.ip,
                    tingkat="kritis",
                    judul=f"IP {skor.ip} berisiko KRITIS (skor {skor.skor})",
                    pesan=(
                        f"Skor {skor.skor}/100 dari "
                        + ", ".join(
                            f"{komponen} +{poin}"
                            for komponen, poin in skor.rincian.items()
                        )
                        + "."
                    ),
                    saran=SARAN_KRITIS,
                )
            )
        elif skor.skor >= ambang.skor_tinggi:
            peringatan.append(
                Peringatan(
                    ip=skor.ip,
                    tingkat="tinggi",
                    judul=f"IP {skor.ip} berisiko tinggi (skor {skor.skor})",
                    pesan=(
                        f"Skor {skor.skor}/100 dari "
                        + ", ".join(
                            f"{komponen} +{poin}"
                            for komponen, poin in skor.rincian.items()
                        )
                        + "."
                    ),
                    saran=SARAN_TINGGI,
                )
            )
    if temuan_total >= ambang.temuan_total:
        peringatan.append(
            Peringatan(
                ip=None,
                tingkat="peringatan",
                judul=(
                    f"Total temuan pola {temuan_total} melewati ambang "
                    f"{ambang.temuan_total}"
                ),
                pesan=(
                    "Volume pola serangan sedang tinggi — walau tersebar, "
                    "ini menandakan pemindaian atau serangan yang sedang "
                    "berlangsung."
                ),
                saran=SARAN_AGREGAT,
            )
        )
    return peringatan
