"""Laporan analisis log dalam bentuk teks dan Markdown.

Modul ini merender dict terstruktur yang sama dengan yang dipakai CLI
(``cli.ringkasan()``) menjadi laporan yang bisa dibaca manusia atau
ditempel ke tiket/chat tim: satu halaman yang memuat ringkasan,
peringatan yang harus ditindaklanjuti, IP berisiko teratas beserta
alasannya, lalu rincian temuan dan ringkasan harian.

Dua format disediakan dari data yang sama, supaya isinya tidak pernah
berbeda:

- ``render_teks`` — teks polos, cocok untuk terminal, email, atau
  ditempel ke chat;
- ``render_markdown`` — Markdown, cocok untuk ditempel ke GitHub
  issue, wiki, atau dokumen tim.

Kunci ``skor_risiko`` dan ``peringatan`` di dict bersifat opsional:
bila tidak ada (mis. dict dari versi lama), laporan tetap dibuat tanpa
bagian itu.
"""

from __future__ import annotations

from datetime import date

__all__ = ["render_teks", "render_markdown"]


def _tanggal_laporan(data: dict) -> str:
    """Tanggal laporan: dari data bila ada, kalau tidak hari ini."""
    return data.get("tanggal_laporan") or date.today().isoformat()


def _baris_skor(skor: dict) -> str:
    """Satu baris IP berisiko: IP, skor, tingkat, dan alasan singkat."""
    rincian = ", ".join(
        f"{komponen} +{poin}"
        for komponen, poin in skor["rincian"].items()
    )
    return (
        f"{skor['ip']} — skor {skor['skor']}/100 ({skor['tingkat']}), "
        f"{skor['jumlah_temuan']} temuan pola, "
        f"{skor['jumlah_perilaku']} perilaku"
        + (f" [{rincian}]" if rincian else "")
    )


def render_teks(data: dict) -> str:
    """Render dict hasil analisis menjadi laporan teks polos."""
    baris = []
    baris.append(f"Laporan Analisis Log — {data.get('berkas', '-')}")
    baris.append(f"Tanggal laporan: {_tanggal_laporan(data)}")
    baris.append(f"Dibuat oleh PantauLog {data.get('versi', '')}".rstrip())
    baris.append("")
    baris.append("Ringkasan")
    baris.append("-" * len("Ringkasan"))
    baris.append(
        f"Total baris: {data.get('total_baris', 0)} "
        f"({data.get('entri', 0)} entri, "
        f"{data.get('baris_rusak', 0)} baris rusak)"
    )
    if data.get("ip_unik") is not None:
        baris.append(f"IP unik: {data['ip_unik']}")
    baris.append(f"Temuan pola serangan: {data.get('temuan_total', 0)}")
    baris.append(f"Perilaku mencurigakan: {data.get('perilaku_total', 0)}")
    baris.append("")

    peringatan = data.get("peringatan") or []
    if peringatan:
        baris.append(f"Peringatan ({len(peringatan)})")
        baris.append("-" * len(f"Peringatan ({len(peringatan)})"))
        for nomor, p in enumerate(peringatan, 1):
            baris.append(
                f"{nomor}. [{p['tingkat'].upper()}] {p['judul']}"
            )
            baris.append(f"   {p['pesan']}")
            baris.append(f"   Saran: {p['saran']}")
        baris.append("")

    skor_list = [s for s in (data.get("skor_risiko") or []) if s["skor"] > 0]
    if skor_list:
        baris.append(f"IP berisiko teratas ({len(skor_list)})")
        baris.append(
            "-" * len(f"IP berisiko teratas ({len(skor_list)})")
        )
        for nomor, skor in enumerate(skor_list[:5], 1):
            baris.append(f"{nomor}. {_baris_skor(skor)}")
        baris.append("")

    if data.get("per_jenis"):
        rincian = ", ".join(
            f"{jenis}: {jumlah}"
            for jenis, jumlah in sorted(data["per_jenis"].items())
        )
        baris.append(f"Temuan per jenis: {rincian}")
    if data.get("per_jenis_perilaku"):
        rincian = ", ".join(
            f"{jenis}: {jumlah}"
            for jenis, jumlah in sorted(data["per_jenis_perilaku"].items())
        )
        baris.append(f"Perilaku per jenis: {rincian}")
    if data.get("per_jenis") or data.get("per_jenis_perilaku"):
        baris.append("")

    if data.get("ringkasan_harian"):
        baris.append("Ringkasan harian")
        baris.append("-" * len("Ringkasan harian"))
        for h in data["ringkasan_harian"]:
            baris.append(
                f"- {h['tanggal']}: {h['entri']} entri, "
                f"{h['temuan']} temuan pola, {h['ip_unik']} IP unik"
            )
        baris.append("")

    if not data.get("temuan") and not data.get("perilaku"):
        baris.append(
            "Log bersih — tidak ada pola serangan maupun perilaku "
            "mencurigakan yang terdeteksi."
        )
        baris.append("")
    baris.append(
        "Catatan: skor risiko dihitung dari temuan pola, perilaku, dan "
        "rasio error per IP — lihat README PantauLog untuk rumusnya."
    )
    return "\n".join(baris)


def render_markdown(data: dict) -> str:
    """Render dict hasil analisis menjadi laporan Markdown."""
    baris = []
    baris.append(f"# Laporan Analisis Log — {data.get('berkas', '-')}")
    baris.append("")
    baris.append(f"- Tanggal laporan: {_tanggal_laporan(data)}")
    baris.append(f"- Dibuat oleh PantauLog {data.get('versi', '')}".rstrip())
    baris.append("")
    baris.append("## Ringkasan")
    baris.append("")
    baris.append(
        f"- Total baris: {data.get('total_baris', 0)} "
        f"({data.get('entri', 0)} entri, "
        f"{data.get('baris_rusak', 0)} baris rusak)"
    )
    if data.get("ip_unik") is not None:
        baris.append(f"- IP unik: {data['ip_unik']}")
    baris.append(f"- Temuan pola serangan: {data.get('temuan_total', 0)}")
    baris.append(f"- Perilaku mencurigakan: {data.get('perilaku_total', 0)}")
    baris.append("")

    peringatan = data.get("peringatan") or []
    if peringatan:
        baris.append(f"## Peringatan ({len(peringatan)})")
        baris.append("")
        for nomor, p in enumerate(peringatan, 1):
            baris.append(f"{nomor}. **[{p['tingkat'].upper()}] {p['judul']}**")
            baris.append(f"   - {p['pesan']}")
            baris.append(f"   - Saran: {p['saran']}")
        baris.append("")

    skor_list = [s for s in (data.get("skor_risiko") or []) if s["skor"] > 0]
    if skor_list:
        baris.append(f"## IP berisiko teratas ({len(skor_list)})")
        baris.append("")
        baris.append("| # | IP | Skor | Tingkat | Temuan | Perilaku | Alasan |")
        baris.append("|---|----|-----:|---------|-------:|---------:|--------|")
        for nomor, skor in enumerate(skor_list[:5], 1):
            rincian = ", ".join(
                f"{komponen} +{poin}"
                for komponen, poin in skor["rincian"].items()
            )
            baris.append(
                f"| {nomor} | {skor['ip']} | {skor['skor']} | "
                f"{skor['tingkat']} | {skor['jumlah_temuan']} | "
                f"{skor['jumlah_perilaku']} | {rincian or '-'} |"
            )
        baris.append("")

    if data.get("per_jenis") or data.get("per_jenis_perilaku"):
        baris.append("## Temuan per jenis")
        baris.append("")
        for jenis, jumlah in sorted((data.get("per_jenis") or {}).items()):
            baris.append(f"- {jenis}: {jumlah}")
        for jenis, jumlah in sorted(
            (data.get("per_jenis_perilaku") or {}).items()
        ):
            baris.append(f"- Perilaku {jenis}: {jumlah}")
        baris.append("")

    if data.get("ringkasan_harian"):
        baris.append("## Ringkasan harian")
        baris.append("")
        baris.append("| Tanggal | Entri | Temuan pola | IP unik |")
        baris.append("|---------|------:|------------:|--------:|")
        for h in data["ringkasan_harian"]:
            baris.append(
                f"| {h['tanggal']} | {h['entri']} | {h['temuan']} | "
                f"{h['ip_unik']} |"
            )
        baris.append("")

    if not data.get("temuan") and not data.get("perilaku"):
        baris.append(
            "Log bersih — tidak ada pola serangan maupun perilaku "
            "mencurigakan yang terdeteksi."
        )
        baris.append("")
    baris.append(
        "_Catatan: skor risiko dihitung dari temuan pola, perilaku, dan "
        "rasio error per IP — lihat README PantauLog untuk rumusnya._"
    )
    return "\n".join(baris)
