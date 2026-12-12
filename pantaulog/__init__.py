"""PantauLog — SIEM-lite untuk Indonesia.

Analisis log akses web (Nginx/Apache) untuk mendeteksi pola serangan
(SQLi, XSS, path traversal, brute-force, pemindaian) dengan ringkasan
harian dan ambang peringatan. Mode pantau berkala mengikuti berkas log
yang terus bertambah dan melaporkan hanya entri baru tiap putaran;
temuan, perilaku, dan profil IP bisa diekspor ke CSV.
Python stdlib-only, tanpa internet.
"""

__version__ = "0.2.0"
