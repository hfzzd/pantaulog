# PantauLog

**PantauLog** adalah SIEM-lite untuk Indonesia: alat baris perintah yang
membaca log akses web (Nginx/Apache) dan mendeteksi pola serangan —
SQL injection, XSS, dan path traversal — langsung dari log server
sendiri. Tanpa internet, tanpa server tambahan, tanpa dependensi:
Python stdlib saja.

## Masalah yang diselesaikan

Log akses web mencatat setiap permintaan yang masuk ke server, termasuk
percobaan serangan. Tapi membaca ribuan baris log secara manual tidak
praktis: pola serangan tersembunyi di antara lalu lintas normal. PantauLog
memindai log dan menunjukkan baris mana saja yang mencurigakan, pola apa
yang cocok, dan IP mana yang paling aktif menyerang — supaya pemilik
situs kecil, admin server, atau mahasiswa keamanan bisa memeriksa log
mereka dalam hitungan detik.

## Instalasi

Butuh Python 3.9 atau lebih baru. Tidak ada dependensi eksternal.

```bash
git clone https://github.com/hfzzd/pantaulog.git
cd pantaulog
pip install .
```

Setelah itu perintah `pantaulog` tersedia. Tanpa instalasi pun bisa
dijalankan dari dalam direktori proyek:

```bash
python3 -m pantaulog contoh/access.log
```

## Penggunaan

```bash
pantaulog <berkas-log> [--json]
pantaulog --version
```

`<berkas-log>` adalah berkas log akses dalam format gabungan
(*combined log format*) Nginx/Apache. Isi `-` untuk membaca dari stdin,
misalnya `cat /var/log/nginx/access.log | pantaulog -`.

| Perintah | Keterangan |
| --- | --- |
| `pantaulog <berkas-log>` | Analisis log, tampilkan ringkasan + daftar temuan yang enak dibaca |
| `pantaulog <berkas-log> --json` | Hasil yang sama sebagai JSON terstruktur (untuk diolah skrip lain) |
| `pantaulog --version` | Tampilkan versi (`pantaulog 0.1.0`) |
| `pantaulog -h` / `pantaulog --help` | Bantuan penggunaan |

Kode keluar:

| Kode | Arti |
| --- | --- |
| `0` | Log bersih, tidak ada temuan |
| `1` | Ada temuan pola serangan |
| `2` | Error pemakaian (argumen salah, berkas tidak bisa dibaca) |

## Contoh keluaran

Perintah berikut dijalankan atas `contoh/access.log` (11 baris: 10 entri
valid + 1 baris rusak yang sengaja disisipkan):

```bash
$ python3 -m pantaulog contoh/access.log
PantauLog 0.1.0 — hasil analisis: contoh/access.log
Total baris: 11 (10 entri, 1 baris rusak)
Temuan: 8 (SQLi: 4, Traversal: 2, XSS: 2)
IP paling mencurigakan: 203.0.113.7 (8)

Temuan:
1. [2026-12-09T07:02:03+07:00] 203.0.113.7 — SQLi (tinggi)
   /produk?id=1%20UNION%20SELECT%20username,password%20FROM%20users
   Pola: UNION SELECT — UNION SELECT — mencoba menggabungkan hasil query lain
2. [2026-12-09T07:02:03+07:00] 203.0.113.7 — SQLi (tinggi)
   /produk?id=1%20UNION%20SELECT%20username,password%20FROM%20users
   Pola: SELECT username,password FROM users — SELECT ... FROM — mencoba membaca tabel lain
3. [2026-12-09T07:02:05+07:00] 203.0.113.7 — XSS (tinggi)
   /cari?q=%3Cscript%3Ealert(1)%3C/script%3E
   Pola: <script — Tag <script> — injeksi skrip
4. [2026-12-09T07:02:05+07:00] 203.0.113.7 — XSS (sedang)
   /cari?q=%3Cscript%3Ealert(1)%3C/script%3E
   Pola: alert( — alert() — pemanggilan fungsi khas bukti XSS
5. [2026-12-09T07:02:09+07:00] 203.0.113.7 — Traversal (tinggi)
   /../../../../etc/passwd
   Pola: ../ — Dot-dot-slash — naik ke direktori di atas web root
6. [2026-12-09T07:02:09+07:00] 203.0.113.7 — Traversal (tinggi)
   /../../../../etc/passwd
   Pola: /etc/passwd — Akses berkas sistem /etc — target traversal klasik
7. [2026-12-09T07:04:11+07:00] 203.0.113.7 — SQLi (tinggi)
   /produk?id=1%27%20OR%20%271%27=%271
   Pola: OR '1'='1 — OR 1=1 — kondisi selalu benar untuk melewati filter login
8. [2026-12-09T07:04:11+07:00] 203.0.113.7 — SQLi (tinggi)
   /produk?id=1%27%20OR%20%271%27=%271
   Pola: ' OR '1'= — ' OR 'x'= — injeksi lewat tanda kutip
```

Kode keluar perintah di atas adalah `1` (ada temuan). Satu entri bisa
menghasilkan lebih dari satu temuan bila cocok dengan beberapa aturan
(misalnya baris `UNION SELECT` cocok dengan aturan `UNION SELECT` dan
aturan `SELECT ... FROM`).

Dengan `--json`, isi yang sama ditampilkan sebagai JSON terstruktur
(`total_baris`, `entri`, `baris_rusak`, `temuan_total`, `per_jenis`,
`ip_teratas`, dan daftar `temuan` lengkap dengan waktu ISO, IP, jenis,
tingkat, jalur, pola, dan deskripsi) — sehingga skrip lain bisa
mengolahnya tanpa mem-parsing teks.

## Aturan deteksi (Day-1)

Day-1 memakai 20 aturan regex yang dicocokkan pada jalur permintaan
yang sudah di-*decode* sekali (`unquote_plus`), supaya pola yang
ter-encode seperti `%2e%2e%2f` tetap ketahuan sebagai `../`. Pola
sengaja dibuat spesifik untuk menekan positif palsu. Setiap temuan
diberi tingkat `tinggi` atau `sedang`.

| Keluarga | Jumlah aturan | Contoh pola yang dideteksi |
| --- | --- | --- |
| SQLi | 8 | `UNION SELECT`, `OR 1=1`, `' OR 'x'=`, `SELECT ... FROM`, `SLEEP()`/`BENCHMARK()`, perintah destruktif (`; DROP ...`), komentar SQL (`' --`), `information_schema` / `xp_cmdshell` / `load_file()` |
| XSS | 7 | Tag `<script>` (termasuk bentuk entitas HTML `&lt;script`), event handler (`onerror=`, `onload=`, ...), skema `javascript:`, tag HTML ber-event-handler, `alert()`, `document.cookie` / `document.domain` |
| Traversal | 5 | `../` dan `..\`, rangkaian `../` berulang, `/etc/passwd` / `/etc/shadow` / `/etc/hosts`, berkas sistem Windows (`win.ini`, `boot.ini`), traversal yang masih ter-encode (`%2e%2e`) |

Yang **belum** dideteksi di Day-1: serangan yang baru terlihat dari
agregasi antar-baris, seperti brute-force login, pemindaian/404 massal,
dan user-agent mencurigakan — itu bagian dari Day-2.

## Menjalankan test

```bash
python3 -m unittest discover -s tests
```

26 test lolos (parser + deteksi), antara lain:

- Parser: baris valid diurai ke field yang benar (IP, waktu + zona,
  metode, jalur, status, ukuran, perujuk, agen); baris rusak
  menghasilkan `None` dan dihitung; baris kosong tidak dihitung rusak;
  ukuran `-` menjadi `0`; zona waktu lain dikonversi dengan benar.
- Deteksi: tiap keluarga serangan punya minimal 2 kasus positif
  (termasuk pola ter-encode seperti `%3Cscript%3E` dan `%2e%2e%2f`);
  lalu lintas normal menghasilkan 0 temuan, termasuk kata `select`
  biasa dalam jalur yang sah.

## Status Day-1

- [x] Scaffold proyek (pyproject, LICENSE MIT) — v0.1.0
- [x] Parser log format gabungan Nginx/Apache
- [x] Mesin deteksi dasar: SQLi, XSS, path traversal (20 aturan)
- [x] CLI analisis log + keluaran manusia/JSON + kode keluar 0/1/2
- [x] Unit test parser + deteksi (26 test lolos)
- [x] README lengkap Day-1

Versi saat ini: **0.1.0** (konsisten di `pyproject.toml`,
`pantaulog/__init__.py`, dan `pantaulog --version`).

## Rencana selanjutnya (bukan janji)

- **Day-2** — Deteksi perilaku: brute-force login, pemindaian/404
  massal, user-agent mencurigakan; agregasi per IP + ringkasan harian.
- **Day-3** — Ambang peringatan + skor risiko per IP + laporan.
- **Day-4** — Mode pantau berkala + ekspor CSV + docs final v0.2.0.

## Lisensi

MIT — lihat `LICENSE`.
