# PantauLog

**PantauLog** adalah SIEM-lite untuk Indonesia: alat baris perintah yang
membaca log akses web (Nginx/Apache) dan mendeteksi pola serangan —
SQL injection, XSS, dan path traversal — serta perilaku mencurigakan
yang baru terlihat dari agregasi antar-baris: brute-force login,
pemindaian 404 massal, dan user-agent alat pemindai. Setiap IP
diberi skor risiko 0–100 beserta alasannya, ambang peringatan
menandai IP mana yang harus ditindaklanjuti sekarang, dan hasilnya
bisa dicetak sebagai laporan teks atau Markdown yang siap ditempel
ke tiket tim. Hasilnya diringkas per IP dan per hari, langsung dari
log server sendiri.
Tanpa internet, tanpa server tambahan, tanpa dependensi:
Python stdlib saja.

## Masalah yang diselesaikan

Log akses web mencatat setiap permintaan yang masuk ke server, termasuk
percobaan serangan. Tapi membaca ribuan baris log secara manual tidak
praktis: pola serangan tersembunyi di antara lalu lintas normal.
PantauLog memindai log dan menunjukkan baris mana saja yang mencurigakan, pola apa
yang cocok, dan IP mana yang paling aktif menyerang — supaya pemilik
situs kecil, admin server, atau mahasiswa keamanan bisa memeriksa log
mereka dalam hitungan detik. Serangan yang tidak kelihatan dari satu
baris saja — misalnya satu IP yang mencoba masuk berkali-kali, atau
menebak-nebak jalur yang tidak ada — ikut terdeteksi lewat agregasi
perilaku antar-baris. Supaya daftar temuan yang panjang tidak perlu
dibaca baris demi baris, tiap IP diringkas menjadi satu skor risiko
0–100 dengan rincian komponennya, ambang peringatan menandai IP mana
yang harus ditindaklanjuti hari ini dan mana yang bisa dipantau dulu,
dan seluruh hasil bisa dicetak sebagai laporan teks atau Markdown.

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
pantaulog <berkas-log> --laporan [--laporan-md]
pantaulog <berkas-log> [--ambang-kritis N] [--ambang-tinggi N]
pantaulog --version
```

`<berkas-log>` adalah berkas log akses dalam format gabungan
(*combined log format*) Nginx/Apache. Isi `-` untuk membaca dari stdin,
misalnya `cat /var/log/nginx/access.log | pantaulog -`.

| Perintah | Keterangan |
| --- | --- |
| `pantaulog <berkas-log>` | Analisis log, tampilkan ringkasan + daftar temuan yang enak dibaca |
| `pantaulog <berkas-log> --json` | Hasil yang sama sebagai JSON terstruktur (untuk diolah skrip lain) |
| `pantaulog <berkas-log> --laporan` | Laporan teks lengkap: ringkasan, peringatan + saran, IP berisiko, ringkasan harian |
| `pantaulog <berkas-log> --laporan-md` | Laporan yang sama dalam format Markdown (untuk ditempel ke issue/wiki) |
| `pantaulog <berkas-log> --ambang-kritis N` | Skor minimal untuk peringatan kritis (bawaan 75) |
| `pantaulog <berkas-log> --ambang-tinggi N` | Skor minimal untuk peringatan tinggi (bawaan 50) |
| `pantaulog --version` | Tampilkan versi (`pantaulog 0.1.0`) |
| `pantaulog -h` / `pantaulog --help` | Bantuan penggunaan |

Kode keluar:

| Kode | Arti |
| --- | --- |
| `0` | Log bersih, tidak ada temuan |
| `1` | Ada temuan pola serangan atau perilaku mencurigakan |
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
tingkat, jalur, pola, dan deskripsi; ditambah `perilaku_total`,
`per_jenis_perilaku`, daftar `perilaku`, `profil_ip_teratas`, dan
`ringkasan_harian`) — sehingga skrip lain bisa mengolahnya tanpa
mem-parsing teks.

### Contoh keluaran Day-2 (deteksi perilaku + agregasi)

Perintah berikut dijalankan atas `contoh/perilaku.log` (28 entri:
pengguna normal, percobaan brute-force, pemindaian 404, dan
user-agent alat pemindai):

```bash
$ python3 -m pantaulog contoh/perilaku.log
PantauLog 0.1.0 — hasil analisis: contoh/perilaku.log
Total baris: 28 (28 entri, 0 baris rusak)
Temuan: 2 (SQLi: 2)
IP paling mencurigakan: 203.0.113.7 (2)
Perilaku mencurigakan: 5 (BruteForce: 1, Pemindaian: 1, UserAgent: 3)

Temuan pola serangan:
1. [2026-12-10T07:20:05+07:00] 203.0.113.7 — SQLi (tinggi)
   /produk?id=1%20UNION%20SELECT%20username,password%20FROM%20users
   Pola: UNION SELECT — UNION SELECT — mencoba menggabungkan hasil query lain
2. [2026-12-10T07:20:05+07:00] 203.0.113.7 — SQLi (tinggi)
   /produk?id=1%20UNION%20SELECT%20username,password%20FROM%20users
   Pola: SELECT username,password FROM users — SELECT ... FROM — mencoba membaca tabel lain

Perilaku mencurigakan:
1. [07:11–07:14] 203.0.113.9 — BruteForce (tinggi)
   6 kali gagal masuk dalam 10 menit (07:11–07:14)
   Contoh: /masuk
2. [07:15–07:17] 198.51.100.77 — Pemindaian (tinggi)
   12 respons 404 dalam 5 menit (12 jalur berbeda, 07:15–07:17)
   Contoh: /wp-admin
3. [07:20–07:20] 203.0.113.7 — UserAgent (tinggi)
   User-Agent menyerupai alat pemindai: nikto
   Contoh: /
4. [07:20–07:20] 203.0.113.7 — UserAgent (tinggi)
   User-Agent menyerupai alat pemindai: sqlmap
   Contoh: /produk
5. [07:21–07:21] 198.51.100.23 — UserAgent (sedang)
   User-Agent kosong — klien menyembunyikan identitasnya
   Contoh: /tentang

Peringatan:
- [TINGGI] IP 203.0.113.7 berisiko tinggi (skor 60)
  Saran: Pantau IP ini, aktifkan rate limiting di jalur yang diserang, dan periksa log beberapa hari ke belakang.
- [TINGGI] IP 198.51.100.77 berisiko tinggi (skor 50)
  Saran: Pantau IP ini, aktifkan rate limiting di jalur yang diserang, dan periksa log beberapa hari ke belakang.
- [TINGGI] IP 203.0.113.9 berisiko tinggi (skor 50)
  Saran: Pantau IP ini, aktifkan rate limiting di jalur yang diserang, dan periksa log beberapa hari ke belakang.

Skor risiko per IP:
- 203.0.113.7: 60/100 (tinggi) — temuan_pola +30, perilaku +30
- 198.51.100.77: 50/100 (tinggi) — perilaku +40, rasio_404 +10
- 203.0.113.9: 50/100 (tinggi) — perilaku +45, rasio_gagal_masuk +5
- 198.51.100.23: 5/100 (rendah) — perilaku +5

Profil IP teratas:
- 198.51.100.77: 12 permintaan, 0 temuan pola, perilaku: Pemindaian, 12 jalur unik (07:15–07:17)
- 192.168.1.10: 6 permintaan, 0 temuan pola, perilaku: -, 5 jalur unik (07:10–07:45)
- 203.0.113.9: 6 permintaan, 0 temuan pola, perilaku: BruteForce, 1 jalur unik (07:11–07:14)

Ringkasan harian:
- 2026-12-10: 28 entri, 2 temuan pola, 5 IP unik, perilaku: {'BruteForce': 1, 'Pemindaian': 1, 'UserAgent': 3}
```

Kode keluar perintah di atas adalah `1` (ada temuan). Perhatikan
bahwa pengguna normal di contoh ini tidak kena deteksi perilaku:
satu kali gagal masuk yang berjauhan, POST `/masuk` yang dijawab
302 (biasanya justru berhasil), dan tiga respons 404 yang tersebar
tidak melewati ambang mana pun.

### Contoh keluaran Day-3 (`--laporan`)

Perintah yang sama atas `contoh/perilaku.log`, dengan flag
`--laporan`, mencetak laporan teks lengkap (bukan ringkasan biasa):

```bash
$ python3 -m pantaulog contoh/perilaku.log --laporan
Laporan Analisis Log — contoh/perilaku.log
Tanggal laporan: 2026-12-11
Dibuat oleh PantauLog 0.1.0

Ringkasan
---------
Total baris: 28 (28 entri, 0 baris rusak)
IP unik: 5
Temuan pola serangan: 2
Perilaku mencurigakan: 5

Peringatan (3)
--------------
1. [TINGGI] IP 203.0.113.7 berisiko tinggi (skor 60)
   Skor 60/100 dari temuan_pola +30, perilaku +30.
   Saran: Pantau IP ini, aktifkan rate limiting di jalur yang diserang, dan periksa log beberapa hari ke belakang.
2. [TINGGI] IP 198.51.100.77 berisiko tinggi (skor 50)
   Skor 50/100 dari perilaku +40, rasio_404 +10.
   Saran: Pantau IP ini, aktifkan rate limiting di jalur yang diserang, dan periksa log beberapa hari ke belakang.
3. [TINGGI] IP 203.0.113.9 berisiko tinggi (skor 50)
   Skor 50/100 dari perilaku +45, rasio_gagal_masuk +5.
   Saran: Pantau IP ini, aktifkan rate limiting di jalur yang diserang, dan periksa log beberapa hari ke belakang.

IP berisiko teratas (4)
-----------------------
1. 203.0.113.7 — skor 60/100 (tinggi), 2 temuan pola, 2 perilaku [temuan_pola +30, perilaku +30]
2. 198.51.100.77 — skor 50/100 (tinggi), 0 temuan pola, 1 perilaku [perilaku +40, rasio_404 +10]
3. 203.0.113.9 — skor 50/100 (tinggi), 0 temuan pola, 1 perilaku [perilaku +45, rasio_gagal_masuk +5]
4. 198.51.100.23 — skor 5/100 (rendah), 0 temuan pola, 1 perilaku [perilaku +5]

Temuan per jenis: SQLi: 2
Perilaku per jenis: BruteForce: 1, Pemindaian: 1, UserAgent: 3

Ringkasan harian
----------------
- 2026-12-10: 28 entri, 2 temuan pola, 5 IP unik

Catatan: skor risiko dihitung dari temuan pola, perilaku, dan rasio error per IP — lihat README PantauLog untuk rumusnya.
```

Kode keluar perintah di atas adalah `1` (ada temuan). Tiga
peringatan tinggi muncul karena tiga IP mencapai ambang tinggi
(skor 50): `203.0.113.7` (60), `198.51.100.77` (50), dan
`203.0.113.9` (50). IP kelima, `192.168.1.10`, tidak muncul di
daftar ini karena skornya 0 — pengguna normal tanpa temuan apa
pun. Dengan `--laporan-md`, isi yang sama dicetak sebagai
Markdown (judul `## Peringatan`, tabel IP berisiko), siap
ditempel ke GitHub issue atau wiki tim.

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

Yang **belum** dideteksi: serangan yang pola barisnya belum ada di
20 aturan di atas, misalnya percobaan login dengan kredensial
bocor yang statusnya 200 (terlihat berhasil) — itu butuh korelasi
dengan data lain, di luar cakupan log akses. Deteksi perilaku
yang direncanakan di Day-1 (brute-force, pemindaian, user-agent
mencurigakan) sudah dikerjakan di Day-2, dan skor risiko +
ambang peringatan + laporan sudah dikerjakan di Day-3, lihat
bagian berikutnya.

## Deteksi perilaku (Day-2)

Berbeda dengan aturan Day-1 yang menilai satu baris log, deteksi
perilaku melihat pola lintas waktu dari satu IP. Tiap jenis
menghasilkan satu temuan per IP (kecuali UserAgent: satu temuan per
entri yang cocok), dengan jendela terpadatnya — yaitu irisan waktu
paling padat yang melewati ambang, dicari dengan *sliding window*
linear.

### Brute-force login — ambang 5 dalam 10 menit

Satu IP yang mengirim **5 kali atau lebih** percobaan masuk yang
gagal dalam **10 menit** dianggap brute-force (tingkat `tinggi`).
Yang dihitung sebagai "gagal masuk" hanyalah `POST` ke jalur masuk
dengan status 401 atau 403:

| Jalur masuk yang dihitung |
| --- |
| `/masuk`, `/login`, `/wp-login.php`, `/admin/login`, `/auth/login`, `/signin`, `/sign-in` |

Dua hal yang sengaja **tidak** dihitung gagal, supaya pengguna
normal tidak kena:

- `POST` login yang dijawab **302** — itu biasanya justru login
  yang berhasil (redirect setelah masuk).
- `GET` ke jalur login — sekadar membuka halaman masuk, bukan
  percobaan kata sandi.

### Pemindaian 404 massal — ambang 10 dalam 5 menit

Satu IP yang menerima **10 kali atau lebih** respons 404 dalam
**5 menit** dianggap sedang memindai (tingkat `tinggi`): ia
menebak-nebak jalur seperti `/wp-admin`, `/.git/config`, `/.env`,
atau `/phpmyadmin/`. Temuan mencatat berapa jalur berbeda yang
dicoba dalam jendela terpadat — pemindai sungguhan mencoba banyak
jalur, bukan satu jalur yang sama berulang kali.

### User-agent mencurigakan

Dua bentuk, diperiksa per entri:

| Bentuk | Tingkat | Keterangan |
| --- | --- | --- |
| User-agent kosong (`-`) | `sedang` | Klien menyembunyikan identitasnya — mencurigakan, tapi belum tentu menyerang |
| Mengandung nama alat pemindai yang dikenal | `tinggi` | 20 nama alat: sqlmap, nikto, nmap, dirbuster, gobuster, wfuzz, hydra, metasploit, masscan, zgrab, nuclei, burpsuite, wpscan, dirb, ffuf, acunetix, nessus, openvas, whatweb, zap |

**Kenapa `curl` tidak dimasukkan?** `curl`, `wget`, dan
`python-requests` sengaja **tidak** ada di daftar alat di atas.
Ketiganya juga dipakai monitoring, skrip kesehatan server, dan
otomasi yang sah — memasukkannya akan membanjiri laporan dengan
positif palsu. Buktinya ada di contoh: enam percobaan brute-force
dari `203.0.113.9` memakai `curl/8.5.0` dan tetap ketahuan lewat
ambang brute-force, sementara satu permintaan `curl` biasa dari
pengguna normal tidak kena temuan apa pun.

## Agregasi per IP + ringkasan harian (Day-2)

Selain daftar temuan, PantauLog kini merangkum log menjadi dua
tampilan yang dipakai keluaran manusia dan `--json` sekaligus
(satu dict yang sama, jadi keduanya tidak pernah berbeda isi):

- **Profil per IP** — 3 IP teratas (diurutkan dari yang paling
  banyak permintaannya) dengan total permintaan, hitungan per
  status dan per metode, temuan pola per jenis, perilaku yang
  terdeteksi dari IP itu, jumlah user-agent unik dan jalur unik,
  serta waktu permintaan pertama dan terakhir.
- **Ringkasan harian** — per tanggal: jumlah entri, temuan pola,
  temuan per jenis, IP unik, dan perilaku per jenis. Berguna untuk
  melihat hari mana yang paling ramai serangan tanpa membaca
  seluruh log.

Bila log bersih (tidak ada temuan pola maupun perilaku), CLI
menampilkan pesan "Log bersih" — tapi profil IP dan ringkasan
harian tetap ditampilkan, karena keduanya tetap berguna sebagai
gambaran lalu lintas.

## Skor risiko per IP (Day-3)

Daftar temuan yang panjang sulit dibaca sekilas, jadi tiap IP
diringkas menjadi satu skor 0–100 beserta alasannya. Skor
dihitung dari tiga komponen yang dijumlahkan, masing-masing
dibatasi supaya satu jenis bukti tidak mendominasi sendirian:

| Komponen | Poin | Batas komponen |
| --- | --- | --- |
| Temuan pola | tiap pola `tinggi` +15, `sedang` +8 | maksimal 45 |
| Perilaku | BruteForce +45, Pemindaian +40, UserAgent `tinggi` +15, UserAgent `sedang` +5 | maksimal 70 |
| Rasio error (bila IP membuat ≥ 5 permintaan) | > 50% respons 404: +10; > 50% respons 401/403: +5 | — |

Skor akhir dibatasi 0–100. Batas tingkatnya:

| Skor | Tingkat | Arti |
| --- | --- | --- |
| 0–24 | `rendah` | Lalu lintas biasa, tidak ada bukti serangan |
| 25–49 | `sedang` | Ada sinyal, pantau dulu |
| 50–74 | `tinggi` | Bukti serangan jelas, tindaklanjuti hari ini |
| 75–100 | `kritis` | Serangan aktif, segera blokir atau periksa |

Satu sesi perilaku yang jelas — satu brute-force atau satu
pemindaian — sudah cukup untuk tingkat `tinggi` (45 atau 40 poin
ditambah sedikit dari komponen lain). Tingkat `kritis` butuh
bukti gabungan, misalnya perilaku ditambah temuan pola. Contoh
dari `contoh/perilaku.log`: `203.0.113.7` mendapat 60 (2 pola
tinggi = +30, ditambah nikto + sqlmap = +30), `198.51.100.77`
mendapat 50 (pemindaian +40, rasio 404 +10), `203.0.113.9`
mendapat 50 (brute-force +45, rasio gagal masuk +5), dan
`198.51.100.23` hanya 5 (satu agen kosong).

**Rincian selalu ditampilkan.** Setiap skor disertai komponen
penyusunnya (`temuan_pola +30, perilaku +30`), di keluaran
manusia, di `--json` (`skor_risiko[].rincian`), maupun di laporan
— supaya skor bisa diaudit: pembaca melihat *mengapa* sebuah IP
mendapat skor itu, bukan sekadar angkanya. IP tanpa temuan apa
pun tetap masuk daftar dengan skor 0, supaya laporan lengkap.

## Ambang peringatan (Day-3)

Skor saja belum cukup: operator butuh tahu kapan harus bertindak
*sekarang* dan kapan cukup memantau. Ambang mengubah skor
menjadi peringatan yang bisa dibaca sekilas, masing-masing dengan
saran tindakan dalam Bahasa Indonesia:

| Peringatan | Nilai bawaan | Arti | Saran tindakan |
| --- | --- | --- | --- |
| Kritis | skor ≥ 75 | Serangan aktif dengan bukti gabungan | Blokir IP di firewall/WAF, periksa log beberapa hari ke belakang apakah ada data yang bocor, dan ganti kredensial yang mungkin terekspos |
| Tinggi | skor ≥ 50 | Satu serangan perilaku yang jelas atau beberapa bukti pola | Pantau IP ini, aktifkan rate limiting di jalur yang diserang, dan periksa log beberapa hari ke belakang |
| Agregat | total temuan pola ≥ 20 | Volume serangan sedang tinggi, walau tersebar di banyak IP | Periksa apakah temuan berasal dari sedikit IP (blokir) atau banyak IP (kemungkinan serangan terdistribusi — naikkan ambang WAF) |

Peringatan ditampilkan paling kritis dulu, lalu tinggi, lalu
agregat — supaya yang paling mendesak selalu terbaca pertama.
Dalam contoh `contoh/perilaku.log`, tidak ada IP yang mencapai
75, jadi ketiganya muncul sebagai peringatan `tinggi`, dan tidak
ada peringatan agregat karena total temuan pola baru 2.

**Mengubah ambang** lewat flag CLI, tanpa mengubah kode:

```bash
pantaulog contoh/perilaku.log --ambang-tinggi 40 --ambang-kritis 60
```

Dengan ambang di atas, `203.0.113.7` (skor 60) naik menjadi
peringatan kritis. Flag ini berlaku untuk keluaran manusia,
`--json`, maupun `--laporan`/`--laporan-md`. Nilai bawaan 75/50
dipilih supaya laporan contoh memberi sinyal yang masuk akal —
bukan supaya semua IP terlihat berbahaya.

## Laporan (Day-3)

`--laporan` mencetak laporan teks lengkap dan `--laporan-md`
mencetak laporan Markdown — keduanya dirender dari dict
terstruktur yang sama (`cli.ringkasan()`, sama dengan yang
dipakai `--json`), jadi isinya tidak pernah berbeda:

- **Teks** (`--laporan`) — teks polos, cocok untuk terminal,
  email, atau ditempel ke chat.
- **Markdown** (`--laporan-md`) — judul `##`, tabel IP berisiko,
  dan daftar ringkasan harian; cocok untuk ditempel ke GitHub
  issue, wiki, atau dokumen tim.

Laporan memuat: ringkasan (total baris, IP unik, temuan pola dan
perilaku), daftar peringatan beserta sarannya, 5 IP berisiko
teratas beserta rincian skornya, temuan per jenis, dan ringkasan
harian. Bila dipakai bersama `--laporan` atau `--laporan-md`,
`--json` diabaikan. Contoh lengkapnya ada di
[Contoh keluaran Day-3](#contoh-keluaran-day-3--laporan).

## Menjalankan test

```bash
python3 -m unittest discover -s tests
```

75 test lolos (26 dari Day-1 + 25 dari Day-2 + 24 baru dari Day-3), antara lain:

- Parser: baris valid diurai ke field yang benar (IP, waktu + zona,
  metode, jalur, status, ukuran, perujuk, agen); baris rusak
  menghasilkan `None` dan dihitung; baris kosong tidak dihitung rusak;
  ukuran `-` menjadi `0`; zona waktu lain dikonversi dengan benar.
- Deteksi: tiap keluarga serangan punya minimal 2 kasus positif
  (termasuk pola ter-encode seperti `%3Cscript%3E` dan `%2e%2e%2f`);
  lalu lintas normal menghasilkan 0 temuan, termasuk kata `select`
  biasa dalam jalur yang sah.
- Perilaku (16 test): brute-force 6x dalam jendela kena ambang,
  sedangkan 2x berjauhan dan 4x tersebar tidak kena; `GET /login`
  dan `POST` yang dijawab 302 tidak dihitung gagal; 403 ikut
  dihitung gagal; pemindaian 12x 404 dalam 3 menit kena ambang,
  sedangkan 3x berjauhan dan 9x dalam jendela tidak kena; user-agent
  nikto/sqlmap `tinggi`, agen kosong `sedang`, sedangkan `curl` dan
  browser normal tidak kena; lalu lintas normal menghasilkan 0
  temuan perilaku.
- Agregasi (9 test): profil per IP dan ringkasan harian cocok
  hitungan tangan atas `contoh/perilaku.log` (28 entri, 5 IP unik,
  ringkasan 2026-12-10: 28 entri, 2 temuan SQLi, 5 IP unik,
  perilaku BruteForce 1 / Pemindaian 1 / UserAgent 3).
- Risiko + ambang + laporan (24 test): skor `contoh/perilaku.log`
  cocok hitungan tangan (203.0.113.7 = 60, 198.51.100.77 = 50,
  203.0.113.9 = 50, 198.51.100.23 = 5, 192.168.1.10 = 0, terurut
  skor tertinggi dulu); batas bawah tiap tingkat 25/50/75; skor
  tidak pernah melebihi 100; ambang bawaan 75/50 memicu 3
  peringatan tinggi pada contoh, ambang 60/40 menaikkan
  203.0.113.7 menjadi kritis, dan ambang agregat 20 memicu
  peringatan bila total temuan pola mencapai 20; laporan teks dan
  Markdown memuat peringatan, skor beserta rinciannya, dan
  ringkasan harian dari dict yang sama.

## Status Day-1

- [x] Scaffold proyek (pyproject, LICENSE MIT) — v0.1.0
- [x] Parser log format gabungan Nginx/Apache
- [x] Mesin deteksi dasar: SQLi, XSS, path traversal (20 aturan)
- [x] CLI analisis log + keluaran manusia/JSON + kode keluar 0/1/2
- [x] Unit test parser + deteksi (26 test lolos)
- [x] README lengkap Day-1

## Status Day-2

- [x] Deteksi brute-force login (ambang 5 dalam 10 menit)
- [x] Deteksi pemindaian 404 massal (ambang 10 dalam 5 menit, hitung jalur berbeda)
- [x] Deteksi user-agent mencurigakan (20 alat pemindai dikenal + agen kosong; curl/wget/python-requests sengaja tidak dimasukkan)
- [x] Agregasi per IP + ringkasan harian
- [x] CLI tampilkan temuan perilaku + profil IP + ringkasan harian (manusia/JSON, kode keluar 1 bila ada temuan perilaku)
- [x] Unit test perilaku + agregasi (25 test baru; total 51 test lolos)
- [x] Contoh log perilaku (`contoh/perilaku.log`, 28 entri)
- [x] README lengkap Day-2

## Status Day-3

- [x] Skor risiko gabungan per IP (0–100 + tingkat rendah-sedang-tinggi-kritis, rincian komponen selalu ditampilkan)
- [x] Ambang peringatan (kritis/tinggi/agregat) + saran tindakan, bisa diubah lewat `--ambang-kritis`/`--ambang-tinggi`
- [x] Laporan analisis log (teks polos + Markdown dari dict yang sama)
- [x] CLI tampilkan skor + peringatan + flag `--laporan`/`--laporan-md` + `--ambang-kritis`/`--ambang-tinggi`
- [x] Unit test risiko + ambang + laporan (24 test baru; total 75 test lolos)
- [x] README lengkap Day-3

Versi saat ini: **0.1.0** (konsisten di `pyproject.toml`,
`pantaulog/__init__.py`, dan `pantaulog --version`). Versi sengaja
tetap 0.1.0 — v0.2.0 baru dipakai di Day-4 final, sesuai roadmap.

## Rencana selanjutnya (bukan janji)

- **Day-4** — Mode pantau berkala + ekspor CSV + docs final v0.2.0.

## Lisensi

MIT — lihat `LICENSE`.
