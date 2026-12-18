# Rundown & Skrip Video Demo — CurveSeal (Target: 4 Menit 45 Detik, Maks. 5 Menit)

**Pembagian Peran Tim:**
- **Pembicara 1 — Muhammad Fachry Shalahuddin Rusamsi (`5027241031`)**: Pembukaan, arsitektur & konsep matematis ECC, serta demo **Tab 04 (Mekanisme Kurva Eliptik)**.
- **Pembicara 2 — Prabaswara Febrian Winandika (`5027241069`)**: Demo fitur utama **Tab 01 (Protokol Enkripsi & Tanda Tangan End-to-End — Pesan & File, P-256 & Curve25519)**.
- **Pembicara 3 — Gemilang Ananda Lingua (`5027241076`)**: Demo **Tab 02 (Tamper Lab)**, **Tab 03 (Benchmark ECC vs RSA + Ekspor JSON/CSV)**, `pytest` otomatis, dan penutup.

> **Tips Rekaman agar Pas ≤ 5 Menit:**
> - Jalankan server lokal (`python run.py`) dan buka `http://127.0.0.1:8000` (zoom browser 100%) serta satu terminal siap perintah `python -m pytest -v` **sebelum** menekan tombol rekam.
> - Siapkan satu file contoh kecil (mis. `contoh_dokumen.txt` atau PDF kecil) di folder Desktop untuk demo upload file 5 detik.

---

## Tabel Rundown Waktu

| Segmen | Waktu | Durasi | Pembicara | Layar yang Ditampilkan |
|---|---|---:|---|---|
| 1. Intro & Konsep ECC | `00:00 – 01:05` | 65 dtk | **Fachry** | Header CurveSeal + **Tab 04 (Mekanisme Kurva Eliptik)** |
| 2. Demo Protokol End-to-End | `01:05 – 02:35` | 90 dtk | **Prabaswara** | **Tab 01 (Protokol & Enkripsi)** — Keys, Seal, Inspect, Open |
| 3. Simulasi Keamanan (Tamper Lab) | `02:35 – 03:35` | 60 dtk | **Gemilang** | **Tab 02 (Simulasi Keamanan)** — 7 Uji + Live Tamper + Export |
| 4. Benchmark ECC vs RSA & Pytest | `03:35 – 04:30` | 55 dtk | **Gemilang** | **Tab 03 (Benchmark)** + Terminal `pytest -v` |
| 5. Penutup & Kesimpulan | `04:30 – 04:45` | 15 dtk | **Fachry** | Ringkasan Repository GitHub / Swagger `/docs` |

---

## Skrip Narasi Singkat per Segmen

### Segmen 1 — Intro & Mekanisme ECC (`00:00 – 01:05` · Fachry)
- **Aksi Layar**: Tampilkan beranda CurveSeal, tunjuk nama kelompok di footer, lalu klik **Tab 04 · Mekanisme Kurva Eliptik**. Geser slider $d_A$ dan $d_B$ sebentar untuk menunjukkan titik $Q_A$, $Q_B$, dan titik shared secret $S$ yang sama.
- **Narasi**:
  > "Halo, kami dari kelompok Final Project Kriptografi: saya Muhammad Fachry (5027241031), bersama Prabaswara Febrian (5027241069) dan Gemilang Ananda (5027241076). Kami membangun **CurveSeal**, workbench kriptografi hibrida berbasis *Elliptic Curve Cryptography* (ECC) dengan backend FastAPI dan frontend interaktif."
  > "Di Tab 04 ini, kita bisa melihat mekanisme inti ECC pada medan prima $E(\mathbb{F}_{97})$: dari titik generator $G$, Alice dan Bob melakukan perkalian skalar *Double-and-Add* untuk mendapatkan titik publik $Q_A = d_A \cdot G$ dan $Q_B = d_B \cdot G$. Ketika keduanya bertukar titik publik, hasil perkalian skalarnya bertemu di titik *shared secret* yang sama, yaitu $S = d_A \cdot d_B \cdot G$. Mencari $d$ dari $Q$ adalah masalah **ECDLP** yang eksponensial penuh, sehingga kunci ECC 256-bit setara keamanannya dengan RSA 3072-bit pada tabel NIST SP 800-57 di bawah ini."

### Segmen 2 — Demo Protokol End-to-End (`01:05 – 02:35` · Prabaswara)
- **Aksi Layar**:
  1. Pindah ke **Tab 01 · Protokol & Enkripsi**.
  2. Tunjukkan kartu kunci Alice, Bob, dan Eve (private scalar *masked* secara default), klik sebentar centang *Mode Inspeksi Demo* lalu matikan kembali agar terlihat praktik masking-nya.
  3. Klik **Enkripsi & Tanda Tangani (Seal)** pada pesan teks (suite `P-256`). Tunjukkan parameter hasil: Ephemeral Public Key $Q_e$, SHA-256 Shared Secret, Nonce 96-bit, Auth Tag 128-bit, Ciphertext, dan Signature ECDSA.
  4. Klik **Verifikasi Signature & Dekripsi (Open)** di sisi Bob. Tunjukkan 3 tahap berstatus hijau (`VALID`) dan bukti `SHA-256(S_Pengirim) == SHA-256(S_Penerima)` serta plaintext pulih utuh.
  5. Ubah dropdown Curve Suite di kanan atas ke **Curve25519 (X25519 + Ed25519)**, pilih mode **Upload Dokumen / File** (atau pesan singkat), klik Seal & Open singkat untuk membuktikan dukungan kedua suite dan file biner.
- **Narasi**:
  > "Sekarang kita masuk ke Tab 01 untuk alur protokol hibrida *Encrypt-then-Sign*. Setiap entitas punya kunci terpisah untuk pertukaran kunci (ECDH) dan tanda tangan digital (ECDSA/Ed25519), dibuat ephemeral di memori tanpa hardcode, dengan skalar privat di-mask secara default."
  > "Saat Alice menekan *Seal*, sistem membuat kunci ephemeral baru $Q_e$ demi *forward secrecy*, menghitung *shared secret* ECDH bersama Bob, menurunkan kunci sesi 256-bit melalui HKDF-SHA256, mengenkripsi payload beserta metadata AAD dengan AES-256-GCM, lalu menandatangani transcript kanonik dengan ECDSA-SHA256."
  > "Di sisi Bob, tanda tangan diverifikasi lebih dulu sebelum ECDH dan dekripsi. Terlihat hash *shared secret* pengirim dan penerima identik, dan pesan berhasil didekripsi utuh. Sistem juga mendukung suite **Curve25519 (X25519 + Ed25519)** serta enkripsi file biner langsung."

### Segmen 3 — Simulasi Keamanan & Tamper Lab (`02:35 – 03:35` · Gemilang)
- **Aksi Layar**:
  1. Klik **Tab 02 · Simulasi Keamanan (Tamper Lab)**.
  2. Klik **Jalankan 7 Uji Keamanan**. Tunjukkan ringkasan `7 / 7 PASS (TERLINDUNGI)`.
  3. Di bagian bawah (*Live Tamper Playground*), klik cepat **1. Flip 1-Bit Ciphertext** (terdeteksi ganda: Signature + AES-GCM) dan **6. Dekripsi Kunci Eve** (Signature valid, tetapi ditolak di lapisan `AES_GCM_TAG` karena shared secret ECDH salah).
  4. Klik **Ekspor CSV** (tunjukkan file terunduh di browser).
- **Narasi**:
  > "Berikutnya di Tab 02, kami menguji ketahanan protokol melalui 7 skenario keamanan otomatis: kontrol valid, *1-bit flip* ciphertext, manipulasi auth tag, perubahan nama file pada AAD, signature palsu, kunci publik pengirim salah, hingga kunci privat penerima salah. Seluruh 7 skenario lulus 100%."
  > "Pada *Live Tamper Playground*, ketika 1 bit ciphertext dibalik, serangan langsung tertangkap oleh lapisan Signature sekaligus AES-GCM. Sedangkan saat Eve mencoba mendekripsi memakai kunci privatnya, ECDH menghasilkan shared secret berbeda sehingga AES-GCM langsung menolak dengan `InvalidTag`. Hasil pengujian ini juga bisa langsung diekspor ke JSON atau CSV."

### Segmen 4 — Benchmark ECC vs RSA & Pengujian Otomatis (`03:35 – 04:30` · Gemilang)
- **Aksi Layar**:
  1. Klik **Tab 03 · Benchmark & ECC vs RSA**, biarkan default (30 iterasi, 1 KB, sertakan RSA-2048 & RSA-3072), klik **Jalankan Benchmark**.
  2. Tunjukkan grafik perbandingan KeyGen (P-256 ~0,02 ms vs RSA-3072 ~120 ms) serta tabel ukuran byte (PubKey Curve25519 44 byte & Signature 64 byte vs RSA-3072 422 byte & 384 byte). Klik **Ekspor JSON**.
  3. Pindah sebentar ke terminal dan jalankan `python -m pytest -v`, tunjukkan **23 passed**.
- **Narasi**:
  > "Di Tab 03, kita bandingkan performa nyata ECC P-256 dan Curve25519 melawan RSA-2048 dan RSA-3072. Pada keamanan setara 128-bit, pembangkitan kunci ECC ribuan kali lebih cepat dari RSA-3072, proses signing puluhan kali lebih cepat, dan ukuran kunci publik serta tanda tangannya jauh lebih ringkas. Siklus hibrida lengkap Seal dan Open tuntas di bawah 0,4 milidetik."
  > "Terakhir, seluruh modul kriptografi, keamanan, dan API tervalidasi otomatis lewat `pytest` dengan 23 dari 23 pengujian lulus."

### Segmen 5 — Penutup (`04:30 – 04:45` · Fachry)
- **Aksi Layar**: Tampilkan sekilas Swagger `/docs` atau halaman repository GitHub (README + struktur folder).
- **Narasi**:
  > "Seluruh kode sumber, dokumentasi API `/docs`, unit test, serta konfigurasi aman `.env.example` dan `.gitignore` telah kami rapikan dan tersedia di repository GitHub. Terima kasih atas perhatiannya."
