# CurveSeal — ECC Hybrid Secure Messaging & Digital Signature Workbench

Proyek **Final Project Mata Kuliah Kriptografi** bertema **Elliptic Curve Cryptography (ECC)** yang mengimplementasikan protokol enkripsi hibrida dan tanda tangan digital terautentikasi (**Ephemeral-Static ECDH + HKDF-SHA256 + AES-256-GCM + ECDSA/Ed25519**), dilengkapi **Tamper Detection Lab**, **Performance Benchmark (ECC vs RSA)** dengan ekspor JSON/CSV, serta **Visualisasi Edukatif Kurva Eliptik atas Medan Prima $\mathbb{F}_p$**.

---

## Identitas Kelompok

| No | Nama Lengkap | NRP |
|---:|---|---|
| 1 | **Muhammad Fachry Shalahuddin Rusamsi** | `5027241031` |
| 2 | **Prabaswara Febrian Winandika** | `5027241069` |
| 3 | **Gemilang Ananda Lingua** | `5027241076` |

---

## 1. Gambaran Proyek & Skema ECC yang Digunakan

**CurveSeal** mensimulasikan pengiriman pesan teks maupun dokumen/file biner secara aman antara pengirim (**Alice**) dan penerima (**Bob**), sekaligus menyediakan entitas uji (**Eve**) untuk simulasi serangan *impersonation* dan dekripsi tidak sah.

Aplikasi mendukung **dua suite kurva eliptik standar industri** pada tingkat keamanan **128-bit** (setara RSA-3072 menurut NIST SP 800-57):

| Komponen | Suite 1: `P-256` (Default) | Suite 2: `CURVE25519` |
|---|---|---|
| **Kurva Standar** | NIST P-256 (`secp256r1`, Short Weierstrass) | Curve25519 (Montgomery & Twisted Edwards) |
| **Pertukaran Kunci (Key Exchange)** | Ephemeral-Static **ECDH** (`secp256r1`) | Ephemeral-Static **X25519** (RFC 7748) |
| **Derivasi Kunci Sesi (KDF)** | **HKDF-SHA256** (RFC 5869, salt 128-bit + context binding) | **HKDF-SHA256** (RFC 5869, salt 128-bit + context binding) |
| **Enkripsi Terautentikasi (AEAD)** | **AES-256-GCM** (nonce 96-bit, tag 128-bit, AAD metadata) | **AES-256-GCM** (nonce 96-bit, tag 128-bit, AAD metadata) |
| **Tanda Tangan Digital** | **ECDSA-SHA256** (`secp256r1`) | **Ed25519** (RFC 8032, deterministik) |
| **Pola Pengamanan** | **Encrypt-then-Sign** + Recipient Fingerprint Binding | **Encrypt-then-Sign** + Recipient Fingerprint Binding |

### Alur Protokol Ringkas

```text
[Pengirim: Alice]
  1. Bangkitkan Ephemeral Keypair (d_e, Q_e)  ──> Menjamin Forward Secrecy
  2. Hitung Shared Secret S = ECDH(d_e, Q_Bob)
  3. Derivasi K_AES = HKDF-SHA256(S, salt, info=suite|sender_fp|recipient_fp)
  4. Enkripsi (Ciphertext, Tag) = AES-256-GCM(K_AES, nonce, plaintext, AAD=header+Q_e)
  5. Tanda Tangan Sig = Sign(d_sig_Alice, canonical_transcript)
  6. Kirim JSON Envelope { header, crypto, signature }
            │
            ▼
[Penerima: Bob]
  1. Verifikasi Sig memakai Q_sig_Alice (Fail-Fast jika tidak valid)
  2. Hitung ulang S' = ECDH(d_Bob, Q_e)  ──> S' == S (sifat komutatif ECC)
  3. Derivasi ulang K'_AES = HKDF-SHA256(S', salt, info)
  4. Verifikasi Tag & AAD lalu Dekripsi Plaintext = AES-256-GCM-Open(K'_AES, nonce, CT+Tag, AAD)
```

---

## 2. Fitur Utama

1. **Protokol End-to-End (Pesan Teks & Upload File/Dokumen)**:
   - Pemisahan kunci KEX dan Signing (*Key Separation Principle*).
   - Inspeksi koordinat titik publik $(x, y)$ / raw hex, SHA-256 *fingerprint*, *ephemeral public key* $Q_e$, digest *shared secret* $S$, nonce, auth tag, ciphertext, dan tanda tangan digital.
   - *Private scalar* di-mask secara default dengan opsi eksplisit **Mode Inspeksi Demo** (dikendalikan via `.env`).
2. **Simulasi Keamanan & Tamper Detection Lab**:
   - Pengujian otomatis **7 skenario**: kontrol positif, *ciphertext 1-bit flip*, korup *auth tag* AES-GCM, manipulasi metadata/AAD, pemalsuan signature, kunci publik pengirim salah (*impersonation*), dan kunci privat penerima salah.
   - *Interactive Live Tamper Playground* untuk menyuntikkan mutasi langsung pada envelope.
   - Ekspor ringkasan hasil uji ke **JSON** dan **CSV**.
3. **Benchmark Performa & Perbandingan ECC vs RSA**:
   - Mengukur waktu eksekusi nyata (`mean`, `median`, `min`, `max`, `p95`, `ops/sec`) untuk `P-256`, `Curve25519`, `RSA-2048`, dan `RSA-3072`.
   - Membandingkan ukuran kunci publik (DER) dan tanda tangan dalam byte.
   - Ekspor laporan benchmark ke **JSON** dan **CSV**.
4. **Modul Edukasi & Visualisasi Kurva Eliptik**:
   - Implementasi aritmetika grup $E(\mathbb{F}_p): y^2 \equiv x^3 + ax + b \pmod p$ (penjumlahan titik, penggandaan titik, dan algoritma *Double-and-Add* langkah demi langkah).
   - Visualisasi Canvas interaktif untuk pertukaran kunci Toy ECDH beserta tabel kesetaraan keamanan **NIST SP 800-57**.

---

## 3. Arsitektur & Struktur Folder

```text
FP Kriptografi/
├── .env.example                 # Template konfigurasi lingkungan (tanpa secret)
├── .gitignore                   # Proteksi agar .env, key files, cache tidak ter-push
├── README.md                    # Dokumentasi utama repository
├── requirements.txt             # Daftar dependensi Python
├── run.py                       # Skrip launcher satu perintah
├── backend/
│   ├── config.py                # Pydantic settings & identitas kelompok
│   ├── main.py                  # Aplikasi FastAPI, security headers, static frontend
│   ├── schemas.py               # Validasi input/output Pydantic v2
│   ├── api/
│   │   └── routes.py            # REST API (/api/v1/*) & endpoint ekspor JSON/CSV
│   └── crypto/
│       ├── suites.py            # Spesifikasi P-256, Curve25519, dan tabel NIST SP 800-57
│       ├── key_store.py         # Penyimpanan kunci ephemeral in-memory & masking
│       ├── engine.py            # Engine hibrida ECDH + HKDF + AES-256-GCM + ECDSA/Ed25519
│       ├── security_sim.py      # Suite 7 skenario simulasi keamanan & ekspor CSV
│       ├── benchmark.py         # Suite benchmark performa ECC vs RSA & ekspor CSV
│       └── ecc_math.py          # Modul edukasi matematika kurva eliptik atas F_p
├── frontend/
│   ├── index.html               # Antarmuka web 4-langkah siap demo
│   ├── css/styles.css           # Styling workbench kriptografi yang bersih & terstruktur
│   └── js/
│       ├── api.js               # Klien Fetch API & utilitas unduh JSON/CSV
│       ├── curve-viz.js         # Renderer Canvas kurva eliptik E(F_p)
│       └── app.js               # Pengendali interaksi UI
├── tests/
│   ├── test_ecc_crypto.py       # Unit test kriptografi ECC, teks/file, dan matematika F_p
│   ├── test_security.py         # Security test (tamper, wrong key, nonce/ephemeral uniqueness)
│   └── test_api.py              # Integration test seluruh endpoint FastAPI & ekspor
└── docs/
    ├── TECHNICAL_ECC_GUIDE.md   # Penjelasan teknis mekanisme ECC & panduan Q&A
    ├── LAPORAN_DRAFT.md         # Draf kerangka & isi laporan Final Project
    └── VIDEO_DEMO_SCRIPT.md     # Rundown & skrip video demo (maksimal 5 menit)
```

---

## 4. Instalasi & Menjalankan Secara Lokal

### Prasyarat
- **Python 3.10+** (diuji pada Python 3.13.5)
- `pip` dan `git`

### Langkah Instalasi

```bash
# 1. Clone repository
git clone <URL_REPOSITORY_GITHUB_ANDA>
cd "FP Kriptografi"

# 2. (Opsional tapi disarankan) Buat dan aktifkan virtual environment
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux/macOS:
# source .venv/bin/activate

# 3. Install dependensi
pip install -r requirements.txt

# 4. Salin konfigurasi lingkungan
copy .env.example .env    # Windows
# cp .env.example .env    # Linux/macOS
```

### Menjalankan Aplikasi Web & API

```bash
python run.py
```
atau langsung melalui Uvicorn:
```bash
uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

Akses melalui browser:
- **Workbench Frontend**: `http://127.0.0.1:8000`
- **Swagger OpenAPI Docs**: `http://127.0.0.1:8000/docs`
- **Health Check**: `http://127.0.0.1:8000/health`

### Menjalankan Pengujian Otomatis (`pytest`)

```bash
python -m pytest -v
```

Seluruh **23 test case** (unit test ECC, security tamper test, dan API integration test) berjalan otomatis tanpa memerlukan konfigurasi eksternal.

---

## 5. Ringkasan Hasil Pengujian (Sampel Pengukuran Lokal)

### Keamanan (Tamper Detection)
- **7/7 Skenario PASS** pada `P-256` dan **7/7 Skenario PASS** pada `CURVE25519`:
  - Kontrol positif valid → **VERIFIED & DECRYPTED**.
  - Ciphertext 1-bit flip, korup Auth Tag, dan manipulasi AAD → **TERDETEKSI GANDA** oleh lapisan Signature (`ECDSA/Ed25519`) maupun `AES-256-GCM`.
  - Signature palsu & kunci publik pengirim salah → **DITOLAK** pada lapisan Signature (fail-fast sebelum dekripsi).
  - Kunci privat penerima salah → **DITOLAK** pada lapisan `AES_GCM_TAG` karena *shared secret* ECDH tidak cocok.

### Performa & Ukuran Artefak (30 Iterasi ECC, Payload 1 KB)

| Algoritma | Security Level | KeyGen (mean) | Sign (mean) | Verify (mean) | PubKey (DER) | Signature |
|---|---:|---:|---:|---:|---:|---:|
| **ECC P-256 (`secp256r1`)** | 128-bit | `0.024 ms` | `0.038 ms` | `0.107 ms` | `91 byte` | `~71 byte` |
| **Curve25519 (X25519+Ed25519)** | 128-bit | `0.092 ms` | `0.051 ms` | `0.139 ms` | `44 byte` | `64 byte` |
| **RSA-2048 (PSS-SHA256)** | 112-bit | `63.301 ms` | `0.980 ms` | `0.048 ms` | `294 byte` | `256 byte` |
| **RSA-3072 (PSS-SHA256)** | 128-bit | `120.962 ms` | `2.523 ms` | `0.071 ms` | `422 byte` | `384 byte` |

> Pada tingkat keamanan setara **128-bit**, pembangkitan kunci **P-256 ~5.000× lebih cepat** daripada **RSA-3072**, operasi *signing* **~66× lebih cepat**, dengan ukuran tanda tangan **5–6× lebih ringkas**.

---

## 6. Praktik Keamanan Aplikasi

- **Zero Hardcoded Secrets**: Seluruh kunci dibangkitkan secara ephemeral di memori memakai CSPRNG sistem operasi (`cryptography` / OpenSSL) saat aplikasi berjalan.
- **Key Separation**: Kunci pertukaran kunci (ECDH/X25519) dipisahkan dari kunci tanda tangan digital (ECDSA/Ed25519).
- **Private Key Masking**: Skalar privat disembunyikan secara default; hanya tampil bila user secara eksplisit mengaktifkan *Mode Inspeksi Demo* dan diizinkan oleh `.env`.
- **Input Validation & Security Headers**: Seluruh payload divalidasi oleh Pydantic v2 (batas ukuran file 5 MB, batas iterasi benchmark), dilengkapi header HTTP `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, dan `Referrer-Policy: no-referrer`.
- **Clean Git Hygiene**: `.gitignore` memblokir `.env`, `*.pem`, `*.key`, dan cache agar tidak pernah ter-commit ke GitHub.

---

## 7. Dokumen Pendukung & Catatan Pengumpulan Tugas

- **Panduan Teknis Mekanisme ECC**: [`docs/TECHNICAL_ECC_GUIDE.md`](docs/TECHNICAL_ECC_GUIDE.md)
- **Draf Laporan Final Project**: [`docs/LAPORAN_DRAFT.md`](docs/LAPORAN_DRAFT.md)
- **Rundown & Skrip Video Demo (≤ 5 Menit)**: [`docs/VIDEO_DEMO_SCRIPT.md`](docs/VIDEO_DEMO_SCRIPT.md)

### Checklist Sebelum Push ke GitHub & Pengumpulan
1. Pastikan file `.env` lokal tidak ikut ter-track (`git status`).
2. Jalankan `python -m pytest -v` dan pastikan seluruh 23 pengujian `PASSED`.
3. Push repository ke GitHub (`git init`, `git add .`, `git commit`, `git push`).
4. Rekam video demo maksimal **5 menit** mengikuti [`docs/VIDEO_DEMO_SCRIPT.md`](docs/VIDEO_DEMO_SCRIPT.md).
5. Ekspor hasil uji keamanan dan benchmark (JSON/CSV) dari antarmuka web sebagai lampiran laporan.
