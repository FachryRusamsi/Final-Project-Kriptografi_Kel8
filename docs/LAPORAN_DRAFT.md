# Draf Laporan Final Project Kriptografi

**Judul Proyek:**
**CurveSeal: Implementasi dan Analisis Sistem Pertukaran Pesan & Dokumen Terenkripsi serta Tanda Tangan Digital Berbasis Elliptic Curve Cryptography (ECC)**

**Disusun Oleh:**
- Muhammad Fachry Shalahuddin Rusamsi — NRP `5027241031`
- Prabaswara Febrian Winandika — NRP `5027241069`
- Gemilang Ananda Lingua — NRP `5027241076`

**Mata Kuliah:** Kriptografi (Semester 5)

---

## BAB 1 · PENDAHULUAN

### 1.1 Latar Belakang
Pertukaran pesan dan dokumen digital melalui jaringan publik menghadapi ancaman intersepsi (*eavesdropping*), modifikasi isi saat transit (*man-in-the-middle / tampering*), serta pemalsuan identitas pengirim (*impersonation*). Untuk menjamin kerahasiaan (*confidentiality*), integritas (*integrity*), autentikasi (*authentication*), dan nir-sangkal (*non-repudiation*), sistem komunikasi modern mengandalkan kriptografi kunci publik (*asymmetric cryptography*) yang dipadukan dengan enkripsi simetris terautentikasi.

Selama puluhan tahun, algoritma RSA menjadi standar kriptografi kunci publik. Namun, peningkatan daya komputasi dan algoritma faktorisasi sub-eksponensial (*General Number Field Sieve*) memaksa panjang kunci RSA terus membesar (minimal 2048–3072 bit untuk keamanan modern), sehingga berdampak pada tingginya latensi pembangkitan kunci serta ukuran sertifikat dan tanda tangan.

*Elliptic Curve Cryptography* (ECC) menawarkan alternatif yang jauh lebih efisien. Berbasis kesulitan *Elliptic Curve Discrete Logarithm Problem* (ECDLP), kunci ECC 256-bit memberikan tingkat keamanan setara 128-bit yang sama dengan RSA 3072-bit. Oleh karena itu, proyek ini merancang dan mengimplementasikan **CurveSeal**, sebuah workbench kriptografi hibrida berbasis ECC yang menggabungkan pertukaran kunci **ECDH/X25519**, derivasi kunci **HKDF-SHA256**, enkripsi terautentikasi **AES-256-GCM**, dan tanda tangan digital **ECDSA/Ed25519**, lengkap dengan fitur simulasi keamanan, pengukuran performa, dan visualisasi matematis kurva eliptik.

### 1.2 Rumusan Masalah
1. Bagaimana merancang protokol pengiriman pesan dan file terenkripsi serta bertanda tangan digital berbasis ECC yang memenuhi aspek keamanan CIA, autentikasi, dan *forward secrecy*?
2. Bagaimana memverifikasi ketahanan skema terhadap skenario serangan seperti manipulasi ciphertext, pemalsuan tanda tangan, modifikasi metadata (AAD), dan penggunaan kunci yang salah?
3. Bagaimana perbandingan performa komputasi serta ukuran kunci/tanda tangan antara ECC (`P-256` & `Curve25519`) dengan baseline RSA (`RSA-2048` & `RSA-3072`)?

### 1.3 Tujuan & Ruang Lingkup
- Membangun aplikasi web full-stack (Backend Python FastAPI + Frontend Workbench interaktif) yang mengimplementasikan skema hibrida ECC secara modular dan terdokumentasi.
- Menyediakan modul simulasi deteksi manipulasi (*tamper detection*) dan benchmark performa yang dapat diekspor ke format JSON/CSV.
- Menyediakan sarana edukasi interaktif untuk memvisualisasikan operasi titik kurva eliptik atas medan prima $\mathbb{F}_p$.

---

## BAB 2 · SKEMA ECC YANG DIGUNAKAN

### 2.1 Fondasi Matematika ECC
Kurva eliptik dalam bentuk *Short Weierstrass* atas medan prima $\mathbb{F}_p$ ($p > 3$) dinyatakan sebagai:
$$y^2 \equiv x^3 + ax + b \pmod p, \quad 4a^3 + 27b^2 \not\equiv 0 \pmod p$$
Himpunan titik pada kurva bersama *Point at Infinity* ($\mathcal{O}$) membentuk grup abelian terhadap operasi penjumlahan titik ($P + Q$) dan penggandaan titik ($2P$). Kunci publik diperoleh melalui perkalian skalar $Q = d \cdot G$ menggunakan algoritma *Double-and-Add*.

### 2.2 Pilihan Kurva Standar
CurveSeal mendukung dua suite kurva standar berkeamanan 128-bit:
1. **NIST P-256 (`secp256r1`)**: Menggunakan ECDH untuk pertukaran kunci dan ECDSA-SHA256 untuk tanda tangan digital. Dipilih karena kompatibilitas luas (FIPS 186-5, TLS 1.3) serta memungkinkan inspeksi langsung koordinat afine $(x, y)$.
2. **Curve25519 (`X25519 + Ed25519`)**: Menggunakan kurva Montgomery X25519 (RFC 7748) dan kurva Twisted Edwards Ed25519 (RFC 8032). Dipilih karena kecepatan tinggi, tanda tangan deterministik (menghindari risiko *nonce reuse*), dan desain yang tahan *timing side-channel*.

### 2.3 Kesetaraan Keamanan ECC vs RSA (NIST SP 800-57)

| Tingkat Keamanan | Kunci ECC | Kunci RSA | Rasio Ukuran Kunci | Rekomendasi |
|---:|---:|---:|---:|---|
| 80 bit | 160 bit | 1024 bit | 1 : 6.4 | Usang |
| 112 bit | 224 bit | 2048 bit | 1 : 9.1 | Transisi |
| **128 bit** | **256 bit** | **3072 bit** | **1 : 12.0** | **Standar Proyek (P-256 / Curve25519)** |
| 192 bit | 384 bit | 7680 bit | 1 : 20.0 | Keamanan Tinggi |
| 256 bit | 521 bit | 15360 bit | 1 : 29.5 | Keamanan Maksimal |

### 2.4 Skema Hibrida CurveSeal (`CurveSeal-v1`)
Skema menggabungkan:
1. **Ephemeral-Static ECDH**: Pengirim membuat kunci ephemeral baru $(d_e, Q_e)$ untuk setiap amplop dan menghitung $S = \text{ECDH}(d_e, Q_{\text{penerima}})$.
2. **HKDF-SHA256 (RFC 5869)**: Menurunkan kunci simetris 256-bit $K_{\text{AES}}$ dari $S$, *salt* acak 128-bit, dan *context info* (versi protokol, suite, fingerprint pengirim & penerima).
3. **AES-256-GCM**: Mengenkripsi payload (teks atau file biner) memakai nonce acak 96-bit dan **AAD** yang mengikat metadata header serta $Q_e$.
4. **Encrypt-then-Sign (ECDSA-SHA256 / Ed25519)**: Pengirim menandatangani *canonical JSON transcript* yang mencakup header, $Q_e$, salt, nonce, ciphertext, dan authentication tag.

---

## BAB 3 · DESAIN SISTEM

### 3.1 Arsitektur Aplikasi
Sistem dibangun dengan pola *layered architecture*:
- **Layer Presentasi (`frontend/`)**: Antarmuka web responsif berbasis HTML5, CSS3, dan modular ES6 JavaScript dengan 4 tab terstruktur (Protokol End-to-End, Tamper Lab, Benchmark ECC vs RSA, Visualisasi Kurva Eliptik Canvas).
- **Layer API (`backend/main.py`, `backend/api/routes.py`, `backend/schemas.py`)**: REST API berbasis **FastAPI** dengan validasi ketat Pydantic v2, dokumentasi otomatis OpenAPI (`/docs`), dan middleware header keamanan HTTP.
- **Layer Kriptografi (`backend/crypto/`)**: Modul terpisah untuk `suites.py`, `key_store.py`, `engine.py`, `security_sim.py`, `benchmark.py`, dan `ecc_math.py`.

### 3.2 Struktur Envelope JSON
Setiap pesan/dokumen yang dikirim dikemas dalam struktur JSON kanonik dengan 3 blok utama:
- `header`: protokol, curve suite, identitas & SHA-256 *fingerprint* pengirim/penerima, tipe payload, nama file, MIME type, ukuran, dan timestamp UTC.
- `crypto`: `ephemeral_public_key_b64`, `hkdf_salt_b64`, `aes_nonce_b64`, `ciphertext_b64`, dan `auth_tag_b64`.
- `signature`: algoritma, `signer_id`, `signer_fingerprint`, dan `value_b64`.

### 3.3 Penerapan Praktik Keamanan Aplikasi (*Secure Coding*)
- Tidak ada *private key* atau secret yang di-hardcode; pasangan kunci dibangkitkan secara dinamis di memori (*ephemeral key store*) menggunakan CSPRNG OS.
- Pemisahan kunci (*Key Separation*) antara kunci pertukaran kunci (KEX) dan kunci penandatanganan (Signing).
- Penyembunyian (*masking*) skalar privat secara default pada API/UI, dikontrol melalui environment variable `.env`.
- Pembatasan ukuran file/payload (maks. 5 MB) dan batas iterasi benchmark untuk mencegah *resource exhaustion*.

---

## BAB 4 · ANALISIS KEAMANAN

### 4.1 Pemenuhan Properti Keamanan
1. **Confidentiality (Kerahasiaan)**: Payload dienkripsi menggunakan AES-256-GCM dengan kunci sesi 256-bit yang hanya dapat diturunkan oleh pihak pemilik kunci privat penerima ($d_{\text{Bob}}$) melalui ECDH.
2. **Integrity (Integritas Berlapis / Defense-in-Depth)**: Modifikasi 1 bit pada ciphertext, tag, maupun metadata AAD terdeteksi oleh dua mekanisme independen: verifikasi tanda tangan digital (`ECDSA/Ed25519`) **dan** tag autentikasi 128-bit `AES-256-GCM`.
3. **Authentication & Non-Repudiation**: Tanda tangan digital mengikat seluruh transcript dengan kunci privat signing pengirim; pihak ketiga (Eve) tidak dapat memalsukan pesan atas nama Alice.
4. **Forward Secrecy & Semantic Security**: Penggunaan kunci ephemeral baru $(d_e, Q_e)$, salt acak 128-bit, dan nonce acak 96-bit pada setiap transaksi menjamin pesan identik selalu menghasilkan ciphertext berbeda, serta kunci sesi lama tetap aman meskipun kunci jangka panjang pengirim bocor di masa depan.

### 4.2 Analisis Mitigasi Ancaman

| Vektor Serangan | Mekanisme Pertahanan CurveSeal | Lapisan Deteksi |
|---|---|---|
| Penyadapan Jaringan (Eavesdropping) | AES-256-GCM + Ephemeral ECDH | Enkripsi (Ciphertext acak) |
| Modifikasi Ciphertext (Bit-Flip) | Encrypt-then-Sign + AES-GCM Tag | `SIGNATURE` + `AES_GCM_TAG` |
| Manipulasi Metadata / Nama File | Binding AAD pada GCM & Signed Transcript | `SIGNATURE` + `AES_GCM_TAG` |
| Pemalsuan Signature / Impersonation | Verifikasi ECDSA-SHA256 / Ed25519 (Fail-Fast) | `SIGNATURE` |
| Unknown Key-Share / Forwarding | Pengikatan `recipient_kex_fingerprint` di HKDF & Transcript | `SIGNATURE` + `HKDF/GCM` |
| Dekripsi oleh Penerima Tidak Sah | Shared secret ECDH berbeda → kunci HKDF salah | `AES_GCM_TAG` (`InvalidTag`) |

---

## BAB 5 · HASIL PENGUJIAN

### 5.1 Pengujian Otomatis (`pytest`)
Pengujian otomatis meliputi 3 berkas (`test_ecc_crypto.py`, `test_security.py`, `test_api.py`) dengan total **23 kasus uji**. Seluruh **23/23 test case lulus (100% PASSED)** dalam ~1,5 detik, memverifikasi:
- Enkripsi & dekripsi teks dan file biner pada P-256 dan Curve25519.
- Kesesuaian hukum grup dan komutatifitas matematika $E(\mathbb{F}_{97})$.
- Keunikan kunci ephemeral, salt, nonce, dan ciphertext pada pengiriman berulang.
- Validitas seluruh endpoint REST API serta ekspor JSON/CSV.

### 5.2 Hasil Simulasi Keamanan (Tamper Detection Lab)

| Kode | Skenario Uji | Ekspektasi | Signature | AES-GCM | Lapisan Deteksi | Status |
|---|---|---|---|---|---|---|
| `SEC-01` | Kontrol Positif (Envelope Valid) | Valid | VALID | VALID | NONE (VALID) | **PASS** |
| `SEC-02` | Tamper Ciphertext (1-Bit Flip) | Ditolak | REJECTED | INVALID TAG | SIGNATURE + AES_GCM_TAG | **PASS** |
| `SEC-03` | Tamper AES-GCM Auth Tag | Ditolak | REJECTED | INVALID TAG | SIGNATURE + AES_GCM_TAG | **PASS** |
| `SEC-04` | Manipulasi Metadata / AAD Header | Ditolak | REJECTED | INVALID TAG | SIGNATURE + AES_GCM_TAG | **PASS** |
| `SEC-05` | Signature Palsu / Korup | Ditolak | REJECTED | VALID* | SIGNATURE | **PASS** |
| `SEC-06` | Kunci Publik Pengirim Salah (Eve) | Ditolak | REJECTED | INVALID TAG* | SIGNATURE + AES_GCM_TAG | **PASS** |
| `SEC-07` | Kunci Privat Penerima Salah (Eve) | Ditolak | VALID | INVALID TAG | AES_GCM_TAG | **PASS** |

*\*Catatan: Pada mode produksi (fail-fast), proses langsung berhenti pada lapisan Signature jika tanda tangan tidak valid. Pada Tamper Lab, pengecekan lapisan GCM ikut dijalankan untuk membuktikan pertahanan berlapis.*

### 5.3 Hasil Benchmark Performa & Ukuran Artefak
Pengukuran dijalankan secara lokal (Python 3.13.5, `cryptography 49.0.0`, payload 1.024 byte, 30 iterasi ECC):

| Algoritma | Operasi | Mean (ms) | Median (ms) | P95 (ms) | Throughput (ops/s) |
|---|---|---:|---:|---:|---:|
| **P-256** | Key Generation | 0,0239 | 0,0239 | 0,0246 | 41.806,0 |
| **P-256** | ECDH Shared Secret | 0,0919 | 0,0851 | 0,1161 | 10.886,1 |
| **P-256** | ECDSA-SHA256 Sign | 0,0383 | 0,0385 | 0,0391 | 26.100,6 |
| **P-256** | ECDSA-SHA256 Verify | 0,1069 | 0,1061 | 0,1143 | 9.350,7 |
| **P-256** | Hybrid Seal (End-to-End) | 0,3293 | 0,3157 | 0,4840 | 3.036,6 |
| **P-256** | Hybrid Open (End-to-End) | 0,3053 | 0,2959 | 0,3938 | 3.275,7 |
| **Curve25519** | KeyGen (X25519 + Ed25519) | 0,0918 | 0,0911 | 0,0980 | 10.894,8 |
| **Curve25519** | X25519 Shared Secret | 0,0661 | 0,0465 | 0,1046 | 15.124,0 |
| **Curve25519** | Ed25519 Sign | 0,0511 | 0,0510 | 0,0519 | 19.561,8 |
| **Curve25519** | Ed25519 Verify | 0,1391 | 0,1387 | 0,1439 | 7.189,4 |
| **Curve25519** | Hybrid Seal (End-to-End) | 0,3265 | 0,2821 | 0,5498 | 3.062,5 |
| **Curve25519** | Hybrid Open (End-to-End) | 0,2827 | 0,2692 | 0,3416 | 3.537,8 |
| **RSA-2048** | Key Generation | 63,3011 | 69,0002 | 87,6891 | 15,8 |
| **RSA-2048** | PSS-SHA256 Sign | 0,9800 | 0,9617 | 1,0996 | 1.020,4 |
| **RSA-3072** | Key Generation | 120,9624 | 107,7404 | 216,6153 | 8,3 |
| **RSA-3072** | PSS-SHA256 Sign | 2,5232 | 2,4392 | 2,9798 | 396,3 |

#### Perbandingan Ukuran Kunci Publik & Tanda Tangan

| Algoritma | Security Level | Public Key (DER) | Signature Size |
|---|---:|---:|---:|
| **ECC P-256 (`secp256r1`)** | 128-bit | 91 byte | ~71 byte |
| **Curve25519 (X25519 + Ed25519)** | 128-bit | 44 byte | 64 byte |
| **RSA-2048 (PSS-SHA256)** | 112-bit | 294 byte | 256 byte |
| **RSA-3072 (PSS-SHA256)** | 128-bit | 422 byte | 384 byte |

### 5.4 Pembahasan Hasil
1. **Keunggulan Pembangkitan Kunci & Signing ECC**: Pada level keamanan setara 128-bit, *KeyGen* P-256 (~0,024 ms) tercatat **~5.060× lebih cepat** daripada RSA-3072 (~120,96 ms), menjadikan *Ephemeral ECDH* sangat layak dijalankan per pesan demi *Forward Secrecy*. Operasi *signing* ECDSA/Ed25519 juga **49–66× lebih cepat** dibanding RSA-3072.
2. **Trade-off Verifikasi**: Verifikasi RSA-3072 (~0,071 ms) sedikit lebih cepat daripada verifikasi ECDSA (~0,107 ms) karena eksponen publik kecil ($e = 65537$), namun secara keseluruhan siklus hibrida penuh ECC (*Seal* & *Open*) tuntas hanya dalam **~0,3 ms** (>3.000 amplop/detik).
3. **Efisiensi Bandwidth**: Kunci publik Curve25519 (44 byte DER) hampir **10× lebih kecil** dan tanda tangannya (64 byte) **6× lebih ringkas** dibandingkan RSA-3072 (422 byte & 384 byte).

---

## BAB 6 · KESIMPULAN & DAFTAR PUSTAKA

### 6.1 Kesimpulan
Sistem **CurveSeal** berhasil mengimplementasikan skema kriptografi hibrida berbasis ECC (`P-256` dan `Curve25519`) secara fungsional, aman, dan terukur. Seluruh 7 skenario simulasi serangan terdeteksi 100%, seluruh 23 pengujian otomatis lulus, dan pengukuran empiris mengonfirmasi keunggulan signifikan ECC atas RSA dalam kecepatan *key generation*, *signing*, serta efisiensi ukuran kunci dan tanda tangan pada tingkat keamanan setara 128-bit.

### 6.2 Daftar Pustaka
1. NIST FIPS 186-5 (2023). *Digital Signature Standard (DSS)*. National Institute of Standards and Technology.
2. NIST SP 800-57 Part 1 Rev. 5 (2020). *Recommendation for Key Management*.
3. NIST SP 800-38D (2007). *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM)*.
4. Krawczyk, H., & Eronen, P. (2010). *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, RFC 5869.
5. Langley, A., Hamburg, M., & Turner, S. (2016). *Elliptic Curves for Security (X25519)*, RFC 7748.
6. Josefsson, S., & Liusvaara, I. (2017). *Edwards-Curve Digital Signature Algorithm (EdDSA / Ed25519)*, RFC 8032.
