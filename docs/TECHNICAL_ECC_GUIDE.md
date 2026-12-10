# Panduan Teknis Alur Kerja Sistem & Mekanisme ECC (CurveSeal)

Dokumen ini disusun untuk memudahkan tim (**Muhammad Fachry Shalahuddin Rusamsi**, **Prabaswara Febrian Winandika**, dan **Gemilang Ananda Lingua**) menjelaskan mekanisme *Elliptic Curve Cryptography* (ECC) secara runtut saat presentasi video demo (maksimal 5 menit) maupun sesi tanya jawab.

---

## 1. Dasar Matematika Kurva Eliptik atas Medan Prima $\mathbb{F}_p$

Pada kurva standar **NIST P-256 (`secp256r1`)**, kurva didefinisikan dalam bentuk *Short Weierstrass* atas medan prima berhingga $\mathbb{F}_p$:

$$E(\mathbb{F}_p) = \{(x, y) \in \mathbb{F}_p \times \mathbb{F}_p \mid y^2 \equiv x^3 + ax + b \pmod p\} \cup \{\mathcal{O}\}$$

dengan syarat non-singular $4a^3 + 27b^2 \not\equiv 0 \pmod p$, dan $\mathcal{O}$ adalah *Point at Infinity* yang berfungsi sebagai elemen identitas grup aditif ($P + \mathcal{O} = P$).

### Operasi Grup pada Titik Kurva
1. **Penjumlahan Titik ($P + Q$, dengan $P \neq Q$):**
   $$\lambda = (y_2 - y_1)(x_2 - x_1)^{-1} \bmod p$$
   $$x_3 = (\lambda^2 - x_1 - x_2) \bmod p, \quad y_3 = (\lambda(x_1 - x_3) - y_1) \bmod p$$

2. **Penggandaan Titik ($2P$, ketika $P = Q$):**
   $$\lambda = (3x_1^2 + a)(2y_1)^{-1} \bmod p$$
   $$x_3 = (\lambda^2 - 2x_1) \bmod p, \quad y_3 = (\lambda(x_1 - x_3) - y_1) \bmod p$$

3. **Perkalian Skalar ($Q = d \cdot G$):**
   - $d \in [1, n-1]$ adalah **kunci privat** (skalar rahasia 256-bit).
   - $G = (G_x, G_y)$ adalah **titik generator** standar kurva.
   - $Q = d \cdot G = \underbrace{G + G + \dots + G}_{d \text{ kali}}$ adalah **kunci publik** (titik pada kurva).
   - Dihitung secara efisien dalam $O(\log d)$ langkah menggunakan algoritma **Double-and-Add** (terimplementasi secara edukatif pada `backend/crypto/ecc_math.py`).

---

## 2. Mengapa ECC Lebih Efisien & Kuat per Bit dibanding RSA?

Keamanan ECC bertumpu pada **Elliptic Curve Discrete Logarithm Problem (ECDLP)**:
> Diberikan kurva $E(\mathbb{F}_p)$, titik generator $G$, dan titik publik $Q = d \cdot G$, secara komputasi sangat mudah menghitung $Q$ dari $d$, tetapi tidak layak (*computationally infeasible*) menemukan $d$ dari $(G, Q)$.

Perbandingan dengan RSA:
- **RSA** bertumpu pada *Integer Factorization Problem* (IFP). Algoritma *General Number Field Sieve* (GNFS) mampu memecahkannya dalam waktu **sub-eksponensial**, sehingga untuk mencapai tingkat keamanan 128-bit dibutuhkan kunci **3072-bit**.
- **ECC** pada kurva standar (`secp256r1` / `Curve25519`) tidak memiliki serangan sub-eksponensial yang diketahui. Algoritma generik terbaik (*Pollard's Rho*) membutuhkan kompleksitas **eksponensial penuh** $O(\sqrt{n}) \approx 2^{128}$ operasi pada kunci **256-bit**.
- **Dampak praktis**: Kunci **12× lebih pendek**, pembangkitan kunci ribuan kali lebih cepat, tanda tangan 5–6× lebih kecil, serta hemat bandwidth dan memori (kritis untuk TLS 1.3, IoT, mobile, dan blockchain).

---

## 3. Cara Kerja Protokol Hibrida CurveSeal (Langkah demi Langkah)

ECC murni tidak digunakan langsung untuk mengenkripsi payload berukuran besar. CurveSeal menerapkan arsitektur **Hybrid Authenticated Signcryption / Encrypt-then-Sign** di `backend/crypto/engine.py`:

### A. Pemisahan Kunci (*Key Separation*)
Setiap peserta (Alice, Bob, Eve) memiliki **dua pasangan kunci terpisah**:
- **Kunci KEX** (`ECDH P-256` atau `X25519`) khusus untuk pertukaran kunci rahasia.
- **Kunci Signing** (`ECDSA-SHA256` atau `Ed25519`) khusus untuk tanda tangan digital.

Hal ini mencegah interaksi silang antar-protokol (*cross-protocol key reuse attack*).

### B. Proses Pengiriman (`seal_payload`)
1. **Ephemeral ECDH (Forward Secrecy)**:
   - Untuk setiap pesan/file, pengirim membangkitkan kunci sementara (*ephemeral*) baru $(d_e, Q_e)$.
   - Menghitung *shared secret*:
     $$S = \text{ECDH}(d_e, Q_{\text{Bob}}) = x\big(d_e \cdot (d_{\text{Bob}} \cdot G)\big)$$
   - Setelah kunci sesi terbentuk, $d_e$ langsung dibuang (tidak disimpan).
2. **Key Derivation dengan HKDF-SHA256 (RFC 5869)**:
   - Koordinat mentah ECDH tidak langsung dipakai sebagai kunci AES karena entropinya tidak seragam sempurna.
   - `HKDF-SHA256` mencampur $S$ dengan **salt acak 128-bit** (`os.urandom(16)`) dan parameter `info` yang mengikat `protocol_version | suite | sender_sig_fp | recipient_kex_fp` untuk menghasilkan kunci sesi 256-bit ($K_{\text{AES}}$).
3. **Enkripsi Terautentikasi AES-256-GCM**:
   - Menggunakan **nonce acak 96-bit** unik (`os.urandom(12)`) per pesan.
   - Membentuk **AAD (Associated Authenticated Data)** kanonik dari header (pengirim, penerima, nama file, MIME type, timestamp, dan $Q_e$).
   - Menghasilkan `ciphertext` + `auth_tag` 128-bit.
4. **Tanda Tangan Digital (Encrypt-then-Sign)**:
   - Seluruh komponen kanonik (`header + Q_e + salt + nonce + ciphertext + auth_tag`) disusun menjadi *transcript* lalu ditandatangani dengan kunci privat signing Alice (`ECDSA-SHA256` pada P-256 atau `Ed25519` pada Curve25519).

### C. Proses Penerimaan (`open_envelope`)
1. **Verifikasi Signature (Fail-Fast)**:
   - Penerima memverifikasi tanda tangan terhadap kunci publik signing Alice **sebelum** melakukan ECDH atau dekripsi.
   - Jika tanda tangan palsu, ciphertext berubah 1 bit, metadata berubah, atau kunci publik salah → **langsung ditolak** (mengurangi permukaan serangan *chosen-ciphertext*).
2. **Rekonstruksi Shared Secret**:
   - Penerima menghitung $S' = \text{ECDH}(d_{\text{Bob}}, Q_e) = x(d_{\text{Bob}} \cdot (d_e \cdot G))$.
   - Karena sifat komutatif perkalian skalar pada grup abelian kurva eliptik, $S' = S$.
3. **Derivasi HKDF & Dekripsi AES-256-GCM**:
   - Kunci $K'_{\text{AES}}$ diturunkan ulang, lalu tag 128-bit dan AAD diverifikasi sebelum plaintext dipulihkan.

---

## 4. Perbandingan P-256 vs Curve25519 di CurveSeal

| Aspek | NIST P-256 (`secp256r1`) | Curve25519 (`X25519 + Ed25519`) |
|---|---|---|
| Representasi Publik | Koordinat afine $(x, y)$ 65 byte (uncompressed) / 33 byte (compressed) | Raw byte 32 byte (sangat ringkas) |
| Nonce Tanda Tangan | ECDSA memakai nonce acak (OpenSSL CSPRNG) | Ed25519 **deterministik** (SHA-512 internal, kebal risiko *nonce reuse*) |
| Ukuran Signature | ~70–72 byte (ASN.1 DER) | Tetap 64 byte |
| Keunggulan Edukatif | Ideal untuk inspeksi koordinat $(x, y)$ secara eksplisit | Standar kriptografi modern (SSH, Signal, WireGuard, TLS 1.3) |

---

## 5. Antisipasi Pertanyaan Dosen (Q&A Cheat Sheet)

1. **Mengapa tidak langsung mengenkripsi pesan memakai ECC?**
   - Karena ECC adalah kriptografi asimetris berbasis aritmetika grup titik (lambat dan terbatas ukuran blok). Praktik standar (ECIES/HPKE/TLS 1.3) memakai **skema hibrida**: ECDH untuk menyepakati kunci sesi, HKDF untuk derivasi kunci, dan AES-256-GCM untuk enkripsi payload berkecepatan tinggi.
2. **Apa fungsi kunci ephemeral $Q_e$ pada ECDH?**
   - Memberikan **Forward Secrecy** dan memastikan pesan yang identik sekalipun selalu menghasilkan *shared secret*, kunci sesi, dan ciphertext yang berbeda.
3. **Kenapa memakai Encrypt-then-Sign dan bukan Sign-then-Encrypt saja?**
   - Dengan *Encrypt-then-Sign* (ditambah pengikatan *recipient fingerprint* di transcript dan AAD), penerima dapat menolak paket yang dimodifikasi atau dipalsukan sebelum menyentuh dekripsi, sekaligus mencegah *surreptitious forwarding attack*.
4. **Mengapa modul `ecc_math.py` tidak dipakai untuk enkripsi produksi?**
   - Implementasi Python murni rentan terhadap *timing side-channel attack* dan tidak teraudit. Karena itu `ecc_math.py` dibatasi khusus untuk visualisasi edukatif, sedangkan seluruh kriptografi produksi menggunakan library `cryptography` berbasis OpenSSL *constant-time*.
