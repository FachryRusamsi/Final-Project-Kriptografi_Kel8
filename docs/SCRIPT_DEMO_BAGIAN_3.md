# Script Video Demo — Bagian 3 (Tamper Lab, Benchmark, Pytest & Validasi Kode)

- **Cakupan Kode**: `backend/crypto/security_sim.py`, `backend/crypto/benchmark.py`, folder `tests/`
- **Cakupan Demo**: Tab 02 (Simulasi Keamanan / Tamper Lab) + Tab 03 (Benchmark ECC vs RSA) + Validasi Kode (`Ctrl+F`) + `python -m pytest -v` + Penutup
- **Estimasi Durasi**: ~1 menit 40 detik (~33% dari total video maksimal 5 menit)

---

## Persiapan Sebelum Rekam
1. Jalankan server lokal (`python run.py`) dan buka browser di `http://127.0.0.1:8000`.
2. Buka 3 tab file di VS Code / Editor siap tunjuk:
   - `backend/crypto/security_sim.py`
   - `backend/crypto/benchmark.py`
   - `tests/test_security.py`
3. Siapkan terminal di folder proyek dengan perintah `python -m pytest -v` siap tekan **Enter**.

---

## Cheat Sheet Cepat `Ctrl+F` (Validasi Kode)

| Bagian Demo | File yang Dibuka | Kata Kunci `Ctrl+F` | Baris | Yang Ditunjukkan ke Kamera |
|---|---|---|---:|---|
| Tamper Bit-Flip | `security_sim.py` | `_flip_b64_bit` | 29 | Fungsi XOR 1-bit (`raw[idx] ^= bit_mask`) |
| 7 Skenario Uji | `security_sim.py` | `SEC-02` | 139 | Skenario 1-bit flip ciphertext (hingga `SEC-07` di baris 204) |
| Deteksi 2 Lapisan | `security_sim.py` | `detected_layers` | 87 | Pencatatan lapisan `SIGNATURE` & `AES_GCM_TAG` |
| Ekspor CSV Keamanan | `security_sim.py` | `security_report_to_csv` | 225 | Konversi laporan keamanan ke CSV |
| Presisi Nanodetik | `benchmark.py` | `perf_counter_ns` | 37 | Pengukuran `_measure_op` (warmup, mean, median, p95) |
| Baseline RSA | `benchmark.py` | `RSA Baseline` | 248 | Loop perbandingan `RSA-2048` & `RSA-3072` + ukuran DER/sig |
| Ekspor CSV Benchmark | `benchmark.py` | `benchmark_report_to_csv` | 337 | Konversi laporan benchmark ke CSV |
| Security Test (Fail-Fast) | `test_security.py` | `test_ciphertext_tamper` | 42 | Bukti fail-fast `SIGNATURE` & defense-in-depth `AES-GCM` |
| Uji Kunci Salah | `test_security.py` | `test_wrong_keys_rejected` | 84 | Kunci publik Eve (`SIGNATURE`) vs privat Eve (`AES_GCM_TAG`) |
| Forward Secrecy Test | `test_security.py` | `test_ephemeral_key` | 119 | Bukti ephemeral key, salt, nonce selalu unik tiap pesan |

---

## 1. Pembuka + Tab 02 (Tamper Lab) & Validasi `security_sim.py` (~40 detik)

> **[Aksi Layar — Browser]**
> Klik **Tab 02 · Simulasi Keamanan**, lalu klik **▶ Jalankan 7 Uji Keamanan**.

**Narasi:**
> "Oke, melanjutkan dari rekan saya sebelumnya, saya akan mendemokan pengujian keamanan, benchmark performa, validasi kode, serta *automated testing* pada modul `security_sim.py`, `benchmark.py`, dan folder `tests/`."
>
> "Di Tab 02 ini, kita menjalankan 7 skenario pengujian otomatis—mulai dari kontrol valid, 1-bit flip ciphertext, perusakan auth tag AES-GCM, manipulasi metadata AAD, pemalsuan signature, hingga kunci publik dan kunci privat yang salah. Seluruh 7 dari 7 skenario lulus 100%."

> **[Aksi Layar — Browser]**
> Scroll ke **Live Tamper Playground** → klik **01 · Flip 1-Bit Ciphertext** (tunjuk diff) → klik **06 · Kunci Privat Eve** → klik **⬇ CSV**.

**Narasi:**
> "Di *Live Tamper Playground*, saat 1 bit ciphertext dibalik, serangan langsung tertangkap ganda oleh Signature dan AES-GCM. Sedangkan saat Eve mendekripsi memakai kunci privatnya, ECDH menghasilkan *shared secret* yang berbeda sehingga AES-GCM langsung menolak dengan *InvalidTag*. Hasil ini juga bisa diekspor langsung ke JSON atau CSV."

> **[Aksi Layar — Validasi Kode di VS Code]**
> Buka `backend/crypto/security_sim.py` → tekan `Ctrl+F` cari **`_flip_b64_bit`** (tunjuk sebentar baris 29–37), lalu `Ctrl+F` cari **`SEC-02`** (tunjuk baris 134–146 & 203–211).

**Narasi Validasi Kode:**
> "Kalau kita lihat implementasinya di `security_sim.py`, fungsi `_flip_b64_bit` benar-benar membalik bit langsung dengan operasi XOR pada byte hasil decode, lalu `run_security_test_suite` memvalidasi skenario `SEC-01` sampai `SEC-07` dan mencatat lapisan mana yang mendeteksi serangan."

---

## 2. Tab 03 (Benchmark ECC vs RSA) & Validasi `benchmark.py` (~35 detik)

> **[Aksi Layar — Browser]**
> Klik **Tab 03 · Benchmark ECC vs RSA**, pastikan opsi *Sertakan RSA-2048 & RSA-3072* aktif, lalu klik **⚡ Jalankan Benchmark**.

**Narasi:**
> "Selanjutnya di Tab 03, kita membandingkan performa nyata ECC P-256 dan Curve25519 melawan baseline RSA-2048 dan RSA-3072."

> **[Aksi Layar — Browser]**
> Setelah hasil muncul, sorot **4 kartu KPI di atas**, grafik batang, dan **tabel ukuran byte**, lalu klik **⬇ JSON**.

**Narasi:**
> "Pada tingkat keamanan setara 128-bit, pembangkitan kunci ECC ribuan kali lebih cepat dari RSA-3072, signing puluhan kali lebih cepat, dan ukuran kunci publik Curve25519 hanya 44 byte dengan signature 64 byte—jauh lebih ringkas dibanding RSA-3072 yaitu 422 byte dan 384 byte. Siklus hibrida penuh *Seal* dan *Open* tuntas di bawah setengah milidetik."

> **[Aksi Layar — Validasi Kode di VS Code]**
> Buka `backend/crypto/benchmark.py` → tekan `Ctrl+F` cari **`perf_counter_ns`** (tunjuk fungsi `_measure_op` baris 26–56), lalu `Ctrl+F` cari **`RSA Baseline`** (tunjuk baris 248–274).

**Narasi Validasi Kode:**
> "Di `benchmark.py`, pengukuran dilakukan murni dengan `time.perf_counter_ns()` lengkap dengan *warmup* untuk menghitung mean, median, p95, dan throughput, lalu dibandingkan langsung terhadap `RSA-2048` dan `RSA-3072` beserta ukuran byte DER dan signature-nya."

---

## 3. Validasi `tests/` + Terminal `pytest` + Penutup (~25 detik)

> **[Aksi Layar — Validasi Kode & Terminal]**
> Buka sekilas `tests/test_security.py` → tekan `Ctrl+F` cari **`test_ephemeral_key`** (tunjuk baris 119–135), lalu pindah ke terminal dan tekan **Enter** untuk menjalankan `python -m pytest -v`.

**Narasi:**
> "Terakhir, seluruh perilaku keamanan ini kami kunci dengan pengujian otomatis di folder `tests/`—termasuk validasi *fail-fast* signature, penolakan kunci salah, dan `test_ephemeral_key_salt_and_nonce_uniqueness` untuk memastikan kunci ephemeral, salt, dan nonce selalu unik di tiap pengiriman. Saat dijalankan lewat `pytest`, seluruh 23 dari 23 *test case* lulus 100%."

> **[Aksi Layar — Penutup]**
> Kembali sebentar ke browser (tunjukkan tampilan CurveSeal atau `/docs` Swagger).

**Narasi:**
> "Seluruh kode sumber, dokumentasi API `/docs`, konfigurasi aman `.env.example`, dan `.gitignore` sudah rapi dan tersedia di repository GitHub kelompok kami. Sekian demo dari kelompok kami, terima kasih atas perhatiannya."

---

## Tips Tempo Saat Rekaman
- Pakai `Ctrl+F` yang sudah ada di **tabel Cheat Sheet** di atas, sorot kodenya cukup **3–4 detik per file** biar durasi tetap pas ~1 menit 40 detik.
- Saat klik **⚡ Jalankan Benchmark**, pakai kalimat pembuka Tab 03 untuk mengisi jeda loading ~1–2 detik saat RSA-3072 membangkitkan kunci.
