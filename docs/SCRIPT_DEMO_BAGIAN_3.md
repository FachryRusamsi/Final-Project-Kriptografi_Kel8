# Script Video Demo — Bagian 3 (Tamper Lab, Benchmark, Pytest & Penutup)

- **Cakupan Kode**: `backend/crypto/security_sim.py`, `backend/crypto/benchmark.py`, folder `tests/`
- **Cakupan Demo**: Tab 02 (Simulasi Keamanan / Tamper Lab) + Tab 03 (Benchmark ECC vs RSA) + `python -m pytest -v` + Penutup
- **Estimasi Durasi**: ~1 menit 35 detik (~33% dari total video maksimal 5 menit)

---

## Persiapan Sebelum Rekam
1. Jalankan server lokal (`python run.py`) dan pastikan browser sudah terbuka di `http://127.0.0.1:8000`.
2. Siapkan satu jendela terminal di folder proyek dengan perintah `python -m pytest -v` siap tekan **Enter**.

---

## 1. Pembuka Bagian + Tab 02: Simulasi Keamanan / Tamper Lab (~35 detik)

> **[Aksi Layar]**
> Klik **Tab 02 · Simulasi Keamanan**, lalu langsung klik tombol **▶ Jalankan 7 Uji Keamanan**.

**Narasi:**
> "Oke, melanjutkan dari rekan saya sebelumnya, saya akan mendemokan pengujian keamanan, benchmark performa, serta *automated testing* yang dibangun pada modul `security_sim.py`, `benchmark.py`, dan folder `tests/`."
>
> "Di Tab 02 ini, kita menjalankan 7 skenario pengujian otomatis terhadap protokol CurveSeal—mulai dari kontrol positif yang valid, serangan 1-bit flip pada ciphertext, perusakan auth tag AES-GCM, manipulasi metadata AAD, pemalsuan signature, hingga pengujian kunci publik dan kunci privat yang salah. Seperti yang terlihat di ringkasan, seluruh 7 dari 7 skenario lulus 100%."

> **[Aksi Layar]**
> Scroll sedikit ke **Live Tamper Playground**, klik kartu **01 · Flip 1-Bit Ciphertext** (tunjuk kotak diff & status merah), lalu klik **06 · Kunci Privat Eve**, lalu klik **⬇ CSV**.

**Narasi:**
> "Kita juga bisa menyimulasikan manipulasi secara langsung. Misalnya saat saya membalik 1 bit saja di ciphertext—terlihat jelas diff-nya di sini—serangan langsung tertangkap ganda oleh lapisan Signature dan AES-GCM. Sedangkan saat Eve mencoba mendekripsi memakai kunci privatnya sendiri, signature memang valid, tetapi ECDH menghasilkan *shared secret* yang berbeda sehingga AES-GCM langsung menolak dengan *InvalidTag*. Hasil pengujian ini juga bisa langsung diekspor ke JSON maupun CSV."

---

## 2. Tab 03: Benchmark Performa ECC vs RSA (~35 detik)

> **[Aksi Layar]**
> Klik **Tab 03 · Benchmark ECC vs RSA**, pastikan opsi *Sertakan RSA-2048 & RSA-3072* aktif, lalu klik **⚡ Jalankan Benchmark**.

**Narasi:**
> "Selanjutnya di Tab 03, kita membandingkan performa nyata ECC P-256 dan Curve25519 melawan baseline RSA-2048 dan RSA-3072 dengan presisi nanodetik."

> **[Aksi Layar]**
> Setelah hasil muncul, arahkan kursor sebentar ke **4 kartu KPI di atas**, grafik batang, dan **tabel ukuran byte**, lalu klik **⬇ JSON**.

**Narasi:**
> "Pada tingkat keamanan yang setara—yaitu 128-bit antara ECC 256-bit dan RSA 3072-bit—terlihat di kartu KPI bahwa pembangkitan kunci ECC ribuan kali lebih cepat dibanding RSA-3072, proses signing puluhan kali lebih cepat, dan ukuran kunci publik Curve25519 hanya 44 byte dengan signature 64 byte, jauh lebih hemat dibanding RSA-3072 yang butuh 422 byte untuk kunci publik dan 384 byte untuk signature. Satu siklus hibrida penuh *Seal* dan *Open* juga tuntas di bawah setengah milidetik, dan seluruh datanya bisa diekspor ke JSON atau CSV."

---

## 3. Terminal `pytest` + Penutup (~25 detik)

> **[Aksi Layar]**
> Pindah ke terminal, tekan **Enter** untuk menjalankan `python -m pytest -v`, tunggu muncul `23 passed`.

**Narasi:**
> "Terakhir, untuk memastikan praktik keamanan dan fungsionalitas aplikasi terjaga secara otomatis, seluruh modul telah dilengkapi *automated unit test* dan *security test* menggunakan `pytest`. Bisa kita lihat seluruh 23 dari 23 *test case* lulus tanpa error."

> **[Aksi Layar]**
> Kembali sebentar ke browser (tunjukkan header CurveSeal atau buka sekilas `/docs` Swagger).

**Narasi:**
> "Seluruh kode sumber, dokumentasi API `/docs`, konfigurasi aman `.env.example`, dan `.gitignore` sudah kami rapikan dan tersedia di repository GitHub kelompok kami. Sekian demo dari kelompok kami, terima kasih atas perhatiannya."

---

## Tips Tempo Saat Rekaman
- Saat klik **⚡ Jalankan Benchmark**, ada jeda ~1–2 detik untuk pembangkitan kunci RSA-3072; gunakan kalimat pembuka Tab 03 untuk mengisi waktu tunggu tersebut.
- Fokuskan sorotan pada **4 kartu KPI** dan **tabel perbandingan ukuran byte** agar durasi tetap ringkas dan mudah diikuti.

