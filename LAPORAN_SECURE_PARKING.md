# LAPORAN TUGAS PERSONAL: SECURE CONTAINERIZED APPLICATION
## Studi Kasus Proyek Kelompok: Sistem Layanan Parkir — Bagian Catatan Kendaraan Masuk (`POST /parkings`)

**Alur Pengembangan:** `Build → Containerize → Test → Secure → Document`

---

## BAB 1 — Pendahuluan

### 1.1 Latar Belakang
Pada pengembangan layanan parkir berbasis web dan REST API (*Layanan Parkir Berbasis REST API dengan Perhitungan Tarif per Jam*), salah satu endpoint paling kritikal adalah **pencatatan kendaraan masuk (`POST /parkings`)** karena endpoint ini menulis transaksi baru secara langsung ke dalam basis data. Jika aplikasi langsung dijalankan tanpa kontainerisasi dan tanpa kontrol keamanan, terdapat dua masalah besar:
1. Perbedaan lingkungan (*environment*) antar komputer pengembang yang menyulitkan deployment.
2. Risiko keamanan serius seperti akses `POST /parkings` tanpa autentikasi, tidak adanya pemisahan hak akses antara petugas dan pemantau, penulisan password secara langsung (*hard-code*) di kode sumber, serta container yang berjalan sebagai `root`.

### 1.2 Tujuan
1. Membangun aplikasi web & REST API pencatatan kendaraan masuk (`POST /parkings`) berbasis Python + Flask + SQLite.
2. Mengemas aplikasi menjadi Docker Image minimal dengan Dockerfile dan menjalankannya sebagai container dengan volume data persisten.
3. Melakukan *Security Assessment* untuk mengidentifikasi minimal 5 potensi risiko keamanan.
4. Menerapkan *Security Hardening* (Authentication, RBAC, Least Privilege, Secret Management, dan Container Security).
5. Membuktikan peningkatan keamanan melalui 5 pengujian otomatis dan menyusun *Security Audit Matrix* serta analisis *Zero Trust*.

### 1.3 Deskripsi Aplikasi
Aplikasi **Secure Parking Check-In (`secure_parking_app`)** mengelola pencatatan kendaraan masuk (`plat_nomor`, `jenis_kendaraan`, `jam_masuk`, `tarif_per_jam`), pemantauan status parkir (`MASUK` / `SELESAI`), perhitungan biaya parkir (*checkout*), serta pencatatan seluruh aktivitas keamanan ke dalam tabel `audit_logs`.

---

## BAB 2 — Perancangan Aplikasi

### 2.1 Arsitektur Aplikasi
```text
Browser / Postman
       │  HTTP (Port 5003 -> Container Port 5000)
       ▼
Flask Web & REST API (app.py)
  ├── Authentication (/login, /api/login, HTTP Basic Auth)
  ├── Authorization / RBAC (@role_required("ADMIN"))
  ├── Validasi Input POST /parkings (validate_parking_payload)
  └── Security Headers & CSRF Protection
       │
       ▼
SQLite Database (/app/data/parking.db - Persistent Volume)
  ├── Tabel users (username, password_hash, role)
  ├── Tabel parkings (catatan kendaraan masuk & billing)
  └── Tabel audit_logs (rekaman login, POST /parkings, & 403 DENIED)
```

### 2.2 Fitur Utama
1. **Catat Kendaraan Masuk (`POST /parkings`)**: Tersedia lewat form dashboard maupun REST API JSON khusus role `ADMIN`.
2. **Lihat & Filter Data (`GET /dashboard`, `GET /parkings`)**: Pencarian berdasarkan plat nomor/petugas serta filter jenis kendaraan dan status.
3. **Checkout & Edit/Hapus (`POST /parkings/<id>/calculate`, `PUT`, `DELETE`)**: Menghitung tarif (`lama_parkir × tarif_per_jam`) dan memperbarui/menghapus catatan.
4. **Panel Admin & Audit Log (`/admin`)**: Menambah akun pengguna baru dan memantau seluruh aktivitas keamanan.

---

## BAB 3 — Containerization

### 3.1 Dockerfile
Aplikasi dikemas menggunakan base image `python:3.12-slim`, mengatur `WORKDIR /app`, menyalin `requirements.txt`, menginstal dependensi dengan `--no-cache-dir`, membuat non-root user `appuser` (UID `10001`), menyalin kode beserta folder `templates/` dan `static/`, membuka port `5000`, dan mendefinisikan `HEALTHCHECK` ke `/health`.

### 3.2 Proses Build dan Menjalankan Container
Alur implementasi:
`Source Code → Dockerfile → Docker Image → Docker Container → Web Application`

Perintah build & run:
```powershell
docker build -t secure-parking:1.0 .
docker run -d --name secure-parking-app -p 5003:5000 --env-file .env -v "${PWD}/data:/app/data" secure-parking:1.0
```
Atau menggunakan `docker compose up -d --build`. Data SQLite disimpan pada host melalui bind mount `./data:/app/data` agar tidak hilang ketika container di-restart atau dibuat ulang.

### 3.3 Pengujian Container
- `docker images secure-parking`: memastikan image `secure-parking:1.0` terbentuk.
- `docker ps`: memastikan container `secure-parking-app` berstatus `Up` dan `healthy`.
- `docker exec secure-parking-app id`: memastikan proses container berjalan sebagai `uid=10001(appuser)` (bukan `root`).
- Akses `http://127.0.0.1:5003/health` mengembalikan `{"status": "ok", "service": "secure-parking-checkin", "container_ready": true}`.

---

## BAB 4 — Security Assessment

Setelah aplikasi berjalan di dalam container, dilakukan identifikasi terhadap 5 potensi risiko keamanan:

| No. | Asset | Threat | Vulnerability | Risk | Security Control | Status |
| :---: | :--- | :--- | :--- | :---: | :--- | :---: |
| **1** | User Account | Credential theft | Password lemah / plaintext | High | Password hashing (Werkzeug) & policy min. 8 karakter | Fixed |
| **2** | Database (`parking.db`) | Unauthorized access & SQLi | Tidak ada authorization & query raw | High | RBAC (`ADMIN` vs `USER`), Least Privilege, & parameterized query | Fixed |
| **3** | Source Code (`app.py`) | Secret leakage | Password & secret key hard-code | High | Environment variable (`.env`) + `.dockerignore` | Fixed |
| **4** | Docker Container | Privilege escalation | Container berjalan sebagai `root` | Medium | Non-root user (`appuser` UID 10001) & `python:3.12-slim` | Fixed |
| **5** | API (`POST /parkings`) | Unauthorized operation & CSRF | Endpoint mutasi terbuka tanpa proteksi | High | `@login_required`, `@role_required("ADMIN")`, CSRF token, & regex/whitelist validation | Fixed |

---

## BAB 5 — Security Hardening

### 5.1 Authentication
- Halaman `/login` dan endpoint `/api/login` memverifikasi username dan password hash (`check_password_hash`), serta mendukung HTTP Basic Auth untuk klien API seperti Postman.
- Sesi dilindungi flag cookie `HttpOnly` dan `SameSite=Lax`.

### 5.2 Authorization / RBAC
- **`ADMIN`**: Hak penuh `Create` (`POST /parkings`), `Read`, `Update`, `Calculate`, `Delete`, dan akses `/admin`.
- **`USER`**: Hak terbatas hanya `Read` (melihat daftar catatan kendaraan masuk).

### 5.3 Least Privilege
- Pada tingkat aplikasi, role `USER` tidak memiliki akses ke form maupun endpoint `POST /parkings` (ditolak dengan `403 ACCESS DENIED`).
- Pada tingkat container, aplikasi dijalankan oleh user non-istimewa `appuser` (UID `10001`).

### 5.4 Secret Management
- `FLASK_SECRET_KEY`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `USER_USERNAME`, dan `USER_PASSWORD` diambil melalui `os.environ.get(...)` dari file `.env`.
- File `.env` dikecualikan lewat `.dockerignore` dan `.gitignore` agar tidak terbawa ke dalam Docker image maupun repository Git.

### 5.5 Container Security & Input Protection
- Menggunakan `python:3.12-slim` (image minimal), menonaktifkan bytecode `.pyc`, menambahkan security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy`, `Cache-Control: no-store`), serta memvalidasi payload `POST /parkings` untuk mencegah SQL Injection dan data korup.

---

## BAB 6 — Pengujian Keamanan & Analisis Zero Trust

### 6.1 Hasil 5 Pengujian Wajib (`test_security.py`)
1. **Test 1 — Login Valid**: Login dengan akun `ADMIN` dan `USER` berhasil masuk ke `/dashboard` dan tercatat `LOGIN SUCCESS`.
2. **Test 2 — Password Salah**: Login dengan password salah menghasilkan status `401` dan tercatat `LOGIN FAILED`; `POST /parkings` tanpa login ditolak dengan `401`.
3. **Test 3 — User Mengakses Admin & `POST /parkings`**: Akun `USER` yang mengakses `/admin` atau mengirim `POST /parkings` ditolak dengan `403 — ACCESS DENIED` dan tercatat `ACCESS_ATTEMPT DENIED`.
4. **Test 4 — Secret Management**: Pemeriksaan kode `app.py` membuktikan tidak ada password atau key hard-code; seluruh secret menggunakan `os.environ.get()`.
5. **Test 5 — Container Security & CRUD `POST /parkings`**: `Dockerfile` terbukti memakai `python:3.12-slim` dan `USER appuser`, `.dockerignore` mengecualikan `.env` dan `*.db`, validasi input memblokir payload injeksi SQL, dan `ADMIN` berhasil mencatat kendaraan masuk (`201 Created`).

### 6.2 Zero Trust Mini Analysis
Prinsip **Zero Trust ("Never Trust, Always Verify")** diterapkan pada alur:
`User → Authentication → Authorization → Least Privilege → Application → Database + Audit Logs`
1. **Authentication**: Tidak ada permintaan `POST /parkings` yang dipercaya tanpa verifikasi identitas (session cookie/Basic Auth + CSRF token).
2. **Authorization**: Setiap permintaan mutasi memeriksa role secara eksplisit (`@role_required("ADMIN")`).
3. **Least Privilege**: `USER` hanya dapat membaca data; proses container berjalan sebagai `appuser` non-root.
4. **Verification**: Seluruh input kendaraan masuk divalidasi formatnya dan dieksekusi dengan parameterized query.
5. **Monitoring/Logging**: Setiap login berhasil/gagal, pencatatan kendaraan masuk, dan penolakan `403 DENIED` direkam di `audit_logs`.

### 6.3 Jawaban Pertanyaan Analisis & Refleksi
1. **Perbedaan Authentication dan Authorization**: Authentication memverifikasi *siapa* pengguna (login username/password), sedangkan Authorization menentukan *apa yang boleh dilakukan* oleh pengguna tersebut (misal hanya `ADMIN` yang boleh melakukan `POST /parkings`).
2. **Mengapa butuh RBAC**: Agar tugas pemantau (`USER`) dan petugas pencatat/pengelola (`ADMIN`) terpisah jelas sehingga meminimalkan penyalahgunaan hak akses.
3. **Risiko jika semua user jadi Admin**: Setiap pengguna dapat mencatat data palsu, mengubah tarif, menghapus transaksi, dan mengakses log keamanan.
4. **Risiko password di-hardcode**: Jika kode diunggah ke GitHub atau dibangun ke image publik, siapa pun yang membaca kode langsung mengetahui kredensial admin.
5. **Risiko container berjalan sebagai `root`**: Apabila terjadi celah eksekusi kode di aplikasi Flask, penyerang mendapat kendali penuh (`root`) di lingkungan container.
6. **Mengapa Flask memakai `host=0.0.0.0` di container**: Karena `127.0.0.1` hanya menerima koneksi dari dalam container itu sendiri, sedangkan `0.0.0.0` memungkinkan trafik port mapping Docker dari host masuk ke aplikasi.
7. **Mengapa database memerlukan Volume**: Container bersifat *ephemeral*; tanpa bind mount/volume `./data:/app/data`, data `parking.db` akan hilang saat container dihapus atau dibangun ulang.

---

## BAB 7 — Kesimpulan

### 7.1 Hasil
Aplikasi **Secure Parking Check-In (`POST /parkings`)** berhasil dibangun, dikontainerisasi menggunakan Docker dengan non-root user dan volume persisten, serta diamankan menggunakan autentikasi, RBAC, *least privilege*, *secret management*, validasi input, dan *audit logging*. Seluruh 5 pengujian otomatis di `test_security.py` lulus 100%.

### 7.2 Keterbatasan & Pengembangan Selanjutnya
- Masih menggunakan SQLite lokal dan HTTP untuk lingkungan praktikum lokal.
- Pengembangan selanjutnya: memisahkan database ke container PostgreSQL tersendiri via Docker Compose, menambahkan reverse proxy HTTPS (Nginx/TLS), dan memindai image menggunakan `docker scout` atau Trivy sebelum push ke Container Registry.

---

## Daftar Checklist 14 Screenshot Wajib untuk Pengumpulan PDF
1. Source code aplikasi (`app.py` bagian `POST /parkings` & RBAC).
2. Isi file `Dockerfile` dan `.dockerignore`.
3. Output terminal proses `docker build -t secure-parking:1.0 .`.
4. Output terminal `docker images`.
5. Output terminal `docker ps`.
6. Aplikasi berjalan di browser (`http://127.0.0.1:5003`).
7. Halaman `/login`.
8. Login berhasil masuk ke `/dashboard` dan uji `POST /parkings` sebagai `ADMIN`.
9. Login gagal saat memasukkan password salah (`401`).
10. Tampilan Dashboard role `USER` (mode Least Privilege) vs `ADMIN`.
11. Halaman/respon `403 — ACCESS DENIED` saat `USER` mencoba `/admin` atau `POST /parkings`.
12. Output `docker exec secure-parking-app id` (menunjukkan `uid=10001(appuser)` non-root).
13. Tabel Security Assessment Matrix.
14. Output terminal hasil pengujian `python -B test_security.py` (`Ran 5 tests ... OK`).
