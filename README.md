# Secure Containerized Parking Check-In (`POST /parkings`)

Aplikasi web & REST API **Sistem Layanan Parkir — Bagian Catatan Kendaraan Masuk (`POST /parkings`)** berbasis **Python + Flask + SQLite** yang dikemas ke dalam **Docker Container** dan diamankan sesuai tugas **Secure Containerized Application (`Build → Containerize → Test → Secure → Document`)** serta **Modul Praktikum Pertemuan 10 (Virtualization & Containerization)**.

---

## Struktur Proyek

```text
secure_parking_app/
├── app.py                                    # Aplikasi Flask (Auth, RBAC, POST /parkings, Validasi, Audit Log)
├── requirements.txt                          # Dependensi Python minimal (Flask, Werkzeug)
├── Dockerfile                                # Image python:3.12-slim dengan non-root user (appuser, UID 10001)
├── docker-compose.yml                        # Mapping port 5003:5000, env_file .env, & volume ./data:/app/data
├── .dockerignore                             # Mengecualikan .env, *.db, cache, dan test dari Docker image
├── .gitignore                                # Mengecualikan .env, *.db, dan __pycache__ dari Git
├── .env.example                              # Template variabel lingkungan
├── test_security.py                          # Pengujian otomatis 5 skenario keamanan + POST /parkings
├── Secure_Parking_POST.postman_collection.json # Koleksi Postman khusus pengujian POST /parkings (Auth & RBAC)
├── JALANKAN_SECURE_PARKING.bat               # Launcher lokal (otomatis test + buka browser)
├── JALANKAN_DOCKER_PARKING.bat               # Launcher Docker build + run + verifikasi non-root user
├── README.md                                 # Panduan proyek & dokumentasi keamanan
├── LAPORAN_SECURE_PARKING.md                 # Kerangka laporan lengkap BAB 1–7 siap ekspor PDF
├── templates/                                # Template HTML (login, dashboard, admin, error, base)
├── static/                                   # Stylesheet aplikasi (style.css)
└── data/                                     # Volume persistence SQLite (parking.db)
```

---

## Fokus Fitur Proyek Kelompok: Catatan Kendaraan Masuk (`POST /parkings`)

Alur utama layanan **Catat Kendaraan Masuk (`POST /parkings`)**:
1. **Authentication**: Petugas wajib login melalui `/login` (Browser) atau HTTP Basic Auth / `/api/login` (Postman).
2. **Authorization (RBAC) & Least Privilege**:
   - **`ADMIN`**: Dapat mencatat kendaraan masuk (`POST /parkings`), mengubah data (`PUT /parkings/<id>`), menghitung biaya/checkout (`POST /parkings/<id>/calculate`), menghapus data (`DELETE /parkings/<id>`), dan membuka `/admin`.
   - **`USER`**: Hanya memiliki hak **Read / View Data** (`GET /dashboard`, `GET /parkings`). Jika `USER` mencoba mengirim `POST /parkings` atau membuka `/admin`, sistem menolak dengan **`403 — ACCESS DENIED`** dan mencatat percobaan tersebut ke tabel `audit_logs`.
3. **Input Validation & Parameterized SQL**:
   - `plat_nomor`: divalidasi dengan regex `^[A-Z0-9 -]{3,15}$` (mencegah SQLi/karakter ilegal).
   - `jenis_kendaraan`: whitelist (`Mobil`, `Motor`, `Truk`).
   - `jam_masuk`: format `HH:MM` (otomatis waktu sekarang jika dikosongkan).
   - `tarif_per_jam`: bilangan bulat positif (`1` – `1.000.000`).

---

## Cara Menjalankan Aplikasi

### 1. Menjalankan Secara Lokal (Python/Flask)
Pastikan file `.env` sudah ada (salin dari `.env.example` jika belum):
```powershell
cd c:\PROJECT.KELOMPOK\secure_parking_app
copy .env.example .env
python test_security.py
python app.py
```
Atau klik ganda **`JALANKAN_SECURE_PARKING.bat`**, lalu buka **`http://127.0.0.1:5003`**.

> Kredensial default lokal ada di file `.env` (`ADMIN_USERNAME` / `ADMIN_PASSWORD` dan `USER_USERNAME` / `USER_PASSWORD`).

### 2. Menjalankan dengan Docker (`Containerize`)
Pastikan **Docker Desktop** sudah menyala, lalu jalankan:

**Menggunakan Docker Compose:**
```powershell
docker compose up -d --build
```

**Atau menggunakan Docker CLI langsung:**
```powershell
docker build -t secure-parking:1.0 .
docker run -d --name secure-parking-app -p 5003:5000 --env-file .env -v "${PWD}/data:/app/data" secure-parking:1.0
```

**Verifikasi Container & Non-Root User:**
```powershell
docker images secure-parking
docker ps --filter "name=secure-parking-app"
docker exec secure-parking-app id
```
Buka browser ke **`http://127.0.0.1:5003`**, atau cek endpoint health:
```text
GET http://127.0.0.1:5003/health
```

### 3. Pengujian `POST /parkings` di Postman
Import file `Secure_Parking_POST.postman_collection.json` ke Postman, lalu uji skenario:
1. `GET /health` → `200 OK`
2. `POST /parkings` tanpa login → `401 Unauthorized`
3. `POST /parkings` dengan Basic Auth role `USER` → `403 ACCESS DENIED`
4. `POST /parkings` dengan Basic Auth role `ADMIN` → `201 Created`
5. `GET /parkings` dengan Basic Auth role `USER` → `200 OK`

---

## Security Assessment (5 Potensi Risiko)

| No. | Temuan | Risiko | Penjelasan pada Fitur `POST /parkings` |
| :---: | :--- | :--- | :--- |
| **1** | Tidak ada authentication | User tidak teridentifikasi | Siapa pun di jaringan bisa mengirim `POST /parkings` dan mengisi database parkir palsu. |
| **2** | Semua user memiliki akses sama | Excessive privilege | User biasa/penonton bisa mencatat, mengubah, atau menghapus data transaksi parkir. |
| **3** | Password/secret ditulis di source code | Credential leakage | Password admin atau `FLASK_SECRET_KEY` bocor saat kode dibagikan di GitHub/Docker image. |
| **4** | Container berjalan sebagai `root` | Privilege escalation | Jika aplikasi Python dieksploitasi, penyerang mendapat akses `root` di dalam container. |
| **5** | Input tanpa validasi & query raw | SQL Injection / Data corruption | Input `plat_nomor` berbahaya dapat memanipulasi query SQLite atau merusak tarif parkir. |

---

## Security Audit Matrix

| No. | Asset | Threat | Vulnerability | Risk | Security Control | Status |
| :---: | :--- | :--- | :--- | :---: | :--- | :---: |
| **1** | User Account | Credential theft | Password lemah / plaintext | High | Werkzeug password hashing & kebijakan min. 8 karakter | **Fixed** |
| **2** | Database (`parking.db`) | Unauthorized access & SQLi | Tidak ada authorization & query raw | High | RBAC (`ADMIN` vs `USER`), Least Privilege, & parameterized SQLite queries | **Fixed** |
| **3** | Source Code (`app.py`) | Secret leakage | Password & secret key hard-code | High | Environment variables (`.env`) + `.dockerignore` & `.gitignore` | **Fixed** |
| **4** | Docker Container | Privilege escalation | Container berjalan sebagai `root` | Medium | Non-root user (`appuser`, UID `10001`) & base image `python:3.12-slim` | **Fixed** |
| **5** | API (`POST /parkings`) | Unauthorized operation & CSRF | Endpoint terbuka tanpa otorisasi & validasi | High | `@login_required`, `@role_required("ADMIN")`, CSRF token, & strict regex/whitelist validation | **Fixed** |

---

## Zero Trust Mini Analysis

Prinsip **"Never Trust, Always Verify"** diterapkan pada alur pencatatan kendaraan masuk:

```text
User / Postman
   ↓
Authentication (Session Login / Basic Auth + Password Hash + CSRF Token)
   ↓
Authorization (RBAC: Hanya ADMIN yang boleh POST /parkings)
   ↓
Least Privilege (USER hanya GET/View; Container berjalan sebagai non-root appuser)
   ↓
Application (Validasi Plat/Jenis/Tarif + Security Headers)
   ↓
Database SQLite (Parameterized Queries) + Audit Logs (audit_logs)
```

---

## Pengujian Keamanan (`test_security.py`)

Jalankan pengujian otomatis dengan perintah:
```powershell
python -B test_security.py
```
5 skenario yang diuji otomatis:
1. **Test 1 — Login Valid**: Login dengan akun `ADMIN` atau `USER` berhasil masuk ke dashboard catatan kendaraan masuk.
2. **Test 2 — Password Salah**: Login dengan password salah ditolak (`401`), dan `POST /parkings` tanpa login ditolak (`401`).
3. **Test 3 — User Mengakses Fitur Admin (`POST /parkings` & `/admin`)**: Role `USER` ditolak dengan `403 ACCESS DENIED` baik lewat form web maupun REST API JSON.
4. **Test 4 — Secret Management**: Membuktikan `FLASK_SECRET_KEY`, `ADMIN_PASSWORD`, dan `USER_PASSWORD` dibaca via `os.environ.get()` tanpa hard-code.
5. **Test 5 — Container Security & CRUD `POST /parkings`**: Memverifikasi `Dockerfile` (`python:3.12-slim`, `USER appuser`), `.dockerignore` (`.env`, `*.db`), validasi input anti-SQLi, serta keberhasilan `POST /parkings` dan audit logging oleh `ADMIN`.
