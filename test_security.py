"""Automated Security & Functional Test Suite for Secure Parking Check-In App.

Covers the 5 mandatory security tests in the assignment plus POST /parkings verification:
  Test 1 - Login valid (ADMIN & USER)
  Test 2 - Wrong password rejected (401)
  Test 3 - USER accessing /admin and POST /parkings -> 403 ACCESS DENIED
  Test 4 - Secret Management (no hardcoded secrets in app.py, .env excluded)
  Test 5 - Container config check (non-root user, .dockerignore) + ADMIN POST /parkings CRUD
"""

from __future__ import annotations

import atexit
import base64
import os
import re
import tempfile
import unittest

_IMPORT_TMP_DIR = tempfile.TemporaryDirectory()
atexit.register(_IMPORT_TMP_DIR.cleanup)

_TEST_ENV = {
    "FLASK_SECRET_KEY": "test-only-ephemeral-secret-key-for-parking-tests",
    "ADMIN_USERNAME": "testadmin",
    "ADMIN_PASSWORD": "AdminParkir!Password99",
    "USER_USERNAME": "testuser",
    "USER_PASSWORD": "UserParkir!Password99",
    "DATABASE_PATH": os.path.join(_IMPORT_TMP_DIR.name, "import_init.db"),
}
for _k, _v in _TEST_ENV.items():
    os.environ[_k] = _v

from app import BASE_DIR, create_app, validate_parking_payload  # noqa: E402


class SecureParkingTestCase(unittest.TestCase):
    """Test suite verifying POST /parkings, RBAC, Secrets, Input Validation, and Docker config."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "test_parking.db")
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE_PATH": self.db_path,
                "SECRET_KEY": os.environ["FLASK_SECRET_KEY"],
            }
        )
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def _get_csrf_token(self, path: str = "/login") -> str:
        resp = self.client.get(path)
        html = resp.get_data(as_text=True)
        match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
        self.assertIsNotNone(match, f"CSRF token not found on {path}")
        return match.group(1)

    def _login(self, username: str, password: str):
        token = self._get_csrf_token("/login")
        return self.client.post(
            "/login",
            data={"csrf_token": token, "username": username, "password": password},
            follow_redirects=True,
        )

    @staticmethod
    def _basic_header(username: str, password: str) -> dict[str, str]:
        encoded = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {encoded}", "Accept": "application/json"}

    def test_1_login_valid(self) -> None:
        """Test 1: Username & password benar -> login berhasil."""
        resp = self._login("testadmin", "AdminParkir!Password99")
        self.assertEqual(resp.status_code, 200)
        body = resp.get_data(as_text=True)
        self.assertIn("Selamat datang, testadmin (ADMIN)", body)
        self.assertIn("Catat Kendaraan Masuk", body)

    def test_2_login_wrong_password_rejected(self) -> None:
        """Test 2: Username benar + password salah -> login ditolak."""
        resp = self._login("testadmin", "SalahPassword123")
        self.assertEqual(resp.status_code, 401)
        self.assertIn("Login gagal", resp.get_data(as_text=True))

        # Unauthenticated browser access redirected to /login
        dash_resp = self.client.get("/dashboard")
        self.assertEqual(dash_resp.status_code, 302)

        # Unauthenticated API POST /parkings rejected with 401
        api_resp = self.client.post(
            "/parkings",
            json={"plat_nomor": "B 1234 XYZ", "jenis_kendaraan": "Mobil", "tarif_per_jam": 3000},
        )
        self.assertEqual(api_resp.status_code, 401)

    def test_3_user_access_admin_and_post_parking_denied(self) -> None:
        """Test 3: USER mengakses /admin & POST /parkings -> 403 ACCESS DENIED."""
        login_resp = self._login("testuser", "UserParkir!Password99")
        self.assertEqual(login_resp.status_code, 200)

        # USER accessing /admin -> 403 ACCESS DENIED
        admin_resp = self.client.get("/admin")
        self.assertEqual(admin_resp.status_code, 403)
        self.assertIn("ACCESS DENIED", admin_resp.get_data(as_text=True))

        # USER attempting browser form POST /parkings -> 403 ACCESS DENIED
        token = self._get_csrf_token("/dashboard")
        post_form_resp = self.client.post(
            "/parkings",
            data={
                "csrf_token": token,
                "plat_nomor": "B 7777 USR",
                "jenis_kendaraan": "Mobil",
                "jam_masuk": "08:00",
                "tarif_per_jam": "3000",
            },
        )
        self.assertEqual(post_form_resp.status_code, 403)

        # USER attempting JSON API POST /parkings -> 403 ACCESS DENIED
        post_api_resp = self.client.post(
            "/parkings",
            json={"plat_nomor": "B 7777 USR", "jenis_kendaraan": "Mobil", "tarif_per_jam": 3000},
            headers=self._basic_header("testuser", "UserParkir!Password99"),
        )
        self.assertEqual(post_api_resp.status_code, 403)
        self.assertEqual(post_api_resp.get_json()["error"], "ACCESS DENIED")

    def test_4_no_hardcoded_secrets_in_source(self) -> None:
        """Test 4: Buktikan credential/secret tidak ditulis langsung di app.py."""
        app_py_path = os.path.join(BASE_DIR, "app.py")
        with open(app_py_path, "r", encoding="utf-8") as f:
            source = f.read()

        self.assertIn('os.environ.get("FLASK_SECRET_KEY")', source)
        self.assertIn('os.environ.get("ADMIN_PASSWORD")', source)
        self.assertIn('os.environ.get("USER_PASSWORD")', source)
        self.assertNotIn("admin123", source.lower())
        self.assertNotIn('password = "', source.lower())

    def test_5_container_security_and_post_parkings_crud(self) -> None:
        """Test 5: Konfigurasi container non-root + ADMIN POST /parkings + Input Validation + Audit."""
        dockerfile_path = os.path.join(BASE_DIR, "Dockerfile")
        dockerignore_path = os.path.join(BASE_DIR, ".dockerignore")

        with open(dockerfile_path, "r", encoding="utf-8") as f:
            dockerfile = f.read()
        with open(dockerignore_path, "r", encoding="utf-8") as f:
            dockerignore = f.read()

        self.assertIn("FROM python:3.12-slim", dockerfile)
        self.assertIn("USER appuser", dockerfile)
        self.assertIn(".env", dockerignore)
        self.assertIn("*.db", dockerignore)

        # Input validation blocks SQLi / malformed plate / invalid vehicle type
        with self.assertRaises(ValueError):
            validate_parking_payload("'; DROP TABLE parkings;--", "Mobil", "08:00", 3000)
        with self.assertRaises(ValueError):
            validate_parking_payload("B 1234 XYZ", "Pesawat", "08:00", 3000)

        # ADMIN JSON API POST /parkings (Catat Kendaraan Masuk) -> 201 Created
        api_create = self.client.post(
            "/parkings",
            json={
                "plat_nomor": "b 4567 sec",
                "jenis_kendaraan": "Mobil",
                "jam_masuk": "08:00",
                "tarif_per_jam": 3000,
            },
            headers=self._basic_header("testadmin", "AdminParkir!Password99"),
        )
        self.assertEqual(api_create.status_code, 201)
        created_data = api_create.get_json()["data"]
        self.assertEqual(created_data["plat_nomor"], "B 4567 SEC")
        self.assertEqual(created_data["status"], "MASUK")
        self.assertEqual(api_create.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(api_create.headers.get("X-Frame-Options"), "DENY")

        # ADMIN browser form POST /parkings + Checkout calculation + Admin Panel
        self._login("testadmin", "AdminParkir!Password99")
        token = self._get_csrf_token("/dashboard")

        form_create = self.client.post(
            "/parkings",
            data={
                "csrf_token": token,
                "plat_nomor": "D 8888 WEB",
                "jenis_kendaraan": "Motor",
                "jam_masuk": "09:15",
                "tarif_per_jam": "2000",
            },
            follow_redirects=True,
        )
        self.assertEqual(form_create.status_code, 200)
        self.assertIn("D 8888 WEB", form_create.get_data(as_text=True))

        # Checkout calculation on created record
        calc_resp = self.client.post(
            f"/parkings/{created_data['id']}/calculate",
            json={"jam_keluar": "11:00", "lama_parkir": 3},
            headers=self._basic_header("testadmin", "AdminParkir!Password99"),
        )
        self.assertEqual(calc_resp.status_code, 200)
        self.assertEqual(calc_resp.get_json()["total_biaya"], 9000)

        # Admin panel accessible and records audit logs
        admin_resp = self.client.get("/admin")
        self.assertEqual(admin_resp.status_code, 200)
        self.assertIn("Security Audit Log", admin_resp.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
