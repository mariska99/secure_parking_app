@echo off
cd /d "%~dp0"
if not exist ".env" (
    if exist ".env.example" copy ".env.example" ".env" >nul
)
echo [1/2] Menjalankan pengujian keamanan (5 Test Wajib + POST /parkings)...
python -B test_security.py
if errorlevel 1 (
    echo Pengujian gagal!
    pause
    exit /b 1
)
echo.
echo [2/2] Menjalankan Secure Parking Check-In di http://127.0.0.1:5003 ...
start "" http://127.0.0.1:5003
python -B app.py
pause
