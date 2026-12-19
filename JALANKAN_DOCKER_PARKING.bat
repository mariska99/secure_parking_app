@echo off
cd /d "%~dp0"
if exist "%LOCALAPPDATA%\Programs\DockerDesktop\resources\bin\docker.exe" (
    set "PATH=%PATH%;%LOCALAPPDATA%\Programs\DockerDesktop\resources\bin"
)
where docker >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Docker belum terpasang atau belum ada di PATH.
    pause
    exit /b 1
)
if not exist ".env" (
    if exist ".env.example" copy ".env.example" ".env" >nul
)

docker info >nul 2>&1
if errorlevel 1 (
    echo [0/4] Menyalakan Docker Desktop...
    docker desktop start
    if errorlevel 1 (
        echo [ERROR] Gagal menyalakan Docker Desktop. Silakan buka Docker Desktop manual lalu jalankan ulang.
        pause
        exit /b 1
    )
)

echo [1/4] Build Docker Image (secure-parking:1.0)...
docker build -t secure-parking:1.0 .
if errorlevel 1 exit /b 1

echo.
echo [2/4] Hentikan container lama jika ada...
docker rm -f secure-parking-app >nul 2>&1

echo.
echo [3/4] Menjalankan Docker Container di port 5003 (mengarah ke port 5000 container)...
docker run -d --name secure-parking-app -p 5003:5000 --env-file .env -e FLASK_PORT=5000 -e DATABASE_PATH=/app/data/parking.db -v "%cd%\data:/app/data" secure-parking:1.0
if errorlevel 1 exit /b 1

echo.
echo [4/4] Verifikasi Container & Non-Root User:
docker images secure-parking
docker ps --filter "name=secure-parking-app"
docker exec secure-parking-app id
echo.
echo Aplikasi siap dibuka di http://127.0.0.1:5003
start "" http://127.0.0.1:5003
pause
