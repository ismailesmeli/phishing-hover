@echo off
chcp 65001 >nul
set PYTHONUTF8=1
cd /d "%~dp0"

echo ==================================================
echo   Phishing Hover Guard v0.4.0 - Hizli Baslatici
echo ==================================================

if not exist "venv\Scripts\python.exe" (
    echo [1/3] Python sanal ortami olusturuluyor...
    python -m venv venv
    if errorlevel 1 (
        echo HATA: Python bulunamadi. Lutfen Python 3.10+ kurun.
        pause
        exit /b 1
    )
    echo [2/3] Gerekli kutuphaneler yukleniyor...
    venv\Scripts\python.exe -m pip install --upgrade pip >nul
    venv\Scripts\python.exe -m pip install -r requirements.txt
)

if not exist "data\threat_intel.db" (
    echo [3/3] Ilk kurulum: Canli tehdit veritabani indiriliyor...
    venv\Scripts\python.exe backend\update_threat_db.py
)

echo.
echo Servis baslatiliyor: http://127.0.0.1:8000
echo Durdurmak icin Ctrl+C tuslarina basin.
echo.
venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
pause
