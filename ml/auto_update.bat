@echo off
chcp 65001 >nul
set PYTHONUTF8=1
cd /d "%~dp0.."

echo ================================================== >> data\update_log.txt
echo [%DATE% %TIME%] Otomatik guncelleme basladi >> data\update_log.txt
venv\Scripts\python.exe ml\update_feeds.py >> data\update_log.txt 2>&1
venv\Scripts\python.exe ml\collect_data.py >> data\update_log.txt 2>&1
echo [%DATE% %TIME%] Otomatik guncelleme tamamlandi >> data\update_log.txt