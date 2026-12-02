@echo off
chcp 65001 >nul
cd /d "%~dp0"
python quarantine_manage.py --purge
pause
