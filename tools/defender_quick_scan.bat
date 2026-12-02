@echo off
chcp 65001 >nul
cd /d "%~dp0"
python defender_quick_scan.py --full
pause
