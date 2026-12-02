@echo off
rem DeepClean: защищённая сборка одним запуском — теперь конвейер BUILD.py в главной папке.
rem Требования: Windows, Python 3.10+ (python.org, галочка "Add to PATH"),
rem желательно VS Build Tools с C++ (иначе Nuitka использует MinGW, защита чуть слабее).
rem Полная документация: tools\BUILD_PROTECT.md
setlocal
cd /d "%~dp0.."
where python >nul 2>nul
if errorlevel 1 (
    echo [ОШИБКА] Python не найден в PATH. Установите с python.org с галочкой "Add to PATH".
    pause
    exit /b 1
)
python BUILD.py %*
if errorlevel 1 pause
endlocal
