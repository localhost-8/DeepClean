@echo off
where cl >nul 2>nul || (echo требуется среда Native Tools Command Prompt для VS (cl.exe) & exit /b 1)
cl /nologo /O2 /LD /EHsc wipe_fast.cpp advapi32.lib /Fe:wipe_fast.dll >nul || exit /b 1
del wipe_fast.obj wipe_fast.exp wipe_fast.lib >nul 2>nul
echo wipe_fast.dll собран
