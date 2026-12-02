import subprocess

from core import winapi
from core.consts import APX_ALL_CMD, APX_OFFICE_CMD

NT = winapi.NT


def run_ps(command, timeout=1800):
    """Выполнить команду в PowerShell и вернуть (код возврата, stdout, stderr).

    Запуск с -NoProfile/-NonInteractive и CREATE_NO_WINDOW; вне Windows возвращает
    (1, '', 'win32 required'). Таймаут и ошибки запуска изолируются в код возврата 1.
    """
    if not NT:
        return 1, '', 'win32 required'
    cmd = ['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', command]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=0x08000000)
        out = (r.stdout or b'').decode('utf-8', errors='replace')
        err = (r.stderr or b'').decode('utf-8', errors='replace')
        return r.returncode, out, err
    except subprocess.TimeoutExpired:
        return 1, '', 'timeout'
    except OSError as e:
        return 1, '', str(e)


def list_appx(admin=True):
    """Получить список Appx-пакетов всех пользователей через PowerShell.

    Вывод Get-AppxPackage разбирается как JSON и возвращается списком словарей;
    на не-Windows, при ошибке команды или битого JSON — пустой список.
    """
    if not NT:
        return []
    rc, out, _ = run_ps('Get-AppxPackage -AllUsers | Select-Object Name,PackageFullName,IsFramework,NonRemovable,InstallLocation | ConvertTo-Json -Compress', 600)
    if rc != 0 or not out.strip():
        return []
    import json
    try:
        data = json.loads(out)
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    return [p for p in data if isinstance(p, dict)]


def remove_appx_by_name(package_name):
    """Удалить Appx-пакет по имени для всех пользователей.

    Выполняет Remove-AppxPackage -AllUsers; возвращает (успех, текст ошибки до 500 символов).
    """
    cmd = f'Get-AppxPackage -AllUsers {package_name} | Remove-AppxPackage -AllUsers'
    rc, out, err = run_ps(cmd, 1800)
    return rc == 0, err.strip()[:500]


def remove_office_appx():
    """Удалить предустановленные Appx-пакеты Office командой APX_OFFICE_CMD.

    Таймаут 1 час; возвращает (успех, текст ошибки до 500 символов).
    """
    rc, out, err = run_ps(APX_OFFICE_CMD, 3600)
    return rc == 0, err.strip()[:500]


def remove_all_nonframework():
    """Удалить все не-framework Appx-пакеты командой APX_ALL_CMD.

    Таймаут 1 час; возвращает (успех, текст ошибки до 500 символов).
    """
    rc, out, err = run_ps(APX_ALL_CMD, 3600)
    return rc == 0, err.strip()[:500]


def remove_store():
    """Удалить Microsoft Store для всех пользователей.

    Возвращает (успех, текст ошибки до 500 символов) по коду возврата PowerShell.
    """
    cmd = 'Get-AppxPackage -AllUsers Microsoft.WindowsStore | Remove-AppxPackage -AllUsers'
    rc, out, err = run_ps(cmd, 1800)
    return rc == 0, err.strip()[:500]
