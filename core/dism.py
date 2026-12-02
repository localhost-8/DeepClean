import re
import subprocess

from core import winapi

NT = winapi.NT


def run_dism(args, timeout=3600):
    """Выполнить dism.exe /Online с аргументами args и вернуть (rc, stdout, err).

    Вывод декодируется из cp866; запуск без окна (CREATE_NO_WINDOW); вне Windows —
    (1, '', 'win32 required'). Таймаут и ошибки запуска изолируются в rc=1.
    """
    if not NT:
        return 1, '', 'win32 required'
    cmd = ['dism.exe', '/Online'] + list(args) + ['/NoRestart']
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=0x08000000)
        out = (r.stdout or b'').decode('cp866', errors='replace')
        return r.returncode, out, ''
    except subprocess.TimeoutExpired:
        return 1, '', 'timeout'
    except OSError as e:
        return 1, '', str(e)


def analyze_component_store():
    """Проанализировать хранилище компонентов WinSxS через DISM /AnalyzeComponentStore.

    Регулярками извлекает фактический размер WinSxS и объём замещённых компонентов
    (GB/MB в байты). Возвращает словарь rc/winsxs_size/reclaimable/output (последние 2000 символов).
    """
    rc, out, err = run_dism(['/Cleanup-Image', '/AnalyzeComponentStore'], 1800)
    size = 0
    rec = 0
    if rc == 0:
        m = re.search(r'WinSxS Actual Size of Explorer Reported Size[:\s]+([\d,.]+)\s*(GB|MB)', out, re.I)
        m2 = re.search(r'Size of Superseded Components[:\s]+([\d,.]+)\s*(GB|MB)', out, re.I)
        if m:
            size = float(m.group(1).replace(',', '.')) * (2**30 if m.group(2).upper() == 'GB' else 2**20)
        if m2:
            rec = float(m2.group(1).replace(',', '.')) * (2**30 if m2.group(2).upper() == 'GB' else 2**20)
    return {'rc': rc, 'winsxs_size': int(size), 'reclaimable': int(rec), 'output': out[-2000:]}


def start_component_cleanup(reset_base=False):
    """Запустить очистку хранилища компонентов DISM /StartComponentCleanup.

    При reset_base=True добавляется /ResetBase (удаление заменённых обновлений,
    делает удаление обновлений невозможным). Таймаут 2 часа; возвращает словарь
    rc/output (хвост вывода 2000 символов).
    """
    args = ['/Cleanup-Image', '/StartComponentCleanup']
    if reset_base:
        args.append('/ResetBase')
    rc, out, err = run_dism(args, 7200)
    return {'rc': rc, 'output': out[-2000:]}


def list_provisioned():
    """Получить список провижинированных Appx-пакетов через DISM.

    Разбирает текстовый вывод по строкам 'ключ: значение', собирая словари с
    PackageName/DisplayName/PublisherId/Version. Вне Windows или при ошибке — [].
    """
    if not NT:
        return []
    rc, out, _ = run_dism(['/Get-ProvisionedAppxPackages'], 600)
    pkgs = []
    cur = {}
    for line in out.splitlines():
        line = line.strip()
        if ':' in line:
            k, v = line.split(':', 1)
            k = k.strip()
            v = v.strip()
            if k == 'PackageName':
                if cur.get('DisplayName'):
                    pkgs.append(cur)
                cur = {'PackageName': v}
            elif k in ('DisplayName', 'PublisherId', 'Version') and cur:
                cur[k] = v
    if cur.get('DisplayName') and cur.get('PackageName'):
        pkgs.append(cur)
    return pkgs


def remove_provisioned(package_name):
    """Удалить провижинированный Appx-пакет по имени через DISM.

    Таймаут 15 минут; возвращает True при коде возврата 0, иначе False.
    """
    rc, out, _ = run_dism(['/Remove-ProvisionedAppxPackage', '/PackageName:' + package_name], 900)
    return rc == 0
