import os
import time

from core import fs, winapi, winregapi
from core.consts import SERVICES_KEY
from core.model import Finding

NT = winapi.NT
USER_WRITABLE = ('\\temp\\', '\\appdata\\', '\\downloads\\', '\\public\\', '\\programdata\\', '\\users\\')
DRIVER_OK_DIRS = ('\\system32\\drivers', '\\system32\\drvstore', '\\driverstore', '\\winsxs\\')
KERNEL_TYPES = (1, 2)
MAX_SERVICES = 20000


def _image_of(key):
    """Прочитать образ службы: ImagePath или ServiceDll.

    Возвращает кортеж (имя значения, данные); при отсутствии или
    ошибках доступа — ('', '').
    """
    for name in ('ImagePath', 'ServiceDll'):
        try:
            data = str(winregapi.query_value(key, name) or '')
        except Exception:
            continue
        if data:
            return name, data
    return '', ''


def scan_rootkit_indicators(app):
    """Найти признаки руткитов в сервисах/драйверах (M66, только report).

    Просматривает до MAX_SERVICES записей SERVICES_KEY: драйверы
    (KERNEL_TYPES) без файла образа или вне системных каталогов —
    risk high, службы из пользовательских каталогов — medium.
    Ничего не удаляется: правка сервисов требует ручного решения.
    """
    m = 'M66'
    out = []
    if not NT:
        return out
    for svc in (winregapi.enum_keys(SERVICES_KEY) or [])[:MAX_SERVICES]:
        key = f'{SERVICES_KEY}\\{svc}'
        try:
            stype = int(winregapi.query_value(key, 'Type') or 0)
        except Exception:
            stype = 0
        vname, image = _image_of(key)
        if not image:
            continue
        img = os.path.expandvars(image.strip('"').split(' ')[0].strip())
        low = os.path.normcase(img)
        exists = os.path.exists(fs.long_path(low))
        if stype in KERNEL_TYPES:
            if not exists:
                out.append(Finding(module=m, kind='svc', target=svc, name=svc, risk='high', action='report',
                                   detail=f'драйвер без файла образа ({vname}={image[:80]}) — возможен руткит/скрытый драйвер'))
            elif not any(d in low for d in DRIVER_OK_DIRS):
                out.append(Finding(module=m, kind='svc', target=svc, name=svc, risk='high', action='report',
                                   detail=f'драйвер вне системного каталога: {image[:90]}'))
        else:
            if any(u in low for u in USER_WRITABLE) and 'python' not in low:
                out.append(Finding(module=m, kind='svc', target=svc, name=svc, risk='medium', action='report',
                                   detail=f'служба из пользовательского каталога: {image[:90]}'))
    return out
