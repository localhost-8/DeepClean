import os
import string
import time

from core import expander, fs, winapi
from core.consts import (DORMANT_EXE_DAYS, FUTURE_GRACE_HOURS, PE_MAGIC, RANDOM_NAME_MIN_LEN)
from core.model import Finding

NT = winapi.NT
MAX_FINDINGS = 4000
HEX_CHARS = set(string.hexdigits.lower() + '_-')


def _is_pe(p):
    """Проверить, начинается ли файл с магии PE/MZ (PE_MAGIC).

    Читаются только первые 2 байта; при ошибке открытия
    возвращается False.
    """
    try:
        with open(fs.long_path(p), 'rb') as f:
            return f.read(2) == PE_MAGIC
    except OSError:
        return False


def _looks_random(name):
    """Определить, выглядит ли имя файла как случайный hex-набор.

    Стем должен состоять только из hex-цифр и '_-', иметь длину от
    RANDOM_NAME_MIN_LEN и минимум 4 уникальных символа — типичный
    признак сгенерированного имени малвари/дропера.
    """
    stem = os.path.splitext(name)[0].lower()
    if len(stem) < RANDOM_NAME_MIN_LEN or len(set(stem)) < 4:
        return False
    return all(c in HEX_CHARS for c in stem)


def _roots(app):
    """Собрать корни поиска «логических бомб» и дормантов.

    Temp/Roaming/LocalLow/Downloads/Desktop каждого профиля,
    публичные Downloads и каталог Temp на каждом фиксированном диске.
    """
    out = []
    for prof in app.expander.profile_paths():
        for sub in ('AppData/Local/Temp', 'AppData/Roaming', 'AppData/LocalLow', 'Downloads', 'Desktop'):
            out.append(os.path.join(prof, *sub.split('/')))
    env = app.expander.build()['env']
    if env.get('PUBLIC'):
        out.append(os.path.join(env['PUBLIC'], 'Downloads'))
    for d in expander.fixed_drives():
        out.append(os.path.join(d, 'Temp'))
    return out


def scan_time_bombs(app):
    """Найти «логические бомбы» и спящие исполняемые файлы (M63).

    Детектирует файлы с датой в будущем (маркер дорманта, risk high,
    карантин), старые PE со случайным hex-именем в пользовательских
    каталогах (quarantine) и просто PE со случайным именем (report).
    Обход ограничен глубиной 4, дедлайнами и MAX_FINDINGS;
    системные каталоги Windows исключаются.
    """
    m = 'M63'
    out = []
    now = time.time()
    future_limit = now + FUTURE_GRACE_HOURS * 3600
    dormant_cutoff = now - DORMANT_EXE_DAYS * 86400
    deadline = time.monotonic() + max(60, int(app.settings.get('scan_timeout_sec', 180)) * 2)
    for root in _roots(app):
        if len(out) >= MAX_FINDINGS or time.monotonic() > deadline:
            break
        if not os.path.isdir(fs.long_path(root)):
            continue
        for kind, p, sz in fs.iter_tree(root, max_depth=4, deadline=time.monotonic() + 45):
            if kind != 'file' or len(out) >= MAX_FINDINGS:
                continue
            name = os.path.basename(p)
            low = name.lower()
            if not low.endswith(('.exe', '.dll', '.scr', '.com', '.pif', '.bat', '.cmd', '.vbs', '.js')):
                continue
            mtime = fs.file_mtime(p)
            if mtime > future_limit:
                out.append(Finding(module=m, kind='file', target=p, name=name, size=sz, risk='high',
                                   action='quarantine', count=1,
                                   detail=f'дата файла в будущем ({time.strftime("%Y-%m-%d", time.localtime(mtime))}) — маркер логической бомбы/дорманта'))
            elif low.endswith(('.exe', '.scr', '.com', '.pif')) and sz > 40960 and _is_pe(p):
                if mtime < dormant_cutoff and _looks_random(name):
                    out.append(Finding(module=m, kind='file', target=p, name=name, size=sz, risk='medium',
                                       action='quarantine', count=1,
                                       detail='спящий PE с случайным именем в пользовательском каталоге'))
                elif _looks_random(name) and 'C:\\Windows' not in p:
                    out.append(Finding(module=m, kind='file', target=p, name=name, size=sz, risk='low',
                                       action='report', count=1,
                                       detail='случайное имя PE-файла — проверить происхождение'))
    return out
