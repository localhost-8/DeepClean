import os
import time

from core import fs, winapi
from core.consts import (DEEP_ROOT_SKIP_NAMES, DRIVE_SCAN_NAMES, HIDDEN_JUNK_AGE_DAYS, HIDDEN_JUNK_MIN_MB,
                         HIDDEN_JUNK_NAME_HINTS, HIDDEN_PROTECTED_EXTRA, HIDDEN_ROOT_SCAN_SUBDIRS)
from core.model import Finding, human_size
from core.scanutil import is_protected_dir

NT = winapi.NT


def is_hidden(path):
    """Проверить, имеет ли путь скрытый/системный атрибут Windows.

    Читает st_file_attributes и проверяет биты 0x2 (H) и 0x4 (S).
    При ошибке stat возвращает False — безопасный пропуск.
    """
    try:
        st = os.stat(fs.long_path(path))
        attr = getattr(st, 'st_file_attributes', 0)
        return bool(attr & 0x6)
    except OSError:
        return False


def _scan_roots(app):
    """Собрать корни для поиска скрытого мусора.

    PROGRAMDATA, профильные подкаталоги из HIDDEN_ROOT_SCAN_SUBDIRS,
    PUBLIC и корень системного диска. Возвращает список путей.
    """
    roots = []
    env = app.expander.build()['env']
    pd = env.get('PROGRAMDATA', '')
    if pd:
        roots.append(pd)
    for prof in app.expander.profile_paths():
        for sub in HIDDEN_ROOT_SCAN_SUBDIRS:
            roots.append(os.path.join(prof, *sub.split('/')))
    pub = env.get('PUBLIC', '')
    if pub:
        roots.append(pub)
    sd = env.get('SYSTEMDRIVE', 'C:')
    roots.append(sd + os.sep)
    return roots


def _junk_named(name):
    """Проверить, содержит ли имя подсказки мусорного каталога.

    Ищет фрагменты из HIDDEN_JUNK_NAME_HINTS (backup, old, cache,
    temp и т.п.) без учёта регистра. Возвращает True при совпадении.
    """
    low = name.lower()
    return any(h in low for h in HIDDEN_JUNK_NAME_HINTS)


def scan_hidden_junk(app):
    """Найти скрытые каталоги-мусор — list[Finding] (M74).

    Сканирует первый уровень корней: скрытые каталоги с мусорными
    именами и возрастом 90+ дней помечаются к удалению (risk='medium'),
    крупные скрытые каталоги — только report (risk='low'). Защищённые
    каталоги, reparse-точки и имена из стоп-листов пропускаются;
    лимит 800 находок и бюджет времени. Только чтение.
    """
    m = 'M74'
    out = []
    min_bytes = int(app.settings.get('hidden_junk_min_mb', HIDDEN_JUNK_MIN_MB)) * 1024 * 1024
    budget = time.monotonic() + max(90, int(app.settings.get('scan_timeout_sec', 180)))
    for root in _scan_roots(app):
        if time.monotonic() > budget or len(out) >= 800:
            break
        if not os.path.isdir(fs.long_path(root)) or is_protected_dir(root):
            continue
        drive_root = root.endswith(os.sep) or root.endswith(':')
        try:
            entries = list(os.scandir(fs.long_path(root)))
        except OSError:
            continue
        for e in entries:
            try:
                if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                    continue
            except OSError:
                continue
            low = e.name.lower()
            if drive_root and low in DEEP_ROOT_SKIP_NAMES:
                continue
            if low in HIDDEN_PROTECTED_EXTRA or low in {d.lower() for d in DRIVE_SCAN_NAMES}:
                continue
            if not is_hidden(e.path):
                continue
            if is_protected_dir(e.path):
                continue
            aged = (time.time() - fs.oldest_time(e.path)) >= HIDDEN_JUNK_AGE_DAYS * 86400
            if _junk_named(e.name) and aged:
                size, files, dirs, _ = fs.dir_size(e.path, deadline=time.monotonic() + 60)
                out.append(Finding(module=m, kind='dir', target=e.path, name=e.name, size=size,
                                   count=files + dirs, risk='medium', action='delete',
                                   detail=f'скрытый каталог-мусор ({human_size(size)})'))
            else:
                size, files, dirs, _ = fs.dir_size(e.path, deadline=time.monotonic() + 60)
                if size >= min_bytes:
                    out.append(Finding(module=m, kind='dir', target=e.path, name=e.name, size=size,
                                       count=files + dirs, risk='low', action='report',
                                       detail=f'скрытый каталог {human_size(size)} — проверьте содержимое '
                                              f'перед удалением'))
    return out
