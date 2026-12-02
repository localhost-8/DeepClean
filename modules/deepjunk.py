import fnmatch
import os
import time

from core import expander, fs, winapi
from core.consts import (DEEP_JUNK_AGE_DAYS, DEEP_JUNK_PATTERNS, DEEP_OFFICE_LOCK_PATTERNS,
                         DEEP_PROGRAMDATA_SKIP, DEEP_ROOT_JUNK_PATTERNS, DEEP_ROOT_SKIP_NAMES,
                         MAX_DEEP_FINDINGS, MAX_EMPTY_DIR_FINDINGS)
from core.model import Finding
from core.scanutil import is_protected_dir

NT = winapi.NT
LOW_RISK_PATTERNS = ('*.dmp', '*.mdmp', '*.hdmp', '*.pdmp', '*.etl', '*.part', '*.partial',
                     '*.crdownload', '*.opdownload', '*.download', '*.swp', '*.swo', 'thumbs.db')
PROFILE_SUBROOTS = ('AppData/Local', 'AppData/Roaming', 'Downloads', 'Documents', 'Desktop', 'Videos',
                    'Pictures')
PUBLIC_SUBROOTS = ('Downloads', 'Documents', 'Desktop', 'Videos', 'Pictures')


def _budget(app):
    """Вычислить дедлайн сканирования (monotonic) из настроек.

    Возвращает time.monotonic() плюс удвоенный scan_timeout_sec,
    но не менее 60 секунд.
    """
    return time.monotonic() + max(60, int(app.settings.get('scan_timeout_sec', 180)) * 2)


def _match(name, patterns):
    """Проверить имя файла (в нижнем регистре) по glob-шаблонам.

    Возвращает True, если имя совпадает хотя бы с одним шаблоном
    из patterns через fnmatch.
    """
    low = name.lower()
    return any(fnmatch.fnmatch(low, pat) for pat in patterns)


def _zone_roots(app):
    """Собрать зоны глубокого поиска мусора.

    Профильные подкаталоги (PROFILE_SUBROOTS), Public-каталоги и
    неслужебные подкаталоги ProgramData (DEEP_PROGRAMDATA_SKIP
    отфильтровываются). Возвращает список путей (без проверки
    существования).
    """
    roots = []
    for prof in app.expander.profile_paths():
        for sub in PROFILE_SUBROOTS:
            roots.append(os.path.join(prof, *sub.split('/')))
    env = app.expander.build()['env']
    pub = env.get('PUBLIC', '')
    if pub:
        for sub in PUBLIC_SUBROOTS:
            roots.append(os.path.join(pub, sub))
    pd = env.get('PROGRAMDATA', '')
    if pd:
        try:
            entries = list(os.scandir(fs.long_path(pd)))
        except OSError:
            entries = []
        for e in entries:
            try:
                if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                    continue
            except OSError:
                continue
            if e.name.lower() in DEEP_PROGRAMDATA_SKIP:
                continue
            roots.append(os.path.join(pd, e.name))
    return roots


def _add_limit_note(out, m):
    """Добавить информационную находку о достижении лимита.

    Создаёт Finding kind='info' с action='report' и текстом про лимит
    MAX_DEEP_FINDINGS — подсказка повторить прогон.
    """
    out.append(Finding(module=m, kind='info', target='', name='лимит', risk='low', action='report',
                       detail=f'достигнут лимит {MAX_DEEP_FINDINGS} находок — повторите прогон'))


def _iter_zone(app, m, out, budget):
    """Найти мусорные файлы в пользовательских зонах (M57).

    Ищет офисные лок-файлы старше суток и мусорные расширения старше
    DEEP_JUNK_AGE_DAYS дней на глубине до 6; риск 'low' для дампов/
    частей загрузок, иначе 'medium'. Защищённые каталоги
    пропускаются, лимит MAX_DEEP_FINDINGS.
    """
    cutoff = time.time() - DEEP_JUNK_AGE_DAYS * 86400
    lock_cutoff = time.time() - 86400
    for root in _zone_roots(app):
        if time.monotonic() > budget or len(out) >= MAX_DEEP_FINDINGS:
            break
        if not os.path.isdir(fs.long_path(root)) or is_protected_dir(root):
            continue
        deadline = min(budget, time.monotonic() + 45)
        for kind, p, sz in fs.iter_tree(root, max_depth=6, deadline=deadline):
            if kind != 'file':
                continue
            name = os.path.basename(p)
            if _match(name, DEEP_OFFICE_LOCK_PATTERNS):
                if fs.file_mtime(p) >= lock_cutoff:
                    continue
                out.append(Finding(module=m, kind='file', target=p, name=name, size=sz, risk='low',
                                   action='delete', detail='офисный лок-файл (глубокий поиск)'))
            elif _match(name, DEEP_JUNK_PATTERNS):
                if fs.file_mtime(p) >= cutoff:
                    continue
                risk = 'low' if _match(name, LOW_RISK_PATTERNS) else 'medium'
                out.append(Finding(module=m, kind='file', target=p, name=name, size=sz, risk=risk,
                                   action='delete', detail='мусорное расширение (глубокий поиск)'))
            if len(out) >= MAX_DEEP_FINDINGS:
                _add_limit_note(out, m)
                return


def _iter_drive_roots(app, m, out, budget):
    """Найти мусор в корнях и Temp-каталогах фиксированных дисков (M57).

    Сверяет файлы в корне диска с DEEP_ROOT_JUNK_PATTERNS (остатки
    chkdsk/обновлений) и обходит Temp/tmp на глубину до 5. Действует
    возрастной фильтр DEEP_JUNK_AGE_DAYS и лимит находок; при
    отсутствии списка дисков используется C:.
    """
    cutoff = time.time() - DEEP_JUNK_AGE_DAYS * 86400
    drives = expander.fixed_drives() or ['C:\\']
    for drive in drives:
        if time.monotonic() > budget or len(out) >= MAX_DEEP_FINDINGS:
            break
        try:
            entries = list(os.scandir(fs.long_path(drive)))
        except OSError:
            continue
        for e in entries:
            try:
                if not e.is_file(follow_symlinks=False):
                    continue
            except OSError:
                continue
            name = e.name
            if not _match(name, DEEP_ROOT_JUNK_PATTERNS):
                continue
            full = os.path.join(drive, name)
            if fs.file_mtime(full) >= cutoff:
                continue
            out.append(Finding(module=m, kind='file', target=full, name=name, size=fs.fsize(full),
                               risk='medium', action='delete',
                               detail='остаток chkdsk/обновления в корне диска'))
            if len(out) >= MAX_DEEP_FINDINGS:
                _add_limit_note(out, m)
                return
        for tname in ('Temp', 'tmp'):
            troot = os.path.join(drive, tname)
            if not os.path.isdir(fs.long_path(troot)) or is_protected_dir(troot):
                continue
            deadline = min(budget, time.monotonic() + 30)
            for kind, p, sz in fs.iter_tree(troot, max_depth=5, deadline=deadline):
                if kind != 'file':
                    continue
                name = os.path.basename(p)
                if not _match(name, DEEP_JUNK_PATTERNS):
                    continue
                if fs.file_mtime(p) >= cutoff:
                    continue
                out.append(Finding(module=m, kind='file', target=p, name=name, size=sz, risk='medium',
                                   action='delete', detail=f'{tname} диска (глубокий поиск)'))
                if len(out) >= MAX_DEEP_FINDINGS:
                    _add_limit_note(out, m)
                    return


def _empty_dirs(root, budget, cap):
    """Найти пустые каталоги в root (обход в глубину, без рекурсии).

    Ограничения: глубина до 5, лимит cap находок, дедлайн budget;
    reparse-точки и имена из DEEP_ROOT_SKIP_NAMES пропускаются.
    Возвращает список путей пустых каталогов.
    """
    out = []
    stack = [(root, 0)]
    while stack:
        cur, depth = stack.pop()
        if len(out) >= cap or time.monotonic() > budget:
            break
        try:
            entries = list(os.scandir(fs.long_path(cur)))
        except OSError:
            continue
        if not entries:
            out.append(cur)
            continue
        if depth >= 5:
            continue
        for e in entries:
            try:
                if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                    continue
            except OSError:
                continue
            if e.name.lower() in DEEP_ROOT_SKIP_NAMES:
                continue
            stack.append((os.path.join(cur, e.name), depth + 1))
    return out


def _scan_empty_dirs(app, m, budget):
    """Найти пустые каталоги в AppData всех профилей — list[Finding] (M57).

    Использует _empty_dirs с лимитом MAX_EMPTY_DIR_FINDINGS; сам
    корень AppData не попадает в находки. Риск 'low', удаление —
    движком (delete).
    """
    out = []
    for prof in app.expander.profile_paths():
        for sub in ('AppData/Local', 'AppData/Roaming'):
            root = os.path.join(prof, *sub.split('/'))
            if not os.path.isdir(fs.long_path(root)) or is_protected_dir(root):
                continue
            for d in _empty_dirs(root, budget, MAX_EMPTY_DIR_FINDINGS):
                if os.path.normcase(d) == os.path.normcase(root):
                    continue
                out.append(Finding(module=m, kind='dir', target=d, name=os.path.basename(d), size=0,
                                   risk='low', action='delete', detail='пустой каталог (глубокий поиск)'))
    return out


def scan_deep_junk(app):
    """Глубокий поиск мусора и вернуть list[Finding] (M57).

    Комбинирует три прохода: пользовательские зоны, корни/Temp дисков
    и пустые каталоги. Все находки только обнаружение с action='delete',
    фактическое удаление выполняет движок; общий бюджет из _budget.
    """
    m = 'M57'
    out = []
    budget = _budget(app)
    _iter_zone(app, m, out, budget)
    _iter_drive_roots(app, m, out, budget)
    out.extend(_scan_empty_dirs(app, m, budget))
    return out
