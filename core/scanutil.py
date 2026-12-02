import fnmatch
import os
import time

from core import fs
from core.consts import (BROWSER_PATH_MARKERS, BROWSER_USERDATA_PROTECTED, JUNK_FILE_PATTERNS,
                         JUNK_SEGMENTS, PROTECTED_DIR_NAMES, UPDATER_DIRS)
from core.model import Finding


def is_junk_name(name, segments=None):
    """Проверить имя каталога на принадлежность к мусорным сегментам.

    Сравнение точное (без подстрок) со множеством JUNK_SEGMENTS или
    пользовательским набором segments. Возвращает True, если имя — типовой
    мусорный каталог (например, кэш/лог).
    """
    seg = segments or JUNK_SEGMENTS
    return name in seg


def is_browser_userdata(path):
    """Определить, указывает ли путь на защищённые данные профиля браузера.

    Проверяет наличие маркера браузера в пути (BROWSER_PATH_MARKERS) и
    защищённого подкаталога профиля (BROWSER_USERDATA_PROTECTED), например
    паролей/куков. Возвращает True — такие пути исключаются из очистки.
    """
    parts = [p.lower() for p in str(path).replace('/', '\\').split('\\') if p]
    low = '\\' + '\\'.join(parts) + '\\'
    if not any(m in low for m in BROWSER_PATH_MARKERS):
        return False
    for p in parts:
        if p in BROWSER_USERDATA_PROTECTED:
            return True
    return False


def is_protected_dir(path):
    """Проверить, содержит ли путь защищённый системный каталог.

    Каждый сегмент пути сравнивается с PROTECTED_DIR_NAMES без учёта
    регистра. Возвращает True, если путь проходит через защищённый каталог
    (граница безопасности: такие пути не сканируются и не удаляются).
    """
    parts = str(path).replace('/', '\\').split('\\')
    for p in parts:
        if p.lower() in PROTECTED_DIR_NAMES:
            return True
    return False


def scan_dirs(app, module, roots, segments=None, include_updaters=False, min_age_days=0,
              action='delete', risk='low', detail_prefix='', exclude=(), max_depth=None):
    """Просканировать корни на мусорные подкаталоги и собрать Finding-и.

    Ищет только каталоги: имя должно совпадать с segments (или JUNK_SEGMENTS)
    либо (при include_updaters) с UPDATER_DIRS. Пропускаются защищённые
    каталоги, reparse-точки, корни из exclude и объекты моложе min_age_days.
    Размер считается с дедлайном 120 c и лимитом глубины; при обрезке
    помечается 'bomb-suspect'. Возвращает список Finding с kind='dir'.
    """
    out = []
    seg = set(segments) if segments else JUNK_SEGMENTS
    for root in roots:
        root = str(root)
        if not os.path.isdir(fs.long_path(root)) or is_protected_dir(root):
            continue
        if any(str(e).lower() in root.lower() for e in exclude):
            continue
        deadline = time.monotonic() + app.settings.get('scan_timeout_sec', 180)
        try:
            it = os.scandir(fs.long_path(root))
        except OSError:
            continue
        with it:
            for e in it:
                full = os.path.join(root, e.name)
                try:
                    if not e.is_dir(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                if fs.is_reparse(e):
                    continue
                name = e.name
                matched = name in seg
                if not matched and include_updaters and name.lower() in {d.lower() for d in UPDATER_DIRS}:
                    matched = True
                if not matched:
                    continue
                if is_protected_dir(full):
                    continue
                if min_age_days and (time.time() - fs.oldest_time(full)) < min_age_days * 86400:
                    continue
                deadline2 = time.monotonic() + 120
                size, files, dirs, trunc = fs.dir_size(full, deadline=deadline2,
                                                       max_depth=max_depth or app.settings.get('max_depth', 48))
                out.append(Finding(module=module, kind='dir', target=full, name=name, size=size,
                                   count=files + dirs, risk=risk, action=action,
                                   detail=(detail_prefix or '') + (f' bomb-suspect' if trunc else '')))
        if time.monotonic() > deadline:
            continue
    return out


def scan_files(app, module, roots, patterns=JUNK_FILE_PATTERNS, min_age_days=0, action='delete',
               risk='low', detail_prefix='', min_size=0):
    """Просканировать деревья корней на мусорные файлы по glob-шаблонам.

    Обход через fs.iter_tree (глубина 6); файл отбирается, если имя совпадает
    с одним из patterns (fnmatch без учёта регистра), размер не меньше
    min_size и возраст не менее min_age_days. Возвращает список Finding
    с kind='file'; защищённые каталоги пропускаются.
    """
    out = []
    pats = list(patterns)
    for root in roots:
        root = str(root)
        if not os.path.isdir(fs.long_path(root)) or is_protected_dir(root):
            continue
        for kind, p, sz in fs.iter_tree(root, max_depth=6):
            if kind != 'file':
                continue
            name = os.path.basename(p)
            if not any(fnmatch.fnmatch(name.lower(), pat.lower()) for pat in pats):
                continue
            if min_size and sz < min_size:
                continue
            if min_age_days and (time.time() - fs.file_mtime(p)) < min_age_days * 86400:
                continue
            out.append(Finding(module=module, kind='file', target=p, name=name, size=sz, risk=risk, action=action,
                               detail=detail_prefix))
    return out


def scan_pattern_roots(app, module, root_specs, risk='low', action='delete', detail_prefix=''):
    """Собрать Finding-и для целых корневых каталогов по спецификациям.

    spec — строка с переменными окружения либо кортеж (путь, риск, detail);
    путь разворачивается через expandvars. Существующие и не защищённые
    каталоги целиком попадают в результат с размером (дедлайн 120 c).
    Возвращает список Finding с kind='dir'.
    """
    out = []
    for spec in root_specs:
        base = os.path.expandvars(spec[0]) if isinstance(spec, tuple) else os.path.expandvars(str(spec))
        r = spec[1] if isinstance(spec, tuple) and len(spec) > 1 else risk
        if not os.path.isdir(fs.long_path(base)):
            continue
        if is_protected_dir(base):
            continue
        size, files, dirs, trunc = fs.dir_size(base, deadline=time.monotonic() + 120)
        out.append(Finding(module=module, kind='dir', target=base, name=base, size=size, count=files + dirs,
                           risk=r, action=action,
                           detail=(detail_prefix or '') + (spec[2] if isinstance(spec, tuple) and len(spec) > 2 else '')))
    return out


def scan_root_list(app, module, roots, risk='low', action='delete', note='', keep_root=False):
    """Собрать Finding-и для списка корней: каталоги и подозрительные ссылки.

    Для каждого существующего пути: symlink/reparse-точка попадает как
    kind='symlink' (к удалению), обычный каталог — как kind='dir' с размером
    (дедлайн 180 c) и пометкой 'bomb-suspect' при обрезке обхода.
    v3.7 keep_root=True: сам корень НЕ является находкой (системный каталог
    с особым ACL — удалять его нельзя, инцидент M11 0/1 в 3.6); находками
    становятся только его ПОДКАТАЛОГИ и файлы. Возвращает список Finding.
    """
    out = []
    for root in roots:
        root = str(root)
        if not os.path.exists(fs.long_path(root)):
            continue
        if os.path.islink(root) or fs.is_reparse(root):
            out.append(Finding(module=module, kind='symlink', target=root, name=os.path.basename(root),
                               risk=risk, action='delete', detail=note + ' link'))
            continue
        if keep_root:
            # v3.7: чистим содержимое, корень остаётся (системный ACL).
            try:
                entries = list(os.scandir(fs.long_path(root)))
            except OSError:
                continue
            for e in entries:
                p = os.path.join(root, e.name)
                if e.is_dir(follow_symlinks=False) and not e.is_symlink():
                    size, files, dirs, trunc = fs.dir_size(p, deadline=time.monotonic() + 120)
                    out.append(Finding(module=module, kind='dir', target=p, name=e.name, size=size,
                                       count=files + dirs, risk=risk, action=action,
                                       detail=note + (' bomb-suspect' if trunc else '') + ' (каталог оставить)'))
                elif e.is_file(follow_symlinks=False):
                    out.append(Finding(module=module, kind='file', target=p, name=e.name,
                                       size=fs.fsize(p), risk=risk, action=action, detail=note))
            continue
        size, files, dirs, trunc = fs.dir_size(root, deadline=time.monotonic() + 180)
        out.append(Finding(module=module, kind='dir', target=root, name=os.path.basename(root), size=size,
                           count=files + dirs, risk=risk, action=action, detail=note + (' bomb-suspect' if trunc else '')))
    return out


def scan_files_list(app, module, files, risk='low', action='delete', note=''):
    """Собрать Finding-и для явно заданного списка файлов.

    Проверяет существование каждого файла через fs.is_file; несуществующие
    молча пропускаются. Возвращает список Finding с kind='file', реальным
    размером и заметкой note в detail.
    """
    out = []
    for p in files:
        if not fs.is_file(p):
            continue
        out.append(Finding(module=module, kind='file', target=p, name=os.path.basename(p), size=fs.fsize(p),
                           risk=risk, action=action, detail=note))
    return out
