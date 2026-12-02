import os
import time

from core import fs, scanutil, winapi
from core.consts import (JUNK_SEGMENTS, SHADER_CACHE_DIRS, UNINSTALL_KEYS)
from core.model import Finding
from modules.util import normalize_name, path_exists_expanded, similarity

NT = winapi.NT


def scan_junk_segments(app):
    """Найти мусорные сегменты в AppData — list[Finding] (M20).

    Делегирует scanutil.scan_dirs по JUNK_SEGMENTS во всех AppData
    (risk='low', updaters исключаются). Только обнаружение, удаление —
    движком по action='delete'.
    """
    roots = app.expander.all_appdata()
    return scanutil.scan_dirs(app, 'M20', roots, segments=JUNK_SEGMENTS, include_updaters=False,
                             risk='low', detail_prefix='мусорный сегмент')


def scan_shader_caches(app):
    """Найти кэши шейдеров GPU — list[Finding] (M21).

    Собирает каталоги из SHADER_CACHE_DIRS для каждого профиля и
    сканирует через scanutil.scan_root_list (risk='low'). Безопасно:
    кэши пересоздаются драйвером.
    """
    roots = []
    for prof in app.expander.profile_paths():
        for rel in SHADER_CACHE_DIRS:
            roots.append(os.path.join(prof, 'AppData', 'Local', *rel.split('/')))
    return scanutil.scan_root_list(app, 'M21', roots, risk='low', note='кэш шейдеров GPU')


def _installed_names(app):
    """Собрать нормализованные имена установленных программ.

    Читает DisplayName и InstallLocation из UNINSTALL_KEYS;
    возвращает множество normalize_name-имён для последующей
    проверки «сиротских» каталогов. Вне Windows — пустое множество.
    """
    names = set()
    if NT:
        from core import winregapi
        for key in UNINSTALL_KEYS:
            for sub in (winregapi.enum_keys(key) or []):
                disp = winregapi.query_value(f'{key}\\{sub}', 'DisplayName')
                if disp:
                    names.add(disp)
                loc = winregapi.query_value(f'{key}\\{sub}', 'InstallLocation')
                if loc:
                    names.add(os.path.basename(os.path.normpath(os.path.expandvars(loc))))
    return {normalize_name(n) for n in names if n}


def _running_exe_names():
    """Собрать нормализованные имена запущенных процессов.

    Использует снапшот процессов из modules.system; при ошибке
    возвращает пустое множество (каталоги активных программ не
    исключаются из проверки).
    """
    try:
        from modules.system import _process_snapshot
        return {normalize_name(p['name']) for p in _process_snapshot() if p['name']}
    except Exception:
        return set()


def scan_orphan_data(app):
    """Найти «сиротские» данные удалённых программ — list[Finding] (M22).

    Каталоги в AppData/ProgramData/Public/Documents, не связанные
    ни с установленной программой, ни с запущенным процессом, не
    входящие в system_known, не использовавшиеся 90+ дней и без
    exe/dll/sys-маркеров внутри. Помечаются risk='high'. Только
    чтение, удаление — движком (delete).
    """
    roots = app.expander.all_appdata()
    env = app.expander.build()['env']
    if env.get('PROGRAMDATA'):
        roots.append(env['PROGRAMDATA'])
    if env.get('PUBLIC'):
        roots.append(os.path.join(env['PUBLIC'], 'Documents'))
    installed = _installed_names(app)
    running = _running_exe_names()
    out = []
    from core.consts import UWP_BLOAT
    system_known = {'microsoft', 'windows', 'windowsapp', 'packages', 'google', 'adobe', 'mozilla',
                    'intel', 'nvidia', 'amd', 'python', 'nodejs', 'npm-cache', 'pip', 'docker',
                    'jetbrains', 'git', 'github', 'squirreltemp', 'connecteddevicesplatform',
                    'microsoft edge', 'edgeupdate', 'edgewebview', 'steam', 'valve', 'epicgames',
                    'riotgames', 'discord', 'telegram', 'spotify'}
    for root in roots:
        if not os.path.isdir(fs.long_path(root)):
            continue
        base = os.path.basename(root.rstrip('\\/')).lower()
        is_local = base == 'local'
        try:
            entries = list(os.scandir(fs.long_path(root)))
        except OSError:
            continue
        for e in entries:
            if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                continue
            name = e.name
            nname = normalize_name(name)
            if nname in system_known or nname in installed or nname in running:
                continue
            full = os.path.join(root, name)
            mtime = fs.oldest_time(full)
            age_days = (time.time() - mtime) / 86400
            if age_days < 90:
                continue
            if not _dir_has_app_marker(full):
                size, files, dirs, trunc = fs.dir_size(full, deadline=time.monotonic() + 60)
                out.append(Finding(module='M22', kind='dir', target=full, name=name, size=size,
                                   count=files + dirs, risk='high', action='delete',
                                   detail=f'нет установленного продукта, не использовался {int(age_days)} дней'
                                          + (' bomb-suspect' if trunc else '')))
    return out


def _dir_has_app_marker(path):
    """Проверить наличие признаков живого приложения в каталоге.

    Ищет файлы .exe/.dll/.sys в первом уровне; при ошибке доступа или
    более 60 записей считается «живым» (True) — безопаснее пропустить.
    Возвращает False только для каталогов без таких маркеров.
    """
    markers = ('.exe', '.dll', '.sys')
    try:
        it = os.scandir(fs.long_path(path))
    except OSError:
        return True
    with it:
        cnt = 0
        for e in it:
            cnt += 1
            if cnt > 60:
                return True
            if e.is_file(follow_symlinks=False):
                ext = os.path.splitext(e.name)[1].lower()
                if ext in markers:
                    return True
    return False


def scan_dev_caches(app):
    """Найти кэши инструментов разработки — list[Finding] (M26).

    Обходит DEV_CACHE_SPECS (pip, npm, JetBrains и др.); защищённые
    каталоги пропускаются, спецификации уровня 3 — только при
    app.level >= 3 (risk='medium'). Дополнительно ищет __pycache__
    через scan_pycache.
    """
    from core.consts import DEV_CACHE_SPECS
    out = []
    for spec in DEV_CACHE_SPECS:
        raw, lvl, note = spec
        p = os.path.expandvars(raw)
        if '%' in p or not p:
            continue
        p = os.path.normpath(p)
        if not os.path.isdir(fs.long_path(p)):
            continue
        if scanutil.is_protected_dir(p):
            continue
        if app.level < 3 and lvl == 3:
            continue
        size, files, dirs, trunc = fs.dir_size(p, deadline=time.monotonic() + 90)
        out.append(Finding(module='M26', kind='dir', target=p, name=raw, size=size, count=files + dirs,
                           risk='medium' if lvl == 3 else 'low', action='delete',
                           detail=note + (' bomb-suspect' if trunc else '')))
    out.extend(scan_pycache(app, module='M26'))
    return out


def scan_pycache(app, module='M26'):
    """Найти каталоги __pycache__ в профиле пользователя — list[Finding].

    Обходит USERPROFILE на глубину до 10, ищет имена из PYCACHE_NAMES,
    лимит 400 находок и дедлайны на обход. По умолчанию привязывается
    к M26; риск 'low' (кэш перегенерируется).
    """
    out = []
    roots = []
    env = app.expander.build()['env']
    if env.get('USERPROFILE'):
        roots.append(os.path.join(env['USERPROFILE']))
    seen = 0
    for root in roots:
        if not os.path.isdir(fs.long_path(root)):
            continue
        deadline = time.monotonic() + 60
        for kind, p, sz in fs.iter_tree(root, max_depth=10, deadline=deadline):
            if kind != 'dir':
                continue
            name = os.path.basename(p)
            from core.consts import PYCACHE_NAMES
            if name not in PYCACHE_NAMES:
                continue
            # v3.8.8: собственные __pycache__ проекта не предлагаются к
            # удалению — раньше движок отклонял их как self-protected, и в
            # сводке оставалась «ошибок: 1»; теперь на этапе скана они
            # исключаются (и не создаются вовсе: sys.dont_write_bytecode).
            from core import selfguard
            if selfguard.is_self_path(p):
                continue
            dsize, files, _, _ = fs.dir_size(p, deadline=time.monotonic() + 20)
            out.append(Finding(module=module, kind='dir', target=p, name=name, size=dsize, count=files,
                               risk='low', action='delete', detail='кэш Python/тестов'))
            seen += 1
            if seen > 400:
                return out
    return out


def scan_updater_leftovers(app):
    """Найти остатки обновлений — list[Finding] (M27).

    Через scanutil.scan_dirs с include_updaters=True ищет сегменты
    обновляторов в AppData/Program Files, плюс отдельные файлы с
    префиксами/суффиксами из UPDATER_FILE_* (старые дистрибутивы,
    бэкапы обновлений, risk='medium'). Удаление — движком.
    """
    roots = app.expander.all_appdata() + app.expander.program_dirs()
    out = scanutil.scan_dirs(app, 'M27', roots, segments=set(), include_updaters=True, risk='medium',
                             detail_prefix='остатки обновлений')
    for root in roots:
        if not os.path.isdir(fs.long_path(root)):
            continue
        try:
            it = os.scandir(fs.long_path(root))
        except OSError:
            continue
        with it:
            for e in it:
                if not e.is_file(follow_symlinks=False):
                    continue
                low = e.name.lower()
                from core.consts import UPDATER_FILE_PREFIX, UPDATER_FILE_SUFFIX
                if low.endswith(UPDATER_FILE_SUFFIX) or low.startswith(UPDATER_FILE_PREFIX):
                    full = os.path.join(root, e.name)
                    out.append(Finding(module='M27', kind='file', target=full, name=e.name,
                                       size=fs.fsize(full), risk='medium', action='delete',
                                       detail='старый дистрибутив/бэкап обновления'))
    return out
