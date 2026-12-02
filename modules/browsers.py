import os
import re
import time

from core import fs, scanutil, winapi
from core.consts import (BROWSER_APP_LOCAL, BROWSER_APP_MACHINE, BROWSER_DOWNLOAD_TEMP_EXTS,
                         BROWSER_LEVEL_JUNK, BROWSER_PROCESS_NAMES, BROWSER_SNAPSHOT_DIR,
                         BROWSER_VERSION_RE_RAW, CHROMIUM_BROWSERS, CHROMIUM_CACHE_SEGS,
                         DOWNLOADS_REG_KEY, DOWNLOADS_REG_VALUE, FIREFOX_BROWSERS, FIREFOX_CACHE_SEGS)
from core.model import Finding

NT = winapi.NT
VERSION_RE = re.compile(BROWSER_VERSION_RE_RAW)
MAX_BROWSER_FINDINGS = 4000
DOWNLOAD_PART_AGE_DAYS = 3


def is_protected_profile_item(path):
    """Проверить, является ли путь пользовательскими данными браузера.

    Обёртка над scanutil.is_browser_userdata: такие пути (пароли,
    закладки, история) никогда не попадают в находки на удаление.
    """
    return scanutil.is_browser_userdata(path)


def _running_browser_names():
    """Собрать имена запущенных браузеров через снапшот процессов.

    Сравнивает имена процессов с BROWSER_PROCESS_NAMES (без учёта
    расширения). При недоступности списка процессов возвращает пустое
    множество — тогда кэши не помечаются как «отложены».
    """
    try:
        from modules.system import _process_snapshot
        names = set()
        for p in _process_snapshot():
            n = p['name'].lower()
            for b in BROWSER_PROCESS_NAMES:
                if n == b or n.startswith(b.replace('.exe', '')):
                    names.add(n.rsplit('.', 1)[0])
        return names
    except Exception:
        return set()


def chromium_profile_roots(base, ud_name):
    """Собрать корни профилей Chromium-браузера в base.

    При заданном ud_name (User Data) возвращает подкаталоги профилей,
    исключая снапшоты, Crashpad, кэши шейдеров и прочие служебные
    каталоги; иначе — подкаталоги самого base. Reparse-точки
    пропускаются. Возвращает список путей.
    """
    if not os.path.isdir(fs.long_path(base)):
        return []
    roots = [base]
    if ud_name:
        ud = os.path.join(base, ud_name)
        if os.path.isdir(fs.long_path(ud)):
            roots = [ud]
            try:
                for e in os.scandir(fs.long_path(ud)):
                    if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                        continue
                    if e.name in (BROWSER_SNAPSHOT_DIR, 'Crashpad', 'BrowserMetrics', 'GrShaderCache',
                                  'ShaderCache', 'GraphiteDawnCache', 'DawnCache', 'Temp', 'Old',
                                  'TempState', 'component_crx_cache', 'PKPHashesData', 'Browser Data'):
                        continue
                    roots.append(os.path.join(ud, e.name))
            except OSError:
                pass
    else:
        try:
            subs = []
            for e in os.scandir(fs.long_path(base)):
                if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                    continue
                subs.append(os.path.join(base, e.name))
            if subs:
                roots = subs
        except OSError:
            pass
    return roots


def iter_chromium_roots(app):
    """Итератор (имя_браузера, корень_профиля) для всех Chromium-браузеров.

    Обходит профили пользователей и каталоги CHROMIUM_BROWSERS;
    несуществующие корни отбрасываются внутри chromium_profile_roots.
    """
    for prof in app.expander.profile_paths():
        local = os.path.join(prof, 'AppData', 'Local')
        for rel, bname, ud_name in CHROMIUM_BROWSERS:
            base = os.path.join(local, *rel.split('/'))
            for root in chromium_profile_roots(base, ud_name):
                yield bname, root


def iter_firefox_roots(app):
    """Итератор (имя_браузера, путь, имя_профиля) для Firefox-семейства.

    Обходит Profiles каждого профиля пользователя из FIREFOX_BROWSERS,
    отдаёт только реальные каталоги (без reparse-точек).
    """
    for prof in app.expander.profile_paths():
        roaming = os.path.join(prof, 'AppData', 'Roaming')
        for rel, bname in FIREFOX_BROWSERS:
            base = os.path.join(roaming, *rel.split('/'), 'Profiles')
            if not os.path.isdir(fs.long_path(base)):
                continue
            try:
                for e in os.scandir(fs.long_path(base)):
                    if e.is_dir(follow_symlinks=False) and not fs.is_reparse(e):
                        yield bname, os.path.join(base, e.name), e.name
            except OSError:
                pass


def _finding(out, module, target, name, size, count, risk, detail, action='delete'):
    """Добавить Finding в список с защитами и лимитом.

    Отбрасывает пути пользовательских данных браузера (пароли/закладки),
    останавливает наполнение после MAX_BROWSER_FINDINGS. Возвращает
    False, когда достигнут лимит (сигнал прервать обход), иначе True.
    """
    if len(out) >= MAX_BROWSER_FINDINGS:
        return False
    if is_protected_profile_item(target):
        return True
    out.append(Finding(module=module, kind='dir', target=target, name=name, size=size, count=count,
                       risk=risk, action=action, detail=detail))
    return True


def _profile_caches(app, out, running):
    """Найти кэши профилей Chromium и Firefox (M77).

    Для каждого сегмента кэша считает размер с дедлайном 60 с;
    работающие браузеры помечаются в detail как «отложены».
    Прекращает обход при достижении лимита находок.
    """
    m = 'M77'
    for bname, root in iter_chromium_roots(app):
        note = f'{bname}: работает — часть кэша отложена' if bname.lower() in running else bname
        for seg in CHROMIUM_CACHE_SEGS:
            d = os.path.join(root, *seg.split('/'))
            if not os.path.isdir(fs.long_path(d)):
                continue
            size, files, _, trunc = fs.dir_size(d, deadline=time.monotonic() + 60)
            if not _finding(out, m, d, seg, size, files, 'low', f'{note}: кэш профиля'
                            + (' bomb-suspect' if trunc else '')):
                return
    for bname, pd, _pname in iter_firefox_roots(app):
        note = f'{bname}: работает — часть кэша отложена' if bname.lower() in running else bname
        for seg in FIREFOX_CACHE_SEGS:
            d = os.path.join(pd, seg)
            if not os.path.isdir(fs.long_path(d)):
                continue
            size, files, _, trunc = fs.dir_size(d, deadline=time.monotonic() + 60)
            if not _finding(out, m, d, seg, size, files, 'low', f'{note}: кэш профиля'
                            + (' bomb-suspect' if trunc else '')):
                return


def _browser_level_junk(app, out):
    """Найти мусор уровня браузера: каталоги из BROWSER_LEVEL_JUNK (M77).

    Old (резервная копия профиля) и Temp (временные файлы обновления)
    маркируются risk='medium', прочее — 'low'. Пользовательские данные
    защищены через is_protected_profile_item.
    """
    m = 'M77'
    for bname, root in iter_chromium_roots(app):
        for junk in BROWSER_LEVEL_JUNK:
            d = os.path.join(root, junk)
            if not os.path.isdir(fs.long_path(d)) or is_protected_profile_item(d):
                continue
            size, files, _, trunc = fs.dir_size(d, deadline=time.monotonic() + 60)
            risk = 'medium' if junk in ('Old', 'Temp') else 'low'
            label = 'старая резервная копия профиля' if junk == 'Old' else (
                'временные файлы обновления' if junk == 'Temp' else 'мусор уровня браузера')
            if not _finding(out, m, d, junk, size, files, risk,
                            f'{bname}: {label}' + (' bomb-suspect' if trunc else '')):
                return


def _version_dirs(p):
    """Собрать подкаталоги-версии (например, 120.0.6099.130) в каталоге p.

    Отбирает только имена, совпадающие с VERSION_RE; reparse-точки
    пропускаются. Возвращает список имён каталогов.
    """
    try:
        versions = []
        for e in os.scandir(fs.long_path(p)):
            if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                continue
            if VERSION_RE.match(e.name):
                versions.append(e.name)
    except OSError:
        return []
    return versions


def _emit_old_versions(out, m, p, bname):
    """Добавить находки на старые версии в каталоге p браузера bname.

    Сортирует версии численно; все, кроме последней, получают Finding
    с risk='medium' и удалением через движок. Возвращает False при
    достижении лимита находок, иначе True.
    """
    versions = _version_dirs(p)
    if len(versions) < 2:
        return True
    versions.sort(key=lambda v: tuple(int(x) for x in v.split('.')))
    for old in versions[:-1]:
        d = os.path.join(p, old)
        size, files, _, trunc = fs.dir_size(d, deadline=time.monotonic() + 90)
        if not _finding(out, m, d, old, size, files, 'medium',
                        f'{bname}: старая версия {old} (актуальна {versions[-1]})'
                        + (' bomb-suspect' if trunc else '')):
            return False
    return True


def _old_versions(app, out):
    """Найти старые версии браузеров в AppData и машинных каталогах (M77).

    Обходит BROWSER_APP_LOCAL (пользовательские) и BROWSER_APP_MACHINE
    (системные, с expandvars; нераскрытые переменные пропускаются).
    Прекращает работу при достижении лимита находок.
    """
    m = 'M77'
    for prof in app.expander.profile_paths():
        local = os.path.join(prof, 'AppData', 'Local')
        for rel, bname in BROWSER_APP_LOCAL:
            p = os.path.join(local, *rel.split('/'))
            if os.path.isdir(fs.long_path(p)) and not _emit_old_versions(out, m, p, bname):
                return
    for raw, bname in BROWSER_APP_MACHINE:
        p = os.path.expandvars(raw)
        if '%' in p or not os.path.isdir(fs.long_path(p)):
            continue
        if not _emit_old_versions(out, m, p, bname):
            return


def _old_snapshots(app, out):
    """Найти старые снапшоты профилей Chromium (M77).

    В каталоге BROWSER_SNAPSHOT_DIR каждого браузера оставляет только
    последний (по сортировке имён) снапшот, остальные помечаются
    risk='medium' к удалению. Пропускает reparse-точки.
    """
    m = 'M77'
    for prof in app.expander.profile_paths():
        local = os.path.join(prof, 'AppData', 'Local')
        for rel, bname, ud_name in CHROMIUM_BROWSERS:
            if not ud_name:
                continue
            snap = os.path.join(local, *rel.split('/'), ud_name, BROWSER_SNAPSHOT_DIR)
            if not os.path.isdir(fs.long_path(snap)):
                continue
            try:
                subs = [e.name for e in os.scandir(fs.long_path(snap))
                        if e.is_dir(follow_symlinks=False) and not fs.is_reparse(e)]
            except OSError:
                continue
            if len(subs) < 2:
                continue
            subs.sort()
            for old in subs[:-1]:
                d = os.path.join(snap, old)
                size, files, _, trunc = fs.dir_size(d, deadline=time.monotonic() + 60)
                if not _finding(out, m, d, old, size, files, 'medium',
                                f'{bname}: старый снапшот профиля ({old})'
                                + (' bomb-suspect' if trunc else '')):
                    return


def _old_firefox_profiles(app, out):
    """Найти старые копии профилей Firefox (M77).

    Ищет каталоги в Profiles с суффиксами .old/.previous/.orig —
    резервные копии профиля; помечает их risk='medium' к удалению.
    """
    m = 'M77'
    for prof in app.expander.profile_paths():
        roaming = os.path.join(prof, 'AppData', 'Roaming')
        for rel, bname in FIREFOX_BROWSERS:
            base = os.path.join(roaming, *rel.split('/'), 'Profiles')
            if not os.path.isdir(fs.long_path(base)):
                continue
            try:
                for e in os.scandir(fs.long_path(base)):
                    if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                        continue
                    if not e.name.lower().endswith(('.old', '.previous', '.orig')):
                        continue
                    d = os.path.join(base, e.name)
                    size, files, _, trunc = fs.dir_size(d, deadline=time.monotonic() + 60)
                    if not _finding(out, m, d, e.name, size, files, 'medium',
                                    f'{bname}: старая копия профиля ({e.name})'
                                    + (' bomb-suspect' if trunc else '')):
                        return
            except OSError:
                continue


def _downloads_dir(app):
    """Определить фактический каталог загрузок пользователя.

    Сначала пробует значение реестра (DOWNLOADS_REG_KEY/VALUE), затем
    Downloads каждого профиля. Возвращает первый существующий путь
    или пустую строку.
    """
    cands = []
    if NT:
        try:
            from core import winregapi
            v = winregapi.query_value(DOWNLOADS_REG_KEY, DOWNLOADS_REG_VALUE)
            if v:
                cands.append(os.path.expandvars(v))
        except Exception:
            pass
    for prof in app.expander.profile_paths():
        cands.append(os.path.join(prof, 'Downloads'))
    for c in cands:
        if c and '%' not in c and os.path.isdir(fs.long_path(c)):
            return c
    return ''


def _temp_downloads(app, out):
    """Найти незавершённые загрузки в каталоге Downloads (M77).

    Файлы с расширениями из BROWSER_DOWNLOAD_TEMP_EXTS (.crdownload,
    .part и др.) старше DOWNLOAD_PART_AGE_DAYS дней получают Finding
    risk='low' с action='delete'; свежие загрузки не трогаются.
    """
    m = 'M77'
    d = _downloads_dir(app)
    if not d:
        return
    cutoff = time.time() - DOWNLOAD_PART_AGE_DAYS * 86400
    try:
        it = os.scandir(fs.long_path(d))
    except OSError:
        return
    with it:
        for e in it:
            try:
                if not e.is_file(follow_symlinks=False):
                    continue
                # v3.7.5: reparse-точки отсеиваются ДО DirEntry.stat()
                # (access violation на App Execution Aliases, см. winapi.is_reparse)
                if fs.is_reparse(e):
                    continue
                ext = os.path.splitext(e.name)[1].lower()
                if ext not in BROWSER_DOWNLOAD_TEMP_EXTS:
                    continue
                if e.stat(follow_symlinks=False).st_mtime > cutoff:
                    continue
            except OSError:
                continue
            full = os.path.join(d, e.name)
            if len(out) >= MAX_BROWSER_FINDINGS:
                return
            out.append(Finding(module=m, kind='file', target=full, name=e.name, size=fs.fsize(full),
                               risk='low', action='delete',
                               detail=f'незавершённая загрузка старше {DOWNLOAD_PART_AGE_DAYS} дней'))


def scan_browsers(app):
    """Сканировать браузеры и вернуть list[Finding] (M77).

    Последовательно ищет кэши профилей, мусор уровня браузера, старые
    версии, снапшоты и копии профилей Firefox, незавершённые загрузки.
    Пользовательские данные защищены, лимит MAX_BROWSER_FINDINGS;
    удаление выполняет движок (action='delete').
    """
    out = []
    running = _running_browser_names()
    _profile_caches(app, out, running)
    _browser_level_junk(app, out)
    _old_versions(app, out)
    _old_snapshots(app, out)
    _old_firefox_profiles(app, out)
    _temp_downloads(app, out)
    return out
