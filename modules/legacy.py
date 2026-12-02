import fnmatch
import os
import re
import time

from core import expander, fs, winapi, winregapi
from core.consts import (LEGACY_DRIVE_EXTRACT_DIRS, LEGACY_JAVA_PATTERNS, LEGACY_JAVA_ROOTS,
                         LEGACY_MSOCACHE, LEGACY_NVM_ROOT, LEGACY_OFFICE_HINTS, LEGACY_PACKAGE_CACHE,
                         LEGACY_PACKAGE_CACHE_AGE_DAYS, LEGACY_PY_ROOT, LEGACY_SQUIRREL_GLOB,
                         LEGACY_SQUIRREL_PARENT, LEGACY_VENDOR_INSTALLER_SPECS, LEGACY_WINREAGENT,
                         LEGACY_WINREAGENT_AGE_DAYS, UNINSTALL_KEYS)
from core.model import Finding, human_size
from core.scanutil import is_protected_dir

NT = winapi.NT
VER_RE = re.compile(r'(\d+(?:[._]\d+)*)')


def _aged(path, days):
    """Проверить, что путь не использовался минимум days дней.

    Берёт самое старое время (fs.oldest_time) и сравнивает с порогом;
    возвращает True, если возраст не меньше days суток.
    """
    return (time.time() - fs.oldest_time(path)) >= days * 86400


def _env_path(template, env):
    """Развернуть %ПЕРЕМЕННЫЕ% в шаблоне пути.

    Подставляет переменные из env (от длинных к коротким, чтобы не
    портить вложенные имена), затем os.path.expandvars для остатков.
    Возвращает готовый путь.
    """
    out = template
    for k in sorted(env, key=len, reverse=True):
        out = out.replace('%' + k + '%', str(env[k]))
    if '%' in out:
        out = os.path.expandvars(out)
    return out


def _size(p, deadline_sec=60):
    """Посчитать размер каталога с дедлайном deadline_sec.

    Обёртка над fs.dir_size; возвращает кортеж
    (размер, файлы, каталоги, усечено_ли).
    """
    return fs.dir_size(p, deadline=time.monotonic() + deadline_sec)


def _ver_tuple(name):
    """Извлечь версию из имени как кортеж чисел.

    Ищет первую числовую группу вида 1.2.3 или 1_2_3; без совпадения
    возвращает пустой кортеж. Используется для сравнения версий.
    """
    m = VER_RE.search(str(name))
    return tuple(int(x) for x in m.group(1).replace('_', '.').split('.')) if m else ()


def _keep_newest(names):
    """Отобрать устаревшие версии, оставив новейшую в каждой группе.

    Группирует имена по «стему» (имя без версии); в группах с двумя
    и более версиями возвращает все, кроме максимальной.
    """
    groups = {}
    for n in names:
        v = _ver_tuple(n)
        if not v:
            continue
        stem = VER_RE.sub('', str(n), count=1).rstrip('-_. ').lower()
        groups.setdefault(stem, []).append((v, n))
    out = []
    for _stem, items in groups.items():
        if len(items) < 2:
            continue
        items.sort()
        keep = items[-1][1]
        out.extend(n for _v, n in items if n != keep)
    return out


def _office_installed():
    """Проверить, установлен ли Microsoft Office.

    Ищет LEGACY_OFFICE_HINTS в DisplayName всех веток UNINSTALL_KEYS.
    Возвращает True при находке; вне Windows — False.
    """
    if not NT:
        return False
    for key in UNINSTALL_KEYS:
        try:
            subs = winregapi.enum_keys(key) or []
        except Exception:
            continue
        for sub in subs:
            try:
                name = str(winregapi.query_value(f'{key}\\{sub}', 'DisplayName') or '')
            except Exception:
                name = ''
            low = name.lower()
            if any(h in low for h in LEGACY_OFFICE_HINTS):
                return True
    return False


def scan_legacy_versions(app):
    """Найти устаревшие версии и остатки — list[Finding] (M72).

    Проверяет распакованные драйверы в корнях дисков, вендорские
    каталоги из LEGACY_VENDOR_INSTALLER_SPECS, старые Java/Python/NVM,
    Electron-приложения (Squirrel), $WINDOWS.~BT, старый Package
    Cache и MSOCache без установленного Office. Смешанные действия:
    delete — движок удаляет, report — только уведомление с ручным
    удалением. Возрастные фильтры и защита is_protected_dir.
    """
    m = 'M72'
    out = []
    profiles = app.expander.profile_paths()
    env = app.expander.build()['env']
    for name, mode in LEGACY_DRIVE_EXTRACT_DIRS:
        for drive in expander.fixed_drives() or ['C:\\']:
            p = os.path.join(drive, name)
            if not os.path.isdir(fs.long_path(p)) or is_protected_dir(p) or not _aged(p, 30):
                continue
            size, files, dirs, _ = _size(p)
            out.append(Finding(module=m, kind='dir', target=p, name=name, size=size, count=files + dirs,
                               risk='medium' if mode == 'delete' else 'low',
                               action='delete' if mode == 'delete' else 'report',
                               detail='распакованные файлы установки драйвера (ГБ)' if mode == 'delete'
                                      else 'каталог Intel в корне диска — проверьте содержимое'))
    for template, age_days, risk, action, detail in LEGACY_VENDOR_INSTALLER_SPECS:
        base = _env_path(template, env)
        if not os.path.isdir(fs.long_path(base)) or not _aged(base, age_days):
            continue
        size, files, dirs, _ = _size(base)
        out.append(Finding(module=m, kind='dir', target=base, name=os.path.basename(base), size=size,
                           count=files + dirs, risk=risk, action=action, detail=detail))
    for root_t in LEGACY_JAVA_ROOTS:
        root = _env_path(root_t, env)
        if not os.path.isdir(fs.long_path(root)):
            continue
        try:
            names = [e.name for e in os.scandir(fs.long_path(root))
                     if any(fnmatch.fnmatch(e.name.lower(), pat) for pat in LEGACY_JAVA_PATTERNS)]
        except OSError:
            continue
        for old in _keep_newest(names):
            p = os.path.join(root, old)
            size, files, dirs, _ = _size(p, 30)
            out.append(Finding(module=m, kind='dir', target=p, name=old, size=size, count=files + dirs,
                               risk='medium', action='report',
                               detail='устаревшая версия Java — удалите через "Установка программ"'))
    for root_t in (LEGACY_PY_ROOT, LEGACY_NVM_ROOT):
        for base in ([root_t.replace('{PROFILE}', p) for p in profiles] if '{PROFILE}' in root_t
                     else [os.path.expandvars(root_t)]):
            if not os.path.isdir(fs.long_path(base)):
                continue
            try:
                names = [e.name for e in os.scandir(fs.long_path(base))]
            except OSError:
                continue
            for old in _keep_newest(names):
                p = os.path.join(base, old)
                size, files, dirs, _ = _size(p, 30)
                out.append(Finding(module=m, kind='dir', target=p, name=old, size=size, count=files + dirs,
                                   risk='medium', action='report',
                                   detail='устаревшая версия рантайма — удалите через деинсталлятор'))
    for prof in profiles:
        parent = LEGACY_SQUIRREL_PARENT.replace('{PROFILE}', prof)
        if not os.path.isdir(fs.long_path(parent)):
            continue
        try:
            entries = list(os.scandir(fs.long_path(parent)))
        except OSError:
            continue
        for e in entries:
            try:
                if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                    continue
                apps = [c.name for c in os.scandir(e.path)
                        if fnmatch.fnmatch(c.name.lower(), LEGACY_SQUIRREL_GLOB)]
            except OSError:
                continue
            for old in _keep_newest(apps):
                p = os.path.join(e.path, old)
                if not _aged(p, 30):
                    continue
                size, files, dirs, _ = _size(p, 30)
                out.append(Finding(module=m, kind='dir', target=p, name=old, size=size, count=files + dirs,
                                   risk='medium', action='delete',
                                   detail='старая версия Electron-приложения (Squirrel app-*)'))
    sd = env.get('SYSTEMDRIVE', 'C:')
    wr = os.path.join(sd + os.sep, LEGACY_WINREAGENT)
    if os.path.isdir(fs.long_path(wr)) and _aged(wr, LEGACY_WINREAGENT_AGE_DAYS):
        size, files, dirs, _ = _size(wr, 30)
        out.append(Finding(module=m, kind='dir', target=wr, name=LEGACY_WINREAGENT, size=size,
                           count=files + dirs, risk='medium', action='delete',
                           detail='остатки обновления Windows после успешного апгрейда'))
    pc = _env_path(LEGACY_PACKAGE_CACHE, env)
    if os.path.isdir(fs.long_path(pc)) and _aged(pc, LEGACY_PACKAGE_CACHE_AGE_DAYS):
        size, files, dirs, _ = _size(pc, 90)
        out.append(Finding(module=m, kind='dir', target=pc, name='Package Cache', size=size,
                           count=files + dirs, risk='medium', action='report',
                           detail=f'кэш установщиков {human_size(size)} старше года — удаление вручную '
                                  f'(влияет на починку и удаление программ)'))
    mso = os.path.join(sd + os.sep, LEGACY_MSOCACHE)
    if os.path.isdir(fs.long_path(mso)) and not _office_installed():
        size, files, dirs, _ = _size(mso, 30)
        out.append(Finding(module=m, kind='dir', target=mso, name=LEGACY_MSOCACHE, size=size,
                           count=files + dirs, risk='medium', action='report',
                           detail='MSOCache без установленного Office — можно удалить вручную'))
    return out
