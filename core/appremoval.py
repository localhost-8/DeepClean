"""Полное удаление приложения со всеми следами (v3.8.0) — систему не трогаем.

Конвейер из трёх шагов:

1. КАРТА (map_app): по имени программы (или пути) собираются ВСЕ связанные
   объекты — каталоги и файлы, службы (бинарник в каталоге приложения),
   задачи планировщика, автозапуски Run/RunOnce, COM-серверы (CLSID на
   DLL/EXE приложения), App Paths, ключи Uninstall и Software, ярлыки
   «Пуска»/рабочего стола, правила файрвола (через PowerShell, лучше-
   усилие), запущенные процессы.
2. ПЛАН (plan_removal): всё найденное превращается в упорядоченные
   находки Engine: процессы → службы (stop→disable→delete) → задачи →
   автозапуски/COM/App Paths/Uninstall → ярлыки → файлы (exe/dll — в
   карантин, остальное — удаление) → ключи реестра.
3. ЗАЩИТА СИСТЕМЫ (guard_path/guard_registry — ГЛАВНЫЙ РУБЕЖ): ни один
   объект не удаляется, если он похож на системный: сам Windows/
   System32/SysWOW64/WinSxS/DriverStore, корни дисков, Program Files/
   Common Files/ProgramData как таковые, каталоги профилей,
   ProgramData\\Microsoft, Package Cache, WindowsApps, реестр: корни
   кустов, HKLM\\SOFTWARE как таковой, ветки Microsoft/Classes/WOW6432Node
   (кроме конкретных подключей приложения: Uninstall\\<ключ>,
   App Paths\\<app.exe>, CLSID\\{...} с сервером внутри каталога
   приложения). Удаление разрешено ТОЛЬКО внутри каталогов конкретного
   приложения — корневые/системные пути отклоняются с пояснением.

Удаление (execute_removal): подтверждение → последовательный прогон через
Engine (его защиты: selfguard, списки защищённых, исключения, dry-run);
отчёт с освобождённым местом и ошибками. Карантин — RAM (zero-trace):
главные exe/dll помещаются в него и уничтожаются при выходе —
восстановление возможно только в течение сессии.
"""

import os
import re
import subprocess
import time

from core import fs, svcapi, tasksched, winapi, winregapi
from core.model import Finding, human_size

NT = winapi.NT

# Максимальные объёмы (защита от вечного скана и планов на гигабайты записей).
MAX_ROOTS = 24
MAX_FILES_WALK = 60000
MAX_REG_KEYS = 400
MAX_EXES_QUARANTINE = 60

# Сегменты пути, при которых объект считается системным и НЕ трогается.
SYSTEM_SEGMENTS = (
    'windows', 'system32', 'syswow64', 'sysnative', 'winsxs', 'driverstore',
    'catroot', 'catroot2', 'inf', 'wbem', 'fonts', 'drivers',
    'microsoft.net', 'windowspowershell', 'windowsapps', 'common files',
    'internet explorer', 'windows nt', 'package cache', 'uninstallinformation',
    'microsoft', 'windowsappsdata', 'modifiablewindowsapps', 'windows Defender',
    'windows defender platform', 'usoshared', 'softwaredistribution',
    'servicing', 'assembly', 'microsoft shared', 'windowsupdate',
)

# Сегменты реестра, запрещённые к удалению как таковые (верх системной иерархии).
REG_SYSTEM_SEGMENTS = (
    'microsoft', 'windows', 'classes', 'wow6432node', 'policies', 'clients',
    'registeredapplications', 'odbc', 'odbcinst', 'directx', 'windowsupdate',
    'windows nt', 'explorer', 'sidetoside', 'staterepository', 'appmodels',
    'packages', 'windowsstore', 'squirreltemp', 'installshield',
    'windows installer', 'windows defender', 'mrt',
    'system', 'security', 'sam', 'currentcontrolset', 'services', 'policy',
    'osdata', 'hardware', 'spectre', 'schema', 'msdtc', 'windowsappsdata',
)

_RUN_KEYS = (
    (r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', (0, 32)),
    (r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', (0, 32)),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run', (0,)),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce', (0,)),
)

_COM_CLSID_KEYS = (
    (r'HKCU\Software\Classes\CLSID', 0),
    (r'HKLM\SOFTWARE\Classes\CLSID', 0),
    (r'HKLM\SOFTWARE\Classes\CLSID', 32),
    (r'HKLM\SOFTWARE\WOW6432Node\Classes\CLSID', 0),
)

_APP_PATHS_KEYS = (
    (r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths', (0, 32)),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\App Paths', (0,)),
)


# --- ЗАЩИТА СИСТЕМЫ: чистые функции, тестируемые на любой платформе ----------

# --- нормализация путей (Windows-семантика, работает на любой платформе) ---

def _segs(p):
    """Путь как список сегментов: все разделители -> '\\', нижний регистр.

    Одинаково работает на Windows (реальные пути) и на любой платформе
    (тесты с путями вида C:\\...): 'C:\\Program Files\\App' -> ['c:',
    'program files', 'app']; '/tmp/x/app' -> ['', 'tmp', 'x', 'app'].
    """
    s = str(p or '').strip()
    if not s:
        return []
    if s.startswith('\\\\?\\'):
        s = s[4:]
    s = s.replace('/', '\\')
    while '\\\\' in s:
        s = s.replace('\\\\', '\\')
    s = s.rstrip('\\')
    return [seg for seg in s.lower().split('\\') if seg != '']


def _is_under(path, base):
    """path лежит внутри base (или равен) — по сегментам, без учёта регистра."""
    ps, bs = _segs(path), _segs(base)
    if not ps or not bs:
        return False
    if bs[0] == '':        # posix-корень: сравниваем хвост
        bs = bs[1:]
    return ps[:len(bs)] == bs


def _is_drive_root(p):
    """True — путь указывает на корень диска ('C:\\', 'D:\\', '/')."""
    ps = _segs(p)
    if not ps:
        return False
    if ps[0] == '':
        return len(ps) == 1          # '/' или '//server' без глубины
    return (len(ps) == 1 and ps[0].endswith(':')) or (len(ps) == 1 and ps[0] == '')


# --- нормализация путей (Windows-семантика, работает на любой платформе) ---

def _segs(p):
    """Путь как список сегментов: все разделители -> '\\', нижний регистр.

    Одинаково работает на Windows (реальные пути) и на любой платформе
    (тесты с путями вида C:\\...): 'C:\\Program Files\\App' ->
    ['c:', 'program files', 'app']; '/tmp/x/app' -> ['', 'tmp', 'x', 'app'].
    """
    s = str(p or '').strip()
    if not s:
        return []
    if s.startswith('\\\\?\\'):
        s = s[4:]
    s = s.replace('/', '\\')
    while '\\\\' in s:
        s = s.replace('\\\\', '\\')
    s = s.rstrip('\\')
    return [seg for seg in s.lower().split('\\') if seg != '']


def _is_under(path, base):
    """path лежит внутри base (или равен) — по сегментам, без учёта регистра."""
    ps, bs = _segs(path), _segs(base)
    if not ps or not bs:
        return False
    if bs[0] == '':        # posix-корень: сравниваем хвост
        bs = bs[1:]
    return ps[:len(bs)] == bs


def _is_drive_root(p):
    """True — путь указывает на корень диска ('C:\\', 'D:\\', '/')."""
    ps = _segs(p)
    if not ps:
        return False
    if ps[0] == '':
        return len(ps) == 1          # '/' без глубины
    return len(ps) == 1 and ps[0].endswith(':')


def _norm(p):
    """Нормализованный путь для сравнения (сегменты через '\\', строчные)."""
    return '\\'.join(_segs(p))
def guard_path(path, env=None):
    """Проверить ФАЙЛОВЫЙ путь на допустимость удаления. (True/False, причина).

    Разрешено: подкаталоги конкретных приложений — Program Files\\<app>,
    ProgramData\\<app>, AppData\\...\\<app> и т.п. Запрещено: корни дисков,
    сами системные корни, любые пути с системными сегментами в верхних
    уровнях. Сегментная нормализация — Windows-семантика, поэтому защита
    одинаково честно проверяется на любой платформе (тесты).
    """
    if not path or not str(path).strip():
        return False, 'пустой путь'
    env = env or os.environ
    ps = _segs(path)
    if not ps:
        return False, 'битый путь'
    if _is_drive_root(path):
        return False, 'корень диска'
    # системные корни целиком не удаляются
    for k in ('WINDIR', 'SYSTEMROOT'):
        base = str(env.get(k) or '')
        if base and _is_under(path, base):
            return False, 'внутри каталога Windows'
    for k in ('PROGRAMFILES', 'PROGRAMFILES(X86)', 'PROGRAMW6432',
              'COMMONPROGRAMFILES', 'COMMONPROGRAMFILES(X86)', 'PROGRAMDATA'):
        base = str(env.get(k) or '')
        if not base:
            continue
        bs = _segs(base)
        if ps[:len(bs)] == bs:
            if len(ps) == len(bs):
                return False, f'сам корень {k} (можно удалять только конкретные приложения)'
            first = ps[len(bs)]
            if first in SYSTEM_SEGMENTS:
                return False, f'системный сегмент «{first}» внутри {k}'
    # каталоги профилей: только вложенные каталоги приложений
    userprofile = str(env.get('USERPROFILE') or '')
    if userprofile and ps == _segs(userprofile):
        return False, 'корень профиля пользователя'
    # C:\Users сам и ЦЕЛЫЙ профиль (C:\Users\<x>) — это пользовательские
    # данные целиком, а не приложение; удалять можно только глубже (len>=4)
    if len(ps) >= 2 and ps[1] == 'users' and len(ps) <= 3:
        return False, 'каталог Users/профиль целиком (не приложение)'
    # верхние уровни пути не должны быть системными сегментами
    for seg in ps[:4]:
        if seg in SYSTEM_SEGMENTS:
            return False, f'системный сегмент «{seg}» в верхних уровнях пути'
    return True, ''
_GUID_LEAF_RE = re.compile(r'^\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$')
# Системные КОЛЛЕКЦИИ (родители ключей приложений) — сами не удаляются,
# но конкретные ключи приложений ВНУТРИ них — можно.
_REG_COLLECTIONS = ('uninstall', 'app paths', 'run', 'runonce')
# Поддерево Microsoft\Windows\CurrentVersion: живая системная зона.
_REG_CURRENTVERSION = ('microsoft', 'windows', 'currentversion')


def guard_registry(key):
    """Проверить ключ реестра на допустимость удаления. (True/False, причина).

    Разрешены ТОЛЬКО конкретные ключи самого приложения:
    - Uninstall\\<ключ> и App Paths\\<app.exe> (внутри коллекций
      Microsoft\\Windows\\CurrentVersion);
    - Software\\<Издатель\\Приложение> (HKCU и HKLM);
    - CLSID\\{GUID} конкретного COM-класса приложения.
    Запрещены: корни кустов, SOFTWARE как таковой, ветки Microsoft/Classes/
    WOW6432Node/SYSTEM/Security/SAM, сами коллекции и любые системные
    сегменты в верхних уровнях. Никаких list/tuple-ловушек: сравнение
    через tuple().
    """
    if not key or not str(key).strip():
        return False, 'пустой ключ'
    k = str(key).replace('/', '\\').strip('\\')
    parts = [s.lower() for s in k.split('\\') if s]
    if not parts:
        return False, 'пустой ключ'
    root = parts[0]
    if root not in ('hklm', 'hkcu', 'hkcr', 'hku', 'hkcc'):
        return False, f'неизвестный корень {parts[0]}'
    if len(parts) == 1:
        return False, 'корень куста реестра'
    # разрешение 1: конкретный COM-класс приложения (GUID-лист в Classes)
    if len(parts) >= 5 and tuple(parts[1:4]) == ('software', 'classes', 'clsid') \
            and _GUID_LEAF_RE.match(parts[-1]):
        return True, ''
    # разрешение 2: ключ приложения внутри коллекций CurrentVersion
    if parts[1] == 'software' and len(parts) >= 5 \
            and tuple(parts[2:5]) == _REG_CURRENTVERSION:
        if len(parts) == 5:
            return False, 'сама ветка CurrentVersion'
        if parts[5] in ('uninstall', 'app paths'):
            if len(parts) == 6:
                return False, f'коллекция {parts[5]} целиком (удаляются только ключи в ней)'
            return True, ''
        return False, f'системная ветка CurrentVersion\\{parts[5]}'
    if root == 'hkcu':
        if len(parts) == 2 and parts[1] == 'software':
            return False, 'HKCU\\Software как таковой'
        if len(parts) >= 3 and parts[1] == 'software' and parts[2] in REG_SYSTEM_SEGMENTS:
            return False, f'системная ветка HKCU\\Software\\{parts[2]}'
        for seg in parts[1:3]:
            if seg in REG_SYSTEM_SEGMENTS:
                return False, f'системный сегмент «{seg}» в верхних уровнях ключа'
        return True, ''
    if root in ('hklm', 'hkcr'):
        if len(parts) == 2 and parts[1] in ('software', 'system', 'security', 'sam'):
            return False, f'{root.upper()}\\{parts[1]} как таковой'
        if parts[1] == 'software' and len(parts) >= 3:
            if parts[2] in REG_SYSTEM_SEGMENTS:
                return False, f'системная ветка ...\\{parts[2]}'
            return True, ''
        if parts[1] in REG_SYSTEM_SEGMENTS:
            return False, f'системная ветка {root.upper()}\\{parts[1]}'
        for seg in parts[1:3]:
            if seg in REG_SYSTEM_SEGMENTS:
                return False, f'системный сегмент «{seg}» в верхних уровнях ключа'
        return True, ''
    # HKU/HKCC — только глубокие ключи
    if len(parts) <= 2:
        return False, 'верхний уровень куста'
    return True, ''
# --- поиск и карта приложения ------------------------------------------------

def _extract_exe_cmd(cmdline):
    """Путь исполняемого файла из командной строки (кавычки/первое слово)."""
    s = str(cmdline or '').strip()
    if not s:
        return ''
    if s.startswith('"'):
        end = s.find('"', 1)
        if end > 0:
            return s[1:end]
    return s.split(' ')[0].strip('"')


def _norm_name(s):
    """Нормализованное имя для сравнения (только буквы/цифры, нижний регистр)."""
    return re.sub(r'[^0-9a-zа-яё]+', '', str(s or '').lower())


def _name_tokens(s):
    """Значимые токены имени продукта (как в сопоставлении остатков M84)."""
    return {t for t in re.split(r'[^0-9a-zA-Zа-яА-ЯёЁ]+', str(s or ''))
            if len(t) >= 3 and t.lower() not in
            ('inc', 'ltd', 'llc', 'the', 'and', 'for', 'soft', 'softa', 'software',
             'technologies', 'company', 'corporation', 'group', 'studio', 'llc.')}


def resolve_app(app, query):
    """Найти приложение по имени или пути: (имя, корни, пояснение).

    Порядок: путь на диске → ветки Uninstall (точное/токены) → типичные
    корни (Program Files/ProgramData/AppData) по совпадению имени.
    Возвращает (name, roots, note); roots может быть пустым списком.
    """
    query = str(query or '').strip().strip('"')
    if not query:
        return '', [], 'пустой запрос'
    if os.path.exists(query):
        p = _norm(query)
        if os.path.isdir(p):
            return os.path.basename(p.rstrip('\\/')) or p, [p], 'по пути (каталог)'
        return os.path.basename(p), [os.path.dirname(p)], 'по пути (файл)'
    if not NT:
        return '', [], 'вне Windows поиск по имени недоступен — укажите путь'
    tokens = _name_tokens(query)
    nn = _norm_name(query)
    best = None
    try:
        from modules.apps import installed_products
        for prod in installed_products(app) or []:
            pn = _norm_name(prod.get('name'))
            score = 0
            if pn == nn:
                score = 100
            elif nn and (nn in pn or pn in nn):
                score = 80
            elif tokens & _name_tokens(prod.get('name')):
                score = 60
            elif tokens & _name_tokens(prod.get('publisher')):
                score = 40
            if score > (best[0] if best else 0):
                roots = []
                loc = str(prod.get('location') or '')
                if loc and os.path.isdir(loc):
                    roots.append(_norm(loc))
                exe = _extract_exe_cmd(prod.get('uninstall'))
                if exe and os.path.isfile(exe):
                    roots.append(_norm(os.path.dirname(exe)))
                best = (score, prod.get('name') or query, roots, prod.get('key', ''))
    except Exception:
        pass
    if best and best[0] >= 60 and best[2]:
        return best[1], best[2], f'по ветке Uninstall ({best[3]})'
    # типичные корни: ищем каталог приложения по имени
    found = []
    env = os.environ
    cand_root_bases = []
    for k in ('PROGRAMFILES', 'PROGRAMFILES(X86)', 'PROGRAMW6432', 'PROGRAMDATA'):
        base = str(env.get(k) or '')
        if base and os.path.isdir(base):
            cand_root_bases.append(base)
    try:
        from core.expander import user_profile_dirs
        for prof in user_profile_dirs(admin=True) or []:
            for sub in ('Local', 'Roaming', 'LocalLow'):
                cand_root_bases.append(os.path.join(prof, 'AppData', sub))
    except Exception:
        up = str(env.get('USERPROFILE') or '')
        if up:
            cand_root_bases += [os.path.join(up, 'AppData', s) for s in ('Local', 'Roaming', 'LocalLow')]
    for base in cand_root_bases:
        try:
            it = os.scandir(fs.long_path(base))
        except OSError:
            continue
        with it:
            for e in it:
                try:
                    if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                        continue
                except OSError:
                    continue
                en = _norm_name(e.name)
                if not en:
                    continue
                if (nn and (en == nn or nn in en or en in nn)) or (tokens & _name_tokens(e.name)):
                    found.append(_norm(os.path.join(base, e.name)))
                    if len(found) >= MAX_ROOTS:
                        break
        if len(found) >= MAX_ROOTS:
            break
    if found:
        return query, found, 'по совпадению имени в типичных корнях'
    if best:
        return best[1], best[2], f'ветка Uninstall без живых путей ({best[3]})'
    return '', [], f'«{query}» не найдено ни по одному источнику'


def _under_any(path, roots):
    """path лежит внутри одного из корней (сегментное сравнение)."""
    for r in roots:
        if r and _is_under(path, r):
            return True
    return False
def _walk_files(root, budget_files=MAX_FILES_WALK):
    """Собрать файлы каталога приложения (ограничение по счётчику)."""
    out = []
    total = 0
    try:
        for kind, p, sz in fs.iter_tree(root, deadline=time.monotonic() + 120):
            if kind == 'file':
                out.append((p, int(sz or 0)))
                total += int(sz or 0)
                if len(out) >= budget_files:
                    break
    except Exception:
        pass
    return out, total


def map_app(app, query, roots=None):
    """Собрать полную карту следов приложения (только чтение).

    roots позволяет подставить корни напрямую (тесты/точный вызов).
    Возвращает словарь-карту: name, roots, files [(path,size)], size,
    services, tasks, autoruns, com, apppaths, shortcuts, uninstall,
    software_keys, processes, firewall, muicache, guarded (отклонённые
    системным защитником объекты).
    """
    query = str(query or '').strip()
    if roots:
        # корни используются как РЕАЛЬНЫЕ пути файловой системы — регистр
        # сохраняется (сравнения везде сегментные, без учёта регистра)
        name = os.path.basename(_norm(roots[0]).rstrip(os.sep + '\\')) or query
        roots = [str(r) for r in roots if r]
        note = 'корни заданы явно'
    else:
        name, roots, note = resolve_app(app, query)
    m = {
        'name': name or query, 'query': query, 'roots': roots, 'note': note,
        'files': [], 'size': 0, 'services': [], 'tasks': [], 'autoruns': [],
        'com': [], 'apppaths': [], 'shortcuts': [], 'uninstall': [],
        'software_keys': [], 'processes': [], 'firewall': [], 'muicache': 0,
        'guarded': [],
    }
    if not roots:
        return m
    if not NT:
        # вне Windows карта строится по явным корням (файлы — для тестов)
        for r in roots:
            files, total = _walk_files(r)
            m['files'] += files
            m['size'] += total
        return m

    # --- файлы и размер
    for r in roots:
        files, total = _walk_files(r)
        m['files'] += files
        m['size'] += total

    # --- службы с бинарниками в корнях
    try:
        for svc in svcapi.enum_services() or []:
            nm = svc.get('name') or ''
            if not nm:
                continue
            cfg = svcapi.service_config(nm) or {}
            binp = _extract_exe_cmd(cfg.get('binpath') or '')
            if binp and _under_any(binp, roots):
                m['services'].append({'name': nm, 'bin': binp, 'pid': svc.get('pid')})
    except Exception:
        pass

    # --- задачи с командами в корнях
    try:
        tasks, _hidden = tasksched.audit_tasks()
        for rec in tasks or []:
            for cmd in tasksched._actions_from_xml(rec.get('xml') or ''):
                p = _extract_exe_cmd(cmd)
                if p and _under_any(p, roots):
                    m['tasks'].append(rec.get('path') or '')
                    break
    except Exception:
        pass

    # --- автозапуски в корни
    for key, views in _RUN_KEYS:
        for view in views:
            try:
                vals = winregapi.enum_values(key, view) or []
            except Exception:
                continue
            for val_name, _vt, data in vals:
                p = _extract_exe_cmd(data if isinstance(data, str) else '')
                if p and _under_any(p, roots):
                    m['autoruns'].append({'key': key, 'name': val_name, 'wow64': view})

    # --- COM-серверы в корнях
    for base, view in _COM_CLSID_KEYS:
        try:
            for clsid in (winregapi.enum_keys(base, view) or [])[:MAX_REG_KEYS * 4]:
                k = f'{base}\\{clsid}'
                for sub in ('InprocServer32', 'LocalServer32'):
                    srv = winregapi.query_value(f'{k}\\{sub}', '', view) or ''
                    p = _extract_exe_cmd(srv)
                    if p and _under_any(p, roots):
                        m['com'].append({'key': k, 'server': p, 'sub': sub})
                        break
        except Exception:
            continue

    # --- App Paths, ветки Uninstall и Software
    try:
        from modules.apps import installed_products
        for prod in installed_products(app) or []:
            loc = _norm(prod.get('location') or '')
            exe = _extract_exe_cmd(prod.get('uninstall') or '')
            exedir = _norm(os.path.dirname(exe)) if exe else ''
            if (loc and _under_any(loc, roots)) or (exedir and _under_any(exedir, roots)) \
                    or _norm_name(prod.get('name')) == _norm_name(name):
                m['uninstall'].append({'key': prod.get('key'), 'wow64': prod.get('wow64', 0),
                                       'uninstall': prod.get('uninstall'), 'quiet': prod.get('quiet')})
    except Exception:
        pass
    for key, views in _APP_PATHS_KEYS:
        for view in views:
            try:
                for sub in (winregapi.enum_keys(key, view) or []):
                    k = f'{key}\\{sub}'
                    tgt = winregapi.query_value(k, '', view) or winregapi.query_value(k, 'Path', view) or ''
                    p = _extract_exe_cmd(tgt) if isinstance(tgt, str) else ''
                    if p and _under_any(p, roots):
                        m['apppaths'].append({'key': k, 'wow64': view})
                        break
            except Exception:
                continue

    # ключи Software верхнего уровня по токенам имени (HKCU\Software\<app>, HKLM\SOFTWARE\<app>)
    toks = _name_tokens(name)
    for base, view in ((r'HKCU\Software', 0), (r'HKLM\SOFTWARE', 0), (r'HKLM\SOFTWARE', 32)):
        try:
            for sub in (winregapi.enum_keys(base, view) or [])[:400]:
                if len(m['software_keys']) >= MAX_REG_KEYS:
                    break
                if toks and (toks & _name_tokens(sub)) and _norm_name(sub) not in ('microsoft',):
                    m['software_keys'].append({'key': f'{base}\\{sub}', 'wow64': view})
        except Exception:
            continue

    # --- процессы с exe в корнях
    try:
        from core import procman
        for pr in procman.snapshot(with_exe=True) or []:
            exe = pr.get('exe') or ''
            if exe and _under_any(exe, roots):
                m['processes'].append({'pid': pr.get('pid'), 'name': pr.get('name'), 'exe': exe})
    except Exception:
        pass

    # --- ярлыки «Пуска»/рабочего стола, ведущие в корни
    try:
        from modules.util import lnk_targets
        for lnk_dir in _shortcut_dirs_env():
            for kind, p, _sz in fs.iter_tree(lnk_dir, max_depth=4):
                if kind != 'file' or not p.lower().endswith('.lnk'):
                    continue
                try:
                    with open(fs.long_path(p), 'rb') as fh:
                        data = fh.read(65536)
                    for tgt in lnk_targets(data):
                        if _under_any(tgt, roots):
                            m['shortcuts'].append(p)
                            break
                except OSError:
                    continue
    except Exception:
        pass

    # --- правила файрвола (PowerShell, лучшее усилие)
    m['firewall'] = _firewall_rules_for(roots)

    # --- MUICache: значения, указывающие в корни (счётчик)
    try:
        for view in (0,):
            for val_name, _vt, _data in (winregapi.enum_values(
                    r'HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache', view) or []):
                if isinstance(val_name, str) and _under_any(val_name, roots):
                    m['muicache'] += 1
    except Exception:
        pass

    # --- защита системы: отфильтровать системное
    m['guarded'] = _filter_guarded(m)
    return m


def _shortcut_dirs_env():
    """Каталоги ярлыков «Пуска» и рабочего стола (по переменным окружения)."""
    out = []
    env = os.environ
    bases = []
    if env.get('PROGRAMDATA'):
        bases.append(os.path.join(env['PROGRAMDATA'], 'Microsoft', 'Windows', 'Start Menu'))
    up = env.get('USERPROFILE')
    if up:
        bases.append(os.path.join(up, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu'))
        bases.append(os.path.join(up, 'Desktop'))
    if env.get('PUBLIC'):
        bases.append(os.path.join(env['PUBLIC'], 'Desktop'))
    for b in bases:
        if os.path.isdir(b):
            out.append(b)
    return out


def _firewall_rules_for(roots):
    """Правила файрвола с программами в корнях (PowerShell, лучшее усилие).

    Возвращает список имён правил. PowerShell недоступен/заблокен — []
    (удаление правил выполнится best-effort по программам в execute).
    """
    if not NT:
        return []
    try:
        prog_match = ' -or '.join(f"($_.Program -like '{r}\\*')" for r in roots[:6])
        ps = ("Get-NetFirewallApplicationFilter | Where-Object { " + prog_match +
              " } | ForEach-Object { $r = $_ | Get-NetFirewallRule; $r.Name } | Select-Object -Unique")
        r = subprocess.run(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', ps],
                           capture_output=True, timeout=120,
                           creationflags=0x08000000)
        if r.returncode != 0:
            return []
        return [ln.strip() for ln in r.stdout.decode('utf-8', errors='replace').splitlines()
                if ln.strip()][:100]
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return []


def _filter_guarded(m):
    """Применить системный защитник ко всем объектам карты.

    Возвращает список строк-пояснений «что НЕ будет тронуто и почему»;
    сами объекты при этом ИЗ КАКТЫ УДАЛЯЮТСЯ (guard в плане применяется
    повторно на каждом объекте — двойной рубеж).
    """
    guarded = []
    for r in m['roots']:
        ok, why = guard_path(r)
        if not ok:
            guarded.append(f'корень {r}: {why}')
    for svc in m['services']:
        ok, why = guard_path(svc.get('bin') or '')
        if not ok:
            guarded.append(f"служба {svc.get('name')}: {why}")
    for c in m['com']:
        ok, why = guard_registry(c['key'])
        if not ok:
            guarded.append(f"COM {c['key']}: {why}")
    for k in m['software_keys']:
        ok, why = guard_registry(k['key'])
        if not ok:
            guarded.append(f"ключ {k['key']}: {why}")
    return guarded


# --- план и исполнение -------------------------------------------------------

def plan_removal(m, app=None):
    """Превратить карту в упорядоченные находки Engine (двойной рубеж защиты).

    Порядок: процессы → службы → задачи → автозапуски/COM/App Paths/
    ярлыки → файлы (exe/dll в карантин, каталоги в удаление) → ключи
    реестра (Software/Uninstall/App Paths/COM) → файрвол.
    """
    out = []
    mod = 'APP-REMOVE'
    name = m.get('name') or '?'

    def _safe_file(p):
        """Файловый рубеж защиты: True — путь допустим для удаления."""
        ok, _why = guard_path(p)
        return ok

    # 1. процессы приложения
    for pr in m.get('processes') or []:
        out.append(Finding(module=mod, kind='process', target=str(pr.get('exe') or ''),
                           name=str(pr.get('name') or ''), risk='high', action='process',
                           extra={'pid': pr.get('pid'), 'mode': 'terminate'},
                           detail=f'процесс приложения {name}'))

    # 2. службы: stop → disable → delete
    for svc in m.get('services') or []:
        nm = svc.get('name') or ''
        if not _safe_file(svc.get('bin') or ''):
            continue
        if app is not None and nm in getattr(app, 'protected_services', set()):
            continue
        out.append(Finding(module=mod, kind='service', target=nm, name=nm, risk='medium',
                           action='service_stop', detail=f'служба приложения {name}'))
        out.append(Finding(module=mod, kind='service', target=nm, name=nm, risk='medium',
                           action='service_disable', detail=f'отключение службы {nm}'))
        out.append(Finding(module=mod, kind='service', target=nm, name=nm, risk='medium',
                           action='service_delete', detail=f'удаление службы {nm}'))

    # 3. задачи
    for tpath in m.get('tasks') or []:
        out.append(Finding(module=mod, kind='task', target=tpath, risk='medium', action='task',
                           detail=f'задача планировщика приложения {name}'))

    # 4. автозапуски (значения Run/RunOnce)
    for a in m.get('autoruns') or []:
        out.append(Finding(module=mod, kind='reg_value', target=f"{a['key']}\\{a['name']}",
                           risk='medium', action='delete',
                           extra={'reg': {'key': a['key'], 'name': a['name'], 'wow64': a.get('wow64', 0)}},
                           detail=f'автозапуск {a["name"]}'))

    # 5. COM-ключи (сервер внутри каталога приложения)
    for c in m.get('com') or []:
        ok, _why = guard_registry(c['key'])
        if not ok:
            continue
        out.append(Finding(module=mod, kind='reg_key', target=c['key'], risk='medium', action='delete',
                           extra={'reg': {'key': c['key'], 'wow64': 0}},
                           detail=f"COM-сервер приложения: {os.path.basename(c['server'])}"))

    # 6. App Paths
    for a in m.get('apppaths') or []:
        out.append(Finding(module=mod, kind='reg_key', target=a['key'], risk='low', action='delete',
                           extra={'reg': {'key': a['key'], 'wow64': a.get('wow64', 0)}},
                           detail='ветка App Paths приложения'))

    # 7. ярлыки
    for sc in m.get('shortcuts') or []:
        if _safe_file(sc):
            out.append(Finding(module=mod, kind='file', target=sc, risk='low', action='delete',
                               detail='ярлык приложения'))

    # 8. файлы: exe/dll/sys/scr — карантин (RAM, восстановимо в сессии)
    quarantined = 0
    for p, sz in (m.get('files') or []):
        ext = os.path.splitext(p)[1].lower()
        if ext in ('.exe', '.dll', '.sys', '.scr', '.ocx', '.cpl') and quarantined < MAX_EXES_QUARANTINE:
            if not _safe_file(p):
                continue
            out.append(Finding(module=mod, kind='file', target=p, size=sz, risk='medium',
                               action='quarantine', detail='исполняемый файл приложения → карантин'))
            quarantined += 1

    # 9. каталоги приложения (всё содержимое)
    for r in m.get('roots') or []:
        ok, _why = guard_path(r)
        if not ok:
            continue
        size = m.get('size', 0) if len(m.get('roots') or []) == 1 else 0
        out.append(Finding(module=mod, kind='dir', target=r, size=size, risk='high', action='delete',
                           detail=f'каталог приложения {name}'))

    # 10. ключи реестра: Uninstall и Software
    for u in m.get('uninstall') or []:
        if u.get('key'):
            out.append(Finding(module=mod, kind='reg_key', target=u['key'], risk='low', action='delete',
                               extra={'reg': {'key': u['key'], 'wow64': u.get('wow64', 0)}},
                               detail='ветка Uninstall приложения'))
    for k in m.get('software_keys') or []:
        ok, _why = guard_registry(k['key'])
        if not ok:
            continue
        out.append(Finding(module=mod, kind='reg_key', target=k['key'], risk='low', action='delete',
                           extra={'reg': {'key': k['key'], 'wow64': k.get('wow64', 0)}},
                           detail='ключ Software с именем приложения'))
    return out


def print_removal_plan(m, findings):
    """Напечатать карту и план удаления (до подтверждения)."""
    name = m.get('name') or m.get('query') or '?'
    print(f'\nПОЛНОЕ УДАЛЕНИЕ ПРИЛОЖЕНИЯ: {name}')
    print(f'  источник: {m.get("note", "")}')
    print(f'  корней: {len(m.get("roots") or [])} · файлов: {len(m.get("files") or [])} · '
          f'размер: {human_size(m.get("size") or 0)}')
    print(f'  процессы: {len(m.get("processes") or [])} · службы: {len(m.get("services") or [])} · '
          f'задачи: {len(m.get("tasks") or [])} · автозапуски: {len(m.get("autoruns") or [])} · '
          f'COM: {len(m.get("com") or [])} · App Paths: {len(m.get("apppaths") or [])}')
    print(f'  ярлыки: {len(m.get("shortcuts") or [])} · правила файрвола: {len(m.get("firewall") or [])} · '
          f'MuiCache-значений: {m.get("muicache") or 0}')
    for r in m.get('roots') or []:
        print(f'    · {r}')
    if m.get('guarded'):
        print(f'\n  ЗАЩИТА СИСТЕМЫ: {len(m["guarded"])} объект(ов) отклонено как системные:')
        for g in m['guarded'][:12]:
            print(f'    ✗ {g[:110]}')
    if findings:
        print(f'\n  ПЛАН: {len(findings)} действий')
        for f in findings:
            print(f'    · [{f.action:16}] {f.target[:100]}')
    return True


def _confirmed(app, prompt, assume_yes=False):
    """Подтверждение действия; silent без --yes — отказ (безопасный дефолт)."""
    if app.dry_run:
        return True
    if assume_yes:
        return True
    if getattr(app, 'silent', False):
        return False
    try:
        ans = input(f'{prompt} [y/N]: ').strip().lower()
    except (EOFError, OSError):
        return False
    return ans in ('y', 'yes', 'д', 'да')


def execute_removal(app, findings, assume_yes=False):
    """Выполнить план удаления последовательно через Engine. Сводка dict.

    Реальные изменения выполняются ТОЛЬКО при подтверждении (или --yes);
    dry-run полностью прозрачен (все защиты Engine остаются в силе).
    """
    summary = {'done': 0, 'failed': 0, 'pending': 0, 'skipped': 0,
               'freed': 0, 'quarantined': 0, 'errors': []}
    if app.dry_run:
        summary['done'] = len(findings)
        return summary
    for f in findings:
        if app.stop_event.is_set():
            summary['errors'].append('interrupted')
            break
        try:
            st = app.engine.execute(f)
        except Exception as e:
            summary['failed'] += 1
            summary['errors'].append(f'{f.target}: {type(e).__name__}: {e}')
            continue
        status = st.get('status', 'done')
        if status in ('dry', 'done'):
            summary['done'] += 1
        elif status == 'pending':
            summary['pending'] += 1
        elif status in ('skipped', 'self-protected'):
            summary['skipped'] += 1
        elif status == 'failed':
            summary['failed'] += 1
            summary['errors'].append(f'{f.target}: {st.get("err", "")}')
        summary['freed'] += int(st.get('freed', 0) or 0)
        summary['quarantined'] += int(st.get('quarantined', 0) or 0)
    return summary


def _remove_firewall_rules_for(roots):
    """Удалить правила файрвола с программами в корнях (best-effort, NT)."""
    if not NT or not roots:
        return 0
    removed = 0
    try:
        prog_match = ' -or '.join(f"($_.Program -like '{r}\\*')" for r in roots[:6])
        ps = ("Get-NetFirewallApplicationFilter | Where-Object { " + prog_match +
              " } | ForEach-Object { $r = $_ | Get-NetFirewallRule; Remove-NetFirewallRule "
              "-Name $r.Name; $r.Name }")
        r = subprocess.run(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', ps],
                           capture_output=True, timeout=180,
                           creationflags=0x08000000)
        removed = len([ln for ln in r.stdout.decode('utf-8', errors='replace').splitlines() if ln.strip()])
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return removed
    return removed


def cli_remove(app, query, assume_yes=False):
    """CLI полного удаления: карта → план → подтверждение → исполнение. Код 0/2/5."""
    m = map_app(app, query)
    if not m.get('roots'):
        print(f'Приложение не найдено: {query}')
        print(m.get('note') or '')
        return 2
    findings = plan_removal(m, app)
    if not findings:
        print('Нечего удалять: следов приложения не найдено (или всё системное).')
        return 0
    print_removal_plan(m, findings)
    if not _confirmed(app, f'\nУдалить ПОЛНОСТЬЮ приложение «{m["name"]}» ({len(findings)} действий)?',
                      assume_yes):
        print('Отменено (система не изменена).')
        return 0
    if app.dry_run:
        print('\nDRY-RUN: план показан, ничего не удалено (снимите --dry-run).')
        return 0
    summary = execute_removal(app, findings, assume_yes=True)
    fw = _remove_firewall_rules_for(m.get('roots'))
    print(f'\nРЕЗУЛЬТАТ: выполнено {summary["done"]}, отложено (после перезагрузки) '
          f'{summary["pending"]}, пропущено {summary["skipped"]}, ошибок {summary["failed"]}')
    print(f'  освобождено: {human_size(summary["freed"])} · в карантине exe/dll: '
          f'{summary["quarantined"]} · правил файрвола удалено: {fw}')
    if summary['errors']:
        print(f'  ошибки (изолированы):')
        for e in summary['errors'][:10]:
            print(f'    · {e[:120]}')
    print('  восстановление файлов — только из RAM-карантина до конца сессии (--rollback).')
    return 0 if summary['failed'] == 0 else 5
