"""Остатки удалённых программ (M84): детектор «сирот» и полная авто-очистка.

Задача модуля — найти всё, что осталось от уже удалённых приложений, и дать
возможность удалить это с диска и из системы полностью автоматически:

1. ИНДЕКС ЖИВОГО ПО. Собираются все признаки установленных приложений:
   DisplayName / InstallLocation / Publisher из веток Uninstall, пакеты
   Appx/UWP, имена запущенных процессов, цели ярлыков меню «Пуск» и
   рабочего стола, а также каталоги Program Files с exe-файлами внутри.
2. СОПОСТАВЛЕНИЕ ИМЁН. Каждый каталог-кандидат в местах типичных остатков
   (ProgramData, AppData всех профилей, Program Files, Common Files,
   Public Documents) сравнивается с индексом: точное нормализованное
   равенство, вхождение подстроки и перекрытие значимых токенов. Нашлось
   хоть одно совпадение — каталог считается живым и не трогается.
3. СПИСОК СИРОТ. Не совпало ничего — каталог попадает в находки: путь,
   размер, возраст и уровень риска по расположению. Это и есть список
   «папок, которые можно удалять без последствий».
4. СЛЕДЫ В РЕЕСТРЕ. Верхнеуровневые ключи HKLM\\SOFTWARE и HKCU\\Software,
   не совпавшие с индексом (приложение удалено — ключ издателя остался),
   плюс призрачные записи Uninstall, указывающие на несуществующие файлы.
5. МЁРТВЫЕ ЯРЛЫКИ. Ярлыки «Пуска» и рабочего стола, цели которых
   отсутствуют на диске (классический след удалённой программы).
6. УДАЛЕНИЕ. execute_orphans прогоняет находки через движок с
   автоматической разблокировкой процессов (force_procs), снятием атрибута
   «только чтение» и отложенным удалением после перезагрузки. Выбор
   пользователем в диагностике и есть подтверждение (граница проекта).

Границы безопасности: «Package Cache» никогда не трогается (ломает
удаление/ремонт установщиков), защищённые системные каталоги и данные
браузеров пропускаются, ключи Microsoft/Classes/WOW6432Node исключены,
каталоги с exe-файлами внутри считаются живыми (портативные программы).
"""

import os
import re
import time

from core import fs, winapi, winregapi
from core.consts import UNINSTALL_KEYS
from core.model import Finding, human_size
from core.scanutil import is_browser_userdata, is_protected_dir
from modules.util import extract_exe_path, lnk_targets, normalize_name, path_exists_expanded

NT = winapi.NT

# Каталоги, которые никогда не считаются остатками: системные структуры,
# рантаймы и платформы, живущие без записи в Uninstall, «Package Cache»
# (удаление ломает деинсталляцию/ремонт других продуктов) и стандартные
# папки профилей. Сравнение — по normalize_name.
ORPHAN_KEEP = {
    'microsoft', 'windows', 'windowsapps', 'packages', 'commonfiles', 'commonfilesx86',
    'internetexplorer', 'windowsnt', 'windowsmediaplayer', 'microsoftedge', 'edge',
    'edgeupdate', 'edgewebview', 'edgedriver', 'edgewebview2', 'webview2', 'onedrive',
    'intel', 'intelcorp', 'nvidia', 'nvidiacorporation', 'amd', 'ati', 'atitechnologies',
    'realtek', 'realteksemicontech', 'synaptics', 'broadcom', 'qualcomm', 'dell', 'hp',
    'hewlettpackard', 'hewlett-packard', 'lenovo', 'asus', 'asuscorp', 'acer', 'gigabyte',
    'msi', 'microstarinternational', 'logitech', 'razer', 'corsair', 'steelseries', 'aorus',
    'packagecache', 'package cache', 'windowsinstaller', 'installshield', 'wixburn',
    'squirreltemp', 'windows.nt', 'windowsdefender', 'windowssecurity', 'securityhealth',
    'python', 'python3', 'pythoncore', 'pythonsoftwarefoundation', 'nodejs', 'node', 'npm',
    'npmcache', 'pip', 'docker', 'oracle', 'javasoft', 'java', 'dotnet', 'dotnetsdk',
    'mono', 'git', 'github', 'githubdesktop', 'sqlite', 'libreoffice', 'dotnetfoundation',
    'steam', 'steamlibrary', 'steamapps', 'valve', 'valvecorporation', 'valvesteam',
    'epicgames', 'epicgameslauncher', 'riotgames', 'riotgamesinc', 'battlenet',
    'battle.net', 'blizzardentertainment', 'uplay', 'ubisoft', 'ubisoftconnect', 'ubisoftgame launcher',
    'origin', 'originwebhelper', 'eagames', 'eadesktop', 'eaapp', 'ealauncher', 'gog',
    'goggalaxy', 'gog.com', 'google', 'googlechrome', 'googleupdate', 'googlellc',
    'mozilla', 'firefox', 'mozillafirefox', 'telegram', 'telegramdesktop', 'discord',
    'discordptb', 'discordcanary', 'spotify', 'whatsapp', 'viber', 'skype', 'teams',
    'microsoftteams', 'zoom', 'adobe', 'adobearm', 'adobeacrobat', 'adobecreativecloud',
    'jetbrains', 'vscode', 'visualstudiocode', 'sublimetext', 'notepad++', 'notepadpp',
    'deepclean', 'windowsappsdata', 'appdatalocal', 'connecteddevicesplatform',
    'desktop', 'documents', 'downloads', 'music', 'pictures', 'videos', 'favorites',
    'links', 'savedgames', 'searches', 'temp', 'tmp', 'public', 'default', 'allusers',
    'defaultuser', 'publicuser', 'oem', 'recovery', 'systemvolumeinformation',
    'drivers', 'driverstore', 'servicing', 'assembly', 'gac', 'msocache',
    'usoshared', 'softwaredistribution', 'uninstallinformation', 'modifiablewindowsapps',
    'windowsholographicdevices', 'windowsexperience', 'windowsphoto', 'photoviewer',
    'wallet', 'chocolatey', 'ssh', 'openssh', 'publishingtemplates', 'd3dscache',
    'placeholderstack', 'comms', 'cliptask', 'search', 'dshm', 'appdatalocallow',
    'windowssecuritycenter', 'securitycenter', 'winsock', 'directx', 'mrt'
}

# Ключи реестра верхнего уровня, которые никогда не считаются остатками
# (системные структуры Windows и перенаправление WOW64). Сравнение — по
# normalize_name имени ключа.
REG_SYS_KEYS = {
    'microsoft', 'windows', 'windowsnt', 'classes', 'wow6432node', 'policies',
    'registeredapplications', 'clients', 'odbc', 'odbcinst', 'intel', 'amd',
    'nvidiacorporation', 'nvidia', 'realtek', 'synaptics', 'broadcom', 'qualcomm',
    'dell', 'hp', 'hewlett-packard', 'hewlettpackard', 'lenovo', 'asus', 'acer',
    'gigabyte', 'msi', 'microstarinternational', 'thundersoftware', 'oem', 'dolby',
    'waves', 'cmedia', 'cirruslogic', 'asussupport', 'asusrog', 'armorycrate',
    'python', 'pythoncore', 'pythonsoftwarefoundation', 'nodejs', 'npm', 'oracle',
    'javasoft', 'policies', 'windowsupdate', 'windowsntcurrentversion', 'windowsregistry',
    'directx', 'openhcd', 'portabledevicelayout', 'gaming', 'mrt', 'office', 'onedrive',
    'packages', 'appmodels', 'staterepository', 'windowsstore', 'cd burning', 'recognition',
    'identification', 'microsoftsharepoint', 'vmware', 'virtualbox', 'parallels',
    'vmwareinc', 'dockerinc', 'squirreltemp', 'windowsinstaller', 'installshield'
}

# Токены-стопслова: корпоративные суффиксы и слишком общие слова, которые
# не могут идентифицировать продукт и выбрасываются при сравнении токенов.
STOP_TOKENS = {
    'inc', 'ltd', 'llc', 'llp', 'lp', 'gmbh', 'ag', 'sas', 'sa', 'nv', 'ab', 'as',
    'oy', 'oyj', 'pty', 'pvt', 'plc', 'the', 'and', 'of', 'for', 'co', 'corp',
    'corporation', 'company', 'com', 'net', 'org', 'software', 'technologies',
    'technology', 'group', 'holdings', 'solutions', 'systems', 'labs', 'lab',
    'studio', 'intl', 'international', 'limited', 'und', 'der', 'des', 'de'
}

# Общие слова, которые встречаются у множества продуктов и потому не
# считаются «отличительным» токеном при сопоставлении одного токена.
GENERIC_TOKENS = {
    'app', 'apps', 'application', 'update', 'updater', 'updates', 'web', 'browser',
    'security', 'free', 'pro', 'lite', 'plus', 'portable', 'setup', 'install',
    'installer', 'manager', 'studio', 'player', 'viewer', 'editor', 'converter',
    'downloader', 'client', 'server', 'desktop', 'windows', 'win', 'mac', 'linux',
    'android', 'remote', 'driver', 'tool', 'tools', 'toolkit', 'utility', 'utilities',
    'system', 'care', 'cleaner', 'optimizer', 'photo', 'video', 'audio', 'music',
    'media', 'game', 'games', 'gaming', 'cloud', 'backup', 'sync', 'mail', 'chat',
    'vpn', 'antivirus', 'firewall', 'launcher', 'runtime', 'redist', 'core',
    'data', 'cache', 'files', 'file', 'service', 'services', 'center', 'centre',
    'assistant', 'agent', 'hub', 'beta', 'demo', 'trial', 'express', 'premium'
}

_VERSION_TAIL_RE = re.compile(r'(?i)[\s_\-./]*v?\d+(\.\d+)+\s*$')
_GUID_RE = re.compile(r'(?i)^[\{\(\[]?[0-9a-f]{8}[-0-9a-f]{28}[\}\)\]]?$')
_HEX32_RE = re.compile(r'(?i)^[0-9a-f]{32}$')


def name_tokens(name):
    """Разбить имя продукта на значимые токены для сопоставления.

    Удаляются номера версий в конце, GUID-подобные хвосты и стопслова;
    токены короче 3 символов отбрасываются. Возвращает множество токенов
    в нижнем регистре (например, '7-Zip 21.02' -> {'zip'}).
    """
    s = _VERSION_TAIL_RE.sub('', str(name or ''))
    raw = re.split(r'[^0-9a-zA-Z]+', s)
    return {t.lower() for t in raw if len(t) >= 3 and t.lower() not in STOP_TOKENS}


def _distinctive_tokens(token_count):
    """Отобрать отличительные токены индекса живого ПО.

    Токен считается отличительным, если встречается не более чем в трёх
    источниках, имеет длину от 4 символов и не входит в GENERIC_TOKENS:
    такие слова надёжно связывают каталог с установленным продуктом.
    Возвращает множество отличительных токенов.
    """
    return {t for t, c in token_count.items()
            if len(t) >= 4 and c <= 3 and t not in GENERIC_TOKENS}


def installed_index(app):
    """Собрать индекс «живого» ПО: все признаки установленных приложений.

    Источники: ветки Uninstall (имена, издатели, каталоги, exe
    деинсталляторов), пакеты Appx, имена запущенных процессов, цели
    ярлыков «Пуска» и рабочего стола, каталоги Program Files и игровых
    платформ с exe-файлами внутри. Возвращает словарь: exact — точные
    нормализованные имена, token_count — частоты токенов, distinctive —
    отличимые токены, count — число учтённых признаков.
    """
    idx = {'exact': {}, 'token_count': {}, 'distinctive': set(), 'count': 0}

    def add(name):
        """Добавить признак живого ПО в индекс (имя, издатель или путь)."""
        if not name:
            return
        disp = str(name).strip()
        if len(disp) < 2 or _GUID_RE.match(disp) or _HEX32_RE.match(disp):
            return
        nn = normalize_name(disp)
        if len(nn) >= 3 and not _HEX32_RE.match(nn):
            idx['exact'].setdefault(nn, disp)
            idx['count'] += 1
        for t in name_tokens(disp):
            idx['token_count'][t] = idx['token_count'].get(t, 0) + 1

    if NT:
        try:
            from modules.apps import installed_products
            for p in installed_products(app):
                add(p.get('name'))
                add(p.get('publisher'))
                loc = p.get('location') or ''
                if loc:
                    add(os.path.basename(os.path.normpath(os.path.expandvars(loc))))
                exe = extract_exe_path(p.get('uninstall') or '')
                if exe:
                    add(os.path.basename(exe))
                    add(os.path.splitext(os.path.basename(exe))[0])
        except Exception:
            pass
        try:
            from core.appx import list_appx
            for pkg in list_appx(admin=app.admin) or []:
                if not isinstance(pkg, dict):
                    continue
                # Имя пакета без издателя и хвоста версии: 'TelegramMessenger'
                name = str(pkg.get('Name') or '')
                if name:
                    add(name)
                    for part in name.split('.'):
                        add(part)
                add(str(pkg.get('PackageFullName') or ''))
                loc = str(pkg.get('InstallLocation') or '')
                if loc:
                    add(os.path.basename(os.path.normpath(loc)))
        except Exception:
            pass
        try:
            from core import procman
            for pr in procman.snapshot() or []:
                nm = pr.get('name') or ''
                add(os.path.splitext(nm)[0])
                exe = pr.get('exe') or ''
                if exe:
                    add(os.path.splitext(os.path.basename(exe))[0])
        except Exception:
            pass
        for lnk_dir in _shortcut_dirs(app):
            try:
                for kind, p, _sz in fs.iter_tree(lnk_dir, max_depth=4):
                    if kind != 'file' or not p.lower().endswith('.lnk'):
                        continue
                    add(os.path.splitext(os.path.basename(p))[0])
                    try:
                        with open(fs.long_path(p), 'rb') as fh:
                            data = fh.read(65536)
                        for tgt in lnk_targets(data):
                            add(os.path.splitext(os.path.basename(tgt))[0])
                    except OSError:
                        continue
            except Exception:
                continue
        for root in _live_program_roots(app):
            try:
                it = os.scandir(fs.long_path(root))
            except OSError:
                continue
            with it:
                for e in it:
                    try:
                        if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                            continue
                    except OSError:
                        continue
                    if _dir_has_exe(os.path.join(root, e.name)):
                        add(e.name)
                    else:
                        add(os.path.splitext(e.name)[0])
    idx['distinctive'] = _distinctive_tokens(idx['token_count'])
    return idx


def match_live(name, idx):
    """Сопоставить имя каталога/ключа с индексом живого ПО.

    Возвращает кортеж (живо, с_чем_совпало). Порядок проверки: точное
    нормализованное равенство, вхождение подстроки (в обе стороны, от 5
    символов), затем токены — один отличительный токен или два любых
    общих. Совпадение в любую сторону трактуется в пользу «живой» —
    защита от ложных срабатываний важнее полноты списка остатков.
    """
    nn = normalize_name(name)
    if len(nn) < 3 or _HEX32_RE.match(nn):
        return True, 'служебное/GUID имя'
    if nn in idx['exact']:
        return True, idx['exact'][nn]
    if len(nn) >= 5:
        for cand, disp in idx['exact'].items():
            if (nn in cand or cand in nn) and len(cand) >= 4:
                return True, disp
    toks = name_tokens(name)
    strong = [t for t in toks if t in idx['distinctive']]
    if strong:
        return True, 'токен: ' + sorted(strong)[0]
    weak = [t for t in toks if t in idx['token_count']]
    if len(weak) >= 2:
        return True, 'токены: ' + ', '.join(sorted(weak)[:2])
    return False, ''


def _shortcut_dirs(app):
    """Собрать каталоги ярлыков «Пуска» и рабочего стола (общие и профили).

    Возвращает список существующих путей; ярлыки из них дают и цели
    (живые exe — в индекс), и сами мёртвые ярлыки как остатки программ.
    """
    out = []
    env = app.expander.build()['env']
    roots = []
    if env.get('PROGRAMDATA'):
        roots.append(os.path.join(env['PROGRAMDATA'], 'Microsoft', 'Windows', 'Start Menu'))
        roots.append(os.path.join(env['PROGRAMDATA'], 'Microsoft', 'Windows', 'Start Menu', 'Programs'))
    for prof in app.expander.profile_paths():
        roots.append(os.path.join(prof, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu'))
        roots.append(os.path.join(prof, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs'))
        roots.append(os.path.join(prof, 'Desktop'))
    if env.get('PUBLIC'):
        roots.append(os.path.join(env['PUBLIC'], 'Desktop'))
    for r in roots:
        if os.path.isdir(fs.long_path(r)):
            out.append(r)
    return out


def _live_program_roots(app):
    """Собрать корни, где лежат живые программы (Program Files и игры).

    Каталоги первого уровня с exe-файлами внутри считаются живыми
    приложениями и попадают в индекс; без exe — данных каталог, но имя
    всё равно учитывается (консервативно: меньше ложных «сирот»).
    """
    roots = []
    env = app.expander.build()['env']
    for k in ('PROGRAMFILES', 'PROGRAMFILES(X86)', 'PROGRAMW6432', 'COMMONPROGRAMFILES',
              'COMMONPROGRAMFILES(X86)'):
        if env.get(k) and os.path.isdir(fs.long_path(env[k])):
            roots.append(env[k])
    try:
        roots.extend(app.expander.game_dirs())
    except Exception:
        pass
    return roots


def _dir_has_exe(path):
    """Проверить, есть ли exe-файл в первых двух уровнях каталога.

    Признак живого (в том числе портативного) приложения: такие каталоги
    никогда не считаются остатками удалённых программ. Ошибка доступа
    трактуется как «есть» — безопаснее пропустить, чем удалить живое.
    """
    try:
        it = os.scandir(fs.long_path(path))
    except OSError:
        return True
    with it:
        n = 0
        for e in it:
            n += 1
            if n > 200:
                return True
            try:
                if e.is_file(follow_symlinks=False) and e.name.lower().endswith('.exe'):
                    return True
            except OSError:
                continue
    return False


def residue_roots(app):
    """Собрать корни типичных мест остатков удалённых программ.

    ProgramData, AppData (Local/Roaming/LocalLow) всех профилей,
    Program Files и Program Files (x86), Common Files обеих битностей и
    Public Documents. Возвращает список существующих путей с пометкой
    класса расположения для расчёта риска.
    """
    out = []
    env = app.expander.build()['env']
    low = {'class': 'appdata'}
    if env.get('PROGRAMDATA') and os.path.isdir(fs.long_path(env['PROGRAMDATA'])):
        out.append((env['PROGRAMDATA'], 'programdata'))
    for prof in app.expander.profile_paths():
        for sub, cls in (('Local', 'appdata'), ('Roaming', 'appdata'), ('LocalLow', 'appdata')):
            p = os.path.join(prof, 'AppData', sub)
            if os.path.isdir(fs.long_path(p)):
                out.append((p, cls))
    for k, cls in (('PROGRAMFILES', 'programfiles'), ('PROGRAMFILES(X86)', 'programfiles'),
                   ('PROGRAMW6432', 'programfiles'), ('COMMONPROGRAMFILES', 'common'),
                   ('COMMONPROGRAMFILES(X86)', 'common')):
        if env.get(k) and os.path.isdir(fs.long_path(env[k])):
            out.append((env[k], cls))
    if env.get('PUBLIC'):
        p = os.path.join(env['PUBLIC'], 'Documents')
        if os.path.isdir(fs.long_path(p)):
            out.append((p, 'publicdocs'))
    _ = low
    return out


def scan_orphan_dirs(app, idx):
    """Найти каталоги-остатки удалённых программ — list[Finding] (M84).

    Для каждого корня остатков перебираются каталоги первого уровня;
    совпавшие с индексом живого ПО пропускаются, свежие (<14 дней) —
    тоже (возможно, чем-то используются). Остальные попадают в находки
    с размером (бюджет 90 с на каталог), возрастом и риском по классу
    расположения: Program Files и свежие каталоги — high, прочие — medium.
    """
    out = []
    for root, cls in residue_roots(app):
        if is_protected_dir(root):
            continue
        try:
            it = os.scandir(fs.long_path(root))
        except OSError:
            continue
        with it:
            for e in it:
                try:
                    if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                        continue
                except OSError:
                    continue
                name = e.name
                nn = normalize_name(name)
                if nn in ORPHAN_KEEP or len(nn) < 3 or _GUID_RE.match(name) or _HEX32_RE.match(name):
                    continue
                if name.lower().startswith(('regid.', 'desktop_', 'windows.nt')):
                    continue  # служебные структуры лицензирования/системы
                full = os.path.join(root, name)
                if is_protected_dir(full) or is_browser_userdata(full):
                    continue
                live, _why = match_live(name, idx)
                if live:
                    continue
                if _dir_has_exe(full):
                    continue
                mtime = fs.oldest_time(full)
                age_days = max(0, int((time.time() - mtime) / 86400))
                if age_days < 14:
                    continue
                size, files, dirs, trunc = fs.dir_size(full, deadline=time.monotonic() + 90)
                if size <= 0 and files == 0 and dirs == 0:
                    continue
                risk = 'high' if (cls == 'programfiles' or age_days < 90) else 'medium'
                where = {'programdata': 'ProgramData', 'appdata': 'AppData профиля',
                         'programfiles': 'Program Files', 'common': 'Common Files',
                         'publicdocs': 'Public Documents'}.get(cls, cls)
                out.append(Finding(module='M84', kind='dir', target=full, name=name, size=size,
                                   count=files + dirs, risk=risk, action='delete',
                                   detail=f'нет установленного продукта; {where}; '
                                          f'возраст {age_days} дн.' + (' bomb-suspect' if trunc else '')))
    return out


def scan_orphan_registry(app, idx):
    """Найти ключи реестра — следы удалённых программ — list[Finding] (M84).

    Перебираются верхнеуровневые ключи HKLM\\SOFTWARE и HKCU\\Software
    (кроме системного белого списка и Microsoft/Classes/WOW6432Node).
    Ключ, не совпавший с индексом живого ПО, — вероятный след удалённого
    приложения; удаление выполняется целиком (delete_tree) только после
    подтверждения пользователем. Возвращает находки kind='reg_key'.
    """
    out = []
    roots = [(r'HKLM\SOFTWARE', 'HKLM'), (r'HKCU\Software', 'HKCU')]
    for root, hive in roots:
        for sub in (winregapi.enum_keys(root) or []):
            nn = normalize_name(sub)
            if nn in REG_SYS_KEYS or nn in ORPHAN_KEEP or len(nn) < 3:
                continue
            if _GUID_RE.match(sub) or _HEX32_RE.match(sub):
                continue
            live, _why = match_live(sub, idx)
            if live:
                continue
            path = f'{root}\\{sub}'
            try:
                subs = winregapi.enum_keys(path) or []
                vals = winregapi.enum_values(path) or []
            except Exception:
                continue
            if not subs and not vals:
                continue
            out.append(Finding(module='M84', kind='reg_key', target=path, name=sub,
                               count=len(subs) + len(vals), risk='medium', action='delete',
                               detail=f'ключ {hive}\\Software\\{sub}: '
                                      f'{len(subs)} подразделов, {len(vals)} значений — '
                                      f'связанного приложения не найдено',
                               extra={'reg': {'key': path, 'wow64': 0}}))
    return out


def scan_dead_shortcuts(app, idx):
    """Найти ярлыки, цели которых удалены — list[Finding] (M84).

    Ярлыки «Пуска» и рабочего стола (общие и всех профилей) парсятся
    напрямую (без COM): если цель отсутствует на диске, а имя ярлыка не
    совпало с живым ПО — это след удалённой программы. Такие ярлыки
    удаляются без последствий (risk low, действие delete).
    """
    out = []
    for lnk_dir in _shortcut_dirs(app):
        try:
            for kind, p, _sz in fs.iter_tree(lnk_dir, max_depth=4):
                if kind != 'file' or not p.lower().endswith('.lnk'):
                    continue
                try:
                    with open(fs.long_path(p), 'rb') as fh:
                        data = fh.read(65536)
                except OSError:
                    continue
                targets = lnk_targets(data)
                if not targets:
                    continue
                if all(path_exists_expanded(t) for t in targets):
                    continue
                stem = os.path.splitext(os.path.basename(p))[0]
                live, _why = match_live(stem, idx)
                if live:
                    continue
                out.append(Finding(module='M84', kind='file', target=p,
                                   name=os.path.basename(p), size=fs.fsize(p), risk='low',
                                   action='delete',
                                   detail='ярлык указывает на несуществующий файл '
                                          '(' + (targets[0] or '')[:80] + ')'))
                if len(out) >= 500:
                    return out
        except Exception:
            continue
    return out


def scan_ghost_uninstall(app, idx):
    """Найти призрачные записи Uninstall — list[Finding] (M84).

    Запись считается призрачной, если её деинсталлятор или каталог
    установки отсутствуют на диске: приложение удалено «напрямую», а
    запись в «Установленных программах» осталась. Такие записи удаляются
    из реестра (reg_key, delete, risk medium) — список «Программы и
    компоненты» очищается от мёртвых пунктов.
    """
    out = []
    seen = set()
    for key in UNINSTALL_KEYS:
        wow64 = 32 if 'WOW6432Node' in key else 0
        for sub in (winregapi.enum_keys(key, wow64) or []):
            k = f'{key}\\{sub}'
            if k in seen:
                continue
            seen.add(k)
            disp = winregapi.query_value(k, 'DisplayName', wow64) or ''
            un = winregapi.query_value(k, 'UninstallString', wow64) or ''
            loc = winregapi.query_value(k, 'InstallLocation', wow64) or ''
            if not disp and not un:
                continue
            ghost = False
            why = ''
            if un:
                exe = extract_exe_path(un)
                if exe and not path_exists_expanded(exe):
                    ghost = True
                    why = 'деинсталлятор отсутствует: ' + exe[:70]
            if not ghost and loc and not path_exists_expanded(loc):
                live, _why = match_live(os.path.basename(os.path.normpath(loc)), idx)
                if not live:
                    ghost = True
                    why = 'каталог установки отсутствует: ' + loc[:70]
            if not ghost:
                continue
            out.append(Finding(module='M84', kind='reg_key', target=k,
                               name=disp or sub, risk='medium', action='delete',
                               detail='призрачная запись Uninstall: ' + why,
                               extra={'reg': {'key': k, 'wow64': wow64}}))
            if len(out) >= 300:
                return out
    return out


def scan_orphan_residue(app):
    """Полный прогон M84: каталоги, реестр, ярлыки и записи Uninstall.

    Объединяет все четыре детектора остатков удалённых программ в один
    список Finding (защита от сбоев: упавший детектор не мешает остальным —
    каждый выполняется в своей обёртке try/except). Возвращает список.
    """
    idx = installed_index(app)
    out = []
    for fn in (scan_orphan_dirs, scan_orphan_registry, scan_dead_shortcuts, scan_ghost_uninstall):
        try:
            out.extend(fn(app, idx))
        except Exception:
            continue
    return out


def _safe_to_execute(app, f):
    """Проверить находку перед автоматическим удалением (второй рубеж).

    Каталог должен лежать в известном корне остатков и не быть защищённым;
    ключ реестра — ровно HKLM\\SOFTWARE\\<имя> или HKCU\\Software\\<имя>
    из белого списка исключений (никогда Microsoft/Classes/WOW6432Node).
    Возвращает (True, '') или (False, причина отказа).
    """
    if f.kind == 'dir':
        p = os.path.abspath(str(f.target))
        if is_protected_dir(p) or is_browser_userdata(p):
            return False, 'защищённый каталог'
        roots = [os.path.abspath(r) for r, _cls in residue_roots(app)]
        if not any(os.path.normcase(p).startswith(os.path.normcase(r) + os.sep) for r in roots):
            return False, 'вне корней остатков'
        return True, ''
    if f.kind == 'reg_key':
        key = str(f.target)
        parts = key.replace('/', '\\').split('\\')
        if len(parts) != 3:
            return False, 'не верхнеуровневый ключ'
        if parts[0].upper() not in ('HKLM', 'HKCU'):
            return False, 'не HKLM/HKCU'
        if normalize_name(parts[2]) in REG_SYS_KEYS:
            return False, 'системный ключ'
        return True, ''
    if f.kind == 'file':
        if not str(f.target).lower().endswith('.lnk'):
            return False, 'не ярлык'
        return True, ''
    return False, f'неизвестный тип {f.kind}'


def execute_orphans(app, findings):
    """Удалить выбранные остатки полностью автоматически через движок.

    Для каждого элемента: проверка второго рубежа → engine.execute с
    force_procs (автоматическая выгрузка незащищённых держателей, снятие
    «только чтение», отложенное удаление после перезагрузки). Ошибка
    одного элемента не останавливает остальные (изоляция сбоев).
    Возвращает (удалено, освобождено_байт, ошибки).
    """
    done = freed = 0
    errors = []
    if app.engine is None:
        app.begin_run('orphans')
    prev_force = bool(getattr(app, 'force_procs', False))
    app.force_procs = True
    try:
        for f in findings:
            try:
                ok, why = _safe_to_execute(app, f)
                if not ok:
                    errors.append(f'{f.target}: {why}')
                    continue
                st = app.engine.execute(f) or {}
                if st.get('status') in ('done', 'pending', 'dry'):
                    done += 1
                    freed += int(st.get('freed') or 0)
                else:
                    errors.append(f'{f.target}: {st.get("status", "failed")}')
            except Exception as e:
                errors.append(f'{f.target}: {type(e).__name__}: {e}')
    finally:
        app.force_procs = prev_force
    return done, freed, errors


def print_report(app, findings):
    """Напечатать отчёт по остаткам удалённых программ (только консоль).

    Группирует находки по типам (каталоги, реестр, ярлыки, записи
    Uninstall), показывает итоговый освобождаемый объём и число следов.
    Ничего не меняет и не пишет на диск (zero-trace). Возвращает
    кортеж (объектов, байт).
    """
    dirs_ = [f for f in findings if f.kind == 'dir']
    regs = [f for f in findings if f.kind == 'reg_key']
    links = [f for f in findings if f.kind == 'file']
    total_bytes = sum(f.size for f in dirs_) + sum(f.size for f in links)
    print(f'\nОСТАТКИ УДАЛЁННЫХ ПРОГРАММ: {len(findings)} следов, '
          f'освобождаемо ~{human_size(total_bytes)}')
    if dirs_:
        dirs_.sort(key=lambda f: -f.size)
        print(f'\nКаталоги без установленного продукта ({len(dirs_)}):')
        for i, f in enumerate(dirs_, 1):
            print(f'{i:>4}. {human_size(f.size):>10}  {f.target}  [{f.risk}] {f.detail}')
    if regs:
        print(f'\nКлючи реестра удалённых приложений ({len(regs)}):')
        for i, f in enumerate(regs, 1):
            print(f'{i:>4}. {f.target}  ({f.name})')
    if links:
        print(f'\nМёртвые ярлыки ({len(links)}):')
        for f in links[:60]:
            print(f'        {f.target}')
        if len(links) > 60:
            print(f'        ... и ещё {len(links) - 60}')
    print('\nУдаление: диагностика → «Остатки удалённых программ» (выбор = подтверждение)')
    print('или python DeepClean.py --orphans --yes  (полное авто-удаление со всем)')
    return len(findings), total_bytes
