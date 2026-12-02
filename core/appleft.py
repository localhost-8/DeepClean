"""M84: Остатки удалённых программ — умный детектор «хвостов» после деинсталляции.

Когда программу удаляют, стандартный деинсталлятор часто оставляет:
- папки в ProgramData, AppData (Local/Roaming/LocalLow), Program Files;
- мёртвые записи деинсталляции и App Paths в реестре;
- ярлыки меню «Пуск», указывающие в пустоту.

Модуль строит «портрет установленного» (реестр деинсталляции, App Paths,
пакеты Appx, ярлыки, запущенные процессы) и помечает папки-кандидаты,
которые НИКАК не связаны ни с одним установленным продуктом. Каждая
находка снабжается доказательной базой (exe/dll/uninstall-логи, размер,
возраст), чтобы решение было точным и конкретным, а не «наугад».

Границы безопасности: защищённые системные каталоги и каталоги Microsoft
не трогаются; браузерные данные защищены отдельной проверкой; удаление
выполняется штатным движком (dry-run, исключения, подтверждение).
"""

import os
import time

from core import fs, winapi
from core.model import Finding, human_size
from modules.util import normalize_name, similarity

NT = winapi.NT

# Каталоги, которые никогда не помечаются как остатки: системная
# инфраструктура, общие данные вендоров и служебные папки Windows.
LEFTOVER_WHITELIST = {
    # ядро системы и Microsoft
    'microsoft', 'windows', 'windowsapps', 'packages', 'package cache',
    'common files', 'commonfiles', 'microsoftedge', 'microsoft edge',
    'edgeupdate', 'edgewebview', 'edgewebview2', 'webview2', 'onedrive',
    'windows defender', 'windowsdefender', 'defender', 'securityhealthservice',
    'comms', 'placeholderstack', 'connecteddevicesplatform', 'peerdistrepubsvc',
    'usoshared', 'windowssecurity', 'microsoftoffice', 'office', 'clicktorun',
    # общие вендорские и рантайм-каталоги
    'intel', 'nvidia', 'amd', 'ati', 'asus', 'asusrog', 'gigabyte', 'msi',
    'realtek', 'dell', 'hp', 'lenovo', 'acer', 'razer', 'logitech', 'corsair',
    'adobe', 'mozilla', 'google', 'chrome', 'chromium', 'bravesoftware',
    'opera software', 'vivaldi', 'yandex', 'python', 'python3', 'nodejs',
    'node', 'npm-cache', 'pip', 'docker', 'jetbrains', 'git', 'github',
    'oracle', 'java', 'openjdk', 'adoptium', 'zulu', 'microsoftvisualstudio',
    'visualstudio', 'dotnet', 'windows communication foundation', 'powershell',
    'windowspowershell', 'powershell-7', 'nuget', 'winrar', '7-zip', '7zip',
    # игровым платформам и лаунчерам — отдельные модули (M49/M74)
    'steam', 'steamlibrary', 'valve', 'epicgames', 'epic games', 'riotgames',
    'riot games', 'battle.net', 'ubisoft', 'ubisoft game launcher', 'uplay',
    'gog', 'gog galaxy', 'origin', 'ea games', 'ea desktop', 'xbox',
    # служебное
    'temp', 'tmp', 'crashdumps', 'crashpad', 'squirreltemp', 'squirreltemp',
    'isolation', 'isolatedstorage', 'deployment', 'assembly', 'desktop',
    'documents', 'downloads', 'music', 'pictures', 'videos', 'public',
    'default', 'default user', 'all users', 'd3dscache', 'shadercache',
    'dxcache', 'nvidia corporation', 'glcache', 'grshadercache', 'dawn-cache',
    'windows kits', 'windows accessories', 'windows powershell', 'mobaxterm',
    'openssh', 'windows terminal', 'terminal', 'wsl', 'vmware', 'virtualbox',
    'openvpn', 'wireguard', 'tailscale', 'printer', 'printers', 'scans',
}

# Порог похожести имени папки на имя установленного продукта: выше —
# считаем, что папка принадлежит живому приложению и не трогаем.
MATCH_SIMILARITY = 0.84

# Минимальный «вес доказательств», чтобы папка считалась остатком
# приложения (а не случайной папкой с данными).
MIN_CONFIDENCE = 2

# Максимум папок-находок за один проход (защита от взрыва списка).
MAX_FINDINGS = 300


def _norm(s):
    """Нормализованное имя для сравнения: только a-z0-9, нижний регистр.

    Убирает пробелы, дефисы и пунктуацию, чтобы «My App» и «myapp»
    считались одним именем.
    """
    return normalize_name(s)


def _first_word(s):
    """Первое слово строки (для publisher → имя вендора)."""
    return _norm(str(s).split()[0]) if str(s or '').strip() else ''


def installed_picture(app):
    """Собрать «портрет установленного ПО» для отсева ложных срабатываний.

    Источники: записи деинсталляции (HKLM/HKCU), App Paths, ярлыки меню
    «Пуск», запущенные процессы, пакеты Appx. Возвращает словарь множеств
    нормализованных имён и путей.
    """
    from core import winregapi
    pic = {'names': set(), 'publishers': set(), 'dirs': set(),
           'exes': set(), 'pkg_prefixes': set(), 'products': []}
    try:
        from modules.apps import installed_products
        prods = installed_products(app) if NT else []
    except Exception:
        prods = []
    for p in prods:
        pic['products'].append(p)
        for field in ('name',):
            v = _norm(p.get(field) or '')
            if len(v) >= 3:
                pic['names'].add(v)
        pub = _first_word(p.get('publisher') or '')
        if len(pub) >= 3:
            pic['publishers'].add(pub)
        for field in ('location',):
            v = p.get(field) or ''
            if v:
                pic['dirs'].add(os.path.normcase(os.path.abspath(os.path.expandvars(v))))
        un = p.get('uninstall') or ''
        if un:
            from modules.util import extract_exe_path
            exe = extract_exe_path(un)
            if exe and os.path.isabs(exe):
                pic['exes'].add(os.path.normcase(os.path.expandvars(exe)))
    # App Paths: имена exe-файлов зарегистрированных приложений.
    if NT:
        for base_key in (r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths',
                         r'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths',
                         r'HKCU\Software\Microsoft\Windows\CurrentVersion\App Paths'):
            try:
                subs = winregapi.enum_keys(base_key) or []
            except Exception:
                continue
            for sub in subs:
                pic['names'].add(_norm(os.path.splitext(sub)[0]))
                try:
                    v = winregapi.query_value(f'{base_key}\\{sub}', '') or ''
                except Exception:
                    continue
                exe = str(v).strip('"')
                if exe and os.path.isabs(exe):
                    pic['exes'].add(os.path.normcase(os.path.expandvars(exe)))
    # Пакеты Appx/UWP (в т.ч. «Microsoft.WindowsCalculator_8weky...»).
    try:
        from core import appx
        for pkg in (appx.list_appx() if NT and app.admin else []):
            full = str(pkg.get('Name', ''))
            if full:
                pic['names'].add(_norm(full))
                pic['pkg_prefixes'].add(_norm(full.split('_')[0]))
    except Exception:
        pass
    # Ярлыки меню «Пуск» — их цели считаются живыми приложениями.
    for prof in app.expander.profile_paths():
        sm = os.path.join(prof, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu')
        common_sm = os.path.join(os.environ.get('ProgramData', 'C:\\ProgramData'),
                                 'Microsoft', 'Windows', 'Start Menu')
        for root in (sm, common_sm):
            seen = 0
            for kind, p, _sz in fs.iter_tree(root, max_depth=6, deadline=time.monotonic() + 15):
                if kind != 'file' or not p.lower().endswith('.lnk'):
                    continue
                seen += 1
                if seen > 600:
                    break
                try:
                    with open(fs.long_path(p), 'rb') as fh:
                        from modules.util import lnk_targets
                        for t in lnk_targets(fh.read(4096)):
                            if os.path.isabs(t):
                                pic['dirs'].add(os.path.normcase(os.path.dirname(os.path.expandvars(t))))
                                pic['exes'].add(os.path.normcase(os.path.expandvars(t)))
                except OSError:
                    continue
    # Запущенные процессы — их каталоги живые.
    try:
        from core import procman
        for pr in procman.snapshot(with_exe=True):
            exe = pr.get('exe') or ''
            if exe:
                pic['dirs'].add(os.path.normcase(os.path.dirname(exe)))
                pic['exes'].add(os.path.normcase(exe))
    except Exception:
        pass
    return pic


def match_installed(name, path, pic):
    """Проверить, связана ли папка с установленным ПО.

    Возвращает (True, 'причина') если связана — папку трогать нельзя,
    иначе (False, ''). Проверки: точное имя, вендор, путь установки,
    похожесть на имя продукта, префикс Appx-пакета.
    """
    nname = _norm(name)
    if len(nname) < 2:
        return True, 'слишком короткое имя (не приложение)'
    if nname in pic['names']:
        return True, 'имя совпадает с установленным продуктом/App Paths'
    if nname in pic['pkg_prefixes']:
        return True, 'префикс Appx-пакета'
    if nname in pic['publishers']:
        return True, 'имя вендора установленного продукта'
    ncp = os.path.normcase(os.path.abspath(path))
    for d in pic['dirs']:
        if ncp == d or ncp.startswith(d + os.sep) or d.startswith(ncp + os.sep):
            return True, 'путь пересекается с каталогом установки'
    for prod in pic['products']:
        pn = _norm(prod.get('name') or '')
        if pn and (similarity(nname, pn) >= MATCH_SIMILARITY
                   or (len(pn) >= 4 and (pn in nname or nname in pn))):
            return True, f"похоже на установленный продукт: {prod.get('name', '')[:48]}"
    return False, ''


def folder_confidence(path, deadline=None):
    """Оценить «похожесть на остатки приложения» по содержимому папки.

    Считаются доказательства: exe-файлы, uninstall-логи NSIS/Inno,
    dll-библиотеки, объём, число файлов. Возвращает (балл, [факты]).
    """
    facts = []
    score = 0
    has_exe = False
    has_dll = False
    has_uninstall = False
    files = 0
    try:
        it = os.scandir(fs.long_path(path))
    except OSError:
        return 0, ['нет доступа']
    with it:
        for e in it:
            try:
                if e.is_dir(follow_symlinks=False):
                    continue
                if not e.is_file(follow_symlinks=False):
                    continue
            except OSError:
                continue
            files += 1
            low = e.name.lower()
            ext = os.path.splitext(low)[1]
            if ext == '.exe':
                has_exe = True
                if low.startswith(('unins', 'uninst', 'unwise', 'helper')):
                    has_uninstall = True
            elif ext == '.dll':
                has_dll = True
            elif low.startswith(('install', 'setup')) and ext in ('.log', '.ini'):
                has_uninstall = True
            if files > 400:
                break
    if has_exe:
        score += 2
        facts.append('есть exe')
    if has_uninstall:
        score += 2
        facts.append('есть uninstall-маркеры')
    if has_dll:
        score += 1
        facts.append('есть dll')
    if files >= 20:
        score += 1
        facts.append(f'файлов ≥20 ({files})')
    return score, facts


def _residue_roots(app):
    """Корни, в которых ищем остатки: Program Files, ProgramData, AppData.

    Включает программные и игровые каталоги со всех фиксированных дисков
    (expander уже собирает их с учётом дискового фильтра).
    """
    roots = []
    for r in (app.expander.program_dirs() + app.expander.all_appdata()
              + app.expander.game_dirs()):
        if r not in roots:
            roots.append(r)
    env = app.expander.build()['env']
    for k in ('PROGRAMDATA', 'ALLUSERSPROFILE', 'PUBLIC'):
        p = env.get(k)
        if p and p not in roots:
            roots.append(p)
    return [r for r in roots if os.path.isdir(fs.long_path(r))]


def _dir_age_days(path):
    """Возраст папки в днях (по времени изменения самой папки)."""
    try:
        return max(0, (time.time() - fs.file_mtime(path)) / 86400.0)
    except OSError:
        return -1


def scan_uninstall_leftovers(app):
    """Скан M84: папки-остатки удалённых программ + связанные следы.

    Для каждой папки-сироты добавляются связанные находки: мёртвые записи
    деинсталляции и ярлыки, указывающие внутрь папки. Действие — delete,
    но подтверждение для M84 всегда отдельное (граница безопасности).
    """
    if not NT:
        return []
    out = []
    pic = installed_picture(app)
    roots = _residue_roots(app)
    # Быстрая карта путей установки, чтобы не проверять каждую папку
    # полным перебором продуктов: путь внутри каталога установки — живое.
    candidates = []
    for root in roots:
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
            name = e.name
            nname = _norm(name)
            if nname in LEFTOVER_WHITELIST or name.lower() in LEFTOVER_WHITELIST:
                continue
            from core.scanutil import is_protected_dir, is_browser_userdata
            full = os.path.join(root, name)
            if is_protected_dir(full) or is_browser_userdata(full):
                continue
            if app.is_excluded(full):
                continue
            candidates.append((name, full))
    for name, full in candidates:
        if len(out) >= MAX_FINDINGS:
            break
        try:
            matched, reason = match_installed(name, full, pic)
        except Exception:
            continue
        if matched:
            continue
        try:
            score, facts = folder_confidence(full, deadline=time.monotonic() + 20)
        except Exception:
            continue
        if score < MIN_CONFIDENCE:
            continue
        size = 0
        try:
            size = fs.dir_size(full, deadline=time.monotonic() + 90)[0]
        except Exception:
            size = 0
        if size < 512 * 1024:
            continue
        age = _dir_age_days(full)
        age_txt = f'{int(age)} дн.' if age >= 0 else '?'
        out.append(Finding(module='M84', kind='dir', target=full, name=name, size=size,
                           risk='high', action='delete',
                           detail=f'приложение не установлено · доказательства: {", ".join(facts)} · возраст {age_txt}'))
    # Связанные следы: реестр и ярлыки, указывающие внутрь остатков.
    out.extend(_registry_ties(app, [f.target for f in out if f.kind == 'dir']))
    return out


def _registry_ties(app, orphan_dirs):
    """Мёртвые записи деинсталляции/App Paths, указывающие внутрь остатков.

    Точность важнее полноты: берём только те ключи, чей InstallLocation
    или UninstallString лежит ВНУТРИ одной из папок-остатков — значит,
    продукт деинсталлирован, а запись и следы остались.
    """
    from core import winregapi
    ties = []
    nc_orphans = [os.path.normcase(os.path.abspath(d)) for d in orphan_dirs]

    def inside_orphans(p):
        try:
            nc = os.path.normcase(os.path.abspath(os.path.expandvars(str(p))))
        except Exception:
            return False
        return any(nc == o or nc.startswith(o + os.sep) for o in nc_orphans)

    for root_key in (r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                     r'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
                     r'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'):
        try:
            subs = winregapi.enum_keys(root_key) or []
        except Exception:
            continue
        wow64 = 32 if 'WOW6432Node' in root_key else 0
        for sub in subs:
            key = f'{root_key}\\{sub}'
            try:
                loc = winregapi.query_value(key, 'InstallLocation', wow64) or ''
                un = winregapi.query_value(key, 'UninstallString', wow64) or ''
                disp = winregapi.query_value(key, 'DisplayName', wow64) or sub
            except Exception:
                continue
            if inside_orphans(loc) or inside_orphans(un):
                ties.append(Finding(module='M84', kind='reg_key', target=key, name=str(disp),
                                    risk='medium', action='delete',
                                    extra={'reg': {'key': key, 'wow64': wow64}},
                                    detail='запись деинсталлятора указывает внутрь остатков удалённой программы'))
    # Ярлыки меню «Пуск», ведущие внутрь остатков.
    for prof in app.expander.profile_paths():
        for sm_root in (os.path.join(prof, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu'),
                        os.path.join(os.environ.get('ProgramData', 'C:\\ProgramData'),
                                     'Microsoft', 'Windows', 'Start Menu')):
            for kind, p, _sz in fs.iter_tree(sm_root, max_depth=6,
                                             deadline=time.monotonic() + 15):
                if kind != 'file' or not p.lower().endswith('.lnk'):
                    continue
                try:
                    with open(fs.long_path(p), 'rb') as fh:
                        from modules.util import lnk_targets
                        targets = lnk_targets(fh.read(4096))
                except OSError:
                    continue
                if any(inside_orphans(t) for t in targets):
                    ties.append(Finding(module='M84', kind='file', target=p,
                                        name=os.path.basename(p), risk='low', action='delete',
                                        detail='ярлык указывает на удалённую программу'))
    return ties


def find_similar_folders(app, name, deadline_sec=180):
    """Поиск по имени: все папки, похожие на приложение, на всех дисках.

    Возвращает список словарей {path, size, installed}: installed=True,
    если папка связана с установленным продуктом (трогать нельзя).
    Используется в диагностике для ручной проверки конкретного имени.
    """
    from core import diskan, expander
    pic = installed_picture(app)
    found = diskan.find_folders(name, expander.fixed_drives(), cap=60,
                                deadline_sec=deadline_sec)
    out = []
    for p in found:
        try:
            if _norm(os.path.basename(p)) in LEFTOVER_WHITELIST:
                continue
            matched, _reason = match_installed(os.path.basename(p), p, pic)
            size = fs.dir_size(p, deadline=time.monotonic() + 20)[0]
        except Exception:
            continue
        out.append({'path': p, 'size': size, 'installed': matched})
    out.sort(key=lambda x: -x['size'])
    return out


def auto_clean_report(app, findings=None):
    """Сводка для авточистки: сколько и чего будет удалено полностью.

    Группирует находки M84 по типам (папки/реестр/ярлыки) и считает
    освобождаемое место — для одного явного подтверждения пользователем.
    """
    findings = findings if findings is not None else scan_uninstall_leftovers(app)
    dirs = [f for f in findings if f.kind == 'dir']
    regs = [f for f in findings if f.kind == 'reg_key']
    lnks = [f for f in findings if f.kind == 'file']
    total = sum(f.size for f in dirs)
    return {'findings': findings, 'dirs': len(dirs), 'reg': len(regs),
            'shortcuts': len(lnks), 'bytes': total,
            'bytes_h': human_size(total)}


def execute_leftovers(app, findings, kill_locks=None):
    """Автоматическое удаление всех следов с обходом блокировок.

    Для каждой папки: выгрузка незащищённых процессов, запускующихся из
    неё, затем удаление штатным движоком (long-path, PFRO при занятости).
    Ошибки отдельного элемента НЕ прерывают обработку остальных.
    """
    from core import diskan, procman
    from core.model import ActionResult
    if kill_locks is None:
        kill_locks = bool(getattr(app, 'force_procs', False))
    r = ActionResult(module='M84', name='Остатки удалённых программ')
    r.started = time.time()
    if app.engine is None:
        app.begin_run('appclean')
    for f in findings:
        if app.stop_event.is_set():
            break
        r.total += 1
        try:
            if f.kind == 'dir' and kill_locks and not app.dry_run:
                for pr in diskan.folder_processes(f.target):
                    if pr.get('protected'):
                        continue
                    try:
                        procman.kill(pr['pid'])
                    except Exception:
                        continue
            st = app.engine.execute(f)
            status = st.get('status', 'failed')
            if status in ('done', 'pending', 'dry'):
                r.done += 1
                if status == 'pending':
                    r.pending += 1
            elif status == 'skipped':
                r.skipped += 1
            else:
                r.failed += 1
                r.errors.append(f'{f.target}: не удалено (нет прав или файл занят)')
            r.freed += st.get('freed', 0)
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {type(e).__name__}: {e}')
    r.finished = time.time()
    return r
