import os
import subprocess
import time

from core import appx, dism, fs, winapi, winregapi
from core.consts import UNINSTALL_KEYS, UWP_BLOAT
from core.model import ActionResult, Finding, human_size
from modules.util import extract_exe_path, keep_newest_versions, parse_version_string, similarity

NT = winapi.NT


def scan_uwp(app):
    """Найти установленный UWP/bloatware и вернуть list[Finding] (M36).

    Сравнивает список Appx-пакетов с UWP_BLOAT, добавляет UWP-Office
    (risk='high') и опцию удаления всех не-фреймворк пакетов при
    allow_highrisk. Требует Windows и права администратора, иначе пустой
    список. Только обнаружение, удаление — в clean_uwp.
    """
    if not NT or not app.admin:
        return []
    out = []
    pkgs = appx.list_appx()
    installed = {p.get('Name', '') for p in pkgs}
    for bloat in UWP_BLOAT:
        if bloat in installed:
            out.append(Finding(module='M36', kind='appx', target=bloat, name=bloat, risk='medium',
                               action='exec', extra={'cmd': None, 'pkg': bloat},
                               detail='UWP/bloatware приложение'))
    office = [p for p in pkgs if 'Microsoft.Office' in str(p.get('Name', ''))]
    if office:
        out.append(Finding(module='M36', kind='appx', target='*Microsoft.Office*', name='Office (UWP)',
                           risk='high', action='exec', extra={'office': True},
                           detail='удаление UWP-Office командой Get-AppxPackage -AllUsers *Microsoft.Office* | Remove-AppxPackage -AllUsers'))
    if app.allow_highrisk:
        out.append(Finding(module='M36', kind='appx', target='ALL-nonframework', name='ВСЕ не-фреймворк UWP',
                           risk='high', action='exec', extra={'all': True},
                           detail='удаление всех неудаляемых не-фреймворковых пакетов (эксперт)'))
    return out


def clean_uwp(app, findings):
    """Удалить найденные UWP-пакеты и вернуть ActionResult (M36).

    Для Office и опции «все не-фреймворк» использует специальные
    команды appx; остальные пакеты снимаются по имени. В dry_run только
    счёт; ошибки выводятся в progress.info и errors.
    """
    r = ActionResult(module='M36', name='UWP/bloatware')
    r.started = time.time()
    for f in findings:
        r.total += 1
        if app.dry_run:
            r.done += 1
            continue
        try:
            if f.extra.get('office'):
                ok, err = appx.remove_office_appx()
            elif f.extra.get('all'):
                ok, err = appx.remove_all_nonframework()
            else:
                ok, err = appx.remove_appx_by_name(f.extra.get('pkg') or f.target)
            r.done += 1 if ok else 0
            r.failed += 0 if ok else 1
            if err:
                r.errors.append(f'{f.target}: {err[:200]}')
            app.progress.info(f'Appx {f.target}: removed={ok}')
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {e}')
    r.finished = time.time()
    return r


def scan_provisioned(app):
    """Найти предустановленные (provisioned) Appx-пакеты — list[Finding] (M37).

    Ищет провижин-пакеты, чьё DisplayName пересекается с UWP_BLOAT;
    требует Windows и права администратора. Только обнаружение.
    """
    if not NT or not app.admin:
        return []
    out = []
    for pkg in dism.list_provisioned():
        name = pkg.get('DisplayName', '')
        if any(b.lower() in name.lower() for b in UWP_BLOAT):
            out.append(Finding(module='M37', kind='appx', target=pkg['PackageName'], name=name, risk='medium',
                               action='provision', extra={'pkg': pkg['PackageName']},
                               detail='предустановленный пакет (provisioned)'))
    return out


def clean_provisioned(app, findings):
    """Снять provisioned-пакеты через DISM и вернуть ActionResult (M37).

    Удаляет запись провижин-пакета (не саму установленную копию),
    поэтому новые пользователи не получат bloatware. dry_run — только
    счёт, результат выводится в progress.info.
    """
    r = ActionResult(module='M37', name='Provisioned Appx')
    r.started = time.time()
    for f in findings:
        r.total += 1
        if app.dry_run:
            r.done += 1
            continue
        ok = dism.remove_provisioned(f.extra.get('pkg') or f.target)
        r.done += 1 if ok else 0
        r.failed += 0 if ok else 1
        app.progress.info(f'Provisioned {f.target}: ok={ok}')
    r.finished = time.time()
    return r


def scan_store(app):
    """Вернуть Finding на удаление Microsoft Store (M38, risk='high').

    Всегда возвращает один элемент с action='store'; реальное удаление
    выполняется только в clean_store при allow_highrisk. Требует Windows
    и права администратора, иначе пустой список.
    """
    if not NT or not app.admin:
        return []
    return [Finding(module='M38', kind='appx', target='Microsoft.WindowsStore', name='Microsoft Store',
                    risk='high', action='store', extra={'store': True},
                    detail='удаление Store (высокий риск: сломает установку приложений)')]


def clean_store(app, findings):
    """Удалить Microsoft Store и вернуть ActionResult (M38).

    Операция высокого риска: пропускается в dry_run или без
    allow_highrisk (учитывается в skipped). Ошибки appx.remove_store
    попадают в errors.
    """
    r = ActionResult(module='M38', name='Microsoft Store (опционально)')
    r.started = time.time()
    for f in findings:
        r.total += 1
        if app.dry_run or not app.allow_highrisk:
            r.skipped += 1
            continue
        ok, err = appx.remove_store()
        r.done += 1 if ok else 0
        r.failed += 0 if ok else 1
        if err:
            r.errors.append(err[:200])
        app.progress.info(f'Store: removed={ok}')
    r.finished = time.time()
    return r


def installed_products(app):
    """Собрать установленные программы из веток реестра Uninstall.

    Обходит UNINSTALL_KEYS (с учётом WOW6432Node), читает DisplayName,
    версию, издателя, размер и строки деинсталляции. Возвращает список
    dict; вне Windows — пустой список.
    """
    out = []
    if not NT:
        return out
    for key in UNINSTALL_KEYS:
        wow64 = 32 if 'WOW6432Node' in key else 0
        for sub in (winregapi.enum_keys(key, wow64) or []):
            k = f'{key}\\{sub}'
            disp = winregapi.query_value(k, 'DisplayName', wow64) or sub
            out.append({
                'key': k, 'name': disp, 'wow64': wow64,
                'version': winregapi.query_value(k, 'DisplayVersion', wow64) or '',
                'publisher': winregapi.query_value(k, 'Publisher', wow64) or '',
                'size': winregapi.query_value(k, 'EstimatedSize', wow64) or 0,
                'uninstall': winregapi.query_value(k, 'UninstallString', wow64) or '',
                'quiet': winregapi.query_value(k, 'QuietUninstallString', wow64) or '',
                'location': winregapi.query_value(k, 'InstallLocation', wow64) or '',
                'date': winregapi.query_value(k, 'InstallDate', wow64) or ''
            })
    return out


def scan_smart_uninstaller(app):
    """Отчёт по установленным программам — list[Finding] (M39, report).

    Формирует сводку по всем продуктам и отдельные находки для крупных
    (>500 MB). Только чтение: деинсталляция выполняется в экспертном
    режиме с подтверждением по каждому продукту.
    """
    prods = installed_products(app)
    out = []
    total = sum(int(p['size']) * 1024 for p in prods)
    out.append(Finding(module='M39', kind='report', target='Uninstall', name='Установленные программы',
                       count=len(prods), action='report',
                       detail=f'{len(prods)} продуктов, заявленный размер ~{human_size(total)}; '
                              f'деинсталляция — в экспертном режиме (подтверждение по каждому)'))
    for p in prods:
        if p['size'] and int(p['size']) * 1024 > 500 * 2**20:
            out.append(Finding(module='M39', kind='report', target=p['key'], name=p['name'], action='report',
                               size=int(p['size']) * 1024, extra={'product': p},
                               detail=f"крупный продукт >500MB ({p['publisher'][:40]})"))
    return out


def uninstall_product(app, product):
    """Построить команду тихой деинсталляции продукта.

    Предпочитает QuietUninstallString; для msiexec формирует команду
    с /x {GUID} /qn /norestart, иначе разбивает UninstallString.
    Возвращает список аргументов или None, если способа нет.
    """
    quiet = product.get('quiet')
    if quiet:
        cmd = [quiet] if '"' not in quiet else _split_cmd(quiet)
    elif product.get('uninstall', '').lower().startswith('msiexec'):
        return [product.get('uninstall').split(' ')[0] or 'msiexec', '/x'] + _msi_args(product)
    elif product.get('uninstall'):
        return _split_cmd(product['uninstall'])
    return None


def _split_cmd(s):
    """Разбить строку команды на список аргументов через shlex.

    При некорректных кавычках (ValueError) возвращает исходную строку
    как одиночный элемент списка.
    """
    import shlex
    try:
        return shlex.split(s)
    except ValueError:
        return [s]


def _msi_args(product):
    """Собрать аргументы тихого удаления MSI-пакета.

    Ищет GUID продукта в UninstallString или ключе реестра; при находке
    возвращает ['/x', GUID, '/qn', '/norestart'], иначе пустой список.
    """
    import re
    m = re.search(r'\{[0-9A-Fa-f-]{36}\}', product.get('uninstall', '') or product.get('key', ''))
    if m:
        return ['/x', m.group(0), '/qn', '/norestart']
    return []


def scan_version_pruning(app):
    """Найти старые версии приложений — list[Finding] (M40, delete).

    Сканирует Program Files и AppData; «активными» считаются пути из
    реестра Uninstall и целей ярлыков Пуска, поэтому свежие версии
    сохраняются. Защищённые каталоги пропускаются, удаление — движком
    по action='delete'.
    """
    roots = app.expander.program_dirs() + [p for p in app.expander.all_appdata()
                                           if p.endswith(('Local', 'Roaming'))]
    active = []
    if NT:
        for p in installed_products(app):
            for field in ('location', 'uninstall'):
                v = p.get(field) or ''
                if v:
                    active.append(v)
        for prof in app.expander.profile_paths():
            sm = os.path.join(prof, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs')
            for kind, p, sz in fs.iter_tree(sm, max_depth=6):
                if kind == 'file' and p.lower().endswith('.lnk'):
                    try:
                        with open(fs.long_path(p), 'rb') as fh:
                            from modules.util import lnk_targets
                            active.extend(lnk_targets(fh.read(4096)))
                    except OSError:
                        continue
    out = []
    for root in roots:
        if not os.path.isdir(fs.long_path(root)):
            continue
        try:
            names = [e.name for e in os.scandir(fs.long_path(root)) if e.is_dir(follow_symlinks=False)]
        except OSError:
            continue
        for old_name, keep in keep_newest_versions(names, active):
            full = os.path.join(root, old_name)
            if scanutil_is_protected(full):
                continue
            size = fs.dir_size(full, deadline=time.monotonic() + 60)[0]
            keep_str = ', '.join(sorted(keep))[:60]
            out.append(Finding(module='M40', kind='dir', target=full, name=old_name, size=size, risk='medium',
                               action='delete', detail=f'старая версия (актуальна: {keep_str})'))
    return out


def scanutil_is_protected(path):
    """Локальная обёртка над core.scanutil.is_protected_dir.

    Возвращает True, если путь входит в защищённый системный каталог
    и не подлежит удалению. Импорт выполнен отложенно.
    """
    from core.scanutil import is_protected_dir
    return is_protected_dir(path)


def scan_webview2(app):
    """Найти дубли рантайма WebView2 и его кэши — list[Finding] (M41).

    В системных каталогах EdgeWebView оставляет только новейшую версию,
    старые помечаются к удалению; в профилях ищет кэши EBWebView
    (risk='low'). Только обнаружение, удаление — движком (delete).
    """
    out = []
    env = app.expander.build()['env']
    for base in (os.path.join(env.get('PROGRAMFILES(X86)', ''), 'Microsoft', 'EdgeWebView', 'Application'),
                 os.path.join(env.get('PROGRAMFILES', ''), 'Microsoft', 'EdgeWebView', 'Application')):
        if not os.path.isdir(fs.long_path(base)):
            continue
        try:
            vers = [e.name for e in os.scandir(fs.long_path(base))
                    if e.is_dir(follow_symlinks=False) and parse_version_string(e.name) != (0,)]
        except OSError:
            continue
        if len(vers) < 2:
            continue
        vers_sorted = sorted(vers, key=parse_version_string)
        for old in vers_sorted[:-1]:
            full = os.path.join(base, old)
            size = fs.dir_size(full)[0]
            out.append(Finding(module='M41', kind='dir', target=full, name=f'WebView2 {old}', size=size,
                               risk='medium', action='delete',
                               detail=f'дубль рантайма WebView2 (оставлена {vers_sorted[-1]})'))
    for prof in app.expander.profile_paths():
        out.extend(_per_app_webview_cache(app, prof))
    return out


def _per_app_webview_cache(app, prof):
    """Найти кэши EBWebView в профиле пользователя (M41).

    Обходит AppData/Local на глубину 4, для каталогов EBWebView
    проверяет сегменты кэша Chromium (CHROMIUM_CACHE_SEGS); обход
    ограничен 4000 просмотренными записями. Возвращает list[Finding].
    """
    out = []
    base = os.path.join(prof, 'AppData', 'Local')
    if not os.path.isdir(fs.long_path(base)):
        return out
    seen = 0
    for kind, p, sz in fs.iter_tree(base, max_depth=4):
        if kind != 'dir':
            continue
        if os.path.basename(p) == 'EBWebView':
            from core.consts import CHROMIUM_CACHE_SEGS
            for seg in CHROMIUM_CACHE_SEGS:
                d = os.path.join(p, *seg.split('/'))
                if os.path.isdir(fs.long_path(d)):
                    size = fs.dir_size(d, deadline=time.monotonic() + 30)[0]
                    out.append(Finding(module='M41', kind='dir', target=d, name=seg, size=size, risk='low',
                                       action='delete', detail='кэш встроенного WebView2'))
        seen += 1
        if seen > 4000:
            break
    return out
