import ctypes
import os
import time

from core import fs, scanutil, winapi
from core.consts import UPDATER_DIRS
from core.model import ActionResult, Finding

NT = winapi.NT

SHERB_NOCONFIRMATION = 0x1
SHERB_NOPROGRESSUI = 0x2
SHERB_NOSOUND = 0x4


def empty_recycle_bin_native(drive):
    """Очистить корзину диска через нативный SHEmptyRecycleBinW.

    Вызывается без подтверждения, прогресса и звука; возвращает True
    при rc==0. Вне Windows или при ошибке WinAPI — False.
    """
    if not NT:
        return False
    try:
        shell = winapi.shell32
        shell.SHEmptyRecycleBinW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_ulong]
        shell.SHEmptyRecycleBinW.restype = ctypes.c_int
        rc = shell.SHEmptyRecycleBinW(None, drive, SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND)
        return rc == 0
    except Exception:
        return False


def scan_temp_user(app):
    """Найти пользовательские Temp-каталоги — list[Finding] (M01).

    Собирает temp-пути из expander, исключая находящиеся внутри
    WINDIR, и делегирует scanutil.scan_root_list (risk='low').
    Только обнаружение, удаление — движком.
    """
    roots = [p for p in app.expander.build()['temp']]
    windir = app.expander.build()['env'].get('WINDIR', '')
    if windir:
        roots = [r for r in roots if not os.path.normcase(str(r)).startswith(os.path.normcase(windir))]
    return scanutil.scan_root_list(app, 'M01', roots, risk='low', note='temp пользователя')


def scan_temp_system(app):
    """Найти системные Temp-каталоги — list[Finding] (M02).

    Проверяет Windows\\Temp и Temp в корне системного диска через
    scanutil.scan_root_list (risk='low'). Удаление — движком.
    """
    env = app.expander.build()['env']
    roots = []
    if env.get('WINDIR'):
        roots.append(os.path.join(env['WINDIR'], 'Temp'))
    if env.get('SYSTEMDRIVE'):
        roots.append(os.path.join(env['SYSTEMDRIVE'] + os.sep, 'Temp'))
    return scanutil.scan_root_list(app, 'M02', roots, risk='low', note='системный temp')


def scan_recycle_bin(app):
    """Найти содержимое корзины всех дисков — list[Finding] (M03).

    Обходит SID-подкаталоги корзины, считает размеры с дедлайном
    120 с (подозрение на бомбу помечается bomb-suspect). Все находки
    risk='low' с удалением через движок.
    """
    roots = app.expander.build()['recycle']
    out = []
    for root in roots:
        if not os.path.isdir(fs.long_path(root)):
            continue
        try:
            for e in os.scandir(fs.long_path(root)):
                if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                    continue
                full = os.path.join(root, e.name)
                size, files, dirs, trunc = fs.dir_size(full, deadline=time.monotonic() + 120)
                out.append(Finding(module='M03', kind='dir', target=full, name=e.name, size=size,
                                   count=files + dirs, risk='low', action='delete',
                                   detail='корзина' + (' bomb-suspect' if trunc else '')))
        except OSError:
            continue
    return out


def clean_recycle_bin(app, findings):
    """Очистить корзину и вернуть ActionResult (M03).

    Сначала вызывает нативную SHEmptyRecycleBinW для каждого диска,
    затем досматривает остатки через движок (pending тоже считается
    done). В dry_run только считает freed по размеру находок.
    """
    r = ActionResult(module='M03', name='Корзина всех дисков (нативная очистка)')
    r.started = time.time()
    r.total = len(findings)
    r.freed = sum(f.size for f in findings)
    if app.dry_run:
        r.done = r.total
        r.finished = time.time()
        return r
    if NT:
        for d in app.expander.build()['drives']:
            if empty_recycle_bin_native(d):
                app.progress.info(f'Корзина {d}: очищена через SHEmptyRecycleBin')
    for f in findings:
        st = app.engine.execute(f)
        if st.get('status') in ('done', 'dry'):
            r.done += 1
        elif st.get('status') == 'pending':
            r.done += 1
            r.pending += 1
        else:
            r.failed += 1
    r.finished = time.time()
    return r


def scan_windows_old(app):
    """Найти старые копии ОС и бэкапы — list[Finding] (M04).

    Проверяет Windows.old, $WINDOWS.~BT/WS, WindowsImageBackup и
    RegBack (risk='high', delete), а также ntuser-бэкапы в профилях.
    Только чтение; удаление выполняет движок.
    """
    env = app.expander.build()['env']
    roots = []
    sd = env.get('SYSTEMDRIVE', 'C:')
    windir = env.get('WINDIR', r'C:\Windows')
    for p in (os.path.join(sd + os.sep, 'Windows.old'), os.path.join(sd + os.sep, '$WINDOWS.~BT'),
              os.path.join(sd + os.sep, '$WINDOWS.~WS'), os.path.join(sd + os.sep, 'WindowsImageBackup'),
              os.path.join(windir, 'System32', 'config', 'RegBack')):
        roots.append(p)
    for d in app.expander.build()['drives']:
        p = os.path.join(d, 'WindowsImageBackup')
        if p not in roots:
            roots.append(p)
    out = scanutil.scan_root_list(app, 'M04', roots, risk='high', action='delete', note='бэкап/старая ОС')
    for prof in app.expander.profile_paths():
        out.extend(scanutil.scan_files(app, 'M04', [os.path.dirname(prof)],
                                       patterns=('ntuser.dat.bak', 'ntuser.bak', '*.reg.bak'),
                                       detail_prefix='остатки бэкапов реестра'))
    return out


def scan_vss_shadows(app):
    """Сформировать находки по теневым копиям — list[Finding] (M05).

    Для каждого фиксированного диска возвращает одну находку
    (risk='high', action='shadow', mode='oldest') — сам сканер
    размер не считает, удаление старых копий с созданием свежей
    точки выполняет движок. Вне Windows — пустой список.
    """
    if not NT:
        return []
    out = []
    for d in app.expander.build()['drives']:
        letter = d[0] if len(d) > 1 and d[1] == ':' else 'C'
        f = Finding(module='M05', kind='shadow', target=d, name=f'Теневые копии {letter}:', size=0,
                    risk='high', action='shadow', extra={'drive': d, 'mode': 'oldest'},
                    detail='удаление старых теневых копий с созданием свежей точки')
        out.append(f)
    return out


def scan_delivery_optimization(app):
    """Найти кэш оптимизации доставки — list[Finding] (M06).

    Проверяет ServiceProfiles/NetworkService и SoftwareDistribution
    через scanutil.scan_root_list (risk='low'). Удаление — движком.
    """
    env = app.expander.build()['env']
    roots = []
    if env.get('WINDIR'):
        roots.append(os.path.join(env['WINDIR'], 'ServiceProfiles', 'NetworkService', 'AppData', 'Local',
                                  'Microsoft', 'Windows', 'DeliveryOptimization', 'Cache'))
        roots.append(os.path.join(env['WINDIR'], 'SoftwareDistribution', 'DeliveryOptimization'))
    return scanutil.scan_root_list(app, 'M06', roots, risk='low', note='кэш оптимизации доставки')


def scan_patch_cache(app):
    """Найти осиротевшие MSI/MSP-патчи — list[Finding] (M08).

    Сравнивает содержимое Windows\\Installer\\$PatchCache$ со
    списком пакетов, на которые ссылаются записи установщика в
    реестре (LocalPackage, только с правами администратора).
    Нессылочные файлы помечаются risk='medium' к удалению.
    """
    from core import winregapi
    env = app.expander.build()['env']
    base = os.path.join(env.get('WINDIR', r'C:\Windows'), 'Installer', '$PatchCache$')
    out = []
    if not os.path.isdir(fs.long_path(base)):
        return out
    referenced = set()
    if NT and app.admin:
        for sid_key in winregapi.enum_keys(r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData') or []:
            for prod in winregapi.enum_keys(
                    rf'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\{sid_key}\Products') or []:
                ip = winregapi.query_value(
                    rf'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\{sid_key}\Products\{prod}\InstallProperties',
                    'LocalPackage')
                if ip:
                    referenced.add(os.path.normcase(os.path.expandvars(ip)))
    for kind, p, sz in fs.iter_tree(base, max_depth=8):
        if kind != 'file':
            continue
        if os.path.normcase(p) in referenced:
            continue
        out.append(Finding(module='M08', kind='file', target=p, name=os.path.basename(p), size=sz,
                           risk='medium', action='delete', detail='осиротевший .msi/.msp патч'))
    return out


def scan_installer_temp(app):
    """Найти остатки установщиков — list[Finding] (M09).

    Ищет GUID-каталоги в корнях дисков и Config.Msi
    (risk='medium', delete). MSOCache выводится отдельной находкой
    risk='high' с action='report' — удалять только при отсутствии
    Office.
    """
    import re as _re
    env = app.expander.build()['env']
    roots = []
    for d in app.expander.build()['drives']:
        try:
            for name in os.listdir(d):
                if _re.fullmatch(r'\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}', name):
                    roots.append(os.path.join(d, name))
        except OSError:
            continue
    for extra in ('Config.Msi',):
        roots.append(os.path.join(env.get('SYSTEMDRIVE', 'C:') + os.sep, extra))
    out = scanutil.scan_root_list(app, 'M09', roots, risk='medium', note='остатки установщиков')
    mso = os.path.join(env.get('SYSTEMDRIVE', 'C:') + os.sep, 'MSOCache')
    if os.path.isdir(fs.long_path(mso)):
        size = fs.dir_size(mso)[0]
        out.append(Finding(module='M09', kind='dir', target=mso, name='MSOCache', size=size, risk='high',
                           action='report', detail='кэш установки Office (удалять только при отсутствии Office)'))
    return out


def scan_thumb_icon_cache(app):
    """Найти кэши эскизов и иконок — list[Finding] (M10).

    Для каждого профиля ищет thumbcache_*.db и iconcache_*.db
    в Explorer через scanutil.scan_files. Кэши безопасно удаляются и
    пересоздаются системой.
    """
    out = []
    for prof in app.expander.profile_paths():
        base = os.path.join(prof, 'AppData', 'Local', 'Microsoft', 'Windows', 'Explorer')
        out.extend(scanutil.scan_files(app, 'M10', [base], patterns=('thumbcache_*.db', 'iconcache_*.db'),
                                       detail_prefix='кэш эскизов/иконок'))
    return out


def scan_wer_dumps(app):
    """Найти отчёты об ошибках и дампы — list[Finding] (M11).

    Проверяет WER (ProgramData и профили), CrashDumps, Minidump и
    LiveKernelReports через scanutil.scan_root_list (risk='low').
    v3.7: системные корни (ProgramData WER, Minidump, LiveKernelReports)
    сканируются с keep_root=True — чистится только СОДЕРЖИМОЕ, сам
    каталог не трогается (инцидент 3.6: удаление системного корня в
    пользовательском режиме всегда падало 0/1). Удаление — движком.
    """
    env = app.expander.build()['env']
    roots = []
    keep = []
    if env.get('PROGRAMDATA'):
        keep.append(os.path.join(env['PROGRAMDATA'], 'Microsoft', 'Windows', 'WER'))
    for prof in app.expander.profile_paths():
        roots.append(os.path.join(prof, 'AppData', 'Local', 'CrashDumps'))
        roots.append(os.path.join(prof, 'AppData', 'Local', 'Microsoft', 'Windows', 'WER'))
    if env.get('WINDIR'):
        keep.append(os.path.join(env['WINDIR'], 'Minidump'))
        keep.append(os.path.join(env['WINDIR'], 'LiveKernelReports'))
    out = scanutil.scan_root_list(app, 'M11', roots, risk='low', note='отчёты об ошибках и дампы')
    out += scanutil.scan_root_list(app, 'M11', keep, risk='low', note='отчёты об ошибках и дампы',
                                   keep_root=True)
    return out
