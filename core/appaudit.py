"""Умный анализатор приложений (v3.8.0, M89): скрытность, привилегии, подделки, сеть.

Что делает (всё только ЧТЕНИЕ — анализ без изменений системы):

1. МАСКАРАД — файлы/каталоги, выдающие себя за систему:
   - exe с именем системного процесса (csrss/svchost/lsass/...) ВНЕ
     настоящих системных каталогов (System32/SysWOW64/WinSxS/DriverStore,
     честный System32 — через Sysnative при 32-битном процессе, core/bitness);
   - каталоги «System32/Windows/SysWOW64» внутри пользовательских профилей;
   - двойные расширения (photo.jpg.exe, report.pdf.scr);
   - скрытый+системный атрибуты на исполнимых файлах.
2. ПОДДЕЛКА СВОЙСТВ — VS_VERSIONINFO заявляет Microsoft/Windows, а
   Authenticode-подписи нет или подписал не Microsoft («файл называет
   себя системой, но не является ею»).
3. ПРИВИЛЕГИИ — над обычным пользователем: службы с бинарниками в
   пользовательских каталогах (перезаписываемый код у службы = захват
   привилегий), задачи с RunLevel Highest и путями в пользовательских
   каталогах, процессы с повышенным токеном (UAC) из пользовательских
   каталогов, автозапуск.
4. ПРИВЯЗКА К СИСТЕМЕ — COM/CLSID (HKCU и HKLM) с DLL в пользовательских
   каталогах (перехват системных вызовов), DLL-сайдлоад: имена системных
   библиотек (version.dll, winmm.dll, ...) внутри каталога приложения.
5. СЕТЬ — слушающие порты и соединения процессов приложения (нативные
   таблицы TCP/UDP по PID).
6. ВЕРДИКТ — взвешенная сумма факторов 0-100 с полным объяснением
   каждого балла: <35 «чисто», 35-69 «подозрительно», >=70 «опасно».

Группировка — по корневому каталогу приложения (первый уровень внутри
Program Files/ProgramData/AppData/...). Источники целей: ветки Uninstall
(оба представления 32/64), службы, задачи планировщика, автозапуски,
запущенные процессы, COM-серверы. Зависимости — только стандартная
библиотека (requirements.txt); на не-Windows анализ честно пуст.
"""

import os
import re
import time

from core import fs, peinfo, svcapi, tasksched, winapi, winregapi
from core.model import Finding

NT = winapi.NT

# --- константы анализа ------------------------------------------------------

# Имена, которыми малварь любит masquerading'аться под систему.
SYSTEM_PROC_NAMES = {
    'csrss.exe', 'smss.exe', 'wininit.exe', 'winlogon.exe', 'services.exe',
    'svchost.exe', 'lsass.exe', 'dwm.exe', 'conhost.exe', 'sihost.exe',
    'taskhostw.exe', 'taskhost.exe', 'fontdrvhost.exe', 'runtimebroker.exe',
    'ctfmon.exe', 'explorer.exe', 'spoolsv.exe', 'wudfhost.exe', 'dllhost.exe',
    'msmpeng.exe', 'nissrv.exe', 'securityhealthservice.exe', 'memcompression',
    'searchindexer.exe', 'searchapp.exe', 'shellexperiencehost.exe',
    'startmenuexperiencehost.exe', 'backgroundtaskhost.exe', 'smartscreen.exe',
    'winlogon.exe', 'applicationframehost.exe', 'systemsettings.exe',
}

# Каталоги, выдающие себя за системные (вне настоящих корней — подделка).
FAKE_SYSTEM_DIRS = {
    'system32', 'syswow64', 'sysnative', 'windows', 'winsxs', 'driverstore',
    'inf', 'drivers', 'catroot', 'wbem', 'powershell', 'microsoft.net',
}

# Системные DLL, которые чаще всего подсовывают рядом с exe (сайдлоад).
MASQ_SYSTEM_DLLS = {
    'version.dll', 'winmm.dll', 'dbghelp.dll', 'dbgcore.dll', 'cryptbase.dll',
    'uxtheme.dll', 'msimg32.dll', 'propsys.dll', 'dwmapi.dll', 'cryptsp.dll',
    'rasapi32.dll', 'rasman.dll', 'mfc42.dll', 'msvcp120.dll', 'msvcr120.dll',
    'ntmarta.dll', 'samcli.dll', 'wkscli.dll', 'netutils.dll', 'sspicli.dll',
}

# Двойные расширения: безобидный документ/медиа + исполнимый хвост.
DOUBLE_EXT_RE = re.compile(
    r'(?i)\.(txt|doc|docx|pdf|xls|xlsx|ppt|pptx|jpg|jpeg|png|gif|bmp|mp3|mp4|'
    r'avi|mkv|rar|zip|7z|html|htm)\.(exe|scr|com|pif|bat|cmd|vbs|js|jse|wsf|'
    r'hta|jar|ps1)$')

# Слова, выдающие заявленную принадлежность к Microsoft/Windows.
MSFT_CLAIM_WORDS = ('microsoft', 'windows', 'майкрософт', 'корпорация майкрософт')

# Веса факторов вердикта (сумма 0-100, cap 100).
FACTOR_WEIGHTS = {
    'masq_system_name': 30,   # имя системного процесса вне системы
    'fake_system_dir': 25,    # каталог «System32» в профиле
    'hidden_exec': 20,        # скрытый+системный атрибуты exe
    'hidden_attr': 8,        # только скрытый атрибут
    'double_ext': 15,        # двойное расширение
    'msft_claim_fake': 25,    # заявлен Microsoft без его подписи
    'sys_service_user_bin': 30,  # служба с бинарником в пользовательском каталоге
    'sys_task_user_bin': 25,    # задача Highest/SYSTEM с путём в пользовательских каталогах
    'elevated_user_dir': 15,    # процесс с повышенным токеном из пользовательского каталога
    'com_user_dll': 20,        # COM-сервер (CLSID) на DLL в пользовательском каталоге
    'dll_sideload': 15,        # системная DLL рядом с exe приложения
    'ads_payload': 12,         # альтернативный поток NTFS с содержимым
    'network_listener': 10,    # слушает порт(ы)
    'no_signature': 10,        # не подписан вообще (в пользовательском каталоге)
    'persistence_run': 6,      # автозапуск
}

VERDICT_DANGER = 70     # >= — «опасно»
VERDICT_SUSPECT = 35    # >= — «подозрительно»

# Бюджеты анализа (чтобы аудит не превращался в полный скан диска).
MAX_GROUPS = 400
MAX_EXES_PER_APP = 16
MAX_SIG_CHECKS_PER_APP = 3
MAX_COM_KEYS = 4000

_UNINSTALL_KEYS = (
    (r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', (0, 32)),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall', (0,)),
)

_AUTORUN_KEYS = (
    (r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', (0, 32)),
    (r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', (0, 32)),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run', (0,)),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce', (0,)),
)

_COM_CLSID_KEYS = (
    r'HKCU\Software\Classes\CLSID',
    r'HKLM\SOFTWARE\Classes\CLSID',
)

TCP_LISTEN = 2


# --- чистые функции факторов (платформо-независимые, тестируемые) ----------

def _segs(p):
    """Путь как список сегментов: разделители -> '\\', нижний регистр.

    Windows-семантика на любой платформе: 'C:\\Program Files\\App' ->
    ['c:', 'program files', 'app'] — единообразные сравнения в тестах.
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


def _base_name(p):
    """Последний сегмент пути (Windows-семантика на любой платформе).

    'C:\\Program Files\\App\\x.exe' -> 'x.exe' — в отличие от
    os.path.basename, работает с Windows-путями на любой ОС.
    """
    parts = [x for x in str(p or '').replace('/', '\\').split('\\') if x]
    return parts[-1] if parts else ''


def _under(path, roots):
    """True, если path лежит внутри одного из корней roots (по сегментам)."""
    ps = _segs(path)
    if not ps:
        return False
    for r in roots:
        bs = _segs(r)
        if not bs:
            continue
        if bs[0] == '':
            bs = bs[1:]
        if ps[:len(bs)] == bs:
            return True
    return False


def _is_user_writable(path, env=None):
    """Путь в перезаписываемом обычным пользователем месте (не системном).

    Системные корни (Windows, Program Files, Common Files) пользователь без
    прав администратора писать не может — там персистентность сложнее;
    пользовательские профили, ProgramData, Public и Temp — может.
    env позволяет подставить тестовое окружение.
    """
    if not path:
        return False
    env = env or os.environ
    ps = _segs(path)
    if not ps:
        return False
    if ps[0] == '' and os.name != 'nt':
        return True          # posix-путь вне Windows: считаем записываемым
    for k in ('WINDIR', 'SYSTEMROOT', 'PROGRAMFILES', 'PROGRAMFILES(X86)',
              'PROGRAMW6432', 'COMMONPROGRAMFILES', 'COMMONPROGRAMFILES(X86)'):
        base = str(env.get(k) or '')
        if base and _under(path, (base,)):
            return False
    for k in ('USERPROFILE', 'LOCALAPPDATA', 'APPDATA', 'PROGRAMDATA',
              'PUBLIC', 'TEMP', 'TMP'):
        base = str(env.get(k) or '')
        if base and _under(path, (base,)):
            return True
    # каталоги профилей всех пользователей (C:\Users\<x>\...)
    if ps[0] == 'users' and len(ps) >= 3:
        return True
    return False
def name_masq_factor(exe_path, system_dirs=None):
    """Фактор: имя системного процесса вне системных каталогов.

    Возвращает список (код, пояснение) — пустой, если всё в порядке
    (в том числе для честного системного csrss.exe в System32).
    """
    if not exe_path:
        return []
    base = _base_name(exe_path)
    if base.lower() not in SYSTEM_PROC_NAMES:
        return []
    if system_dirs is None:
        from core import bitness
        system_dirs = bitness.system_dirs()
    if _under(exe_path, system_dirs):
        return []
    return [('masq_system_name',
             f'{base} — имя системного процесса ВНЕ системных каталогов')]


def fake_system_dir_factor(root, real_system_dirs=None):
    """Фактор: каталог приложения выдаёт себя за системный.

    «System32»/«Windows»/«SysWOW64» внутри пользовательских данных —
    классическая маскировка. Настоящие системные корни не факторуются.
    """
    if not root:
        return []
    name = _base_name(str(root).rstrip('\\/')).lower()
    if name not in FAKE_SYSTEM_DIRS:
        return []
    if real_system_dirs is None:
        from core import bitness
        real_system_dirs = bitness.system_dirs() or [os.path.join(
            os.environ.get('WINDIR', r'C:\Windows'), 'System32')]
    if _under(root, real_system_dirs):
        return []
    return [('fake_system_dir', f'каталог «{name}» вне системных корней — маскировка под систему')]


def hidden_exec_factor(attrs):
    """Факторы атрибутов: скрытый и/или системный атрибут на исполнимом.

    attrs — биты файловых атрибутов Windows (2=hidden, 4=system) или None.
    Возвращает список (код, пояснение).
    """
    if not attrs:
        return []
    out = []
    if (attrs & 2) and (attrs & 4):
        out.append(('hidden_exec', 'скрытый+системный атрибуты (прячется от глаз)'))
    elif attrs & 2:
        out.append(('hidden_attr', 'скрытый атрибут'))
    return out


def double_ext_factor(filename):
    """Фактор двойного расширения (document.pdf.exe и т.п.)."""
    if not filename:
        return []
    if DOUBLE_EXT_RE.search(_base_name(filename)):
        return [('double_ext', f'двойное расширение: {_base_name(filename)}')]
    return []


def claim_factor(version_info, signature_ok, signer):
    """Фактор подделки свойств: заявлен Microsoft — подписи Microsoft нет.

    version_info — словарь свойств файла (core.peinfo.version_info),
    signature_ok — валидна ли Authenticode-подпись, signer — субъект
    подписи (None, если подписи нет). Честный подписанный Microsoft файл
    фактором не является (никаких ложных срабатываний на самой Windows).
    """
    if not version_info:
        return []
    claims = ' '.join(str(version_info.get(k) or '') for k in
                      ('CompanyName', 'FileDescription', 'ProductName', 'InternalName')).lower()
    if not any(w in claims for w in MSFT_CLAIM_WORDS):
        return []
    if signature_ok and signer and 'microsoft' in str(signer).lower():
        return []
    origin = str(version_info.get('CompanyName') or version_info.get('FileDescription') or '')
    return [('msft_claim_fake',
             f'свойства заявляют «{origin[:40]}», но подписи Microsoft нет'
             + (f' (подписано: {str(signer)[:30]})' if signature_ok and signer else ' (не подписан)'))]


def ads_factor(streams):
    """Фактор альтернативных потоков NTFS с содержимым (payload)."""
    if not streams:
        return []
    for sname, ssize in streams:
        low = str(sname).lstrip(':').split(':')[0].lower()
        if not low or low in ('zone.identifier', 'propsheetversion', 'icon', 'btazfd'):
            continue
        if int(ssize or 0) >= 16:
            return [('ads_payload', f'скрытый поток :{low} ({ssize} байт)')]
    return []


def dll_sideload_factor(files):
    """Фактор DLL-сайдлоада: системные DLL внутри каталога приложения.

    files — список имён файлов каталога приложения (только имена).
    """
    hits = []
    for name in files or ():
        if str(name).lower() in MASQ_SYSTEM_DLLS:
            hits.append(str(name).lower())
    if not hits:
        return []
    return [('dll_sideload', 'системные DLL рядом с exe (сайдлоад): ' + ', '.join(sorted(set(hits))[:6]))]


def score(factors):
    """Сложить факторы в баллы 0-100 и вердикт.

    Возвращает (score:int, verdict:str: 'чисто'|'подозрительно'|'опасно').
    """
    total = 0
    for code, _detail in factors:
        total += FACTOR_WEIGHTS.get(code, 5)
    total = max(0, min(100, total))
    verdict = 'опасно' if total >= VERDICT_DANGER else (
        'подозрительно' if total >= VERDICT_SUSPECT else 'чисто')
    return total, verdict


def _dedupe(factors):
    """Убрать дубли факторов (код+пояснение), сохранив порядок."""
    seen = set()
    out = []
    for f in factors:
        key = (f[0], f[1])
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


# --- сбор целей (Windows) --------------------------------------------------

def _extract_exe_cmd(cmdline):
    """Извлечь путь исполняемого файла из командной строки (кавычки/первое слово)."""
    s = str(cmdline or '').strip()
    if not s:
        return ''
    if s.startswith('"'):
        end = s.find('"', 1)
        if end > 0:
            return s[1:end]
    return s.split(' ')[0].strip('"')


def _scan_roots(env=None):
    """Корни группировки приложений: Program Files(±x86), ProgramData, AppData профилей."""
    env = env or os.environ
    roots = []
    for k in ('PROGRAMFILES', 'PROGRAMFILES(X86)', 'PROGRAMW6432', 'PROGRAMDATA'):
        base = str(env.get(k) or '')
        if base and os.path.isdir(base):
            roots.append(base)
    for prof in _profile_dirs():
        for sub in ('Local', 'Roaming', 'LocalLow'):
            p = os.path.join(prof, 'AppData', sub)
            if os.path.isdir(p):
                roots.append(p)
    # длинные корни первыми, чтобы вложенные не «съедали» путь
    return sorted({os.path.normcase(os.path.abspath(r)) for r in roots}, key=len, reverse=True)


def _profile_dirs():
    """Каталоги профилей пользователей (NT; ошибки изолируются)."""
    try:
        from core.expander import user_profile_dirs
        return user_profile_dirs(admin=True) or []
    except Exception:
        base = os.environ.get('USERPROFILE') or os.path.expanduser('~')
        return [base] if base else []


def _split_orig(p):
    """Разбить путь на сегменты, сохраняя регистр (для обратной сборки)."""
    s = str(p or '')
    if s.startswith('\\\\?\\'):
        s = s[4:]
    s = s.replace('/', '\\')
    return [x for x in s.split('\\') if x]


def _app_root(path, roots=None):
    """Корневой каталог приложения для файла (первый уровень внутри корней).

    Сравнение — по сегментам без учёта регистра; результат собирается из
    исходных сегментов пути (реальный регистр сохраняется для файловой
    системы). Вне корней корнем считается родительский каталог файла.
    """
    if not path:
        return ''
    parts = _split_orig(path)
    if not parts:
        return ''
    if roots is None:
        roots = _scan_roots()
    best = None
    for r in roots or ():
        rb = _split_orig(r)
        if not rb:
            continue
        if [x.lower() for x in parts[:len(rb)]] == [x.lower() for x in rb] \
                and len(parts) > len(rb):
            if best is None or len(rb) > len(best):
                best = rb
    if best:
        return '\\'.join(best + [parts[len(best)]])
    return '\\'.join(parts[:-1]) if len(parts) > 1 else str(path)
def _new_group(root, source, name=''):
    return {'root': root, 'name': name or os.path.basename(root.rstrip('\\/')) or root,
            'sources': {source}, 'exes': set(), 'services': [], 'tasks': [],
            'autoruns': [], 'processes': [], 'com': [], 'listen_ports': set()}


def _add_exe(groups, path, source, roots=None):
    """Добавить исполняемый файл в группу приложений (NT-контекст)."""
    if not path or not os.path.isfile(fs.long_path(path)):
        return
    root = _app_root(path, roots)
    if not root:
        return
    g = groups.get(root)
    if g is None:
        if len(groups) >= MAX_GROUPS:
            return
        g = groups[root] = _new_group(root, source)
    g['sources'].add(source)
    g['exes'].add(os.path.normcase(os.path.abspath(path)))


def _token_elevated(pid):
    """True — процесс с повышенным токеном (UAC/admin), None — неизвестно.

    OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) → OpenProcessToken →
    GetTokenInformation(TokenElevation). Ошибки изолируются.
    """
    if not NT or not pid:
        return None
    try:
        import ctypes
        k = winapi.kernel32
        if not hasattr(k, 'GetTokenInformation'):
            k.GetTokenInformation.restype = ctypes.c_int
            k.GetTokenInformation.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p,
                                              ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
        h = k.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return None
        try:
            tok = ctypes.c_void_p()
            if not k.OpenProcessToken(h, 0x0008, ctypes.byref(tok)):  # TOKEN_QUERY
                return None
            try:
                val = ctypes.c_ulong(0)
                ret = ctypes.c_ulong(0)
                if not k.GetTokenInformation(tok, 20, ctypes.byref(val), 4, ctypes.byref(ret)):
                    return None
                return bool(val.value)
            finally:
                k.CloseHandle(tok)
        finally:
            k.CloseHandle(h)
    except Exception:
        return None


def collect_groups(app):
    """Собрать группы приложений по всем источникам (только чтение).

    Источники: Uninstall (32/64), службы, задачи, автозапуски, процессы,
    COM-серверы. Возвращает dict root→group; на не-Windows — {}.
    """
    if not NT:
        return {}
    roots = _scan_roots()
    groups = {}

    # 1) установленные продукты: каталог установки + деинсталлятор
    try:
        from modules.apps import installed_products
        for prod in installed_products(app) or []:
            for p in (prod.get('location'), _extract_exe_cmd(prod.get('uninstall'))):
                if p and os.path.isdir(fs.long_path(p)):
                    if _add_dir_group(groups, p, 'uninstall', roots):
                        pass
                elif p and os.path.isfile(fs.long_path(p)):
                    _add_exe(groups, p, 'uninstall', roots)
    except Exception:
        pass

    # 2) службы с бинарниками вне системных каталогов
    try:
        from core import bitness
        sys_dirs = bitness.system_dirs()
        for svc in svcapi.enum_services() or []:
            name = svc.get('name') or ''
            if not name or not (svc.get('type', 0) & 0x30):  # только Win32-службы
                continue
            cfg = svcapi.service_config(name) or {}
            binp = _extract_exe_cmd(cfg.get('binpath') or '')
            if not binp or not os.path.isfile(fs.long_path(binp)):
                continue
            if _under(binp, sys_dirs):
                continue  # честная системная служба
            root = _app_root(binp, roots)
            if not root:
                continue
            g = groups.get(root)
            if g is None:
                if len(groups) >= MAX_GROUPS:
                    break
                g = groups[root] = _new_group(root, 'service')
            g['sources'].add('service')
            g['services'].append({'name': name, 'bin': binp})
            g['exes'].add(os.path.normcase(os.path.abspath(binp)))
    except Exception:
        pass

    # 3) задачи планировщика с путями вне системных каталогов
    try:
        from core import bitness
        sys_dirs = bitness.system_dirs()
        tasks, _hidden = tasksched.audit_tasks()
        for rec in tasks or []:
            try:
                cmds = tasksched._actions_from_xml(rec.get('xml') or '')
            except Exception:
                cmds = []
            highest = 'highestallowed' in (rec.get('xml') or '').lower()
            for cmd in cmds:
                p = _extract_exe_cmd(cmd)
                if not p or _under(p, sys_dirs) or not os.path.isfile(fs.long_path(p)):
                    continue
                root = _app_root(p, roots)
                if not root:
                    continue
                g = groups.get(root)
                if g is None:
                    if len(groups) >= MAX_GROUPS:
                        break
                    g = groups[root] = _new_group(root, 'task')
                g['sources'].add('task')
                g['tasks'].append({'path': rec.get('path') or '', 'cmd': cmd, 'highest': highest})
                g['exes'].add(os.path.normcase(os.path.abspath(p)))
    except Exception:
        pass

    # 4) автозапуски (Run/RunOnce обеих битностей)
    try:
        for key, views in _AUTORUN_KEYS:
            for view in views:
                for val_name, _vt, data in (winregapi.enum_values(key, view) or []):
                    p = _extract_exe_cmd(data if isinstance(data, str) else '')
                    if not p or not os.path.isfile(fs.long_path(p)):
                        continue
                    root = _app_root(p, roots)
                    if not root:
                        continue
                    g = groups.get(root)
                    if g is None:
                        if len(groups) >= MAX_GROUPS:
                            break
                        g = groups[root] = _new_group(root, 'autorun')
                    g['sources'].add('autorun')
                    g['autoruns'].append({'key': key, 'name': val_name, 'cmd': data})
                    g['exes'].add(os.path.normcase(os.path.abspath(p)))
    except Exception:
        pass

    # 5) запущенные процессы (exe в пользовательских каталогах)
    try:
        from core import procman
        for pr in procman.snapshot(with_exe=True) or []:
            exe = pr.get('exe') or ''
            if not exe or not _is_user_writable(exe):
                continue
            root = _app_root(exe, roots)
            if not root:
                continue
            g = groups.get(root)
            if g is None:
                if len(groups) >= MAX_GROUPS:
                    break
                g = groups[root] = _new_group(root, 'process')
            g['sources'].add('process')
            g['processes'].append({'pid': pr.get('pid'), 'name': pr.get('name'),
                                    'elevated': _token_elevated(pr.get('pid'))})
            g['exes'].add(os.path.normcase(os.path.abspath(exe)))
    except Exception:
        pass

    # 6) COM-серверы на DLL/EXE в пользовательских каталогах
    try:
        seen = 0
        for base in _COM_CLSID_KEYS:
            for clsid in (winregapi.enum_keys(base) or []):
                seen += 1
                if seen > MAX_COM_KEYS:
                    break
                k = f'{base}\\{clsid}'
                for sub in ('InprocServer32', 'LocalServer32'):
                    srv = winregapi.query_value(f'{k}\\{sub}', '') or ''
                    if not srv:
                        continue
                    p = _extract_exe_cmd(srv)
                    if not p or not os.path.isfile(fs.long_path(p)):
                        continue
                    root = _app_root(p, roots)
                    if not root:
                        continue
                    g = groups.get(root)
                    if g is None:
                        if len(groups) >= MAX_GROUPS:
                            break
                        g = groups[root] = _new_group(root, 'com')
                    g['sources'].add('com')
                    g['com'].append({'hive': base, 'clsid': clsid, 'server': p})
                    g['exes'].add(os.path.normcase(os.path.abspath(p)))
            if seen > MAX_COM_KEYS:
                break
    except Exception:
        pass

    # 7) сеть: слушающие порты процессов групп (нативные таблицы по PID)
    try:
        from modules.netports import _exe_of, ntohs, tcp_rows, udp_rows
        pid_root = {}
        for g in groups.values():
            for pr in g.get('processes') or ():
                if pr.get('pid'):
                    pid_root[int(pr['pid'])] = g
        exes_root = {}
        for root, g in groups.items():
            for exe in g['exes']:
                exes_root[os.path.normcase(exe)] = g

        def _group_of(pid):
            """Группа по PID: из процессов или по пути exe."""
            g = pid_root.get(int(pid or 0))
            if g is not None:
                return g
            exe = _exe_of(pid)
            if exe:
                return exes_root.get(os.path.normcase(os.path.abspath(exe)))
            return None

        for row in tcp_rows() or []:
            if row.state != TCP_LISTEN:
                continue
            g = _group_of(row.pid)
            if g is not None:
                g['listen_ports'].add(ntohs(row.local_port))
                g['sources'].add('network')
        for row in udp_rows() or []:
            g = _group_of(row.pid)
            if g is not None:
                g['listen_ports'].add(ntohs(row.local_port))
                g['sources'].add('network')
    except Exception:
        pass

    return groups


def _add_dir_group(groups, path, source, roots=None):
    """Зарегистрировать каталог продукта как группу (без обхода дерева)."""
    if not path:
        return False
    root = _app_root(path, roots if roots is not None else _scan_roots())
    if not root:
        return False
    g = groups.get(root)
    if g is None:
        if len(groups) >= MAX_GROUPS:
            return False
        g = groups[root] = _new_group(root, source)
    g['sources'].add(source)
    return True


# --- анализ группы ----------------------------------------------------------

def analyze_group(g, roots=None):
    """Полный анализ одной группы: факторы + баллы + вердикт (только чтение).

    Возвращает словарь-отчёт (name/root/sources/exes/factors/score/verdict/
    bits/signed); на входе — группа из collect_groups (или тестовая копия).
    """
    from core import bitness
    sys_dirs = bitness.system_dirs() or []
    factors = []
    root = g.get('root') or ''
    exes = sorted(g.get('exes') or ())
    factors += fake_system_dir_factor(root, sys_dirs or None)
    sig_checked = 0
    main_exe = ''
    for exe in exes[:MAX_EXES_PER_APP]:
        factors += name_masq_factor(exe, sys_dirs or None)
        base = os.path.basename(exe)
        factors += double_ext_factor(base)
        try:
            st = os.lstat(fs.long_path(exe))
            attrs = getattr(st, 'st_file_attributes', 0) or 0
        except OSError:
            attrs = 0
        factors += hidden_exec_factor(attrs)
        if not main_exe and os.path.isfile(fs.long_path(exe)):
            main_exe = exe
        # подпись и подделка свойств — только первые файлы (дорого)
        if sig_checked < MAX_SIG_CHECKS_PER_APP and os.path.isfile(fs.long_path(exe)):
            sig_checked += 1
            try:
                from core import trust
                ok = trust.verify_file(exe)
                signer = trust.signer_subject(exe)
                vinfo = peinfo.version_info(exe)
            except Exception:
                ok, signer, vinfo = None, None, {}
            if ok is False and _is_user_writable(exe):
                factors.append(('no_signature', 'не подписан (пользовательский каталог)'))
            factors += claim_factor(vinfo, ok, signer)
    # DLL-сайдлоад: имена файлов в корне приложения
    try:
        names = []
        with os.scandir(fs.long_path(root)) as it:
            for e in it:
                names.append(e.name)
                if len(names) >= 400:
                    break
        factors += dll_sideload_factor(names)
    except OSError:
        pass
    # ADS основного exe
    if main_exe:
        try:
            from modules.adsscan import _streams
            factors += ads_factor(_streams(main_exe) or [])
        except Exception:
            pass
    # привилегии
    for svc in g.get('services') or ():
        factors.append(('sys_service_user_bin',
                         f"служба «{svc.get('name')}» с бинарником в пользовательских данных: {svc.get('bin')}"))
    for t in g.get('tasks') or ():
        if t.get('highest'):
            factors.append(('sys_task_user_bin',
                            f"задача с Highest-правами: {t.get('path')} → {t.get('cmd', '')[:60]}"))
    for pr in g.get('processes') or ():
        if pr.get('elevated'):
            factors.append(('elevated_user_dir',
                            f"процесс с повышенным токеном (PID {pr.get('pid')}): {pr.get('name')}"))
    # привязка к системе
    for c in g.get('com') or ():
        factors.append(('com_user_dll',
                        f"COM-сервер {c.get('hive')}\\{c.get('clsid')} → {c.get('server')}"))
    if g.get('autoruns'):
        factors.append(('persistence_run',
                        f"автозапуск: {len(g['autoruns'])} запис(ей) Run/RunOnce"))
    # сеть
    ports = g.get('listen_ports') or set()
    if ports:
        show = sorted(ports)[:8]
        factors.append(('network_listener',
                        'слушает порт(ы): ' + ', '.join(str(p) for p in show)
                        + (f' (+{len(ports) - len(show)})' if len(ports) > len(show) else '')))
    factors = _dedupe(factors)
    total, verdict = score(factors)
    return {
        'name': g.get('name') or os.path.basename(root.rstrip('\\/')) or root,
        'root': root,
        'sources': sorted(g.get('sources') or ()),
        'exes': exes[:MAX_EXES_PER_APP],
        'factors': factors,
        'score': total,
        'verdict': verdict,
        'bits': peinfo.machine(main_exe) if main_exe else None,
        'services': list(g.get('services') or ()),
        'tasks': list(g.get('tasks') or ()),
        'autoruns': list(g.get('autoruns') or ()),
        'com': list(g.get('com') or ()),
        'processes': list(g.get('processes') or ()),
        'ports': sorted(ports),
    }


def _matches(reports_name, root, query):
    """Совпадение приложения с запросом пользователя (имя или путь)."""
    q = str(query).strip().strip('"').lower()
    if not q:
        return True
    # v3.8.2: подстрока для basename вынесена из f-string: обратный слэш
    # внутри {...}-выражения f-string нелегален в Python 3.10 (PEP 701 —
    # только с 3.12), импорт падал SyntaxError ещё до запуска тестов.
    tail = os.path.basename(str(root).rstrip('\\/'))
    hay = f"{reports_name} {tail} {root}".lower()
    qq = re.sub(r'[^0-9a-zа-яё]+', '', q)
    nn = re.sub(r'[^0-9a-zа-яё]+', '', hay)
    return q in hay or (len(qq) >= 3 and qq in nn)


def audit_apps(app, query=None):
    """Прогнать умный аудит всех приложений (только чтение).

    Возвращает список отчётов групп, отсортированный по убыванию баллов;
    query ограничивает одним приложением (имя/путь, частичное совпадение).
    """
    groups = collect_groups(app)
    reports = []
    for root, g in groups.items():
        if query and not _matches(g.get('name') or '', root, query):
            continue
        try:
            reports.append(analyze_group(g))
        except Exception as e:
            reports.append({'name': g.get('name') or root, 'root': root,
                            'sources': [], 'exes': [], 'factors': [('audit_error', f'{type(e).__name__}: {e}')],
                            'score': 0, 'verdict': 'подозрительно', 'bits': None,
                            'services': [], 'tasks': [], 'autoruns': [], 'com': [], 'processes': [], 'ports': []})
    reports.sort(key=lambda r: (-int(r.get('score') or 0), str(r.get('root') or '')))
    return reports


def audit_findings(app):
    """Находки M89: вердикты и опасные факторы (для автопилота и диагностики)."""
    out = []
    for rep in audit_apps(app) or []:
        total = int(rep.get('score') or 0)
        if total >= VERDICT_SUSPECT:
            out.append(Finding(
                module='M89', kind='app_verdict', target=rep.get('root') or '?',
                name=rep.get('name') or '', risk='high' if total >= VERDICT_DANGER else 'medium',
                action='report',
                detail=f"балл {total}/100 ({rep.get('verdict')}): "
                       + '; '.join(f'{c}' for c, _d in rep.get('factors', [])[:6])))
        for code, detail in rep.get('factors') or ():
            if code in ('masq_system_name', 'fake_system_dir', 'msft_claim_fake',
                        'sys_service_user_bin', 'hidden_exec', 'com_user_dll'):
                out.append(Finding(
                    module='M89', kind='app_factor', target=rep.get('root') or '?',
                    name=rep.get('name') or '', risk='high', action='report',
                    detail=f'{code}: {detail}'))
            elif code in ('double_ext', 'sys_task_user_bin', 'elevated_user_dir',
                          'dll_sideload', 'ads_payload', 'network_listener'):
                out.append(Finding(
                    module='M89', kind='app_factor', target=rep.get('root') or '?',
                    name=rep.get('name') or '', risk='medium', action='report',
                    detail=f'{code}: {detail}'))
            if len(out) >= 400:
                return out
    return out


# --- отчёты -----------------------------------------------------------------

def print_audit_report(app, query=None, out_path=None):
    """Напечатать отчёт умного аудита приложений (+JSON в out_path). Код возврата."""
    t0 = time.time()
    reports = audit_apps(app, query=query)
    if not reports:
        print('Умный аудит приложений: цели не найдены'
              + (f' по запросу «{query}»' if query else '')
              + (' (вне Windows аудит живой системы недоступен).' if not NT else ' — нечего анализировать.'))
        return 0
    print(f'УМНЫЙ АУДИТ ПРИЛОЖЕНИЙ: {len(reports)} прилож(ений/ия) · '
          f'{time.time() - t0:.1f} с · вердикт: <{VERDICT_SUSPECT} чисто · '
          f'>={VERDICT_SUSPECT} подозрительно · >={VERDICT_DANGER} опасно')
    print('Источники: uninstall, service, task, autorun, process, com, network')
    suspects = [r for r in reports if int(r.get('score') or 0) >= VERDICT_SUSPECT]
    print(f'\nИТОГ: чистых {len(reports) - len(suspects)}, подозрительных '
          f'{sum(1 for r in suspects if r.get("verdict") != "опасно")}, опасных '
          f'{sum(1 for r in suspects if r.get("verdict") == "опасно")}')
    for r in reports:
        total = int(r.get('score') or 0)
        mark = '!!' if total >= VERDICT_DANGER else ('!' if total >= VERDICT_SUSPECT else ' ')
        bits = r.get('bits') or '?'
        print(f'\n{mark} [{total:3}] {r.get("verdict"):12} {r.get("name", "")[:46]} ({bits})')
        print(f'     {r.get("root", "")}')
        src = ','.join(r.get('sources') or ())
        exn = len(r.get('exes') or ())
        print(f'     источники: {src} · exe: {exn}'
              + (f' · порты: {",".join(str(p) for p in (r.get("ports") or [])[:6])}' if r.get('ports') else ''))
        for code, detail in (r.get('factors') or ())[:10]:
            print(f'       · {code:20} +{FACTOR_WEIGHTS.get(code, 5):2} {detail[:96]}')
    if out_path:
        try:
            import json
            data = [{k: (list(v) if isinstance(v, (set, tuple)) else v)
                     for k, v in r.items()} for r in reports]
            with open(out_path, 'w', encoding='utf-8') as f:
                json.dump(data, f, ensure_ascii=False, indent=1, sort_keys=True, default=str)
            print(f'\nЭкспорт JSON: {out_path}')
        except OSError as e:
            print(f'Экспорт JSON не удался: {e}')
    return 0
