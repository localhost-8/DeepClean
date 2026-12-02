"""Анти-тампер DeepClean (v3.8.10): внедрения, отладка, переписывание.

v3.8.10 — ЛОЖНОЕ ОТРИЦАНИЕ НА WINDOWS УСТРАНЕНО (нормализация корней).
Симптом v3.8.9 (виден только на настоящей Windows, на Linux-стенде
незаметен): caller передаёт bad_roots «сырыми» строками (например
['C:\\Users\\u\\AppData\\Local\\Temp', ...]), а сравнение шло по
normcase-формам ПУТЕЙ. На Windows os.path.normcase ОПУСКАЕТ РЕГИСТР
(и '/'→'\\'): путь <tmp>\\Downloads\\evil.dll превращался в
'<tmp>\\downloads\\evil.dll', но корень оставался «<tmp>\\Downloads» —
startswith ложно не срабатывал, и чужая DLL ИЗ USER-КАТАЛОГА НЕ
ФЛАГОВАЛАСЬ (в тестах это AssertionError: []). Лечение: КАЖДЫЙ корень
(и bad, и разрешённые) нормализуется в каноничную форму _norm_root()
ДО сравнения — на любой платформе, из любых рук.

v3.8.9 — ЛОЖНОЕ СРАБАТЫВАНИЕ НА ПЕРВОМ ЗАПУСКЕ УСТРАНЕНО.
Симптом 3.8.8: свежий exe, запущенный из своей папки в пользовательском
каталоге (Downloads), браковал СОБСТВЕННЫЙ дистрибутив — «модуль
загружен из user-каталога: DeepClean.exe / python310.dll /
VCRUNTIME140.dll / python3.dll». Причины и лекарства:

1. ВСЕ СВОИ КОРНИ УЧАСТВУЮТ В СРАВНЕНИИ: каталог exe (sys.executable),
   каталог РЕАЛЬНОГО образа процесса (GetModuleFileNameW / /proc/self/
   exe), sys.prefix и sys.base_prefix (standalone/onefile Nuitka) и
   временный каталог распаковки onefile (NUITKA_ONEFILE_PARENT).

2. КУЛЬТ ФОРМ ПУТИ СНЯТ: префиксы \\\\?\\ и \\\\.\\ снимаются, 8.3-короткие
   имена разворачиваются GetLongPathNameW, сравнение идёт по ВСЕМ формам
   сразу (canonical + «как есть») и по обоим разделителям.

3. СТРАХОВКА ПО ИМЕНИ РАНТАЙМА: модуль с именем компонента среды
   выполнения CPython/MSVC (python3xx.dll, python3.dll, vcruntime140*.dll,
   msvcp140.dll, ucrtbase.dll и др.), лежащий В КАТАЛОГЕ САМОГО EXE
   (побайтовое равенство каталогов), — легитимен при любой форме пути.

Реальный вектор атаки остаётся закрытым: модуль из %TEMP%/AppData/
Downloads/Public, лежащий ВНЕ собственных корней процесса, — отказ
(код 88). Полная сила guard() — только в собранном exe (sys.frozen/
__compiled__); в исходниках/режиме разработки проверки не мешают
(тесты, Thonny, CI).

Отладка: CheckRemoteDebuggerPresent/IsDebuggerPresent (Windows) или
TracerPid из /proc/self/status (Linux). Переписывание кода ловит
манифест SHA256SUMS.json (zerotrace.startup_integrity, см. DeepClean.py).

Границы: guard не убивает процессы и не патчит систему — при
обнаружении атаки отказывается работать (код 88) с нейтральной
причиной.
"""

import os
import sys

NT = os.name == 'nt'

TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010
MAX_MODULES_REPORT = 512

# Компоненты среды выполнения CPython/MSVC — легитимны в каталоге exe
# (страховка от несовпадения форм путей; рантайм-.pyd CPython не нужен
# в списке: они попадают под правило «свой каталог» сравнением путей).
RUNTIME_MODULE_NAMES = frozenset((
    'python3.dll', 'python310.dll', 'python311.dll', 'python312.dll',
    'python313.dll', 'python314.dll', 'python315.dll',
    'vcruntime140.dll', 'vcruntime140_1.dll', 'msvcp140.dll',
    'ucrtbase.dll', 'libffi-8.dll', 'libffi-7.dll',
    'libcrypto-3.dll', 'libssl-3.dll',
    'libcrypto-1_1.dll', 'libssl-1_1.dll', 'mfc140u.dll',
))


def frozen_mode():
    """Продукт собран компилятором (Nuitka), а не запущен из исходников?"""
    return bool(getattr(sys, 'frozen', False)) or '__compiled__' in globals()


def parse_tracer_pid(status_text):
    """TracerPid из текста /proc/self/status (чистая функция).

    Возвращает 0 — трассировщика нет; >0 — процесс под отладкой;
    -1 — маркер не найден (платформа не поддерживает).
    """
    for line in str(status_text).splitlines():
        if line.strip().startswith('TracerPid:'):
            try:
                return int(line.split(':', 1)[1].strip())
            except (ValueError, IndexError):
                return -1
    return -1


def parse_proc_maps(maps_text):
    """Отсортированные пути отображённых файлов из /proc/self/maps.

    Строки вида «7f.. r-xp ... /usr/lib/x.so» → уникальные пути;
    анонимные отображения без пути отбрасываются. Чистая функция.
    """
    out = set()
    for line in str(maps_text).splitlines():
        parts = line.split(None, 5)
        if len(parts) == 6 and parts[5].startswith('/'):
            out.add(parts[5].strip())
    return sorted(out)


def strip_verbatim(path):
    """Снять verbatim-префиксы \\\\?\\ / \\\\.\\ / \\\\?\\UNC\\ (v3.8.9).

    Windows отдаёт такие формы для длинных путей и из некоторых API;
    ntpath.normpath их НЕ снимает — сравнение «как есть» ломалось и
    собственный exe браковался как «инъекция». UNC-форма превращается
    обратно в \\\\server\\share. Чистая функция от строки.
    """
    p = str(path)
    if p.startswith('\\\\?\\UNC\\'):
        return '\\\\' + p[8:]
    for pre in ('\\\\?\\', '\\\\.\\'):
        if p.startswith(pre):
            return p[len(pre):]
    return p


def _long_path(path):
    """Развернуть 8.3-короткие имена (GetLongPathNameW), Windows-only.

    Ошибки и не-Windows дают исходную строку — канонизация деградирует
    мягко, но сравнение по нескольким формам (path_variants) всё равно
    состоится.
    """
    if not NT:
        return path
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        k32.GetLongPathNameW.restype = ctypes.c_uint
        k32.GetLongPathNameW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p,
                                         ctypes.c_uint]
        n = k32.GetLongPathNameW(path, None, 0)
        if n > 0:
            buf = ctypes.create_unicode_buffer(n + 1)
            if k32.GetLongPathNameW(path, buf, n + 1):
                return buf.value
    except Exception:
        pass
    return path


def canonical(path):
    """Каноничная форма пути для сравнения (v3.8.9).

    verbatim-префиксы сняты, 8.3-имена развёрнуты, регистр и слеши
    нормализованы. Чистая функция от строки — формы Windows-путей
    корректно обрабатываются и на не-Windows (герметичные тесты).
    """
    p = _long_path(strip_verbatim(str(path)))
    return os.path.normcase(os.path.normpath(p))


def path_variants(path):
    """Все сравнимые формы пути (v3.8.9): «как есть» и каноничная.

    Любое совпадение любой формы с любой формой корня = путь «свой».
    Именно это лечит ложный отказ 3.8.8, когда Windows отдавал
    собственные модули продукта формой, отличной от sys.executable.
    """
    p = str(path)
    out = {os.path.normcase(os.path.normpath(p))}
    c = canonical(p)
    out.add(c)
    s = strip_verbatim(p)
    if s != p:
        out.add(os.path.normcase(os.path.normpath(s)))
    return out


def _norm_root(root):
    """Каноничная форма КОРНЯ для сравнения (v3.8.10).

    Применяет normcase/normpath к ЛЮБОМУ корню, из любых рук: собственные
    корни уже каноничны (идемпотентно), а bad-корни от вызывающего кода
    могут быть «сырыми» строками со смешанным регистром. До v3.8.10
    сырые bad-корни на Windows (normcase опускает регистр) ложно не
    совпадали с normcase-формами путей — чужая DLL из user-каталога НЕ
    флаговалась (ложное отрицание).
    """
    return os.path.normcase(os.path.normpath(strip_verbatim(str(root))))


def image_path():
    """Путь РЕАЛЬНОГО образа процесса (v3.8.9).

    Windows: GetModuleFileNameW(NULL) — каталог образа может ОТЛИЧАТЬСЯ
    от каталога sys.executable (onefile-распаковка Nuitka: запустили
    exe из Downloads, а работает образ из %TEMP%\\onefile_*). Linux:
    /proc/self/exe. Ошибки дают ''.
    """
    if not NT:
        try:
            return os.path.realpath('/proc/self/exe')
        except OSError:
            return ''
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        k32.GetModuleFileNameW.restype = ctypes.c_uint
        k32.GetModuleFileNameW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p,
                                           ctypes.c_uint]
        buf = ctypes.create_unicode_buffer(1024)
        if k32.GetModuleFileNameW(None, buf, 1024):
            return buf.value
    except Exception:
        pass
    return ''


def own_roots():
    """Корни, откуда ЭТОТ процесс легитимно грузит свои модули (v3.8.9).

    Каталог exe, каталог реального образа (onefile), sys.prefix и
    sys.base_prefix (standalone Nuitka), каталог распаковки onefile
    (переменная окружения NUITKA_ONEFILE_PARENT). Список строк.
    """
    roots = []
    for cand in (getattr(sys, 'executable', '') or '',
                 image_path(),
                 getattr(sys, 'prefix', '') or '',
                 getattr(sys, 'base_prefix', '') or '',
                 os.environ.get('NUITKA_ONEFILE_PARENT', ''),
                 os.environ.get('NUITKA_ONEFILE_BINARY', '')):
        if not cand:
            continue
        d = os.path.dirname(os.path.abspath(strip_verbatim(cand)))
        if d and d not in roots:
            roots.append(d)
    if frozen_mode():
        try:
            d = os.path.dirname(os.path.abspath(
                strip_verbatim(sys.argv[0] or '')))
            if d and d not in roots:
                roots.append(d)
        except Exception:
            pass
    return roots


def _user_writable_roots():
    """Каталоги, из которых легитимный процесс НИЧЕГО не загружает."""
    env = os.environ
    roots = []
    for var in ('TEMP', 'TMP'):
        v = env.get(var)
        if v:
            roots.append(os.path.normcase(os.path.normpath(v)))
    home = env.get('USERPROFILE') or env.get('HOME') or ''
    if home:
        for sub in ('AppData', 'AppData\\Local', 'AppData\\Roaming', 'Downloads',
                    'Desktop', 'Documents', '.cache'):
            roots.append(os.path.normcase(os.path.normpath(os.path.join(home, sub))))
        if not NT:
            roots.append(os.path.normcase(os.path.normpath(home)))
    pub = env.get('PUBLIC')
    if pub:
        roots.append(os.path.normcase(os.path.normpath(pub)))
    if NT:
        for d in (r'C:\Temp', r'C:\tmp'):
            roots.append(d)
    else:
        roots.append('/tmp')
    return [r for r in roots if r]


def _allowed_roots(own_dir):
    """Корни, откуда легитимные модули загружаются штатно.

    v3.8.9: собственные корни процесса — ВСЕ (own_dir + own_roots()),
    каждый в каноничной форме; системные корни — как раньше.
    """
    roots = []
    for d in [own_dir] + own_roots():
        if d:
            roots.append(canonical(d))
    win = os.environ.get('SystemRoot') or (r'C:\Windows' if NT else '')
    if win:
        roots.append(os.path.normcase(os.path.normpath(win)))
    pf = os.environ.get('ProgramFiles') or (r'C:\Program Files' if NT else '')
    if pf:
        roots.append(os.path.normcase(os.path.normpath(pf)))
    pf86 = os.environ.get('ProgramFiles(x86)')
    if pf86:
        roots.append(os.path.normcase(os.path.normpath(pf86)))
    if not NT:
        for d in ('/usr', '/lib', '/opt', '/snap', '/lib64'):
            roots.append(d)
    return roots


def _under(path, roots):
    """Путь лежит под одним из корней — по ЛЮБОЙ форме и ЛЮБОМУ разделителю.

    v3.8.9: сравнение всех форм (path_variants) против каждого корня;
    разделитель проверяется и '\\', и '/' — формы Windows-путей
    сравниваются корректно на любой платформе (герметичные тесты).
    v3.8.10: каждый корень нормализуется _norm_root() — сырые корни от
    вызывающего кода (смешанный регистр, verbatim-префиксы) больше не
    ломают сравнение на Windows (normcase опускает регистр).
    """
    for p in path_variants(path):
        for r in roots:
            rn = _norm_root(r)
            if not rn or rn == os.sep or rn == '/':
                continue
            if p == rn or p.startswith(rn + '\\') or p.startswith(rn + '/'):
                return True
    return False


def _dirname_any(p):
    """Каталог пути по ЛЮБОМУ разделителю (герметичные тесты форм Windows)."""
    i = max(p.rfind('/'), p.rfind('\\'))
    return p[:i] if i > 0 else ''


def _same_dir(path, roots):
    """Каталог пути совпадает с одним из корней (по формам, v3.8.9)."""
    dirs = set()
    for p in path_variants(path):
        d = _dirname_any(p)
        if d:
            dirs.add(d)
    for r in roots:
        for rv in path_variants(r):
            if rv in dirs:
                return True
    return False


def _abs_like(path):
    """Абсолютный или Windows-подобный путь (диск/UNC) — для герметичных тестов."""
    p = str(path)
    return os.path.isabs(p) or p[1:2] == ':' or p.startswith('\\\\')


def suspect_modules(report, own_dir=None, bad_roots=None):
    """Модули процесса-кандидаты инъекции — [(путь, причина)].

    Кандидат: путь модуля лежит в user-записываемых корнях (TEMP,
    AppData, Downloads, Public, /tmp) и НЕ лежит в разрешённых корнях
    (свои каталоги ВО ВСЕХ ФОРМАХ, System32/Windows, Program Files,
    префиксы Python). v3.8.9: модуль с именем рантайм-компонента
    CPython/MSVC, лежащий В КАТАЛОГЕ exe, легитимен при любой форме
    пути (страховка от ложного отказа первого запуска). v3.8.10:
    bad-корни (в т.ч. переданные вызывающим кодом) нормализуются
    _norm_root() — на Windows (normcase) сырые корни больше не дают
    ложного отрицания. Чистая функция от списка (имя, путь) —
    тестируется на любой ОС.
    """
    own = _allowed_roots(own_dir)
    if bad_roots is None:
        bad = _user_writable_roots()
    else:
        bad = [_norm_root(r) for r in bad_roots]
    exe_name = os.path.basename(
        str(getattr(sys, 'executable', '') or '')).lower()

    out = []
    for item in report or []:
        name, path = (item[0], str(item[1])) if isinstance(item, (tuple, list)) else ('', str(item))
        if not path or not _abs_like(path):
            continue
        if _under(path, own):
            continue
        low = str(name or os.path.basename(path)).lower()
        if low in RUNTIME_MODULE_NAMES or (exe_name and low == exe_name):
            if _same_dir(path, own):
                continue  # рантайм в каталоге самого exe — свой (v3.8.9)
        if _under(path, bad):
            out.append((path, f'модуль загружен из user-каталога: {name}'))
    return out


def module_report():
    """Модули (DLL) собственного процесса: [(имя, путь)].

    Windows — CreateToolhelp32Snapshot + Module32FirstW/Module32NextW с
    честными прототипами (HANDLE — c_void_p, строки — wchar). Любая
    ошибка даёт [] (лучше пропустить проверку, чем соврать об инъекции).
    Linux — /proc/self/maps. Возвращает не более MAX_MODULES_REPORT.
    """
    if not NT:
        try:
            with open('/proc/self/maps', encoding='utf-8', errors='replace') as fh:
                return [(os.path.basename(p), p) for p in parse_proc_maps(fh.read())]
        except OSError:
            return []
    try:
        import ctypes
        from ctypes import wintypes

        class MODULEENTRY32W(ctypes.Structure):
            _fields_ = [('dwSize', ctypes.c_ulong), ('th32ModuleID', ctypes.c_ulong),
                        ('th32ProcessID', ctypes.c_ulong), ('GlblcntUsage', ctypes.c_ulong),
                        ('ProccntUsage', ctypes.c_ulong), ('modBaseAddr', ctypes.c_void_p),
                        ('modBaseSize', ctypes.c_ulong), ('hModule', wintypes.HMODULE),
                        ('szModule', ctypes.c_wchar * 256),
                        ('szExePath', ctypes.c_wchar * 260)]

        k32 = ctypes.windll.kernel32
        k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        k32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint, ctypes.c_uint]
        k32.Module32FirstW.restype = ctypes.c_int
        k32.Module32FirstW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k32.Module32NextW.restype = ctypes.c_int
        k32.Module32NextW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]

        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, os.getpid())
        if not snap or snap == ctypes.c_void_p(-1).value:
            return []
        out = []
        try:
            ent = MODULEENTRY32W()
            ent.dwSize = ctypes.sizeof(MODULEENTRY32W)
            ptr = ctypes.byref(ent)
            if k32.Module32FirstW(snap, ptr):
                while True:
                    out.append((ent.szModule, ent.szExePath))
                    if len(out) >= MAX_MODULES_REPORT:
                        break
                    ent2 = MODULEENTRY32W()
                    ent2.dwSize = ctypes.sizeof(MODULEENTRY32W)
                    if not k32.Module32NextW(snap, ctypes.byref(ent2)):
                        break
                    ent = ent2
        finally:
            k32.CloseHandle(snap)
        return out
    except Exception:
        return []


def debugger_present():
    """Процесс под отладчиком? Windows: CheckRemoteDebuggerPresent."""
    if not NT:
        try:
            with open('/proc/self/status', encoding='ascii', errors='replace') as fh:
                return parse_tracer_pid(fh.read()) > 0
        except OSError:
            return False
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        k32.CheckRemoteDebuggerPresent.restype = ctypes.c_int
        k32.CheckRemoteDebuggerPresent.argtypes = [ctypes.c_void_p,
                                                    ctypes.POINTER(ctypes.c_int)]
        flag = ctypes.c_int(0)
        if k32.CheckRemoteDebuggerPresent(ctypes.c_void_p(-2), ctypes.byref(flag)):  # -2 = текущий псевдо-handle
            return bool(flag.value)
        return bool(k32.IsDebuggerPresent())
    except Exception:
        return False


def guard(exit_code=88):
    """Стартовый щит анти-тампера (вся сила — только в собранном exe).

    Порядок: (1) отладчик → отказ; (2) DLL-модули из user-каталогов
    ВНЕ собственных корней процесса (v3.8.9: свои корни — все, во всех
    формах путей, включая onefile-распаковку) → отказ; (3) переписывание
    файлов продукта — блокирует проверка целостности (zerotrace).
    В исходниках/стендах guard молчит и возвращает None.
    """
    if not frozen_mode():
        return None
    if debugger_present():
        print('Отказ: обнаружен отладчик процесса (анти-тампер).')
        sys.exit(exit_code)
    own_dir = os.path.dirname(os.path.abspath(
        strip_verbatim(getattr(sys, 'executable', sys.argv[0] or '.'))))
    suspects = suspect_modules(module_report(), own_dir)
    if suspects:
        print('Отказ: в процесс внедрены посторонние модули из '
              'user-каталогов (анти-тампер):')
        for path, why in suspects[:5]:
            print('  · ' + why)
        sys.exit(exit_code)
    return None
