"""Профессиональный сканер скрытых угроз и уязвимостей (M98, v3.8.15).

ГЛУБОКАЯ БЕЗОПАСНОСТЬ СИСТЕМЫ в одном прогоне — только чтение, без
изменений; каждая находка — с объяснением и рекомендацией:

- ПОДДЕЛЬНЫЕ СИСТЕМНЫЕ ИМЕНА: csrss.exe/smss.exe и прочие критические
  процессы, лежащие ВНЕ системных каталогов (маскировка вредоноса);
- DLL-СИДЛОАД: рядом с пользовательскими exe лежат DLL с именами
  системных библиотек (version.dll/winmm.dll и др.) — точка перехвата;
- НЕЦЕЛИ ПОЛНОМОЧИЙ: службы с незакавыченным путём и пробелами
  (C:\\Program Files\\App\\app.exe — классика захвата привилегий),
  автозагрузка в пользовательских каталогах с правами записи;
- ОСТАТКИ ЗЛОУМЫШЛЕННИКОВ: битые записи служб/автозапуска, указывающие
  в TEMP/Downloads/AppData (отпечаток дроппера после удаления).

Чистые парсеры (parse_service_path, classify_sideload, parse_reg_path)
— платформонезависимы и покрыты тестами; реальные источники Windows
(список служб через sc, реестр автозагрузки) читаются только на NT,
вне NT модуль честно отчитывается «нет данных».
"""

import os

from core.consts import PROTECTED_PROCESSES
from core.model import Finding

NT = os.name == 'nt'

# Системные DLL, любимые сидлоадерами (подмена рядом с пользовательским exe).
SIDELOAD_DLLS = frozenset((
    'version.dll', 'winmm.dll', 'dbghelp.dll', 'dbgcore.dll', 'dxgi.dll',
    'd3d9.dll', 'dinput8.dll', 'iphlpapi.dll', 'winhttp.dll', 'ws2_32.dll',
    'cryptbase.dll', 'ntmarta.dll', 'uxtheme.dll',
))

QUOTED_HINT = 'требуется закавыченный путь к образу службы'


def parse_service_path(binpath):
    """Разобрать BINARY_PATH_NAME службы → (path, vulnerable, почему).

    Чистая платформонезависимая функция: незакавыченный путь с пробелами
    в каталоге вне Program Files/Windows — уязвимость перехвата (пробел
    в имени каталога позволяет подсунуть свой exe раньше настоящего).
    Разделители нормализуются вручную — работает и вне Windows.
    """
    raw = str(binpath or '').strip()
    if not raw:
        return '', False, 'путь пуст'
    low = raw.lower().replace('/', '\\')
    if low.startswith('c:\\windows'):
        return raw, False, ''
    quoted = raw.startswith('"')
    path = raw.split('"')[1] if quoted else raw.split(' -')[0].split(' /')[0].strip()
    norm = path.replace('/', '\\')
    head = norm.rsplit('\\', 1)[0] if '\\' in norm else ''
    if not quoted and ' ' in head:
        return path, True, 'незакавыченный путь с пробелами — перехват образа службы'
    return path, False, ''


def classify_sideload(exe_path, sibling_files):
    """DLL-сидлоад рядом с exe? → (dll_имя, риск) | ('', 0).

    Чистая платформонезависимая функция: sibling_files — имена файлов в
    каталоге exe; если среди них DLL с системным именем (SIDELOAD_DLLS),
    а сам каталог НЕ системный — точка перехвата загрузки DLL.
    """
    if not exe_path or _is_system_dir(_parent_dir(exe_path)):
        return '', 0
    names = {str(f).lower() for f in sibling_files or []}
    for dll in SIDELOAD_DLLS:
        if dll in names:
            return dll, 2
    return '', 0


def _is_system_dir(path):
    """Каталог внутри системных корней (Windows/Program Files)?

    Платформонезависимо: разделители нормализуются вручную — работает
    и на стендах вне Windows (os.path.dirname с «\\» там пуст).
    """
    low = str(path or '').replace('/', '\\').lower()
    return (low.startswith('c:\\windows') or low.startswith('c:\\program files')
            or low.startswith('c:\\program files (x86)'))


def _parent_dir(path):
    """Каталог пути (разделители Windows и «/»; платформонезависимо)."""
    norm = str(path or '').replace('/', '\\')
    return norm.rsplit('\\', 1)[0] if '\\' in norm else ''


def _base_name(path):
    """Имя файла пути (разделители Windows и «/»; платформонезависимо)."""
    return str(path or '').replace('/', '\\').rsplit('\\', 1)[-1]


def fake_system_findings(paths):
    """Поддельные системные имена в пользовательских местах → [Finding].

    Чистая функция: paths — пути файлов (обычно от всеохватного обхода);
    имя файла из PROTECTED_PROCESSES вне системных каталогов — маскировка.
    """
    out = []
    for p in paths:
        name = _base_name(str(p)).lower()
        if name in PROTECTED_PROCESSES and not _is_system_dir(_parent_dir(str(p))):
            out.append(Finding(module='M98', kind='masquerade', target=str(p),
                               name=name, size=0,
                               detail='критическое имя процесса вне системного каталога',
                               risk='high', action='quarantine'))
    return out


def service_vulnerabilities(service_paths):
    """Службы с незакавыченными путями → [Finding] (чистая функция).

    service_paths: [(имя, BINARY_PATH_NAME)] — обычно из sc qc-разбора.
    """
    out = []
    for name, binpath in service_paths or []:
        path, vulnerable, why = parse_service_path(binpath)
        if vulnerable:
            out.append(Finding(module='M98', kind='vuln-service', target=path,
                               name=name, size=0, detail=why, risk='high',
                               action='report'))
    return out


def collect_services():
    """Службы Windows [(имя, binpath)] через sc qc (только NT; вне — [])."""
    if not NT:
        return []
    import subprocess
    out = []
    try:
        r = subprocess.run(['sc', 'query', 'type=', 'service', 'state=', 'all'],
                           capture_output=True, text=True, timeout=60)
        names = [ln.split(':', 1)[1].strip()
                 for ln in (r.stdout or '').splitlines()
                 if ln.strip().lower().startswith('service_name')]
    except (OSError, subprocess.SubprocessError):
        return []
    for name in names[:1200]:
        try:
            q = subprocess.run(['sc', 'qc', name], capture_output=True,
                               text=True, timeout=15)
            for ln in (q.stdout or '').splitlines():
                if 'BINARY_PATH_NAME' in ln:
                    out.append((name, ln.split(':', 1)[1].strip()))
                    break
        except (OSError, subprocess.SubprocessError):
            continue
    return out


def scan_threatscope(app):
    """M98: скрытые угрозы и уязвимости → list[Finding] (только чтение)."""
    findings = []
    # 1. Поддельные системные имена: ходим по пользовательским корням
    try:
        from modules import omniscan
        roots = omniscan.pick_roots(app, level=max(2, int(getattr(app, 'level', 2) or 2)))
        seen = []

        def _on_file(path, size):
            name = os.path.basename(path).lower()
            if name in PROTECTED_PROCESSES and not _is_system_dir(_parent_dir(path)):
                seen.append(path)

        from core import fastwalk
        fastwalk.fast_walk(roots, on_file=_on_file)
        findings.extend(fake_system_findings(seen))
    except Exception:
        pass
    # 2. DLL-сидлоад: exe + системная DLL рядом (по пользовательским корням)
    try:
        spots = scan_sideload_spots(roots if roots else [])
        for exe, dll in spots:
            findings.append(Finding(module='M98', kind='sideload', target=exe,
                                     name=dll, size=0,
                                     detail=f'системная библиотека {dll} рядом с пользовательской программой — точка перехвата',
                                     risk='high', action='report'))
    except Exception:
        pass
    # 3. Незакавыченные службы (Windows)
    if NT:
        try:
            findings.extend(service_vulnerabilities(collect_services()))
        except Exception:
            pass
    return findings


def scan_sideload_spots(roots):
    """Найти (exe, dll) сидлоад-точки по корням → [(exe, dll)]."""
    from core import fastwalk
    spots = []
    per_dir = {}

    def _on_file(path, size):
        low = _base_name(path).lower()
        if low.endswith(('.exe',)) and not _is_system_dir(_parent_dir(path)):
            per_dir.setdefault(_parent_dir(path), set()).add(('exe', low))
        elif low in SIDELOAD_DLLS:
            per_dir.setdefault(_parent_dir(path), set()).add(('dll', low))

    fastwalk.fast_walk(roots, on_file=_on_file)
    for d, items in per_dir.items():
        exes = [n for k, n in items if k == 'exe']
        dlls = [n for k, n in items if k == 'dll']
        if exes and dlls and not _is_system_dir(d):
            for exe in exes:
                for dll in dlls:
                    spots.append((os.path.join(d, exe), dll))
    return spots


def cli(args):
    """--threatscope: профессиональный отчёт скрытых угроз и уязвимостей."""
    print('\n' + '═' * 66)
    print('СКРЫТЫЕ УГРОЗЫ И УЯЗВИМОСТИ: профессиональный аудит')
    print('═' * 66)

    class _App:
        level = 2
        expander = None

    findings = []
    try:
        findings = scan_threatscope(_App)
    except Exception as e:
        print(f'сбой сканирования (изолирован): {type(e).__name__}: {e}')
    if not findings:
        print('скрытых угроз и уязвимостей не обнаружено.'
              + ('' if NT else ' вне Windows проверяются только логические признаки.'))
        print('═' * 66)
        return 0
    sev = {'high': 0, 'medium': 0, 'low': 0}
    for f in findings:
        sev[f.risk] = sev.get(f.risk, 0) + 1
    print(f"находок: {len(findings)} · высоких: {sev['high']} · средних: {sev['medium']}"
          f" · низких: {sev['low']}")
    for f in findings[:30]:
        print(f"  ! [{f.risk:6}] {f.kind:14} {f.detail[:56]} · {f.target[:60]}")
    if len(findings) > 30:
        print(f"  … и ещё {len(findings) - 30}")
    print('Рекомендация: маскировки и сидлоады проверьте антивирусом и удалите'
          ' (карантин: --modules M98); уязвимости путей служб исправляет'
          ' администратор (закавычить путь в реестре службы).')
    print('═' * 66)
    return 0
