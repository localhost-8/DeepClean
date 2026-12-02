import os
import time

from core import fs, winapi, winregapi
from core.consts import (ACTIVE_SETUP_KEY, APPINIT_KEY, IFEO_KEY, KNOWNDLLS_KEY, LSA_KEY,
                         NETSH_HELPER_KEY, PRINT_MONITOR_KEY, SESSION_MGR_KEY, WINLOGON_KEY)
from core.model import ActionResult, Finding

NT = winapi.NT
USER_WRITABLE = ('\\temp\\', '\\appdata\\', '\\downloads\\', '\\public\\', '\\programdata\\')
GOOD_SHELL = ('explorer.exe',)
GOOD_USERINIT = ('userinit.exe',)
USERINIT_KEY = 'Userinit'


def _path_bad(p):
    """Проверить, указывает ли путь в пользовательски-записываемый каталог.

    Переменные окружения разворачиваются, путь нормализуется;
    признак используется как маркер подозрительности DLL/пакетов
    персистентности.
    """
    low = os.path.normcase(os.path.expandvars(str(p or '')))
    return bool(low) and any(u in low for u in USER_WRITABLE)


def _reg_findings(m, key, names, bad_check, note, action='report'):
    """Собрать Finding для значений реестра, не прошедших проверку.

    Для каждого имени из names читается значение; если bad_check(data)
    истинен, формируется находка с указанным note. По умолчанию
    action='report' — правка только после подтверждения пользователем.
    """
    out = []
    for name in names:
        try:
            data = str(winregapi.query_value(key, name) or '')
        except Exception:
            continue
        if data and bad_check(data):
            out.append(Finding(module=m, kind='reg_value', target=f'{key}\\{name}', name=name, risk='high',
                               action=action, extra={'reg': {'key': key, 'name': name}, 'data': data},
                               detail=f'{note}: {data[:100]}'))
    return out


def _scan_appinit(m, out):
    """Найти DLL из AppInit_DLLs, внедряемые во все GUI-процессы.

    Пустое значение легально; DLL из пользовательских каталогов
    помечаются risk='high', прочие — 'medium'. Действие
    appinit_clear очищает значение при подтверждении.
    """
    for name in ('AppInit_DLLs',):
        try:
            data = str(winregapi.query_value(APPINIT_KEY, name) or '')
        except Exception:
            continue
        if not data.strip():
            continue
        for dll in data.replace('"', ' ').split(','):
            dll = dll.strip()
            if not dll:
                continue
            risk = 'high' if _path_bad(dll) else 'medium'
            out.append(Finding(module=m, kind='reg_value', target=f'{APPINIT_KEY}\\{name}', name='AppInit_DLLs',
                               risk=risk, action='appinit_clear',
                               extra={'reg': {'key': APPINIT_KEY, 'name': name}},
                               detail=f'DLL внедряется во все процессы: {dll[:100]}'))
            break


def _scan_winlogon(m, out):
    """Проверить ключ Winlogon: Shell, Userinit и прочие компоненты.

    Подменой считается отсутствие explorer.exe в Shell или userinit.exe
    в Userinit; Taskman/System/VMApplet подозрительны при непустом
    значении или пути в пользовательский каталог.
    """
    def bad_shell(v):
        """Проверить Shell: плохо, если среди частей нет explorer.exe.

        Значение делится по запятым и сверяется с GOOD_SHELL без учёта
        регистра; пустой или подменённый список — признак подмены оболочки.
        """
        parts = [p.strip().lower() for p in str(v).split(',')]
        return not any(p in GOOD_SHELL for p in parts if p)

    def bad_userinit(v):
        """Проверить Userinit: плохо, если среди частей нет userinit.exe.

        Аналогично bad_shell: части значения через запятую сверяются с
        GOOD_USERINIT; отсутствие эталонного значения — находка.
        """
        parts = [p.strip().lower() for p in str(v).split(',')]
        return not any(p in GOOD_USERINIT for p in parts if p)

    out.extend(_reg_findings(m, WINLOGON_KEY, ('Shell',), bad_shell, 'подмена оболочки Winlogon'))
    out.extend(_reg_findings(m, WINLOGON_KEY, (USERINIT_KEY,), bad_userinit, 'подмена Userinit'))
    out.extend(_reg_findings(m, WINLOGON_KEY, ('Taskman', 'System', 'VMApplet'),
                             lambda v: _path_bad(v) or str(v).lower() not in ('',),
                             'подозрительный компонент Winlogon'))


def _scan_lsa(m, out):
    """Найти LSA-пакеты из пользовательских каталогов (Security и др.).

    Критичная зона аутентификации: находки помечаются только
    action='report', правка вручную — ошибка в LSA блокирует вход
    в систему.
    """
    for name in ('Security Packages', 'Authentication Packages', 'Notification Packages'):
        try:
            data = str(winregapi.query_value(LSA_KEY, name) or '')
        except Exception:
            continue
        for pkg in data.replace('"', ' ').split(' '):
            if pkg.strip() and _path_bad(pkg.strip()):
                out.append(Finding(module=m, kind='reg_value', target=f'{LSA_KEY}\\{name}', name=name, risk='high',
                                   action='report', extra={'reg': {'key': LSA_KEY, 'name': name}, 'data': data},
                                   detail=f'LSA-пакет из пользовательского каталога: {pkg.strip()[:100]}'))
                break


def _scan_ifeo(m, out):
    """Найти IFEO-перехватчики: отладчик, запускаемый вместо программ.

    Любое непустое значение Debugger считается перехватом запуска
    и помечается action='delete' значения.
    """
    for sub in (winregapi.enum_keys(IFEO_KEY) or []):
        key = f'{IFEO_KEY}\\{sub}'
        try:
            dbg = str(winregapi.query_value(key, 'Debugger') or '')
        except Exception:
            continue
        if dbg:
            out.append(Finding(module=m, kind='reg_value', target=f'{key}\\Debugger', name=sub, risk='high',
                               action='delete', extra={'reg': {'key': key, 'name': 'Debugger'}},
                               detail=f'IFEO-перехват {sub}: {dbg[:100]}'))
        for vn in ('GlobalFlag', 'Debugger'):
            continue


def _scan_netsh(m, out):
    """Найти netsh-помощники как точку персистентности.

    Помечаются DLL из пользовательских каталогов или отсутствующие
    на диске; удаляется ключ помощника целиком (action='delete').
    """
    for sub in (winregapi.enum_keys(NETSH_HELPER_KEY) or []):
        key = f'{NETSH_HELPER_KEY}\\{sub}'
        try:
            dll = str(winregapi.query_value(key, '') or winregapi.query_value(key, 'DllName') or '')
        except Exception:
            continue
        if dll and (_path_bad(dll) or not os.path.exists(fs.long_path(os.path.expandvars(dll.strip('"'))))):
            out.append(Finding(module=m, kind='reg_key', target=key, name=sub, risk='high', action='delete',
                               extra={'reg': {'key': key}},
                               detail=f'netsh-помощник ({dll[:80]}) — точка персистентности'))


def _scan_print_monitors(m, out):
    """Найти мониторы печати с драйвером из пользовательского каталога.

    DLL драйвера из temp/appdata и подобных — признак малвари;
    помечается удаление значения Driver (action='delete').
    """
    for sub in (winregapi.enum_keys(PRINT_MONITOR_KEY) or []):
        key = f'{PRINT_MONITOR_KEY}\\{sub}'
        try:
            dll = str(winregapi.query_value(key, 'Driver') or '')
        except Exception:
            continue
        if dll and _path_bad(dll):
            out.append(Finding(module=m, kind='reg_value', target=f'{key}\\Driver', name=sub, risk='high',
                               action='delete', extra={'reg': {'key': key, 'name': 'Driver'}},
                               detail=f'монитор печати из пользовательского каталога: {dll[:100]}'))


def _scan_boot_execute(m, out):
    """Проверить BootExecute: легитимен только autocheck.

    Посторонние программы в Session Manager — потенциальный bootkit;
    находка помечается только action='report', поскольку правка
    BootExecute без понимания последствий опасна.
    """
    try:
        data = str(winregapi.query_value(SESSION_MGR_KEY, 'BootExecute') or '')
    except Exception:
        data = ''
    if data:
        for item in data.split():
            low = item.lower().strip('"')
            if low and low != 'autocheck' and not low.startswith('autocheck'):
                out.append(Finding(module=m, kind='reg_value', target=f'{SESSION_MGR_KEY}\\BootExecute',
                                   name='BootExecute', risk='high', action='report',
                                   extra={'reg': {'key': SESSION_MGR_KEY, 'name': 'BootExecute'}, 'data': data},
                                   detail=f'BootExecute вместо autocheck: {item[:100]}'))
                break


def _scan_knowndlls(m, out):
    """Проверить KnownDLLs на подмену системных библиотек.

    Значение, указывающее в пользовательский каталог, позволяет
    подменить системную DLL; находка только action='report' —
    требует ручного решения администратора.
    """
    for name, _vt, data in (winregapi.enum_values(KNOWNDLLS_KEY) or []):
        if str(data) and _path_bad(data):
            out.append(Finding(module=m, kind='reg_value', target=f'{KNOWNDLLS_KEY}\\{name}', name=name, risk='high',
                               action='report', extra={'reg': {'key': KNOWNDLLS_KEY, 'name': name}},
                               detail=f'KnownDLLs указывает в пользовательский каталог: {str(data)[:100]}'))


def _scan_active_setup(m, out):
    """Найти Active Setup dropper'ы: StubPath из пользовательских каталогов.

    StubPath выполняется при входе пользователя; подозрительный путь
    помечается удалением значения (action='delete').
    """
    for sub in (winregapi.enum_keys(ACTIVE_SETUP_KEY) or []):
        key = f'{ACTIVE_SETUP_KEY}\\{sub}'
        try:
            stub = str(winregapi.query_value(key, 'StubPath') or '')
        except Exception:
            continue
        if stub and _path_bad(stub):
            out.append(Finding(module=m, kind='reg_value', target=f'{key}\\StubPath', name=sub, risk='high',
                               action='delete', extra={'reg': {'key': key, 'name': 'StubPath'}},
                               detail=f'Active Setup дрopper: {stub[:100]}'))


def scan_persistence(app):
    """Найти точки персистентности в критичных разделах реестра (M61).

    Проверяет AppInit_DLLs, Winlogon, LSA, IFEO, netsh-помощники,
    мониторы печати, BootExecute, KnownDLLs и Active Setup. Наиболее
    опасные зоны (LSA, BootExecute, KnownDLLs) помечаются только
    action='report' — правка требует подтверждения пользователем.
    Возвращает список Finding.
    """
    m = 'M61'
    out = []
    if not NT:
        return out
    _scan_appinit(m, out)
    _scan_winlogon(m, out)
    _scan_lsa(m, out)
    _scan_ifeo(m, out)
    _scan_netsh(m, out)
    _scan_print_monitors(m, out)
    _scan_boot_execute(m, out)
    _scan_knowndlls(m, out)
    _scan_active_setup(m, out)
    return out


def clean_persistence(app, findings):
    """Выполнить очистку точек персистентности по находкам M61.

    appinit_clear очищает значение AppInit_DLLs (системные пакеты не
    трогаются), остальные действия выполняются движком (удаление
    значений/ключей реестра). В dry_run правки не применяются;
    возвращает ActionResult со статистикой и ошибками.
    """
    r = ActionResult(module='M61', name='Персистентность')
    r.started = time.time()
    for f in findings:
        r.total += 1
        try:
            if f.action == 'appinit_clear':
                if app.dry_run:
                    r.done += 1
                    continue
                reg = f.extra.get('reg', {})
                winregapi.set_value(reg.get('key'), reg.get('name'), '')
                r.done += 1
            else:
                st = app.engine.execute(f)
                status = st.get('status', 'done')
                r.done += 1 if status in ('done', 'dry') else 0
                r.failed += 0 if status in ('done', 'dry') else 1
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {e}')
    r.finished = time.time()
    return r
