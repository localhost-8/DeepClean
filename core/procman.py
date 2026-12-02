import ctypes
import os
import time
import ctypes.wintypes as wt

from core import svcapi, winapi, winregapi
from core.consts import (BACKGROUND_APPS_KEYS, DEFENDER_PROCESSES, PERF_RELIEF_SERVICES,
                         PROTECTED_PROCESSES)
from core.model import human_size

NT = winapi.NT
PROCESS_QUERY_LIMITED = 0x1000
PROCESS_SET_INFORMATION = 0x0200
PROCESS_SUSPEND_RESUME = 0x0802
PROCESS_TERMINATE = 0x0001
BELOW_NORMAL = 0x4000
IDLE_CLASS = 0x40
NORMAL_CLASS = 0x20


# v3.7.6: все ctypes-структуры вынесены на уровень модуля — объявление
# подкласса Structure внутри функции при её повторных вызовах (рабочий
# набор опрашивается для КАЖДОГО процесса) на Python 3.14 вызывает
# access violation в ctypes._layout.get_layout. Класс создаётся один раз.
class _PMC(ctypes.Structure):
    """ctypes-структура PROCESS_MEMORY_COUNTERS для GetProcessMemoryInfo.

    Нужна только поле WorkingSetSize; cb заполняется sizeof перед вызовом.
    """
    _fields_ = [('cb', ctypes.c_ulong), ('PageFaultCount', ctypes.c_ulong),
                ('PeakWorkingSetSize', ctypes.c_size_t), ('WorkingSetSize', ctypes.c_size_t),
                ('QuotaPeakPagedPoolUsage', ctypes.c_size_t), ('QuotaPagedPoolUsage', ctypes.c_size_t),
                ('QuotaPeakNonPagedPoolUsage', ctypes.c_size_t),
                ('QuotaNonPagedPoolUsage', ctypes.c_size_t),
                ('PagefileUsage', ctypes.c_size_t), ('PeakPagefileUsage', ctypes.c_size_t)]


class _PE32W(ctypes.Structure):
    """ctypes-структура PROCESSENTRY32W для Toolhelp-снапшота.

    Отражает запись о процессе: PID, PPID, число потоков и имя файла
    szExeFile (wchar x 260); используется в _toolhelp_list.
    """
    _fields_ = [('dwSize', wt.DWORD), ('cntUsage', wt.DWORD), ('th32ProcessID', wt.DWORD),
                ('th32DefaultHeapID', ctypes.POINTER(ctypes.c_ulong)), ('th32ModuleID', wt.DWORD),
                ('cntThreads', wt.DWORD), ('th32ParentProcessID', wt.DWORD),
                ('pcPriClassBase', ctypes.c_long), ('dwFlags', wt.DWORD),
                ('szExeFile', ctypes.c_wchar * 260)]


class _LUID(ctypes.Structure):
    """ctypes-структура LUID — 64-битный идентификатор привилегии.

    Получается через LookupPrivilegeValueW и кладётся в TOKEN_PRIVILEGES
    для включения привилегии в токене процесса.
    """
    _fields_ = [('LowPart', wt.DWORD), ('HighPart', ctypes.c_long)]


class _TKP1(ctypes.Structure):
    """ctypes-структура LUID_AND_ATTRIBUTES — один элемент привилегии.

    Пара (LUID, атрибуты); используется с атрибутом
    SE_PRIVILEGE_ENABLED (0x2).
    """
    _fields_ = [('Luid', _LUID), ('Attributes', wt.DWORD)]


class _TKP(ctypes.Structure):
    """ctypes-структура TOKEN_PRIVILEGES для AdjustTokenPrivileges.

    Содержит счётчик привилегий и массив до 4 записей LUID_AND_ATTRIBUTES;
    заполненный буфер передаётся в AdjustTokenPrivileges.
    """
    _fields_ = [('PrivilegeCount', wt.DWORD), ('Privileges', _TKP1 * 4)]


def is_protected_process(name):
    """Проверить, входит ли имя процесса в защищённые списки.

    Сравнение регистронезависимое по basename; учитываются системные
    PROTECTED_PROCESSES и процессы Defender, которые нельзя трогать.
    Возвращает True, если процесс защищён.
    """
    n = str(name or '').lower()
    return n in PROTECTED_PROCESSES or n in DEFENDER_PROCESSES


def is_protected_pid(pid):
    """Проверить, является ли PID системным или собственным процессом клинера.

    Защищаются Idle (0), System (4), сам DeepClean и его родитель. Некорректный
    pid трактуется как защищённый (fail-safe: лучше пропустить, чем убить).
    """
    try:
        return int(pid) in (0, 4, os.getpid(), os.getppid())
    except (TypeError, ValueError):
        return True


def _open(pid, access):
    """Открыть дескриптор процесса через OpenProcess с заданным доступом.

    Все исключения (в т.ч. отказ доступа для чужих/системных процессов)
    изолируются. Возвращает дескриптор или None при неудаче.
    """
    try:
        return winapi.kernel32.OpenProcess(access, False, int(pid))
    except Exception:
        return None


def exe_path(pid):
    """Получить полный путь к исполняемому файлу процесса (QueryFullProcessImageNameW).

    Открывает процесс с правом PROCESS_QUERY_LIMITED и закрывает дескриптор
    в finally. Возвращает строку пути либо '' при отказе доступа или ошибке.
    """
    h = _open(pid, PROCESS_QUERY_LIMITED)
    if not h:
        return ''
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = ctypes.c_ulong(1024)
        if winapi.kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return buf.value
        return ''
    except Exception:
        return ''
    finally:
        winapi.kernel32.CloseHandle(h)


def _cpu_total(pid):
    """Суммарное процессорное время процесса в миллисекундах (kernel + user).

    Использует GetProcessTimes; дескриптор закрывается в finally. Возвращает
    float или None, если процесс недоступен или вызов не удался.
    """
    h = _open(pid, PROCESS_QUERY_LIMITED)
    if not h:
        return None
    try:
        c, e, k, u = (ctypes.c_ulonglong() for _ in range(4))
        if not winapi.kernel32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e),
                                               ctypes.byref(k), ctypes.byref(u)):
            return None
        return (k.value + u.value) / 10.0
    except Exception:
        return None
    finally:
        winapi.kernel32.CloseHandle(h)


def _threads_and_priority(pid):
    """Получить класс приоритета процесса через GetPriorityClass.

    Число потоков всегда возвращается 0 (не запрашивается), приоритет — 0 при
    недоступности процесса. Возвращает кортеж (0, priority_class).
    """
    h = _open(pid, PROCESS_QUERY_LIMITED)
    if not h:
        return 0, 0
    try:
        pri = winapi.kernel32.GetPriorityClass(h)
        return 0, pri
    except Exception:
        return 0, 0
    finally:
        winapi.kernel32.CloseHandle(h)


def _working_set(pid):
    """Текущий рабочий набор памяти процесса в байтах (GetProcessMemoryInfo).

    Читается поле WorkingSetSize структуры PROCESS_MEMORY_COUNTERS через
    psapi; при любой ошибке или недоступном процессе возвращает 0.
    """
    try:
        h = _open(pid, PROCESS_QUERY_LIMITED)
        if not h:
            return 0
        try:
            pmc = _PMC()
            pmc.cb = ctypes.sizeof(_PMC)
            if winapi.psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
                return pmc.WorkingSetSize
            return 0
        finally:
            winapi.kernel32.CloseHandle(h)
    except Exception:
        return 0


def snapshot(interval=0.3, with_exe=True):
    """Собрать снапшот процессов с CPU, памятью, приоритетом и флагом защиты.

    Замеряет CPU дважды с паузой interval и считает процент как прирост
    времени ядра+пользователя. На не-Windows или пустом списке возвращает [].
    Каждый словарь содержит pid, ppid, name, exe, ws, cpu_pct, priority,
    threads, protected, seen; ошибки доступа изолируются в хелперах.
    """
    if not NT:
        return []
    procs = _toolhelp_list()
    if not procs:
        return []
    first = {}
    for p in procs:
        t = _cpu_total(p['pid'])
        if t is not None:
            first[p['pid']] = t
    time.sleep(interval)
    second = _toolhelp_list()
    out = []
    now = time.time()
    for p in second:
        pid = p['pid']
        t2 = _cpu_total(pid)
        t1 = first.get(pid)
        cpu_pct = 0.0
        if t1 is not None and t2 is not None and interval > 0:
            cpu_pct = max(0.0, (t2 - t1) / (interval * 1000.0) * 100.0)
        _, pri = _threads_and_priority(pid)
        rec = {'pid': pid, 'ppid': p['ppid'], 'name': p['name'], 'exe': exe_path(pid) if with_exe else '',
               'ws': _working_set(pid), 'cpu_pct': cpu_pct, 'priority': pri, 'threads': p['threads'],
               'protected': is_protected_process(p['name']) or is_protected_pid(pid), 'seen': now}
        out.append(rec)
    return out


def _toolhelp_list():
    """Перечислить процессы через CreateToolhelp32Snapshot/Process32W.

    ctypes-обёртка без psutil: возвращает список словарей (pid, ppid, name,
    threads) либо [] при любой ошибке. Дескриптор снапшота закрывается в finally.
    """
    try:
        k = winapi.kernel32
        snap = k.CreateToolhelp32Snapshot(0x2, 0)
        if not winapi.valid_handle(snap):
            return []
        out = []
        try:
            e = _PE32W()
            e.dwSize = ctypes.sizeof(_PE32W)
            ok = k.Process32FirstW(snap, ctypes.byref(e))
            while ok:
                out.append({'pid': e.th32ProcessID, 'ppid': e.th32ParentProcessID,
                            'name': e.szExeFile or '', 'threads': e.cntThreads})
                e = _PE32W()
                e.dwSize = ctypes.sizeof(_PE32W)
                ok = k.Process32NextW(snap, ctypes.byref(e))
        finally:
            k.CloseHandle(snap)
        return out
    except Exception:
        return []


def suspend(pid):
    """Приостановить процесс через NtSuspendProcess (пауза без выгрузки).

    Защищённые PID отклоняются заранее. Возвращает True при успехе; при отказе
    доступа или ошибке ntdll — False, дескриптор закрывается в finally.
    """
    if is_protected_pid(pid):
        return False
    h = _open(pid, PROCESS_SUSPEND_RESUME)
    if not h:
        return False
    try:
        winapi.ntdll.NtSuspendProcess(h)
        return True
    except Exception:
        return False
    finally:
        winapi.kernel32.CloseHandle(h)


def resume(pid):
    """Возобновить приостановленный процесс через NtResumeProcess.

    В отличие от suspend не проверяет защищённые PID, чтобы гарантированно
    вернуть любой процесс к работе. Возвращает True/False, дескриптор
    закрывается в finally.
    """
    h = _open(pid, PROCESS_SUSPEND_RESUME)
    if not h:
        return False
    try:
        winapi.ntdll.NtResumeProcess(h)
        return True
    except Exception:
        return False
    finally:
        winapi.kernel32.CloseHandle(h)


def kill(pid):
    """Завершить процесс через TerminateProcess с кодом выхода 1.

    Защищённые PID (System, Idle, сам клинер) не завершаются. Возвращает
    True только при подтверждении от TerminateProcess; ошибки изолируются.
    """
    if is_protected_pid(pid):
        return False
    h = _open(pid, PROCESS_TERMINATE)
    if not h:
        return False
    try:
        return bool(winapi.kernel32.TerminateProcess(h, 1))
    except Exception:
        return False
    finally:
        winapi.kernel32.CloseHandle(h)


def kill_tree(pid):
    """Завершить дерево процессов: корень и всех потомков по цепочке PPID.

    Строит карту детей из снапшота, обходит их в глубину и убивает в порядке,
    обратном обнаружению (сначала листья, затем корень). Возвращает False,
    если хотя бы один процесс завершить не удалось.
    """
    procs = _toolhelp_list()
    children = {}
    for p in procs:
        children.setdefault(p['ppid'], []).append(p['pid'])
    order = []
    stack = [int(pid)]
    while stack:
        cur = stack.pop()
        order.append(cur)
        stack.extend(children.get(cur, []))
    ok = True
    for p in reversed(order):
        if not kill(p):
            ok = False
    return ok


def trim(pid):
    """Выгрузить рабочий набор процесса в paging-файл (EmptyWorkingSet).

    Возвращает число освобождённых байт (размер до минус после); при ошибке
    или недоступном процессе — 0. Дескриптор закрывается в finally.
    """
    h = _open(pid, PROCESS_QUERY_LIMITED | 0x0800)
    if not h:
        return 0
    try:
        before = _working_set(pid)
        winapi.psapi.EmptyWorkingSet(h)
        return max(0, before - _working_set(pid))
    except Exception:
        return 0
    finally:
        winapi.kernel32.CloseHandle(h)


def set_priority(pid, cls=BELOW_NORMAL):
    """Изменить класс приоритета процесса через SetPriorityClass.

    По умолчанию понижает до BELOW_NORMAL (используется для разгрузки CPU).
    Возвращает True/False; дескриптор закрывается в finally.
    """
    h = _open(pid, PROCESS_SET_INFORMATION)
    if not h:
        return False
    try:
        return bool(winapi.kernel32.SetPriorityClass(h, cls))
    except Exception:
        return False
    finally:
        winapi.kernel32.CloseHandle(h)


def _enable_privilege(name):
    """Активировать привилегию в токене текущего процесса (AdjustTokenPrivileges).

    ctypes-реализация: OpenProcessToken -> LookupPrivilegeValueW ->
    AdjustTokenPrivileges с атрибутом SE_PRIVILEGE_ENABLED. Возвращает False
    при любой ошибке, дескриптор токена закрывается в finally.
    """
    try:
        k = winapi.kernel32
        a = winapi.advapi32
        token = wt.HANDLE()
        if not k.OpenProcessToken(k.GetCurrentProcess(), 0x28, ctypes.byref(token)):
            return False
        try:
            luid = _LUID()
            if not a.LookupPrivilegeValueW(None, name, ctypes.byref(luid)):
                return False
            tp = _TKP()
            tp.PrivilegeCount = 1
            tp.Privileges[0].Luid = luid
            tp.Privileges[0].Attributes = 0x2
            return bool(a.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None))
        finally:
            k.CloseHandle(token)
    except Exception:
        return False


def purge_standby_list():
    """Сбросить список ожидания памяти через NtSetSystemInformation(80).

    Сначала включает привилегию SeProfileSingleProcessPrivilege, затем
    команда 4 выгружает standby-страницы. Возвращает True только при
    STATUS_SUCCESS; на не-Windows — False, ошибки изолируются.
    """
    if not NT or not winapi.ntdll:
        return False
    _enable_privilege('SeProfileSingleProcessPrivilege')
    try:
        cmd = ctypes.c_int(4)
        status = winapi.ntdll.NtSetSystemInformation(80, ctypes.byref(cmd), 4)
        return status == 0
    except Exception:
        return False


def disable_background_apps():
    """Отключить фоновые приложения UWP через два параметра реестра.

    Устанавливает GlobalUserDisabled=1 и BackgroundAppGlobalToggle=0;
    каждая операция изолирована, ошибки доступа игнорируются. Возвращает
    число успешно изменённых ключей (0..2).
    """
    ok = 0
    try:
        winregapi.set_value(BACKGROUND_APPS_KEYS[0][0], 'GlobalUserDisabled', 1)
        ok += 1
    except Exception:
        pass
    try:
        winregapi.set_value(BACKGROUND_APPS_KEYS[1][0], 'BackgroundAppGlobalToggle', 0)
        ok += 1
    except Exception:
        pass
    return ok


def stop_perf_services():
    """Остановить запущенные службы из PERF_RELIEF_SERVICES для разгрузки системы.

    Перед остановкой проверяет состояние через svcapi; останавливаются только
    реально работающие службы (timeout 20 c). Возвращает список имён служб,
    которые удалось остановить; ошибки изолируются.
    """
    stopped = []
    for name in PERF_RELIEF_SERVICES:
        try:
            st = svcapi.service_state(name)
        except Exception:
            st = None
        if st == svcapi.SERVICE_RUNNING:
            if svcapi.stop_service(name, timeout=20):
                stopped.append(name)
    return stopped


def trim_heavy(min_ws=50 * 2**20, top=25):
    """Выгрузить рабочие наборы самых прожорливых процессов.

    Берёт top процессов по размеру ws из снапшота, пропускает защищённые
    и мелкие (< min_ws, по умолчанию 50 МиБ). Возвращает кортеж
    (число обработанных процессов, суммарно освобождённые байты).
    """
    freed = 0
    trimmed = 0
    for p in sorted(snapshot(interval=0.0), key=lambda x: -x['ws'])[:top]:
        if p['protected'] or p['ws'] < min_ws:
            continue
        f = trim(p['pid'])
        if f:
            freed += f
            trimmed += 1
    return trimmed, freed


def deprioritize_heavy(min_cpu=5.0, top=10):
    """Понизить приоритет процессов с высоким потреблением CPU.

    Отбирает top процессов по cpu_pct (снапшот с замером 0.3 c), пропускает
    защищённые, уже пониженные и слабые (< min_cpu %). Возвращает список
    кортежей (имя, pid) изменённых процессов.
    """
    changed = []
    for p in sorted(snapshot(interval=0.3), key=lambda x: -x['cpu_pct'])[:top]:
        if p['protected'] or p['cpu_pct'] < min_cpu or p['priority'] == BELOW_NORMAL:
            continue
        if set_priority(p['pid'], BELOW_NORMAL):
            changed.append((p['name'], p['pid']))
    return changed


def urgent_relief(app, choose=None, aggressive=False):
    """Комплексная экстренная разгрузка системы (память, CPU, службы, фон).

    Снапшот процессов -> трим рабочих наборов, выборочная приостановка
    тяжёлых через колбэк choose, понижение приоритета CPU-тяжёлых; с правами
    администратора дополнительно сброс standby-листа и (в aggressive-режиме)
    остановка служб производительности. Защищённые процессы и Defender
    не затрагиваются. Возвращает словарь-отчёт по каждой выполненной операции.
    """
    report = {'trimmed': 0, 'freed_mem': 0, 'deprio': [], 'standby': False,
              'services_stopped': [], 'background_off': 0, 'suspended': [], 'killed': [],
              'notes': [], 'refused': []}
    if not NT:
        report['notes'].append('доступно только в Windows')
        return report
    if app and getattr(app, 'admin', False):
        report['notes'].append('Defender и системные защищённые процессы не затрагиваются (граница безопасности)')
    else:
        report['notes'].append('без прав администратора часть операций недоступна')
    procs = snapshot()
    heavy = [p for p in procs if not p['protected'] and p['ws'] >= 100 * 2**20]
    heavy.sort(key=lambda x: -x['ws'])
    for p in heavy[:25]:
        f = trim(p['pid'])
        if f:
            report['trimmed'] += 1
            report['freed_mem'] += f
    if choose is not None and heavy:
        items = [(f"{p['name']} (PID {p['pid']}, {human_size(p['ws'])})", p) for p in heavy[:15]]
        sel = choose('Приостановить тяжёлые процессы (пауза без выгрузки)', items)
        for _label, p in sel:
            if suspend(p['pid']):
                report['suspended'].append(f"{p['name']}:{p['pid']}")
    cpu_heavy = [p for p in procs if not p['protected'] and p['cpu_pct'] >= 5.0]
    cpu_heavy.sort(key=lambda x: -x['cpu_pct'])
    for p in cpu_heavy[:10]:
        if set_priority(p['pid'], BELOW_NORMAL):
            report['deprio'].append(f"{p['name']}:{p['pid']}")
    if app and getattr(app, 'admin', False):
        report['standby'] = purge_standby_list()
        if aggressive or (choose is None):
            report['services_stopped'] = stop_perf_services()
        elif choose is not None:
            items = [(f"остановить службу {n}", n) for n in PERF_RELIEF_SERVICES]
            sel = choose('Остановить фоновые службы производительности (обратимо, до перезагрузки)', items)
            for _l, n in sel:
                try:
                    if svcapi.service_state(n) == svcapi.SERVICE_RUNNING and svcapi.stop_service(n, 20):
                        report['services_stopped'].append(n)
                except Exception:
                    pass
    report['background_off'] = disable_background_apps()
    return report
