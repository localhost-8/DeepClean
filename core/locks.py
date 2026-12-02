import ctypes
import os
import time

from core import procman, winapi

NT = winapi.NT
ERROR_MORE_DATA = 234
RmStartSession = RmRegisterResources = RmGetList = RmEndSession = None

if NT:
    try:
        _rsm = ctypes.WinDLL('rstrtmgr')
        RmStartSession = _rsm.RmStartSession
        RmRegisterResources = _rsm.RmRegisterResources
        RmGetList = _rsm.RmGetList
        RmEndSession = _rsm.RmEndSession
    except OSError:
        _rsm = None
        RmStartSession = RmRegisterResources = RmGetList = RmEndSession = None


class _RM_UNIQUE_PROCESS(ctypes.Structure):
    """Структура RM_UNIQUE_PROCESS Restart Manager: PID и время старта процесса.

    Позволяет однозначно идентифицировать процесс в сессии Rm.
    """
    _fields_ = [('dwProcessId', ctypes.c_ulong), ('ProcessStartTime', ctypes.c_ulonglong)]


class _RM_PROCESS_INFO(ctypes.Structure):
    """Структура RM_PROCESS_INFO: сведения о процессе, удерживающем ресурс.

    Содержит уникальный идентификатор процесса, имя приложения (256 wchar),
    имя службы, тип приложения, статус, ID терминальной сессии и флаг restartable.
    """
    _fields_ = [('Process', _RM_UNIQUE_PROCESS), ('strAppName', ctypes.c_wchar * 256),
                ('strServiceShortName', ctypes.c_wchar * 64), ('ApplicationType', ctypes.c_ulong),
                ('AppStatus', ctypes.c_ulong), ('TSSessionId', ctypes.c_ulong),
                ('bRestartable', ctypes.c_int)]


def find_lockers(paths):
    """Найти процессы, удерживающие файлы paths, через Restart Manager (rstrtmgr).

    Создаёт Rm-сессию, регистрирует long_path-пути и получает список
    RM_PROCESS_INFO (с расширением буфера при ERROR_MORE_DATA). Возвращает список
    словарей pid/name/service/restartable; вне NT, без rstrtmgr и при любых
    ошибках — []; сессия всегда закрывается (RmEndSession).
    """
    out = []
    if not NT or RmStartSession is None or not paths:
        return out
    session = ctypes.c_ulong(0)
    key = 'DeepClean' + str(os.getpid())
    # v3.8.1: RmStartSession ТРЕБУЕТ буфер CCH_RM_SESSION_KEY+1 = 33 wchar
    # (он возвращает в него ключ сессии GUID). Буфер по len(key)+2 (~16)
    # переполнял кучу native-кода — редкий, но случайный access violation.
    buf = ctypes.create_unicode_buffer(33)
    buf.value = key
    try:
        if RmStartSession(ctypes.byref(session), 0, buf) != 0:
            return out
        arr = (ctypes.c_wchar_p * len(paths))(*[winapi.long_path(str(p)) for p in paths])
        if RmRegisterResources(session, len(paths), arr, 0, None, 0, None) != 0:
            return out
        needed = ctypes.c_ulong(0)
        count = ctypes.c_ulong(10)
        size = ctypes.c_ulong(ctypes.sizeof(_RM_PROCESS_INFO))
        infos = (_RM_PROCESS_INFO * 10)()
        rc = RmGetList(session, ctypes.byref(needed), ctypes.byref(count), infos, ctypes.byref(size))
        if rc == ERROR_MORE_DATA:
            count = ctypes.c_ulong(needed.value)
            size = ctypes.c_ulong(ctypes.sizeof(_RM_PROCESS_INFO) * needed.value)
            infos = (_RM_PROCESS_INFO * needed.value)()
            rc = RmGetList(session, ctypes.byref(needed), ctypes.byref(count), infos, ctypes.byref(size))
        if rc != 0:
            return out
        for i in range(count.value):
            inf = infos[i]
            out.append({'pid': int(inf.Process.dwProcessId), 'name': str(inf.strAppName),
                        'service': str(inf.strServiceShortName), 'restartable': bool(inf.bRestartable)})
        return out
    except Exception:
        return out
    finally:
        try:
            RmEndSession(session)
        except Exception:
            pass


def _killable(app, rec):
    """Проверить, что процесс-блокировщик rec можно безопасно завершить.

    Запрещено: защищённые PID/имена (procman), защищённые службы app, а также
    процессы, чей exe входит в app.protected_processes или защищённые по имени.
    Возвращает bool.
    """
    pid = int(rec.get('pid', 0))
    name = (rec.get('name') or '').lower()
    svc = (rec.get('service') or '').lower()
    if procman.is_protected_pid(pid) or procman.is_protected_process(name):
        return False
    if svc and svc in app.protected_services:
        return False
    exe = procman.exe_path(pid)
    if exe:
        base = os.path.basename(exe).lower()
        if base in app.protected_processes or procman.is_protected_process(base):
            return False
    return True


def kill_lockers(app, paths, wait_sec=2.0):
    """Завершить незащищённые процессы, блокирующие paths, и вернуть их список.

    Сначала kill_tree, затем kill по PID; защищённые пропускаются (_killable).
    После убийств ждёт до wait_sec (макс. 2 с) освобождения файлов. Вне NT — [].
    """
    if not NT:
        return []
    killed = []
    for rec in find_lockers(paths):
        if not _killable(app, rec):
            continue
        if procman.kill_tree(rec['pid']) or procman.kill(rec['pid']):
            killed.append(rec)
    if killed:
        time.sleep(min(wait_sec, 2.0))
    return killed


def free_path(app, path):
    """Освободить единственный путь path от блокировок (kill_lockers).

    Обёртка над kill_lockers с одним элементом; вне NT — []. Возвращает список
    завершённых процессов-блокировщиков.
    """
    if not NT:
        return []
    return kill_lockers(app, [path])
