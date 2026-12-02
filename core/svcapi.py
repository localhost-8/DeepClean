import ctypes
import time
from ctypes import POINTER, byref, create_string_buffer, c_ulong

from core import winapi

NT = winapi.NT

SERVICE_QUERY_CONFIG = 0x1
SERVICE_CHANGE_CONFIG = 0x2
SERVICE_QUERY_STATUS = 0x4
SERVICE_START = 0x10
SERVICE_STOP = 0x20
SERVICE_ALL_ACCESS = 0xF01FF
DELETE_ACCESS = 0x10000
SC_MANAGER_ENUMERATE_SERVICE = 0x4
SC_MANAGER_ALL_ACCESS = 0xF003F

SERVICE_STATE_ALL = 0x3
SERVICE_RUNNING = 4
SERVICE_STOPPED = 1

SERVICE_BOOT_START = 0
SERVICE_SYSTEM_START = 1
SERVICE_AUTO_START = 2
SERVICE_DEMAND_START = 3
SERVICE_DISABLED = 4


class SvcError(Exception):
    """Ошибка работы с Service Control Manager (SCM) через ctypes.

    Возбуждается _scm и enum_services при отказе OpenSCManagerW/
    EnumServicesStatusExW; текст содержит код GetLastError в hex.
    """


class SERVICE_STATUS(ctypes.Structure):
    """ctypes-структура SERVICE_STATUS (текущее состояние службы).

    Поля dwCurrentState (running/stopped/...) и dwControlsAccepted
    используются при опросе и остановке служб через QueryServiceStatus.
    """
    _fields_ = [('dwServiceType', c_ulong), ('dwCurrentState', c_ulong), ('dwControlsAccepted', c_ulong),
                ('dwWin32ExitCode', c_ulong), ('dwServiceSpecificExitCode', c_ulong),
                ('dwCheckPoint', c_ulong), ('dwWaitHint', c_ulong)]


class SERVICE_STATUS_PROCESS(ctypes.Structure):
    """ctypes-структура SERVICE_STATUS_PROCESS: состояние + PID службы.

    Расширяет SERVICE_STATUS полями dwProcessId и dwServiceFlags; нужна
    для EnumServicesStatusExW, возвращающего расширенный статус.
    """
    _fields_ = SERVICE_STATUS._fields_ + [('dwProcessId', c_ulong), ('dwServiceFlags', c_ulong)]


class ENUM_SERVICE_STATUS_PROCESSW(ctypes.Structure):
    """ctypes-структура ENUM_SERVICE_STATUS_PROCESSW (элемент перечисления).

    Содержит имя службы, отображаемое имя и SERVICE_STATUS_PROCESS;
    массив таких структур возвращается EnumServicesStatusExW.
    """
    _fields_ = [('lpServiceName', ctypes.c_wchar_p), ('lpDisplayName', ctypes.c_wchar_p),
                ('ServiceStatusProcess', SERVICE_STATUS_PROCESS)]


def _scm(access=SC_MANAGER_ENUMERATE_SERVICE):
    """Открыть дескриптор Service Control Manager с заданным доступом.

    Обёртка над OpenSCManagerW; при неудаче возбуждает SvcError с кодом
    GetLastError. Дескриптор обязан закрываться CloseServiceHandle вызывающим.
    """
    a = winapi.advapi32
    h = a.OpenSCManagerW(None, None, access)
    if not h:
        raise SvcError(f'OpenSCManager failed 0x{winapi.kernel32.GetLastError():08x}')
    return h


def enum_services():
    """Перечислить все службы и драйверы через EnumServicesStatusExW.

    Двухфазный вызов: первый проход получает требуемый размер буфера,
    второй читает записи (тип 3 = все службы, состояние SERVICE_STATE_ALL).
    Возвращает список словарей (name, display, state, type, pid); на
    не-Windows — []. Дескрипторы SCM закрываются в finally.
    """
    if not NT:
        return []
    a = winapi.advapi32
    scm = _scm()
    try:
        needed = c_ulong(0)
        returned = c_ulong(0)
        resume = c_ulong(0)
        buf = create_string_buffer(16)
        a.EnumServicesStatusExW(scm, 0, SERVICE_STATE_ALL, 3, buf, 16, byref(needed), byref(returned), byref(resume), None)
        size = needed.value + 8192
        buf = create_string_buffer(size)
        if not a.EnumServicesStatusExW(scm, 0, SERVICE_STATE_ALL, 3, buf, size, byref(needed), byref(returned), byref(resume), None):
            raise SvcError(f'EnumServicesStatusExW failed 0x{winapi.kernel32.GetLastError():08x}')
        arr = ctypes.cast(buf, POINTER(ENUM_SERVICE_STATUS_PROCESSW))
        out = []
        for i in range(returned.value):
            e = arr[i]
            ssp = e.ServiceStatusProcess
            out.append({
                'name': e.lpServiceName or '', 'display': e.lpDisplayName or '',
                'state': ssp.dwCurrentState, 'type': ssp.dwServiceType, 'pid': ssp.dwProcessId
            })
        return out
    finally:
        a.CloseServiceHandle(scm)


class QUERY_SERVICE_CONFIGW(ctypes.Structure):
    """ctypes-структура QUERY_SERVICE_CONFIGW (конфигурация службы).

    Описывает тип, стартовый тип, путь к бинарнику и учётку запуска;
    читается QueryServiceConfigW в service_config.
    """
    _fields_ = [('dwServiceType', ctypes.c_uint32), ('dwStartType', ctypes.c_uint32),
                ('dwErrorControl', ctypes.c_uint32),
                ('lpBinaryPathName', ctypes.c_wchar_p), ('lpLoadOrderGroup', ctypes.c_wchar_p),
                ('dwTagId', ctypes.c_uint32), ('lpDependencies', ctypes.c_wchar_p),
                ('lpServiceStartName', ctypes.c_wchar_p), ('lpDisplayName', ctypes.c_wchar_p)]


def service_config(name):
    """Прочитать конфигурацию службы: стартовый тип и путь к бинарнику.

    QueryServiceConfigW с повтором при нехватке буфера. Возвращает словарь
    {'name', 'start_type', 'binpath'} (кавычки пути срезаются) либо None
    на не-Windows и при недоступности службы. Дескрипторы закрываются
    в finally.
    """
    if not NT:
        return None
    a = winapi.advapi32
    scm = _scm()
    try:
        h = a.OpenServiceW(scm, name, SERVICE_QUERY_CONFIG)
        if not h:
            return None
        try:
            needed = c_ulong(0)
            buf = create_string_buffer(1024)
            if not a.QueryServiceConfigW(h, buf, 1024, byref(needed)):
                size = max(needed.value, 1024) + 256
                buf = create_string_buffer(size)
                if not a.QueryServiceConfigW(h, buf, size, byref(needed)):
                    return None
            cfg = ctypes.cast(buf, ctypes.POINTER(QUERY_SERVICE_CONFIGW)).contents
            binpath = cfg.lpBinaryPathName or ''
            return {'name': name, 'start_type': cfg.dwStartType, 'binpath': binpath.strip('"')}
        finally:
            a.CloseServiceHandle(h)
    finally:
        a.CloseServiceHandle(scm)


def set_start_type(name, start_type):
    """Изменить стартовый тип службы (auto/demand/disabled) через ChangeServiceConfigW.

    Открывает SCM с полным доступом и службу с SERVICE_CHANGE_CONFIG;
    остальные параметры передаются как SERVICE_NO_CHANGE (0xFFFFFFFF).
    Возвращает True/False; дескрипторы закрываются в finally.
    """
    if not NT:
        return False
    a = winapi.advapi32
    scm = _scm(SC_MANAGER_ALL_ACCESS)
    try:
        h = a.OpenServiceW(scm, name, SERVICE_CHANGE_CONFIG)
        if not h:
            return False
        try:
            return bool(a.ChangeServiceConfigW(h, 0xFFFFFFFF, start_type, 0xFFFFFFFF, None, None, None, None, None, None, None))
        finally:
            a.CloseServiceHandle(h)
    finally:
        a.CloseServiceHandle(scm)


def _wait_state(h, want, timeout):
    """Дождаться перехода службы в состояние want с опросом каждые 0.4 c.

    Опрашивает QueryServiceStatus до достижения dwCurrentState == want
    или истечения timeout секунд. Возвращает True при достижении состояния,
    False — по таймауту или ошибке запроса.
    """
    a = winapi.advapi32
    st = SERVICE_STATUS()
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not a.QueryServiceStatus(h, byref(st)):
            return False
        if st.dwCurrentState == want:
            return True
        time.sleep(0.4)
    return False


def stop_service(name, timeout=30):
    """Остановить службу через ControlService(SERVICE_CONTROL_STOP).

    Если служба уже остановлена — сразу True; иначе посылается stop-команда
    и ждётся SERVICE_STOPPED до timeout секунд. Возвращает True/False;
    все дескрипторы закрываются в finally, на не-Windows — False.
    """
    if not NT:
        return False
    a = winapi.advapi32
    scm = _scm()
    try:
        h = a.OpenServiceW(scm, name, SERVICE_STOP | SERVICE_QUERY_STATUS)
        if not h:
            return False
        try:
            st = SERVICE_STATUS()
            if not a.QueryServiceStatus(h, byref(st)):
                return False
            if st.dwCurrentState == SERVICE_STOPPED:
                return True
            if not a.ControlService(h, 1, byref(st)):
                return False
            return _wait_state(h, SERVICE_STOPPED, timeout)
        finally:
            a.CloseServiceHandle(h)
    finally:
        a.CloseServiceHandle(scm)


def start_service(name, timeout=30):
    """Запустить службу через StartServiceW и дождаться SERVICE_RUNNING.

    Открывает службу с правами SERVICE_START | SERVICE_QUERY_STATUS;
    ожидание выполняется _wait_state до timeout секунд. Возвращает
    True/False; дескрипторы закрываются в finally.
    """
    if not NT:
        return False
    a = winapi.advapi32
    scm = _scm()
    try:
        h = a.OpenServiceW(scm, name, SERVICE_START | SERVICE_QUERY_STATUS)
        if not h:
            return False
        try:
            if not a.StartServiceW(h, 0, None):
                return False
            return _wait_state(h, SERVICE_RUNNING, timeout)
        finally:
            a.CloseServiceHandle(h)
    finally:
        a.CloseServiceHandle(scm)


def service_state(name):
    """Прочитать текущее состояние службы (dwCurrentState) через QueryServiceStatus.

    Возвращает числовой код состояния (например, SERVICE_RUNNING=4),
    None — при недоступности службы или на не-Windows. Дескрипторы
    закрываются в finally.
    """
    if not NT:
        return None
    a = winapi.advapi32
    scm = _scm()
    try:
        h = a.OpenServiceW(scm, name, SERVICE_QUERY_STATUS)
        if not h:
            return None
        try:
            st = SERVICE_STATUS()
            if a.QueryServiceStatus(h, byref(st)):
                return st.dwCurrentState
            return None
        finally:
            a.CloseServiceHandle(h)
    finally:
        a.CloseServiceHandle(scm)


def delete_service(name):
    """Пометить службу на удаление через DeleteService.

    Открывает SCM и службу с полным доступом; фактическое удаление
    происходит после остановки службы и закрытия всех дескрипторов.
    Возвращает True/False; на не-Windows — False, дескрипторы закрываются
    в finally.
    """
    if not NT:
        return False
    a = winapi.advapi32
    scm = _scm(SC_MANAGER_ALL_ACCESS)
    try:
        h = a.OpenServiceW(scm, name, DELETE_ACCESS | SERVICE_ALL_ACCESS)
        if not h:
            return False
        try:
            return bool(a.DeleteService(h))
        finally:
            a.CloseServiceHandle(h)
    finally:
        a.CloseServiceHandle(scm)
