import ctypes
import subprocess

from core import winapi

NT = winapi.NT
PROBLEM_NAMES = {
    1: 'устройство настроено неправильно',
    10: 'устройство не может быть запущено',
    18: 'переустановите драйверы',
    22: 'устройство отключено',
    28: 'драйверы не установлены',
    31: 'не работает нормально',
    37: 'сбой инициализации драйвера',
    43: 'сбой устройства, сообщено Windows',
    45: 'устройство не подключено',
    52: 'не удаётся проверить цифровую подпись драйвера'
}


def _pnputil(args, timeout=240):
    """Выполнить pnputil /enum-devices с доп. аргументами и вернуть (rc, stdout).

    Вывод декодируется из cp866; вне Windows и при таймауте/ошибке — (1, '').
    Запуск без окна (CREATE_NO_WINDOW).
    """
    if not NT:
        return 1, ''
    try:
        r = subprocess.run(['pnputil', '/enum-devices'] + args, capture_output=True, timeout=timeout,
                           creationflags=0x08000000)
        return r.returncode, (r.stdout or b'').decode('cp866', errors='replace')
    except (subprocess.TimeoutExpired, OSError):
        return 1, ''


def parse_blocks(text):
    """Разобрать текстовый вывод pnputil на блоки-словари по пустым строкам.

    Строки 'Ключ: Значение' складываются в словарь с ключами в нижнем регистре;
    блок завершается пустой строкой. Возвращает список словарей.
    """
    out = []
    cur = {}
    for line in str(text).splitlines():
        line = line.strip()
        if not line:
            if cur:
                out.append(cur)
            cur = {}
            continue
        if ':' in line:
            k, v = line.split(':', 1)
            cur[k.strip().lower()] = v.strip()
    if cur:
        out.append(cur)
    return out


def _norm(rec):
    """Нормализовать блок pnputil в запись устройства с кодом проблемы.

    Возвращает словарь instance/desc/cls/status/problem/problem_text (текст из
    PROBLEM_NAMES); None, если нет 'Instance ID'. Код проблемы — int или 0.
    """
    inst = rec.get('instance id', '')
    if not inst:
        return None
    code = rec.get('problem code', '')
    try:
        code = int(code)
    except ValueError:
        code = 0
    return {'instance': inst, 'desc': rec.get('device description', ''),
            'cls': rec.get('class name', ''), 'status': rec.get('status', ''),
            'problem': code, 'problem_text': PROBLEM_NAMES.get(code, '')}


def enum_disconnected():
    """Перечислить отключённые устройства через pnputil /disconnected.

    Возвращает список нормализованных записей устройств; None при ошибке команды
    (вне Windows, таймаут) — сигнал для вызывающего использовать ctypes-путь.
    """
    rc, text = _pnputil(['/disconnected'])
    if rc != 0:
        return None
    out = []
    for rec in parse_blocks(text):
        n = _norm(rec)
        if n:
            out.append(n)
    return out


def enum_problem_devices():
    """Перечислить устройства с проблемами через pnputil /problem.

    Возвращает список нормализованных записей (problem/problem_text заполнены);
    None при ошибке команды (вне Windows, таймаут).
    """
    rc, text = _pnputil(['/problem'])
    if rc != 0:
        return None
    out = []
    for rec in parse_blocks(text):
        n = _norm(rec)
        if n:
            out.append(n)
    return out


class GUID(ctypes.Structure):
    """Структура Win32 GUID для setupapi (Data1-Data4).

    Используется в SP_DEVINFO_DATA как ClassGuid устройства.
    """
    _fields_ = [('Data1', ctypes.c_ulong), ('Data2', ctypes.c_ushort), ('Data3', ctypes.c_ushort),
                ('Data4', ctypes.c_ubyte * 8)]


class SP_DEVINFO_DATA(ctypes.Structure):
    """Структура SetupAPI SP_DEVINFO_DATA — дескриптор экземпляра устройства.

    Содержит размер структуры, ClassGuid, DevInst и Reserved; cbSize должен
    заполняться перед вызовом (sizeof).
    """
    _fields_ = [('cbSize', ctypes.c_ulong), ('ClassGuid', GUID), ('DevInst', ctypes.c_ulong),
                ('Reserved', ctypes.c_void_p)]


def _enum_ctypes(present_only):
    """Перечислить устройства через SetupAPI (ctypes) в виде {instance: SP_DEVINFO_DATA}.

    Флаги DIGCF_PRESENT (0x2) при present_only плюс DIGCF_ALLCLASSES (0x4).
    Ошибки перечисления изолируются; список устройств уничтожается в finally
    (SetupDiDestroyDeviceInfoList). Вне Windows/при сбое — {}.
    """
    if not NT or not winapi.setupapi:
        return {}
    k = winapi.setupapi
    flags = 0x4 | (0x2 if present_only else 0)
    try:
        hs = k.SetupDiGetClassDevsW(None, None, None, flags)
    except Exception:
        return {}
    if not hs or hs == -1:
        return {}
    out = {}
    did = SP_DEVINFO_DATA()
    did.cbSize = ctypes.sizeof(SP_DEVINFO_DATA)
    idx = 0
    try:
        while k.SetupDiEnumDeviceInfo(hs, idx, ctypes.byref(did)):
            buf = ctypes.create_unicode_buffer(512)
            if k.SetupDiGetDeviceInstanceIdW(hs, ctypes.byref(did), buf, 512, None):
                out[buf.value] = did
            did = SP_DEVINFO_DATA()
            did.cbSize = ctypes.sizeof(SP_DEVINFO_DATA)
            idx += 1
    except Exception:
        pass
    finally:
        try:
            k.SetupDiDestroyDeviceInfoList(hs)
        except Exception:
            pass
    return out


def _desc_ctypes(did_snapshot):
    """Прочитать описание и Friendly Name устройства через SetupAPI (ctypes).

    Запрашивает SPDRP_DEVICEDESC (0x0) и SPDRP_FRIENDLYNAME (0xC); возвращает
    (friendly или desc, desc). При любой ошибке — ('', '').
    """
    if not NT or not winapi.setupapi:
        return '', ''
    try:
        k = winapi.setupapi
        hs = k.SetupDiGetClassDevsW(None, None, None, 0x4)
        if not hs or hs == -1:
            return '', ''
        buf = ctypes.create_unicode_buffer(512)
        ok = k.SetupDiGetDeviceRegistryPropertyW(hs, ctypes.byref(did_snapshot), 0x0, None, buf, 512, None)
        desc = buf.value if ok else ''
        ok = k.SetupDiGetDeviceRegistryPropertyW(hs, ctypes.byref(did_snapshot), 0xC, None, buf, 512, None)
        friendly = buf.value if ok else ''
        k.SetupDiDestroyDeviceInfoList(hs)
        return friendly or desc, desc
    except Exception:
        return '', ''


def enum_ghosts_ctypes():
    """Найти фантомные устройства: присутствуют в системе, но не подключены сейчас.

    Разность полного перечисления (_enum_ctypes(False)) и подключённого (True).
    Возвращает словарь {instance id: SP_DEVINFO_DATA}.
    """
    all_devs = _enum_ctypes(False)
    present = _enum_ctypes(True)
    ghosts = {}
    for inst, did in all_devs.items():
        if inst not in present:
            ghosts[inst] = did
    return ghosts


def enum_ghosts():
    """Перечислить фантомные устройства (приоритет pnputil, фолбэк ctypes).

    Сначала pnputil /disconnected; при успехе — его нормализованный список.
    Иначе перечисление через SetupAPI с описаниями (_desc_ctypes) и problem=45
    ('устройство не подключено'). Возвращает список словарей.
    """
    res = enum_disconnected()
    if res is not None:
        return res
    out = []
    for inst, did in enum_ghosts_ctypes().items():
        friendly, _ = _desc_ctypes(did)
        out.append({'instance': inst, 'desc': friendly, 'cls': '', 'status': 'disconnected',
                    'problem': 45, 'problem_text': 'устройство не подключено'})
    return out


def remove_device(instance_id):
    """Удалить устройство из системы по Instance ID (pnputil, фолбэк SetupAPI).

    Сначала pnputil /remove-device (таймаут 2 мин); при неудаче — SetupDiCallClassInstaller
    с DIF_REMOVE (0x19) на найденном фантоме. Возвращает bool; ошибки изолируются.
    """
    if not NT:
        return False
    try:
        r = subprocess.run(['pnputil', '/remove-device', instance_id], capture_output=True, timeout=120,
                           creationflags=0x08000000)
        if r.returncode == 0:
            return True
    except (subprocess.TimeoutExpired, OSError):
        pass
    ghosts = enum_ghosts_ctypes()
    did = ghosts.get(instance_id)
    if did is None or not winapi.setupapi:
        return False
    try:
        k = winapi.setupapi
        hs = k.SetupDiGetClassDevsW(None, None, None, 0x4)
        if not hs or hs == -1:
            return False
        try:
            return bool(k.SetupDiCallClassInstaller(0x19, hs, ctypes.byref(did)))
        finally:
            k.SetupDiDestroyDeviceInfoList(hs)
    except Exception:
        return False
