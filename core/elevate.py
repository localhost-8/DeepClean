"""Повышение прав и привилегии DeepClean (v3.8.11: elevation_available —
проверка возможности САМОСТОЯТЕЛЬНОГО получения прав администратора БЕЗ
показа UAC-запроса: тип маркера доступа + политика UAC)."""

import ctypes
import os
import sys
import ctypes.wintypes as wt

from core import winapi

NT = winapi.NT

SE_PRIVILEGES = (
    'SeBackupPrivilege', 'SeRestorePrivilege', 'SeTakeOwnershipPrivilege',
    'SeSecurityPrivilege', 'SeManageVolumePrivilege', 'SeShutdownPrivilege'
)


# v3.7.6: структуры вынесены на уровень модуля (анти-access-violation
# на Python 3.14 — см. core/procman.py).
class _LUID(ctypes.Structure):
    """Структура Win32 LUID (локально уникальный идентификатор привилегии).

    Поля LowPart/HighPart для LookupPrivilegeValueW.
    """
    _fields_ = [('LowPart', wt.DWORD), ('HighPart', wt.LONG)]


class _TKP1(ctypes.Structure):
    """Элемент TOKEN_PRIVILEGES: LUID привилегии и атрибуты (SE_PRIVILEGE_ENABLED).

    Attributes=0x2 включает привилегию в токене процесса.
    """
    _fields_ = [('Luid', _LUID), ('Attributes', wt.DWORD)]


class _TKP(ctypes.Structure):
    """Структура TOKEN_PRIVILEGES с массивом до 16 элементов привилегий.

    Используется как буфер для AdjustTokenPrivileges.
    """
    _fields_ = [('PrivilegeCount', wt.DWORD), ('Privileges', _TKP1 * 16)]


def is_admin():
    """Проверить, запущен ли процесс с правами администратора/root.

    На Windows — shell32.IsUserAnAdmin через ctypes; на POSIX — geteuid()==0.
    Любые ошибки изолируются и дают False.
    """
    if not NT:
        return os.geteuid() == 0 if hasattr(os, 'geteuid') else False
    try:
        return bool(winapi.shell32.IsUserAnAdmin())
    except Exception:
        return False


def enable_privileges():
    """Включить привилегии SE_PRIVILEGES (Backup, Restore, TakeOwnership и др.).

    Через OpenProcessToken + LookupPrivilegeValueW + AdjustTokenPrivileges (ctypes,
    только NT). Возвращает True, если включена хотя бы одна привилегия; ошибки — False.
    """
    if not NT:
        return False
    try:
        k = winapi.kernel32
        a = winapi.advapi32
        token = wt.HANDLE()
        if not k.OpenProcessToken(k.GetCurrentProcess(), 0x28, ctypes.byref(token)):
            return False
        granted = 0
        try:
            for name in SE_PRIVILEGES:
                luid = _LUID()
                if not a.LookupPrivilegeValueW(None, name, ctypes.byref(luid)):
                    continue
                tp = _TKP()
                tp.PrivilegeCount = 1
                tp.Privileges[0].Luid = luid
                tp.Privileges[0].Attributes = 0x2
                if a.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None):
                    granted += 1
        finally:
            k.CloseHandle(token)
        return granted > 0
    except Exception:
        return False


def restart_elevated(extra_args=None):
    """Перезапустить текущий скрипт с повышением прав через ShellExecuteW 'runas'.

    Копирует аргументы командной строки (без повторного --elevated), добавляет
    extra_args и флаг --elevated. Возвращает True при успешном запуске (rc>32),
    False вне Windows или при ошибке; текущий процесс продолжается.
    """
    if not NT:
        return False
    params = [f'"{os.path.abspath(sys.argv[0])}"']
    for a in sys.argv[1:]:
        if a in ('--elevated',):
            continue
        params.append(a)
    if extra_args:
        params.extend(extra_args)
    params.append('--elevated')
    try:
        rc = winapi.shell32.ShellExecuteW(None, 'runas', sys.executable, ' '.join(params), None, 1)
        return rc > 32
    except Exception:
        return False


def try_elevate_or_warn(no_elevate=False, on_refuse=None):
    """При необходимости повысить права: перезапустить elevated либо позвать on_refuse.

    Возвращает: True — уже админ/повышение не требуется; None — перезапуск с UAC
    инициирован (текущий процесс завершать не нужно); False — повышение не удалось,
    при заданном on_refuse вызывается колбэк. no_elevate отключает попытку.
    """
    if not NT or is_admin() or no_elevate:
        return is_admin()
    ok = restart_elevated()
    if ok:
        return None
    if on_refuse:
        on_refuse()
    return False


def elevation_available(is_admin_fn=None, token_type_fn=None,
                        uac_policy_fn=None):
    """Можно ли САМОМУ получить права администратора? (v3.8.11)

    Возвращает (available, reason):
    - (True,  'уже есть права администратора') — повышение не требуется;
    - (True,  'запрос UAC доступен: учётная запись администратора') —
      маркер доступа ограничен (TokenElevationTypeLimited), но
      пользователь входит в группу администраторов: запрос 'runas'
      доступен в любой момент;
    - (False, 'учётная запись без прав администратора') — пользователь
      не администратор (TokenElevationTypeDefault без группы
      администраторов): UAC потребует чужие учётные данные;
    - (None,  'не удалось определить') — не Windows или проверка
      недоступна: вызывающий код решает сам.

    Проверка НЕ показывает UAC-запрос и ничего не меняет: читается тип
    маркера доступа (GetTokenInformation, TokenElevationType) и политика
    UAC (EnableLUA/ConsentPromptBehaviorAdmin). is_admin_fn /
    token_type_fn / uac_policy_fn — контракт герметичных тестов
    (подмена источников на любой ОС).
    """
    is_admin_fn = is_admin_fn or is_admin
    try:
        if is_admin_fn():
            return True, 'уже есть права администратора'
    except Exception:
        pass
    if not NT and token_type_fn is None and uac_policy_fn is None:
        return None, 'не Windows — UAC отсутствует'
    ttype = None
    if token_type_fn is not None:
        try:
            ttype = token_type_fn()
        except Exception:
            ttype = None
    else:
        ttype = _token_elevation_type()
    if ttype == 2:  # TokenElevationTypeLimited — администратор без повышения
        return True, 'запрос UAC доступен: учётная запись администратора'
    uac = None
    if uac_policy_fn is not None:
        try:
            uac = uac_policy_fn()
        except Exception:
            uac = None
    else:
        uac = _uac_enabled()
    if uac is False:
        # UAC выключен и прав нет — обычная учётная запись
        return False, 'учётная запись без прав администратора'
    return False, 'учётная запись без прав администратора'


def _token_elevation_type():
    """Тип маркера доступа процесса (TokenElevationType) или None.

    1 — TokenElevationTypeDefault (UAC выключен/обычный пользователь),
    2 — TokenElevationTypeLimited (администратор без повышения),
    3 — TokenElevationTypeFull (уже повышен). Ошибки — None: проверка
    не должна мешать запуску.
    """
    if not NT:
        return None
    try:
        import ctypes
        k32 = winapi.kernel32
        adv = winapi.advapi32
        token = ctypes.c_void_p()
        if not k32.OpenProcessToken(k32.GetCurrentProcess(), 0x8,  # TOKEN_QUERY
                                     ctypes.byref(token)):
            return None
        try:
            val = ctypes.c_ulong(0)
            ret_len = ctypes.c_ulong(0)
            if adv.GetTokenInformation(token, 20,  # TokenElevationType
                                      ctypes.byref(val), ctypes.sizeof(val),
                                      ctypes.byref(ret_len)):
                return int(val.value)
        finally:
            k32.CloseHandle(token)
    except Exception:
        return None
    return None


def _uac_enabled():
    """Включён ли UAC (EnableLUA=1) или None, если реестр недоступен."""
    if not NT:
        return None
    try:
        from core import winregapi
        v = winregapi.query_value(
            r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System',
            'EnableLUA')
        if v is None or v == '':
            return None
        return int(v) == 1
    except Exception:
        return None
