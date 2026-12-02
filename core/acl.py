"""Блокировка запуска файла на уровне ACL: deny-execute ACE (v3.8.0).

Изоляция подозрительного приложения (core/appisolation) не удаляет
файлы: на исполняемые файлы накладывается ЗАПРЕЩАЮЩИЙ ACE (Everyone
S-1-1-0, GENERIC_EXECUTE, DENY_ACCESS) через SetEntriesInAclW +
SetNamedSecurityInfoW. Исходный DACL сохраняется в RAM-токене и
восстанавливается при снятии изоляции — полностью обратимо, без
изменения владельца и без касания системных файлов.

Чистая стандартная библиотека (ctypes), Windows-гейты на месте; вне
Windows все функции честно возвращают None/False.
"""

import ctypes
import os

from core import winapi

NT = winapi.NT

# SECURITY_INFORMATION: читать/писать DACL объекта
DACL_SECURITY_INFORMATION = 0x4
# SE_FILE_OBJECT (SetNamedSecurityInfo/GetNamedSecurityInfo)
SE_FILE_OBJECT = 1
# ACCESS_MODE: DENY_ACCESS (запрещающая запись)
DENY_ACCESS = 3
# TRUSTEE_FORM: идентификатор безопасности (SID)
TRUSTEE_IS_SID = 0
# TRUSTEE_TYPE: всемирная группа Everyone
TRUSTEE_IS_WELL_KNOWN_GROUP = 5
# Право исполнения (покрывает запуск и доступ к коду)
GENERIC_EXECUTE = 0x20000000
# v3.8.5: маска НАКЛАДЫВАЕМОГО запрета — конкретный FILE_EXECUTE (0x20), а не
# GENERIC_EXECUTE. GENERIC-биты в deny-ACE при проверке доступа к файлу
# отображаются в FILE_EXECUTE|READ_CONTROL|… — такой запрет Everyone
# закрывал и READ_CONTROL, поэтому сразу после наложения deny сам
# GetNamedSecurityInfoW (нужен READ_CONTROL) получал отказ и
# has_deny_execute не видел СОБСТВЕННЫЙ запрет: deny_execute возвращал
# токен, а t_acl_nonnt_contract падал на has_deny_execute(p) is True.
# FILE_EXECUTE запрещает ровно запуск (стандартный icacls-стиль «(X)»):
# файл и его DACL остаются читаемыми.
FILE_EXECUTE = 0x00000020
# GENERIC_ALL в ACE тоже запрещает запуск (deny-all закрывает исполнение)
GENERIC_ALL = 0x10000000
# v3.8.5: маска ДЕТЕКЦИИ deny-execute ACE — любой execute-бит:
# FILE_EXECUTE (наш ACE и icacls-стиль), GENERIC_EXECUTE (запреты сборок
# до 3.8.5), GENERIC_ALL. Раньше детектор искал только GENERIC_EXECUTE.
EXECUTE_DENY_MASK = FILE_EXECUTE | GENERIC_EXECUTE | GENERIC_ALL
# Наследование: без наследования (блокируем конкретный файл)
NO_INHERITANCE = 0
# ACL_INFORMATION_CLASS: AclSizeInformation
ACL_SIZE_INFORMATION = 1

if NT:
    from ctypes import POINTER, Structure, c_int, c_ulong, c_ushort, c_void_p, c_wchar_p

    class TRUSTEE_W(Structure):
        """Структура TRUSTEE для EXPLICIT_ACCESS (wide-версия)."""

        _fields_ = [('pMultipleTrustee', c_void_p), ('MultipleTrusteeOperation', c_int),
                    ('TrusteeForm', c_int), ('TrusteeType', c_int), ('ptstrName', c_wchar_p)]

    class EXPLICIT_ACCESS_W(Structure):
        """Структура EXPLICIT_ACCESSW: одна запись доступа (наш deny-ACE)."""

        _fields_ = [('grfAccessPermissions', c_ulong), ('grfAccessMode', c_ulong),
                    ('grfInheritance', c_ulong), ('Trustee', TRUSTEE_W)]

    class ACL_SIZE_INFORMATION(Structure):
        """Структура ACL_SIZE_INFORMATION: размер живого ACL-блока."""

        _fields_ = [('AceCount', c_ulong), ('AclBytesInUse', c_ulong), ('AclBytesFree', c_ulong)]

    _adv = winapi.advapi32
    _krn = winapi.kernel32
    try:
        _adv.SetEntriesInAclW.restype = c_ulong
        _adv.SetEntriesInAclW.argtypes = [c_ulong, POINTER(EXPLICIT_ACCESS_W), c_void_p,
                                           POINTER(c_void_p)]
        # v3.8.3: GetNamedSecurityInfoW имеет РОВНО 8 параметров (объект, тип,
        # инфо, владелец*, группа*, DACL*, SACL*, дескриптор*) — раньше
        # прототип описывал девятый указатель, и на настоящей Windows вызов с
        # честными 8 аргументами падал TypeError «takes 9 arguments (8 given)».
        _adv.GetNamedSecurityInfoW.restype = c_ulong
        _adv.GetNamedSecurityInfoW.argtypes = [c_wchar_p, c_int, c_int, POINTER(c_void_p),
                                                POINTER(c_void_p), POINTER(c_void_p),
                                                POINTER(c_void_p), POINTER(c_void_p)]
        _adv.SetNamedSecurityInfoW.restype = c_ulong
        _adv.SetNamedSecurityInfoW.argtypes = [c_wchar_p, c_int, c_int, c_void_p, c_void_p,
                                                c_void_p, c_void_p]
        _adv.GetAclInformation.restype = ctypes.c_int
        _adv.GetAclInformation.argtypes = [c_void_p, c_void_p, c_ulong, c_int]
        # v3.8.4: ConvertStringSidToSidW экспортируется advapi32.dll, а НЕ
        # kernel32 — вызов через kernel32 бросал AttributeError «function not
        # found», и тесты t_acl_nonnt_contract / t_isolation_nonnt_contracts
        # падали вместо честного контракта отказа (None без исключения).
        _adv.ConvertStringSidToSidW.restype = ctypes.c_int
        _adv.ConvertStringSidToSidW.argtypes = [c_wchar_p, POINTER(c_void_p)]
    except (AttributeError, OSError):
        pass


def _sid_everyone():
    """SID группы Everyone (S-1-1-0) как c_void_p или None при недоступности.

    v3.8.4: конвертация идёт через advapi32.ConvertStringSidToSidW (экспорт
    живёт там, не в kernel32); при любом сбое — честный None, вызывающий
    код трактует его как «операция недоступна» без исключения.
    """
    p_sid = ctypes.c_void_p()
    try:
        if not _adv.ConvertStringSidToSidW('S-1-1-0', ctypes.byref(p_sid)) or not p_sid.value:
            return None
        return p_sid
    except (AttributeError, OSError, ValueError, ctypes.ArgumentError):
        return None


def _dacl_snapshot(p_dacl):
    """Скопировать DACL в bytes (для последующего восстановления).

    Берётся живой размер через GetAclInformation(AclSizeInformation) и
    копируется буфер. NULL-DACL возвращает None (это и есть «нет DACL»).
    """
    if not p_dacl:
        return None
    try:
        info = ACL_SIZE_INFORMATION()
        if not _adv.GetAclInformation(p_dacl, ctypes.byref(info),
                                      ctypes.sizeof(info), ACL_SIZE_INFORMATION):
            return None
        size = max(int(info.AclBytesInUse), 8)
        return ctypes.string_at(p_dacl, size)
    except (OSError, ValueError, ctypes.ArgumentError):
        return None


def _free_ptr(p):
    """LocalFree по c_void_p-обёртке; безопасно при NULL и повторном вызове.

    v3.8.5: раньше дескрипторы безопасности из GetNamedSecurityInfoW
    вообще не освобождались — утечка на каждый вызов deny/has. Владелец/
    группа/DACL/SACL живут внутри буфера дескриптора, поэтому достаточно
    освободить сам дескриптор.
    """
    if p is not None and p.value:
        try:
            _krn.LocalFree(p.value)
        except Exception:
            pass
        p.value = None


def _current_dacl(path):
    """Прочитать действующий DACL файла (GetNamedSecurityInfoW).

    Возвращает тройку (bytes|None, прямой указатель|None, дескриптор|None):
    bytes — снимок для восстановления, указатель — «старый ACL» для
    слияния, дескриптор — буфер SD, который вызывающий ОБЯЗАН освободить
    _free_ptr'ом ПОСЛЕ слияния (указатель DACL смотрит внутрь него).
    Ошибки дают (None, None, None) — файл без читаемого DACL
    (запрет всё равно возможен).
    """
    sid = group = sacl = sd = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    rc = _adv.GetNamedSecurityInfoW(os.fspath(path), SE_FILE_OBJECT,
                                    DACL_SECURITY_INFORMATION, ctypes.byref(sid),
                                    ctypes.byref(group), ctypes.byref(dacl),
                                    ctypes.byref(sacl), ctypes.byref(sd))
    if rc != 0:
        _free_ptr(sd)
        return None, None, None
    return _dacl_snapshot(dacl.value), dacl.value, sd


def deny_execute(path):
    """Запретить запуск файла deny-ACE Everyone (обратимо).

    Возвращает RAM-токен {'path': ..., 'old': bytes|None} для
    restore_execute или None, если операция недоступна/не удалась
    (не-Windows, нет прав на DACL, битый путь). Файл не удаляется и не
    перемещается; владелец не меняется. Маска запрета — FILE_EXECUTE
    (v3.8.5): запрещается ровно запуск, чтение файла и его DACL
    остаётся доступным (см. комментарий у FILE_EXECUTE).
    """
    if not NT:
        return None
    try:
        path = os.fspath(path)
    except TypeError:
        # не путь вовсе (число/None) — честный отказ без исключения (v3.8.1)
        return None
    if not os.path.isfile(winapi.long_path(path)):
        return None
    old_bytes, p_old_dacl, p_sd = _current_dacl(path)
    p_sid = _sid_everyone()
    if p_sid is None:
        _free_ptr(p_sd)
        return None
    try:
        ea = EXPLICIT_ACCESS_W()
        # v3.8.5: FILE_EXECUTE вместо GENERIC_EXECUTE — см. константу выше.
        ea.grfAccessPermissions = FILE_EXECUTE
        ea.grfAccessMode = DENY_ACCESS
        ea.grfInheritance = NO_INHERITANCE
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID
        ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP
        ea.Trustee.ptstrName = ctypes.cast(p_sid.value, c_wchar_p)
        p_new = ctypes.c_void_p()
        rc = _adv.SetEntriesInAclW(1, ctypes.byref(ea), p_old_dacl, ctypes.byref(p_new))
        if rc != 0 or not p_new.value:
            return None
        try:
            rc2 = _adv.SetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                             None, None, p_new.value, None)
        finally:
            _krn.LocalFree(p_new)
        if rc2 != 0:
            return None
        return {'path': path, 'old': old_bytes}
    except (OSError, ValueError, ctypes.ArgumentError):
        return None
    finally:
        _free_ptr(p_sid)
        _free_ptr(p_sd)


def restore_execute(token):
    """Восстановить исходный DACL файла по токену из deny_execute.

    True — DACL восстановлен (файл снова запускаем); False — не
    получилось (файл удалён, нет прав). Исходный DACL был NULL —
    снимается защита возвратом NULL-DACL (как было).
    """
    if not NT or not isinstance(token, dict):
        return False
    path = token.get('path', '')
    old = token.get('old')
    if not path or not os.path.isfile(winapi.long_path(path)):
        return False
    try:
        if old is None:
            rc = _adv.SetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                            None, None, None, None)
        else:
            buf = ctypes.create_string_buffer(bytes(old), len(old))
            rc = _adv.SetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                             None, None, ctypes.cast(buf, c_void_p), None)
        return rc == 0
    except (OSError, ValueError, ctypes.ArgumentError):
        return False


def has_deny_execute(path):
    """Проверить, есть ли в DACL файла запрещающий ACE на исполнение.

    Возвращает True/False (вне Windows и при ошибках — None: не
    известно). Используется тестами и контролем изоляции.
    """
    if not NT:
        return None
    return _scan_deny_ace(path)


def _scan_deny_ace(path):
    """Пройтись по ACE действующего DACL и найти deny на исполнение.

    v3.8.5: deny-ACE признаётся запретом запуска, если его маска содержит
    любой execute-бит из EXECUTE_DENY_MASK — FILE_EXECUTE (наш ACE и
    icacls-стиль «(X)»), GENERIC_EXECUTE (запреты сборок до 3.8.5) или
    GENERIC_ALL (deny-all тоже закрывает запуск).
    """
    sid = group = sacl = sd = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    try:
        rc = _adv.GetNamedSecurityInfoW(os.fspath(path), SE_FILE_OBJECT,
                                        DACL_SECURITY_INFORMATION, ctypes.byref(sid),
                                        ctypes.byref(group), ctypes.byref(dacl),
                                        ctypes.byref(sacl), ctypes.byref(sd))
        if rc != 0 or not dacl.value:
            return False
        head = ctypes.string_at(dacl.value, 8)
        acl_size = int.from_bytes(head[2:4], 'little')
        ace_count = int.from_bytes(head[4:6], 'little')
        if ace_count == 0:
            return False
        # Полный снимок DACL (по AclSize из заголовка) и разбор ACE:
        # type: 0=allow, 1=deny; маска с execute-битами EXECUTE_DENY_MASK.
        raw = ctypes.string_at(dacl.value, max(acl_size, 8))
        pos = 8
        for _ in range(ace_count):
            if pos + 4 > len(raw):
                return False
            ace_type = raw[pos]
            ace_size = int.from_bytes(raw[pos + 2:pos + 4], 'little')
            if ace_size < 4:
                return False
            if ace_type == 1 and pos + 8 <= len(raw):
                mask = int.from_bytes(raw[pos + 4:pos + 8], 'little')
                if mask & EXECUTE_DENY_MASK:
                    return True
            pos += ace_size
        return False
    except (OSError, ValueError, ctypes.ArgumentError):
        return False
    finally:
        _free_ptr(sd)
