import ctypes
from ctypes import Structure, byref, c_ulong, c_longlong

from core import winapi

NT = winapi.NT

BEGIN_SYSTEM_CHANGE = 100
MODIFY_SETTINGS = 12
APPLICATION_INSTALL = 0


class RestorePointError(Exception):
    """Ошибка работы с точками восстановления и теневыми копиями.

    Зарезервировано для операций VSS/System Restore; текущие функции
    возвращают булевы коды вместо возбуждения.
    """


def create_restore_point(description='DeepClean session'):
    """Создать точку восстановления системы (SRSetRestorePointW или WMI).

    Основной путь — srclient.SRSetRestorePointW с событием
    BEGIN_SYSTEM_CHANGE/типом MODIFY_SETTINGS; при недоступности библиотеки
    или ошибке — откат на WMI SystemRestore.CreateRestorePoint через COM.
    Возвращает True/False; на не-Windows и при всех ошибках — False.
    """
    if not NT:
        return False
    if winapi.srclient is not None:
        try:
            class RESTOREPOINTINFOW(Structure):
                """ctypes-структура RESTOREPOINTINFOW для SRSetRestorePointW.

                Описывает событие точки восстановления: тип события, тип
                точки, порядковый номер и описание (wchar x 256).
                """
                _fields_ = [('dwEventType', c_ulong), ('dwRestorePtType', c_ulong), ('llSequenceNumber', c_longlong),
                            ('szDescription', ctypes.c_wchar * 256)]

            class STATEMGRSTATUS(Structure):
                """ctypes-структура STATEMGRSTATUS: результат SRSetRestorePointW.

                Содержит код статуса nStatus (0 — успех) и номер созданной
                точки восстановления.
                """
                _fields_ = [('nStatus', c_ulong), ('llSequenceNumber', c_longlong)]

            rpi = RESTOREPOINTINFOW(BEGIN_SYSTEM_CHANGE, MODIFY_SETTINGS, 0, description[:256])
            sms = STATEMGRSTATUS()
            ok = winapi.srclient.SRSetRestorePointW(byref(rpi), byref(sms))
            if ok and sms.nStatus == 0:
                return True
        except Exception:
            pass
    try:
        from core import com
        svc = com.get_object('winmgmts:{impersonationLevel=impersonate}!root\\\\default:SystemRestore')
        res = svc.call('CreateRestorePoint', description, MODIFY_SETTINGS, BEGIN_SYSTEM_CHANGE)
        return res is not None
    except Exception:
        return False


def delete_old_shadows(drive='C:\\', mode='oldest'):
    """Удалить теневые копии (VSS) на диске через vssadmin delete shadows.

    Режим mode='all' удаляет все копии диска, иначе только самую старую
    (/oldest). Вызов vssadmin скрытый (creationflags=0x08000000), timeout
    600 c. Возвращает True при нулевом коде возврата; на не-Windows — False.
    """
    if not NT:
        return False
    import subprocess
    cmd = ['vssadmin', 'delete', 'shadows', '/for=' + drive.rstrip('\\'), '/quiet']
    if mode == 'all':
        cmd.append('/all')
    else:
        cmd.append('/oldest')
    r = subprocess.run(cmd, capture_output=True, timeout=600, creationflags=0x08000000)
    return r.returncode == 0


def list_shadows():
    """Список теневых копий системы (vssadmin list shadows).

    Парсит вывод vssadmin и отбирает строки с 'shadow copy ID' и
    'creation time'. Возвращает список строк-описаний; на не-Windows — [].
    """
    if not NT:
        return []
    import subprocess
    r = subprocess.run(['vssadmin', 'list', 'shadows'], capture_output=True, timeout=120,
                       creationflags=0x08000000)
    out = []
    for line in (r.stdout or b'').decode('utf-8', errors='replace').splitlines():
        line = line.strip()
        if 'shadow copy ID' in line.lower() or 'creation time' in line.lower():
            out.append(line)
    return out
