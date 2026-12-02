"""Аппаратная привязка продукта DeepClean (hwbind, v3.8.9).

Защита от копирования и переноса. Три режима (v3.8.9):

- adaptive (СБОРКА ПО УМОЛЧАНИЮ): отпечаток машины сборки НЕ вшивается.
  Продукт закрепляется на ПЕРВОЙ машине, где его по-настоящему
  запустили, — силами core/firstrun.py (отпечаток вшивается внутрь
  САМОГО DeepClean.exe, отдельного файла-лицензии нет). Отправлять
  клиентам можно одну и ту же сборку; флешки разворачивает установщик
  --install-usb (привязка к серийному номеру тома флешки);
- build (--hwbind-build): старое поведение 3.8.8 — BUILD.py снимает
  отпечаток МАШИНЫ СБОРКИ (MachineGuid + серийный номер системного
  тома + CPU + MAC), шифрует обёрткой XOR-PBKDF2 (случайная соль +
  маска — открытого текста ключа в exe НЕТ) и вшивает в staged
  core/consts.py (HWBIND_SALT / HWBIND_MASK). Готовый exe работает на
  своей машине и ОТКАЗЫВАЕТСЯ на чужой (код 87);
- off (--no-hwbind): без привязки вовсе.

Как это работает при старте: guard() смотрит режим в константах сборки:
'build' (и легаси-сборки 3.8.8 с HWBIND_SALT без режима) — сверяет
отпечаток с обёрткой в RAM: СОВПАЛО — работа продолжается молча; НЕ
СОВПАЛ (копия/перенос) — короткий отказ и код 87; 'adaptive' — отдаёт
контроль firstrun (первый запуск/проверка вшитого отпечатка);
'off'/исходники — молча разрешает работу (режим разработки не привязан).

Компоненты отпечатка — только СТАБИЛЬНЫЕ между перезагрузками (без IP,
имени хоста и времени): MachineGuid, серийный номер тома (GetVolume-
InformationW), имя процессора, MAC первого физического адаптера.
Отсутствующий компонент даёт '' — отпечаток деградирует мягко.

Скрытность: секретов в открытом виде в exe нет (соль+маска), полный
отпечаток не печатается (только короткий префикс в диагностике сборки).
"""

import binascii
import ctypes
import hashlib
import os
import sys

NT = os.name == 'nt'

MACHINE_GUID_KEY = r'HKLM\SOFTWARE\Microsoft\Cryptography'
CPU_KEY = r'HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0'
HWBIND_MARK = '# --- BUILD.py: аппаратная привязка сборки (v3.8.8) ---'
HWBIND_MODE_MARK = '# --- BUILD.py: режим аппаратной привязки (v3.8.9) ---'
HWBIND_ITERS = 120_000

_FP_CACHE = None


def _reg_value(path, name):
    """Значение реестра (только чтение) или '' вне Windows/при ошибке."""
    if not NT:
        return ''
    try:
        from core import winregapi
        v = winregapi.query_value(path, name)
        return '' if v is None else str(v)
    except Exception:
        return ''


def volume_serial(root=None):
    """Серийный номер тома (XOR-маска Windows) — стабильная строка.

    Windows: GetVolumeInformationW (8 честных аргументов; серийный номер
    выдаётся в DWORD-указатель). Вне Windows: st_dev корня (деградация).
    Ошибки дают '' — компонент просто не входит в отпечаток.
    """
    if not NT:
        try:
            return 'dev-%d' % os.stat('/').st_dev
        except OSError:
            return ''
    drive = (root or os.environ.get('SYSTEMDRIVE') or 'C:').rstrip('\\') + '\\'
    try:
        k = ctypes.windll.kernel32
        k.GetVolumeInformationW.restype = ctypes.c_int
        k.GetVolumeInformationW.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_uint,
                                            ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p,
                                            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint]
        ser = ctypes.c_ulong(0)
        ok = k.GetVolumeInformationW(drive, None, 0, ctypes.byref(ser), None, None, None, 0)
        return format(ser.value, '08X') if ok else ''
    except Exception:
        return ''


def machine_id():
    """Уникальный идентификатор машины: MachineGuid / machine-id / ''."""
    if NT:
        return _reg_value(MACHINE_GUID_KEY, 'MachineGuid')
    try:
        with open('/etc/machine-id', encoding='ascii', errors='replace') as fh:
            return fh.read().strip()
    except OSError:
        return ''


def cpu_name():
    """Имя процессора из реестра (Windows) или '' (стабильный компонент)."""
    return _reg_value(CPU_KEY, 'ProcessorNameString')


def mac_id():
    """MAC первого физического адаптера как 12 hex-символов.

    uuid.getnode() использует устойчивый порядок источников (ifconfig/
    реестр Network) и не зависит от текущего IP/подключения.
    """
    try:
        import uuid
        return '%012X' % uuid.getnode()
    except Exception:
        return ''


def fingerprint():
    """Словарь стабильных компонентов аппаратного отпечатка машины.

    Порядок ключей фиксирован (dict сохраняет порядок вставки) —
    fingerprint_id деградирует предсказуемо при появлении новых
    источников в будущих версиях.
    """
    global _FP_CACHE
    if _FP_CACHE is None:
        _FP_CACHE = {'machine': machine_id(), 'volume': volume_serial(),
                     'cpu': cpu_name(), 'mac': mac_id()}
    return dict(_FP_CACHE)


def fingerprint_id(parts=None):
    """Идентификатор отпечатка: SHA-256 от отсортированных компонентов.

    Чувствителен к изменению ЛЮБОГО компонента (замена диска/сетевой
    карты/переустановка Windows), стабилен между перезагрузками.
    Возвращает 64 hex-символа.
    """
    p = parts if parts is not None else fingerprint()
    joined = '|'.join(f'{k}={str(p.get(k, ""))}' for k in sorted(p))
    return hashlib.sha256(joined.encode('utf-8', 'replace')).hexdigest()


def _binding():
    """Строка привязки обёртки (та же, что в BUILD.py ЭТАПА 5b)."""
    try:
        from core.consts import APP_NAME, VERSION
        return f'{APP_NAME}/{VERSION}/hwbind/v1'
    except Exception:
        return 'DeepClean/hwbind/v1'


def wrap_expected(fp_id):
    """Зашифровать ожидаемый отпечаток в обёртку (соль+маска) для вшивания.

    маска = секрет XOR PBKDF2(привязка-продукта, соль) — как обёртка
    секрета контейнера (v3.8.7), но с независимой строкой привязки.
    Возвращает (salt_hex, mask_hex).
    """
    raw = str(fp_id).encode('utf-8')
    salt = os.urandom(16)
    stream = hashlib.pbkdf2_hmac('sha256', _binding().encode('utf-8'), salt,
                                HWBIND_ITERS, dklen=len(raw))
    mask = bytes(a ^ b for a, b in zip(raw, stream))
    return (binascii.hexlify(salt).decode('ascii'),
            binascii.hexlify(mask).decode('ascii'))


def unwrap_expected(salt_hex, mask_hex):
    """Снять обёртку с ожидаемого отпечатка (только в RAM).

    Обратная к wrap_expected функция — выполняется скомпилированным кодом
    exe: маска XOR PBKDF2(привязка, соль). Ошибки дают '' (привязка
    не расшифрована → guard откажет).
    """
    try:
        salt = binascii.unhexlify(str(salt_hex))
        mask = binascii.unhexlify(str(mask_hex))
    except Exception:
        return ''
    if not salt or not mask:
        return ''
    stream = hashlib.pbkdf2_hmac('sha256', _binding().encode('utf-8'), salt,
                                HWBIND_ITERS, dklen=len(mask))
    raw = bytes(a ^ b for a, b in zip(mask, stream))
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        return ''


def expected_id():
    """Ожидаемый отпечаток из констант сборки ('' — привязки нет).

    В собранном exe staged core/consts.py несёт HWBIND_SALT/HWBIND_MASK
    (обёртка); в исходниках констант нет — режим разработки без привязки.
    """
    try:
        from core.consts import HWBIND_SALT, HWBIND_MASK
        return unwrap_expected(HWBIND_SALT, HWBIND_MASK)
    except Exception:
        return ''


def binding_mode():
    """Режим привязки из констант сборки (v3.8.9): adaptive/build/off.

    Исходники (констант нет) — ''; легаси-сборки 3.8.8 (есть HWBIND_SALT,
    нет HWBIND_MODE) — 'build' (поведение не меняется). Некорректное
    значение читается как 'adaptive' (безопасная деградация: полный
    контроль у firstrun, отказов на ровном месте нет).
    """
    try:
        from core import consts
        mode = str(getattr(consts, 'HWBIND_MODE', '') or '').strip().lower()
        if mode in ('build', 'adaptive', 'off'):
            return mode
        if mode:
            return 'adaptive'
        if getattr(consts, 'HWBIND_SALT', '') and getattr(consts, 'HWBIND_MASK', ''):
            return 'build'
        return ''
    except Exception:
        return ''


def check(expected=None):
    """Сходится ли текущая машина с ожидаемым отпечатком?

    expected=None — взять из констант сборки. Без привязки ('') — True
    (разработка). Чистая функция: используется guard() и тестами.
    """
    want = expected_id() if expected is None else str(expected or '')
    if not want:
        return True
    return want == fingerprint_id()


def guard(exit_code=87):
    """Стартовая проверка привязки: несовпадение — отказ (SystemExit).

    v3.8.9: режим 'build' (и легаси-сборки 3.8.8) — прежняя логика
    (сверка с обёрткой в consts); 'adaptive'/'off'/исходники — None
    (адаптивной привязкой управляет core/firstrun.py на первом запуске).
    Скрытность: при несовпадении НЕ печатается ни отпечаток, ни секрет —
    только нейтральная причина отказа.
    """
    mode = binding_mode()
    if mode != 'build':
        return None
    want = expected_id()
    if not want:
        return None
    if want == fingerprint_id():
        return None
    print('Отказ: эта копия продукта привязана к другому физическому '
          'носителю/машине (hwbind).')
    print('Перенос и копирование на другие машины исключены: соберите '
          'свою сборку BUILD.py на целевой машине.')
    sys.exit(exit_code)
