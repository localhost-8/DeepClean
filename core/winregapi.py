import base64
import ctypes
import os
import threading
from ctypes import POINTER, byref, c_char_p, c_ulong, c_void_p, c_wchar_p, create_unicode_buffer

from core import winapi

NT = winapi.NT
if NT:
    _a = winapi.advapi32

HKEYS = {'HKLM': 0x80000002, 'HKCU': 0x80000001, 'HKCR': 0x80000000, 'HKU': 0x80000003, 'HKCC': 0x80000005}
KEY_READ = 0x20019
KEY_WRITE = 0x20006
KEY_ALL = 0xF003F
WOW64_32 = 0x200
WOW64_64 = 0x100

REG_NONE = 0
REG_SZ = 1
REG_EXPAND_SZ = 2
REG_BINARY = 3
REG_DWORD = 4
REG_MULTI_SZ = 7
REG_QWORD = 11

SESSION_MANAGER_KEY = r'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager'
PFRO_VALUE = 'PendingFileRenameOperations'
# Блокировка PFRO: параллельная очистка v3.7 выполняет много delete сразу,
# а pfro_add/pfro_remove — это чтение-изменение-запись REG_MULTI_SZ.
PFRO_LOCK = threading.Lock()


class RegError(Exception):
    """Ошибка операции с реестром Windows (ctypes/advapi32).

    Возбуждается при некорректном корневом кусте, отказе RegCreateKeyExW/
    RegSetValueExW и попытке работать с реестром на не-Windows.
    """


def split_path(path, wow64=0):
    """Разобрать путь реестра на корневой куст и подключ.

    'HKLM\\SOFTWARE\\X' -> (HKEY-дескриптор куста, 'SOFTWARE\\X',
    нормализованный путь). Неизвестный корень возбуждает RegError.
    """
    parts = str(path).replace('/', '\\').split('\\', 1)
    root = parts[0].upper()
    if root not in HKEYS:
        raise RegError(f'unknown root: {parts[0]}')
    sub = parts[1] if len(parts) > 1 else ''
    return HKEYS[root], sub, f'{root}\\{sub}' if sub else root


def _access(wow64=0, base=KEY_READ):
    """Собрать маску доступа к ключу с учётом WOW64-редиректа.

    wow64=32 добавляет KEY_WOW64_32KEY, 64 — KEY_WOW64_64KEY (просмотр
    32/64-битной ветки), иначе используется нативное представление.
    Возвращает числовую маску доступа.
    """
    return base | (WOW64_32 if wow64 == 32 else WOW64_64 if wow64 == 64 else 0)


def open_key(path, wow64=0, access=None):
    """Открыть ключ реестра через RegOpenKeyExW.

    Дескриптор обязан закрываться close_key вызывающим кодом. Возвращает
    дескриптор либо None, если ключ не существует или в доступе отказано;
    на не-Windows возбуждает RegError.
    """
    if not NT:
        raise RegError('win32 required')
    root, sub, _ = split_path(path, wow64)
    acc = access if access is not None else _access(wow64)
    h = c_void_p()
    rc = _a.RegOpenKeyExW(root, sub, 0, acc, byref(h))
    if rc != 0:
        return None
    return h.value


def close_key(h):
    """Закрыть дескриптор ключа реестра (RegCloseKey).

    Ничего не возвращает; пустой/нулевой дескриптор игнорируется,
    чтобы close можно было вызывать безусловно.
    """
    if h:
        _a.RegCloseKey(h)


def key_exists(path, wow64=0):
    """Проверить существование ключа реестра.

    Открывает ключ на чтение и сразу закрывает. Возвращает True/False;
    отказ доступа трактуется как отсутствие ключа.
    """
    h = open_key(path, wow64)
    if h is None:
        return False
    close_key(h)
    return True


def query_value(path, name, wow64=0):
    """Прочитать значение параметра реестра (двухфазный RegQueryValueExW).

    Первый вызов определяет тип и размер, второй читает данные; результат
    декодируется _decode в Python-тип (str/int/list/bytes). Возвращает None
    при отсутствии ключа/параметра или ошибке; ключ закрывается в finally.
    """
    if not NT:
        raise RegError('win32 required')
    h = open_key(path, wow64)
    if h is None:
        return None
    try:
        size = c_ulong(0)
        vtype = c_ulong(0)
        rc = _a.RegQueryValueExW(h, name, None, byref(vtype), None, byref(size))
        if rc != 0:
            return None
        buf = ctypes.create_string_buffer(max(size.value, 8) + 8)
        rc = _a.RegQueryValueExW(h, name, None, byref(vtype), buf, byref(size))
        if rc != 0:
            return None
        return _decode(vtype.value, buf.raw[:size.value])
    finally:
        close_key(h)


def _decode(vtype, raw):
    """Декодировать сырые байты значения реестра в Python-тип.

    REG_SZ/REG_EXPAND_SZ -> str (UTF-16LE), DWORD/QWORD -> int,
    MULTI_SZ -> список строк, REG_BINARY и прочее — bytes как есть.
    """
    if vtype in (REG_SZ, REG_EXPAND_SZ):
        return raw.decode('utf-16-le', errors='replace').rstrip('\x00')
    if vtype == REG_DWORD:
        return int.from_bytes(raw[:4], 'little')
    if vtype == REG_QWORD:
        return int.from_bytes(raw[:8], 'little')
    if vtype == REG_MULTI_SZ:
        s = raw.decode('utf-16-le', errors='replace')
        return [x for x in s.split('\x00') if x]
    return raw


def _encode(value, vtype):
    """Кодировать Python-значение в байты для RegSetValueExW.

    Строки — UTF-16LE с завершающим нулём, DWORD/QWORD — little-endian,
    MULTI_SZ — последовательность строк с двойным терминатором, байты
    передаются как есть. Возвращает bytes.
    """
    if vtype in (REG_SZ, REG_EXPAND_SZ):
        return str(value).encode('utf-16-le') + b'\x00\x00'
    if vtype == REG_DWORD:
        return int(value).to_bytes(4, 'little')
    if vtype == REG_QWORD:
        return int(value).to_bytes(8, 'little')
    if vtype == REG_MULTI_SZ:
        items = list(value) if isinstance(value, (list, tuple)) else [str(value)]
        return ''.join(x + '\x00' for x in items).encode('utf-16-le') + b'\x00\x00'
    return bytes(value)


def set_value(path, name, value, vtype=None, wow64=0):
    """Записать параметр реестра, при необходимости создав ключ.

    Сначала пытается открыть ключ на запись; при неудаче создаёт его через
    RegCreateKeyExW. Тип vtype угадывается автоматически (_guess_type),
    данные кодируются _encode. Ошибки API возбуждают RegError; дескриптор
    закрывается в finally.
    """
    if not NT:
        raise RegError('win32 required')
    if vtype is None:
        vtype = _guess_type(value)
    data = _encode(value, vtype)
    h = open_key(path, wow64, access=_access(wow64, KEY_WRITE))
    if h is None:
        created = c_void_p()
        root, sub, _ = split_path(path, wow64)
        disp = c_ulong(0)
        rc = _a.RegCreateKeyExW(root, sub, 0, None, 0, _access(wow64, KEY_WRITE), None, byref(created), byref(disp))
        if rc != 0:
            raise RegError(f'RegCreateKeyExW({path}) failed 0x{rc:08x}')
        h = created.value
    try:
        rc = _a.RegSetValueExW(h, name, 0, vtype, data, len(data))
        if rc != 0:
            raise RegError(f'RegSetValueExW({path}\\{name}) failed 0x{rc:08x}')
    finally:
        close_key(h)


def _guess_type(value):
    """Определить тип реестра по Python-типу значения.

    bool/int -> DWORD (int за пределами 32 бит -> QWORD), list/tuple ->
    MULTI_SZ, bytes -> BINARY, всё остальное -> SZ. Возвращает числовой
    код REG_*.
    """
    if isinstance(value, bool):
        return REG_DWORD
    if isinstance(value, int):
        return REG_DWORD if -2**31 <= value < 2**31 else REG_QWORD
    if isinstance(value, (list, tuple)):
        return REG_MULTI_SZ
    if isinstance(value, (bytes, bytearray)):
        return REG_BINARY
    return REG_SZ


def delete_value(path, name, wow64=0):
    """Удалить параметр реестра (RegDeleteValueW).

    Возвращает True при успехе, False — если ключ не существует или
    значение не удалено; на не-Windows возбуждает RegError.
    """
    if not NT:
        raise RegError('win32 required')
    h = open_key(path, wow64, access=_access(wow64, KEY_WRITE))
    if h is None:
        return False
    try:
        rc = _a.RegDeleteValueW(h, name)
        return rc == 0
    finally:
        close_key(h)


def enum_keys(path, wow64=0):
    """Перечислить имена подключей (RegEnumKeyExW).

    При нехватке буфера (ERROR_MORE_DATA=234) повторяет с 32 КиБ.
    Возвращает список имён; несуществующий ключ — [], обход прекращается
    по ERROR_NO_MORE_ITEMS. Ключ закрывается в finally.
    """
    if not NT:
        raise RegError('win32 required')
    h = open_key(path, wow64)
    if h is None:
        return []
    try:
        out = []
        i = 0
        while True:
            buf = ctypes.create_unicode_buffer(512)
            rc = _a.RegEnumKeyExW(h, i, buf, byref(c_ulong(512)), None, None, None, None)
            if rc == 0:
                out.append(buf.value)
                i += 1
            elif rc == 234:
                buf = ctypes.create_unicode_buffer(32768)
                rc = _a.RegEnumKeyExW(h, i, buf, byref(c_ulong(32768)), None, None, None, None)
                if rc == 0:
                    out.append(buf.value)
                    i += 1
                else:
                    break
            else:
                break
        return out
    finally:
        close_key(h)


def enum_values(path, wow64=0):
    """Перечислить параметры ключа: имя, тип и декодированное значение.

    Двухфазный RegEnumValueW (имя, затем данные) с повторами при
    ERROR_MORE_DATA (234) и остановкой по ERROR_NO_MORE_ITEMS (259).
    Возвращает список кортежей (name, vtype, value); несуществующий ключ — [].
    """
    if not NT:
        raise RegError('win32 required')
    h = open_key(path, wow64)
    if h is None:
        return []
    try:
        out = []
        i = 0
        while True:
            ncap = 16384
            nbuf = ctypes.create_unicode_buffer(ncap)
            nlen = c_ulong(ncap)
            vtype = c_ulong(0)
            dlen = c_ulong(0)
            rc = _a.RegEnumValueW(h, i, nbuf, byref(nlen), None, byref(vtype), None, byref(dlen))
            if rc == 259:
                break
            if rc == 234:
                ncap = 65536
                nbuf = ctypes.create_unicode_buffer(ncap)
                nlen = c_ulong(ncap)
                rc = _a.RegEnumValueW(h, i, nbuf, byref(nlen), None, byref(vtype), None, byref(dlen))
            if rc == 259:
                break
            if rc != 0:
                break
            name = nbuf.value
            if dlen.value:
                dbuf = ctypes.create_string_buffer(dlen.value + 16)
                dl2 = c_ulong(dlen.value + 16)
                nlen2 = c_ulong(ncap)
                rc2 = _a.RegEnumValueW(h, i, nbuf, byref(nlen2), None, byref(vtype), dbuf, byref(dl2))
                if rc2 == 234:
                    dbuf = ctypes.create_string_buffer(dl2.value + 16)
                    dl3 = c_ulong(dl2.value + 16)
                    nlen3 = c_ulong(ncap)
                    rc2 = _a.RegEnumValueW(h, i, nbuf, byref(nlen3), None, byref(vtype), dbuf, byref(dl3))
                    if rc2 == 0:
                        out.append((name, vtype.value, _decode(vtype.value, dbuf.raw[:dl3.value])))
                elif rc2 == 0:
                    out.append((name, vtype.value, _decode(vtype.value, dbuf.raw[:dl2.value])))
            else:
                out.append((name, vtype.value, _decode(vtype.value, b'')))
            i += 1
        return out
    finally:
        close_key(h)


def delete_key(path, wow64=0):
    """Удалить пустой ключ реестра (RegDeleteKeyExW).

    Корневой куст удалить нельзя — RegError. Ключ с подключами не
    удаляется (код возврата != 0). Возвращает True/False.
    """
    if not NT:
        raise RegError('win32 required')
    root, sub, _ = split_path(path, wow64)
    if not sub:
        raise RegError('cannot delete root hive')
    rc = _a.RegDeleteKeyExW(root, sub, _access(wow64, 0) & (WOW64_32 | WOW64_64), 0)
    return rc == 0


def delete_tree(path, wow64=0):
    """Рекурсивно удалить ключ со всеми подключами.

    Сначала удаляются листья (список подключей в обратном порядке из
    _subtree_keys), затем сам ключ. Возвращает результат delete_key для
    корневого удаляемого ключа.
    """
    for k in reversed(_subtree_keys(path, wow64)):
        delete_key(k, wow64)
    return delete_key(path, wow64)


def _subtree_keys(path, wow64=0):
    """Собрать все пути подключей ключа (включая сам ключ) для delete_tree.

    Рекурсивный обход в глубину через enum_keys; возвращает список путей
    в порядке обнаружения (родитель раньше потомков).
    """
    acc = [path]
    for k in enum_keys(path, wow64):
        acc.extend(_subtree_keys(f'{path}\\{k}', wow64))
    return acc


def walk(path, wow64=0):
    """Рекурсивный обход ветки реестра (генератор).

    Сначала yield-ит значения текущего ключа (path, name, vtype, data),
    затем рекурсивно обходит подключи. Аналог os.walk для реестра.
    """
    for name, vtype, data in enum_values(path, wow64):
        yield path, name, vtype, data
    for k in enum_keys(path, wow64):
        yield from walk(f'{path}\\{k}', wow64)


def value_to_json(vtype, data):
    """Сериализовать значение реестра в JSON-совместимый словарь.

    Байты кодируются в base64 под ключом 'b' (с типом 't'), остальные
    типы кладутся в 'v' как есть. Возвращает dict для дампа/восстановления.
    """
    if isinstance(data, bytes):
        return {'t': vtype, 'b': base64.b64encode(data).decode()}
    return {'t': vtype, 'v': data}


def value_from_json(obj):
    """Восстановить (тип, значение) реестра из JSON-словаря value_to_json.

    База 'b' декодируется из base64 в bytes; иначе берётся 'v' (или None).
    Обратная операция к value_to_json.
    """
    if 'b' in obj:
        return obj['t'], base64.b64decode(obj['b'])
    return obj['t'], obj.get('v')


def dump_key(path, wow64=0, max_depth=32):
    """Снять дамп ветки реестра во вложенный словарь (для бэкапа).

    Каждый узел: {'path', 'values' (имя -> value_to_json), 'sub'};
    рекурсия ограничена max_depth (по умолчанию 32). Возвращает корневой
    узел дерева дампа.
    """
    node = {'path': path, 'values': {}, 'sub': {}}
    for name, vtype, data in enum_values(path, wow64):
        node['values'][name] = value_to_json(vtype, data)
    if max_depth > 0:
        for k in enum_keys(path, wow64):
            node['sub'][k] = dump_key(f'{path}\\{k}', wow64, max_depth - 1)
    return node


def restore_key(node, wow64=0):
    """Восстановить ветку реестра из дампа dump_key.

    Создаёт ключ (пустое SZ-значение по умолчанию), записывает все значения
    через set_value и рекурсивно восстанавливает подключи. Используется для
    отката изменений реестра.
    """
    set_value(node['path'], None, '', REG_SZ, wow64)
    for name, obj in node.get('values', {}).items():
        vtype, data = value_from_json(obj)
        set_value(node['path'], name, data, vtype, wow64)
    for sub, child in node.get('sub', {}).items():
        restore_key(child, wow64)


def pfro_list():
    """Прочитать список PendingFileRenameOperations (отложенные удаления).

    Читает REG_MULTI_SZ из Session Manager; возвращает список непустых
    записей либо [], если значения нет.
    """
    v = query_value(SESSION_MANAGER_KEY, PFRO_VALUE)
    if not v:
        return []
    return [x for x in v if x]


def pfro_add(path):
    """Добавить файл в очередь удаления при перезагрузке (PFRO).

    Запись формируется как '\\\\??\\<абсолютный путь>'; дубликаты
    (регистронезависимо) не добавляются. Файл будет удалён системой на
    следующей загрузке — применяется для заблокированных файлов.
    Операция защищена блокировкой PFRO_LOCK: параллельные удаления v3.7
    не теряют записи (чтение-изменение-запись атомарны). Возвращает True.
    """
    with PFRO_LOCK:
        cur = pfro_list()
        entry = '\\??\\' + os.path.abspath(str(path))
        if entry.lower() in [c.lower() for c in cur]:
            return True
        cur.extend([entry, ''])
        set_value(SESSION_MANAGER_KEY, PFRO_VALUE, cur, REG_MULTI_SZ)
        return True


def pfro_remove(path):
    """Убрать файл из очереди удаления при перезагрузке (PFRO).

    Удаляет запись '\\\\??\\<путь>' вместе со следующим пустым
    разделителем MULTI_SZ. Если записей не осталось — параметр удаляется
    целиком. Как и pfro_add, защищён PFRO_LOCK от параллельных вызовов.
    Возвращает True.
    """
    with PFRO_LOCK:
        cur = pfro_list()
        if not cur:
            return True
        entry = '\\??\\' + os.path.abspath(str(path))
        out = []
        skip_next = False
        for i, item in enumerate(cur):
            if skip_next:
                skip_next = False
                continue
            if item.lower() == entry.lower():
                if i + 1 < len(cur) and cur[i + 1] == '':
                    skip_next = True
                continue
            out.append(item)
        if out:
            set_value(SESSION_MANAGER_KEY, PFRO_VALUE, out, REG_MULTI_SZ)
        else:
            delete_value(SESSION_MANAGER_KEY, PFRO_VALUE)
        return True


def expand(path):
    """Развернуть переменные окружения в строке пути (%SystemRoot% и т.п.).

    Обёртка над os.path.expandvars; возвращает строку. Используется для
    раскрытия REG_EXPAND_SZ-подобных значений при разборе автозапуска.
    """
    return os.path.expandvars(str(path))
