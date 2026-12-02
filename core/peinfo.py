"""Разбор PE-файлов: битность (Machine) и свойства VS_VERSIONINFO (v3.8.0).

Только ЧТЕНИЕ заголовков и ресурсов — никакого исполнения и без внешних
зависимостей (чистая стандартная библиотека, как весь DeepClean).

Зачем это анализатору приложений (M89):
- machine(path) — битность бинарника (x86/x64/arm64/...): 32/64-битная
  поддержка и честная картина «что вообще бегает»;
- version_info(path) — свойства файла (CompanyName, FileDescription,
  OriginalFilename, ...). Подделка «системных» свойств — CompanyName
  'Microsoft...' у файла БЕЗ валидной подписи Microsoft — классический
  признак малвари, выдающей себя за систему («файл называет себя
  системой, но не является ею»).

Формат VS_VERSIONINFO разбирается поблочно (wLength/wValueLength/wType,
ключ UTF-16, выравнивание на 4 байта) — так читаются и реальные, и
собранные вручную ресурсы версий.
"""

import os
import struct

NT = os.name == 'nt'

# Machine-типы PE, встречающиеся на практике (x86/x64/ARM/ARM64/RISC-V).
MACHINES = {
    0x014c: 'x86',    # IMAGE_FILE_MACHINE_I386
    0x8664: 'x64',    # IMAGE_FILE_MACHINE_AMD64
    0x01c0: 'arm',    # IMAGE_FILE_MACHINE_ARM
    0x01c4: 'armv7',  # IMAGE_FILE_MACHINE_THUMB
    0xaa64: 'arm64',  # IMAGE_FILE_MACHINE_ARM64
    0x5032: 'riscv32',  # IMAGE_FILE_MACHINE_RISCV32
    0x5064: 'riscv64',  # IMAGE_FILE_MACHINE_RISCV64
}

# Максимальный размер читаемых ресурсов версий (защита от битых файлов).
_MAX_RESOURCE = 262144
# Интересующие свойства файла (ключи StringFileInfo).
_VERSION_KEYS = ('CompanyName', 'FileDescription', 'ProductName',
                 'OriginalFilename', 'InternalName', 'LegalCopyright',
                 'FileVersion', 'ProductVersion')


def machine(path):
    """Прочитать битность PE-файла (поле Machine из COFF-заголовка).

    Возвращает строку ('x86'/'x64'/'arm64'/...), 'unknown' для экзотики
    и None, если файл не PE или читается плохо. Никаких исключений.
    """
    try:
        with open(path, 'rb') as f:
            mz = f.read(2)
            if mz != b'MZ':
                return None
            f.seek(0x3c)
            off_raw = f.read(4)
            if len(off_raw) < 4:
                return None
            off = struct.unpack('<I', off_raw)[0]
            if off <= 0 or off > 0x400000:
                return None
            f.seek(off)
            sig = f.read(6)
            if len(sig) < 6 or sig[:4] != b'PE\x00\x00':
                return None
            return MACHINES.get(struct.unpack('<H', sig[4:6])[0], 'unknown')
    except (OSError, ValueError, struct.error):
        return None


def is_pe(path):
    """Быстро проверить, что файл — PE-образ (сигнатура MZ + PE\\0\\0).

    Читает только заголовок; возвращает True/False, исключений нет.
    """
    return machine(path) is not None


def _align4(pos):
    """Выровнять смещение на границу 4 байта (правило ресурсов версий)."""
    return pos + (-pos % 4)


def _read_wstr(data, pos):
    """Прочитать UTF-16LE-строку с нулём-терминатором из буфера.

    Возвращает (строка, смещение_после_терминатора); при обрыве буфера
    строка усекается, исключений нет.
    """
    end = pos
    limit = len(data)
    while end + 2 <= limit:
        if data[end] == 0 and data[end + 1] == 0:
            break
        end += 2
    try:
        s = data[pos:end].decode('utf-16-le', errors='replace')
    except ValueError:
        s = ''
    return s, min(end + 2, limit)


def parse_version_block(data, pos=0):
    """Разобрать один блок VS_VERSIONINFO (wLength/wValueLength/wType...).

    Возвращает словарь: {'key': str, 'value': bytes, 'children': [...]}.
    Длина блока берётся из его заголовка, поэтому битые данные не дают
    выхода за пределы буфера; при полной порче — {'key': ''}.
    """
    if pos + 6 > len(data):
        return {'key': '', 'value': b'', 'children': [], 'end': pos}
    w_length, w_value_length, w_type = struct.unpack_from('<HHH', data, pos)
    if w_length < 6:
        return {'key': '', 'value': b'', 'children': [], 'end': pos + 6}
    block_end = min(pos + w_length, len(data))
    key, p = _read_wstr(data, pos + 6)
    p = _align4(p)
    value_size = w_value_length * (2 if w_type else 1)
    value = data[p:p + value_size]
    children = []
    cp = _align4(p + value_size)
    while cp + 6 <= block_end:
        child = parse_version_block(data, cp)
        child_end = child.get('end', cp + 6)
        if child_end <= cp:
            break
        children.append(child)
        cp = _align4(child_end)
    return {'key': key, 'value': value, 'children': children, 'end': block_end}


def parse_version_info(data):
    """Разобрать ресурс VS_VERSION_INFO в плоский словарь свойств.

    Обходит корневой блок → StringFileInfo → таблицы строк → пары
    «ключ-значение» и собирает первое встреченное значение каждого ключа
    (для наших целей достаточно). Возвращает dict строк (может быть {}).
    """
    out = {}
    root = parse_version_block(data, 0)
    for sfi in root.get('children', ()):  # StringFileInfo / VarFileInfo
        if sfi.get('key') != 'StringFileInfo':
            continue
        for table in sfi.get('children', ()):  # '040904B0' и т.п.
            for pair in table.get('children', ()):  # CompanyName -> value
                key = pair.get('key', '')
                if key in _VERSION_KEYS and key not in out:
                    val = pair.get('value', b'')
                    if isinstance(val, bytes):
                        try:
                            out[key] = val.decode('utf-16-le', errors='replace').rstrip('\x00')
                        except ValueError:
                            pass
                    elif isinstance(val, str):
                        out[key] = val
    return out


def _resource_version_data(path):
    """Достать сырые байты ресурса RT_VERSION из PE-файла.

    Порядок разбора: MZ → e_lfanew → COFF/optional header → каталог
    ресурсов → таблица секций → (тип 16) → имя → язык → данные.
    Возвращает bytes или None (не PE, ресурса нет, файл битый).
    """
    try:
        with open(path, 'rb') as f:
            if f.read(2) != b'MZ':
                return None
            f.seek(0x3c)
            e_lfanew = struct.unpack('<I', f.read(4))[0]
            if e_lfanew <= 0 or e_lfanew > 0x400000:
                return None
            f.seek(e_lfanew)
            if f.read(4) != b'PE\x00\x00':
                return None
            f.seek(e_lfanew + 4)
            coff = f.read(20)
            if len(coff) < 20:
                return None
            _machine, n_sections = struct.unpack_from('<HH', coff, 0)
            size_opt = struct.unpack_from('<H', coff, 16)[0]
            opt_off = e_lfanew + 24
            f.seek(opt_off)
            opt = f.read(size_opt)
            if len(opt) < 70:
                return None
            magic = struct.unpack_from('<H', opt, 0)[0]
            if magic == 0x20b:        # PE32+ — каталоги с offset 112
                dd_off = 112
            elif magic == 0x10b:       # PE32 — каталоги с offset 96
                dd_off = 96
            else:
                return None
            if dd_off + 8 > len(opt):
                return None
            rsrc_rva, rsrc_size = struct.unpack_from('<II', opt, dd_off + 2 * 8)
            if not rsrc_rva or not rsrc_size:
                return None
            rsrc_size = min(rsrc_size, _MAX_RESOURCE)
            sec_off = opt_off + size_opt
            f.seek(sec_off)
            sections = f.read(40 * n_sections)
            if len(sections) < 40 * n_sections:
                return None

            def rva_to_off(rva):
                """Перевести RVA в смещение файла по таблице секций."""
                for i in range(n_sections):
                    s = sections[i * 40:(i + 1) * 40]
                    _name, vsize, vaddr, rsize, roff = struct.unpack_from('<8sIIII', s, 0)
                    if vaddr <= rva < vaddr + max(vsize, rsize):
                        return roff + (rva - vaddr)
                return None

            root_off = rva_to_off(rsrc_rva)
            if root_off is None:
                return None
            f.seek(root_off)
            head = f.read(16)
            if len(head) < 16:
                return None
            _chars, _ts, _maj, _min, named_cnt, id_cnt = struct.unpack_from('<IIHHHH', head, 0)
            entries = f.read(8 * (named_cnt + id_cnt))
            if len(entries) < 8 * (named_cnt + id_cnt):
                return None
            type_off = None
            for i in range(named_cnt + id_cnt):
                name_id, off_data = struct.unpack_from('<II', entries, i * 8)
                if name_id & 0x80000000:      # именованная запись — не RT_VERSION
                    continue
                if name_id == 16:             # RT_VERSION
                    type_off = off_data & 0x7fffffff
                    break
            if type_off is None:
                return None
            # уровень 2 (имя) → уровень 3 (язык) → данные
            for _level in (2, 3):
                f.seek(root_off + type_off)
                head = f.read(16)
                if len(head) < 16:
                    return None
                _c, _t, _mj, _mn, n_named, n_id = struct.unpack_from('<IIHHHH', head, 0)
                ents = f.read(8 * (n_named + n_id))
                if len(ents) < 8:
                    return None
                _nid, off_data = struct.unpack_from('<II', ents, 0)
                if off_data & 0x80000000:
                    type_off = off_data & 0x7fffffff
                    continue
                # лист данных: OffsetToData(RVA), Size, CodePage, Reserved
                f.seek(root_off + type_off)
                data_entry = f.read(16)
                if len(data_entry) < 16:
                    return None
                data_rva, data_size = struct.unpack_from('<II', data_entry, 0)
                data_file = rva_to_off(data_rva)
                if data_file is None:
                    return None
                f.seek(data_file)
                raw = f.read(min(data_size, _MAX_RESOURCE))
                return raw if raw else None
            return None
    except (OSError, ValueError, struct.error):
        return None


def version_info(path):
    """Прочитать свойства файла (VS_VERSIONINFO) из PE-ресурсов.

    Возвращает словарь вида {'CompanyName': ..., 'FileDescription': ...}
    или пустой словарь (не PE, ресурса нет, файл битый, нет доступа).
    Никаких исключений наружу.
    """
    raw = _resource_version_data(path)
    if not raw:
        return {}
    try:
        return parse_version_info(raw)
    except (ValueError, struct.error, IndexError):
        return {}
