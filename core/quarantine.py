import ctypes
import hashlib
import os
import time
import uuid
from ctypes import wintypes as _wt

from core import fs
from core import winapi

MAGIC = b'DCB1'


# v3.7.6: структура вынесена на уровень модуля — повторные объявления
# подклассов ctypes.Structure внутри функции (карантин вызывается на каждый
# файл) на Python 3.14 вызывают access violation в ctypes._layout.get_layout.
class _DATA_BLOB(ctypes.Structure):
    """ctypes-структура DATA_BLOB для CryptProtectData/CryptUnprotectData.

    Хранит длину (cbData) и указатель (pbData) на буфер байтов; память под
    выходной BLOB освобождает LocalFree.
    """
    _fields_ = [('cbData', _wt.DWORD), ('pbData', ctypes.POINTER(ctypes.c_byte))]


def _keystream(key, nonce, length):
    """Сгенерировать ключевой поток SHA256-CTR для резервного шифрования.

    Счётчик-режим на hash: каждый блок есть sha256(key + nonce + counter_be64),
    блоки конкатенируются и обрезаются до length байт. Используется как
    замена AES, если пакет cryptography не установлен.
    """
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(key + nonce + counter.to_bytes(8, 'big')).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    def _encrypt(key, nonce, data):
        """Зашифровать data алгоритмом AES-256-CTR (основной путь).

        Нонс 12 байт дополняется нулями до 16-байтного счётчика CTR. Так как
        CTR — симметричный потоковый режим, эта же функция используется
        для расшифровки (_decrypt = _encrypt).
        """
        c = Cipher(algorithms.AES(key), modes.CTR(nonce + b'\x00' * 4))
        e = c.encryptor()
        return e.update(data) + e.finalize()

    _decrypt = _encrypt
    CIPHER = 'AES-256-CTR'
except ImportError:
    def _encrypt(key, nonce, data):
        """Резервное XOR-шифрование на ключевом потоке SHA256-CTR.

        Применяется при отсутствии пакета cryptography: данные XOR-ятся с
        потоком _keystream(key, nonce, len(data)). Симметрично для расшифровки
        (_decrypt = _encrypt).
        """
        ks = _keystream(key, nonce, len(data))
        return bytes(a ^ b for a, b in zip(data, ks))

    _decrypt = _encrypt
    CIPHER = 'SHA256-CTR'


def _dpapi_protect(data):
    """Обернуть данные в DPAPI через CryptProtectData (привязка к пользователю).

    Ключ хранилища шифруется системным DPAPI с описанием 'DeepClean', поэтому
    расшифровать его может только тот же пользователь на той же машине. При
    ошибке или не-Windows возвращаются исходные данные (graceful degradation),
    память под выходной BLOB освобождается через LocalFree.
    """
    if not winapi.NT:
        return data
    try:
        cin = _DATA_BLOB(len(data), ctypes.cast(ctypes.create_string_buffer(data, len(data)),
                                                ctypes.POINTER(ctypes.c_byte)))
        cout = _DATA_BLOB()
        if not winapi.crypt32.CryptProtectData(ctypes.byref(cin), 'DeepClean', None, None, None, 0,
                                               ctypes.byref(cout)):
            return data
        try:
            return ctypes.string_at(cout.pbData, cout.cbData)
        finally:
            winapi.kernel32.LocalFree(cout.pbData)
    except Exception:
        return data


def _dpapi_unprotect(data):
    """Снять DPAPI-обёртку через CryptUnprotectData.

    Обратная операция к _dpapi_protect: расшифровывает ключ хранилища в рамках
    текущего пользователя. При ошибке или не-Windows возвращает исходные байты
    без исключений; память освобождается через LocalFree в finally.
    """
    if not winapi.NT:
        return data
    try:
        cin = _DATA_BLOB(len(data), ctypes.cast(ctypes.create_string_buffer(data, len(data)),
                                                ctypes.POINTER(ctypes.c_byte)))
        cout = _DATA_BLOB()
        if not winapi.crypt32.CryptUnprotectData(ctypes.byref(cin), None, None, None, None, 0,
                                                 ctypes.byref(cout)):
            return data
        try:
            return ctypes.string_at(cout.pbData, cout.cbData)
        finally:
            winapi.kernel32.LocalFree(cout.pbData)
    except Exception:
        return data


class QuarantineVault:
    """Дисковое зашифрованное хранилище изолированных файлов (карантин).

    Каждый файл шифруется AES-256-CTR (или SHA256-CTR fallback) со случайным
    нонсом под фиксированный MAGIC-заголовок; ключ хранится в .vaultkey под
    DPAPI-защитой, метаданные — в index.json с правами 0600. Поддерживает
    восстановление, удаление с безопасной перезаписью и очистку по возрасту.
    """

    def __init__(self, root):
        """Инициализировать хранилище: создать каталог, загрузить ключ и индекс.

        Каталог root создаётся при отсутствии; ключ шифрования берётся из
        .vaultkey (или генерируется новый), индекс — из index.json. Ошибки
        чтения изолируются в _load_key/_load_index.
        """
        self.root = str(root)
        os.makedirs(self.root, exist_ok=True)
        self.keyfile = os.path.join(self.root, '.vaultkey')
        self.index_path = os.path.join(self.root, 'index.json')
        self.key = self._load_key()
        self.index = self._load_index()

    def _load_index(self):
        """Загрузить индекс карантинов из index.json.

        Возвращает словарь qid -> метаданные; при отсутствии файла, ошибке
        чтения или некорректном JSON возвращает пустой словарь (карантин
        продолжает работать, метаданные деградируют).
        """
        import json
        if os.path.isfile(self.index_path):
            try:
                with open(self.index_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    return data
            except (OSError, ValueError):
                pass
        return {}

    def _save_index(self):
        """Сохранить индекс в index.json с правами 0600.

        Пишет словарь метаданных в UTF-8 (ensure_ascii=False); ошибки записи
        и chmod изолируются, чтобы сброс индекса не ломал операции карантина.
        """
        import json
        try:
            with open(self.index_path, 'w', encoding='utf-8') as f:
                json.dump(self.index, f, ensure_ascii=False)
            try:
                os.chmod(self.index_path, 0o600)
            except OSError:
                pass
        except OSError:
            pass

    def _load_key(self):
        """Загрузить 32-байтный ключ хранилища или сгенерировать новый.

        Ключ читается из .vaultkey: base64 -> DPAPI-расшифровка -> проверка
        длины 32. Если файл отсутствует или повреждён, генерируется os.urandom,
        ключ сохраняется в DPAPI-защищённом виде с правами 0600. Ошибки
        изолируются: повреждённый ключ перезаписывается новым.
        """
        if os.path.isfile(self.keyfile):
            try:
                import base64
                with open(self.keyfile, 'rb') as f:
                    raw = f.read()
                data = _dpapi_unprotect(raw)
                key = base64.b64decode(data)
                if len(key) == 32:
                    return key
            except Exception:
                pass
        import base64
        key = os.urandom(32)
        with open(self.keyfile, 'wb') as f:
            f.write(_dpapi_protect(base64.b64encode(key)))
        try:
            os.chmod(self.keyfile, 0o600)
        except OSError:
            pass
        return key

    def quarantine(self, src_path):
        """Изолировать файл: зашифровать, убрать оригинал, записать в хранилище.

        Читает файл (пустой заменяется байтом 0x00), строит payload
        [len(orig)|orig|data], шифрует AES-CTR со случайным нонсом и пишет
        MAGIC + nonce + шифртекст в <qid>.dcb с правами 0600; оригинал
        удаляется только после успешной записи. Возвращает запись с qid, путём,
        SHA-256 и временем либо None при ошибке чтения/записи.
        """
        src = str(src_path)
        if not fs.is_file(src):
            return None
        data = b''
        try:
            with open(fs.long_path(src), 'rb') as f:
                data = f.read()
        except OSError:
            return None
        if not data:
            data = b'\x00'
        qid = uuid.uuid4().hex
        nonce = os.urandom(12)
        digest = hashlib.sha256(data).hexdigest()
        payload = len(src.encode('utf-8')).to_bytes(4, 'little') + src.encode('utf-8') + data
        enc = _encrypt(self.key, nonce, payload)
        dest = os.path.join(self.root, qid + '.dcb')
        blob = MAGIC + nonce + enc
        try:
            with open(dest, 'wb') as f:
                f.write(blob)
            os.chmod(dest, 0o600)
        except OSError:
            return None
        fs.delete_file(src)
        rec = {'qid': qid, 'path': dest, 'orig': src, 'size': len(data), 'sha256': digest,
               'time': time.strftime('%Y-%m-%d %H:%M:%S')}
        self.index[qid] = {k: rec[k] for k in ('orig', 'size', 'sha256', 'time')}
        self._save_index()
        return rec

    def restore(self, qid, dest_path=None):
        """Восстановить файл из карантина по его qid.

        Расшифровывает blob, проверяет MAGIC и структуру payload, извлекает
        исходный путь и содержимое; пишет файл по dest_path или в оригинальное
        место (каталог создаётся при необходимости). Blob карантина затирается
        secure_wipe, запись удаляется из индекса. Возвращает True/False.
        """
        src = os.path.join(self.root, qid + '.dcb')
        if not os.path.isfile(src):
            return False
        with open(src, 'rb') as f:
            blob = f.read()
        if blob[:4] != MAGIC:
            return False
        data = _decrypt(self.key, blob[4:16], blob[16:])
        if len(data) < 4:
            return False
        plen = int.from_bytes(data[:4], 'little')
        if plen <= 0 or plen > len(data) - 4:
            return False
        orig = data[4:4 + plen].decode('utf-8', errors='replace')
        content = data[4 + plen:]
        dest = dest_path or orig
        os.makedirs(os.path.dirname(os.path.abspath(dest)), exist_ok=True)
        with open(dest, 'wb') as f:
            f.write(content)
        try:
            fs.secure_wipe(src, 1)
        except OSError:
            fs.delete_file(src)
        self.index.pop(qid, None)
        self._save_index()
        return True

    def delete(self, qid, secure=True):
        """Удалить объект карантина без восстановления (secure_wipe или unlink).

        Возвращает (ok, freed): ok — успех удаления файла, freed — размер
        освобождённых байт. При отсутствии файла запись всё равно вычищается
        из индекса и возвращается (False, 0).
        """
        src = os.path.join(self.root, qid + '.dcb')
        if not os.path.isfile(src):
            self.index.pop(qid, None)
            self._save_index()
            return False, 0
        freed = fs.fsize(src)
        ok = fs.secure_wipe(src, 1) if secure else fs.delete_file(src)
        self.index.pop(qid, None)
        self._save_index()
        return ok, freed

    def meta_of(self, qid):
        """Получить метаданные объекта карантина по qid.

        Сначала берутся данные из индекса; если записи нет, blob расшифровывается
        на лету, чтобы восстановить исходный путь и размер (время — по mtime
        файла). Возвращает словарь с qid, orig, size, sha256, time либо None,
        если объект не найден; ошибки расшифровки изолируются.
        """
        if qid in self.index:
            m = dict(self.index[qid])
            m['qid'] = qid
            return m
        p = os.path.join(self.root, qid + '.dcb')
        if not os.path.isfile(p):
            return None
        m = {'qid': qid, 'orig': '(без индекса)', 'size': fs.fsize(p), 'sha256': '',
             'time': time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(os.path.getmtime(p)))}
        try:
            with open(p, 'rb') as f:
                blob = f.read()
            if blob[:4] == MAGIC:
                data = _decrypt(self.key, blob[4:16], blob[16:])
                plen = int.from_bytes(data[:4], 'little')
                if 0 < plen <= len(data) - 4:
                    m['orig'] = data[4:4 + plen].decode('utf-8', errors='replace')
                    m['size'] = len(data) - 4 - plen
        except (OSError, ValueError):
            pass
        return m

    def items_meta(self):
        """Собрать метаданные всех объектов карантина в каталоге.

        Обходит каждый .dcb-файл через items() и meta_of(); записи без
        метаданных пропускаются. Возвращает список словарей для отчёта/меню.
        """
        out = []
        for p in self.items():
            qid = os.path.basename(p)[:-4]
            m = self.meta_of(qid)
            if m:
                out.append(m)
        return out

    def purge(self, older_days=None, secure=True):
        """Очистить карантин: все объекты или только старше older_days.

        .vaultkey и index.json не трогаются; файлы удаляются secure_wipe
        (перезапись) или обычным unlink, ошибки по каждому файлу изолируются.
        Индекс обновляется, только если что-то удалено. Возвращает
        (число удалённых, освобождённые байты).
        """
        removed = 0
        freed = 0
        cutoff = time.time() - (older_days or 0) * 86400
        gone = []
        for dirpath, dirnames, filenames in os.walk(self.root):
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                if fn in ('.vaultkey', 'index.json'):
                    continue
                try:
                    if older_days is not None and os.path.getmtime(p) > cutoff:
                        continue
                    freed += fs.fsize(p)
                    if secure:
                        fs.secure_wipe(p, 1)
                    else:
                        fs.delete_file(p)
                    removed += 1
                    if fn.endswith('.dcb'):
                        gone.append(fn[:-4])
                except OSError:
                    pass
        for qid in gone:
            self.index.pop(qid, None)
        if removed:
            self._save_index()
        return removed, freed

    def items(self):
        """Список путей ко всем файлам .dcb в хранилище (рекурсивно).

        Обходит каталог карантина через os.walk; возвращает список полных
        путей к зашифрованным blob-ам.
        """
        out = []
        for dirpath, dirnames, filenames in os.walk(self.root):
            for fn in filenames:
                if fn.endswith('.dcb'):
                    out.append(os.path.join(dirpath, fn))
        return out


MAX_RAM_OBJECT = 256 * 1024 * 1024  # объекты больше 256 МБ в RAM-карантин не берутся


class MemoryVault:
    """Карантин в оперативной памяти (zero-trace).

    Содержимое шифруется сессионным ключом (AES-256-CTR при наличии
    `cryptography`, иначе SHA256-CTR) и живёт только в dict внутри процесса.
    На диск не пишется НИЧЕГО: после завершения работы DeepClean карантин
    исчезает вместе с процессом, не оставляя файлов, ключей и индексов.
    Восстановление возможно в течение текущей сессии (меню 8 / quarantine_flow).
    """

    def __init__(self):
        """Создать RAM-хранилище с новым сессионным ключом os.urandom(32).

        Объекты хранятся в dict _items (qid -> {'blob', 'meta'}); никакие
        данные и ключ на диск не пишутся, что и обеспечивает zero-trace.
        """
        self.key = os.urandom(32)
        self._items = {}  # qid -> {'blob': bytes, 'meta': dict}

    def quarantine(self, src_path):
        """Изолировать файл в оперативной памяти с ограничением размера.

        Читает не более MAX_RAM_OBJECT+1 байт: объекты больше 256 МиБ
        отклоняются (None), чтобы не раздувать память процесса. Payload
        [len(orig)|orig|data] шифруется encrypt_bytes сессионным ключом,
        оригинальный файл удаляется. Возвращает запись метаданных или None
        при ошибке чтения.
        """
        src = str(src_path)
        if not fs.is_file(src):
            return None
        try:
            with open(fs.long_path(src), 'rb') as f:
                data = f.read(MAX_RAM_OBJECT + 1)
        except OSError:
            return None
        if len(data) > MAX_RAM_OBJECT:
            return None  # слишком велик для RAM-карантина — не тащим в память
        if not data:
            data = b'\x00'
        qid = uuid.uuid4().hex
        digest = hashlib.sha256(data).hexdigest()
        payload = len(src.encode('utf-8')).to_bytes(4, 'little') + src.encode('utf-8') + data
        blob = encrypt_bytes(self.key, payload)
        rec = {'qid': qid, 'orig': src, 'size': len(data), 'sha256': digest,
               'time': time.strftime('%Y-%m-%d %H:%M:%S')}
        self._items[qid] = {'blob': blob, 'meta': rec}
        fs.delete_file(src)
        return rec

    def restore(self, qid, dest_path=None):
        """Восстановить файл из RAM-карантина на диск.

        Расшифровывает blob, извлекает исходный путь и содержимое, пишет файл
        по dest_path либо в оригинальное место. При успехе объект удаляется
        из памяти; ошибки расшифровки и записи (OSError, ValueError) дают
        False без исключений наружу.
        """
        item = self._items.get(qid)
        if not item:
            return False
        try:
            data = decrypt_bytes(self.key, item['blob'])
            plen = int.from_bytes(data[:4], 'little')
            if plen <= 0 or plen > len(data) - 4:
                return False
            orig = data[4:4 + plen].decode('utf-8', errors='replace')
            content = data[4 + plen:]
            dest = dest_path or orig
            os.makedirs(os.path.dirname(os.path.abspath(dest)), exist_ok=True)
            with open(dest, 'wb') as f:
                f.write(content)
        except (OSError, ValueError):
            return False
        self._items.pop(qid, None)
        return True

    def delete(self, qid, secure=True):
        """Удалить объект из RAM-карантина (параметр secure не используется).

        В памяти перезапись не нужна: blob просто извлекается из dict и
        теряется при сборке мусора. Возвращает (True, размер объекта) либо
        (False, 0), если qid отсутствует.
        """
        item = self._items.pop(qid, None)
        if not item:
            return False, 0
        return True, int(item['meta'].get('size', 0))

    def meta_of(self, qid):
        """Метаданные RAM-объекта по qid (копия, безопасная для изменения).

        Возвращает копию dict метаданных с добавленным qid либо None,
        если объекта нет. Копирование исключает мутацию внутренних данных.
        """
        item = self._items.get(qid)
        if not item:
            return None
        m = dict(item['meta'])
        m['qid'] = qid
        return m

    def items_meta(self):
        """Метаданные всех объектов RAM-карантина.

        Возвращает список копий dict-метаданных с qid; копии не связаны с
        внутренним хранилищем, поэтому безопасны для отображения.
        """
        out = []
        for qid, item in self._items.items():
            m = dict(item['meta'])
            m['qid'] = qid
            out.append(m)
        return out

    def purge(self, older_days=None, secure=True):
        """older_days игнорируется: всё, что в RAM, создано в этой сессии.

        Полностью очищает внутреннее хранилище объектов карантина и
        возвращает кортеж (число удалённых объектов, суммарный размер
        в байтах).
        """
        removed = len(self._items)
        freed = sum(int(i['meta'].get('size', 0)) for i in self._items.values())
        self._items.clear()
        return removed, freed

    def items(self):
        """Список идентификаторов объектов RAM-карантина с префиксом 'ram:'.

        В отличие от дискового хранилища возвращает не пути, а строки
        'ram:<qid>', чтобы вызывающий код мог отличать источники.
        """
        return [f'ram:{qid}' for qid in self._items]

    def dispose(self):
        """Затирает ключ и блобы перед выходом (best-effort для Python).

        AES-ключ замещается 32 нулевыми байтами, каждый bytes-блоб —
        нулями той же длины, затем хранилище очищается; любые ошибки
        не прерывают выход из программы.
        """
        try:
            self.key = b'\x00' * 32
            for item in self._items.values():
                blob = item.get('blob')
                if isinstance(blob, bytes):
                    item['blob'] = b'\x00' * len(blob)
            self._items.clear()
        except Exception:
            self._items.clear()


def encrypt_bytes(key, data):
    """Зашифровать произвольные байты в формат blob: MAGIC + nonce + AES-CTR.

    Генерирует случайный 12-байтный нонс и возвращает готовый к хранению
    blob. Используется MemoryVault для шифрования объектов в RAM.
    """
    nonce = os.urandom(12)
    return MAGIC + nonce + _encrypt(key, nonce, data)


def decrypt_bytes(key, blob):
    """Расшифровать blob формата MAGIC + nonce + ciphertext.

    Проверяет MAGIC-заголовок (иначе ValueError 'bad magic'), извлекает нонс
    из bytes[4:16] и возвращает исходные данные. Симметрична encrypt_bytes.
    """
    if blob[:4] != MAGIC:
        raise ValueError('bad magic')
    return _decrypt(key, blob[4:16], blob[16:])
