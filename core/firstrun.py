"""Первый запуск DeepClean: адаптивная привязка «внутри себя» (v3.8.15: безопасная самопрошивка — fsync, откат, контрольная перечитка; надстроено над v3.8.14).

Продукт в адаптивном режиме (сборка по умолчанию с 3.8.9) НЕ несёт
отпечатка машины сборки: ПЕРВЫЙ настоящий запуск на компьютере клиента
запоминает эту машину ВНУТРИ САМОГО DeepClean.exe — отдельного
файла-лицензии нет, «достать» привязку отдельно от exe нельзя:

- блоб привязки дописывается В ХВОСТ exe (поверх PE-структуры —
  загрузчик Windows такие данные игнорирует, работа exe не меняется).
  Формат: MAGIC + версия(1) + соль(16) + длина(4 LE) + маска-
  полезнагрузка + CRC32(4 LE) + MAGIC; полезнагрузка =
  zlib(JSON) XOR PBKDF2-маска (соль в блобе, ключ в коде);
- самопрошивка работающего exe: Windows запрещает писать в работающий
  образ, но РАЗРЕШАЕТ его переименовать — exe переименовывается в
  DeepClean.exe.old, на освободившееся имя пишется новая копия с
  блобом; старый .old удаляется при следующем запуске;
- манифест самопроверки SHA256SUMS.json обновляется тем же шагом
  (хэш exe изменился; хэши остальных файлов продукта не тронуты);
- режимы блоба: 'pc' — машина (MachineGuid+том+CPU+MAC от hwbind),
  'media' — серийный номер ТОМА флешки (работает с любой машины, но
  только с этой флешки; вшивается установщиком --install-usb
  заранее, ещё на машине техника);
- диагностические прогоны (--version/--help/--selfcheck/--install-*/
  --show-binding/--verify-integrity/--list-modules) привязку
  НЕ создают и НЕ проверяют — технические запуски не «сжигают»
  первый запуск;
- носитель «только чтение» (флешка с аппаратной защитой от записи):
  вшить себя невозможно — работа продолжается МОЛЧА, без отказа и
  без сообщений (v3.8.11: прежнее пояснение про --install-usb убрано
  по требованию пользователя; привязку такого носителя делает
  установщик --install-usb заранее);
- в исходниках (без сборки) ensure_first_run() молча не работает —
  режим разработки не привязан, проект работает как обычно.

Скрытность: полный отпечаток не печатается (только префикс в
диагностике); при несовпадении — нейтральный отказ (код 87).
"""

import hashlib
import json
import os
import sys
import time
import zlib

BLOB_MAGIC = b'DCB1'
BLOB_VERSION = 1
SALT_LEN = 16
MAX_TAIL_SCAN = 131072
OLD_SUFFIX = '.old'
NEW_TMP_SUFFIX = '.dcnew'
MANIFEST_NAME = 'SHA256SUMS.json'
EXIT_WRONG_MACHINE = 87

# Диагностические флаги: не создают и не проверяют привязку (технические
# прогоны — smoke/--version установщика и сборки — первый запуск не
# «сжигают»).
DIAG_FLAGS = frozenset((
    '--version', '--help', '-h', '--plan', '--list-modules', '--modules',
    '--verify-integrity', '--selfcheck', '--show-binding',
    '--install-usb', '--install-to', '--no-pause', '--doctor',
))


def frozen():
    """Продукт собран компилятором (не запущен из исходников)?"""
    try:
        from core import antitamper
        return bool(antitamper.frozen_mode())
    except Exception:
        return bool(getattr(sys, 'frozen', False)) or '__compiled__' in globals()


def exe_path():
    """Путь собственного exe (только в собранном виде, иначе None)."""
    if not frozen():
        return None
    p = str(getattr(sys, 'executable', '') or '')
    return p or None


def _mask_stream(salt, length):
    """Поток маски блоба: PBKDF2 от ключа продукта (соль — в блобе)."""
    key = 'DeepClean/firstrun/v1'
    return hashlib.pbkdf2_hmac('sha256', key.encode('utf-8'), salt,
                               60_000, dklen=length)


def blob_build(data):
    """Собрать блоб привязки для дописывания в хвост exe (чистая функция).

    Формат: MAGIC + версия(1) + соль(16) + длина(4 LE) + маска-
    полезнагрузка + CRC32 маски(4 LE) + MAGIC.
    """
    raw = zlib.compress(json.dumps(data, ensure_ascii=False,
                                    sort_keys=True).encode('utf-8'), 6)
    salt = os.urandom(SALT_LEN)
    stream = _mask_stream(salt, len(raw))
    masked = bytes(a ^ b for a, b in zip(raw, stream))
    head = (BLOB_MAGIC + bytes([BLOB_VERSION]) + salt
            + len(masked).to_bytes(4, 'little'))
    crc = zlib.crc32(masked) & 0xffffffff
    return head + masked + crc.to_bytes(4, 'little') + BLOB_MAGIC


def blob_parse(data):
    """Разобрать блоб привязки из байтов, оканчивающихся блобом.

    Возвращает словарь привязки или None (блоба нет/повреждён/версия
    неизвестна). Блоб обязан быть В САМОМ КОНЦЕ данных.
    """
    if not isinstance(data, (bytes, bytearray)) or len(data) < 4 + 1 + SALT_LEN + 4 + 8:
        return None
    data = bytes(data)
    if not data.endswith(BLOB_MAGIC):
        return None
    h = data.rfind(BLOB_MAGIC, 0, len(data) - 4)
    if h < 0:
        return None
    off = h + 4
    ver = data[off]
    if ver != BLOB_VERSION:
        return None
    off += 1
    salt = data[off:off + SALT_LEN]
    if len(salt) != SALT_LEN:
        return None
    off += SALT_LEN
    ln = int.from_bytes(data[off:off + 4], 'little')
    off += 4
    masked = data[off:off + ln]
    if len(masked) != ln:
        return None
    off += ln
    crc = int.from_bytes(data[off:off + 4], 'little')
    off += 4
    if data[off:off + 4] != BLOB_MAGIC or (zlib.crc32(masked) & 0xffffffff) != crc:
        return None  # хвостовой MAGIC не на месте — блоб битый/не наш
    try:
        stream = _mask_stream(salt, ln)
        raw = bytes(a ^ b for a, b in zip(masked, stream))
        out = json.loads(zlib.decompress(raw).decode('utf-8'))
        return out if isinstance(out, dict) else None
    except Exception:
        return None


def blob_strip(data):
    """Убрать существующий блоб из байтов exe (чистая функция).

    Блоб распознаётся по MAGIC в самом конце; отсутствует — данные
    возвращаются как есть (идемпотентность перезаписи).
    """
    if not isinstance(data, (bytes, bytearray)):
        return data
    data = bytes(data)
    if not data.endswith(BLOB_MAGIC):
        return data
    h = data.rfind(BLOB_MAGIC, 0, len(data) - 4)
    if h < 0:
        return data
    return data[:h]


def read_binding(path=None):
    """Прочитать привязку из exe (или указанного файла). None — нет блоба."""
    p = path or exe_path()
    if not p or not os.path.isfile(p):
        return None
    try:
        size = os.path.getsize(p)
        with open(p, 'rb') as fh:
            fh.seek(max(0, size - MAX_TAIL_SCAN))
            tail = fh.read()
        return blob_parse(tail)
    except (OSError, ValueError):
        return None


def write_binding(path, data):
    """Вшить блоб привязки в файл exe (идемпотентно). True при успехе.

    Посторонний файл (установщик вшивает привязку в КОПИЮ на флешке) —
    прямая запись во временный файл + атомарная замена. РАБОТАЮЩИЙ exe:
    Windows запрещает запись в свой образ, но разрешает переименование —
    новая копия пишется рядом, работающий exe переименовывается в
    <exe>.old, временный файл встаёт на освободившееся имя.

    v3.8.15 — ОТКАТ И ПРОВЕРКА ПОСЛЕ ЗАПИСИ: файл tmp пишется с fsync
    (сброс на диск ДО переименований); если атомарная замена сорвалась
    ПОСЛЕ переименования exe в .old — exe возвращается на место
    (папка не остаётся без DeepClean.exe); после записи хвост
    перечитывается и блоб обязан распознаваться (битая запись
    откатывается). Сбой любого шага — exe остаётся прежним.
    """
    if not path or not os.path.isfile(path):
        return False
    tmp = path + NEW_TMP_SUFFIX
    try:
        with open(path, 'rb') as fh:
            base = blob_strip(fh.read())
        blob = blob_build(data)
        running_self = False
        me = exe_path()
        if me:
            try:
                running_self = os.path.samefile(path, me)
            except OSError:
                running_self = False
        with open(tmp, 'wb') as fh:
            fh.write(base + blob)
            fh.flush()
            os.fsync(fh.fileno())
        renamed = False
        try:
            if running_self:
                old = path + OLD_SUFFIX
                if os.path.exists(old):
                    try:
                        os.remove(old)
                    except OSError:
                        pass
                os.rename(path, old)
                renamed = True
            os.replace(tmp, path)
        except OSError:
            # ОТКАТ (v3.8.15): работающий exe уже уехал в .old — вернуть
            # его на место, чтобы папка не осталась без DeepClean.exe.
            if renamed:
                try:
                    os.replace(path + OLD_SUFFIX, path)
                except OSError:
                    pass
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
            return False
        # контрольная перечитка: блоб обязан распознаваться на новом месте
        try:
            with open(path, 'rb') as fh:
                size = os.path.getsize(path)
                fh.seek(max(0, size - MAX_TAIL_SCAN))
                if blob_parse(fh.read()) is None:
                    raise ValueError('блоб не распознаётся после записи')
        except (OSError, ValueError):
            return False
        return True
    except OSError:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        return False


def stale_old_cleanup(path=None):
    """Удалить осевший <exe>.old от прошлой самопрошивки (если он не занят)."""
    p = path or exe_path()
    if not p:
        return False
    old = p + OLD_SUFFIX
    if not os.path.exists(old):
        return False
    try:
        os.remove(old)
        return True
    except OSError:
        return False  # ещё занят/нет прав — приберём при следующем запуске


def sha256_file(path):
    """SHA-256 файла блоками (для обновления манифеста)."""
    h = hashlib.sha256()
    try:
        with open(path, 'rb') as fh:
            for chunk in iter(lambda: fh.read(262144), b''):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ''


def update_manifest(exe):
    """Обновить хэш exe в манифесте самопроверки SHA256SUMS.json.

    После самопрошивки хэш exe меняется — манифест должен знать новый
    (иначе проверка целостности честно сообщит «изменён»). Формат —
    как у core/integrity.py (UTF-8, indent=1, sort_keys=True).
    """
    if not exe or not os.path.isfile(exe):
        return False
    mpath = os.path.join(os.path.dirname(os.path.abspath(exe)), MANIFEST_NAME)
    if not os.path.isfile(mpath):
        return False
    try:
        with open(mpath, encoding='utf-8') as fh:
            manifest = json.load(fh)
        digest = sha256_file(exe)
        if not digest:
            return False
        manifest[os.path.basename(exe)] = digest
        with open(mpath, 'w', encoding='utf-8', newline='') as fh:
            json.dump(manifest, fh, ensure_ascii=False, indent=1, sort_keys=True)
        return True
    except (OSError, ValueError):
        return False


def _machine_fingerprint():
    """Отпечаток машины (hwbind); недоступность — ''."""
    try:
        from core import hwbind
        return hwbind.fingerprint_id()
    except Exception:
        return ''


def drive_root(exe):
    """Корень тома, на котором лежит exe ('C:\\' / '/').

    Форма 'X:\\...' распознаётся на ЛЮБОЙ платформе (герметичные тесты);
    относительные пути абсолютизируются относительно текущего тома.
    """
    p = str(exe)
    if len(p) >= 2 and p[1] == ':' and p[0].isalpha():
        return p[0].upper() + ':\\'
    p = os.path.abspath(p)
    if os.name == 'nt':
        drive = os.path.splitdrive(p)[0]
        return (drive + '\\') if drive else p[:3]
    return os.path.abspath(os.sep)


def _volume_serial(root):
    """Серийный номер тома root (hwbind.volume_serial); недоступность — ''."""
    try:
        from core import hwbind
        return hwbind.volume_serial(root)
    except Exception:
        return ''


def verify_binding(binding, fingerprint_fn=None, volume_serial_fn=None):
    """Сходится ли машина/носитель с привязкой? (ok, причина).

    Чистая функция с подменяемыми источниками (герметичные тесты):
    режим 'pc' — отпечаток машины; 'media' — серийный номер тома,
    на котором лежит exe (binding['exe']). Пустой/чужой блоб — отказ.
    """
    if not isinstance(binding, dict):
        return False, 'привязка отсутствует'
    mode = str(binding.get('mode', '') or '').lower()
    want = str(binding.get('hwid', '') or '')
    if not want:
        return False, 'привязка пуста'
    if mode == 'media':
        exe = str(binding.get('exe', '') or '')
        vol = (volume_serial_fn(drive_root(exe)) if volume_serial_fn
               else _volume_serial(drive_root(exe)))
        if vol and vol == want:
            return True, ''
        return False, 'носитель не совпадает'
    fp = fingerprint_fn() if fingerprint_fn else _machine_fingerprint()
    if fp and fp == want:
        return True, ''
    return False, 'машина не совпадает'


def binding_info(path=None):
    """Состояние привязки для диагностики (hwid — только префикс)."""
    b = read_binding(path)
    if not b:
        return {'present': False}
    return {'present': True,
            'mode': str(b.get('mode', '') or ''),
            'bound': time.strftime('%Y-%m-%d %H:%M',
                                   time.localtime(b.get('ts', 0))) if b.get('ts') else '',
            'hwid': str(b.get('hwid', ''))[:12] + '…'}


def diagnostic_run(argv=None):
    """Диагностический прогон: привязку не создаём и не проверяем."""
    argv = list(sys.argv[1:] if argv is None else argv)
    for a in argv:
        if a in DIAG_FLAGS:
            return True
        if a.startswith('--install-to='):
            return True
    return False


def ensure_first_run():
    """Стартовый крюк адаптивной привязки (вызывается из main()).

    Порядок: исходники → молча на месте; режим off/build/легаси → на
    месте (привязкой управляет hwbind.guard); диагностический прогон →
    на месте; блоб есть → сверка (несовпадение — отказ 87); блоба нет →
    ПЕРВЫЙ ЗАПУСК: вшить отпечаток этой машины внутрь себя и обновить
    манифест. Носитель «только чтение» — честное пояснение, работа
    продолжается (без отказа).
    """
    if not frozen():
        return None
    try:
        from core import hwbind
        mode = hwbind.binding_mode()
    except Exception:
        mode = ''
    if mode != 'adaptive':
        return None
    p = exe_path()
    if not p:
        return None
    stale_old_cleanup(p)
    if diagnostic_run():
        return None
    binding = read_binding(p)
    if binding:
        probe = dict(binding)
        probe.setdefault('exe', p)
        ok, _why = verify_binding(probe)
        if not ok:
            print('Отказ: эта копия продукта закреплена за другим '
                  'компьютером/носителем (первый запуск).')
            print('Перенос и копирование на другие машины исключены.')
            sys.exit(EXIT_WRONG_MACHINE)
        return None
    # ПЕРВЫЙ ЗАПУСК: закрепить этот компьютер внутри самого exe
    fp = _machine_fingerprint()
    if not fp:
        print('Первый запуск: отпечаток машины недоступен — привязка не '
              'создана (продукт работает без привязки).')
        return None
    data = {'mode': 'pc', 'hwid': fp, 'ts': int(time.time()), 'v': BLOB_VERSION}
    if write_binding(p, data):
        update_manifest(p)
        stale_old_cleanup(p)
        print('Первый запуск: продукт закреплён за этим компьютером '
              '(отпечаток вшит внутрь исполняемого файла, отдельного '
              'файла-лицензии нет).')
    # Носитель «только чтение»: привязку вшить невозможно — работа
    # продолжается МОЛЧА (v3.8.11: сообщение «запустите установку ещё
    # раз на записываемом носителе (--install-usb)» убрано из вывода;
    # привязку такого носителя установщик --install-usb делает заранее).
    return None
