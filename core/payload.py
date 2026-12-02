"""Загрузчик зашифрованных данных продукта DeepClean (zero-trace, RAM-only).

Продукт распространяется как «один exe + его зашифрованные файлы»:
рядом с DeepClean.exe лежит deepclean_data.dat — зашифрованный контейнер
с данными о сборке (версия, дата, манифест файлов, заметки). Этот модуль
загружает его при старте:

1. НАЙТИ контейнер: рядом с exe / скриптом (build_stage на этапе сборки);
2. РАСШИФРОВАТЬ в оперативной памяти (core.crypter, PBKDF2 + AEAD);
3. ПРОВЕРИТЬ целостность: подмена/повреждение дают ValueError —
   программа сообщает о нарушении и игнорирует контейнер;
4. НИЧЕГО НЕ ПИСАТЬ: расшифрованные данные живут только в RAM процесса
   и исчезают при выходе; на диск не попадают ни данные, ни логи.

Секрет выводится из констант программы (PAYLOAD_SECRET сборки, при
отсутствии — производная от имени/версии). Это защита РЕСУРСНЫХ данных
от простого извлечения: сам код продукта скомпилирован в машинный код
(Cython .pyd + Nuitka C + LTO), а контейнер закрывает данные продукта.
"""

import json
import os

from core import crypter

PAYLOAD_FILE = 'deepclean_data.dat'
NESTED_OUTER_DOMAIN = b'DeepClean/nested-container/outer/v1'
NESTED_INNER_DOMAIN = b'DeepClean/nested-container/inner/v1'


def nested_outer_secret(secret):
    """Секрет ВНЕШНЕГО слоя контейнера-в-контейнере (v3.8.14).

    PBKDF2 от секрета сборки с отдельным доменом: знание открытой
    производной не раскрывает слой; оба слоя выводятся независимо.
    """
    import hashlib
    if isinstance(secret, str):
        secret = secret.encode('utf-8')
    return hashlib.pbkdf2_hmac('sha256', secret, NESTED_OUTER_DOMAIN, 1, dklen=32)


def nested_inner_secret(secret):
    """Секрет ВНУТРЕННЕГО слоя контейнера-в-контейнере (v3.8.14)."""
    import hashlib
    if isinstance(secret, str):
        secret = secret.encode('utf-8')
    return hashlib.pbkdf2_hmac('sha256', secret, NESTED_INNER_DOMAIN, 1, dklen=32)


def pack_nested(blob, secret):
    """Собрать КОНТЕЙНЕР В КОНТЕЙНЕРЕ: два независимых слоя AES-256-GCM.

    Внутренний слой: данные продукта; внешний слой: шифрует внутренний
    контейнер целиком. Извлечение без секрета даёт только шифротекст
    в шифротексте; подмена любого байта ЛЮБОГО слоя ловится тегом.
    """
    inner = crypter.encrypt(nested_inner_secret(secret), blob)
    return crypter.encrypt(nested_outer_secret(secret), inner)


def unpack(blob, secret):
    """Разобрать контейнер: вложенный (v3.8.14) или плоский (совместимость).

    Порядок честный: сначала внешний слой вложенной схемы; если байты —
    плоский контейнер (сборки до 3.8.14), внешний слой не расшифровывается
    и данные читаются старой схемой одним слоем. Подмена — ValueError.
    """
    try:
        outer = crypter.decrypt(nested_outer_secret(secret), blob)
        if outer[:len(crypter.MAGIC)] == crypter.MAGIC:
            return crypter.decrypt(nested_inner_secret(secret), outer)
    except ValueError:
        pass
    return crypter.decrypt(secret, blob)


def effective_secret(payload_secret=''):
    """Вернуть эффективный секрет контейнера.

    Приоритет: явный аргумент → PAYLOAD_SECRET из core.consts (внедряется
    BUILD.py при сборке с --payload-secret) → производная от имени и
    версии программы (сборки по умолчанию читаются в исходниках и в exe).
    """
    if payload_secret:
        return payload_secret
    try:
        from core.consts import PAYLOAD_SECRET
        if PAYLOAD_SECRET:
            return PAYLOAD_SECRET
    except Exception:
        pass
    try:
        from core.consts import APP_NAME, VERSION
        return f'{APP_NAME}-{VERSION}-payload-v1'
    except Exception:
        return 'DeepClean-payload-v1'


def payload_path(base=None):
    """Путь к контейнеру данных: рядом с программой (или в base).

    base — каталог для проверки (по умолчанию каталог самого exe/скрипта,
    см. core.selfguard.program_dir). Возвращает путь или ''.
    """
    if base is None:
        try:
            from core import selfguard
            base = selfguard.program_dir()
        except Exception:
            base = os.getcwd()
    if not base:
        return ''
    p = os.path.join(base, PAYLOAD_FILE)
    return p if os.path.isfile(p) else ''


def load_payload(base=None, secret=''):
    """Загрузить и расшифровать контейнер данных (всё только в RAM).

    Возвращает словарь:
      {'ok': bool, 'present': bool, 'data': {...}|None, 'error': str}
    - present=False: контейнера нет (исходная сборка) — это норма;
    - ok=False + error: контейнер есть, но повреждён/подменён (ValueError
      из crypter) — программа сообщает об этом и работает дальше;
    - ok=True: data — разобранный JSON контейнера.
    На диск за всё время не пишется ни одного байта.
    """
    out = {'ok': False, 'present': False, 'data': None, 'error': ''}
    path = payload_path(base)
    if not path:
        return out
    out['present'] = True
    try:
        with open(path, 'rb') as fh:
            blob = fh.read()
        data = unpack(blob, effective_secret(secret))
        out['data'] = json.loads(data.decode('utf-8'))
        out['ok'] = True
    except ValueError as e:
        out['error'] = str(e)
    except Exception as e:
        out['error'] = f'{type(e).__name__}: {e}'
    return out


def status_line(res=None):
    """Строка состояния контейнера для баннера программы.

    Форматирует результат load_payload: подтверждение защищённой сборки
    (версия/дата/алгоритм) либо честное отсутствие/ошибу. Ничего не
    раскрывает из содержимого контейнера.
    """
    res = res or load_payload()
    if not res['present']:
        return 'данные продукта: открытая сборка (контейнер не используется)'
    if res['ok']:
        d = res['data'] or {}
        ver = d.get('version', '?')
        built = d.get('built', '')[:16]
        return (f'данные продукта: ЗАЩИЩЁННАЯ СБОРКА OK ({crypter.algorithm_name()}, '
                f'v{ver}, {built}) — расшифровка только в RAM')
    return 'данные продукта: КОНТЕЙНЕР ПОВРЕЖДЁН (' + res['error'][:80] + ') — проверьте целостность'


def build_payload_blob(version, files_manifest, notes='', extra=None):
    """Собрать JSON-блобы контейнера для конвейера сборки (BUILD.py).

    Возвращает байты готового к шифрованию JSON: версия, дата, алгоритм
    защиты, число модулей, манифест файлов (имя → sha256) и заметки.
    BUILD.py передаёт результат в crypter.encrypt_file.
    """
    import time
    data = {
        'product': 'DeepClean',
        'version': str(version),
        'built': time.strftime('%Y-%m-%d %H:%M:%S'),
        'algorithm': crypter.algorithm_name(),
        'files': len(files_manifest or {}),
        'manifest': files_manifest or {},
        'notes': str(notes or ''),
    }
    if extra:
        data.update(extra)
    return json.dumps(data, ensure_ascii=False, indent=1).encode('utf-8')
