"""Шифрование файлов данных DeepClean: AES-256-GCM или потоковый fallback.

Продукт распространяется как «один exe + его зашифрованные файлы данных»:
контейнер deepclean_data.dat создаётся конвейером сборки (BUILD.py) и
расшифровывается программой ТОЛЬКО в оперативной памяти — расшифрованное
никогда не записывается на диск (zero-trace архитектура).

Формат контейнера (бинарный, little-endian):
    MAGIC  8 байт  b'DCENC\x01\x00'
    ALG    1 байт  1 = AES-256-GCM (пакет cryptography), 2 = HMAC-поток
    SALT  16 байт  соль PBKDF2 (уникальна для каждого контейнера)
    NONCE 12 байт  уникален для каждого контейнера (GCM/поток)
    ...    шифротекст (произвольная длина)
    TAG   16 байт  тег подлинности (GCM или HMAC-SHA256)

Ключ: PBKDF2-HMAC-SHA256(secret, salt, 200000 итераций) → 32 байта.
Целостность гарантирована тегом: любая подмена/повреждение даёт
ValueError при расшифровке — программа откажется читать изменённый
контейнер (защита от внедрения в файлы данных).

Алгоритмы:
- 1 (предпочтителен): AES-256-GCM из пакета cryptography (AEAD);
- 2 (fallback): keystream = HMAC-SHA256(mac_key, nonce||counter),
  тег = HMAC-SHA256 — только стандартная библиотека, работает везде.
Оба режима принимают/отдают байты и ничего не пишут на диск.
"""

import hashlib
import hmac
import os

MAGIC = b'DCENC\x01\x00'
ALG_AESGCM = 1
ALG_STREAM = 2
PBKDF2_ITERS = 200_000
_SALT_LEN = 16
_NONCE_LEN = 12
_TAG_LEN = 16


def _aesgcm_available():
    """True, если установлен пакет cryptography с AESGCM.

    Проверка выполняется без импорта на каждый вызов: find_spec быстр и
    не тянет зависимости в память, если пакета нет.
    """
    try:
        import importlib.util
        return importlib.util.find_spec('cryptography') is not None
    except Exception:
        return False


def derive_key(secret, salt):
    """Вывести 32-байтный ключ из секрета и соли (PBKDF2-HMAC-SHA256).

    200000 итераций делают перебор секрета по контейнеру дорогим даже
    для коротких секретов. secret может быть str или bytes.
    """
    if isinstance(secret, str):
        secret = secret.encode('utf-8')
    return hashlib.pbkdf2_hmac('sha256', secret, bytes(salt), PBKDF2_ITERS, dklen=32)


def _xor(data, key_stream):
    """XOR данных с ключевым потоком (fallback-режим).

    Работает по 32-байтным блокам HMAC-потока; длины не обязаны быть
    кратны блоку — хвост обрезается. Возвращает новые байты.
    """
    out = bytearray(len(data))
    for i in range(0, len(data), 32):
        chunk = key_stream(i // 32)[:len(data) - i]
        for j, b in enumerate(chunk):
            out[i + j] = data[i + j] ^ b
    return bytes(out)


def _stream_keys(key, nonce):
    """Разделить ключ на ключи шифрования и тега, собрать генератор потока.

    enc_key = SHA256(key||'enc'), mac_key = SHA256(key||'mac'); блок i
    потока = HMAC-SHA256(mac_key, nonce||i). Возвращает (enc, mac, gen).
    """
    enc_key = hashlib.sha256(key + b'enc').digest()
    mac_key = hashlib.sha256(key + b'mac').digest()
    nb = bytes(nonce)

    def gen(block_no):
        """Блок ключевого потока №block_no (32 байта HMAC)."""
        return hmac.new(mac_key, nb + block_no.to_bytes(8, 'little'), hashlib.sha256).digest()

    return enc_key, mac_key, gen


def encrypt(secret, plaintext):
    """Зашифровать plaintext в контейнер и вернуть байты.

    Соль и nonce генерируются os.urandom (уникальны для каждого вызова);
    алгоритм выбирается автоматически: AES-256-GCM при наличии пакета
    cryptography, иначе HMAC-поток из стандартной библиотеки. Никаких
    файлов и состояния — чистая функция байтов.
    """
    if isinstance(plaintext, str):
        plaintext = plaintext.encode('utf-8')
    salt = os.urandom(_SALT_LEN)
    nonce = os.urandom(_NONCE_LEN)
    key = derive_key(secret, salt)
    if _aesgcm_available():
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        ct = AESGCM(key).encrypt(nonce, bytes(plaintext), None)
        # AESGCM.encrypt возвращает ciphertext||tag — отрезаем тег.
        body, tag = ct[:-_TAG_LEN], ct[-_TAG_LEN:]
        alg = ALG_AESGCM
    else:
        enc_key, mac_key, gen = _stream_keys(key, nonce)
        body = _xor(bytes(plaintext), gen)
        tag = hmac.new(mac_key, nonce + body, hashlib.sha256).digest()[:_TAG_LEN]
        alg = ALG_STREAM
    return MAGIC + bytes([alg]) + salt + nonce + body + tag


def decrypt(secret, blob):
    """Расшифровать контейнер и вернуть байты (только RAM).

    Проверяет MAGIC, алгоритм, длины и тег подлинности; при любой
    проблеме (чужой формат, битые данные, подмена) бросает ValueError.
    Расшифрованные данные не кэшируются на диске и не логируются.
    """
    if not isinstance(blob, (bytes, bytearray)):
        raise ValueError('контейнер должен быть байтами')
    blob = bytes(blob)
    hdr = len(MAGIC) + 1
    if len(blob) < hdr + _SALT_LEN + _NONCE_LEN + _TAG_LEN:
        raise ValueError('контейнер повреждён: слишком мал')
    if blob[:len(MAGIC)] != MAGIC:
        raise ValueError('не контейнер DeepClean (нет MAGIC)')
    alg = blob[len(MAGIC)]
    salt = blob[hdr:hdr + _SALT_LEN]
    nonce = blob[hdr + _SALT_LEN:hdr + _SALT_LEN + _NONCE_LEN]
    body = blob[hdr + _SALT_LEN + _NONCE_LEN:-_TAG_LEN]
    tag = blob[-_TAG_LEN:]
    key = derive_key(secret, salt)
    if alg == ALG_AESGCM:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        try:
            return AESGCM(key).decrypt(nonce, body + tag, None)
        except Exception as e:
            raise ValueError(f'целостность контейнера нарушена: {e}') from None
    if alg == ALG_STREAM:
        enc_key, mac_key, gen = _stream_keys(key, nonce)
        expect = hmac.new(mac_key, nonce + body, hashlib.sha256).digest()[:_TAG_LEN]
        if not hmac.compare_digest(expect, tag):
            raise ValueError('целостность контейнера нарушена (HMAC)')
        return _xor(body, gen)
    raise ValueError(f'неизвестный алгоритм контейнера: {alg}')


def encrypt_file(path, secret, plaintext):
    """Записать зашифрованный контейнер в файл path (для конвейера сборки).

    Единственная функция модуля, пишущая на диск, — и только ЗАШИФРОВАННЫЕ
    байты; открытый текст на диск не попадает никогда. Возвращает путь.
    """
    with open(path, 'wb') as fh:
        fh.write(encrypt(secret, plaintext))
    return path


def decrypt_file(path, secret):
    """Прочитать и расшифровать файл-контейнер (расшифровка только в RAM).

    Открывает файл бинарно и передаёт байты в decrypt; при отсутствии
    файла бросает OSError, при подмене — ValueError.
    """
    with open(path, 'rb') as fh:
        blob = fh.read()
    return decrypt(secret, blob)


def random_secret(n=32):
    """Сгенерировать случайный секрет сборки (os.urandom, hex-строка).

    Используется BUILD.py при --payload-secret random; длина 32 байта
    даёт 256 бит энтропии — перебор невозможен.
    """
    return os.urandom(n).hex()


def algorithm_name():
    """Название активного алгоритма для отчётов сборки ('AES-256-GCM'/'HMAC-SHA256-поток')."""
    return 'AES-256-GCM' if _aesgcm_available() else 'HMAC-SHA256-поток (stdlib)'
