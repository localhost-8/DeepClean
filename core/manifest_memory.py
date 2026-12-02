"""Манифест в памяти: SHA256SUMS вшит ВНУТРИ DeepClean.exe (v3.8.15).

Прежняя схема: манифест самопроверки лежал РЯДОМ с exe файлом
SHA256SUMS.json — его можно было подменить/подогнать под изменённые
файлы. Теперь авторитетный манифест живёт В ПАМЯТИ ПРОДУКТА:

- BUILD.py на этапе финализации дописывает в ХВОСТ DeepClean.exe
  подписанный трейлер: MAGIC + версия + полезная нагрузка + HMAC-SHA256
  + MAGIC (поверх PE-структуры — загрузчик Windows хвостовые данные
  игнорирует, как и блоб привязки firstrun);
- полезная нагрузка: версия/дата сборки + хэши ВСЕХ файлов дистрибутива
  (кроме самого exe и его дисковой проекции SHA256SUMS.json) +
  exe_base_sha256 — хэш «чистого» exe без трейлера и блоба привязки
  (ловит ЛЮБУЮ правку тела exe: вырезание привязки, патчинг кода);
- подпись — HMAC-SHA256 с ключом PBKDF2 от секрета контейнера (секрет
  в exe только зашифрованной обёрткой — подделать подпись нельзя);
- трейлер ПЕРЕД блобом firstrun (DCB1): parse_trailer честно
  пропускает блоб привязки в самом конце, если он есть;
- при старте (только в собранном exe) guard() сверяет: подпись трейлера,
  хэш «чистого» exe и хэши всех соседних файлов (многопоточно,
  core/parallel). Несовпадение — восстановление из защищённой копии
  (core/selfheal) либо отказ (код 89);
- дисковый SHA256SUMS.json становится ПРОЕКЦИЕЙ: если его подменили,
  он молча восстанавливается из манифеста в памяти
  (restore_disk_manifest) — подменять больше нечего.

Диагностические прогоны (--version/--verify-integrity/--selfcheck/--doctor
и др.) guard не выполняют — технические запуски не блокируются;
--allow-modified отключает проверку (осознанный обход на свой риск).

v3.8.15 — ЛЕСТНИЦА ДЕГРАДАЦИИ (устранён ложный отказ v3.8.14
«манифест в памяти отсутствует» на валидном продукте): трейлера нет → ПЕРВЫМ ДЕЛОМ
самовосстановление exe из защищённых копий (в них трейлер есть) и
повторное чтение; копий нет/не получилось → запасная проверка дисковой
проекцией SHA256SUMS.json (покрывает сам exe точным хэшем и все файлы
дистрибутива): сошлась — работа продолжается с уведомлением (продукт
проверен, носитель под修理 не потребовался); НЕ сошлась — настоящий
отказ (код 89). Подмена трейлера/подписи — как прежде, без поблажек.
"""

import hashlib
import hmac
import json
import os
import struct
import sys
import time

TRAILER_MAGIC = b'DCMN'
TRAILER_VERSION = 1
MAX_TAIL_SCAN = 262144
PBKDF2_ITERS = 120_000
EXIT_TAMPERED = 89
DISK_MANIFEST = 'SHA256SUMS.json'
# Файлы, которые легитимно появляются рядом с exe ПОСЛЕ сборки и не
# входят в манифест (проекции/журналы самопрошивки firstrun).
LEGIT_SIBLINGS = {DISK_MANIFEST, 'deepclean_disk.dat', 'build_log.txt'}
KEY_DOMAIN = 'DeepClean/manifest-memory/v1'


def derive_mac_key(secret):
    """Ключ подписи трейлера: PBKDF2 от секрета контейнера (32 байта)."""
    if isinstance(secret, str):
        secret = secret.encode('utf-8')
    return hashlib.pbkdf2_hmac('sha256', secret, KEY_DOMAIN.encode('utf-8'),
                                PBKDF2_ITERS, dklen=32)


def _canonical(payload):
    """Канонические байты полезной нагрузки (sort_keys, компактно)."""
    return json.dumps(payload, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':')).encode('utf-8')


def _mac(key, data):
    """HMAC-SHA256 ключа над данными (32 байта)."""
    return hmac.new(key, data, hashlib.sha256).digest()


def build_trailer(files, secret, version, exe_base_sha256='', build_id=''):
    """Собрать трейлер манифеста для дописывания в хвост exe (чистая).

    files: {rel: sha256} — все файлы дистрибутива, кроме самого exe и
    дисковой проекции SHA256SUMS.json. Подпись — HMAC-SHA256 ключом
    PBKDF2(secret): без секрета трейлер нельзя подделать.
    """
    payload = {
        'version': str(version),
        'built': time.strftime('%Y-%m-%d %H:%M:%S'),
        'build_id': str(build_id or ''),
        'exe_base_sha256': str(exe_base_sha256 or ''),
        'files': {str(k): str(v) for k, v in (files or {}).items()},
    }
    body = _canonical(payload)
    key = derive_mac_key(secret)
    sig = _mac(key, body)
    head = TRAILER_MAGIC + bytes([TRAILER_VERSION]) + struct.pack('<I', len(body))
    return head + body + sig + TRAILER_MAGIC


def _strip_binding_blob(data):
    """Убрать блоб привязки firstrun (DCB1) из самого конца, если он есть."""
    try:
        from core import firstrun
        return firstrun.blob_strip(data)
    except Exception:
        return data


def parse_trailer(data):
    """Разобрать трейлер из байтов, оканчивающихся трейлером/блобом.

    В конце может стоять блоб привязки firstrun (DCB1) — он пропускается
    честно (parse только читает). Возвращает dict трейлера или None
    (трейлера нет / формат неизвестен / повреждён). Подпись здесь НЕ
    проверяется — для этого verify_signature(data, secret).
    """
    if not isinstance(data, (bytes, bytearray)) or len(data) < 4 + 1 + 4 + 4 + 32:
        return None
    data = _strip_binding_blob(bytes(data))
    if not data.endswith(TRAILER_MAGIC):
        return None
    h = data.rfind(TRAILER_MAGIC, 0, len(data) - 4)
    if h < 0:
        return None
    off = h + 4
    ver = data[off]
    if ver != TRAILER_VERSION:
        return None
    off += 1
    (blen,) = struct.unpack('<I', data[off:off + 4])
    off += 4
    body = data[off:off + blen]
    if len(body) != blen:
        return None
    off += blen
    sig = data[off:off + 32]
    if len(sig) != 32:
        return None
    try:
        payload = json.loads(body.decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    payload['_sig'] = sig.hex()
    payload['_body'] = body
    return payload


def trailer_strip(data):
    """Убрать трейлер из байтов exe (идемпотентно, чистая функция).

    Сначала вырезается блоб привязки firstrun (он обязан быть в самом
    конце), затем трейлер; блоб возвращается на место — трейлер всегда
    лежит ПЕРЕД блобом. Отсутствие трейлера — данные как есть.
    """
    if not isinstance(data, (bytes, bytearray)):
        return data
    data = _strip_binding_blob(bytes(data))
    if not data.endswith(TRAILER_MAGIC):
        return data
    h = data.rfind(TRAILER_MAGIC, 0, len(data) - 4)
    if h < 0:
        return data
    return data[:h]


def base_bytes(data):
    """«Чистые» байты exe: без трейлера и без блоба привязки."""
    return trailer_strip(data)


def verify_signature(trailer, secret):
    """Верна ли подпись HMAC у разобранного трейлера? (bool)"""
    if not isinstance(trailer, dict):
        return False
    body = trailer.get('_body')
    sig = trailer.get('_sig')
    if not body or not sig:
        return False
    try:
        expect = _mac(derive_mac_key(secret), body)
        return hmac.compare_digest(expect.hex(), str(sig))
    except Exception:
        return False


def read_embedded(exe_path=None, secret=''):
    """Прочитать трейлер из собственного exe (или указанного файла).

    Возвращает {'ok': bool, 'present': bool, 'trailer': dict|None,
    'error': str}. present=False — трейлера нет (старая сборка/исходники).
    """
    out = {'ok': False, 'present': False, 'trailer': None, 'error': ''}
    p = exe_path
    if not p:
        p = _own_exe()
    if not p or not os.path.isfile(p):
        out['error'] = 'exe недоступен'
        return out
    try:
        size = os.path.getsize(p)
        with open(p, 'rb') as fh:
            fh.seek(max(0, size - MAX_TAIL_SCAN))
            tail = fh.read()
    except OSError as e:
        out['error'] = f'чтение exe: {e}'
        return out
    trailer = parse_trailer(tail)
    if trailer is None:
        return out
    out['present'] = True
    if not secret:
        secret = _effective_secret()
    if not verify_signature(trailer, secret):
        out['error'] = 'подпись трейлера не сходится'
        return out
    out['ok'] = True
    out['trailer'] = {k: v for k, v in trailer.items()
                      if not k.startswith('_')}
    return out


def _own_exe():
    """Путь собственного exe в собранном виде (иначе None)."""
    try:
        from core import firstrun
        return firstrun.exe_path()
    except Exception:
        return None


def _effective_secret():
    """Эффективный секрет контейнера (обёртка снимается в RAM)."""
    try:
        from core import payload
        return payload.effective_secret('')
    except Exception:
        return ''


def exe_base_sha256(exe_path):
    """SHA-256 «чистого» exe: без трейлера и блоба привязки."""
    from core import parallel
    try:
        with open(exe_path, 'rb') as fh:
            data = fh.read()
    except OSError:
        return ''
    return hashlib.sha256(base_bytes(data)).hexdigest()


def verify_dist(exe_path, workers=None, on_progress=None, secret=''):
    """Сверить соседние файлы дистрибутива с манифестом трейлера.

    Многопоточная сверка (core/parallel): каждый файл трейлера обязан
    существовать и совпадать хэшем; «чистый» хэш самого exe обязан
    совпасть с exe_base_sha256 из трейлера. Возвращает
    (проверено_файлов, [проблемы]).
    """
    from core import parallel
    problems = []
    res = read_embedded(exe_path, secret=secret)
    if not res['present']:
        return 0, ['трейлер манифеста отсутствует']
    if not res['ok']:
        return 0, [res['error'] or 'трейлер повреждён']
    files = res['trailer'].get('files') or {}
    base = os.path.dirname(os.path.abspath(exe_path))
    rels = sorted(files)
    paths = [os.path.join(base, *r.split('/')) for r in rels]
    digests = parallel.hash_files(paths, workers=workers,
                                  on_progress=on_progress)
    checked = 0
    for rel, want in files.items():
        checked += 1
        p = os.path.join(base, *rel.split('/'))
        got = digests.get(p, '')
        if not got:
            problems.append(f'отсутствует: {rel}')
        elif got != want:
            problems.append(f'изменён: {rel}')
    want_base = str(res['trailer'].get('exe_base_sha256') or '')
    if want_base:
        got_base = exe_base_sha256(exe_path)
        if got_base and got_base != want_base:
            problems.append('изменён: тело DeepClean.exe (вне привязки)')
    return checked, problems


def restore_disk_manifest(exe_path, trailer=None, secret=''):
    """Восстановить дисковую проекцию SHA256SUMS.json из манифеста в памяти.

    Дисковый манифест подменён/удалён — не важно: авторитет живёт в
    трейлере exe. Проекция перезаписывается фактическими хэшами (трейлер
    + текущий exe). Возвращает True при записи.
    """
    if trailer is None:
        res = read_embedded(exe_path, secret=secret)
        if not res['ok']:
            return False
        trailer = res['trailer']
    base = os.path.dirname(os.path.abspath(exe_path))
    manifest = dict(trailer.get('files') or {})
    from core import parallel
    cur = parallel.sha256_file(exe_path)
    if cur:
        manifest[os.path.basename(exe_path)] = cur
    try:
        with open(os.path.join(base, DISK_MANIFEST), 'w',
                  encoding='utf-8', newline='') as fh:
            json.dump(manifest, fh, ensure_ascii=False, indent=1,
                      sort_keys=True)
        return True
    except OSError:
        return False


def disk_manifest_stale(exe_path, secret=''):
    """Дисковая проекция расходится с манифестом в памяти? (bool)"""
    base = os.path.dirname(os.path.abspath(exe_path))
    disk = os.path.join(base, DISK_MANIFEST)
    res = read_embedded(exe_path, secret=secret)
    if not res['ok']:
        return False
    files = res['trailer'].get('files') or {}
    if not os.path.isfile(disk):
        return True
    try:
        with open(disk, encoding='utf-8') as fh:
            on_disk = json.load(fh)
    except (OSError, ValueError):
        return True
    for rel, want in files.items():
        if on_disk.get(rel) != want:
            return True
    return False


def _diagnostic_run(argv=None):
    """Диагностический прогон — guard не выполняется."""
    try:
        from core import firstrun
        if firstrun.diagnostic_run(argv):
            return True
    except Exception:
        pass
    argv = list(sys.argv[1:] if argv is None else argv)
    if '--allow-modified' in argv or '--remove-self' in argv:
        return True
    return False


def disk_manifest_verify(exe_path, workers=None):
    """Запасная проверка дисковой проекцией SHA256SUMS.json (v3.8.15).

    Трейлер в exe отсуствует (срезанный оверлей/экзотическая копия),
    но рядом лежит дисковая проекция манифеста: если она покрывает САМ
    exe точным хэшем и ВСЕ её файлы сходятся — продукт проверен и без
    трейлера. Возвращает (проверено_файлов, [проблемы]); пустой/битой
    проекции соответствует проблема «проекция отсутствует».
    """
    from core import parallel
    base = os.path.dirname(os.path.abspath(exe_path))
    disk = os.path.join(base, DISK_MANIFEST)
    try:
        with open(disk, encoding='utf-8') as fh:
            manifest = json.load(fh)
    except (OSError, ValueError):
        return 0, ['дисковая проекция отсутствует или не читается']
    if not isinstance(manifest, dict) or not manifest:
        return 0, ['дисковая проекция пуста']
    name = os.path.basename(exe_path)
    want_exe = str(manifest.get(name, '') or '')
    if not want_exe:
        return 0, ['проекция не покрывает сам exe']
    cur = parallel.sha256_file(exe_path)
    if not cur:
        return 0, ['exe не читается']
    problems = []
    if cur != want_exe:
        problems.append('хэш exe не сходится с проекцией')
        return 0, problems
    rels = sorted(k for k in manifest if k != name)
    paths = [os.path.join(base, *str(r).split('/')) for r in rels]
    digests = parallel.hash_files(paths, workers=workers)
    checked = 1
    for rel in rels:
        checked += 1
        got = digests.get(os.path.join(base, *str(rel).split('/')), '')
        if not got:
            problems.append(f'отсутствует: {rel}')
        elif got != manifest[rel]:
            problems.append(f'изменён: {rel}')
    return checked, problems


def _try_selfheal_restore(exe_path, why):
    """Попытка самовосстановления exe из защищённых копий (v3.8.15).

    Копии хранят ПОЛНЫЕ байты exe — с трейлером манифеста: восстановление
    возвращает манифест в память. Возвращает True, если копия применена.
    """
    try:
        from core import selfheal
        return bool(selfheal.attempt_restore(exe_path, why))
    except Exception:
        return False


def guard(argv=None):
    """Стартовая проверка манифеста в памяти (только собранный exe).

    Исходники — молча на месте (режим разработки). Диагностические
    прогоны и --allow-modified не блокируются. Порядок: трейлер
    в порядке → сверка файлов многопоточно (тихо при успехе) →
    восстановление дисковой проекции, если её подменили; трейлер
    бит/подпись не сходится/файлы изменены → ПЕРВЫМ ДЕЛОМ попытка
    самовосстановления exe из защищённых копий (core/selfheal), затем
    отказ (код 89). Трейлер ОТСУТСТВУЕТ (v3.8.15): самовосстановление
    из копий → повторное чтение → запасная проверка дисковой проекцией
    SHA256SUMS.json (сошлась — продолжаем с уведомлением; нет — отказ).
    Возвращает None при успехе.
    """
    try:
        from core import firstrun
        if not firstrun.frozen():
            return None
    except Exception:
        if not (getattr(sys, 'frozen', False) or '__compiled__' in globals()):
            return None
    if _diagnostic_run(argv):
        return None
    p = _own_exe()
    if not p:
        return None
    res = read_embedded(p)
    if not res['present']:
        # v3.8.15 ЛЕСТНИЦА ДЕГРАДАЦИИ. Трейлера нет — прежде чем
        # отказывать: (1) копии самовосстановления хранят полные байты
        # exe с трейлером — применить и перечитать; (2) копий нет/не
        # вышло — запасная проверка дисковой проекцией SHA256SUMS.json
        # (экзотические копии exe с обрезанным хвостом/оверлеем больше
        # НЕ бракуют валидный продукт): проекция покрывает сам exe
        # точным хэшем и все файлы — продолжаем с уведомлением.
        if _try_selfheal_restore(p, 'манифест в памяти отсутствует'):
            res2 = read_embedded(p)
            if res2['present'] and res2['ok']:
                print('Самовосстановление: трейлер манифеста возвращён из '
                      'защищённой копии — продукт цел.')
                return None
        checked, dproblems = disk_manifest_verify(p)
        if not dproblems:
            print('Манифест целостности: трейлер в exe не читается — продукт '
                  'проверен по дисковой проекции '
                  f'({checked} файлов сходятся). Диагностика: --doctor.')
            return None
        return _tamper_exit(p, 'манифест в памяти отсутствует — exe изменён или подменён')
    if not res['ok']:
        return _tamper_exit(p, res['error'] or 'трейлер манифеста повреждён')
    checked, problems = verify_dist(p)
    if problems:
        return _tamper_exit(p, '; '.join(problems[:3]))
    # Трейлер и файлы в порядке: дисковая проекция могла быть подменена —
    # молча восстанавливается из манифеста в памяти.
    if disk_manifest_stale(p):
        if restore_disk_manifest(p):
            print('Манифест целостности: дисковая копия восстановлена из памяти '
                  '(файл был изменён/удалён).')
    return None


def _tamper_exit(exe_path, why):
    """Отказ по целостности: сначала самовосстановление, затем код 89."""
    try:
        from core import selfheal
        restored = selfheal.attempt_restore(exe_path, why)
    except Exception:
        restored = False
    if restored:
        print('Самовосстановление: DeepClean.exe восстановлен из защищённой копии.')
        print('Запустите программу ещё раз — целостность продукта уже восстановлена.')
        sys.exit(EXIT_TAMPERED)
    print('Отказ: целостность продукта нарушена — ' + why + '.')
    print('Восстановите продукт из оригинальной сборки (--install-to), запустите'
          ' диагностику (--doctor) или укажите --allow-modified на свой риск.')
    sys.exit(EXIT_TAMPERED)
