"""Самовосстановление DeepClean: защищённые копии по разным местам (v3.8.15: восстановление с fsync и откатом; надстроено над v3.8.14).

ПЕРВЫЙ ЗАПУСК закрепляет машину (firstrun) и СРАЗУ создаёт шифрованные
резервные копии самого exe в НЕСКОЛЬКИХ местах пользователя:

  %LOCALAPPDATA%\\DeepClean\\recovery\\dc_self_1.bin
  %APPDATA%\\DeepClean\\recovery\\dc_self_2.bin

- каждая копия шифруется AES-256-GCM ключом, выведенным из отпечатка
  ЭТОЙ машины (hwbind): на чужой машине копия не расшифровывается —
  переносить и подменять бессмысленно (единая политика hwbind);
- формат кадра: MAGIC + версия + длина JSON-меты + мета (версия
  продукта, sha256 exe, время) + сами байты exe (с трейлером манифеста
  и привязкой firstrun) — восстановление копирует exe «как был»;
- САМОВОССТАНОВЛЕНИЕ: если манифест в памяти (core/manifest_memory)
  обнаружил нарушение — exe восстановлен из ближайшей здоровой копии ДО
  отказа (сообщение честно печатается, процесс просит перезапуск);
- обслуживание копий — тихое и идемпотентное: при каждом настоящем
  запуске копии сверяются; при обновлении продукта (другая версия,
  здоровая) — обновляются; носитель «только чтение» — пропускается
  молча;
- полное снятие: --remove-self удаляет ВСЕ копии и каталоги recovery;
  отдельных скрытых мест нет — пути выше опубликованы в README.

Прозрачность: это механизм самопочинки продукта, а не скрытой
персистентности — нет записей автозапуска, служб и задач; продукт
запускается только явным действием пользователя.
"""

import hashlib
import json
import os
import struct
import time

BACKUP_MAGIC = b'DCSH'
BACKUP_VERSION = 1
BACKUP_PREFIX = 'dc_self_'
BACKUP_SUFFIX = '.bin'
SECRET_DOMAIN = 'DeepClean/selfheal/v1'


def locations(env=None):
    """Каталоги защищённых копий (по разным местам профиля пользователя).

    env — подменяемое окружение (тесты); по умолчанию os.environ.
    Возвращает список существующих-доступных корней (LOCALAPPDATA и
    APPDATA/Roaming — два независимых места).
    """
    e = env if env is not None else os.environ
    roots = []
    for var in ('LOCALAPPDATA', 'APPDATA'):
        base = str(e.get(var, '') or '')
        if base and os.path.isdir(base):
            roots.append(os.path.join(base, 'DeepClean', 'recovery'))
    # Деградация вне Windows/без профиля: рядом с exe не хранят (там
    # повреждение и случается) — остаётся хотя бы один профильный корень.
    out = []
    for r in roots:
        if r not in out:
            out.append(r)
    return out


def machine_secret():
    """Секрет копий: выводится из отпечатка ЭТОЙ машины (hwbind).

    Копии бесполезны на других машинах — единая политика привязки.
    Отпечаток недоступен → '' (копии не создаются, честно).
    """
    try:
        from core import hwbind
        fp = hwbind.fingerprint_id()
    except Exception:
        fp = ''
    if not fp:
        return ''
    return SECRET_DOMAIN + ':' + fp


def sha256_bytes(data):
    """SHA-256 байтов (для меты копий)."""
    return hashlib.sha256(bytes(data)).hexdigest()


def sha256_file(path):
    """SHA-256 файла блоками ('' при ошибке)."""
    from core import parallel
    return parallel.sha256_file(path)


def backup_frame(exe_bytes, version, exe_sha256, ts=None):
    """Собрать ОТКРЫТЫЙ кадр копии (до шифрования): чистая функция."""
    meta = {'v': BACKUP_VERSION, 'version': str(version),
            'exe_sha256': str(exe_sha256), 'ts': int(ts or time.time())}
    meta_raw = json.dumps(meta, ensure_ascii=False,
                          sort_keys=True).encode('utf-8')
    return (BACKUP_MAGIC + bytes([BACKUP_VERSION])
            + struct.pack('<I', len(meta_raw)) + meta_raw + bytes(exe_bytes))


def backup_parse(frame):
    """Разобрать открытый кадр копии → (meta, exe_bytes) | None."""
    if not isinstance(frame, (bytes, bytearray)) or len(frame) < 4 + 1 + 4:
        return None
    frame = bytes(frame)
    if not frame.startswith(BACKUP_MAGIC):
        return None
    off = len(BACKUP_MAGIC)
    if frame[off] != BACKUP_VERSION:
        return None
    off += 1
    (mlen,) = struct.unpack('<I', frame[off:off + 4])
    off += 4
    meta_raw = frame[off:off + mlen]
    if len(meta_raw) != mlen:
        return None
    off += mlen
    try:
        meta = json.loads(meta_raw.decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(meta, dict):
        return None
    return meta, frame[off:]


def _encrypt(secret, frame):
    from core import crypter
    return crypter.encrypt(secret, frame)


def _decrypt(secret, blob):
    from core import crypter
    return crypter.decrypt(secret, blob)


def backup_paths(root):
    """Пути существующих копий в каталоге root (отсортированы)."""
    out = []
    try:
        for fn in sorted(os.listdir(root)):
            if fn.startswith(BACKUP_PREFIX) and fn.endswith(BACKUP_SUFFIX):
                out.append(os.path.join(root, fn))
    except OSError:
        pass
    return out


def write_backup(path, exe_bytes, version, exe_sha256, secret, ts=None):
    """Записать одну шифрованную копию. True при успехе."""
    if not secret:
        return False
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        frame = backup_frame(exe_bytes, version, exe_sha256, ts=ts)
        blob = _encrypt(secret, frame)
        tmp = path + '.dcnew'
        with open(tmp, 'wb') as fh:
            fh.write(blob)
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def read_backup(path, secret):
    """Прочитать копию → (meta, exe_bytes) | None (чужая/битая копия)."""
    if not secret:
        return None
    try:
        with open(path, 'rb') as fh:
            blob = fh.read()
        frame = _decrypt(secret, blob)
        return backup_parse(frame)
    except (OSError, ValueError):
        return None


def collect_backups(roots=None, secret=None):
    """Все читаемые копии: [(path, meta, exe_bytes)] — свежие первыми."""
    roots = locations() if roots is None else list(roots or [])
    sec = machine_secret() if secret is None else secret
    out = []
    if not sec:
        return out
    for root in roots:
        for p in backup_paths(root):
            parsed = read_backup(p, sec)
            if parsed:
                meta, exe_bytes = parsed
                out.append((p, meta, exe_bytes))
    out.sort(key=lambda item: -int(item[1].get('ts') or 0))
    return out


def create_backups(exe_path, roots=None, secret=None, version=''):
    """Создать/обновить копии во всех местах. Возвращает число записей.

    Идемпотентно: существующая свежая копия той же версии и того же
    хэша exe не перезаписывается (диск не молотится при каждом запуске).
    """
    roots = locations() if roots is None else list(roots or [])
    sec = machine_secret() if secret is None else secret
    if not roots or not sec:
        return 0
    try:
        with open(exe_path, 'rb') as fh:
            exe_bytes = fh.read()
    except OSError:
        return 0
    exe_sha = sha256_bytes(exe_bytes)
    if not version:
        try:
            from core.consts import VERSION
            version = VERSION
        except Exception:
            version = ''
    written = 0
    for i, root in enumerate(roots, 1):
        path = os.path.join(root, BACKUP_PREFIX + str(i) + BACKUP_SUFFIX)
        existing = read_backup(path, sec)
        if existing:
            meta, _data = existing
            if (meta.get('exe_sha256') == exe_sha
                    and str(meta.get('version') or '') == str(version)):
                continue  # копия уже свежая
        if write_backup(path, exe_bytes, version, exe_sha, sec):
            written += 1
    return written


def restore_exe(exe_path, exe_bytes):
    """Восстановить exe из байтов (танец с переименованием работающего).

    Windows запрещает писать в работающий образ, но разрешает его
    переименовать: новая копия пишется рядом, работающий exe уходит в
    <exe>.old, временный встаёт на освободившееся имя (как firstrun).

    v3.8.15 — fsync ДО переименований и ОТКАТ: если замена сорвалась
    после переименования exe в .old — exe возвращается на место
    (папка не остаётся без DeepClean.exe).
    """
    tmp = exe_path + '.dcnew'
    old = exe_path + '.old'
    renamed = False
    try:
        with open(tmp, 'wb') as fh:
            fh.write(bytes(exe_bytes))
            fh.flush()
            os.fsync(fh.fileno())
        if os.path.exists(old):
            try:
                os.remove(old)
            except OSError:
                pass
        os.rename(exe_path, old)
        renamed = True
        os.replace(tmp, exe_path)
        return True
    except OSError:
        if renamed:
            # ОТКАТ (v3.8.15): exe уже уехал в .old — вернуть на место.
            try:
                os.replace(old, exe_path)
            except OSError:
                pass
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        return False


def _update_disk_manifest(exe_path):
    """Обновить дисковую проекцию манифеста после восстановления."""
    try:
        from core import firstrun
        firstrun.update_manifest(exe_path)
    except Exception:
        pass


def attempt_restore(exe_path, why, roots=None):
    """Попытка самовосстановления при нарушении целостности.

    Два независимых секрета: копии зашифрованы ключом МАШИНЫ (расшифровка
    — collect_backups с machine_secret), а трейлер внутри копии подписан
    секретом КОНТЕЙНЕРА (сверка — здесь). Копия обязана быть здоровой:
    её exe_base без трейлера/привязки сверяется с подписанным трейлером.
    Восстанавливаются байты копии «как был». Возвращает True при успехе.
    """
    try:
        from core import manifest_memory as mm
        verify_secret = mm._effective_secret()
    except Exception:
        verify_secret = ''
    for path, meta, exe_bytes in collect_backups(roots=roots):
        # копия сама обязана быть целой: трейлер в ней подписан и сходится
        try:
            from core import manifest_memory as mm
            trailer = mm.parse_trailer(exe_bytes)
            if trailer is None or not mm.verify_signature(trailer, verify_secret):
                continue
            want_base = str(trailer.get('exe_base_sha256') or '')
            if want_base and sha256_bytes(mm.base_bytes(exe_bytes)) != want_base:
                continue
        except Exception:
            continue
        if restore_exe(exe_path, exe_bytes):
            _update_disk_manifest(exe_path)
            return True
    return False


def remove_all(roots=None):
    """Удалить ВСЕ защищённые копии и каталоги recovery. → число файлов."""
    roots = locations() if roots is None else list(roots or [])
    removed = 0
    for root in roots:
        for p in backup_paths(root):
            try:
                os.remove(p)
                removed += 1
            except OSError:
                pass
        try:
            if os.path.isdir(root) and not os.listdir(root):
                os.rmdir(root)
        except OSError:
            pass
        # подчистить родителя DeepClean, если он опустел
        parent = os.path.dirname(root)
        try:
            if os.path.isdir(parent) and not os.listdir(parent):
                os.rmdir(parent)
        except OSError:
            pass
    return removed


def _healthy(exe_path):
    """Продукт сейчас здоров? (трейлер подписан, файлы и тело exe сходятся)."""
    try:
        from core import manifest_memory as mm
        res = mm.read_embedded(exe_path)
        if not res['ok']:
            return False
        checked, problems = mm.verify_dist(exe_path)
        return not problems
    except Exception:
        return False


def startup(exe_path=None):
    """Стартовый крюк (тихий): создать/обновить копии при настоящем запуске.

    Только собранный exe (исходники — молча на месте). Порядок: exe
    недоступен → на месте; копий нет и продукт здоров → создать (первый
    запуск «вшивает себя» в разные места); копии есть и exe здоров, но
    изменился (обновление) → обновить копии; одна из копий пропала →
    восстановить её из оставшейся (копии — в разных местах).
    """
    try:
        from core import firstrun
        if not firstrun.frozen():
            return None
        if firstrun.diagnostic_run():
            return None
    except Exception:
        return None
    p = exe_path
    if not p:
        try:
            from core import firstrun
            p = firstrun.exe_path()
        except Exception:
            p = None
    if not p or not os.path.isfile(p):
        return None
    secret = machine_secret()
    if not secret:
        return None
    try:
        with open(p, 'rb') as fh:
            exe_bytes = fh.read()
    except OSError:
        return None
    exe_sha = sha256_bytes(exe_bytes)
    backups = collect_backups(secret=secret)
    if not backups:
        if _healthy(p):
            n = create_backups(p, secret=secret)
            if n:
                print('Первый запуск: созданы защищённые копии продукта ('
                      + str(n) + ' шт.) — самовосстановление включено.')
        return None
    fresh_meta = backups[0][1]
    if str(fresh_meta.get('exe_sha256') or '') == exe_sha:
        # копии актуальны; восстановить пропавшее место (избыточность)
        roots = locations()
        if len(backups) < len(roots):
            create_backups(p, roots=roots, secret=secret)
        return None
    # exe отличается от копий: обновление (продукт здоров) — освежить;
    # повреждение — восстановлением занимается manifest_memory.guard
    if _healthy(p):
        n = create_backups(p, secret=secret)
        if n:
            print('Защищённые копии продукта обновлены (' + str(n) + ' шт.).')
    return None


def cli_remove():
    """--remove-self: удалить все копии и каталоги recovery. Код возврата."""
    n = remove_all()
    print('Защищённые копии продукта: удалено ' + str(n) + ' шт.')
    print('Каталоги recovery подчищены; привязка первого запуска не трогается '
          '(она внутри exe — см. --show-binding).')
    return 0
