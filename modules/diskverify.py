"""Сверка всего диска и полный снимок данных машины (M95, v3.8.11).

«Взятие всех данных с компьютера» и «прямая сверка всего диска» — двумя
командами, всё ЛОКАЛЬНО (ни одного сетевого запроса, данные не покидают
машину). v3.8.11 — СВЕРКА НА ВСЕХ УРОВНЯХ: M95 переведён на уровень 1
(L1/L2/L3), глубина растёт с уровнем (scan_mode: L1/L2 — fast,
L3 — deep SHA-256).

1. СВЕРКА ВСЕГО ДИСКА (--disk-verify): зашифрованный снимок всего диска
   — путь, размер, mtime_ns каждого файла, а в глубоком режиме
   (--disk-deep) ещё и SHA-256 каждого файла до 256 МБ (крупнее —
   честно без хэша). Снимок лежит рядом с программой
   (deepclean_disk.dat), зашифрован AES-256-GCM (core/crypter) — без
   ключа не читается и не подделывается. Повторный запуск СВЕРЯЕТ
   текущее состояние со снимком: новые / изменённые / пропавшие файлы.
   Это ловит вымогателей (массовые изменения), подмену системных
   файлов и лишние «гости» на диске.
2. ПОЛНЫЙ СНИМОК ДАННЫХ (--sysdata): всё о машине — ОС, хост,
   процессор, память (GlobalMemoryStatusEx), диски (объём/свободно/
   доля занятого), версия продукта и состояние привязки. Печать в
   консоль; при --data-file — зашифрованный файл снимка. Ничего не
   отправляется и не выгружается в сеть.

M95 в реестре — отчётный сканер (action='report', ничего не удаляется
и не блокируется): при наличии снимка сверяет диск и сообщает
изменения; без снимка — сообщает, как инициализировать сверку.
Полный обход диска ограничен бюджетом модуля: 120 секунд и 300 000
файлов, дальше честная пометка «truncated» (модуль не может зависнуть
над целым терабайтным диском).

КОНТРАКТ ДЛЯ ТЕСТОВ (герметичность на любой ОС): verify_roots(app) и
default_path() — атрибуты модуля: тесты подменяют их временным
каталогом; manifest_build/manifest_diff — чистые функции от корней и
двух словарей; fs.iter_tree — общая защищённая инфраструктура обхода
(zip-бомбы, симлинки, глубина, дедлайн).
"""

import hashlib
import json
import os
import shutil
import sys
import time

from core import fs
from core.model import Finding

try:
    from core import crypter
except Exception:  # экзотические стенды без cryptography — есть fallback
    crypter = None

NT = os.name == 'nt'
MANIFEST_NAME = 'deepclean_disk.dat'
SNAPSHOT_FORMAT = 'dc-diskmanifest/1'
SYSDATA_FORMAT = 'dc-sysdata/1'
MODULE_BUDGET = 120.0
MAX_FILES = 300_000
HASH_LIMIT = 256 * 1024 * 1024
READ_CHUNK = 1024 * 1024
DRIVE_FIXED = 3
TOP_REPORT = 20


def sha256_file(path):
    """SHA-256 файла потоково (по 1 МБ) — память не растёт с размером.

    Ошибки чтения дают '' (файл не блокирует съёмку диска).
    """
    h = hashlib.sha256()
    try:
        with open(fs.long_path(path), 'rb') as fh:
            for chunk in iter(lambda: fh.read(READ_CHUNK), b''):
                h.update(chunk)
    except OSError:
        return ''
    return h.hexdigest()


def verify_roots(app=None):
    """Корни сверки: ВСЕ фиксированные тома машины.

    Windows — GetLogicalDriveStringsW + GetDriveTypeW (DRIVE_FIXED):
    съёмные флешки и сетевые диски в сверку не попадают. Не-Windows —
    корень файловой системы. Несуществующие корни отбрасываются молча
    (снимок строится по тому, что есть). Контракт тестов: функция —
    атрибут модуля и подменяется временным каталогом.
    """
    out = []
    if NT:
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            k32.GetLogicalDriveStringsW.restype = ctypes.c_uint
            k32.GetLogicalDriveStringsW.argtypes = [ctypes.c_uint,
                                                     ctypes.POINTER(ctypes.c_wchar)]
            k32.GetDriveTypeW.restype = ctypes.c_uint
            k32.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
            buf = ctypes.create_unicode_buffer(512)
            n = k32.GetLogicalDriveStringsW(511, buf)
            for drv in (buf.raw[:n] if n else '').split('\x00'):
                drv = (drv or '').strip()
                if drv and k32.GetDriveTypeW(drv) == DRIVE_FIXED:
                    out.append(drv)
        except Exception:
            out = []
        if not out:
            sysd = os.environ.get('SystemDrive') or 'C:'
            out = [sysd.rstrip('\\') + os.sep]
    else:
        out = [os.path.abspath(os.sep)]
    live = []
    for r in out:
        try:
            if os.path.isdir(fs.long_path(r)):
                live.append(r)
        except OSError:
            continue
    return live


def default_path():
    """Путь снимка по умолчанию: deepclean_disk.dat рядом с программой.

    Собранный exe — каталог exe (клиент получает снимок рядом с собой);
    исходники — корень проекта. Контракт тестов: подменяется.
    """
    try:
        from core import antitamper
        frozen = antitamper.frozen_mode()
    except Exception:
        frozen = bool(getattr(sys, 'frozen', False))
    if frozen:
        base = os.path.dirname(os.path.abspath(
            str(getattr(sys, 'executable', '') or '.')))
    else:
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, MANIFEST_NAME)


def snapshot_secret():
    """Секрет шифрования снимка (выводится из версии продукта).

    Снимок защищён от чтения и подделки посторонними; ключ живёт в
    самом продукте (тот же принцип, что у контейнера данных сборки).
    """
    try:
        from core import consts
        ver = getattr(consts, 'VERSION', '')
    except Exception:
        ver = ''
    return f'deepclean-diskmanifest::{ver}'


def manifest_build(roots, mode='fast', deadline=None, max_files=MAX_FILES,
                   on_progress=None, cancel=None):
    """Снять ВСЕ файлы корней — словарь-манифест сверки диска.

    files: {путь: [размер, mtime_ns, sha256|'']}; mode='fast' — без
    хэшей (размер+mtime), 'deep' — SHA-256 файлов до HASH_LIMIT. Обход
    идёт fs.iter_tree (симлинки не преследуются, zip-бомбы
    останавливаются, дедлайн обязателен к исполнению). Ограничения
    фиксируются честно: 'truncated': True, если лимит файлов/бюджет
    исчерпан раньше конца диска. on_progress(n) вызывается каждые 512
    файлов; cancel() → True — мягкая остановка.
    """
    if deadline is None:
        deadline = time.monotonic() + MODULE_BUDGET
    files = {}
    truncated = False
    stopped = False
    for root in roots:
        if stopped:
            break
        try:
            if not os.path.isdir(fs.long_path(str(root))):
                continue
        except OSError:
            continue
        for kind, p, _sz in fs.iter_tree(str(root), max_depth=64,
                                         deadline=deadline):
            if cancel is not None:
                try:
                    stopped = bool(cancel())
                except Exception:
                    stopped = False
                if stopped:
                    truncated = True
                    break
            if time.monotonic() > deadline:
                truncated = True
                break
            if kind != 'file':
                continue
            if len(files) >= max_files:
                truncated = True
                break
            try:
                st = os.stat(fs.long_path(p))
            except OSError:
                continue
            sha = ''
            if mode == 'deep' and 0 < st.st_size <= HASH_LIMIT:
                sha = sha256_file(p)
            files[p] = [st.st_size, st.st_mtime_ns, sha]
            if on_progress is not None and len(files) % 512 == 0:
                try:
                    on_progress(len(files))
                except Exception:
                    pass
    if time.monotonic() > deadline:
        truncated = True  # дедлайн истёк (даже если yields не было) — честно
    return {'format': SNAPSHOT_FORMAT, 'version': 1, 'mode': mode,
            'created': int(time.time()), 'roots': [str(r) for r in roots],
            'count': len(files), 'truncated': truncated, 'files': files}


def manifest_diff(old, new):
    """Сверка двух снимков — чистая функция, словарь изменений.

    {'new': [пути], 'changed': [пути], 'missing': [пути],
     'unchanged': int}. Изменение = другой размер, другое mtime_ns или
    другой SHA-256 (когда хэш есть в обоих снимках). Списки
    отсортированы — детерминизм для отчётов и тестов.
    """
    old_files = (old or {}).get('files') or {}
    new_files = (new or {}).get('files') or {}
    added, changed, missing = [], [], []
    same = 0
    for p, ent in new_files.items():
        o = old_files.get(p)
        if o is None:
            added.append(p)
        elif ent[0] != o[0] or ent[1] != o[1] or (ent[2] and o[2] and ent[2] != o[2]):
            changed.append(p)
        else:
            same += 1
    for p in old_files:
        if p not in new_files:
            missing.append(p)
    return {'new': sorted(added), 'changed': sorted(changed),
            'missing': sorted(missing), 'unchanged': same}


def diff_total(diff):
    """Сколько всего изменений в сверке (для заголовков отчётов)."""
    if not diff:
        return 0
    return len(diff.get('new') or []) + len(diff.get('changed') or []) \
        + len(diff.get('missing') or [])


def manifest_save(path, secret, manifest):
    """Сохранить снимок ЗАШИФРОВАННЫМ (AES-256-GCM). Возвращает путь.

    Открытый текст (JSON со списком файлов) на диск не попадает никогда;
    при недоступном crypter — честная ошибка (снимок без шифрования
    не пишем принципиально).
    """
    if crypter is None:
        raise RuntimeError('шифрование недоступно — снимок не сохраняется')
    blob = json.dumps(manifest, ensure_ascii=False,
                      separators=(',', ':')).encode('utf-8')
    return crypter.encrypt_file(path, secret, blob)


def manifest_load(path, secret):
    """Прочитать и расшифровать снимок (только RAM).

    Отсутствие файла — OSError; подмена/чужой ключ/битые данные —
    ValueError (таг подлинности AES-GCM). Формат проверяется честно.
    """
    if crypter is None:
        raise RuntimeError('шифрование недоступно — снимок не читается')
    data = json.loads(crypter.decrypt_file(path, secret).decode('utf-8'))
    if not isinstance(data, dict) or data.get('format') != SNAPSHOT_FORMAT:
        raise ValueError('это не снимок диска DeepClean')
    return data


def memory_info():
    """Память машины: total/avail (байты) и загрузка в %.

    Windows — GlobalMemoryStatusEx (честный прототип, 1 аргумент);
    Linux — /proc/meminfo; прочие платформы — {} (не выдумываем).
    """
    if NT:
        try:
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [('dwLength', ctypes.c_ulong),
                            ('dwMemoryLoad', ctypes.c_ulong),
                            ('ullTotalPhys', ctypes.c_ulonglong),
                            ('ullAvailPhys', ctypes.c_ulonglong),
                            ('ullTotalPageFile', ctypes.c_ulonglong),
                            ('ullAvailPageFile', ctypes.c_ulonglong),
                            ('ullTotalVirtual', ctypes.c_ulonglong),
                            ('ullAvailVirtual', ctypes.c_ulonglong),
                            ('ullAvailExtendedVirtual', ctypes.c_ulonglong)]

            k32 = ctypes.windll.kernel32
            k32.GlobalMemoryStatusEx.restype = ctypes.c_int
            k32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(MEMORYSTATUSEX)]
            st = MEMORYSTATUSEX()
            st.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if k32.GlobalMemoryStatusEx(ctypes.byref(st)):
                return {'total': int(st.ullTotalPhys),
                        'avail': int(st.ullAvailPhys),
                        'load_pct': int(st.dwMemoryLoad)}
        except Exception:
            pass
        return {}
    try:
        vals = {}
        with open('/proc/meminfo', encoding='ascii', errors='replace') as fh:
            for line in fh:
                parts = line.split(':', 1)
                if len(parts) == 2 and parts[0] in ('MemTotal', 'MemAvailable'):
                    vals[parts[0]] = int(parts[1].strip().split()[0]) * 1024
        if vals.get('MemTotal'):
            total = int(vals.get('MemTotal', 0))
            avail = int(vals.get('MemAvailable', 0))
            load = round(100.0 * (total - avail) / total, 1) if total else 0.0
            return {'total': total, 'avail': avail, 'load_pct': load}
    except (OSError, ValueError):
        pass
    return {}


def disk_usage_rows(roots):
    """Диски по корням: объём/свободно/доля занятого — [{root,total,free,used_pct}] (ЛОКАЛЬНО)."""
    rows = []
    for r in roots or []:
        try:
            u = shutil.disk_usage(fs.long_path(r))
        except (OSError, ValueError):
            continue
        used_pct = round(100.0 * u.used / u.total, 1) if u.total else 0.0
        rows.append({'root': r, 'total': u.total, 'free': u.free,
                     'used_pct': used_pct})
    return rows


def _user_name():
    """Имя пользователя (переменные окружения, fallback getpass)."""
    for var in ('USERNAME', 'USER'):
        if os.environ.get(var):
            return os.environ[var]
    try:
        import getpass
        return getpass.getuser()
    except Exception:
        return ''


def sysdata_snapshot(roots=None):
    """ПОЛНЫЙ СНИМОК ДАННЫХ МАШИНЫ — dict (строго локально, без сети).

    Разделы: os (платформа/выпуск/архитектура), host (имя/пользователь),
    cpu, memory (GlobalMemoryStatusEx или /proc/meminfo), disks
    (объём/свободно/доля занятого по корням), product (версия и
    состояние привязки, если модули доступны). Каждая секция
    best-effort: недоступное отсутствует, а не врёт.
    """
    import platform
    out = {'format': SYSDATA_FORMAT, 'created': int(time.time()),
           'os': {'system': platform.system(), 'release': platform.release(),
                  'version': platform.version(), 'machine': platform.machine()},
           'host': {'name': platform.node() or '', 'user': _user_name()},
           'cpu': {'count': os.cpu_count() or 1},
           'memory': memory_info(),
           'disks': disk_usage_rows(roots if roots is not None else verify_roots()),
           'product': {'name': 'DeepClean'}}
    try:
        from core import consts
        out['product']['version'] = getattr(consts, 'VERSION', '')
    except Exception:
        pass
    try:
        from core import firstrun
        info = firstrun.binding_info()
        out['product']['binding'] = {k: info.get(k) for k in ('present', 'mode')}
    except Exception:
        pass
    return out


def scan_mode(app=None):
    """Режим сверки по уровню автопилота (v3.8.11): L1/L2 — fast, L3 — deep.

    Сверка работает на ВСЕХ уровнях (M95 — уровень 1); глубина растёт
    с уровнем: L1/L2 сверяют по размеру/mtime (fast), L3 добавляет
    SHA-256 (deep) — «расширенные зависимости» глубокого уровня.
    """
    try:
        level = int(getattr(app, 'level', 0) or 0)
    except (TypeError, ValueError):
        level = 0
    return 'deep' if level >= 3 else 'fast'


def scan_disk_verify(app):
    """M95: сверка всего диска — list[Finding] (отчёт only, ничего не удаляется).

    Нет снимка — отчётная находка «инициализируйте --disk-verify»; есть
    снимок — свежая съёмка (режим по уровню автопилота: scan_mode —
    L1/L2 fast, L3 deep) сверяется с ним: отдельные находки на новые/
    изменённые/пропавшие файлы и итоговая сводка. Изменения НЕ
    отменяются и НЕ удаляются — вердикт за пользователем
    (action='report').
    """
    out = []
    roots = verify_roots(app)
    path = default_path()
    prev = None
    if os.path.isfile(path):
        try:
            prev = manifest_load(path, snapshot_secret())
        except (OSError, ValueError, RuntimeError):
            prev = None
    if prev is None:
        out.append(Finding(module='M95', kind='info', target=path,
                           name='нет снимка', risk='low', action='report',
                           detail='сверка всего диска не инициализирована: '
                                  'запустите DeepClean --disk-verify — создаст '
                                  'зашифрованный снимок всего диска; повторный '
                                  'запуск покажет изменения (новые/изменённые/'
                                  'пропавшие файлы)'))
        return out
    cur = manifest_build(roots, mode=scan_mode(app))
    d = manifest_diff(prev, cur)
    if not diff_total(d):
        out.append(Finding(module='M95', kind='info', target='clean',
                           name='диск совпадает', risk='low', action='report',
                           detail=f'сверка всего диска: {d["unchanged"]} файлов, '
                                  f'изменений нет (снимок: {path})'))
        return out
    for cat, label, risk in (('new', 'новые', 'medium'),
                             ('changed', 'изменённые', 'high'),
                             ('missing', 'пропавшие', 'high')):
        items = d.get(cat) or []
        if not items:
            continue
        head = '; '.join(items[:10])
        out.append(Finding(module='M95', kind='file', target=cat, name=label,
                           count=len(items), risk=risk, action='report',
                           detail=f'{label} файлы: {len(items)} (первые: {head})'))
    out.append(Finding(module='M95', kind='info', target='summary',
                       name='сверка диска', risk='medium', action='report',
                       detail=f'сверка всего диска: новых {len(d["new"])}, '
                              f'изменённых {len(d["changed"])}, пропавших '
                              f'{len(d["missing"])}, без изменений '
                              f'{d["unchanged"]} (снимок: {path})'))
    return out


def _ts(sec):
    """Человекочитаемая метка времени снимка (для заголовков CLI)."""
    try:
        return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(int(sec or 0)))
    except (ValueError, OverflowError, OSError):
        return '?'


def _human(n):
    """Человекочитаемый размер (B/KB/MB/GB/TB)."""
    try:
        n = float(n)
    except (TypeError, ValueError):
        return '0 B'
    for u in ('B', 'KB', 'MB', 'GB', 'TB'):
        if n < 1024 or u == 'TB':
            return f'{n:.1f} {u}'
        n /= 1024.0
    return f'{n:.1f} TB'


def cmd_sysdata(data_file=None):
    """CLI --sysdata: полный снимок данных машины (печать, локально)."""
    data = sysdata_snapshot()
    print('ПОЛНЫЙ СНИМОК ДАННЫХ МАШИНЫ (строго локально, без сети)')
    print('Дата: ' + _ts(data['created']))
    osinfo = data.get('os') or {}
    host = data.get('host') or {}
    print(f"ОС: {osinfo.get('system', '?')} {osinfo.get('release', '')} "
          f"({osinfo.get('version', '')}, {osinfo.get('machine', '?')})")
    print(f"Хост: {host.get('name') or '?'} · пользователь: {host.get('user') or '?'}")
    print(f"Процессоры: {(data.get('cpu') or {}).get('count', '?')}")
    mem = data.get('memory') or {}
    if mem:
        print(f"Память: {_human(mem.get('total', 0))} всего, "
              f"свободно {_human(mem.get('avail', 0))} "
              f"({mem.get('load_pct', '?')}% занято)")
    for row in data.get('disks') or []:
        print(f"Диск {row['root']}: {_human(row['total'])} всего, "
              f"свободно {_human(row['free'])} ({row['used_pct']}% занято)")
    prod = data.get('product') or {}
    print(f"Продукт: {prod.get('name', 'DeepClean')} {prod.get('version', '')}"
          + (f" · привязка: {prod['binding'].get('mode')}" if prod.get('binding') else ''))
    if data_file:
        try:
            blob = json.dumps(data, ensure_ascii=False, indent=2).encode('utf-8')
            crypter.encrypt_file(data_file, snapshot_secret(), blob)
            print(f'Зашифрованный снимок данных сохранён: {data_file}')
        except (OSError, ValueError, RuntimeError) as e:
            print(f'ОШИБКА сохранения снимка данных: {e}')
            return 1
    else:
        print('Данные не покидают этот компьютер: снимок только печатается'
              + ' (зашифрованный файл — --data-file ПУТЬ).')
    return 0


def cmd_disk_verify(args):
    """CLI --disk-verify: съёмка всего диска и сверка с прежним снимком."""
    deep = bool(getattr(args, 'disk_deep', False))
    path = getattr(args, 'data_file', None) or default_path()
    roots = verify_roots(None)
    if not roots:
        print('Корни сверки не найдены — проверять нечего.')
        return 1
    mode = 'deep' if deep else 'fast'
    prev = None
    if os.path.isfile(path):
        try:
            prev = manifest_load(path, snapshot_secret())
            print(f'Прежний снимок: {prev.get("count")} файлов, режим '
                  f'{prev.get("mode")}, {_ts(prev.get("created"))}')
        except (OSError, ValueError, RuntimeError) as e:
            print(f'ПРЕДУПРЕЖДЕНИЕ: прежний снимок не читается ({e}) — '
                  'будет создан новый.')
    print(f'Съёмка диска: {", ".join(roots)} (режим {mode})…')

    def on_progress(n):
        if n % 51200 == 0:
            print(f'  пройдено {n} файлов…')

    cur = manifest_build(roots, mode=mode, on_progress=on_progress)
    if cur.get('truncated'):
        print(f'ВНИМАНИЕ: лимит съёмки достигнут ({cur["count"]} файлов / '
              f'бюджет {int(MODULE_BUDGET)} с) — диск больше лимита, сверка '
              'покрывает пройденную часть.')
    if prev is not None:
        d = manifest_diff(prev, cur)
        print('══ СВЕРКА ВСЕГО ДИСКА ══')
        print(f"Новых: {len(d['new'])} · изменённых: {len(d['changed'])} · "
              f"пропавших: {len(d['missing'])} · без изменений: {d['unchanged']}")
        for cat, label in (('new', 'НОВЫЕ'), ('changed', 'ИЗМЕНЁННЫЕ'),
                           ('missing', 'ПРОПАВШИЕ')):
            items = d.get(cat) or []
            if not items:
                continue
            print(f'{label} (первые {min(len(items), TOP_REPORT)} из {len(items)}):')
            for p in items[:TOP_REPORT]:
                print('  · ' + p)
        if not diff_total(d):
            print('Диск совпадает со снимком — изменений нет.')
    else:
        print(f'Первый снимок создан ({cur["count"]} файлов) — следующий '
              'запуск --disk-verify покажет изменения.')
    try:
        manifest_save(path, snapshot_secret(), cur)
        print(f'Снимок сохранён (AES-256-GCM): {path} · {cur["count"]} файлов')
    except (OSError, ValueError, RuntimeError) as e:
        print(f'ОШИБКА сохранения снимка: {e}')
        return 1
    return 0


def cli(args):
    """Маршрут CLI (из main() DeepClean): --disk-verify / --sysdata."""
    if getattr(args, 'sysdata', False):
        return cmd_sysdata(getattr(args, 'data_file', None))
    return cmd_disk_verify(args)
