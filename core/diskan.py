import ctypes
import os
import shutil
import time
from concurrent.futures import ThreadPoolExecutor

from core import expander, fs, pathindex, winapi
from core.consts import (APP_CACHE_DIR_NAMES, APP_DUMP_DIR_NAMES, APP_INSTALLER_DIR_NAMES, APP_LOG_DIR_NAMES,
                         APP_TEMP_DIR_NAMES)
from core.model import human_size
from core.scanutil import is_protected_dir

NT = winapi.NT

# Категории «чистого потенциала» папки: имя категории -> набор имён каталогов.
JUNK_CATEGORIES = (
    ('cache', APP_CACHE_DIR_NAMES),
    ('temp', APP_TEMP_DIR_NAMES),
    ('logs', APP_LOG_DIR_NAMES),
    ('dumps', APP_DUMP_DIR_NAMES),
    ('installers', APP_INSTALLER_DIR_NAMES),
)
# Пороги умного отчёта по папкам (байты/доли занятого места диска).
JUNK_HEAVY_BYTES = 500 * 2 ** 20        # чистый потенциал >= 500 МБ — «папка-мусорка»
STALE_BYTES = 2 ** 30                   # >= 1 ГБ и старше года — «залежавшаяся»
STALE_SEC = 365 * 86400
ANOMALY_SHARE = 0.25                    # >= 25% занятого места диска — аномально крупная
VS_MEDIAN_X = 5.0                       # в 5 раз больше медианы соседей — выброс
MAX_FOLDERS_PER_LEVEL = 4000            # защита от гигантских деревьев
TOP_FOLDERS_DEADLINE_SEC = 240          # общий бюджет умного обхода (4 минуты)
PER_DIR_DEADLINE_SEC = 60               # макс. время на один каталог
DUP_EACH_BYTES = 256 * 2 ** 20          # каждый из дубликатов >= 256 МБ
DUP_TOTAL_BYTES = 2 ** 30               # суммарно >= 1 ГБ
DUP_CONTENT_OVERLAP = 0.5               # v3.8.13: общие имена >= 50% — настоящий дубликат
# Общие имена, которые не считаем дубликатами установки (Temp/Cache везде).
GENERIC_DUP_NAMES = {
    'temp', 'tmp', 'cache', 'caches', 'logs', 'log', 'windows', 'users', 'program files',
    'program files (x86)', 'programdata', 'appdata', 'local', 'roaming', 'localappdata',
    'downloads', 'desktop', 'documents', 'games', 'installer', 'installers', 'bin', 'data',
    'assets', 'update', 'updates', 'backup', 'backups', 'old', 'saves', 'mods', 'redist'
}


def _cat_of_dir(name):
    """Определить категорию мусора по имени каталога (без учёта регистра).

    Возвращает 'cache'/'temp'/'logs'/'dumps'/'installers' или None, если имя
    не входит ни в один набор JUNK_CATEGORIES. Вызывается один раз на каталог,
    а не на файл — классификация почти бесплатна.
    """
    low = str(name).lower()
    for cat, names in JUNK_CATEGORIES:
        if low in names:
            return cat
    return None


def _empty_junk():
    """Создать нулевой словарь по категориям чистого потенциала.

    Возвращает {'cache': 0, 'temp': 0, 'logs': 0, 'dumps': 0, 'installers': 0}.
    """
    return {cat: 0 for cat, _n in JUNK_CATEGORIES}


def _direct_stats(path, deadline=None):
    """Собрать статистику только по НЕПОСРЕДСТВЕННЫМ файлам каталога.

    Один scandir: размер/число файлов, свежейший mtime и разложение по
    категориям мусора (по имени самого каталога). Репарсы и ссылки
    пропускаются. Возвращает dict с полями size/files/newest/junk.
    """
    st = {'size': 0, 'files': 0, 'newest': 0.0, 'junk': _empty_junk()}
    cat = _cat_of_dir(os.path.basename(str(path).rstrip('\\/')))
    try:
        it = os.scandir(fs.long_path(path))
    except OSError:
        return st
    with it:
        for e in it:
            if deadline and time.monotonic() > deadline:
                break
            try:
                if fs.is_reparse(e) or os.path.islink(e.path):
                    continue
                if not e.is_file(follow_symlinks=False):
                    continue
                si = e.stat(follow_symlinks=False)
            except OSError:
                continue
            st['size'] += si.st_size
            st['files'] += 1
            if si.st_mtime > st['newest']:
                st['newest'] = si.st_mtime
            if cat:
                st['junk'][cat] += si.st_size
    return st


def _walk_stats(path, deadline=None):
    """Полная статистика поддерева: размер, файлы, свежесть, мусор.

    Обходит всё дерево каталога (iter_tree с защитами от бомб/циклов),
    классифицирует файлы по имени их родительского каталога и возвращает
    dict size/files/dirs/newest/junk/truncated. Это «глубокий» замер для
    нижнего уровня карты папок; один проход — без повторных stat.
    """
    st = {'size': 0, 'files': 0, 'dirs': 0, 'newest': 0.0, 'junk': _empty_junk(),
          'truncated': False}
    for kind, p, sz in fs.iter_tree(path, deadline=deadline):
        if kind == 'file':
            st['size'] += sz
            st['files'] += 1
            mt = fs.file_mtime(p)
            if mt > st['newest']:
                st['newest'] = mt
            parent = os.path.basename(os.path.dirname(str(p)))
            cat = _cat_of_dir(parent)
            if cat:
                st['junk'][cat] += sz
        elif kind == 'dir':
            st['dirs'] += 1
        elif kind in ('bomb', 'deep'):
            st['truncated'] = True
    return st


def _subdirs(path, deadline=None):
    """Список путей непосредственных подкаталогов (без репарсов и ссылок).

    Чистые метаданные: scandir без рекурсии. Ошибки доступа дают пустой
    список — каталог просто не раскрывается глубже.
    """
    out = []
    try:
        it = os.scandir(fs.long_path(path))
    except OSError:
        return out
    with it:
        for e in it:
            if deadline and time.monotonic() > deadline:
                break
            try:
                if not e.is_dir(follow_symlinks=False):
                    continue
                if fs.is_reparse(e) or os.path.islink(e.path):
                    continue
            except OSError:
                continue
            out.append(os.path.join(path, e.name))
    return out


def _default_workers(app=None):
    """Подобрать число потоков замера папок.

    Приоритет: автопилот (app.scan_workers, подобран мозгом под носители) →
    удвоенное число ядер (метаданные дёшевы) с потолком 16. Мягкий минимум 4,
    чтобы даже слабые машины получали параллелизм.
    """
    tuned = getattr(app, 'scan_workers', None) if app is not None else None
    if tuned:
        return int(tuned)
    cpus = os.cpu_count() or 4
    return max(4, min(16, cpus * 2))


def map_folders(root, max_depth=2, deadline_sec=TOP_FOLDERS_DEADLINE_SEC, workers=None, app=None):
    """Карта папок: параллельный BFS со статистикой каждой папки.

    Каталоги до глубины max_depth-1 измеряются «плоско» (только собственные
    файлы, один scandir на каталог), нижний уровень — полным обходом поддерева
    в пуле потоков; затем размеры агрегируются снизу вверх. Каждый каталог
    читается ровно один раз — это быстрее последовательного анализа v3.4.
    Возвращает {'root', 'total', 'files', 'dirs', 'truncated', 'elapsed',
    'workers', 'items': [path, name, depth, size, files, dirs, newest,
    junk, truncated, protected]} отсортированный по размеру.
    """
    t0 = time.time()
    root = str(root)
    workers = max(1, int(workers or _default_workers(app)))
    deadline = time.monotonic() + max(10, int(deadline_sec))
    out = {'root': root, 'total': 0, 'files': 0, 'dirs': 0, 'truncated': False,
           'elapsed': 0.0, 'workers': workers, 'max_depth': max_depth, 'items': []}
    if not os.path.isdir(fs.long_path(root)):
        return out
    info = {}          # path -> {'depth', 'children': [...], 'rec': агрегат}
    truncated = False
    # Уровень 0: сам корень (плоский замер); дальше — BFS по уровням.
    info[root] = {'depth': 0, 'children': [], 'direct': _direct_stats(root, deadline),
                  'deep': None, 'truncated': False}
    frontier = [root]
    ex = ThreadPoolExecutor(max_workers=workers)
    try:
        depth = 0
        while frontier and depth < max_depth:
            if time.monotonic() > deadline:
                truncated = True
                break
            # Раскрыть детей каждого каталога фронта (метаданные, в потоках).
            child_futs = {}
            for d in frontier:
                if len(child_futs) >= MAX_FOLDERS_PER_LEVEL:
                    truncated = True
                    break
                child_futs[ex.submit(_subdirs, d, deadline)] = d
            next_dirs = []
            for fut, parent in child_futs.items():
                try:
                    kids = fut.result()
                except Exception:
                    kids = []
                if time.monotonic() > deadline:
                    truncated = True
                    kids = kids[:0]
                for k in kids:
                    if k not in info:
                        info[k] = None  # placeholder, заполним ниже
                        next_dirs.append(k)
                info.setdefault(parent, {'depth': depth})['children'] = [
                    k for k in kids]
            if not next_dirs:
                break
            # Замерить новые каталоги уровня: плоско, кроме последнего уровня.
            is_last = depth + 1 >= max_depth
            stat_futs = {}
            for d in next_dirs:
                if is_last:
                    stat_futs[ex.submit(_walk_stats, d, min(deadline, time.monotonic() + PER_DIR_DEADLINE_SEC))] = d
                else:
                    stat_futs[ex.submit(_direct_stats, d, deadline)] = d
            for fut, d in stat_futs.items():
                try:
                    st = fut.result()
                except Exception:
                    st = {'size': 0, 'files': 0, 'newest': 0.0, 'junk': _empty_junk(),
                          'truncated': True}
                info[d] = {'depth': depth + 1, 'children': [], 'direct': st,
                           'deep': st if is_last else None,
                           'truncated': bool(st.get('truncated'))}
            frontier = next_dirs
            depth += 1
    finally:
        ex.shutdown(wait=True)
    # Агрегация снизу вверх (порядок: самые глубокие первыми): rec узла =
    # собственные файлы (direct; на последнем уровне direct уже содержит всё
    # поддерево) + полные агрегаты детей. Каждый байт учтён ровно один раз.
    order = sorted((p for p in info if info[p]), key=lambda p: -info[p]['depth'])
    for p in order:
        rec_ = info[p]
        agg = {'size': rec_['direct'].get('size', 0), 'files': rec_['direct'].get('files', 0),
               'dirs': rec_['direct'].get('dirs', 0) + len(rec_.get('children', [])),
               'newest': rec_['direct'].get('newest', 0.0),
               'junk': dict(rec_['direct'].get('junk') or _empty_junk()),
               'truncated': bool(rec_.get('truncated'))}
        for c in rec_.get('children', []):
            crec = info.get(c)
            if crec is None or 'rec' not in crec:
                continue  # ребёнок не был измерен (обрыв по времени)
            agg['size'] += crec['rec'].get('size', 0)
            agg['files'] += crec['rec'].get('files', 0)
            agg['dirs'] += crec['rec'].get('dirs', 0)
            if crec['rec'].get('newest', 0.0) > agg['newest']:
                agg['newest'] = crec['rec']['newest']
            for cat, v in (crec['rec'].get('junk') or {}).items():
                agg['junk'][cat] = agg['junk'].get(cat, 0) + v
            agg['truncated'] = agg['truncated'] or bool(crec['rec'].get('truncated'))
        rec_['rec'] = agg
    items = []
    for p, rec_ in info.items():
        if p == root or not rec_ or 'rec' not in rec_:
            continue
        agg = rec_['rec']
        items.append({'path': p, 'name': os.path.basename(p.rstrip('\\')),
                      'depth': rec_['depth'], 'size': agg['size'], 'files': agg['files'],
                      'dirs': agg['dirs'], 'newest': agg['newest'], 'junk': agg['junk'],
                      'truncated': agg['truncated'], 'protected': is_protected_dir(p)})
    items.sort(key=lambda x: (-x['size'], x['depth'], x['path']))
    out['items'] = items
    total = info[root]['rec']
    out['total'] = total['size']
    out['files'] = total['files']
    out['dirs'] = total['dirs']
    out['truncated'] = truncated or total['truncated']
    out['elapsed'] = time.time() - t0
    return out


def top_folders(root, top_n=30, max_depth=2, deadline_sec=TOP_FOLDERS_DEADLINE_SEC, workers=None,
                app=None, disk_used=None):
    """Топ папок по размеру на диске/в каталоге (только папки, без файлов).

    Обёртка над map_folders: добавляет долю каждой папки от занятого места
    диска (disk_used, если передан) и усекает до top_n. Возвращает словарь
    карты папок с полем 'items' (топ-N) и 'top_n'.
    """
    res = map_folders(root, max_depth=max_depth, deadline_sec=deadline_sec, workers=workers, app=app)
    used = disk_used if disk_used else None
    for it_ in res['items']:
        it_['pct_used'] = (it_['size'] * 100.0 / used) if used else 0.0
    res['items'] = res['items'][:top_n]
    res['top_n'] = top_n
    return res


def folder_junk_profile(path, deadline_sec=45):
    """Разложить содержимое папки на категории чистого потенциала.

    Полный обход поддерева (один проход): размер по категориям
    cache/temp/logs/dumps/installers, общий размер, файлы, свежесть.
    Возвращает dict {'size','files','dirs','newest','junk','truncated'}.
    """
    return _walk_stats(path, time.monotonic() + max(5, int(deadline_sec)))


def _smart_duplicate_group(group, name_probe=None):
    """Умный вердикт по одноимённым папкам: настоящий ли это дубликат (v3.8.13).

    Порядок решения (класс корня из pathindex.path_class):
      1. профиль пользователя или системный корень в группе — нормальная
         раскладка Windows, НЕ дубликат (C:\\Users\\User и C:\\ProgramData\\User);
      2. только установки и данные — вендорская раскладка, НЕ дубликат
         (Program Files + ProgramData: NVIDIA Corporation, Microsoft);
      3. все пути — корни установок (Program Files / x86) — разрядность
         и обновления, НЕ дубликат (Common Files);
      4. пользовательские/прочие места — дубликат ТОЛЬКО при совпадении
         содержимого: общие имена верхнего уровня >= DUP_CONTENT_OVERLAP
         (подмена name_probe делает проверку герметичной для тестов).
    """
    classes = [pathindex.path_class(g.get('path', '')) for g in group]
    if any(c in ('profile', 'system') for c in classes):
        return False
    if set(classes) <= {'install', 'data'}:
        return False
    if all(c == 'install' for c in classes):
        return False
    if len(group) < 2:
        return False
    probe = name_probe or _top_names
    base = probe(group[0].get('path', ''))
    for g in group[1:]:
        if pathindex.overlap_ratio(base, probe(g.get('path', ''))) < DUP_CONTENT_OVERLAP:
            return False
    return True


def find_disk_problems(items, disk_used=None, now=None, name_probe=None):
    """Выявить конкретные проблемы по карте папок (умный анализ, v3.8.13).

    Смотрит каждую папку из items по нескольким правилам: аномальная доля
    диска, огромный чистый потенциал, «залежавшаяся» папка, дубликат
    установки (умное сравнение: класс корня + совпадение содержимого),
    кэш установщика Windows, Корзина. name_probe подменяет чтение
    содержимого папок (герметичность тестов). Возвращает список dict
    {'kind','path','size','text'} по убыванию размера; тексты краткие.
    """
    now = now if now is not None else time.time()
    out = []
    seen_names = {}
    for it_ in items or []:
        size = it_.get('size', 0)
        path = it_.get('path', '')
        if not path:
            continue
        low = str(path).lower()
        if disk_used:
            share = size * 100.0 / disk_used
            if share >= ANOMALY_SHARE * 100.0:
                out.append({'kind': 'anomaly', 'path': path, 'size': size,
                            'text': (f'{path} — {human_size(size)}, {share:.0f}% занятого места диска — '
                                     'аномально крупная папка')})
        junk_sum = sum((it_.get('junk') or {}).values())
        if junk_sum >= JUNK_HEAVY_BYTES:
            out.append({'kind': 'junk_heavy', 'path': path, 'size': junk_sum,
                        'text': (f'{path} — чистый потенциал {human_size(junk_sum)} — '
                                 'безопасная очистка модулями уровней')})
        newest = it_.get('newest', 0.0)
        if size >= STALE_BYTES and newest and (now - newest) >= STALE_SEC:
            days = int((now - newest) / 86400)
            out.append({'kind': 'stale', 'path': path, 'size': size,
                        'text': (f'{path} — {human_size(size)} без изменений {days} дней — '
                                 'залежавшаяся папка')})
        if low.endswith('\\$recycle.bin'):
            out.append({'kind': 'recycle', 'path': path, 'size': size,
                        'text': f'Корзина занимает {human_size(size)} — очистка модулем M03'})
        if low.endswith('\\windows\\installer') or low.endswith('\\installer'):
            out.append({'kind': 'installer_cache', 'path': path, 'size': size,
                        'text': (f'{path} — {human_size(size)} кэш установщика Windows — '
                                 'осиротевшие пакеты ищет M08/M09')})
        seen_names.setdefault(str(it_.get('name', '')).lower(), []).append(it_)
    for name, group in seen_names.items():
        if len(group) < 2 or name in GENERIC_DUP_NAMES:
            continue
        if any(g.get('size', 0) < DUP_EACH_BYTES for g in group):
            continue
        total_size = sum(g.get('size', 0) for g in group)
        if total_size < DUP_TOTAL_BYTES:
            continue
        # v3.8.13 — умные дубликаты: одноимённые папки в разных корнях
        # Windows (User, NVIDIA Corporation, Microsoft, Common Files в
        # Program Files / Program Files (x86) / ProgramData / профиле) —
        # НОРМАЛЬНАЯ раскладка системы, а не дубликат установки.
        # Настоящий дубликат — совпадающее содержимое верхнего уровня
        # в пользовательских местах (pathindex.path_class + overlap_ratio).
        if not _smart_duplicate_group(group, name_probe):
            continue
        paths = ' | '.join(g['path'] for g in group[:4])
        out.append({'kind': 'dup_name', 'path': paths, 'size': total_size,
                    'text': f'дубликат установки: «{group[0].get("name")}» — {human_size(total_size)}: {paths}'})
    # Выброс среди соседей верхнего уровня: топ-папка против медианы корня.
    top_level = [i for i in items or [] if i.get('depth') == 1]
    if len(top_level) >= 4:
        sizes = sorted(i.get('size', 0) for i in top_level)
        median = sizes[len(sizes) // 2]
        biggest = max(top_level, key=lambda x: x.get('size', 0))
        if median > 0 and biggest.get('size', 0) >= median * VS_MEDIAN_X and biggest.get('size', 0) >= 2 ** 30:
            out.append({'kind': 'vs_median', 'path': biggest['path'], 'size': biggest['size'],
                        'text': (f'{biggest["path"]} — {human_size(biggest["size"])} — в '
                                 f'{biggest["size"] / median:.0f}x больше типичной папки этого уровня')})
    out.sort(key=lambda x: -x.get('size', 0))
    return out


def compare_folders(a, b, deadline_sec=90, workers=None):
    """Умное сравнение двух папок: статистика, разница, уникальные записи.

    Обе папки измеряются параллельно (_walk_stats), затем собирается
    различие верхнего уровня: записи, которые есть только в A / только в B.
    Возвращает dict {'a','b','diff','only_a','only_b','common','same_names'}
    или None, если ни одной папки не существует.
    """
    if pathindex.same_path(a, b):
        return None  # сравнение папки с самой собой информации не даёт
    if not os.path.isdir(fs.long_path(str(a))) and not os.path.isdir(fs.long_path(str(b))):
        return None
    workers = max(2, int(workers or 4))
    deadline = time.monotonic() + max(10, int(deadline_sec))
    ex = ThreadPoolExecutor(max_workers=workers)
    try:
        fa = ex.submit(_walk_stats, str(a), deadline)
        fb = ex.submit(_walk_stats, str(b), deadline)
        na = ex.submit(_top_names, str(a))
        nb = ex.submit(_top_names, str(b))
        try:
            sa, sb, names_a, names_b = fa.result(), fb.result(), na.result(), nb.result()
        except Exception:
            return None
    finally:
        ex.shutdown(wait=True)
    set_a, set_b = set(names_a), set(names_b)
    return {'a': {'path': str(a), 'size': sa['size'], 'files': sa['files'],
                  'dirs': sa.get('dirs', 0), 'newest': sa.get('newest', 0.0), 'junk': sa['junk']},
            'b': {'path': str(b), 'size': sb['size'], 'files': sb['files'],
                  'dirs': sb.get('dirs', 0), 'newest': sb.get('newest', 0.0), 'junk': sb['junk']},
            'diff': sa['size'] - sb['size'],
            'only_a': sorted(set_a - set_b)[:30], 'only_b': sorted(set_b - set_a)[:30],
            'common': sorted(set_a & set_b)[:30], 'same_names': len(set_a & set_b)}


def _top_names(path, limit=200):
    """Имена непосредственных записей каталога (до limit, метаданные).

    Используется сравнением папок для поиска уникальных/общих записей
    верхнего уровня. Ошибки доступа дают пустой список.
    """
    out = []
    try:
        it = os.scandir(fs.long_path(path))
    except OSError:
        return out
    with it:
        for e in it:
            out.append(e.name)
            if len(out) >= limit:
                break
    return out


def volume_info(root):
    """Получить метку и имя файловой системы тома через GetVolumeInformationW.

    Работает только на Windows; любые ошибки (в т.ч. ctypes) изолируются
    и дают пару ('', ''). Возвращает кортеж (метка, файловая система).
    """
    if not NT:
        return '', ''
    try:
        vbuf = ctypes.create_unicode_buffer(64)
        fbuf = ctypes.create_unicode_buffer(64)
        ok = winapi.kernel32.GetVolumeInformationW(root, vbuf, 64, None, None, None, fbuf, 64)
        if not ok:
            return '', ''
        return vbuf.value, fbuf.value
    except Exception:
        return '', ''


def drive_overview():
    """Собрать сводку по всем логическим дискам: тип, метка, ФС, объёмы, процент.

    Диски с нулевым объёмом и ошибки disk_usage пропускаются. Возвращает список
    словарей с ключами root/type/label/fs/total/used/free/pct.
    """
    out = []
    for d in expander.logical_drives():
        try:
            du = shutil.disk_usage(d)
        except OSError:
            continue
        if not du.total:
            continue
        label, fsname = volume_info(d)
        used = du.total - du.free
        out.append({'root': d, 'type': expander.drive_type(d), 'label': label, 'fs': fsname,
                    'total': du.total, 'used': used, 'free': du.free,
                    'pct': used * 100.0 / du.total if du.total else 0.0})
    return out


def bar(pct, width=18):
    """Построить текстовую полоску заполнения из '#' и '.' по проценту pct.

    Значение pct зажимается в диапазон 0..100; длина полоски — width символов.
    """
    filled = int(width * max(0.0, min(100.0, pct)) / 100.0)
    return '#' * filled + '.' * (width - filled)


def analyze(root, top_dirs=25, top_files=25, min_file_size=50 * 2**20, dir_depth=2, deadline=None):
    """Проанализировать занятое место в каталоге root с топами файлов и подкаталогов.

    Рекурсивный обход (до dir_depth уровней, глубже — fs.dir_size с таймаутом 60 с),
    репарс-поинты и ссылки пропускаются, ошибки доступа изолируются. Возвращает
    словарь с total/files/dirs, топами top_files/top_dirs и признаком truncated.
    """
    root = str(root)
    out = {'root': root, 'total': 0, 'files': 0, 'dirs': 0, 'truncated': False,
           'top_dirs': [], 'top_files': []}
    if not os.path.isdir(fs.long_path(root)):
        return out
    files_heap = []
    dirs_by_depth = {}
    visited = 0

    def walk(d, depth):
        """Рекурсивно обойти каталог d и вернуть (байты, файлы, каталоги).

        Ставит out['truncated'] при превышении deadline, копит крупные файлы в
        files_heap и размеры подкаталогов в dirs_by_depth; ошибки scandir — нули.
        """
        nonlocal visited
        if deadline and time.monotonic() > deadline:
            out['truncated'] = True
            return 0, 0, 0
        visited += 1
        total = 0
        files = 0
        dirs = 0
        subdirs = []
        try:
            it = os.scandir(fs.long_path(d))
        except OSError:
            return 0, 0, 0
        with it:
            for e in it:
                try:
                    if fs.is_reparse(e) or os.path.islink(e.path):
                        continue
                    if e.is_dir(follow_symlinks=False):
                        subdirs.append(e.name)
                    elif e.is_file(follow_symlinks=False):
                        sz = e.stat(follow_symlinks=False).st_size
                        total += sz
                        files += 1
                        if sz >= min_file_size:
                            files_heap.append((sz, os.path.join(d, e.name)))
                except OSError:
                    continue
        for name in subdirs:
            if deadline and time.monotonic() > deadline:
                out['truncated'] = True
                break
            sub = os.path.join(d, name)
            if depth < dir_depth:
                st, sf, sd = walk(sub, depth + 1)
            else:
                st, sf, sd, _ = fs.dir_size(sub, deadline=time.monotonic() + 60)
            total += st
            files += sf
            dirs += sd + 1
            if depth <= dir_depth:
                dirs_by_depth.setdefault(depth, []).append((st, sub))
            if len(files_heap) > 4000:
                files_heap.sort(reverse=True)
                del files_heap[top_files * 4:]
        return total, files, dirs

    total, files, dirs = walk(root, 0)
    out['total'] = total
    out['files'] = files
    out['dirs'] = dirs
    out['top_files'] = sorted(files_heap, reverse=True)[:top_files]
    merged = []
    for items in dirs_by_depth.values():
        merged.extend(items)
    merged.sort(reverse=True)
    out['top_dirs'] = merged[:top_dirs]
    out['visited'] = visited
    return out


def child_sizes(d, deadline_sec=25, workers=None):
    """Посчитать размеры непосредственных детей каталога d (параллельно).

    Подкаталоги измеряются полным поддеревом в пуле потоков (v3.5: раньше —
    последовательно по 15 с на каталог); общий срок — deadline_sec. Репарсы и
    ссылки пропускаются. Возвращает (список записей path/name/size/is_dir,
    отсортированный по убыванию, суммарный размер).
    """
    d = str(d)
    out = []
    total = 0
    if not os.path.isdir(fs.long_path(d)):
        return out, 0
    deadline = time.monotonic() + deadline_sec
    try:
        it = os.scandir(fs.long_path(d))
    except OSError:
        return out, 0
    subdirs = []
    with it:
        for e in it:
            try:
                if fs.is_reparse(e) or os.path.islink(e.path):
                    continue
                p = os.path.join(d, e.name)
                if e.is_dir(follow_symlinks=False):
                    subdirs.append(p)
                elif e.is_file(follow_symlinks=False):
                    sz = e.stat(follow_symlinks=False).st_size
                    out.append({'path': p, 'name': e.name, 'size': sz, 'is_dir': False})
                    total += sz
            except OSError:
                continue
    if subdirs:
        ex = ThreadPoolExecutor(max_workers=max(2, int(workers or _default_workers())))
        try:
            futs = {ex.submit(_walk_stats, p, min(deadline, time.monotonic() + PER_DIR_DEADLINE_SEC)): p
                    for p in subdirs}
            for fut, p in futs.items():
                try:
                    st = fut.result()
                except Exception:
                    st = {'size': 0, 'files': 0, 'dirs': 0, 'newest': 0.0,
                          'junk': _empty_junk(), 'truncated': True}
                out.append({'path': p, 'name': os.path.basename(p), 'size': st['size'], 'is_dir': True})
                total += st['size']
        finally:
            ex.shutdown(wait=True)
    out.sort(key=lambda x: -x['size'])
    return out, total


def largest_files(roots, min_size=200 * 2**20, top_n=40, deadline_sec=240):
    """Найти самые большие файлы (по умолчанию от 200 МБ) в перечисленных корнях.

    Обход ограничен глубиной 32 и общим deadline; куча кандидатов обрезается до
    top_n*4 при росте свыше 2000. Возвращает список (размер, путь) по убыванию.
    """
    out = []
    deadline = time.monotonic() + deadline_sec
    for root in roots:
        for kind, p, sz in fs.iter_tree(str(root), max_depth=32, deadline=deadline):
            if kind != 'file':
                continue
            if sz >= min_size:
                out.append((sz, p))
                if len(out) > 2000:
                    out.sort(reverse=True)
                    del out[top_n * 4:]
    out.sort(reverse=True)
    return out[:top_n]


def find_folders(name, roots, cap=100, deadline_sec=180):
    """Найти каталоги, имя которых содержит подстроку name (без учёта регистра).

    Поиск по деревьям roots с глубиной до 14 и deadline; останавливается при
    достижении cap совпадений. Возвращает список путей.
    """
    needle = str(name).lower().strip()
    out = []
    deadline = time.monotonic() + deadline_sec
    for root in roots:
        for kind, p, _sz in fs.iter_tree(str(root), max_depth=14, deadline=deadline):
            if kind != 'dir':
                continue
            if needle in os.path.basename(p).lower():
                out.append(p)
                if len(out) >= cap:
                    return out
    return out


def folder_processes(path):
    """Найти процессы, исполняемые из каталога path или его подпапок.

    Сравнение путей в normcase+abspath с префиксом каталога; каждый результат
    снабжается флагом protected (is_protected_process). Возвращает список копий записей snapshot.
    """
    from core.procman import snapshot, is_protected_process
    base = os.path.normcase(os.path.abspath(str(path)))
    out = []
    for p in snapshot():
        exe = p.get('exe') or ''
        if not exe:
            continue
        if os.path.normcase(os.path.abspath(exe)).startswith(base + os.sep):
            p = dict(p)
            p['protected'] = is_protected_process(p['name'])
            out.append(p)
    return out


def describe(ov):
    """Сформировать текстовые строки-описания дисков из сводки drive_overview.

    Каждая строка: корень, тип, метка, ФС, total/used/free (human_size), процент
    и ASCII-полоска bar(). Возвращает список строк.
    """
    lines = []
    for d in ov:
        lines.append(f"{d['root']:<4} {d['type']:<9} {d['label'][:16]:<16} {d['fs']:<10} "
                     f"{human_size(d['total']):>10} {human_size(d['used']):>10} "
                     f"{human_size(d['free']):>10} {d['pct']:5.1f}% [{bar(d['pct'])}]")
    return lines
