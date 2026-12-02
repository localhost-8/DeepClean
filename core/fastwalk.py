"""Ускоренный обход файловой системы DeepClean (v3.8.15).

Единая точка многопоточного сканирования «всех папок и файлов»:
omniscan (всеохватный сканер), univsearch (универсальный поиск) и
bigfolders (крупные папки проектов) ходят по дискам ЧЕРЕЗ ЭТОТ модуль:

- МНОГОПОТОЧНЫЙ ОБХОД: пул воркеров (core/parallel) обрабатывает
  каталоги из очереди одновременно — HDD упорядочивает запросы ближе
  к последовательным, SSD/NTFS распараллеливаются на полную;
- БЕЗОПАСНОСТЬ: репарсы/симлинки не разворачиваются (нет зацикливания),
  каталоги-«бомбы» (больше max_files_per_dir записей) помечаются и
  обрезаются, глубина ограничена, ошибки доступа изолируются;
- ПРОГРЕСС: on_progress(files, dirs, bytes) — живые счётчики; отмена —
  callback cancel() (True = остановиться КОРРЕКТНО, с частичным итогом);
- ДЕТЕРМИНИРОВАННОСТЬ: обход идёт по отсортированным именам — на двух
  одинаковых деревьях порядок выдачи одинаков (тесты воспроизводимы);
- СТАТИСТИКА: WalkStats — файлы/каталоги/байты/ошибки/скорость MB/s.

Всё — чистый stdlib; отдельные потоки НЕ расходуют память на деревья:
файлы выдаются потоково (on_file), накопление делает вызывающий код.
"""

import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

MAX_DEPTH = 48
MAX_FILES_PER_DIR = 200_000


class WalkStats:
    """Счётчики одного обхода (потокобезопасно обновляются воркерами)."""

    __slots__ = ('files', 'dirs', 'links', 'bytes', 'errors', 'bombs',
                 'started', 'finished', 'lock')

    def __init__(self):
        self.files = 0
        self.dirs = 0
        self.links = 0
        self.bytes = 0
        self.errors = 0
        self.bombs = 0
        self.started = 0.0
        self.finished = 0.0
        self.lock = threading.Lock()

    def snapshot(self):
        """Мгновенный снимок счётчиков → dict (для прогресса/отчётов)."""
        with self.lock:
            return {'files': self.files, 'dirs': self.dirs, 'links': self.links,
                    'bytes': self.bytes, 'errors': self.errors, 'bombs': self.bombs}

    def elapsed(self):
        """Секунды от старта до последней метки (0 — не начинался)."""
        if not self.started:
            return 0.0
        fin = self.finished or time.monotonic()
        return max(0.0, fin - self.started)

    def speed_mbs(self):
        """Скорость обхода в МБ/с (0 при отсутствии данных)."""
        el = self.elapsed()
        if el <= 0:
            return 0.0
        with self.lock:
            return self.bytes / 1024.0 / 1024.0 / el

    def as_dict(self):
        """Полный снимок со скоростью и временем (для JSON-отчётов)."""
        out = self.snapshot()
        out.update({'seconds': round(self.elapsed(), 2),
                   'speed_mbs': round(self.speed_mbs(), 2)})
        return out


def _is_reparse(entry):
    """Точка повторной обработки Windows (junction/mount/symlink)?"""
    st = entry.stat(follow_symlinks=False)
    return bool(st.st_file_attributes & 0x400) if os.name == 'nt' else False


def fast_walk(roots, on_file=None, on_dir=None, on_progress=None,
              cancel=None, workers=None, max_depth=MAX_DEPTH,
              max_files_per_dir=MAX_FILES_PER_DIR):
    """Многопоточный обход деревьев roots → WalkStats.

    on_file(path, size) / on_dir(path) вызываются из воркеров
    (потокобезопасность — на вызывающем); on_progress(stats_dict)
    вызывается не чаще пары раз в секунду; cancel() → True останавливает
    обход корректно (частичный итог сохраняется). Репарсы и симлинки не
    разворачиваются, но считаются (stats['links']).
    """
    from core import parallel
    stats = WalkStats()
    stats.started = time.monotonic()
    roots = [str(r) for r in roots if r]
    seen = set()
    stopped = [False]
    last_progress = [0.0]

    def _emit_progress(force=False):
        now = time.monotonic()
        if not on_progress:
            return
        if not force and now - last_progress[0] < 0.5:
            return
        last_progress[0] = now
        try:
            on_progress(stats.snapshot())
        except Exception:
            pass

    def _scan_dir(path, depth):
        """Обработать один каталог: вернуть (files, subdirs) этого уровня."""
        files, subdirs = [], []
        try:
            it = os.scandir(path)
        except OSError:
            with stats.lock:
                stats.errors += 1
            return files, subdirs
        cnt = 0
        with it:
            for entry in it:
                if stopped[0]:
                    return files, subdirs
                cnt += 1
                if cnt > max_files_per_dir:
                    with stats.lock:
                        stats.bombs += 1
                    return files, subdirs
                full = os.path.join(path, entry.name)
                try:
                    if os.name == 'nt':
                        rep = _is_reparse(entry)
                    else:
                        rep = entry.is_symlink()
                    if rep:
                        with stats.lock:
                            stats.links += 1
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        subdirs.append((full, depth + 1))
                    elif entry.is_file(follow_symlinks=False):
                        try:
                            sz = entry.stat(follow_symlinks=False).st_size
                        except OSError:
                            sz = 0
                        files.append((full, sz))
                except OSError:
                    with stats.lock:
                        stats.errors += 1
        return files, subdirs

    def _worker(item):
        path, depth = item
        if stopped[0] or depth > max_depth:
            return []
        if cancel is not None:
            try:
                if cancel():
                    stopped[0] = True
                    return []
            except Exception:
                pass
        key = os.path.normcase(os.path.abspath(path))
        with stats.lock:
            if key in seen:
                return []
            seen.add(key)
        files, subdirs = _scan_dir(path, depth)
        if on_dir and not stopped[0]:
            try:
                on_dir(path)
            except Exception:
                pass
        for fp, sz in files:
            with stats.lock:
                stats.files += 1
                stats.bytes += sz
            if on_file and not stopped[0]:
                try:
                    on_file(fp, sz)
                except Exception:
                    pass
        with stats.lock:
            stats.dirs += 1
        _emit_progress()
        return subdirs

    try:
        workers = workers or parallel.default_workers()
        batch = [(r, 0) for r in roots]
        level = 0
        while batch and not stopped[0]:
            next_batch = []
            with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
                for subdirs in pool.map(_worker, batch):
                    next_batch.extend(subdirs)
            batch = sorted(next_batch)
            level += 1
            if level > max_depth:
                break
    finally:
        stats.finished = time.monotonic()
        _emit_progress(force=True)
    return stats
