"""Многопоточная система DeepClean (v3.8.14).

Единая точка многопоточности продукта: пул воркеров для сверок хэшей,
распределённых задач и фоновых прогонов GUI. Всё — чистый stdlib
(concurrent.futures), без бинарных зависимостей.

- map_workers(fn, items): параллельно применить fn к каждому элементу;
  порядок результата совпадает с порядком items (как у map);
- hash_files(paths): параллельный SHA-256 набора файлов (большая сверка
  дистрибутива на 30+ файлах идёт в несколько потоков);
- run_in_thread(fn): фоновый поток с результатом/исключением в future
  (движок в GUI не блокирует интерфейс);
- default_workers(): автоматический выбор числа воркеров под железо
  (минимум из cpu_count и 8 — больше не ускоряет файловые операции).

Прогресс (on_progress(i, total)) вызывается потоко-безопасно из main-потока
пула по мере завершения задач; исключения отдельных задач не роняют пул —
ловятся вызывающим кодом.
"""

import concurrent.futures
import hashlib
import os
import threading

MAX_WORKERS = 8
_HASH_BLOCK = 1 << 18


def default_workers():
    """Число воркеров под железо: min(8, cpu)."""
    try:
        cpu = os.cpu_count() or 4
    except Exception:
        cpu = 4
    return max(1, min(MAX_WORKERS, cpu))


def map_workers(fn, items, workers=None, on_progress=None):
    """Параллельно применить fn к items; результат в исходном порядке.

    on_progress(i, total) вызывается после каждой завершённой задачи
    (i — сколько завершено, total — len(items)). Пустой items — []
    без создания пула.
    """
    items = list(items)
    if not items:
        return []
    workers = workers or default_workers()
    if workers <= 1 or len(items) == 1:
        out = []
        for i, it in enumerate(items, 1):
            out.append(fn(it))
            if on_progress:
                try:
                    on_progress(i, len(items))
                except Exception:
                    pass
        return out
    out = [None] * len(items)
    done = [0]
    lock = threading.Lock()

    def _run(ix_item):
        ix, it = ix_item
        return ix, fn(it)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for ix, res in pool.map(_run, list(enumerate(items))):
            out[ix] = res
            with lock:
                done[0] += 1
                cur = done[0]
            if on_progress:
                try:
                    on_progress(cur, len(items))
                except Exception:
                    pass
    return out


def sha256_file(path):
    """SHA-256 одного файла блоками по 256 КБ ('' при ошибке доступа)."""
    h = hashlib.sha256()
    try:
        with open(path, 'rb') as fh:
            for chunk in iter(lambda: fh.read(_HASH_BLOCK), b''):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ''


def hash_files(paths, workers=None, on_progress=None):
    """Параллельный SHA-256 набора путей → {path: hexdigest}.

    Пропавший/недоступный файл даёт '' — вызывающий код сам решает,
    отсутствие это или ошибка (герметичность сверок манифеста).
    """
    def _one(p):
        return p, sha256_file(p)

    pairs = map_workers(_one, list(paths), workers=workers,
                        on_progress=on_progress)
    return dict(pairs)


def run_in_thread(fn, name='deepclean-worker'):
    """Запустить fn в фоновом потоке; вернуть concurrent.futures.Future.

    Исключение fn пробрасывается в future.result() — вызов не теряет
    сбоев; поток — демон (не держит процесс при выходе).
    """
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1,
                                                 thread_name_prefix=name)
    fut = pool.submit(fn)
    # Однозадачный пул закрывается сразу после fn: поток завершится сам.
    pool.shutdown(wait=False)
    return fut
