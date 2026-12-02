# -*- coding: utf-8 -*-
"""
core/comguard.py — COM-guard DeepClean 3.7.7.

Устраняет «Windows fatal exception: access violation / Garbage-collecting»
в core/scanner.py (async-скан с WMI/COM).

ПРИЧИНА КРАША
=============
COM-объект (WMI/Win32) попадает в циклический мусор; поток, который его
создал, уже выполнил CoUninitialize() (или GC сработал на другом потоке).
Деструктор объекта вызывает Release() по мёртвой/чужой квартире —
access violation — падает весь процесс (tests\\run_tests.py, сборка).

ТРИ СЛОЯ ЗАЩИТЫ
===============
1) ComApartment — контекст для каждого потока, работающего с COM:
   CoInitializeEx на входе; на выходе СНАЧАЛА gc.collect() (все
   деструкторы выполняются в ЖИВОЙ квартире на СВОЁМ потоке),
   ПОТОМ CoUninitialize().

2) gc_disable_during_com — на время жизни квартиры циклический GC всего
   процесса отключён: ни один другой поток не соберёт COM-объекты
   «на лету» (это был точный сценарий падения на строке 77
   scan_modules_async).

3) ComExecutor — единственный выделенный COM-поток для всего проекта:
   наружу возвращаются ТОЛЬКО чистые данные (dict/list/str/int/bool/
   float/None), COM-объекты никогда не покидают свой поток. GC на любом
   потоке становится безопасным по построению.

Модуль обязан импортироваться на любой ОС (тесты, CI).
"""
from __future__ import annotations

import gc
import os
import queue
import threading
from concurrent.futures import Future

IS_WINDOWS = os.name == "nt"

if IS_WINDOWS:
    try:
        import pythoncom  # pywin32
        HAVE_PYWIN32 = True
    except Exception:  # нет pywin32 — работаем без COM
        pythoncom = None
        HAVE_PYWIN32 = False
else:
    pythoncom = None
    HAVE_PYWIN32 = False

__all__ = [
    "IS_WINDOWS", "HAVE_PYWIN32", "com_available",
    "ComApartment", "gc_disable_during_com", "safe_gc_collect",
    "ComExecutor", "ComJobError", "release_and_uninit", "safe_co_init",
]


def com_available() -> bool:
    """COM доступен только на Windows с pywin32."""
    return IS_WINDOWS and HAVE_PYWIN32


def safe_gc_collect() -> int:
    """Сборка мусора, которая никогда не бросает исключение."""
    try:
        return gc.collect()
    except Exception:
        return -1


def safe_co_init() -> bool:
    """CoInitializeEx без исключений. Внешняя/уже созданная квартира —
    не ошибка (возвращает False, деинициализировать её не нужно)."""
    if not com_available():
        return False
    try:
        pythoncom.CoInitializeEx(pythoncom.COINIT_APARTMENTTHREADED)
        return True
    except Exception:
        return False


def release_and_uninit() -> None:
    """ПРЯМАЯ ЗАМЕНА pythoncom.CoUninitialize() (3.7.7).

    Ключевой фикс access violation: СНАЧАЛА gc.collect() — все
    деструкторы COM-объектов выполняются в ЖИВОЙ квартире на СВОЁМ
    потоке — и только ПОТОМ CoUninitialize(). Вызывать строго на том
    же потоке, где была пара CoInitialize (как обычный CoUninitialize).
    """
    safe_gc_collect()
    if com_available():
        try:
            pythoncom.CoUninitialize()
        except Exception:
            pass


# --------------------------------------------------------------------------
# TLS-счётчик вложенности квартир текущего потока
# --------------------------------------------------------------------------
_TLS = threading.local()


def _depth(add: int = 0) -> int:
    d = getattr(_TLS, "com_depth", 0)
    if add:
        d += add
        _TLS.com_depth = d
    return d


class ComApartment:
    """Вложенный контекст COM-квартиры текущего потока.

    Правила:
      * первый вход        -> CoInitializeEx(APARTMENTTHREADED);
      * последний выход    -> safe_gc_collect() -> CoUninitialize();
      * промежуточные вход/выход (вложенность) COM не трогают;
      * исключение внутри блока НЕ ломает порядок разборки: __exit__
        сработает, мусор соберётся в живой квартире;
      * если квартира уже создана кем-то другим (внешняя) — мы её
        деинициализацию НЕ выполняем.

    ЗАМЕНА ОПАСНОГО КОДА (core/scanner.py, воркеры):

        # БЫЛО (краш при GC после CoUninitialize):
        #   pythoncom.CoInitialize()
        #   w = wmi.WMI()
        #   ...работа...
        #   del w
        #   pythoncom.CoUninitialize()
        # СТАЛО:
        with ComApartment():
            w = wmi.WMI()
            ...работа...
        # выход: мусор собран в живой квартире, затем CoUninitialize
    """

    __slots__ = ()

    def __enter__(self) -> "ComApartment":
        if _depth() == 0:
            _TLS.com_owned = False
            if com_available():
                try:
                    pythoncom.CoInitializeEx(pythoncom.COINIT_APARTMENTTHREADED)
                    _TLS.com_owned = True
                except Exception:
                    # квартира уже есть (внешняя, например MTA) — не наша
                    _TLS.com_owned = False
        _depth(1)
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        if _depth() <= 0:
            return False
        _depth(-1)
        if _depth() > 0:
            return False
        # последний уровень: СНАЧАЛА мусор (квартина ещё жива),
        # только ПОТОМ деинициализация. Это и есть фикс access violation.
        safe_gc_collect()
        if com_available() and getattr(_TLS, "com_owned", False):
            _TLS.com_owned = False
            try:
                pythoncom.CoUninitialize()
            except Exception:
                pass
        return False


class gc_disable_during_com:
    """На время жизни контекста циклический GC процесса отключён.

    Сценарий, который это лечит: периодический GC сработал посреди
    async-скана (строка ~77 scan_modules_async) на главном потоке и
    добрался до COM-объекта из уже закрытой квартиры воркера.
    После выхода: контролируемая сборка мусора + возврат прежнего
    состояния GC.
    """

    __slots__ = ("collect_after", "_was_enabled")

    def __init__(self, collect_after: bool = True):
        self.collect_after = collect_after

    def __enter__(self) -> "gc_disable_during_com":
        self._was_enabled = gc.isenabled()
        if self._was_enabled:
            gc.disable()
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        if self.collect_after:
            safe_gc_collect()
        if self._was_enabled:
            try:
                gc.enable()
            except Exception:
                pass
        return False


class ComJobError(RuntimeError):
    """Доставляется в Future, если исполнитель остановлен/задача потеряна."""


class ComExecutor:
    """Единственный выделенный поток для ВСЕХ COM-операций проекта.

    Гарантии:
      * COM-объекты создаются и умирают только внутри этого потока;
      * наружу уходят только чистые данные (результат fn должен быть
        dict/list/str/int/float/bool/None — НЕ COM-объект);
      * квартира живёт всё время работы исполнителя: init один раз,
        разборка один раз в правильном порядке (gc -> CoUninitialize);
      * исключение в задаче уходит в Future и НЕ роняет поток;
      * после shutdown() исполнитель можно запустить снова.

    Использование в async-коде (core/scanner.py):

        ex = comguard.ComExecutor("scan")
        try:
            procs = await asyncio.wrap_future(
                ex.submit(_wmi_query_sync, "Win32_Process"))
        finally:
            await asyncio.get_event_loop().run_in_executor(
                None, lambda: ex.shutdown())
    """

    def __init__(self, name: str = "com"):
        self.name = name
        self._q: "queue.Queue" = queue.Queue()
        self._thread = None
        self._lock = threading.RLock()  # reentrant: submit() вызывает start()
        self._stopped = False  # True — только после явного shutdown()
        self.jobs_done = 0
        self.errors = 0

    # -- жизненный цикл ---------------------------------------------------
    def start(self) -> "ComExecutor":
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self
            self._stopped = False
            t = threading.Thread(
                target=self._run,
                name="deepclean-com-" + str(self.name),
                daemon=True,
            )
            self._thread = t
            t.start()
            return self

    def _run(self) -> None:
        ap = ComApartment()
        guard = gc_disable_during_com(collect_after=True)
        # порядок выхода: guard (сборка+возврат GC), затем ap
        # (повторная сборка в живой квартире + CoUninitialize)
        with ap, guard:
            while not self._stopped:
                try:
                    job = self._q.get(timeout=0.2)
                except queue.Empty:
                    continue
                if job is None:  # команда остановки
                    try:
                        self._q.task_done()
                    except Exception:
                        pass
                    break
                fn, args, kwargs, fut = job
                try:
                    res = fn(*args, **kwargs)
                    self.jobs_done += 1
                    if fut is not None and not fut.done():
                        fut.set_result(res)
                except BaseException as e:  # изоляция ЛЮБЫХ сбоёв задачи
                    self.errors += 1
                    if fut is not None and not fut.done():
                        fut.set_exception(e)
                finally:
                    try:
                        self._q.task_done()
                    except Exception:
                        pass
        # поток завершается: добиваем зависшие заявки без исключений
        while True:
            try:
                job = self._q.get_nowait()
            except queue.Empty:
                break
            if job is None:
                continue
            fn, args, kwargs, fut = job
            if fut is not None and not fut.done():
                fut.set_exception(ComJobError("исполнитель остановлен"))
            try:
                self._q.task_done()
            except Exception:
                pass

    # -- публичный API -----------------------------------------------------
    def submit(self, fn, *args, **kwargs) -> Future:
        """Поставить COM-задачу; результат — чистые данные в Future."""
        fut: "Future" = Future()
        with self._lock:
            if self._stopped:
                fut.set_exception(ComJobError("исполнитель остановлен"))
                return fut
            if self._thread is None or not self._thread.is_alive():
                self.start()
            self._q.put((fn, args, kwargs, fut))
        return fut

    def alive(self) -> bool:
        t = self._thread
        return bool(t is not None and t.is_alive() and not self._stopped)

    def shutdown(self, timeout: float = 10.0) -> bool:
        """Остановить COM-поток с корректной разборкой. True — остановлен."""
        self._stopped = True
        t = self._thread
        if t is None:
            return True
        try:
            self._q.put(None)
        except Exception:
            pass
        try:
            t.join(timeout=timeout)
        except Exception:
            pass
        was_alive = t.is_alive()
        if not was_alive:
            self._thread = None
        return not was_alive

    async def shutdown_async(self, timeout: float = 10.0) -> bool:
        """Асинхронная остановка (для использования в coroutines)."""
        import asyncio
        return await asyncio.get_event_loop().run_in_executor(
            None, lambda: self.shutdown(timeout))
