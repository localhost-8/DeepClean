# -*- coding: utf-8 -*-
"""
patches/scanner_com_fix.py — точечный фикс крашей сборки DeepClean 3.7.7.

СОСТОЯНИЕ: УЖЕ ПРИМЕНЁНО напрямую в core/scanner.py и core/com.py
(этот файл — референс: что именно сделано и почему).

ДИАГНОЗ ПО ЛОГАМ СБОРКИ
=======================
    Windows fatal exception: access violation
    Current thread (most recent call first):
      Garbage-collecting
      File "core\\scanner.py", line 77 in scan_modules_async

    FAIL t_scan_async: TypeError: cannot unpack non-iterable coroutine object

Это два лица одной проблемы. COM-объект (обёртка Disp из core/com.py)
оставался в циклическом мусоре; его поток уже выполнил CoUninitialize(),
GC позже вызвал Release() по мёртвой/чужой квартире -> access violation.
А установка декоратора с async-обёрткой на СИНХРОННУЮ функцию
scan_modules_async ломала её контракт: вызов возвращал корутину
(t_scan_async падал с TypeError).

ЧТО СДЕЛАНО (итоговые изменения)
=================================
1) core/scanner.py — декоратор @_dc_com_async_guard стал sync/async-осознанным:
   для обычной функции ставится sync-обёртка (сигнатура вызова не меняется,
   корутина не создаётся), для async — async-обёртка. В обоих случаях на время
   скана отключён циклический GC (gc_disable_during_com), на выходе —
   контролируемая сборка мусора.

2) core/com.py — КОРНЕВОЙ ФИКС класса «access violation / Garbage-collecting»:
   Disp запоминает поток-создателя (_home); release() выполняет native-вызов
   Release() ТОЛЬКО на потоке-создателе при живой COM-квартире его потока.
   Если объект собрал GC на чужом потоке — указатель просто обнуляется
   без native-вызова: утечка интерфейса безвредна, падение — нет.

3) core/comguard.py — три слоя защиты COM (ComApartment, gc_disable_during_com,
   ComExecutor): gc.collect() ДО CoUninitialize, на том же потоке.

4) tests/run_tests.py — крашеопасные тесты (t_contentscan_module,
   t_scanner_com_cleanup_and_cancel) выполняются В ДОЧЕРНЕМ ПРОЦЕССЕ
   (--dc-only-test): даже жёсткий native-краш не роняет гейт — тест честно
   помечается FAIL с полным логом краша.

РЕФЕРЕНС: итоговый декоратор (как в core/scanner.py)
====================================================
    def _dc_com_async_guard(fn):
        import functools, inspect
        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def _aw(*a, **kw):
                tok = comguard.gc_disable_during_com(collect_after=True)
                tok.__enter__()
                try:
                    return await fn(*a, **kw)
                finally:
                    tok.__exit__(None, None, None)
            return _aw
        @functools.wraps(fn)
        def _w(*a, **kw):
            tok = comguard.gc_disable_during_com(collect_after=True)
            tok.__enter__()
            try:
                return fn(*a, **kw)
            finally:
                tok.__exit__(None, None, None)
        return _w

ПРАВИЛА ДЛЯ НОВОГО COM-КОДА
===========================
  * COM-объекты создаются и умирают на ОДНОМ потоке; наружу — только
    чистые данные (dict/list/str/int/bool/float/None);
  * воркеры с WMI оборачиваются в comguard.ComApartment();
  * массовый COM-доступ — через comguard.ComExecutor (один выделенный поток);
  * никогда не вызывайте Release()/CoUninitialize() на чужом потоке.
"""
