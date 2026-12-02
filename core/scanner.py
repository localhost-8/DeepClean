
# --- DeepClean 3.7.7: COM-guard (авто-вставка) ---
try:
    from core import comguard  # noqa: E402
except ImportError:
    import comguard  # noqa: E402


def _dc_com_async_guard(fn):
    """DeepClean 3.7.7: циклический GC отключён на время скана (sync И async).

    Устраняет access violation: периодическая сборка мусора больше не
    может добраться до COM-объектов мёртвой квартиры посреди скана
    (краш был при Garbage-collecting внутри scan_modules_async).

    ВАЖНО (фикс t_scan_async): настоящий scan_modules_async — ОБЫЧНАЯ
    синхронная функция (пул потоков, без await), поэтому декоратор
    подбирает обёртку по типу функции. Для sync-функции сигнатура
    вызова не меняется и корутина не создаётся — раньше тест падал с
    «cannot unpack non-iterable coroutine object».
    """
    import functools
    import inspect

    if inspect.iscoroutinefunction(fn):
        @functools.wraps(fn)
        async def _dc_com_guard_awrapper(*args, **kwargs):
            tok = comguard.gc_disable_during_com(collect_after=True)
            tok.__enter__()
            try:
                return await fn(*args, **kwargs)
            finally:
                tok.__exit__(None, None, None)
        return _dc_com_guard_awrapper

    @functools.wraps(fn)
    def _dc_com_guard_wrapper(*args, **kwargs):
        tok = comguard.gc_disable_during_com(collect_after=True)
        tok.__enter__()
        try:
            return fn(*args, **kwargs)
        finally:
            tok.__exit__(None, None, None)

    return _dc_com_guard_wrapper
# --- конец DeepClean 3.7.7 ---
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from core.model import ActionResult, Finding


def scan_module_safe(mod_def, app):
    """Запустить один модуль сканирования с полной изоляцией сбоев.

    Ошибка любого модуля (доступ, COM, таймаут) не роняет прогон:
    возвращается кортеж (модуль, находки, ошибка), а COM потока
    корректно деинициализируется в finally — это устраняет утечки,
    замеченные в аудитах стабильности.
    """
    t0 = time.time()
    try:
        findings = mod_def['scan'](app) or []
        return mod_def, findings, None
    except Exception as e:
        return mod_def, [], f'{type(e).__name__}: {e}'
    finally:
        try:
            from core import com
            com.uninit_thread()
        except Exception:
            pass


@_dc_com_async_guard
def scan_modules_async(app, mods, max_workers=None):
    """Асинхронно прогнать набор модулей в пуле потоков.

    Число потоков: явный аргумент → автопилот (app.scan_workers, подобран
    мозгом под железо и тип носителей) → умеренный дефолт. Прогресс
    печатается по мере завершения модулей; Ctrl+C аккуратно гасит пул
    и выставляет stop_event — без зависаний и сиротских потоков.
    """
    results = {}
    errors = {}
    workers = max_workers or getattr(app, 'scan_workers', None) or min(8, max(1, len(mods)))
    app.progress.phase('Анализ (dry-run)')
    if not mods:
        return results, errors
    ex = ThreadPoolExecutor(max_workers=workers)
    try:
        futures = {ex.submit(scan_module_safe, m, app): m for m in mods}
        done = 0
        for fut in as_completed(futures):
            # Защита fut.result (v3.5): сбой самого будущего (не модуля) —
            # например, разрушение потока — изолируется и не роняет прогон.
            try:
                mod_def, findings, err = fut.result()
            except Exception as e:
                m = futures[fut]
                results[m['key']] = []
                errors[m['key']] = f'пул потоков: {type(e).__name__}: {e}'
                done += 1
                app.progress.update(done, len(mods), f"{m['id']} {m['name'][:36]}")
                continue
            done += 1
            results[mod_def['key']] = findings
            if err:
                errors[mod_def['key']] = err
            app.progress.update(done, len(mods), f"{mod_def['id']} {mod_def['name'][:36]}")
    except KeyboardInterrupt:
        app.stop_event.set()
        errors['interrupted'] = 'отменено пользователем (Ctrl+C)'
        try:
            ex.shutdown(wait=False, cancel_futures=True)
        except Exception:
            ex.shutdown(wait=False)
        app.progress.close()
        raise
    ex.shutdown(wait=True)
    # v3.7 RAM: после пула анализа освобождаем мусор рабочих потоков
    # (буферы перечисления, COM-обёртки) до фазы очистки.
    import gc
    gc.collect()
    app.progress.close()
    return results, errors


def run_module_clean(app, mod_def, findings):
    """Выполнить очистку одного модуля по его находкам.

    Если у модуля есть собственный clean-колбэк — используется он;
    иначе каждая находка проводится через единый движок (Engine.execute)
    с учётом dry-run, исключений и stop_event. v3.7: массовые безопасные
    удаления (>= 8 находок delete/report, без dry-run) выполняются
    ПАРАЛЛЕЛЬНО пулом потоков — на больших прогонах это кратно быстрее
    (инцидент 3.6: очистка 84 объектов занимала часы). Возвращает
    ActionResult со счётчиками сделанного, освобождённого и упавшего.
    """
    r = ActionResult(module=mod_def['key'], name=mod_def['name'])
    r.started = time.time()
    clean_fn = mod_def.get('clean')
    if clean_fn is not None:
        try:
            res = clean_fn(app, findings)
            if isinstance(res, ActionResult):
                res.started = res.started or r.started
                res.finished = res.finished or time.time()
                return res
        except Exception as e:
            r.errors.append(f'{type(e).__name__}: {e}')
            r.failed += 1
            r.finished = time.time()
            return r
    total = len(findings)
    if (total >= 8 and not app.dry_run
            and all(getattr(f, 'action', '') in PARALLEL_SAFE_ACTIONS for f in findings)):
        r.total = total
        return _clean_findings_parallel(app, findings, r)
    done = 0
    for f in findings:
        if app.stop_event.is_set():
            r.errors.append('interrupted')
            break
        r.total += 1
        try:
            st = app.engine.execute(f)
            status = st.get('status', 'done')
            if status == 'dry':
                r.done += 1
            elif status == 'pending':
                r.done += 1
                r.pending += 1
            elif status in ('skipped', 'self-protected'):
                # self-protected — не ошибка: щит сознательно отклонил
                # действие по самому себе (см. core/selfguard.py).
                r.skipped += 1
            elif status == 'failed':
                r.failed += 1
            else:
                r.done += 1
            r.freed += st.get('freed', 0)
            r.quarantined += st.get('quarantined', 0)
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {e}')
        done += 1
        app.progress.update(done, total, f.target[-52:])
    r.finished = time.time()
    return r


# Действия, безопасные для параллельного выполнения: файловые удаления и
# отчёты. exec/process/service/task/uninstall и реестр остаются строго
# последовательными — они меняют состояние системы и порядок важен.
PARALLEL_SAFE_ACTIONS = ('delete', 'report')


def _clean_findings_parallel(app, findings, r):
    """Параллельно выполнить безопасные находки через движок (v3.7).

    Пул потоков (2-8, по scan_workers/железу) прогоняет независимые
    delete/report; счётчики ActionResult обновляются только в главном
    потоке по мере завершения futures — гонок нет. Ctrl+C гасит пул и
    выставляет stop_event (как в scan_modules_async). Возвращает r.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed
    total = len(findings)
    workers = max(2, min(8, int(getattr(app, 'scan_workers', 0) or 4)))
    done = 0

    def work(f):
        """Выполнить одну находку в рабочем потоке; сбой не роняет пул."""
        try:
            return app.engine.execute(f)
        except Exception as e:
            return {'status': 'failed', 'freed': 0, 'err': f'{type(e).__name__}: {e}'}

    ex = ThreadPoolExecutor(max_workers=workers)
    try:
        futures = {ex.submit(work, f): f for f in findings}
        for fut in as_completed(futures):
            if app.stop_event.is_set():
                r.errors.append('interrupted')
                ex.shutdown(wait=False, cancel_futures=True)
                break
            f = futures[fut]
            try:
                st = fut.result()
            except Exception as e:
                st = {'status': 'failed', 'freed': 0, 'err': f'{type(e).__name__}: {e}'}
            status = st.get('status', 'done')
            if status == 'dry':
                r.done += 1
            elif status == 'pending':
                r.done += 1
                r.pending += 1
            elif status in ('skipped', 'self-protected'):
                r.skipped += 1
            elif status == 'failed':
                r.failed += 1
                if st.get('err'):
                    r.errors.append(f'{f.target}: {st["err"]}')
            else:
                r.done += 1
            r.freed += st.get('freed', 0)
            r.quarantined += st.get('quarantined', 0)
            done += 1
            app.progress.update(done, total, f.target[-52:])
    except KeyboardInterrupt:
        app.stop_event.set()
        r.errors.append('interrupted')
        try:
            ex.shutdown(wait=False, cancel_futures=True)
        except Exception:
            ex.shutdown(wait=False)
        raise
    ex.shutdown(wait=True)
    r.finished = time.time()
    return r
