import os
import time

from core import ransom, winapi
from core.model import ActionResult, Finding

NT = winapi.NT


def scan_guard(app):
    """Найти шифровальщиков, стилеров и их артефакты — list[Finding] (M56).

    Объединяет результаты ransom.detect (поведенческие признаки
    шифровальщиков), stealer_processes (процессы из чёрного списка,
    помечены auto=True) и stealer_artifacts (файлы с собранными
    данными — на карантин). При пустом итоге добавляет отчётную
    находку «Гвардия». Только чтение.
    """
    m = 'M56'
    out = []
    for rec in ransom.detect(app):
        out.append(Finding(module=m, kind='ransom', target=rec.get('exe') or str(rec['pid']), name=rec['name'],
                           risk='high', action='ransom_neutralize', extra=rec,
                           detail=ransom.describe(rec)))
    for p in ransom.stealer_processes(app):
        out.append(Finding(module=m, kind='ransom', target=p.get('exe') or str(p['pid']), name=p['name'],
                           risk='high', action='ransom_neutralize', extra=dict(p, auto=True),
                           detail=f"стилер/чёрный список: {p.get('reason', '')}"))
    for p in ransom.stealer_artifacts(app):
        out.append(Finding(module=m, kind='file', target=p, name=os.path.basename(p), risk='high',
                           action='quarantine', detail='артефакт стилера (собранные данные для кражи)'))
    if not out:
        out.append(Finding(module=m, kind='report', target='guard', name='Гвардия', action='report',
                           detail='признаков шифровальщиков и стилеров не обнаружено'))
    return out


def clean_guard(app, findings):
    """Нейтрализовать угрозы и вернуть ActionResult (M56).

    ransom_neutralize вызывает ransom.neutralize (убийство процесса,
    карантин, блокировка файрволом); при выключенной настройке
    ransom_auto обрабатываются только находки с extra.auto (стилеры).
    Прочие действия (карантин файлов) выполняет движок. dry_run —
    только счёт, ошибки — в errors.
    """
    r = ActionResult(module='M56', name='Гвардия: шифровальщики и стилеры')
    r.started = time.time()
    auto = bool(app.settings.get('ransom_auto', True))
    for f in findings:
        r.total += 1
        try:
            if f.action == 'ransom_neutralize':
                if app.dry_run:
                    r.done += 1
                    continue
                if not auto and not f.extra.get('auto'):
                    r.skipped += 1
                    continue
                res = ransom.neutralize(app, f.extra)
                ok = res.get('killed') or res.get('quarantined') or res.get('firewall')
                if ok:
                    r.done += 1
                    if res.get('quarantined'):
                        r.quarantined += 1
                else:
                    r.failed += 1
                    if res.get('note'):
                        r.errors.append(f'{f.name}: {res["note"]}')
            else:
                st = app.engine.execute(f)
                status = st.get('status', 'done')
                r.done += 1 if status in ('done', 'dry') else 0
                r.failed += 0 if status in ('done', 'dry') else 1
                r.quarantined += st.get('quarantined', 0)
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {e}')
    r.finished = time.time()
    return r
