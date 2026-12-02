import time

from core import ghostdev, winapi
from core.model import ActionResult, Finding

NT = winapi.NT


def scan_ghost_devices(app):
    """Найти фантомные и проблемные устройства — list[Finding] (M51).

    Через ghostdev перечисляет неактивные устройства (ghost_remove,
    risk='medium') и устройства с ошибками, кроме кодов 22/45
    (report, risk='low'). При пустом результате добавляет итоговую
    находку «Устройства чисты». Только чтение; вне Windows — пустой
    список.
    """
    m = 'M51'
    out = []
    if not NT:
        return out
    ghosts = ghostdev.enum_ghosts()
    if ghosts is None:
        ghosts = []
    for g in ghosts:
        out.append(Finding(module=m, kind='ghost', target=g['instance'], name=g.get('desc') or g['instance'],
                           risk='medium', action='ghost_remove', extra={'instance': g['instance']},
                           detail=f"фантомное устройство ({g.get('cls', '?')}): "
                                  f"{g.get('problem_text') or 'не подключено'}"))
    problems = ghostdev.enum_problem_devices()
    if problems is None:
        problems = []
    for g in problems:
        if g.get('problem') in (22, 45):
            continue
        out.append(Finding(module=m, kind='device', target=g['instance'], name=g.get('desc') or g['instance'],
                           risk='low', action='report', extra={'instance': g['instance']},
                           detail=f"проблемное устройство, код {g.get('problem')}: "
                                  f"{g.get('problem_text') or 'неизвестно'}"))
    if not out:
        out.append(Finding(module=m, kind='report', target='devices', name='Устройства чисты', action='report',
                           detail='фантомные и неизвестные устройства не найдены'))
    return out


def clean_ghost_devices(app, findings):
    """Удалить фантомные устройства и вернуть ActionResult (M51).

    ghost_remove выполняется через ghostdev.remove_device; при
    выключенной настройке auto_remove_ghosts удаление требует
    allow_highrisk, иначе skipped. Прочие находки (report) просто
    закрываются как done. dry_run — только счёт.
    """
    r = ActionResult(module='M51', name='Устройства-призраки')
    r.started = time.time()
    auto = bool(app.settings.get('auto_remove_ghosts', True))
    for f in findings:
        r.total += 1
        try:
            if f.action == 'ghost_remove':
                if app.dry_run:
                    r.done += 1
                    continue
                if not auto and not app.allow_highrisk:
                    r.skipped += 1
                    continue
                ok = ghostdev.remove_device(f.extra.get('instance') or f.target)
                r.done += 1 if ok else 0
                r.failed += 0 if ok else 1
            else:
                r.done += 1
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {e}')
    r.finished = time.time()
    return r
