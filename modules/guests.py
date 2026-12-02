import os
import time

from core import fs, guestclean, winapi
from core.model import ActionResult, Finding, human_size

NT = winapi.NT


def scan_guests(app):
    """Найти гостевые учётки, процессы и профили — list[Finding] (M55).

    Через guestclean перечисляет гостевых пользователей
    (guest_disable), их процессы (kill) и каталоги профилей (delete,
    с подсчётом размера). При пустом итоге добавляет отчётную находку
    «Гости». Только чтение.
    """
    m = 'M55'
    out = []
    for u in guestclean.guest_users():
        out.append(Finding(module=m, kind='user', target=u, name=u, risk='medium', action='guest_disable',
                           extra={'name': u}, detail='гостевая учётная запись — отключить'))
    for p in guestclean.guest_processes(app):
        out.append(Finding(module=m, kind='process', target=str(p['pid']), name=p['name'], risk='medium',
                           action='process', extra={'pid': p['pid'], 'mode': 'kill'},
                           detail=p.get('reason', 'процесс гостя')))
    for d in guestclean.guest_profile_dirs(app):
        size, files, _, _ = fs.dir_size(d, deadline=time.monotonic() + 30)
        out.append(Finding(module=m, kind='dir', target=d, name=os.path.basename(d), size=size, count=files,
                           risk='medium', action='delete', detail='профиль гостя'))
    if not out:
        out.append(Finding(module=m, kind='report', target='guests', name='Гости', action='report',
                           detail='гостевые учётки, процессы и профили не найдены'))
    return out


def clean_guests(app, findings):
    """Отключить гостевые учётки и убрать следы — ActionResult (M55).

    guest_disable выполняется через guestclean.disable_account;
    удаление процессов и профилей — движком app.engine.execute с
    агрегацией done/failed/freed. dry_run — только счёт, ошибки
    изолируются в errors.
    """
    r = ActionResult(module='M55', name='Гостевые учётки и следы')
    r.started = time.time()
    for f in findings:
        r.total += 1
        try:
            if f.action == 'guest_disable':
                if app.dry_run:
                    r.done += 1
                    continue
                ok = guestclean.disable_account(f.extra.get('name') or f.target)
                r.done += 1 if ok else 0
                r.failed += 0 if ok else 1
            else:
                st = app.engine.execute(f)
                status = st.get('status', 'done')
                r.done += 1 if status in ('done', 'dry') else 0
                r.failed += 0 if status in ('done', 'dry') else 1
                r.freed += st.get('freed', 0)
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {e}')
    r.finished = time.time()
    return r
