import os
import time

from core import fs, winapi
from core.model import Finding, human_size
from modules.apps import installed_products

NT = winapi.NT
FOOTPRINT_MIN = 300 * 2**20
RAM_MIN = 200 * 2**20
CPU_MIN = 5.0


def scan_heavy_programs(app):
    """Найти тяжёлые программы: место на диске и потребление ресурсов (M49).

    Объединяет результаты _footprint (установленные продукты крупнее
    FOOTPRINT_MIN) и _runtime (процессы с RAM/CPU выше порогов).
    Все находки только action='report' — удаление и выгрузка выполняются
    в разделе диагностики пользователем.
    """
    m = 'M49'
    out = []
    out.extend(_footprint(app, m))
    out.extend(_runtime(app, m))
    return out


def _footprint(app, m):
    """Оценить дисковый след установленных продуктов.

    При наличии каталога установки размер измеряется fs.dir_size
    (с дедлайном 30 с) и защищённые каталоги пропускаются; иначе берётся
    заявленный размер из деинсталлятора. Возвращает находки-отчёты
    только по продуктам крупнее FOOTPRINT_MIN, без удаления.
    """
    out = []
    if not NT:
        return out
    prods = installed_products(app)
    measured = []
    for p in prods:
        loc = (p.get('location') or '').strip('"')
        if not loc or not os.path.isdir(fs.long_path(loc)):
            est = int(p.get('size') or 0) * 1024
            if est > FOOTPRINT_MIN:
                out.append(Finding(module=m, kind='product', target=p['key'], name=p['name'], size=est,
                                   risk='low', action='report', extra={'product': p},
                                   detail=f"заявлено ~{human_size(est)} ({p.get('publisher', '')[:40]})"))
            continue
        if scanutil_protected(loc):
            continue
        size, files, _, _ = fs.dir_size(loc, deadline=time.monotonic() + 30)
        if size > FOOTPRINT_MIN:
            measured.append((size, p))
    measured.sort(key=lambda x: -x[0])
    for size, p in measured[:40]:
        out.append(Finding(module=m, kind='product', target=p['key'], name=p['name'], size=size,
                           risk='low', action='report', extra={'product': p},
                           detail=f"каталог установки {human_size(size)}: {p.get('location', '')[:70]}"))
    if measured:
        total = sum(s for s, _ in measured)
        out.append(Finding(module=m, kind='report', target='products', name='Суммарный след', action='report',
                           detail=f'топ-{min(len(measured), 40)} продуктов занимают ~{human_size(total)}; '
                                  f'управление — раздел диагностики (процессы/удаление)'))
    return out


def scanutil_protected(path):
    """Проверить через core.scanutil, является ли каталог защищённым.

    Обёртка над is_protected_dir: системные и служебные каталоги
    исключаются из измерения и любой очистки.
    """
    from core.scanutil import is_protected_dir
    return is_protected_dir(path)


def _runtime(app, m):
    """Найти процессы с высоким потреблением RAM и CPU.

    Снимок procman.snapshot агрегируется по имени exe (защищённые
    процессы пропускаются); в отчёт попадают группы RAM >= RAM_MIN
    и CPU >= CPU_MIN. Действия не выполняются — только report
    с PID для диагностики.
    """
    if not NT:
        return []
    from core.procman import snapshot
    out = []
    by_exe = {}
    for p in snapshot(interval=0.3):
        if p['protected'] or not p['name']:
            continue
        key = p['name'].lower()
        rec = by_exe.setdefault(key, {'name': p['name'], 'ws': 0, 'cpu': 0.0, 'pids': [], 'exe': p['exe']})
        rec['ws'] += p['ws']
        rec['cpu'] += p['cpu_pct']
        rec['pids'].append(p['pid'])
    heavy_ram = sorted(by_exe.values(), key=lambda r: -r['ws'])[:12]
    for rec in heavy_ram:
        if rec['ws'] < RAM_MIN:
            continue
        out.append(Finding(module=m, kind='process', target=rec['exe'] or rec['name'], name=rec['name'],
                           risk='low', action='report', count=len(rec['pids']),
                           extra={'pids': rec['pids']},
                           detail=f"RAM {human_size(rec['ws'])} в {len(rec['pids'])} процессах — "
                                  f"приостановка/выгрузка в разделе диагностики"))
    heavy_cpu = sorted(by_exe.values(), key=lambda r: -r['cpu'])[:8]
    for rec in heavy_cpu:
        if rec['cpu'] < CPU_MIN:
            continue
        out.append(Finding(module=m, kind='process', target=rec['exe'] or rec['name'], name=rec['name'],
                           risk='low', action='report', count=len(rec['pids']),
                           extra={'pids': rec['pids']},
                           detail=f"CPU ~{rec['cpu']:.0f}% — снизить приоритет или выгрузить"))
    return out
