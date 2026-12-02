import subprocess
import time

from core import oemclean, winapi
from core.model import ActionResult, Finding

NT = winapi.NT
OEM_LIMIT = 80
UNINSTALL_TIMEOUT = 900


def scan_oem(app):
    """Найти предустановленное OEM-ПО и вернуть список Finding (M54).

    Классификацию выполняет oemclean.classify_products: продукты
    Microsoft, драйверы, рантаймы и DeepClean остаются (итоговая
    Finding-сводка 'Оставлено'), остальное помечается action='oem_uninstall'
    с тихой командой удаления; без тихой команды — только отчёт.
    Список ограничен OEM_LIMIT.
    """
    m = 'M54'
    out = []
    keep, remove = oemclean.classify_products(app)
    for p, reason in remove[:OEM_LIMIT]:
        cmd = oemclean.quiet_cmd(p)
        out.append(Finding(module=m, kind='product', target=p['key'], name=p['name'],
                           size=int(p.get('size') or 0) * 1024, risk='high', action='oem_uninstall',
                           extra={'cmd': cmd, 'product': p},
                           detail=f'{reason}; издатель: {str(p.get("publisher", ""))[:40] or "неизвестен"}'
                                  + ('' if cmd else '; НЕТ тихой команды — только отчёт')))
    out.append(Finding(module=m, kind='report', target='oem', name='Оставлено', action='report',
                       count=len(keep),
                       detail=f'{len(keep)} продуктов оставлено: Microsoft, драйверы, рантаймы, DeepClean'))
    return out


def clean_oem(app, findings):
    """Тихо удалить OEM-продукты по находкам M54.

    Запускает сохранённую в extra команду удаления с таймаутом
    UNINSTALL_TIMEOUT и без вывода окна; продукты без команды
    пропускаются, в dry_run удаление не выполняется. Освобождённое
    место суммируется в ActionResult.freed.
    """
    r = ActionResult(module='M54', name='OEM и сторонний мусор')
    r.started = time.time()
    n = 0
    for f in findings:
        r.total += 1
        n += 1
        app.progress.update(n, len(findings), f.name[:48])
        if f.action != 'oem_uninstall':
            r.done += 1
            continue
        if app.dry_run:
            r.done += 1
            continue
        cmd = (f.extra or {}).get('cmd')
        if not cmd:
            r.skipped += 1
            continue
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=UNINSTALL_TIMEOUT,
                                  creationflags=0x08000000 if NT else 0)
            if proc.returncode == 0:
                r.done += 1
                r.freed += f.size
            else:
                r.failed += 1
                r.errors.append(f'{f.name}: rc={proc.returncode}')
        except subprocess.TimeoutExpired:
            r.failed += 1
            r.errors.append(f'{f.name}: таймаут {UNINSTALL_TIMEOUT} c')
        except OSError as e:
            r.failed += 1
            r.errors.append(f'{f.name}: {e}')
    r.finished = time.time()
    return r
