from core import suggest, winapi
from core.model import Finding, human_size

NT = winapi.NT


def scan_system_load(app):
    """Собрать анализ загрузки системы и рекомендации (M75, только report).

    Объединяет находки suggest.load_findings (текущая нагрузка)
    и рекомендации из _suggestion_findings на основе данных M57/M20.
    Ничего не очищает — служит ориентиром для выбора модулей.
    """
    m = 'M75'
    out = []
    out.extend(suggest.load_findings(app))
    out.extend(_suggestion_findings(app, m))
    return out


def _suggestion_findings(app, m):
    """Сформировать Finding-рекомендации по данным глубокого мусора.

    Собирает находки deepjunk (M57) и caches (M20), передаёт их
    в suggest.build_suggestions и оборачивает результат в отчётные
    Finding с текстом, модулями и обоснованием.
    """
    from core.consts import VERSION
    findings_map = {}
    try:
        from modules import deepjunk, caches
        findings_map['M57'] = deepjunk.scan_deep_junk(app)[:200]
        findings_map['M20'] = caches.scan_junk_segments(app)[:200]
    except Exception:
        pass
    sugg = suggest.build_suggestions(app, findings_map)
    out = [Finding(module=m, kind='meta', target='DeepClean ' + VERSION, name='Сводка',
                   risk='low', action='report', detail='что нагружает систему и рекомендации ниже')]
    for i, s in enumerate(sugg, 1):
        mods = ', '.join(s.get('mods', []))
        out.append(Finding(module=m, kind='suggestion', target=mods, name=f'Рекомендация {i}',
                           risk='low', action='report', detail=f'{s["text"]} [{mods}] ({s["why"]})'))
    return out


def print_load_report(app):
    """Напечатать отчёт «что нагружает систему» в консоль.

    Показывает топ процессов по CPU/RAM, число записей автозагрузки,
    тяжёлые каталоги кэшей, самый заполненный диск и рекомендации
    по модулям. Возвращает 0.
    """
    from core import suggest as sg
    print(f'\n=== DeepClean: что нагружает систему ===')
    by_cpu, by_ram = sg.top_processes()
    if by_cpu:
        print(f'\nТоп процессов по CPU:')
        for p in by_cpu:
            print(f'  {p.get("cpu_pct", 0.0):5.1f}%  {human_size(p.get("ws", 0)):>10}  '
                  f'{p.get("name", "?")} (PID {p.get("pid")})')
    else:
        print('\nТоп процессов по CPU: нет данных (только Windows).')
    if by_ram:
        print(f'\nТоп процессов по RAM:')
        for p in by_ram:
            print(f'  {human_size(p.get("ws", 0)):>10}  CPU {p.get("cpu_pct", 0.0):5.1f}%  '
                  f'{p.get("name", "?")} (PID {p.get("pid")})')
    n = sg.autorun_count()
    print(f'\nАвтозагрузка (Run-ключи): {n} записей')
    print(f'\nТяжёлые каталоги кэшей:')
    dirs = sg.big_junk_dirs(app)
    if dirs:
        for path, size, files in dirs:
            print(f'  {human_size(size):>10}  {files:>7} файлов  {path}')
    else:
        print('  не найдено (>50 МБ)')
    worst = sg.disk_low(app)
    if worst:
        print(f'\nНаиболее заполненный диск: {worst[0]} — свободно {worst[1]:.0f}% ({human_size(worst[2])})')
    print(f'\nРекомендации глубокой очистки:')
    for i, s in enumerate(sg.build_suggestions(app, {}), 1):
        mods = ', '.join(s.get('mods', []))
        print(f'  {i}. {s["text"]} [{mods}]')
    print(f'\nЗапуск: python DeepClean.py --modules <ключи> · smart: python DeepClean.py --smart --yes')
    return 0
