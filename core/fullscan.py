"""Расширенное полное сканирование DeepClean.

Запускает модули M01-M87 и M90-M94 (монитор M88 и аудит приложений M89 —
интерактивные/медовые, в полный прогон не входят) в режиме анализа без
изменений, группирует находки по 10 секциям (безопасность, сеть, браузеры,
кэши, мусор, обновления, система, диск, приложения, диагностика), печатает
сводный отчёт с топ-находками и рекомендациями глубокой очистки,
поддерживает экспорт в JSON.

CLI: python DeepClean.py --full-scan [--out report.json]
Очистка после анализа: python DeepClean.py --modules <ключи> --dry-run / --yes
"""

import time

from core.model import human_size

FULLSCAN_SECTIONS = (
    ('Безопасность и угрозы', ('M28', 'M29', 'M30', 'M32', 'M52', 'M56', 'M61', 'M62', 'M63',
                               'M64', 'M65', 'M66', 'M67', 'M69', 'M73', 'M76', 'M86',
                               'M90', 'M91', 'M92', 'M94', 'M95')),
    ('Сеть', ('M25', 'M58', 'M59', 'M60', 'M79')),
    ('Браузеры и веб', ('M20', 'M41', 'M46', 'M47', 'M68', 'M77')),
    ('Кэши приложений', ('M10', 'M21', 'M23', 'M24', 'M26', 'M71')),
    ('Мусор и следы', ('M01', 'M02', 'M03', 'M11', 'M13', 'M14', 'M15', 'M16', 'M17', 'M18',
                       'M19', 'M27', 'M53', 'M57', 'M70', 'M82', 'M93')),
    ('Обновления и версии', ('M04', 'M05', 'M06', 'M07', 'M08', 'M09', 'M12', 'M40', 'M72')),
    ('Система и компоненты', ('M22', 'M31', 'M33', 'M34', 'M35', 'M42', 'M45', 'M50', 'M51',
                              'M54', 'M55', 'M78', 'M81', 'M85')),
    ('Диск и файлы', ('M43', 'M48', 'M74', 'M83', 'M87')),
    ('Приложения и программы', ('M36', 'M37', 'M38', 'M39', 'M49', 'M80', 'M84')),
    ('Диагностика и память', ('M44', 'M75')),
)


def section_of(mod_key):
    """Определить секцию отчёта для ключа модуля mod_key.

    Ищет mod_key в FULLSCAN_SECTIONS и возвращает заголовок секции;
    при отсутствии — 'Прочее'.
    """
    for title, keys in FULLSCAN_SECTIONS:
        if mod_key in keys:
            return title
    return 'Прочее'


def full_scan_mods(app, allow_highrisk=False):
    """Все модули, доступные при текущих правах (opt-in только с allow_highrisk).

    Отбрасывает admin-модули без прав администратора и opt_in-модули без
    флага; возвращает кортеж (список модулей для запуска, список ключей
    пропущенных модулей).
    """
    from modules import MODULES
    mods = []
    skipped = []
    for m in MODULES:
        if m['admin'] and not app.admin:
            skipped.append(m['key'])
            continue
        if m['opt_in'] and not allow_highrisk:
            skipped.append(m['key'])
            continue
        mods.append(m)
    return mods, skipped


def run_full_scan(app, allow_highrisk=False):
    """Полный анализ без изменений. → (findings_map, errors, skipped).

    Прогоняет все доступные модули через app.analyze (dry-run, правок
    системы нет) и добавляет в findings_map ключ '_elapsed' с временем
    выполнения в секундах.
    """
    mods, skipped = full_scan_mods(app, allow_highrisk)
    t0 = time.time()
    findings_map, errors = app.analyze(mods)
    findings_map['_elapsed'] = round(time.time() - t0, 2)
    return findings_map, errors, skipped


def section_stats(findings_map):
    """Посчитать агрегированную статистику по секциям полного сканирования.

    Для каждой секции: число находок, суммарный размер, счётчики риска
    high/medium и объём удаляемого (action=='delete'). Возвращает список словарей.
    """
    stats = []
    for title, keys in FULLSCAN_SECTIONS:
        items = [f for k in keys for f in findings_map.get(k, [])]
        stats.append({
            'title': title, 'mods': list(keys),
            'count': len(items), 'size': sum(f.size for f in items),
            'high': sum(1 for f in items if f.risk == 'high'),
            'medium': sum(1 for f in items if f.risk == 'medium'),
            'deletable': sum(f.size for f in items if f.action == 'delete'),
        })
    return stats


def print_full_report(app, findings_map, errors, skipped=(), out_path=None, top=20):
    """Напечатать сводный отчёт полного сканирования в консоль.

    Выводит таблицу секций (объекты/размер/риск/удаляемо), топ-N крупнейших
    удаляемых объектов, высокорисковые наблюдения, ошибки модулей, рекомендации
    build_suggestions (сбои изолируются) и подсказку команды очистки.
    При заданном out_path вызывает export_full_json. Возвращает 0.
    """
    elapsed = findings_map.pop('_elapsed', 0) if isinstance(findings_map.get('_elapsed'), (int, float)) else 0
    print('\n=== DeepClean: расширенное полное сканирование ===')
    if skipped:
        print('Пропущено (нет прав/opt-in): ' + ', '.join(skipped))
    stats = section_stats(findings_map)
    print(f'\n{"Секция":32} {"Объектов":>8} {"Размер":>10} {"!высокий":>9} {"*средний":>9} {"К удалению":>12}')
    print('-' * 92)
    total = 0
    total_size = 0
    total_deletable = 0
    for s in stats:
        total += s['count']
        total_size += s['size']
        total_deletable += s['deletable']
        print(f"{s['title']:32} {s['count']:>8} {human_size(s['size']):>10} "
              f"{s['high']:>9} {s['medium']:>9} {human_size(s['deletable']):>12}")
    print('-' * 92)
    print(f'ИТОГО: {total} объектов, ~{human_size(total_size)}, из них удаляемо ~{human_size(total_deletable)}'
          + (f' · время: {elapsed} c' if elapsed else ''))

    deletable = [f for fs_ in findings_map.values() for f in fs_ if f.action == 'delete' and f.size > 0]
    deletable.sort(key=lambda f: -f.size)
    if deletable:
        print(f'\nТоп-{top} крупнейших удаляемых объектов:')
        for f in deletable[:top]:
            mark = '!' if f.risk == 'high' else ('*' if f.risk == 'medium' else ' ')
            print(f'  {mark} {human_size(f.size):>10}  [{f.module}] {str(f.target)[-70:]}')

    suspects = [f for fs_ in findings_map.values() for f in fs_
                if f.risk == 'high' and f.action in ('report', 'quarantine')]
    if suspects:
        print(f'\nВысокорисковые наблюдения (требуют внимания): {len(suspects)}')
        for f in suspects[:15]:
            print(f'  ! [{f.module}] {str(f.target)[:70]} — {f.detail[:80]}')

    if errors:
        print('\nОшибки модулей: ' + ', '.join(f'{k}: {str(v)[:60]}' for k, v in errors.items()))

    try:
        from core.suggest import build_suggestions
        sugg = build_suggestions(app, findings_map)
        if sugg:
            print('\nРекомендации глубокой очистки:')
            for i, s in enumerate(sugg, 1):
                mods_txt = ', '.join(s.get('mods', []))
                print(f'  {i}. {s["text"]} [{mods_txt}]')
    except Exception:
        pass

    keys_with_findings = [k for k, v in findings_map.items() if v]
    print('\nОчистка: python DeepClean.py --modules ' + ','.join(keys_with_findings[:20])
          + (' …' if len(keys_with_findings) > 20 else '') + ' --dry-run   (затем --yes)')
    if out_path:
        export_full_json(out_path, findings_map, errors, skipped)
        print('Экспорт JSON: ' + str(out_path))
    return 0


def export_full_json(path, findings_map, errors, skipped=()):
    """Экспортировать результаты полного сканирования в JSON-файл path.

    Сохраняет метку времени, статистику секций, ошибки, пропущенные модули
    и находки (до 2000 на модуль, без '_elapsed'). Файл пишется в UTF-8 с
    ensure_ascii=False и indent=1. Возвращает path.
    """
    import json
    data = {
        'generated': time.strftime('%Y-%m-%d %H:%M:%S'),
        'sections': section_stats(findings_map),
        'errors': {k: str(v) for k, v in (errors or {}).items()},
        'skipped': list(skipped or ()),
        'modules': {
            k: [
                {'module': f.module, 'kind': f.kind, 'target': f.target, 'name': f.name,
                 'size': f.size, 'count': f.count, 'risk': f.risk, 'action': f.action,
                 'detail': f.detail}
                for f in findings[:2000]
            ]
            for k, findings in findings_map.items() if k != '_elapsed'
        },
    }
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    return path
