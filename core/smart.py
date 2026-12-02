import time

from core import fs, ransom
from core.consts import SMART_EXCLUDE, SMART_EXCLUDE_NOTES
from core.model import human_size

WATCH_TEMP_AGE_SEC = 1800


def smart_mods():
    """Вернуть список модулей для умной чистки (без исключённых SMART_EXCLUDE).

    Вызывается автопилотом core/brain.py; исключённые модули (медленные,
    опасные или работающие иначе) заданы в core.consts.SMART_EXCLUDE.
    Возвращает список словарей описаний модулей.
    """
    from modules import MODULES
    return [m for m in MODULES if m['key'] not in SMART_EXCLUDE]


def prepass(app):
    """Предпроход умной чистки: поведенческая защита до сканирования.

    Вызывается автопилотом core/brain.py до основных модулей. Логирует
    примечания по исключённым модулям, затем детектит шифровальщиков
    (ransom.detect) и стилеров (ransom.stealer_processes); при включённой
    настройке ransom_auto и не-dry-run угрозы с auto=True нейтрализуются
    сразу, иначе только попадают в отчёт. Возвращает словарь с ключами
    killed (список кортежей имя/pid/результат), reported и notes.
    """
    out = {'killed': [], 'reported': [], 'notes': []}
    for key in SMART_EXCLUDE:
        out['notes'].append(f'M{key[1:]}: {SMART_EXCLUDE_NOTES.get(key, "")}')
    auto = bool(app.settings.get('ransom_auto', True))
    threats = ransom.detect(app)
    for t in threats:
        if t.get('auto') and auto and not app.dry_run:
            res = ransom.neutralize(app, t)
            out['killed'].append((t['name'], t['pid'], res))
        else:
            out['reported'].append(t)
    for p in ransom.stealer_processes(app):
        if p.get('auto') and auto and not app.dry_run:
            res = ransom.neutralize(app, p)
            out['killed'].append((p['name'], p['pid'], res))
        else:
            out['reported'].append(p)
    return out


def watch_once(app):
    """Один цикл мониторинга: детект угроз + чистка temp + системный монитор.

    Запускает ransom.detect и нейтрализует автоугрозы (если ransom_auto
    и НЕ dry_run — v3.7.4: раньше нейтрализация выполнялась даже в
    сухом режиме, что противоречило контракту dry_run и было опасно
    в тестах), затем удаляет файлы из временных корней старше
    WATCH_TEMP_AGE_SEC (30 минут, глубина 3, дедлайн 20 с) — удаление
    также уважает dry_run.

    v3.7.6 (полноценный мониторинг): поверх базового контура работает
    системный монитор M88 (modules.monitor.monitor_watch_cycle) — слежение
    за изменением hosts (хэш между тактами), фейками критичных процессов
    (csrss вне System32), политиками винлокеров и подозрительными службами;
    состояние между тактами хранится в app._monitor_state. Сбой монитора
    изолирован и не ломает базовый цикл. Возвращает словарь threats/killed/
    removed/freed/alerts/hosts_changed/fakes/policies/services.
    """
    threats = ransom.detect(app)
    killed = []
    auto = bool(app.settings.get('ransom_auto', True))
    for t in threats:
        if t.get('auto') and auto and not app.dry_run:
            ransom.neutralize(app, t)
            killed.append(f"{t['name']}:{t['pid']}")
    removed = 0
    freed = 0
    alerts = []
    hosts_changed = False
    fakes = []
    policies = []
    services = []
    # v3.7.6: системный монитор (M88) — только чтение, отдельная изоляция.
    try:
        from modules import monitor
        mon = monitor.monitor_watch_cycle(app, getattr(app, '_monitor_state', None))
        app._monitor_state = mon.get('state') or {}
        alerts = mon.get('alerts') or []
        hosts_changed = bool(mon.get('hosts_changed'))
        fakes = mon.get('fakes') or []
        policies = mon.get('policies') or []
        services = mon.get('services') or []
    except Exception:
        pass
    if app.dry_run:
        return {'threats': len(threats), 'killed': killed, 'removed': removed, 'freed': freed,
                'alerts': alerts, 'hosts_changed': hosts_changed, 'fakes': fakes,
                'policies': policies, 'services': services}
    cutoff = time.time() - WATCH_TEMP_AGE_SEC
    for root in app.expander.all_temp():
        for kind, p, sz in fs.iter_tree(root, max_depth=3, deadline=time.monotonic() + 20):
            if kind != 'file':
                continue
            try:
                if fs.file_mtime(p) < cutoff and fs.delete_file(p):
                    removed += 1
                    freed += sz
            except OSError:
                pass
    return {'threats': len(threats), 'killed': killed, 'removed': removed, 'freed': freed,
            'alerts': alerts, 'hosts_changed': hosts_changed, 'fakes': fakes,
            'policies': policies, 'services': services}


def watch(app, interval):
    """Бесконечный режим наблюдения (guard) с периодом interval секунд.

    Цикл watch_once с выводом сводки в консоль (время, число угроз,
    нейтрализованные процессы, очищенные temp-файлы, а также состояние
    системного монитора: hosts/фейки csrss/политики винлокера/службы);
    минимум 5 секунд. v3.5: сбой одного цикла изолируется и НЕ
    останавливает мониторинг — программа не завершает себя из-за
    ошибки. Корректный выход по Ctrl+C.
    """
    interval = max(5, int(interval))
    print(f'Мониторинг DeepClean активен: проверка каждые {interval} c (Ctrl+C — выход).')
    print('Защита: шифровальщики/стилеры по поведению · чистка temp старше 30 минут · '
          'csrss/критичные процессы · винлокеры (политики) · hosts сервисов · службы.')
    errors = 0
    try:
        while True:
            try:
                rep = watch_once(app)
                errors = 0
            except KeyboardInterrupt:
                raise
            except Exception as e:
                # Изоляция сбоя цикла: мониторинг продолжается со следующим тактом.
                errors += 1
                print(f'[{time.strftime("%H:%M:%S")}] цикл упал ({type(e).__name__}: {e}) — '
                      f'мониторинг продолжается (сбоев подряд: {errors})')
                time.sleep(interval)
                continue
            stamp = time.strftime('%H:%M:%S')
            extra = f", нейтрализовано: {', '.join(rep['killed'])}" if rep['killed'] else ''
            mon_bits = []
            if rep.get('hosts_changed'):
                mon_bits.append('hosts ИЗМЕНЁН')
            if rep.get('fakes'):
                mon_bits.append(f"фейков: {len(rep['fakes'])}")
            if rep.get('policies'):
                mon_bits.append(f"политик винлокера: {len(rep['policies'])}")
            if rep.get('services'):
                mon_bits.append(f"служб: {len(rep['services'])}")
            mon = (' · монитор: ' + ', '.join(mon_bits)) if mon_bits else ' · монитор: чисто'
            print(f'[{stamp}] угроз: {rep["threats"]}{extra} · temp: -{rep["removed"]} файлов '
                  f'({human_size(rep["freed"])}){mon}')
            for a in rep.get('alerts') or []:
                print(f'          ! {a}')
            time.sleep(interval)
    except KeyboardInterrupt:
        print('\nМониторинг остановлен.')
        return 0
