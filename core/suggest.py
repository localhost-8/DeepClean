import os
import time

from core import fs, procman, winapi, winregapi
from core.consts import (RUN_KEYS, SUGGEST_AUTORUN_MANY, SUGGEST_BIG_CACHE_BYTES, SUGGEST_DISK_LOW_PCT)
from core.model import Finding, human_size

NT = winapi.NT
BIG_DIRS = ('AppData/Local', 'AppData/Roaming', 'AppData/LocalLow')


def top_processes(limit=12):
    """Собрать топ процессов по CPU и по памяти (без защищённых).

    Берёт снапшот procman.snapshot() с замером CPU, исключает защищённые
    процессы. Возвращает два списка: by_cpu (сортировка по cpu_pct, затем
    по рабочему набору) и by_ram, каждый не длиннее limit.
    """
    procs = [p for p in procman.snapshot() if not p.get('protected')]
    by_cpu = sorted(procs, key=lambda p: (p.get('cpu_pct', 0.0), p.get('ws', 0)), reverse=True)[:limit]
    by_ram = sorted(procs, key=lambda p: p.get('ws', 0), reverse=True)[:limit]
    return by_cpu, by_ram


def autorun_count():
    """Посчитать суммарное число записей автозапуска в Run-ключах реестра.

    Перебирает RUN_KEYS через winregapi.enum_values; недоступные ключи
    пропускаются. Возвращает 0 на не-Windows или при полном отказе доступа.
    """
    if not NT:
        return 0
    n = 0
    for key in RUN_KEYS:
        try:
            vals = winregapi.enum_values(key) or []
        except Exception:
            continue
        n += len(vals)
    return n


def big_junk_dirs(app, limit=15, budget=60):
    """Найти тяжёлые каталоги кэшей/логов в AppData профилей.

    Сканирует AppData/Local, Roaming и LocalLow каждого профиля; в отбор
    попадают только подкаталоги с 'cache'/'temp'/'log'/'crash' в имени
    размером более 50 МиБ. Ограничения: общий бюджет budget секунд, дедлайн
    15 c на каталог, не более limit*3 кандидатов до сортировки. Возвращает
    список кортежей (путь, размер, число файлов), отсортированный по размеру.
    """
    out = []
    deadline = time.monotonic() + budget
    from core.scanutil import is_protected_dir
    for prof in app.expander.profile_paths():
        for sub in BIG_DIRS:
            root = os.path.join(prof, *sub.split('/'))
            if not os.path.isdir(fs.long_path(root)) or is_protected_dir(root):
                continue
            try:
                entries = list(os.scandir(fs.long_path(root)))
            except OSError:
                continue
            for e in entries:
                if time.monotonic() > deadline or len(out) >= limit * 3:
                    return sorted(out, key=lambda x: x[1], reverse=True)[:limit]
                try:
                    if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                        continue
                except OSError:
                    continue
                low = e.name.lower()
                if 'cache' not in low and 'temp' not in low and 'log' not in low and 'crash' not in low:
                    continue
                size, files, _, _ = fs.dir_size(e.path, deadline=time.monotonic() + 15)
                if size > 50 * 1024 * 1024:
                    out.append((e.path, size, files))
    return sorted(out, key=lambda x: x[1], reverse=True)[:limit]


def disk_low(app):
    """Найти самый заполненный диск системы.

    Обходит fs.disk_map() и считает процент свободного места; возвращает
    кортеж (буква диска, процент свободного, free, total) для диска с
    минимальным процентом либо None, если дисков нет.
    """
    worst = None
    for k, v in fs.disk_map().items():
        total = getattr(v, 'total', 0)
        free = getattr(v, 'free', 0)
        if not total:
            continue
        pct = free * 100.0 / total
        if worst is None or pct < worst[1]:
            worst = (k, pct, free, total)
    return worst


def build_suggestions(app, findings_map):
    """Сформировать персональные рекомендации по результатам сканирования.

    Анализирует findings_map по ключевым модулям: следы заражения (M61-M66,
    M28, M56), подмены hosts (M58), опасные порты (M59), объём кэшей,
    перегруженную автозагрузку (M32) и заполненность диска. Возвращает
    список словарей {'text', 'mods', 'why'}; при отсутствии проблем —
    рекомендацию профилактики (M73/M76).
    """
    out = []

    def add(text, mods=(), why=''):
        """Добавить рекомендацию в выходной список.

        Вложенный хелпер: оборачивает кортеж (текст, модули, обоснование)
        в dict с копией списка модулей, чтобы исключить мутацию аргумента.
        """
        out.append({'text': text, 'mods': list(mods), 'why': why})

    threat_mods = ('M61', 'M62', 'M64', 'M65', 'M66', 'M28', 'M56')
    threats = sum(len(findings_map.get(k, [])) for k in threat_mods)
    if threats:
        add(f'обнаружены следы заражения ({threats} объектов) — прогоните скан содержимого файлов '
            f'и аудит уязвимостей', ('M73', 'M76'), 'стилеры/персистентность/дропперы уже найдены')
    hosts_bad = [f for f in findings_map.get('M58', []) if f.action != 'report']
    if hosts_bad:
        add('hosts содержит подмены критичных доменов — примените очистку hosts (M58)', ('M58',),
            'перехват логинов/обновлений')
    ports_bad = [f for f in findings_map.get('M59', []) if f.risk == 'high']
    if ports_bad:
        add('открыты подозрительные порты — закройте их и проверите процессы-владельцы (M59)', ('M59',),
            'возможный бэкдор/C2-канал')
    cache_bytes = sum(f.size for k in ('M20', 'M21', 'M26', 'M57', 'M71') for f in findings_map.get(k, []))
    if cache_bytes >= SUGGEST_BIG_CACHE_BYTES:
        add(f'кэши занимают ~{human_size(cache_bytes)} — углубитесь: технологический мусор, скрытые каталоги, '
            f'старые версии', ('M71', 'M74', 'M72', 'M40'), 'освобождение крупнейших блоков')
    if len(findings_map.get('M32', [])) >= SUGGEST_AUTORUN_MANY:
        add('автозагрузка перегружена — отключите фоновые режимы и обновляторы', ('M50', 'M32'),
            'меньше процессов при старте = быстрая загрузка')
    worst = disk_low(app)
    if worst and worst[1] < SUGGEST_DISK_LOW_PCT:
        add(f'диск {worst[0]} заполнен ({100 - worst[1]:.0f}%) — освободите место: DISM, сжатие, дубликаты',
            ('M07', 'M34', 'M43', 'M48'), f'свободно {human_size(worst[2])}')
    if not out:
        add('система в хорошем состоянии — профилактика: скан содержимого и аудит CVE/CWE', ('M73', 'M76'),
            'регулярная проверка')
    return out


def load_findings(app):
    """Собрать Finding-и модуля M75 (нагрузка и рекомендации, только отчёт).

    Формирует записи process_cpu (топ-10 по CPU), process_ram (топ-5 по
    памяти), сводку автозагрузки (риск medium при перегрузе) и тяжёлые
    каталоги кэшей из big_junk_dirs. Все Finding с action='report' — данные
    только для анализа, без изменений. Возвращает список Finding.
    """
    m = 'M75'
    out = []
    by_cpu, by_ram = top_processes()
    for p in by_cpu[:10]:
        out.append(Finding(module=m, kind='process_cpu', target=str(p.get('exe') or p.get('name', '')),
                           name=p.get('name', ''), size=int(p.get('ws', 0)),
                           risk='low', action='report',
                           detail=f'CPU {p.get("cpu_pct", 0.0):5.1f}% · RAM {human_size(p.get("ws", 0))} · PID {p.get("pid")}'))
    for p in by_ram[:5]:
        out.append(Finding(module=m, kind='process_ram', target=str(p.get('exe') or p.get('name', '')),
                           name=p.get('name', ''), size=int(p.get('ws', 0)),
                           risk='low', action='report',
                           detail=f'RAM {human_size(p.get("ws", 0))} · CPU {p.get("cpu_pct", 0.0):5.1f}% · PID {p.get("pid")}'))
    n_auto = autorun_count()
    if n_auto:
        out.append(Finding(module=m, kind='startup', target='autorun', name='Автозагрузка',
                           risk='low' if n_auto < SUGGEST_AUTORUN_MANY else 'medium', action='report',
                           detail=f'{n_auto} записей автозапуска (Run-ключи)'))
    for path, size, files in big_junk_dirs(app):
        out.append(Finding(module=m, kind='dir', target=path, name=os.path.basename(path), size=size,
                           count=files, risk='low', action='report',
                           detail=f'тяжёлый каталог кэшей: {human_size(size)}, {files} файлов'))
    return out
