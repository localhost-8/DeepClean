"""Умный браузер DeepClean (v3.8.16): умная система вместо dir.

Прежний браузер показывал «dir с размерами» — длинный сырой список, в
котором человек сам ищет, что важно. Теперь система делает это за него:

- УМНЫЙ СБОР: параллельный замер детей каталога (core/diskan.child_sizes,
  пул потоков) + свежесть (mtime) + тип/категория каждой записи — все
  данные собираются за один проход;
- УМНОЕ РАСПРЕДЕЛЕНИЕ: каждая запись классифицируется по категории
  (системное, мусор, установщики, архивы, образы, видео, ВМ, исходники,
  ИИ-модели, дампы/логи) — вместо сырого списка получается карта диска;
- УМНОЕ ВЫДЕЛЕНИЕ: вместо долгой прокрутки — подсветка проблем и умная
  сортировка (рекомендованное к очистке сверху, затем «взгляните», затем
  остальное), сводные итоги по категориям и подсказка автопилота;
- УМНОЕ РЕШЕНИЕ (autopilot_pick): система сама определяет безопасные к
  удалению записи (мусор, дампы, старые установщики) и предлагает план
  одним подтверждением — «всё определено за человека»;
- ГРАНИЦА БЕЗОПАСНОСТИ: системные каталоги, исходники, .git, видео, ВМ
  и образы НИКОГДА не попадают в авто-выбор — их можно только осмотреть
  или удалить вручную с явным подтверждением.

Модуль — чистая логика (rows → rows/lines), не печатает и не удаляет:
консольный поток core/diag.py и окно core/gui.py используют его вместе,
двигатель удаления один (движок продукта с разблокировкой процессов).
"""

import os
import time

from core import diskan, fs
from core.model import human_size
from core.scanutil import is_protected_dir

# ── категории (умное распределение записей) ────────────────────────────────

CATEGORY_TITLES = {
    'system': 'системное',
    'junk': 'мусор',
    'installer': 'установщик',
    'archive': 'архив',
    'image': 'образ',
    'video': 'видео',
    'vm': 'виртуальные машины',
    'dev': 'исходники/проекты',
    'ai': 'ИИ-модели',
    'dump': 'дампы и логи',
    'normal': 'обычное',
}

# «что делать» системой: never — не авто-удалять никогда (граница
# безопасности), ask — можно удалить, спросив, clean — безопасно чистить
ADVICE_TITLES = {
    'never': '',
    'ask': 'можно удалить, если уже не нужно',
    'clean': 'рекомендовано к очистке',
}

_DIR_CATEGORIES = (
    (('windows', 'program files', 'program files (x86)', 'programdata',
      'users', '$recycle.bin', 'system volume information', 'perflogs',
      'recovery', 'appdata', 'application data',
      'documents and settings'), 'system', 'never'),
    (('temp', 'tmp', 'old', '_old', 'backup', 'backups', 'cache',
      'caches', 'crashdumps', 'crash dumps', 'minidump', 'dumps',
      'windows.old', 'prefetch'), 'junk', 'clean'),
    (('setup', 'install', 'installer', 'installers', 'dist', 'distrib',
      'redist', 'downloads'), 'installer', 'ask'),
    (('video', 'videos', 'movies', 'films', 'кино', 'сериалы'), 'video', 'never'),
    (('vm', 'vms', 'vmware', 'virtualbox', 'vbox', 'hyper-v', 'hyperv',
      'qemu', 'docker', 'вм'), 'vm', 'never'),
    (('git', 'projects', 'project', 'workspace', 'src', 'www', 'dev',
      'repo', 'repos', 'node_modules', 'target', 'build', '__pycache__',
      '.git', '.venv', 'venv', 'sources', 'source'), 'dev', 'never'),
    (('ai', 'llm', 'models', 'checkpoints', 'lora', 'comfyui',
      'stable-diffusion'), 'ai', 'never'),
)

_FILE_CATEGORIES = (
    (('.dmp', '.mdmp', '.dump', '.hdmp'), 'dump', 'clean'),
    (('.tmp', '.temp', '.old', '.bak', '.err', '.log', '.etl', '.gid',
      '.~mp', '.wbk', '.xlk', '.asd'), 'dump', 'clean'),
    (('.exe', '.msi', '.msix', '.msu'), 'installer', 'ask'),
    (('.iso', '.img'), 'image', 'ask'),
    (('.zip', '.rar', '.7z', '.tar', '.gz', '.bz2', '.xz', '.cab'), 'archive', 'ask'),
    (('.vhd', '.vhdx', '.vmdk', '.vdi', '.qcow2'), 'vm', 'never'),
    (('.mp4', '.mkv', '.avi', '.mov', '.wmv', '.flv', '.webm', '.m4v'),
     'video', 'never'),
)

BIG_GB = 10.0          # отметка «крупное» — от 10 ГБ
STALE_DAYS = 365       # отметка «залежалось» — от года без изменений
STALE_BIG = 1024 ** 3   # …и от 1 ГБ размером
INSTALLER_BIG = 200 * 1024 ** 2  # установщик-файл отмечается от 200 МБ


def classify(name, is_dir=True):
    """Категория записи по имени: (ключ, «что делать»).

    Каталоги — по точным именам (windows/temp/setup/video/…), файлы — по
    расширению (дампы/установщики/архивы/образы/видео). Системные имена
    узнаются в любом регистре. Возвращает ('normal', 'never') для всего
    нераспознанного — обычные данные, система их не трогает сама.
    """
    low = str(name or '').strip().lower()
    if is_dir:
        for names, cat, advice in _DIR_CATEGORIES:
            if low in names:
                return cat, advice
        return 'normal', 'never'
    ext = os.path.splitext(low)[1]
    for exts, cat, advice in _FILE_CATEGORIES:
        if ext in exts:
            return cat, advice
    return 'normal', 'never'


def _mtime(path):
    """Время изменения записи (None, если stat не удался)."""
    try:
        return os.stat(fs.long_path(path)).st_mtime
    except OSError:
        return None


def collect(path, deadline_sec=30, now=None):
    """Умный сбор: все данные о детях каталога одним проходом.

    Параллельный замер размеров (core/diskan.child_sizes — пул потоков,
    репарсы/ссылки не пересекаются) + свежесть + категория + отметки
    проблем + рекомендация. Возвращает (rows, total): rows — список
    словарей path/name/size/is_dir/mtime/stale_days/cat/cat_title/
    marks/advice, отсортированный по убыванию размера.
    """
    now = now if now is not None else time.time()
    entries, total = diskan.child_sizes(path, deadline_sec=deadline_sec)
    rows = []
    for e in entries:
        mt = _mtime(e['path'])
        stale = int((now - mt) / 86400) if mt else 0
        cat, advice = classify(e['name'], e['is_dir'])
        if e['is_dir'] and is_protected_dir(e['path']):
            cat, advice = 'system', 'never'
        row = dict(e)
        row['mtime'] = mt
        row['stale_days'] = stale
        row['cat'] = cat
        row['cat_title'] = CATEGORY_TITLES.get(cat, cat)
        row['marks'] = []
        row['advice'] = advice
        rows.append(row)
    mark_rows(rows, now=now)
    return rows, total


def mark_rows(rows, now=None):
    """Умное выделение: отметки проблем и рекомендации в каждом row.

    «СИСТЕМА» — трогать нельзя; «МУСОР/ДАМПЫ» — безопасно чистить;
    «УСТАНОВЩИК» — большой установочный файл вне системных мест;
    «ОБРАЗ» — iso/архив; «ЗАЛЕЖАЛОСЬ N дн» — от года без изменений и
    крупный; «КРУПНОЕ» — от 10 ГБ. Отметки показываются в списке и
    двигают запись вверх в умной сортировке. Идемпотентно.
    """
    now = now if now is not None else time.time()
    for r in rows:
        marks = []
        if r.get('cat') == 'system':
            marks.append('СИСТЕМА')
        if r.get('cat') == 'junk':
            marks.append('МУСОР')
        if r.get('cat') == 'dump':
            marks.append('ДАМПЫ/ЛОГИ')
        if (not r.get('is_dir') and r.get('cat') == 'installer'
                and r.get('size', 0) >= INSTALLER_BIG):
            marks.append('УСТАНОВЩИК')
        if r.get('cat') in ('image', 'archive') and r.get('size', 0) >= 1024 ** 3:
            marks.append('ОБРАЗ/АРХИВ')
        if r.get('stale_days', 0) >= STALE_DAYS and r.get('size', 0) >= STALE_BIG:
            marks.append('ЗАЛЕЖАЛОСЬ {} дн'.format(r['stale_days']))
        if r.get('size', 0) >= int(BIG_GB * 1024 ** 3):
            marks.append('КРУПНОЕ')
        if r.get('is_dir') and r.get('cat') == 'vm':
            marks.append('ВМ')
        # каталог-установщик, который год не трогали, — пометить явно
        if (r.get('is_dir') and r.get('cat') == 'installer'
                and r.get('stale_days', 0) >= STALE_DAYS):
            marks.append('СТАРЫЙ УСТАНОВЩИК')
        r['marks'] = marks
    return rows


def category_totals(rows):
    """Сводка по категориям: {категория: [байт, количество]} (умный итог)."""
    out = {}
    for r in rows:
        cat = r.get('cat', 'normal')
        acc = out.setdefault(cat, [0, 0])
        acc[0] += r.get('size', 0)
        acc[1] += 1
    return out


def summary_line(rows):
    """Одна строка умных итогов: «мусор 2.1 ГБ · установщики 12 ГБ · …»."""
    totals = category_totals(rows)
    order = ['junk', 'dump', 'installer', 'archive', 'image', 'video',
             'vm', 'dev', 'ai', 'system', 'normal']
    parts = []
    for cat in order:
        if cat in totals:
            size, n = totals[cat]
            if size:
                parts.append('{} {} ({})'.format(
                    CATEGORY_TITLES.get(cat, cat), human_size(size), n))
    return ' · '.join(parts) if parts else 'пусто'


def smart_order(rows):
    """Умная сортировка: рекомендованное к очистке сверху, затем «взгляните»
    (спорные: установщики/архивы/залежавшееся), затем остальное по размеру."""
    rank = {'clean': 0, 'ask': 1, 'never': 2}

    def key(r):
        marked = 1 if r.get('marks') else 0
        return (rank.get(r.get('advice', 'never'), 2), -marked,
                -r.get('size', 0))

    return sorted(rows, key=key)


def autopilot_pick(rows, cap=20):
    """Умное решение за человека: безопасные к удалению записи.

    Берёт ТОЛЬКО однозначное (advice == 'clean'): мусор, дампы, логи,
    старые бэкапы — системное, видео, ВМ, исходники, .git и ИИ-модели
    НИКОГДА не выбираются автоматически. Возвращает (picked, bytes) —
    план автопилота для одного подтверждения человеком.
    """
    picked = [r for r in rows if r.get('advice') == 'clean']
    picked.sort(key=lambda r: -r.get('size', 0))
    picked = picked[:cap]
    total = sum(r.get('size', 0) for r in picked)
    return picked, total


def render(rows, total, limit=60, grouped=True):
    """Умный показ вместо dir: строки и порядок показа.

    Возвращает (lines, shown): lines — готовые строки для печати/GUI,
    shown — строки-словари В ПОРЯКЕ показа; номер строки i соответствует
    shown[i-1]. Сгруппированный показ: «РЕКОМЕНДОВАНО К ОЧИСТКЕ» (мусор/
    дампы с итогом), «ПРИСМОТРИТЕСЬ» (установщики/архивы/залежавшееся),
    «ОСТАЛЬНОЕ» — иначе единый список по умной сортировке. Отметки
    выводятся в строке — проблема видна сразу, без долгого поиска.
    """
    shown = smart_order(rows)[:limit]
    lines = []

    def _fmt(r, i):
        kind = '<DIR> ' if r.get('is_dir') else '      '
        marks = (' [' + ' | '.join(r['marks']) + ']') if r.get('marks') else ''
        return '{:>3}. {:>11}  {}{}{} — {}'.format(
            i, human_size(r.get('size', 0)), kind, r.get('name', ''), marks,
            r.get('cat_title', ''))

    if grouped:
        clean = [r for r in shown if r.get('advice') == 'clean']
        ask = [r for r in shown if r.get('advice') == 'ask']
        rest = [r for r in shown if r.get('advice') == 'never']
        i = 1
        if clean:
            lines.append('РЕКОМЕНДОВАНО К ОЧИСТКЕ — {} {}:'.format(
                len(clean), human_size(sum(r['size'] for r in clean))))
            for r in clean:
                lines.append(_fmt(r, i))
                i += 1
        if ask:
            lines.append('ПРИСМОТРИТЕСЬ — можно удалить, если не нужно:')
            for r in ask:
                lines.append(_fmt(r, i))
                i += 1
        lines.append('ОСТАЛЬНОЕ (по размеру):')
        for r in rest:
            lines.append(_fmt(r, i))
            i += 1
    else:
        for i, r in enumerate(shown, 1):
            lines.append(_fmt(r, i))
    hidden = len(rows) - len(shown)
    if hidden > 0:
        lines.append('... и ещё {} записей (поиск: s ИМЯ)'.format(hidden))
    return lines, shown
