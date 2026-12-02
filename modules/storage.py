import hashlib
import os
import subprocess
import time

from core import fs, winapi
from core.consts import COLD_COMPRESS_ROOTS, COMPRESS_MIN_AGE_DAYS
from core.model import ActionResult, Finding, human_size
from modules.util import driver_dupes, parse_pnputil, parse_version_string, size_bucket, similarity

NT = winapi.NT


def scan_compression(app):
    """Найти «холодные» каталоги для LZX-сжатия и вернуть Finding (M34).

    Просматривает корни из COLD_COMPRESS_ROOTS (Program Files,
    ProgramData и др.); кандидаты — каталоги не моложе compression_age_days
    и крупнее 100 МиБ. Помечаются action='compress' (сжатие 40-60%),
    данные не удаляются.
    """
    age = app.settings.get('compression_age_days', COMPRESS_MIN_AGE_DAYS)
    out = []
    roots = []
    env = app.expander.build()['env']
    for name in COLD_COMPRESS_ROOTS:
        if env.get('PROGRAMFILES') and name == 'Program Files':
            roots.append(env['PROGRAMFILES'])
        elif env.get('PROGRAMFILES(X86)') and name == 'Program Files (x86)':
            roots.append(env['PROGRAMFILES(X86)'])
        elif env.get('PROGRAMDATA') and name == 'ProgramData':
            roots.append(env['PROGRAMDATA'])
        else:
            for d in app.expander.build()['drives']:
                p = os.path.join(d, name)
                if os.path.isdir(fs.long_path(p)):
                    roots.append(p)
    for root in roots:
        if not os.path.isdir(fs.long_path(root)):
            continue
        try:
            it = os.scandir(fs.long_path(root))
        except OSError:
            continue
        with it:
            for e in it:
                if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                    continue
                full = os.path.join(root, e.name)
                if (time.time() - fs.oldest_time(full)) < age * 86400:
                    continue
                size, files, dirs, trunc = fs.dir_size(full, deadline=time.monotonic() + 60)
                if size < 100 * 2**20:
                    continue
                out.append(Finding(module='M34', kind='dir', target=full, name=e.name, size=size, count=files,
                                   risk='medium', action='compress',
                                   detail=f'«холодный» каталог (не использовался {age}+ дней) — LZX-сжатие 40-60%'))
    return out


def scan_compactos(app):
    """Запросить состояние CompactOS и вернуть Finding-отчёт (M35).

    Выполняет 'compact /compactos:query'; возвращает одну находку
    report с текущим состоянием и подсказкой об обратимости через
    compact /compactos:disable.
    """
    if not NT:
        return []
    state = 'неизвестно'
    try:
        r = subprocess.run(['compact', '/compactos:query'], capture_output=True, timeout=60,
                           creationflags=0x08000000)
        state = (r.stdout or b'').decode('cp866', errors='replace').strip().replace('\r', ' ')[:200]
    except (subprocess.TimeoutExpired, OSError):
        pass
    return [Finding(module='M35', kind='report', target='CompactOS', name='CompactOS', action='report',
                    risk='medium', detail=f'текущее состояние: {state}; включение — компактное сжатие системных '
                                          f'файлов ОС (обратимо через compact /compactos:disable)')]


def clean_compactos(app, findings):
    """Включить компактное сжатие системных файлов (M35).

    Выполняется только при allow_highrisk и не в dry_run (иначе skip)
    командой 'compact /compactos:enable' с таймаутом 2 часа.
    Возвращает ActionResult с результатом операции.
    """
    r = ActionResult(module='M35', name='CompactOS')
    r.started = time.time()
    f = findings[0] if findings else None
    if f is None:
        r.finished = time.time()
        return r
    r.total = 1
    if app.dry_run or not app.allow_highrisk:
        r.skipped += 1
        r.finished = time.time()
        return r
    try:
        res = subprocess.run(['compact', '/compactos:enable'], capture_output=True, timeout=7200,
                             creationflags=0x08000000 if NT else 0)
        ok = res.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        ok = False
    r.done += 1 if ok else 0
    r.failed += 0 if ok else 1
    app.progress.info(f'CompactOS: ok={ok}')
    r.finished = time.time()
    return r


def scan_driver_store(app):
    """Найти дубли драйверов в DriverStore и вернуть Finding (M42, админ).

    Через 'pnputil /enum-drivers' получает список OEM-пакетов; старые
    версии (driver_dupes) помечаются action='exec' с командой
    'pnputil /delete-driver'. Актуальные драйверы не затрагиваются.
    """
    if not NT or not app.admin:
        return []
    try:
        r = subprocess.run(['pnputil', '/enum-drivers'], capture_output=True, timeout=180,
                           creationflags=0x08000000)
        text = (r.stdout or b'').decode('cp866', errors='replace')
    except (subprocess.TimeoutExpired, OSError):
        return []
    drivers = parse_pnputil(text)
    out = [Finding(module='M42', kind='report', target='DriverStore', name='Хранилище драйверов',
                   count=len(drivers), action='report',
                   detail=f'{len(drivers)} OEM-пакетов; очистка дублей старых версий NVIDIA/AMD/Intel и др.')]
    for d in driver_dupes(drivers):
        out.append(Finding(module='M42', kind='driver', target=d['published'], name=d['original'],
                           risk='medium', action='exec',
                           extra={'cmd': ['pnputil', '/delete-driver', d['published']], 'timeout': 300},
                           detail=f"старая версия {d.get('version', '')} ({d.get('provider', '')[:30]}) — "
                                  f"удаление {d['published']}"))
    return out


def _hash_file(path, algo='sha256', buf=1048576):
    """Посчитать хеш файла (по умолчанию sha256) блоками по 1 МиБ.

    Возвращает hex-дайджест или None при ошибке чтения
    (нет доступа, файл занят/удалён).
    """
    h = hashlib.new(algo)
    try:
        with open(fs.long_path(path), 'rb') as f:
            while True:
                b = f.read(buf)
                if not b:
                    break
                h.update(b)
        return h.hexdigest()
    except OSError:
        return None


def _dedup_candidates(app, roots):
    """Собрать группы файлов одинакового размера — кандидатов в дубликаты.

    Обход iter_tree до глубины 12 с дедлайном из настроек; учитываются
    только обычные файлы не мельче min_dedup_size, симлинки
    пропускаются. Возвращает {размер: [пути]} для групп из 2+ файлов.
    """
    min_size = app.settings.get('min_dedup_size', 2**20)
    seen_size = {}
    for root in roots:
        if not os.path.isdir(fs.long_path(root)):
            continue
        for kind, p, sz in fs.iter_tree(root, max_depth=12,
                                         deadline=time.monotonic() + app.settings.get('scan_timeout_sec', 180)):
            if kind != 'file' or sz < min_size:
                continue
            if os.path.islink(str(p)):
                continue
            seen_size.setdefault(sz, []).append(p)
    return {sz: paths for sz, paths in seen_size.items() if len(paths) > 1}


def _dedup_roots(app):
    """Собрать пользовательские каталоги для поиска дубликатов.

    Берутся Downloads/Documents/Desktop/Videos/Pictures каждого
    профиля; несуществующие пути отфильтровываются.
    """
    roots = []
    for prof in app.expander.profile_paths():
        for sub in ('Downloads', 'Documents', 'Desktop', 'Videos', 'Pictures'):
            roots.append(os.path.join(prof, sub))
    return [r for r in roots if os.path.isdir(fs.long_path(r))]


def _keep_priority(paths):
    """Отсортировать дубликаты по приоритету сохранения оригинала.

    Первым идёт файл вне Temp/Recycle с самым свежим mtime — именно
    он остаётся, остальные заменяются хардлинками. v3.7.4: штраф
    начисляется только за РЕАЛЬНЫЙ компонент пути (каталог Temp/Tmp,
    корзина $Recycle.Bin), а не за подстроку во всём пути — раньше
    пользовательские каталоги вроде Documents\\Templates ложно
    штрафовались как «temp» (подстрока 'temp' в 'templates').
    """
    def prio(p):
        """Ключ сортировки: штраф за Temp/Recycle-компонент, свежесть, путь.

        Возвращает кортеж (score, -mtime, путь): файлы из Temp/Recycle
        получают +10 к штрафу, при равенстве приоритетнее свежий mtime,
        последним критерием служит лексический порядок пути.
        """
        comps = [c.lower() for c in str(p).replace('/', '\\').split('\\')]
        score = 0
        if any(c in ('temp', 'tmp') or c.startswith(('recycle', '$recycle')) for c in comps):
            score += 10
        return (score, -fs.file_mtime(p), p)
    return sorted(paths, key=prio)


def scan_dedup(app):
    """Найти точные и похожие дубликаты файлов и вернуть Finding (M43).

    Кандидаты группируются по размеру, затем сверяются sha256-хешами;
    точные дубликаты помечаются action='hardlink' с сохранением
    приоритетного оригинала в extra['keep']. Похожие по имени файлы
    попадают в отчёт (report) для ручной проверки.
    """
    out = []
    groups = _dedup_candidates(app, _dedup_roots(app))
    exact_found = 0
    for size, paths in sorted(groups.items()):
        by_hash = {}
        for p in paths:
            h = _hash_file(p)
            if h:
                by_hash.setdefault(h, []).append(p)
        for h, dupes in by_hash.items():
            if len(dupes) < 2:
                continue
            ordered = _keep_priority(dupes)
            keep = ordered[0]
            exact_found += 1
            for d in ordered[1:]:
                out.append(Finding(module='M43', kind='file', target=d, name=os.path.basename(d), size=size,
                                   risk='medium', action='hardlink', extra={'keep': keep},
                                   detail=f'точный дубликат {h[:12]} → хардлинк на {keep[-60:]}'))
    out.extend(_scan_similar(app, groups))
    return out


def _scan_similar(app, size_groups):
    """Найти похожие по имени файлы в группах одинакового размера.

    Сравниваются первые два файла каждого имени-стема через
    similarity с порогом similar_threshold; совпадения помечаются
    risk='high' и action='report' — удаление только вручную.
    """
    thr = app.settings.get('similar_threshold', 0.85)
    out = []
    for size, paths in size_groups.items():
        for spread in (0.85, 1.0, 1.15):
            bucket = size_bucket(int(size * spread))
            break
        by_name = {}
        for p in paths:
            stem = os.path.splitext(os.path.basename(p))[0].lower()
            by_name.setdefault(stem, []).append(p)
        for stem, ps in by_name.items():
            if len(ps) < 2:
                continue
            if similarity(ps[0], ps[1]) < thr:
                continue
            out.append(Finding(module='M43', kind='file', target=ps[0], name=os.path.basename(ps[0]),
                               size=size, count=len(ps), risk='high', action='report',
                               detail=f'похожие файлы ({len(ps)} шт., требуется проверка): ' +
                                      ' | '.join(os.path.basename(x) for x in ps[:3])))
    return out
