import os
import time

from core import diskan, expander, fs, winapi
from core.consts import LARGE_FILE_MIN, LARGE_JUNK_EXTS
from core.model import Finding, human_size
from modules.util import lnk_targets

NT = winapi.NT
DOWNLOAD_AGE_DAYS = 30
DOWNLOAD_MIN_SIZE = 100 * 2**20


def scan_large_and_shortcuts(app):
    """Найти крупные файлы, большие дистрибутивы и битые ярлыки (M48).

    Возвращает list[Finding]: топ-40 крупнейших файлов (report,
    просмотр в диагностике), старые крупные установщики в Temp/Downloads
    (delete) и ярлыки с несуществующими целями (delete). Только чтение,
    удаление — движком; диск — первый фиксированный (по умолчанию C:).
    """
    m = 'M48'
    out = []
    drives = expander.fixed_drives() or ['C:\\']
    for size, path in diskan.largest_files(drives, min_size=LARGE_FILE_MIN, top_n=40, deadline_sec=300):
        out.append(Finding(module=m, kind='file', target=path, name=os.path.basename(path), size=size,
                           risk='low', action='report', detail='крупный файл — просмотр в разделе диагностики'))
    out.extend(_scan_big_junk(app, m))
    out.extend(_scan_orphan_shortcuts(app, m))
    return out


def _scan_big_junk(app, m):
    """Найти старые крупные дистрибутивы/архивы (M48).

    В Temp и Downloads ищет файлы от DOWNLOAD_MIN_SIZE (100 МБ) с
    расширениями из LARGE_JUNK_EXTS, не менявшиеся более
    DOWNLOAD_AGE_DAYS дней (risk='medium', delete). Дедлайн 240 с.
    """
    out = []
    roots = list(app.expander.all_temp())
    for prof in app.expander.profile_paths():
        roots.append(os.path.join(prof, 'Downloads'))
    deadline = time.monotonic() + 240
    for root in roots:
        if not os.path.isdir(fs.long_path(root)):
            continue
        for kind, p, sz in fs.iter_tree(root, max_depth=4, deadline=deadline):
            if kind != 'file':
                continue
            if sz < DOWNLOAD_MIN_SIZE:
                continue
            if os.path.splitext(p)[1].lower() not in LARGE_JUNK_EXTS:
                continue
            if time.time() - fs.file_mtime(p) < DOWNLOAD_AGE_DAYS * 86400:
                continue
            out.append(Finding(module=m, kind='file', target=p, name=os.path.basename(p), size=sz,
                               risk='medium', action='delete',
                               detail=f'крупный дистрибутив/архив старше {DOWNLOAD_AGE_DAYS} дней'))
    return out


def _shortcut_roots(app):
    """Собрать каталоги с ярлыками: Desktop, Start Menu, Quick Launch.

    Учитывает все профили, общие Desktop/Start Menu в Public и
    машинный Start Menu в PROGRAMDATA. Возвращает список путей.
    """
    roots = []
    for prof in app.expander.profile_paths():
        for sub in ('Desktop', os.path.join('AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu'),
                    os.path.join('AppData', 'Roaming', 'Microsoft', 'Internet Explorer', 'Quick Launch')):
            roots.append(os.path.join(prof, sub))
    env = app.expander.build()['env']
    if env.get('PUBLIC'):
        roots.append(os.path.join(env['PUBLIC'], 'Desktop'))
        roots.append(os.path.join(env['PUBLIC'], 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu'))
    if env.get('PROGRAMDATA'):
        roots.append(os.path.join(env['PROGRAMDATA'], 'Microsoft', 'Windows', 'Start Menu'))
    return roots


def _lnk_target_exists(data):
    """Проверить, существует ли хоть одна цель .lnk-ярлыка.

    Разбирает цели из бинарных данных ярлыка (lnk_targets), подставляет
    переменные окружения и проверяет существование. Возвращает True,
    если хотя бы одна цель доступна.
    """
    for cand in lnk_targets(data):
        c = os.path.expandvars(cand.strip('"'))
        if os.path.exists(fs.long_path(c)):
            return True
    return False


def _url_target_missing(path):
    """Проверить, потерял ли .url-ярлык свою цель.

    Читает URL= из файла: http/https/mailto считаются валидными;
    для file:/// и локальных путей проверяется существование файла.
    Возвращает True, если цель отсутствует; при ошибке чтения — False
    (безопасный пропуск).
    """
    try:
        with open(fs.long_path(path), 'r', encoding='utf-8', errors='replace') as f:
            text = f.read(4096)
    except OSError:
        return False
    import re
    m = re.search(r'^URL=(.+)$', text, re.M | re.I)
    if not m:
        return True
    url = m.group(1).strip()
    if url.lower().startswith(('http://', 'https://', 'mailto:')):
        return False
    if url.lower().startswith('file:///'):
        local = url[8:].replace('/', '\\')
        return not os.path.exists(fs.long_path(local))
    return not os.path.exists(fs.long_path(url))


def _scan_orphan_shortcuts(app, m):
    """Найти ярлыки с несуществующими целями — list[Finding] (M48).

    Обходит каталоги из _shortcut_roots на глубину 6: .lnk без живых
    целей (risk='medium') и .url с потерянной целью (risk='low')
    помечаются к удалению. Ярлыки без распознанных целей
    пропускаются.
    """
    out = []
    for root in _shortcut_roots(app):
        if not os.path.isdir(fs.long_path(root)):
            continue
        for kind, p, _sz in fs.iter_tree(root, max_depth=6, deadline=time.monotonic() + 60):
            if kind != 'file':
                continue
            low = os.path.basename(p).lower()
            if low.endswith('.lnk'):
                try:
                    with open(fs.long_path(p), 'rb') as f:
                        data = f.read(8192)
                except OSError:
                    continue
                if lnk_targets(data) and not _lnk_target_exists(data):
                    out.append(Finding(module=m, kind='file', target=p, name=os.path.basename(p), risk='medium',
                                       action='delete', detail='ярлык указывает на несуществующий объект'))
            elif low.endswith('.url'):
                if _url_target_missing(p):
                    out.append(Finding(module=m, kind='file', target=p, name=os.path.basename(p), risk='low',
                                       action='delete', detail='интернет-ярлык без цели'))
    return out
