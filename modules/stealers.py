import os
import time

from core import fs, ransom, winapi
from core.consts import STEALER_DB_NAMES, STEALER_DIR_HINTS, STEALER_STAGING_NAMES
from core.model import ActionResult, Finding

NT = winapi.NT
MAX_FINDINGS = 3000


def _roots(app):
    """Собрать пользовательские корни для поиска артефактов стилеров.

    Для каждого профиля берутся Desktop/Documents/Downloads, Temp,
    Roaming/LocalLow, плюс PUBLIC и PROGRAMDATA из окружения.
    """
    out = []
    for prof in app.expander.profile_paths():
        for sub in ('Desktop', 'Documents', 'Downloads', 'AppData/Local/Temp', 'AppData/Roaming',
                    'AppData/LocalLow'):
            out.append(os.path.join(prof, *sub.split('/')))
    env = app.expander.build()['env']
    if env.get('PUBLIC'):
        out.append(env['PUBLIC'])
    if env.get('PROGRAMDATA'):
        out.append(env['PROGRAMDATA'])
    return out


def _is_stealer_dir(name):
    """Проверить имя каталога на совпадение с STEALER_DIR_HINTS.

    Сравнение подстрок без учёта регистра; используется для
    детектирования каталогов стейджинга стилеров.
    """
    low = name.lower()
    return any(h in low for h in STEALER_DIR_HINTS)


def _browser_db_out_of_place(p):
    """Определить, лежит ли копия базы браузера вне профиля.

    Имя файла сверяется с STEALER_DB_NAMES (Login Data, cookies и т.п.);
    нахождение в Temp/Downloads/Public означает перехват логинов
    перед эксфильтрацией.
    """
    low_name = os.path.basename(str(p)).lower()
    low_path = os.path.normcase(str(p))
    return low_name in STEALER_DB_NAMES and ('\\temp\\' in low_path or '\\downloads\\' in low_path
                                             or '\\public\\' in low_path)


def scan_stealer_artifacts(app):
    """Найти артефакты стилеров и вернуть список Finding (M64).

    Ищет файлы стейджинга (STEALER_STAGING_NAMES и эвристика ransom),
    копии баз браузеров вне профилей и каталоги стилеров с ограниченным
    числом файлов. Обход ограничен глубиной 3, дедлайнами и
    MAX_FINDINGS; файлы помечаются wipe, каталоги — delete.
    """
    m = 'M64'
    out = []
    deadline = time.monotonic() + max(60, int(app.settings.get('scan_timeout_sec', 180)) * 2)
    for root in _roots(app):
        if len(out) >= MAX_FINDINGS or time.monotonic() > deadline:
            break
        if not os.path.isdir(fs.long_path(root)):
            continue
        for kind, p, sz in fs.iter_tree(root, max_depth=3, deadline=time.monotonic() + 40):
            if len(out) >= MAX_FINDINGS:
                break
            if kind != 'file':
                continue
            name = os.path.basename(p)
            low = name.lower()
            if low in STEALER_STAGING_NAMES or ransom.match_stealer_artifact(name):
                out.append(Finding(module=m, kind='file', target=p, name=name, size=sz, risk='high',
                                   action='wipe', detail='артефакт эксфильтрации (стейджинг паролей/cookies)'))
            elif _browser_db_out_of_place(p):
                out.append(Finding(module=m, kind='file', target=p, name=name, size=sz, risk='high',
                                   action='wipe', detail='копия базы браузера вне профиля (перехват логинов)'))
        try:
            for e in os.scandir(fs.long_path(root)):
                if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                    continue
                if not _is_stealer_dir(e.name):
                    continue
                size, files, _, _ = fs.dir_size(e.path, deadline=time.monotonic() + 20)
                if 0 < files <= 500:
                    out.append(Finding(module=m, kind='dir', target=e.path, name=e.name, size=size, count=files,
                                       risk='high', action='delete',
                                       detail='каталог стилера (пароли/кошельки/логи)'))
        except OSError:
            continue
    return out


def clean_stealer_artifacts(app, findings):
    """Уничтожить артефакты стилеров по находкам M64.

    Каталоги удаляются рекурсивно, файлы с action='wipe' — безопасным
    затиранием (secure_wipe), прочие — обычным удалением. В dry_run
    ничего не применяется. Возвращает ActionResult со статистикой
    и освобождённым местом.
    """
    r = ActionResult(module='M64', name='Стилеры: артефакты')
    r.started = time.time()
    for f in findings:
        r.total += 1
        try:
            if app.dry_run:
                r.done += 1
                continue
            if f.kind == 'dir' or os.path.isdir(fs.long_path(f.target)):
                ok = fs.delete_tree(f.target)
            elif f.action == 'wipe':
                ok = fs.secure_wipe(f.target)
            else:
                ok = fs.delete_file(f.target)
            r.done += 1 if ok else 0
            r.failed += 0 if ok else 1
            r.freed += f.size if ok else 0
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {e}')
    r.finished = time.time()
    return r
