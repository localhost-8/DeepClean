import fnmatch
import os
import time

from core import fs, winapi
from core.consts import MAX_NET_FINDINGS, TECH_ACRONYM_NAMES, TECH_CACHE_SPECS
from core.model import Finding
from core.scanutil import is_protected_dir

NT = winapi.NT


def _iter_spec_dirs(template, profiles):
    """Развернуть шаблон каталога с масками в список фактических путей.

    Головной сегмент '{PROFILE}' заменяется профилями, иначе — переменной
    окружения; остальные сегменты сопоставляются fnmatch без учёта
    регистра. Возвращает только существующие каталоги.
    """
    parts = template.split('/')
    head, rest = parts[0], parts[1:]
    if head == '{PROFILE}':
        bases = list(profiles)
    else:
        v = os.path.expandvars(head)
        bases = [v] if v and v != head else []
    for base in bases:
        if base.endswith(':'):
            base += os.sep
        cur = [base]
        for seg in rest:
            nxt = []
            for c in cur:
                try:
                    names = os.listdir(fs.long_path(c))
                except OSError:
                    continue
                for name in names:
                    if fnmatch.fnmatch(name.lower(), seg.lower()):
                        nxt.append(os.path.join(c, name))
            cur = nxt
            if not cur:
                break
        for p in cur:
            if os.path.isdir(fs.long_path(p)):
                yield p


def scan_tech_junk(app):
    """Найти кэши сторонних технологий и вернуть Finding (M71).

    Обходит спецификации TECH_CACHE_SPECS с учётом возраста каталогов
    и общего бюджета времени; защищённые каталоги пропускаются,
    прерванный dir_size помечает находку 'bomb-suspect'. Дополнительно
    добавляются отчёты _acronym_findings по остаткам технологий.
    """
    m = 'M71'
    out = []
    profiles = app.expander.profile_paths()
    budget = time.monotonic() + max(90, int(app.settings.get('scan_timeout_sec', 180)) * 2)
    for template, age_days, risk, action, detail in TECH_CACHE_SPECS:
        if time.monotonic() > budget or len(out) >= MAX_NET_FINDINGS:
            break
        for p in _iter_spec_dirs(template, profiles):
            if is_protected_dir(p):
                continue
            if age_days and (time.time() - fs.oldest_time(p)) < age_days * 86400:
                continue
            size, files, dirs, trunc = fs.dir_size(p, deadline=time.monotonic() + 30)
            out.append(Finding(module=m, kind='dir', target=p, name=os.path.basename(p), size=size,
                               count=files + dirs, risk=risk, action=action,
                               detail=detail + (' bomb-suspect' if trunc else '')))
    out.extend(_acronym_findings(app, m))
    return out


def _acronym_roots(app):
    """Собрать корни поиска остатков технологий по акронимам.

    ProgramData плюс AppData/Local и AppData/Roaming каждого профиля;
    несуществующие пути отфильтровываются на этапе сканирования.
    """
    env = app.expander.build()['env']
    roots = []
    pd = env.get('PROGRAMDATA', '')
    if pd:
        roots.append(pd)
    for prof in app.expander.profile_paths():
        for sub in ('AppData/Local', 'AppData/Roaming'):
            roots.append(os.path.join(prof, *sub.split('/')))
    return roots


def _acronym_findings(app, m):
    """Найти каталоги остатков сторонних технологий по именам-акронимам.

    Имена сверяются с TECH_ACRONYM_NAMES (CPO/RMS/BCO и т.п.);
    находки помечаются risk='medium' и action='report' — удаление
    только после проверки пользователем. Защищённые каталоги
    и reparse-точки пропускаются.
    """
    out = []
    for root in _acronym_roots(app):
        if not os.path.isdir(fs.long_path(root)) or is_protected_dir(root):
            continue
        try:
            entries = list(os.scandir(fs.long_path(root)))
        except OSError:
            continue
        for e in entries:
            try:
                if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                    continue
            except OSError:
                continue
            if e.name.lower() not in TECH_ACRONYM_NAMES or is_protected_dir(e.path):
                continue
            size, files, _, _ = fs.dir_size(e.path, deadline=time.monotonic() + 20)
            out.append(Finding(module=m, kind='dir', target=e.path, name=e.name, size=size, count=files,
                               risk='medium', action='report',
                               detail='остаток сторонней технологии (CPO/RMS/BCO/DPO/GKD/TOT/SFT/MDT/'
                                      'PPO/LOOT) — проверьте и удалите, если не используется'))
    return out
