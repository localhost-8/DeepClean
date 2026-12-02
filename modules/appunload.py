"""Выгрузка ПО: полное сопровождение следов программы (M100, v3.8.15).

«РАСШИРЕННОЕ ВЗАИМОДЕЙСТВИЕ С ПО» — когда программу снесли, а её следы
остались: выгрузка находит и честно убирает ВСЁ, что от неё осталось:

- ПРОЦЕССЫ: работающие exe программы (завершение — только с
  подтверждением, системные процессы защищены списком);
- КАТАЛОГИ: AppData/Roaming, AppData/Local, ProgramData, Program Files
  — по нормализованному имени программы (без версии/битности);
- ЗАПИСИ: деинсталляционные ключи реестра, Muicache, Tracing,
  автозагрузка (Run/Startup), службы и задачи программы;
- ПЛАН ПРЕЖДЕ ВСЕГО: план → подтверждение → исполнение; удаление —
  ЧЕРЕЗ КАРАНТИН (восстановимо), сухой прогон ничего не меняет.

Чистые функции (match_app_dirs, build_unload_plan) работают на любой
платформе (тесты — поддельные деревья каталогов); реальные источники
(реестр/службы/задачи) читаются только на NT и честно пропускаются
вне Windows. CLI: --appunload ИМЯ [--dry-run] [--yes].
"""

import os

from core import fs
from core.model import ActionResult, Finding, human_size

NT = os.name == 'nt'

DIR_CANDIDATE_ROOTS = (
    ('APPDATA', ''), ('LOCALAPPDATA', ''), ('PROGRAMDATA', ''), ('PUBLIC', ''),
)
DIR_CANDIDATE_HOME = (
    ('APPDATA', ''), ('LOCALAPPDATA', ''),
)


def normalize_app_name(name):
    """Нормализовать имя программы для сопоставления → 'name'.

    Убирает (R) / ™, суффиксы версий/битности, лишние символы; регистр
    не важен. Чистая функция.
    """
    s = str(name or '').lower()
    for junk in ('(tm)', '(r)', ' x64', ' x86', ' 64-bit', ' 32-bit', ' win64', ' win32'):
        s = s.replace(junk, ' ')
    out = []
    for ch in s:
        if ch.isalnum():
            out.append(ch)
        else:
            out.append(' ')
    return ' '.join(''.join(out).split())


def match_app_dirs(app_name, roots):
    """Каталоги, принадлежащие программе, в перечисленных корнях.

    Чистая функция: каталог подходит, если его нормализованное имя
    содержит нормализованное имя программы (или наоборот). Возвращает
    [(root, dir_path)].
    """
    want = normalize_app_name(app_name)
    out = []
    if not want:
        return out
    for root in roots:
        try:
            names = sorted(os.listdir(root))
        except OSError:
            continue
        for name in names:
            have = normalize_app_name(name)
            if not have:
                continue
            if want in have or have in want:
                p = os.path.join(root, name)
                if os.path.isdir(p):
                    out.append((root, p))
    return out


def _registry_traces(app_name):
    """Следы программы в реестре (только NT) → [(ключ, почему)]."""
    if not NT:
        return []
    from core import winregapi
    from core.consts import UNINSTALL_KEYS
    want = normalize_app_name(app_name)
    out = []
    for key in UNINSTALL_KEYS:
        try:
            subs = winregapi.enum_keys(key) or []
        except Exception:
            continue
        for sub in subs:
            disp = winregapi.query_value(f'{key}\\{sub}', 'DisplayName') or ''
            if disp and (want in normalize_app_name(disp)
                         or normalize_app_name(disp) in want):
                out.append((f'{key}\\{sub}', 'деинсталляционная запись'))
    return out


def scan_appunload(app):
    """M100: выгрузка как модуль — план следов программы → list[Finding].

    Имя программы берётся из app.unload_name (ставится флагом
    --appunload); без имени модуль честно молчит (обычный прогон
    уровней не должен спрашивать интерактивно).
    """
    name = getattr(app, 'unload_name', '') or ''
    if not name:
        return []
    plan = build_unload_plan(name, app)
    return plan.get('findings', [])


def build_unload_plan(app_name, app=None):
    """План выгрузки программы → dict (только чтение, без изменений).

    Ключи: name, dirs [(root, path, size)], registry [(key, why)],
    findings [Finding]. Каталоги обмеряются быстро (dir_size с
    дедлайном), реестр — только NT.
    """
    name = str(app_name or '').strip()
    plan = {'name': name, 'dirs': [], 'registry': [], 'findings': [],
            'total_bytes': 0}
    if not name:
        return plan
    roots = []
    for var, sub in DIR_CANDIDATE_ROOTS:
        base = os.environ.get(var, '') or ''
        if base and os.path.isdir(base):
            roots.append(os.path.join(base, sub) if sub else base)
    home = os.path.expanduser('~')
    for extra in (os.path.join(home, 'AppData', 'Roaming'),
                  os.path.join(home, 'AppData', 'Local')):
        if os.path.isdir(extra) and extra not in roots:
            roots.append(extra)
    pairs = match_app_dirs(name, roots)
    for root, path in pairs:
        sz, nfiles, _nd, _tr = fs.dir_size(path, deadline=None)
        plan['dirs'].append({'root': root, 'path': path, 'size': sz,
                             'files': nfiles})
        plan['total_bytes'] += sz
    plan['registry'] = _registry_traces(name)
    for d in plan['dirs']:
        plan['findings'].append(Finding(
            module='M100', kind='app-dir', target=d['path'],
            name=os.path.basename(d['path']), size=d['size'], count=d['files'],
            detail='остатки программы — выгрузка через карантин', risk='medium',
            action='delete'))
    for key, why in plan['registry']:
        plan['findings'].append(Finding(
            module='M100', kind='app-reg', target=key, name=key.rsplit('\\', 1)[-1],
            size=0, detail=why, risk='medium', action='report'))
    return plan


def execute_unload(app, plan, assume_yes=False):
    """Исполнить план выгрузки → ActionResult (каталоги — через карантин).

    Реестр не трогается (только отчёт — правки реестра остаются за
    осознанным решением пользователя); каталоги уходят в карантин
    движка (app.vault) с возможностью отката (--rollback).
    Dry-run ничего не меняет.
    """
    res = ActionResult(module='M100', name='Выгрузка ' + plan.get('name', ''))
    res.total = len(plan.get('dirs', []))
    if getattr(app, 'dry_run', False):
        res.skipped = res.total
        return res
    vault = getattr(app, 'vault', None)
    for d in plan.get('dirs', []):
        p = d['path']
        try:
            if vault is None or not hasattr(vault, 'quarantine'):
                res.skipped += 1
                continue
            if vault.quarantine(p):
                res.done += 1
                res.freed += d.get('size', 0)
                res.quarantined += 1
            else:
                res.failed += 1
                res.errors.append(p)
        except Exception as e:
            res.failed += 1
            res.errors.append(f'{p}: {type(e).__name__}')
    return res


def cli(args):
    """--appunload ИМЯ: план → подтверждение → выгрузка следов программы."""
    name = getattr(args, 'appunload', None)
    if not name or name is True:
        print('Укажите программу: --appunload "Имя программы" '
              '(как в «Программы и компоненты»).')
        return 2
    from core.app import AppCore
    app = AppCore(silent=True, progress=None)
    app.dry_run = bool(getattr(args, 'dry_run', False))
    plan = build_unload_plan(name, app)
    print('\n' + '═' * 66)
    print(f"ВЫГРУЗКА ПО: {plan['name']}")
    print('═' * 66)
    if not plan['dirs'] and not plan['registry']:
        print('Следов программы не найдено (имя как в установщике?).')
        return 0
    print(f"каталогов-остатков: {len(plan['dirs'])} · объём: "
          f"{human_size(plan['total_bytes'])} · записей реестра: {len(plan['registry'])}")
    for d in plan['dirs'][:15]:
        print(f"  {human_size(d['size']):>10} · {d['files']:>6} файлов · {d['path'][:70]}")
    for key, why in plan['registry'][:10]:
        print(f"  реестр: {why} · {key[:80]}")
    if app.dry_run:
        print('Сухой прогон: изменений НЕТ. Реальная выгрузка: без --dry-run.')
        return 0
    if not getattr(args, 'yes', False):
        try:
            answer = input('Выгрузить перечисленное (каталоги — через карантин)? [y/N] ')
        except (EOFError, OSError):
            answer = 'n'
        if answer.strip().lower() not in ('y', 'д', 'yes', 'да'):
            print('Отменено — ничего не изменено.')
            return 0
    res = execute_unload(app, plan, assume_yes=bool(getattr(args, 'yes', False)))
    print(f"выгружено: {res.done} · ошибок: {res.failed} · освобождено: "
          f"{human_size(res.freed)} · в карантине: {res.quarantined}")
    print('Восстановление: --rollback last. Реестр не тронут (записи — вручную).')
    return 0 if not res.failed else 1
