import os
import subprocess
import time

from core import fs, tasksched, winapi, winregapi
from core.consts import (PROTECTED_AUTORUN_HINTS, PUP_DIR_HINTS, PUP_MARKERS, RUN_KEYS,
                         SUSPICIOUS_AUTORUN_SUBSTR, UNINSTALL_KEYS)
from core.model import Finding
from modules.util import extract_exe_path, path_exists_expanded

NT = winapi.NT


def _pup_match(name):
    """Проверить, содержит ли имя/путь маркер ПУП из PUP_MARKERS.

    Сравнение без учёта регистра по подстрокам; используется для
    автозапуска, записей деинсталлятора и задач планировщика.
    """
    low = str(name).lower()
    return any(m in low for m in PUP_MARKERS)


def scan_pup(app):
    """Найти потенциально нежелательные программы (ПУП) и вернуть Finding (M28).

    Проверяет Run-ключи автозапуска, записи деинсталлятора, каталоги
    в Program Files/AppData по PUP_DIR_HINTS и задачи планировщика
    (под админом). Найденные ПУП помечаются delete/quarantine/task,
    подозрительные автозапуски из Temp — только report. Системные
    компоненты не затрагиваются.
    """
    out = []
    if NT:
        from core import winregapi
        for key in RUN_KEYS:
            for name, vtype, data in (winregapi.enum_values(key) or []):
                if not isinstance(data, str) or not data.strip():
                    continue
                exe = extract_exe_path(data)
                low = exe.lower()
                suspicious = any(s in ('\\' + low + '\\') or low.endswith(s) or s in low for s in SUSPICIOUS_AUTORUN_SUBSTR)
                if _pup_match(name) or _pup_match(exe):
                    out.append(Finding(module='M28', kind='reg_value', target=key, name=name, risk='high',
                                       action='delete', extra={'reg': {'key': key, 'name': name, 'wow64': 0}},
                                       detail=f'автозапуск ПУП: {exe[:90]}'))
                    if os.path.isfile(exe):
                        out.append(Finding(module='M28', kind='file', target=exe, name=os.path.basename(exe),
                                           size=fs.fsize(exe), risk='high', action='quarantine',
                                           detail='исполняемый файл ПУП в карантин'))
                elif suspicious:
                    out.append(Finding(module='M28', kind='reg_value', target=key, name=name, risk='medium',
                                       action='report', detail=f'подозрительный автозапуск из Temp/Downloads: {exe[:80]}'))
        for key in UNINSTALL_KEYS:
            for sub in (winregapi.enum_keys(key) or []):
                k = f'{key}\\{sub}'
                disp = winregapi.query_value(k, 'DisplayName') or ''
                loc = winregapi.query_value(k, 'InstallLocation') or ''
                if _pup_match(disp) or _pup_match(sub):
                    out.append(Finding(module='M28', kind='reg_key', target=k, name=disp or sub, risk='high',
                                       action='delete', extra={'reg': {'key': k, 'wow64': 0}},
                                       detail='запись ПУП в деинсталляторе'))
                    if loc and os.path.isdir(fs.long_path(loc)):
                        size = fs.dir_size(loc)[0]
                        out.append(Finding(module='M28', kind='dir', target=loc, name=disp, size=size,
                                           risk='high', action='quarantine',
                                           detail='каталог ПУП (файлы в карантин)'))
    for root in app.expander.program_dirs() + app.expander.all_appdata():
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
                if any(h in e.name.lower() for h in PUP_DIR_HINTS):
                    full = os.path.join(root, e.name)
                    size = fs.dir_size(full)[0]
                    out.append(Finding(module='M28', kind='dir', target=full, name=e.name, size=size,
                                       risk='high', action='quarantine', detail='каталог ПУП (файлы в карантин)'))
    if NT and app.admin:
        try:
            tasks, hidden = tasksched.audit_tasks()
            for t in tasks:
                if _pup_match(t['name']) or _pup_match(t['path']):
                    out.append(Finding(module='M28', kind='task', target=t['path'], name=t['name'], risk='high',
                                       action='task', extra={'xml': t['xml']}, detail='задача ПУП в планировщике'))
                else:
                    sus, cmd = tasksched.suspicious_task(t)
                    if sus:
                        out.append(Finding(module='M28', kind='task', target=t['path'], name=t['name'],
                                           risk='medium', action='task', extra={'xml': t['xml']},
                                           detail=f'задача запускает из Temp: {cmd[:80]}'))
        except Exception:
            pass
    return out


def clean_pup(app, findings):
    """Выполнить действия по находкам ПУП (M28).

    Каталоги ПУП: файлы переносятся в карантин по одному (глубина до 6),
    затем каталог удаляется; остальные действия (удаление записей
    реестра, карантин файлов, задачи) выполняются движком. В dry_run
    только имитация; возвращает ActionResult со статистикой.
    """
    from core.model import ActionResult
    r = ActionResult(module='M28', name='ПУП и остатки вирусов')
    r.started = time.time()
    for f in findings:
        r.total += 1
        try:
            if f.action == 'quarantine' and f.kind == 'dir':
                if app.dry_run:
                    r.done += 1
                    continue
                n = 0
                for kind, p, sz in fs.iter_tree(f.target, max_depth=6):
                    if kind == 'file':
                        rec = app.vault.quarantine(p)
                        if rec:
                            n += 1
                if n:
                    fs.delete_tree(f.target)
                r.quarantined += n
                r.done += 1
            else:
                st = app.engine.execute(f)
                status = st.get('status', 'done')
                r.done += 1 if status != 'failed' else 0
                r.failed += 1 if status == 'failed' else 0
                r.quarantined += st.get('quarantined', 0)
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {e}')
    r.finished = time.time()
    return r


def scan_task_audit(app):
    """Проаудировать задачи планировщика и вернуть Finding (M29, report).

    Формирует сводку (всего/сторонних/скрытых), перечисляет сторонние
    задачи с командами (подозрительный запуск из Temp помечается
    risk='high') и скрытые задачи вне папки Microsoft. Удаление
    не выполняется — только отчёт для решения пользователя.
    """
    if not NT:
        return []
    out = []
    try:
        tasks, hidden = tasksched.audit_tasks()
    except Exception as e:
        return [Finding(module='M29', kind='report', target='TaskScheduler', name='Планировщик задач',
                        detail=f'аудит недоступен: {e}', action='report')]
    nonms = [t for t in tasks if not t['path'].lower().startswith('\\microsoft')]
    out.append(Finding(module='M29', kind='report', target='TaskScheduler', name='Задачи планировщика',
                       count=len(tasks), risk='low', action='report',
                       detail=f'всего {len(tasks)}, сторонних {len(nonms)}, скрытых {len(hidden)}'))
    for t in nonms:
        sus, cmd = tasksched.suspicious_task(t)
        out.append(Finding(module='M29', kind='task', target=t['path'], name=t['name'],
                           risk='high' if sus else 'low', action='report', extra={'xml': t['xml'], 'pid': 0},
                           detail=('ПОДОЗРИТЕЛЬНО: запуск из Temp — ' if sus else 'команда: ') + (cmd or '?')[:90]))
    for t in hidden:
        if t['path'].lower().startswith('\\microsoft'):
            out.append(Finding(module='M29', kind='report', target=t['path'], name=t['name'], risk='medium',
                               action='report', detail='скрытая задача (вне папки Microsoft)'))
    return out


def scan_wmi_subs(app):
    """Найти WMI-подписки как точку персистентности (M30, только report).

    Через tasksched.wmi_subscriptions_audit получает подписки
    root\\subscription; классы CommandLineEventConsumer и
    ActiveScriptEventConsumer помечаются risk='high' как исполняющие
    произвольный код. Удаление не выполняется — только отчёт.
    """
    if not NT:
        return []
    out = []
    try:
        subs = tasksched.wmi_subscriptions_audit()
    except Exception as e:
        return [Finding(module='M30', kind='report', target='root\\subscription', name='WMI-подписки',
                        detail=f'аудит недоступен: {e}', action='report')]
    for s in subs:
        risky = s['class'] in ('CommandLineEventConsumer', 'ActiveScriptEventConsumer')
        detail = '; '.join(f'{k}={v[:60]}' for k, v in s.items() if k not in ('class',) and v)
        out.append(Finding(module='M30', kind='wmi', target=f"{s['class']}:{s.get('name', '')}",
                           name=s.get('name', ''), risk='high' if risky else 'medium', action='report',
                           extra={'wmi': s}, detail=detail[:200]))
    return out


def scan_orphan_profiles(app):
    """Найти осиротевшие профили пользователей (M31, только под админом).

    Ищет SID в ProfileList, указывающие на несуществующие каталоги
    (системные SID пропускаются), и каталоги профилей без учётной
    записи старше 30 дней. Записи реестра и каталоги помечаются
    delete; системные профили не затрагиваются.
    """
    from core import winregapi
    from core.consts import PROFILELIST_KEY
    out = []
    if not NT or not app.admin:
        return out
    for sid in (winregapi.enum_keys(PROFILELIST_KEY) or []):
        if sid in ('S-1-5-18', 'S-1-5-19', 'S-1-5-20'):
            continue
        img = winregapi.query_value(f'{PROFILELIST_KEY}\\{sid}', 'ProfileImagePath') or ''
        img = os.path.expandvars(img)
        if img and not os.path.isdir(fs.long_path(img)):
            out.append(Finding(module='M31', kind='reg_key', target=f'{PROFILELIST_KEY}\\{sid}', name=sid,
                               risk='medium', action='delete', extra={'reg': {'key': f'{PROFILELIST_KEY}\\{sid}', 'wow64': 0}},
                               detail=f'профиль {sid} указывает на несуществующий каталог {img[:80]}'))
    from core.expander import leftover_profile_dirs
    for d in leftover_profile_dirs(app.admin):
        age = (time.time() - fs.oldest_time(d)) / 86400
        if age < 30:
            continue
        size = fs.dir_size(d)[0]
        out.append(Finding(module='M31', kind='dir', target=d, name=os.path.basename(d), size=size,
                           risk='high', action='delete',
                           detail=f'каталог без учётной записи (нет в ProfileList), возраст {int(age)} дней'))
    return out


_AUTORUN_USER_DIRS = ('\\appdata\\', '\\temp\\', '\\users\\public\\', '\\programdata\\', '\\downloads\\',
                      '\\desktop\\', '\\documents\\')


def _signature_note(exe):
    """Сформировать пометку о неподписанном exe из пользовательского каталога.

    Проверяется только для путей внутри _AUTORUN_USER_DIRS через
    core.trust.verify_file; при отсутствии подписки возвращается
    предупреждение, при ошибке проверки — пустая строка.
    """
    if not exe or not NT:
        return ''
    low = os.path.normcase(os.path.expandvars(exe))
    if not any(m in low for m in _AUTORUN_USER_DIRS):
        return ''
    try:
        from core import trust
        ok = trust.verify_file(exe)
        if ok is False:
            return ' [НЕ ПОДПИСАН — проверить издателя]'
    except Exception:
        pass
    return ''


def scan_autorun(app):
    """Проаудировать автозагрузку и вернуть Finding (M32).

    Проверяет Run-ключи: системные автозапуски (PROTECTED_AUTORUN_HINTS)
    только перечисляются как report, ссылки на несуществующие файлы
    помечаются delete, остальные — report с пометкой о подписи.
    Также ищет битые .lnk в папках Startup профилей.
    """
    from core import winregapi
    out = []
    if not NT:
        return out
    for key in RUN_KEYS:
        for name, vtype, data in (winregapi.enum_values(key) or []):
            if not isinstance(data, str) or not data.strip():
                continue
            if any(h in name.lower() or h in data.lower() for h in PROTECTED_AUTORUN_HINTS):
                out.append(Finding(module='M32', kind='reg_value', target=key, name=name, action='report',
                                   detail=f'системный автозапуск (защищён): {data[:80]}'))
                continue
            exe = extract_exe_path(data)
            if exe and not path_exists_expanded(exe):
                out.append(Finding(module='M32', kind='reg_value', target=key, name=name, risk='low',
                                   action='delete', extra={'reg': {'key': key, 'name': name, 'wow64': 0}},
                                   detail=f'автозапуск несуществующего файла: {exe[:80]}'))
            else:
                sig = _signature_note(exe)
                out.append(Finding(module='M32', kind='reg_value', target=key, name=name,
                                   risk='medium' if sig else 'low', action='report',
                                   detail=f'автозапуск: {exe[:80]}' + sig))
    for prof in app.expander.profile_paths():
        for sub in (os.path.join('AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'),
                    ('ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp')):
            base = os.path.join(prof, *sub.split('\\')) if not sub.startswith('ProgramData') else os.path.join(
                app.expander.build()['env'].get('PROGRAMDATA', ''), *sub.split('\\')[1:])
            if not os.path.isdir(fs.long_path(base)):
                continue
            try:
                for e in os.scandir(fs.long_path(base)):
                    if not e.is_file(follow_symlinks=False):
                        continue
                    p = os.path.join(base, e.name)
                    if e.name.lower().endswith('.lnk'):
                        from modules.util import lnk_targets
                        try:
                            with open(fs.long_path(p), 'rb') as fh:
                                targets = [t for t in lnk_targets(fh.read(4096)) if t.lower().endswith('.exe')]
                        except OSError:
                            targets = []
                        if targets and not any(path_exists_expanded(t) for t in targets):
                            out.append(Finding(module='M32', kind='file', target=p, name=e.name,
                                               size=fs.fsize(p), risk='low', action='delete',
                                               detail='битый автозапуск в папке Startup'))
            except OSError:
                continue
    return out


def scan_services_residue(app):
    """Найти остаточные/подозрительные службы (M33, только под админом).

    Защищённые службы и svchost/system32 не проверяются. Службы ПУП
    (по имени/отображаемому имени) и службы с несуществующим бинарём
    помечаются service_disable; странные относительные пути — report.
    """
    from core import svcapi
    out = []
    if not NT or not app.admin:
        return out
    try:
        services = svcapi.enum_services()
    except Exception:
        return out
    for s in services:
        name = s['name']
        if name in app.protected_services:
            continue
        cfg = svcapi.service_config(name)
        if not cfg:
            continue
        binpath = cfg.get('binpath', '')
        if not binpath or binpath.lower().startswith(('svchost', '\\systemroot', 'system32')):
            continue
        exe = extract_exe_path(binpath)
        if _pup_match(name) or _pup_match(s.get('display', '')):
            out.append(Finding(module='M33', kind='service', target=name, name=s.get('display', name),
                               risk='high', action='service_disable', detail=f'служба ПУП: {binpath[:80]}'))
        elif exe and not os.path.isabs(exe):
            out.append(Finding(module='M33', kind='service', target=name, risk='medium', action='report',
                               detail=f'относительный/странный путь: {binpath[:80]}'))
        elif exe and os.path.isabs(exe) and not path_exists_expanded(exe):
            out.append(Finding(module='M33', kind='service', target=name, name=s.get('display', name),
                               risk='medium', action='service_disable',
                               detail=f'служба указывает на несуществующий файл: {exe[:80]}'))
    return out
