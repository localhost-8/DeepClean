import os
import subprocess
import time

from core import appx, fs, safemode, svcapi, tasksched, winapi, winregapi
from core.consts import (EDGE_REG_KEYS, EDGE_UNINSTALL_ARGS, EDGE_UPDATE_SERVICES, WEB_APPX_JUNK)
from core.model import ActionResult, Finding, human_size
from core import scanutil


def edge_setup_candidates(app):
    """Найти установленные копии Edge и их setup.exe (системные и пользовательские).

    Проверяет Program Files-ветки и профили пользователей; при отсутствии setup.exe
    в Application ищет в подкаталогах Installer. Возвращает список словарей
    setup/level/base; ошибки scandir изолируются.
    """
    roots = []
    env = app.expander.build()['env']
    for key in ('PROGRAMFILES(X86)', 'PROGRAMFILES', 'PROGRAMW6432'):
        if env.get(key):
            roots.append((os.path.join(env[key], 'Microsoft', 'Edge'), 'system'))
    for prof in app.expander.profile_paths():
        roots.append((os.path.join(prof, 'AppData', 'Local', 'Microsoft', 'Edge'), 'user'))
    out = []
    for base, level in roots:
        app_dir = os.path.join(base, 'Application')
        if not os.path.isdir(fs.long_path(app_dir)):
            continue
        setup = os.path.join(app_dir, 'setup.exe')
        if os.path.isfile(fs.long_path(setup)):
            out.append({'setup': setup, 'level': level, 'base': base})
            continue
        try:
            for e in os.scandir(fs.long_path(app_dir)):
                cand = os.path.join(e.path, 'Installer', 'setup.exe')
                if os.path.isfile(fs.long_path(cand)):
                    out.append({'setup': cand, 'level': level, 'base': base})
                    break
        except OSError:
            pass
    return out


def edge_user_data_dirs(app):
    """Собрать каталоги данных Edge: профили пользователей и ProgramData.

    Включает AppData\\Local\\Microsoft\\Edge каждого профиля, а также
    ProgramData\\Microsoft\\EdgeUpdate и \\Edge. Возвращает список путей (без проверки существования).
    """
    out = []
    for prof in app.expander.profile_paths():
        out.append(os.path.join(prof, 'AppData', 'Local', 'Microsoft', 'Edge'))
    env = app.expander.build()['env']
    if env.get('PROGRAMDATA'):
        out.append(os.path.join(env['PROGRAMDATA'], 'Microsoft', 'EdgeUpdate'))
        out.append(os.path.join(env['PROGRAMDATA'], 'Microsoft', 'Edge'))
    return out


def edge_shortcuts(app):
    """Найти .lnk-ярлыки Microsoft Edge в меню Пуск, Quick Launch, на рабочем столе.

    Обходит профили пользователей и PUBLIC, а также общесистемное меню Пуск;
    имя файла должно содержать 'microsoft edge'. Ошибки scandir изолируются.
    """
    out = []
    for prof in app.expander.profile_paths() + [os.environ.get('PUBLIC', '')]:
        if not prof:
            continue
        for sub in (os.path.join('AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs'),
                    os.path.join('AppData', 'Roaming', 'Microsoft', 'Internet Explorer', 'Quick Launch'),
                    'Desktop'):
            d = os.path.join(prof, sub)
            if not os.path.isdir(fs.long_path(d)):
                continue
            try:
                for e in os.scandir(fs.long_path(d)):
                    low = e.name.lower()
                    if e.is_file(follow_symlinks=False) and low.endswith('.lnk') and 'microsoft edge' in low:
                        out.append(os.path.join(d, e.name))
            except OSError:
                continue
    env = app.expander.build()['env']
    if env.get('PROGRAMDATA'):
        d = os.path.join(env['PROGRAMDATA'], 'Microsoft', 'Windows', 'Start Menu', 'Programs')
        if os.path.isdir(fs.long_path(d)):
            try:
                for e in os.scandir(fs.long_path(d)):
                    low = e.name.lower()
                    if e.is_file(follow_symlinks=False) and low.endswith('.lnk') and 'microsoft edge' in low:
                        out.append(os.path.join(d, e.name))
            except OSError:
                pass
    return out


def running_edge_processes():
    """Вернуть список запущенных процессов msedge.exe из снапшота procman.

    Сравнение имени в нижнем регистре; снимок берётся без интервала (interval=0.0).
    """
    from core.procman import snapshot
    out = []
    for p in snapshot(interval=0.0):
        if p['name'].lower() == 'msedge.exe':
            out.append(p)
    return out


def plan(app):
    """Составить план находок модуля M46 для удаления Microsoft Edge и его следов.

    Включает: процессы msedge, деинсталляции через setup.exe, службы EdgeUpdate,
    задачи Планировщика, каталоги (профиль — только при edge_remove_user_data),
    ветки реестра, ярлыки и веб-виджеты UWP. Защищённые каталоги пропускаются;
    ошибки отдельных источников изолируются. Возвращает список Finding.
    """
    m = 'M46'
    out = []
    mode = safemode.mode_name()
    installs = edge_setup_candidates(app)
    out.append(Finding(module=m, kind='report', target='Edge', name='Режим', risk='low', action='report',
                       detail=f'Edge: {len(installs)} установок | {mode} — удаление надёжнее в безопасном режиме'))
    for p in running_edge_processes():
        out.append(Finding(module=m, kind='process', target=str(p['pid']), name=p['name'], risk='medium',
                           action='process', extra={'pid': p['pid'], 'mode': 'kill'},
                           detail='завершить перед удалением'))
    for inst in installs:
        args = [inst['setup']] + list(EDGE_UNINSTALL_ARGS)
        if inst['level'] == 'system':
            args.append('--system-level')
        out.append(Finding(module=m, kind='uninstall', target=inst['setup'], name='Microsoft Edge',
                           risk='high', action='uninstall', extra={'cmd': args, 'timeout': 1800},
                           detail='штатный деинсталлятор Edge (' + inst['level'] + ')'))
    for svc in EDGE_UPDATE_SERVICES:
        try:
            st = svcapi.service_state(svc)
        except Exception:
            st = None
        if st is not None:
            out.append(Finding(module=m, kind='service', target=svc, name=svc, risk='medium',
                               action='service_delete', detail='служба обновления Edge'))
    try:
        tasks, _hidden = tasksched.audit_tasks()
        for rec in tasks:
            if rec.get('name', '').startswith('MicrosoftEdgeUpdate'):
                out.append(Finding(module=m, kind='task', target=rec.get('path', rec.get('name')),
                                   name=rec.get('name'), risk='medium', action='task',
                                   detail='задача EdgeUpdate'))
    except Exception:
        pass
    dirs = []
    env = app.expander.build()['env']
    if env.get('PROGRAMDATA'):
        dirs.append(os.path.join(env['PROGRAMDATA'], 'Microsoft', 'EdgeUpdate'))
    for prof in app.expander.profile_paths():
        dirs.append(os.path.join(prof, 'AppData', 'Local', 'Microsoft', 'EdgeUpdate'))
    for inst in installs:
        dirs.append(os.path.join(inst['base'], 'Application'))
    wipe_user = bool(app.settings.get('edge_remove_user_data', False))
    for d in edge_user_data_dirs(app):
        if os.path.isdir(fs.long_path(d)) and (wipe_user or 'EdgeUpdate' in d):
            dirs.append(d)
    seen = set()
    for d in dirs:
        key = os.path.normcase(os.path.normpath(d))
        if key in seen or not os.path.isdir(fs.long_path(d)):
            continue
        seen.add(key)
        if scanutil.is_protected_dir(d):
            continue
        size, files, _, trunc = fs.dir_size(d, deadline=time.monotonic() + 60)
        note = 'профиль Edge (пароли/закладки)' if d.endswith('Edge') else 'данные EdgeUpdate'
        out.append(Finding(module=m, kind='dir', target=d, name=os.path.basename(d), size=size,
                           count=files, risk='high' if d.endswith('Edge') else 'medium', action='delete',
                           detail=note + (' | БУДЕТ УДАЛЁН ПОЛЬЗОВАТЕЛЬСКИЙ ПРОФИЛЬ' if d.endswith('Edge') else '')
                                 + (' bomb-suspect' if trunc else '')))
    for k in EDGE_REG_KEYS:
        if winregapi.key_exists(k):
            out.append(Finding(module=m, kind='reg_key', target=k, name=k, risk='medium', action='delete',
                               extra={'reg': {'key': k}}, detail='ветка EdgeUpdate'))
    for p in edge_shortcuts(app):
        out.append(Finding(module=m, kind='file', target=p, name=os.path.basename(p), risk='low',
                           action='delete', detail='ярлык Edge'))
    for pkg in WEB_APPX_JUNK:
        out.append(Finding(module=m, kind='appx', target=pkg, name=pkg, risk='medium', action='report',
                           detail='веб-виджеты/новости (UWP)'))
    if not installs:
        out.append(Finding(module=m, kind='report', target='Edge', name='Edge не найден', risk='low',
                           action='report', detail='установочных каталогов Edge не обнаружено — только следы'))
    return out


def clean_edge(app, findings):
    """Выполнить план удаления Edge по находкам и вернуть ActionResult модуля M46.

    Обрабатывает процессы, деинсталляторы, службы, задачи, appx и прочее через
    engine либо напрямую; в dry_run только счётчики. Ошибки каждой находки
    изолируются в r.errors; в конце (не dry, admin) выставляет политику
    запрета автообновления до Chromium через реестр.
    """
    r = ActionResult(module='M46', name='Удаление Edge и веб-мусора')
    r.started = time.time()
    dry = app.dry_run
    for f in findings:
        r.total += 1
        try:
            if f.kind == 'process' and f.action == 'process':
                st = app.engine.execute(f)
                r.done += 1 if st.get('status') in ('done', 'dry') else 0
                r.failed += 0 if st.get('status') in ('done', 'dry') else 1
            elif f.kind == 'uninstall':
                if dry:
                    r.done += 1
                    continue
                cmd = f.extra.get('cmd')
                proc = subprocess.run(cmd, capture_output=True, timeout=f.extra.get('timeout', 1800),
                                      creationflags=0x08000000 if winapi.NT else 0)
                if proc.returncode == 0:
                    r.done += 1
                    r.freed += f.size
                else:
                    r.failed += 1
                    r.errors.append(f'uninstall rc={proc.returncode}')
            elif f.kind == 'service':
                if dry:
                    r.done += 1
                    continue
                name = f.target
                try:
                    svcapi.stop_service(name, timeout=30)
                except Exception:
                    pass
                try:
                    svcapi.set_start_type(name, svcapi.SERVICE_DISABLED)
                    svcapi.delete_service(name)
                    r.done += 1
                except Exception as e:
                    r.failed += 1
                    r.errors.append(f'{name}: {e}')
            elif f.kind == 'task':
                if dry:
                    r.done += 1
                    continue
                try:
                    ok = tasksched.delete_task(f.target)
                    r.done += 1 if ok else 0
                    r.failed += 0 if ok else 1
                except Exception:
                    r.failed += 1
            elif f.kind == 'appx':
                if dry:
                    r.done += 1
                    continue
                ok, err = appx.remove_appx_by_name(f.target)
                r.done += 1 if ok else 0
                r.failed += 0 if ok else 1
                if not ok and err:
                    r.errors.append(err)
            else:
                st = app.engine.execute(f)
                status = st.get('status', 'done')
                if status in ('done', 'dry'):
                    r.done += 1
                else:
                    r.failed += 1
                r.freed += st.get('freed', 0)
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {e}')
    if not dry and app.admin:
        try:
            winregapi.set_value(r'HKLM\SOFTWARE\Policies\Microsoft\EdgeUpdate', 'DoNotUpdateToEdgeWithChromium',
                                1)
        except Exception:
            pass
    r.finished = time.time()
    return r
