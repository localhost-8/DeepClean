import os
import time

from core import fs, winapi, winregapi
from core.consts import BACKGROUND_APPS_KEYS, RUN_KEYS
from core.model import ActionResult, Finding
from modules.util import extract_exe_path, path_exists_expanded

NT = winapi.NT
UPDATER_EXES = ('googleupdate.exe', 'edgeupdate.exe', 'update.exe', 'updater.exe', 'software_reporter_tool.exe',
                'googleupdate_setup.exe', 'microsoftedgeupdate.exe')


def scan_background_modes(app):
    """Найти включённые фоновые режимы и обновляторы — list[Finding] (M50).

    Проверяет значения реестра BACKGROUND_APPS_KEYS (глобальный тумблер
    UWP-фоновых приложений) и автозапуск обновляторов (Google Update,
    Edge Update и др.). Только чтение, изменения — в clean_background_modes.
    """
    m = 'M50'
    out = []
    for key, value_name in BACKGROUND_APPS_KEYS:
        try:
            cur = winregapi.query_value(key, value_name)
        except Exception:
            cur = None
        want = 0 if value_name == 'BackgroundAppGlobalToggle' else 1
        if cur != want:
            out.append(Finding(module=m, kind='reg_value', target=f'{key}\\{value_name}', name=value_name,
                               risk='medium', action='bg_set',
                               extra={'reg': {'key': key, 'name': value_name}, 'value': want},
                               detail='выключить фоновый режим UWP-приложений'))
    out.extend(_scan_updater_autorun(app, m))
    return out


def _startup_dirs(app):
    """Собрать каталоги автозагрузки (Startup) для всех профилей.

    Возвращает пользовательские Startup каждого профиля и общий
    в PROGRAMDATA. Только пути, без проверки существования.
    """
    out = []
    for prof in app.expander.profile_paths():
        out.append(os.path.join(prof, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs',
                                'Startup'))
    env = app.expander.build()['env']
    if env.get('PROGRAMDATA'):
        out.append(os.path.join(env['PROGRAMDATA'], 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'))
    return out


def _scan_updater_autorun(app, m):
    """Найти автозапуск обновляторов в Startup и RUN_KEYS (M50).

    Ищет ярлыки/скрипты с именами из UPDATER_EXES в каталогах
    автозагрузки (action='delete') и одноимённые значения реестра
    Run (action='reg_backup_delete'). Возвращает list[Finding].
    """
    out = []
    for d in _startup_dirs(app):
        if not os.path.isdir(fs.long_path(d)):
            continue
        try:
            for e in os.scandir(fs.long_path(d)):
                if not e.is_file(follow_symlinks=False):
                    continue
                low = e.name.lower()
                if not low.endswith(('.lnk', '.exe', '.bat', '.cmd', '.vbs')):
                    continue
                if any(u in low for u in UPDATER_EXES):
                    out.append(Finding(module=m, kind='file', target=os.path.join(d, e.name), name=e.name,
                                       risk='medium', action='delete', detail='автозапуск обновлятора в автозагрузке'))
        except OSError:
            continue
    for key in RUN_KEYS:
        wow64 = 32 if 'WOW6432Node' in key else 0
        try:
            values = winregapi.enum_values(key, wow64) or []
        except Exception:
            continue
        for name, _vt, data in values:
            exe = extract_exe_path(str(data))
            base = os.path.basename(exe).lower()
            if base in UPDATER_EXES:
                out.append(Finding(module=m, kind='reg_value', target=f'{key}\\{name}', name=name, risk='medium',
                                   action='reg_backup_delete',
                                   extra={'reg': {'key': key, 'name': name, 'wow64': wow64}, 'data': str(data)},
                                   detail=f'автозапуск обновлятора ({base})'))
    return out


def clean_background_modes(app, findings):
    """Выключить фоновые режимы и убрать обновляторы — ActionResult (M50).

    bg_set записывает тумблеры реестра; reg_backup_delete перед удалением
    значения Run сохраняет копию в HKCU/SOFTWARE/DeepClean/StartupBackup;
    прочие действия выполняет движок app.engine.execute. dry_run — только
    счёт, ошибки изолируются в errors.
    """
    r = ActionResult(module='M50', name='Фоновые режимы и обновляторы')
    r.started = time.time()
    backup_key = r'HKCU\SOFTWARE\DeepClean\StartupBackup'
    for f in findings:
        r.total += 1
        try:
            if f.action == 'bg_set':
                if app.dry_run:
                    r.done += 1
                    continue
                reg = f.extra.get('reg', {})
                winregapi.set_value(reg.get('key'), reg.get('name'), f.extra.get('value'))
                r.done += 1
            elif f.action == 'reg_backup_delete':
                if app.dry_run:
                    r.done += 1
                    continue
                reg = f.extra.get('reg', {})
                stamp = time.strftime('%Y%m%d_%H%M%S')
                safe_key = str(reg.get('key', 'k')).replace('\\', '_')
                safe_name = str(reg.get('name', 'v'))
                try:
                    winregapi.set_value(backup_key, f'{safe_key}__{safe_name}__{stamp}',
                                        f.extra.get('data', ''))
                except Exception:
                    pass
                winregapi.delete_value(reg.get('key'), reg.get('name'), reg.get('wow64', 0))
                r.done += 1
            else:
                st = app.engine.execute(f)
                status = st.get('status', 'done')
                r.done += 1 if status in ('done', 'dry') else 0
                r.failed += 0 if status in ('done', 'dry') else 1
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {e}')
    r.finished = time.time()
    return r
