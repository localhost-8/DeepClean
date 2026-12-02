import os
import time

from core import fs, winapi
from core.consts import UNINSTALL_KEYS
from core.model import ActionResult, Finding

NT = winapi.NT
HKCU_ENV_KEY = r'HKCU\Environment'
HKLM_ENV_KEY = r'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
APP_PATHS_KEY = r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths'
SYSTEM_PATH_VARS = ('Path', 'PSModulePath')


def split_entries(raw):
    """Разбить строку PATH-подобного значения на непустые элементы.

    Делит по ';' и отбрасывает пустые/пробельные записи;
    возвращает список строк.
    """
    return [e for e in str(raw or '').split(';') if e.strip()]


def entry_is_dead(entry, exists_fn=None):
    """Проверить, указывает ли элемент PATH на несуществующий путь.

    Записи с переменными окружения (%) пропускаются как непроверяемые;
    exists_fn позволяет подменить проверку существования (для тестов).
    Возвращает True, если путь разворачивается в несуществующий.
    """
    entry = entry.strip()
    if not entry:
        return False
    if '%' in entry:
        return False
    exists = exists_fn or (lambda p: os.path.exists(p))
    return not exists(os.path.expandvars(entry))


def clean_path_value(raw, exists_fn=None):
    """Очистить значение PATH: убрать дубли и мёртвые пути.

    Возвращает кортеж (очищенная_строка, список_удалённых). Дубли
    сравниваются по normcase/normpath; порядок живых записей
    сохраняется.
    """
    entries = split_entries(raw)
    kept = []
    removed = []
    seen = set()
    for e in entries:
        key = os.path.normcase(os.path.normpath(e.strip()))
        if key in seen:
            removed.append(e)
            continue
        seen.add(key)
        if entry_is_dead(e, exists_fn):
            removed.append(e)
            continue
        kept.append(e.strip())
    return ';'.join(kept), removed


def _path_findings(out, key, name, exists_fn=None):
    """Добавить находки по мёртвым/дублирующимся элементам PATH (M78).

    Читает значение name из ключа key, чистит через clean_path_value
    и добавляет по одной находке (kind='reg_value', mode='path_fix')
    на каждый удалённый элемент. Ошибки чтения реестра пропускаются.
    """
    from core import winregapi
    try:
        raw = winregapi.query_value(key, name)
    except Exception:
        return
    if not raw or not isinstance(raw, str):
        return
    removed = clean_path_value(raw, exists_fn)[1]
    for e in removed:
        out.append(Finding(module='M78', kind='reg_value', target=key, name=e, risk='medium',
                           action='report',
                           extra={'reg': {'key': key, 'name': name, 'wow64': 0}, 'entry': e,
                                  'mode': 'path_fix'},
                           detail=f'мёртвый/дублирующийся элемент PATH: {e[:90]}'))


def _temp_findings(out, app):
    """Проверить TEMP/TMP на несуществующие каталоги (M78).

    Читает TEMP и TMP из пользовательской и машинной веток Environment;
    значения с нераскрытыми переменными пропускаются. Битые пути
    получают finding с action='report' для последующего исправления.
    """
    from core import winregapi
    for key in (HKCU_ENV_KEY, HKLM_ENV_KEY):
        for name in ('TEMP', 'TMP'):
            try:
                v = winregapi.query_value(key, name)
            except Exception:
                continue
            if not v or not isinstance(v, str):
                continue
            p = os.path.expandvars(v)
            if '%' in p:
                continue
            if os.path.isdir(fs.long_path(p)):
                continue
            out.append(Finding(module='M78', kind='reg_value', target=key, name=name, risk='medium',
                               action='report', extra={'reg': {'key': key, 'name': name, 'wow64': 0}},
                               detail=f'{name} указывает на несуществующий каталог: {p[:90]}'))


def _app_paths_findings(out):
    """Найти битые записи App Paths (M78).

    Обходит подразделы APP_PATHS_KEY: если путь по умолчанию указывает
    на несуществующий .exe, ключ помечается к удалению
    (kind='reg_key', action='delete'). Записи с переменными
    окружения пропускаются.
    """
    from core import winregapi
    try:
        subs = winregapi.enum_keys(APP_PATHS_KEY) or []
    except Exception:
        return
    for sub in subs:
        key = f'{APP_PATHS_KEY}\\{sub}'
        try:
            v = winregapi.query_value(key, '')
        except Exception:
            continue
        if not v or not isinstance(v, str):
            continue
        exe = os.path.expandvars(v.strip('"'))
        if '%' in exe or not exe.lower().endswith('.exe'):
            continue
        if os.path.exists(fs.long_path(exe)):
            continue
        out.append(Finding(module='M78', kind='reg_key', target=key, name=sub, risk='medium',
                           action='delete', extra={'reg': {'key': key, 'wow64': 0}},
                           detail=f'App Paths: {sub} указывает на несуществующий файл'))


def _uninstall_findings(out, app):
    """Найти осиротевшие записи деинсталляторов (M78).

    Проверяет UNINSTALL_KEYS: если и UninstallString, и InstallLocation
    указывают на несуществующие объекты, запись помечается к удалению
    (kind='reg_key', action='delete'). Записи без UninstallString
    пропускаются.
    """
    from core import winregapi
    for root in UNINSTALL_KEYS:
        try:
            subs = winregapi.enum_keys(root) or []
        except Exception:
            continue
        for sub in subs:
            key = f'{root}\\{sub}'
            try:
                disp = winregapi.query_value(key, 'DisplayName') or sub
                un = winregapi.query_value(key, 'UninstallString') or ''
                loc = winregapi.query_value(key, 'InstallLocation') or ''
            except Exception:
                continue
            if not un:
                continue
            exe = os.path.expandvars(un.strip('"').split(' /')[0].split(' /U')[0])
            if '%' in exe or not exe:
                continue
            if os.path.exists(fs.long_path(exe)):
                continue
            if loc and os.path.isdir(fs.long_path(os.path.expandvars(loc))):
                continue
            out.append(Finding(module='M78', kind='reg_key', target=key, name=str(disp), risk='medium',
                               action='delete', extra={'reg': {'key': key, 'wow64': 0}},
                               detail=f'осиротевшая запись деинсталлятора: {str(disp)[:60]}'))


def scan_env_errors(app, exists_fn=None):
    """Найти ошибки конфигурации среды — list[Finding] (M78).

    Проверяет мёртвые/дублирующиеся элементы PATH (HKCU всегда,
    HKLM/PSModulePath — с правами администратора), битые TEMP/TMP,
    App Paths и осиротевшие деинсталляторы. Только чтение; вне
    Windows — пустой список. exists_fn — для тестов.
    """
    out = []
    if not NT:
        return out
    _path_findings(out, HKCU_ENV_KEY, 'Path', exists_fn)
    if app.admin:
        _path_findings(out, HKLM_ENV_KEY, 'Path', exists_fn)
        for var in SYSTEM_PATH_VARS[1:]:
            _path_findings(out, HKLM_ENV_KEY, var, exists_fn)
    _temp_findings(out, app)
    if app.admin:
        _app_paths_findings(out)
        _uninstall_findings(out, app)
    return out


def clean_env_errors(app, findings):
    """Исправить ошибки конфигурации и вернуть ActionResult (M78).

    path_fix перезаписывает очищенное значение PATH (обработка
    каждого ключа один раз — done_paths); reg_key удаляется через
    delete_tree; прочие находки (report) пропускаются в skipped.
    dry_run — только счёт.
    """
    r = ActionResult(module='M78', name='Ошибки конфигурации')
    r.started = time.time()
    from core import winregapi
    done_paths = set()
    for f in findings:
        r.total += 1
        try:
            if app.dry_run:
                r.done += 1
                continue
            if f.extra.get('mode') == 'path_fix':
                reg = f.extra.get('reg', {})
                key = reg.get('key', f.target)
                name = reg.get('name', 'Path')
                if (key, name) in done_paths:
                    r.done += 1
                    continue
                raw = winregapi.query_value(key, name) or ''
                cleaned, _ = clean_path_value(raw)
                winregapi.set_value(key, name, cleaned, 2)
                done_paths.add((key, name))
                r.done += 1
                continue
            if f.kind == 'reg_key':
                reg = f.extra.get('reg', {})
                if winregapi.delete_tree(reg.get('key') or f.target, reg.get('wow64', 0)):
                    r.done += 1
                else:
                    r.failed += 1
            else:
                r.skipped += 1
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {e}')
    r.finished = time.time()
    return r
