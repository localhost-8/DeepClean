import json
import os
import time

from core import edgerem, fs, winapi, winregapi
from core.consts import (BROWSER_HASH_CACHE_SEGS, BROWSER_ROOTS, CHROMIUM_EXT_REG_KEYS,
                         PROTECTED_EXTENSION_IDS)
from core.model import ActionResult, Finding
from modules.util import normalize_name

NT = winapi.NT


def scan_edge_removal(app):
    """Составить план удаления Microsoft Edge и вернуть список Finding.

    Делегирует core.edgerem.plan: формирует находки для штатного
    удаления Edge с учётом ограничений Windows (системная защита
    обходится только штатными путями).
    """
    return edgerem.plan(app)


def clean_edge_removal(app, findings):
    """Выполнить удаление Microsoft Edge по плану edgerem.

    Делегирует core.edgerem.clean_edge; фактические действия проходят
    через движок с подтверждением и dry-run. Возвращает ActionResult.
    """
    return edgerem.clean_edge(app, findings)


def _profile_dirs(app):
    """Собрать профили Chromium-браузеров всех пользователей.

    Для каждого браузера из BROWSER_ROOTS перечисляются подкаталоги
    'User Data' (или сам каталог при его отсутствии); возвращается
    список пар (путь профиля, имя браузера).
    """
    out = []
    for prof in app.expander.profile_paths():
        local = os.path.join(prof, 'AppData', 'Local')
        for rel, bname in BROWSER_ROOTS.items():
            base = os.path.join(local, *rel.split('/'))
            if not os.path.isdir(fs.long_path(base)):
                continue
            dirs = [base]
            ud = os.path.join(base, 'User Data')
            if os.path.isdir(fs.long_path(ud)):
                try:
                    dirs = [os.path.join(ud, e.name) for e in os.scandir(fs.long_path(ud))
                            if e.is_dir(follow_symlinks=False) and not fs.is_reparse(e)]
                except OSError:
                    dirs = [base]
            for d in dirs:
                out.append((d, bname))
    return out


def _load_json(path):
    """Прочитать JSON-файл и вернуть словарь.

    При ошибке чтения/разбора или не-словарном содержимом
    возвращает пустой словарь — профиль браузера считается битым.
    """
    try:
        with open(fs.long_path(path), 'r', encoding='utf-8', errors='replace') as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return {}


def _save_json(path, data):
    """Атомарно записать словарь в JSON-файл.

    Сначала пишется временный файл с суффиксом .dcnew, затем
    os.replace подменяет оригинал. Возвращает True при успехе,
    False при OSError.
    """
    tmp = str(path) + '.dcnew'
    try:
        with open(fs.long_path(tmp), 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False)
        os.replace(fs.long_path(tmp), fs.long_path(path))
        return True
    except OSError:
        return False


def _manifest_name(ext_dir):
    """Извлечь имя и версию расширения из его manifest.json.

    Локализованные имена вида __MSG_key__ разворачиваются через
    _locales/<locale>/messages.json (перебором default_locale/en/ru).
    Возвращает (name, version) или ('', '') при отсутствии манифеста.
    """
    try:
        entries = sorted(os.scandir(fs.long_path(ext_dir)), key=lambda e: e.name)
    except OSError:
        return '', ''
    for e in entries:
        if not e.is_dir(follow_symlinks=False):
            continue
        mf = os.path.join(e.path, 'manifest.json')
        data = _load_json(mf)
        if not data:
            continue
        name = str(data.get('name', ''))
        ver = str(data.get('version', ''))
        if name.startswith('__MSG_'):
            key = name[6:].rstrip('_').replace('__MSG_', '').lower()
            locale = data.get('default_locale', 'en')
            for cand in (locale, 'en', 'en_US', 'ru'):
                msgs = _load_json(os.path.join(e.path, '_locales', cand, 'messages.json'))
                if msgs:
                    for mk, mv in msgs.items():
                        if mk.lower() == key.lower() and isinstance(mv, dict):
                            return str(mv.get('message', key)), ver
        return name, ver
    return '', ''


def _running_browsers():
    """Определить множество имён работающих браузеров.

    Делегирует caches._running_browser_names; при любой ошибке
    возвращает пустое множество (тогда заметки о перезапуске
    не добавляются).
    """
    try:
        from modules.caches import _running_browser_names
        return _running_browser_names()
    except Exception:
        return set()


def scan_browser_extensions(app):
    """Найти расширения браузеров и их кэши, вернуть Finding (M47).

    Chromium: расширения из Preferences/Secure Preferences (защищённые
    ID и компоненты расширений 5/10 пропускаются) плюс осиротевшие
    каталоги Extensions; Firefox: .xpi-дополнения из extensions.json;
    реестр: внешние расширения с битыми путями. Также помечаются
    хэш/компонентные кэши. Удаление — по подтверждению, настройки
    браузера бэкапируются в память сессии.
    """
    m = 'M47'
    out = []
    running = _running_browsers()
    for pd, bname in _profile_dirs(app):
        ext_root = os.path.join(pd, 'Extensions')
        settings = {}
        pref_files = []
        for pf in ('Preferences', 'Secure Preferences'):
            full = os.path.join(pd, pf)
            if os.path.isfile(fs.long_path(full)):
                pref_files.append(full)
                data = _load_json(full)
                exts = (data.get('extensions') or {}).get('settings') or {}
                for eid, rec in exts.items():
                    if isinstance(rec, dict):
                        settings.setdefault(eid, (rec, full))
        ids_seen = set()
        for eid, (rec, pref_file) in settings.items():
            location = rec.get('location', 1)
            if eid in PROTECTED_EXTENSION_IDS or location in (5, 10):
                continue
            state = rec.get('state', 1)
            path = rec.get('path', '')
            ext_dir = path if path and os.path.isabs(path) else os.path.join(ext_root, eid)
            if not os.path.isdir(fs.long_path(ext_dir)):
                continue
            name, ver = _manifest_name(ext_dir)
            if not name:
                name = eid
            ids_seen.add(eid.lower())
            note = ' (браузер работает — настройки применятся после перезапуска)' if bname.lower() in running else ''
            out.append(Finding(module=m, kind='ext', target=ext_dir, name=f'{bname}: {name}', size=0,
                               risk='medium', action='ext_remove', count=1,
                               extra={'ext_id': eid, 'pref_file': pref_file, 'profile_dir': pd,
                                      'state': state},
                               detail=f'{bname} расширение {eid} v{ver}, '
                                      f'{"включено" if state == 1 else "отключено"}{note}'))
        if os.path.isdir(fs.long_path(ext_root)):
            try:
                for e in os.scandir(fs.long_path(ext_root)):
                    if e.is_dir(follow_symlinks=False) and e.name.lower() not in ids_seen:
                        name, ver = _manifest_name(e.path)
                        out.append(Finding(module=m, kind='ext', target=e.path,
                                           name=f'{bname}: {name or e.name}', size=0, risk='medium',
                                           action='ext_remove', count=1,
                                           extra={'ext_id': e.name, 'pref_file': pref_files[0] if pref_files else '',
                                                  'profile_dir': pd, 'state': 1},
                                           detail=f'{bname} расширение {e.name} (без записи в Preferences) v{ver}'))
            except OSError:
                pass
        for seg in BROWSER_HASH_CACHE_SEGS:
            d = os.path.join(pd, *seg.split('/'))
            if os.path.isdir(fs.long_path(d)):
                size, files, _, trunc = fs.dir_size(d, deadline=time.monotonic() + 30)
                out.append(Finding(module=m, kind='dir', target=d, name=seg, size=size, count=files,
                                   risk='low', action='delete',
                                   detail=f'{bname}: хэш/компонентный кэш' + (' bomb-suspect' if trunc else '')))
    out.extend(_scan_firefox_addons(app, m))
    out.extend(_scan_external_ext_reg(app, m))
    return out


def _scan_firefox_addons(app, m):
    """Найти дополнения Firefox по profiles.ini и extensions.json.

    Учитываются локации app-profile/app-system-addons/app-builtin
    с существующим .xpi-файлом; находки помечаются ffext_remove.
    Битые профили и отсутствующие файлы пропускаются.
    """
    out = []
    for prof in app.expander.profile_paths():
        ff = os.path.join(prof, 'AppData', 'Roaming', 'Mozilla', 'Firefox')
        ini = os.path.join(ff, 'profiles.ini')
        if not os.path.isfile(fs.long_path(ini)):
            continue
        try:
            with open(fs.long_path(ini), 'r', encoding='utf-8', errors='replace') as f:
                text = f.read()
        except OSError:
            continue
        import re
        for mpath in re.findall(r'^Path=(.+)$', text, re.M):
            pdir = mpath if os.path.isabs(mpath) else os.path.join(ff, mpath.strip())
            if not os.path.isdir(fs.long_path(pdir)):
                continue
            data = _load_json(os.path.join(pdir, 'extensions.json'))
            for addon in data.get('addons', []):
                if not isinstance(addon, dict):
                    continue
                loc = str(addon.get('location', '') or '')
                path = str(addon.get('path', '') or '')
                if loc not in ('app-profile', 'app-system-addons', 'app-builtin') or not path:
                    continue
                if not path.lower().endswith('.xpi') or not os.path.isfile(fs.long_path(path)):
                    continue
                name = ((addon.get('defaultLocale') or {}).get('name')) or addon.get('id', 'addon')
                out.append(Finding(module=m, kind='ffext', target=path, name=f'Firefox: {name}', size=fs.fsize(path),
                                   risk='medium', action='ffext_remove', count=1,
                                   extra={'profile_dir': pdir},
                                   detail=f'Firefox дополнение {addon.get("id", "")} v{addon.get("version", "")}'))
    return out


def _scan_external_ext_reg(app, m):
    """Найти в реестре внешние Chromium-расширения с битыми путями.

    Перебирает CHROMIUM_EXT_REG_KEYS; записи, чей путь не существует,
    помечаются delete (остальные внешние расширения не трогаются).
    """
    out = []
    if not NT:
        return out
    for key in CHROMIUM_EXT_REG_KEYS:
        for sub in (winregapi.enum_keys(key) or []):
            p = winregapi.query_value(f'{key}\\{sub}', 'path')
            if p and not os.path.exists(fs.long_path(os.path.expandvars(p).strip('"'))):
                out.append(Finding(module=m, kind='reg_key', target=f'{key}\\{sub}', name=sub, risk='medium',
                                   action='delete', extra={'reg': {'key': f'{key}\\{sub}'}},
                                   detail='внешнее расширение указывает на несуществующий файл'))
    return out


def clean_browser_extensions(app, findings):
    """Удалить расширения/кэши браузеров по находкам M47.

    ext_remove: каталог расширения удаляется, запись вычищается
    из Preferences/Secure Preferences с бэкапом настроек в память
    сессии (zero-trace); ffext_remove — удаление .xpi; остальные
    действия через движок. В dry_run — имитация. Возвращает
    ActionResult.
    """
    r = ActionResult(module='M47', name='Расширения и кэши браузеров')
    r.started = time.time()
    dry = app.dry_run
    for f in findings:
        r.total += 1
        try:
            if f.action == 'ext_remove':
                if dry:
                    r.done += 1
                    continue
                fs.delete_tree(f.target)
                pref = f.extra.get('pref_file')
                eid = f.extra.get('ext_id')
                if pref and eid and os.path.isfile(fs.long_path(pref)):
                    data = _load_json(pref)
                    exts = (data.get('extensions') or {}).get('settings')
                    if isinstance(exts, dict) and eid in exts:
                        # zero-trace: бэкап настроек браузера — в RAM сессии
                        try:
                            app.remember_backup(
                                'prefs', json.dumps(data, ensure_ascii=False),
                                name=normalize_name(os.path.basename(f.extra.get("profile_dir", "p"))))
                        except Exception:
                            pass
                        del exts[eid]
                        if _save_json(pref, data):
                            r.done += 1
                            r.quarantined += 0
                        else:
                            r.done += 1
                            r.errors.append(f'{pref}: настройки не обновлены (бэкап в памяти сессии)')
                    else:
                        r.done += 1
                else:
                    r.done += 1
            elif f.action == 'ffext_remove':
                if dry:
                    r.done += 1
                    continue
                ok = fs.delete_file(f.target)
                r.done += 1 if ok else 0
                r.failed += 0 if ok else 1
            else:
                st = app.engine.execute(f)
                status = st.get('status', 'done')
                r.done += 1 if status in ('done', 'dry') else 0
                r.failed += 0 if status in ('done', 'dry') else 1
                r.freed += st.get('freed', 0)
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {e}')
    r.finished = time.time()
    return r
