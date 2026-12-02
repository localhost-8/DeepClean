"""M80 — умный анализ приложений: место, файлы, кэши, версии, подписи.

Анализирует каталоги приложений (Program Files, ProgramData, AppData, игровые
каталоги) и для каждого приложения считает: общий размер, число файлов, кэши,
temp, логи, дампы, установщики/обновления. Дополнительно:
- несколько/старые версии одного приложения (ссылка на M40/M72);
- похожие папки (возможные дубли установок);
- цифровые подписи главных exe (WinVerifyTrust) для топ-приложений;
- неподписанные exe в пользовательских каталогах (ссылка на M56/M65).

Только отчёт (action='report'): удаление выполняют профильные модули
(M40/M41/M43/M48/M72 и другие).
"""

import os
import time

from core import fs, trust, winapi
from core.consts import (APP_ANALYSIS_MAX_APPS, APP_ANALYSIS_TOP, APP_CACHE_DIR_NAMES, APP_DUMP_DIR_NAMES,
                         APP_INSTALLER_DIR_NAMES, APP_LOG_DIR_NAMES, APP_TEMP_DIR_NAMES,
                         MAX_SIG_CHECKS, SIMILAR_DIR_THRESHOLD)
from core.model import Finding, human_size
from core.scanutil import is_protected_dir
from modules.util import group_versioned, similarity, version_key

NT = winapi.NT
USER_WRITABLE_MARKS = ('\\appdata\\', '\\temp\\', '\\downloads\\', '\\public\\', '\\programdata\\')
PROGRAMDATA_SKIP = {'microsoft', 'package cache', 'windows defender', 'regid.1991-06.com.microsoft',
                    'usoshared', 'windows', 'softwareprotectionplatform', 'windows Defender'}
ROOT_BASENAMES_SKIP = {'windows', 'winsxs', 'system volume information', '$recycle.bin'}
CATEGORY_PRIORITY = (
    ('cache', APP_CACHE_DIR_NAMES),
    ('dumps', APP_DUMP_DIR_NAMES),
    ('logs', APP_LOG_DIR_NAMES),
    ('temp', APP_TEMP_DIR_NAMES),
    ('installers', APP_INSTALLER_DIR_NAMES),
)


def _classify_file(path, depth_up=5):
    """Категория файла по имени одного из последних depth_up каталогов в пути.

    Сверяет имена каталогов без учёта регистра с наборами из
    CATEGORY_PRIORITY (cache/dumps/logs/temp/installers); при отсутствии
    совпадений возвращает None.
    """
    parts = str(path).replace('/', '\\').split('\\')
    for cat, names in CATEGORY_PRIORITY:
        for part in parts[-depth_up - 1:-1]:
            if part.lower() in names:
                return cat
    return None


def _roots(app):
    """Собрать корневые каталоги для инвентаризации приложений.

    Program Files (x86/x64), ProgramData, все AppData и игровые каталоги;
    системные корни (Windows, WinSxS и т.п.) отфильтровываются.
    Возвращает список пар (путь, флаг_пропуска_майкрософтских_имён).
    """
    env = app.expander.build()['env']
    out = []
    for var in ('PROGRAMFILES', 'PROGRAMFILES(X86)', 'PROGRAMW6432', 'PROGRAMDATA'):
        p = env.get(var)
        if p and os.path.isdir(fs.long_path(p)):
            out.append((p, var == 'PROGRAMDATA'))
    for p in app.expander.all_appdata():
        out.append((p, False))
    for p in app.expander.game_dirs():
        out.append((p, False))
    seen = set()
    uniq = []
    for p, skip_ms in out:
        if os.path.basename(p.rstrip('\\')).lower() in ROOT_BASENAMES_SKIP:
            continue
        key = os.path.normcase(os.path.normpath(p))
        if key in seen:
            continue
        seen.add(key)
        uniq.append((p, skip_ms))
    return uniq


def _iter_app_dirs(root, skip_ms):
    """Итератор каталогов верхнего уровня внутри корня root.

    Пропускает reparse-точки, симлинки и служебные имена (Common Files,
    WindowsApps и др.); при skip_ms дополнительно исключает каталоги
    Microsoft из PROGRAMDATA_SKIP. yield (имя, полный путь).
    """
    try:
        it = os.scandir(fs.long_path(root))
    except OSError:
        return
    with it:
        for e in it:
            try:
                if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                    continue
            except OSError:
                continue
            name = e.name
            if skip_ms and name.lower() in PROGRAMDATA_SKIP:
                continue
            if name.lower() in ('common files', 'windows apps', 'desktop', 'documents'):
                continue
            yield name, os.path.join(root, name)


def collect_apps(app, max_apps=APP_ANALYSIS_MAX_APPS):
    """Инвентаризация приложений с разбивкой по категориям занимаемого места.

    Обходит корни _roots, измеряет каждый каталог через _measure_app
    (дедлайн 12 c на приложение) с общим дедлайном scan_timeout_sec и
    лимитом max_apps; возвращает список dict-описаний.
    """
    apps = []
    n = 0
    global_deadline = time.monotonic() + app.settings.get('scan_timeout_sec', 180) * 2
    for root, skip_ms in _roots(app):
        if time.monotonic() > global_deadline or n >= max_apps:
            break
        for name, path in _iter_app_dirs(root, skip_ms):
            if n >= max_apps or time.monotonic() > global_deadline:
                break
            if is_protected_dir(path):
                continue
            rec = _measure_app(app, name, path, time.monotonic() + 12)
            if rec:
                rec['root'] = root
                apps.append(rec)
                n += 1
    return apps


def _measure_app(app, name, path, deadline):
    """Измерить приложение: размер, число файлов, категории, главный exe.

    Обходит дерево с max_depth=8 и лимитом файлов; суммирует размеры по
    категориям (кэш/temp/логи/дампы/установщики) и находит крупнейший
    exe на малой глубине. Возвращает dict-описание или None, если место
    не посчитано. Ограничено deadline.
    """
    total = 0
    files = 0
    cats = {'cache': 0, 'temp': 0, 'logs': 0, 'dumps': 0, 'installers': 0}
    children = {}
    main_exe = ('', 0)
    depth0 = path.rstrip('\\')
    for kind, p, sz in fs.iter_tree(path, max_depth=8, max_files=60000, deadline=deadline):
        if kind != 'file':
            if kind == 'dir' and p.count('\\') - depth0.count('\\') <= 2:
                parent = os.path.dirname(p)
                children.setdefault(parent, []).append(os.path.basename(p))
            continue
        total += sz
        files += 1
        cat = _classify_file(p)
        if cat:
            cats[cat] += sz
        if p.lower().endswith('.exe') and sz > main_exe[1] and p.count('\\') - depth0.count('\\') <= 2:
            main_exe = (p, sz)
    if total <= 0:
        return None
    return {'name': name, 'path': path, 'size': total, 'files': files, 'cats': cats,
            'children': children, 'exe': main_exe[0]}


def find_versions(apps):
    """Приложения с несколькими версиями (по именам дочерних каталогов).

    Группирует подкаталоги через group_versioned; группой считается стем
    с двумя и более версионными именами. Возвращает список dict с именем
    приложения, путём, отсортированными версиями и общим размером.
    """
    out = []
    for a in apps:
        groups = {}
        for parent, names in a['children'].items():
            for stem, items in group_versioned(names).items():
                if len(items) >= 2:
                    groups.setdefault(stem, []).extend(n for _, n in items)
        if groups:
            out.append({'app': a['name'], 'path': a['path'],
                        'versions': sorted({n for names in groups.values() for n in names}),
                        'size': a['size']})
    return out


def find_similar(apps, threshold=SIMILAR_DIR_THRESHOLD):
    """Похожие названия папок в одном корне — возможные дубли/старые копии.

    Сравнивает приложения, сгруппированные по первым трём символам имени
    (similarity >= threshold); пары, где оба имени распознаны как версии,
    пропускаются. Возвращает до 40 пар, отсортированных по суммарному
    размеру.
    """
    pairs = []
    by_root = {}
    for a in apps:
        by_root.setdefault(a['root'], []).append(a)
    for root, items in by_root.items():
        groups = {}
        for a in items:
            groups.setdefault(a['name'].lower()[:3], []).append(a)
        seen = set()
        for bucket in groups.values():
            for i in range(len(bucket)):
                for j in range(i + 1, len(bucket)):
                    a, b = bucket[i], bucket[j]
                    key = (a['path'], b['path'])
                    if key in seen:
                        continue
                    seen.add(key)
                    if version_key(a['name']) and version_key(b['name']):
                        continue
                    ratio = similarity(a['name'], b['name'])
                    if ratio >= threshold:
                        pairs.append({'a': a['name'], 'a_path': a['path'], 'a_size': a['size'],
                                      'b': b['name'], 'b_path': b['path'], 'b_size': b['size'],
                                      'ratio': round(ratio, 2)})
    return sorted(pairs, key=lambda p: -(p['a_size'] + p['b_size']))[:40]


def check_signatures(app, apps, limit=MAX_SIG_CHECKS):
    """Проверка подписи главного exe для крупнейших приложений.

    trust.verify_file вызывается для не более чем limit приложений,
    начиная с самых больших; в отчёт попадают только exe с неверной или
    отсутствующей подписью с вендором и флагом user_dir (запись в
    пользовательский каталог).
    """
    out = []
    checked = 0
    for a in sorted(apps, key=lambda x: -x['size']):
        if checked >= limit:
            break
        exe = a.get('exe')
        if not exe:
            continue
        if not os.path.isfile(fs.long_path(exe)):
            continue
        checked += 1
        ok = trust.verify_file(exe)
        if ok is False:
            vendor = ''
            try:
                vendor = trust.vendor_of(exe) or ''
            except Exception:
                vendor = ''
            out.append({'app': a['name'], 'exe': exe, 'vendor': vendor,
                        'user_dir': _is_user_writable(exe)})
    return out


def _is_user_writable(path):
    """Проверить, лежит ли путь в перезаписываемом пользователем каталоге.

    Сопоставляет путь с USER_WRITABLE_MARKS (appdata, temp, downloads,
    public, programdata). Возвращает True/False.
    """
    low = os.path.normcase(str(path))
    return any(m in low for m in USER_WRITABLE_MARKS)


def scan_app_analysis(app):
    """Собрать сводный отчёт по приложениям и вернуть list[Finding] (M80).

    Только чтение (action='report'): сводка, топ по месту, большие кэши,
    дубли версий, похожие папки и неподписанные главные exe. Реальную
    чистку выполняют профильные модули. Вне Windows возвращает пустой
    список.
    """
    m = 'M80'
    out = []
    if not NT:
        return out
    apps = collect_apps(app)
    if not apps:
        return [Finding(module=m, kind='report', target='apps', name='Анализ приложений',
                        action='report', detail='приложения не найдены')]
    total = sum(a['size'] for a in apps)
    out.append(Finding(module=m, kind='app_summary', target='apps', name='Сводка приложений',
                       action='report', count=len(apps), size=total,
                       detail=(f'{len(apps)} приложений в {len(set(a["root"] for a in apps))} корнях, '
                               f'занято ~{human_size(total)}; топ: '
                               + ', '.join(f'{a["name"]} ({human_size(a["size"])})'
                                           for a in sorted(apps, key=lambda x: -x["size"])[:5]))))
    top = sorted(apps, key=lambda x: -x['size'])[:APP_ANALYSIS_TOP]
    for a in top:
        c = a['cats']
        junk = c['cache'] + c['temp'] + c['logs'] + c['dumps'] + c['installers']
        out.append(Finding(
            module=m, kind='app_top', target=a['path'], name=a['name'], size=a['size'],
            count=a['files'], action='report', extra={'cats': c, 'exe': a['exe']},
            detail=(f'файлов: {a["files"]}, кэш {human_size(c["cache"])}, temp {human_size(c["temp"])}, '
                    f'логи {human_size(c["logs"])}, дампы {human_size(c["dumps"])}, '
                    f'установщики {human_size(c["installers"])}'
                    + (f', чистый потенциал ~{human_size(junk)}' if junk > 50 * 2 ** 20 else ''))))
    for a in sorted(apps, key=lambda x: -x['cats']['cache'])[:10]:
        if a['cats']['cache'] >= 100 * 2 ** 20:
            out.append(Finding(module=m, kind='app_cache', target=a['path'], name=a['name'],
                               size=a['cats']['cache'], action='report',
                               detail=f'большой кэш: {human_size(a["cats"]["cache"])} (M20/M26/M71/M77)'))
    for v in find_versions(apps)[:15]:
        out.append(Finding(module=m, kind='app_versions', target=v['path'], name=v['app'],
                           action='report',
                           detail=f'несколько версий: {", ".join(v["versions"][:6])} (M40/M72)'))
    for p in find_similar(apps)[:15]:
        out.append(Finding(module=m, kind='app_similar', target=f"{p['a_path']} | {p['b_path']}",
                           name=f"{p['a']} ~ {p['b']}", action='report',
                           detail=(f'похожие папки ({p["ratio"]}): {human_size(p["a_size"])} + '
                                   f'{human_size(p["b_size"])} (M43/M72)')))
    for s in check_signatures(app, apps):
        out.append(Finding(module=m, kind='app_unsigned', target=s['exe'], name=s['app'],
                           risk='medium' if s['user_dir'] else 'low', action='report',
                           detail=('главный exe НЕ ПОДПИСАН' + (f' (издатель не определён: {s["vendor"][:40]})'
                                                               if s['vendor'] else '')
                                   + (' · пользовательский каталог (M56/M65)' if s['user_dir'] else ''))))
    return out


def build_report(app):
    """Собрать структурированный отчёт по приложениям.

    Возвращает dict с ключами apps, versions, similar, unsigned;
    используется для экспорта в JSON.
    """
    apps = collect_apps(app)
    return {
        'apps': apps,
        'versions': find_versions(apps),
        'similar': find_similar(apps),
        'unsigned': check_signatures(app, apps),
    }


def print_app_report(app, out_path=None):
    """Напечатать человекочитаемый отчёт анализа приложений в консоль.

    Показывает топ по месту, большие кэши, дубли версий, похожие папки
    и неподписанные exe; при out_path дополнительно экспортирует JSON.
    Возвращает 0.
    """
    rep = build_report(app)
    apps = rep['apps']
    print('\n=== DeepClean: умный анализ приложений ===')
    if not apps:
        print('Приложения не найдены.')
        return 0
    total = sum(a['size'] for a in apps)
    print(f'Приложений: {len(apps)} · занято ~{human_size(total)}')

    print(f'\nТоп-{APP_ANALYSIS_TOP} по занимаемому месту:')
    print(f'  {"Размер":>10} {"Файлы":>8}  Кэш/Temp/Логи/Дампы/Уст.  Приложение')
    for a in sorted(apps, key=lambda x: -x['size'])[:APP_ANALYSIS_TOP]:
        c = a['cats']
        print(f'  {human_size(a["size"]):>10} {a["files"]:>8}  '
              f'{human_size(c["cache"])}/{human_size(c["temp"])}/{human_size(c["logs"])}'
              f'/{human_size(c["dumps"])}/{human_size(c["installers"])}  {a["name"]}')

    big_cache = [a for a in sorted(apps, key=lambda x: -x['cats']['cache']) if a['cats']['cache'] >= 100 * 2 ** 20][:10]
    if big_cache:
        print('\nПриложения с большими кэшами:')
        for a in big_cache:
            print(f'  {human_size(a["cats"]["cache"]):>10}  {a["name"]}  ({a["path"][:70]})')

    if rep['versions']:
        print('\nНесколько версий одного приложения (чистка: M40/M72):')
        for v in rep['versions'][:15]:
            print(f'  · {v["app"]}: {", ".join(v["versions"][:6])} — {human_size(v["size"])}')

    if rep['similar']:
        print('\nПохожие папки (возможные дубли установок):')
        for p in rep['similar'][:15]:
            print(f'  · {p["a"]} ~ {p["b"]} ({p["ratio"]}): {human_size(p["a_size"])} + {human_size(p["b_size"])}')

    if rep['unsigned']:
        print('\nПриложения с неподписанным главным exe:')
        for s in rep['unsigned'][:20]:
            print(f'  · {s["app"]}: {s["exe"][:80]}' + (' [пользовательский каталог]' if s['user_dir'] else ''))
    else:
        print('\nВсе проверенные главные exe подписаны.')

    junk_total = sum(sum(a['cats'].values()) for a in apps)
    print(f'\nИтого потенциально чистого (кэш+temp+логи+дампы+установщики): ~{human_size(junk_total)}')
    print('Чистка по приложениям: python DeepClean.py --modules M20,M26,M40,M71,M72,M77 --dry-run')
    if out_path:
        _export(rep, out_path)
        print('Экспорт JSON: ' + str(out_path))
    return 0


def _export(rep, path):
    """Сохранить отчёт анализа приложений в JSON-файл (UTF-8).

    Сериализует apps, versions, similar и unsigned с indent=1;
    возвращает путь к записанному файлу.
    """
    import json
    data = {
        'apps': [{'name': a['name'], 'path': a['path'], 'size': a['size'], 'files': a['files'],
                  'cats': a['cats'], 'exe': a['exe']} for a in rep['apps']],
        'versions': rep['versions'],
        'similar': rep['similar'],
        'unsigned': rep['unsigned'],
    }
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    return path
