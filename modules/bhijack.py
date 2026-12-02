import os
import time

from core import fs, winapi, winregapi
from core.consts import BROWSER_HIJACK_VALUES, BROWSER_POLICY_ROOTS, KNOWN_SEARCH_PROVIDERS
from core.model import ActionResult, Finding

NT = winapi.NT
HIGH_VALUES = ('ExtensionInstallForcelist', 'ExtensionInstallSources', 'ProxyMode', 'ProxyServer',
               'DefaultSearchProviderSearchURL', 'NotificationForcedSites')


def _search_ok(url):
    """Проверить, указывает ли URL на известного поставщика поиска.

    Сравнивает URL (без учёта регистра) с KNOWN_SEARCH_PROVIDERS;
    возвращает True, если найдено совпадение — значит настройка
    легальна и не является хиджаком.
    """
    low = str(url).lower()
    return any(p in low for p in KNOWN_SEARCH_PROVIDERS)


def _value_risk(name, data):
    """Оценить риск принудительной политики браузера.

    Возвращает 'high' для критичных значений (HIGH_VALUES: форс
    расширений, прокси и др.), 'low' для стандартного поисковика
    из KNOWN_SEARCH_PROVIDERS, иначе 'medium'.
    """
    if name in HIGH_VALUES:
        return 'high'
    if name == 'DefaultSearchProviderSearchURL' and _search_ok(data):
        return 'low'
    return 'medium'


def scan_browser_hijack(app):
    """Найти принудительные политики Chrome/Edge и хиджаки — list[Finding] (M68).

    Проверяет BROWSER_POLICY_ROOTS на значения из BROWSER_HIJACK_VALUES
    (форс-установки расширений, прокси, подмена поисковика) и файлы
    Firefox user.js, переопределяющие настройки. Легальные значения
    (известные поисковики) отбрасываются. Только чтение; вне Windows —
    пустой список.
    """
    m = 'M68'
    out = []
    if not NT:
        return out
    for root in BROWSER_POLICY_ROOTS:
        if not winregapi.key_exists(root):
            continue
        browser = 'Chrome' if 'Google' in root else 'Edge'
        for name, _vt, data in (winregapi.enum_values(root) or []):
            if name not in BROWSER_HIJACK_VALUES:
                continue
            risk = _value_risk(name, data)
            if risk == 'low':
                continue
            out.append(Finding(module=m, kind='reg_value', target=f'{root}\\{name}', name=f'{browser}: {name}',
                               risk=risk, action='delete', extra={'reg': {'key': root, 'name': name}},
                               detail=f'принудительная политика {browser}: {str(data)[:90]}'))
        for sub in ('ExtensionInstallForcelist', 'RestoreOnStartupURLs'):
            key = f'{root}\\{sub}'
            if winregapi.key_exists(key):
                out.append(Finding(module=m, kind='reg_key', target=key, name=f'{browser}: {sub}', risk='high',
                                   action='delete', extra={'reg': {'key': key}},
                                   detail=f'принудительная политика {browser} ({sub})'))
    out.extend(_scan_firefox_prefs(app, m))
    return out


def _scan_firefox_prefs(app, m):
    """Найти подозрительные user.js в профилях Firefox (M68).

    Читает profiles.ini каждого профиля, ищет user_pref-строки,
    меняющие домашнюю страницу, поиск или прокси. Находит первый
    матч на файл (action='delete', risk='medium'). Возвращает
    list[Finding]; ошибки чтения пропускаются.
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
            user_js = os.path.join(pdir, 'user.js')
            if not os.path.isfile(fs.long_path(user_js)):
                continue
            try:
                with open(fs.long_path(user_js), 'r', encoding='utf-8', errors='replace') as f:
                    for line in f:
                        if ('browser.startup.homepage' in line or 'search' in line.lower()
                                or 'proxy' in line.lower()) and 'user_pref' in line:
                            out.append(Finding(module=m, kind='file', target=user_js, name='user.js',
                                               size=fs.fsize(user_js), risk='medium', action='delete',
                                               detail=f'Firefox user.js переопределяет настройки: {line.strip()[:80]}'))
                            break
            except OSError:
                continue
    return out


def clean_browser_hijack(app, findings):
    """Удалить найденные хиджаки браузера и вернуть ActionResult (M68).

    Все операции (удаление значений/ключей реестра и файлов user.js)
    выполняет движок app.engine.execute; модуль только агрегирует
    счётчики done/failed/freed. dry_run учитывается движком.
    """
    r = ActionResult(module='M68', name='Хиджаки браузера')
    r.started = time.time()
    for f in findings:
        r.total += 1
        try:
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
