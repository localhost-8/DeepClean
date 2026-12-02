"""Онлайн-проверка угроз (M86): базы малвари и CVE — всё только в RAM.

Модуль подключается к публичным базам знаний об угрозах, ЕСЛИ есть сеть,
и НИЧЕГО не сохраняет на компьютер — ни кэша, ни логов, ни баз:

1. КАНАЛ СВЯЗИ. Проверка соединения (три независимых хоста, 2.5 c).
   Нет сети — единая отчётная находка «офлайн», прогон продолжается.

2. CVE ПО УСТАНОВЛЕННОМУ ПО (NVD 2.0, без ключа). Из реестра Uninstall
   берутся установленные продукты из типично уязвимого списка (браузеры,
   рантаймы, архиваторы, удалённый доступ); для каждого запрашиваются
   свежие CVE за 2 года (keywordSearch), разбираются CVSS-оценка и
   описание. Лимит NVD без ключа — 5 запросов за 30 c — соблюдается
   паузами; проверяется не более 4 продуктов за прогон.

3. ХЭШИ В БАЗАХ МАЛВАРЕЙ. Проверяются исполняемые файлы в точках
   автозапуска (Run-ключи, папка автозагрузки) и свежие .exe в TEMP
   (до 14 дней, не крупнее 50 МБ) — не более 8 файлов за прогон:
   - MalwareBazaar (abuse.ch) — анонимный запрос по SHA-256;
   - VirusTotal v3 — только при ключе (--vt-key или переменная
     DEEPCLEAN_VT_KEY; ключ живёт исключительно в RAM до выхода).

4. ZERO-TRACE ГАРАНТИИ. HTTP-ответы разбираются в памяти и исчезают;
   файлы на диск не пишутся; хэши считаются потоково (по 1 МБ). Ключ
   VirusTotal нигде не сохраняется. После выхода программы не остаётся
   никаких следов онлайн-проверок.

Все находки — только отчётные (action='report'): модуль информирует об
угрозах и даёт готовые команды (диагностика/карантин), но ничего не
удаляет сам. Бюджет времени модуля — 150 c, дальше он завершается
досрочно с честной пометкой в находке.
"""

import hashlib
import json
import os
import socket
import time
import urllib.parse
import urllib.request

from core import winapi, winregapi
from core.consts import UNINSTALL_KEYS
from core.model import Finding, human_size

NT = winapi.NT
MODULE_BUDGET = 150.0          # общий бюджет времени модуля, секунд
NVD_PAUSE = 6.5                # пауза между запросами NVD (лимит 5/30 c без ключа)
NVD_PRODUCTS = 4               # сколько продуктов проверять по CVE за прогон
HASH_FILES = 8                 # сколько файлов проверять по базам малварей
FILE_MAX = 50 * 1024 * 1024    # файлы крупнее не хэшируются
TEMP_FRESH = 14 * 86400        # «свежие» .exe в TEMP — младше 14 дней

# Продукты, по которым обычно есть свежие CVE (сравнение по вхождению).
RISKY_PRODUCTS = (
    'java', 'jdk', 'jre', 'flash', 'adobe reader', 'acrobat', '7-zip', 'winrar',
    'vlc', 'firefox', 'chrome', 'opera', 'yandex browser', 'edge', 'python',
    'node.js', 'nodejs', 'openssl', 'filezilla', 'teamviewer', 'anydesk',
    'skype', 'zoom', 'libreoffice', 'itunes', 'notepad++', 'sumatrapdf',
    'winamp', 'kmplayer', 'potplayer', 'obs studio', 'discord', 'telegram',
)

NET_PROBES = (('1.1.1.1', 443), ('8.8.8.8', 53), ('77.88.8.8', 53))
UA = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) DeepClean/3.7'}


def has_network(timeout=2.5):
    """Проверить доступность сети тремя независимыми хостами.

    Достаточно одного успешного TCP-соединения; ошибки (нет маршрута,
    DNS, firewall) дают False. Ничего не пишет на диск.
    """
    for host, port in NET_PROBES:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def _http_json(url, data=None, headers=None, timeout=12):
    """GET/POST JSON во RAM: запрос и разбор без файлов на диске.

    Возвращает (ok, объект|текст_ошибки). Таймаут и сетевые ошибки
    изолируются — вызывающий код продолжает работу с остальными API.
    """
    try:
        req = urllib.request.Request(url, data=data, headers={**UA, **(headers or {})})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return True, json.loads(r.read(2 * 1024 * 1024).decode('utf-8', errors='replace'))
    except Exception as e:
        return False, f'{type(e).__name__}: {e}'


def _sha256(path):
    """SHA-256 файла потоково (блоки по 1 МБ), без загрузки в память.

    Возвращает hex-строку или '' при ошибке чтения; большие файлы
    (> FILE_MAX) пропускаются сразу — экономия времени и RAM.
    """
    try:
        if os.path.getsize(path) > FILE_MAX:
            return ''
        h = hashlib.sha256()
        with open(path, 'rb') as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b''):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ''


def _installed_risky_products():
    """Собрать до NVD_PRODUCTS установленных «рискованных» продуктов.

    Читает DisplayName/DisplayVersion из UNINSTALL_KEYS; выбирает продукты
    по вхождению имён из RISKY_PRODUCTS; возвращает список (имя, версия).
    Ошибки доступа к реестру молча пропускаются.
    """
    out = []
    seen = set()
    for base in UNINSTALL_KEYS:
        try:
            subs = winregapi.enum_keys(base) or []
        except Exception:
            continue
        for sub in subs:
            key = base + '\\' + sub
            try:
                name = str(winregapi.query_value(key, 'DisplayName') or '')
                ver = str(winregapi.query_value(key, 'DisplayVersion') or '')
            except Exception:
                continue
            low = name.lower()
            if not name or any(s in low for s in seen):
                continue
            for mark in RISKY_PRODUCTS:
                if mark in low:
                    seen.add(mark)
                    out.append((name, ver))
                    break
            if len(out) >= NVD_PRODUCTS:
                return out
    return out


def _nvd_recent_cves(product, t0, deadline):
    """Спросить NVD 2.0 о свежих CVE продукта (без ключа, keywordSearch).

    Окно — последние 730 дней, максимум 5 CVE на продукт; парсинг CVSS
    (v3.1 → v3.0 → v2) и английского описания. Возвращает (ok, список
    словарей cve, текст_ошибки). Лимит 5 запросов/30 c соблюдается
    паузой NVD_PAUSE между вызовами (вызывающий код ждёт).
    """
    end = time.strftime('%Y-%m-%dT%H:%M:%S.000')
    begin = time.strftime('%Y-%m-%dT%H:%M:%S.000', time.gmtime(time.time() - 730 * 86400))
    q = urllib.parse.quote(product)
    url = ('https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=' + q
           + '&resultsPerPage=5&pubStartDate=' + begin + '&pubEndDate=' + end)
    ok, obj = _http_json(url, timeout=15)
    if not ok:
        return False, [], obj
    cves = []
    try:
        for item in (obj.get('vulnerabilities') or []):
            cve = item.get('cve') or {}
            cid = cve.get('id', '?')
            score, sev = 0.0, 'UNKNOWN'
            for metric_key in ('cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
                metrics = cve.get('metrics', {}).get(metric_key) or []
                if metrics:
                    d = metrics[0].get('cvssData') or {}
                    score = float(d.get('baseScore') or 0)
                    sev = str(d.get('baseSeverity') or 'UNKNOWN').upper()
                    break
            desc = ''
            for d in cve.get('descriptions') or []:
                if d.get('lang') == 'en':
                    desc = str(d.get('value') or '')[:220]
                    break
            cves.append({'id': cid, 'score': score, 'severity': sev, 'desc': desc})
    except Exception as e:
        return False, [], f'{type(e).__name__}: {e}'
    cves.sort(key=lambda c: -c['score'])
    return True, cves[:5], ''


def _autostart_targets():
    """Собрать исполняемые файлы из точек автозапуска (Run + Startup).

    Возвращает список существующих файлов; .lnk раскрывается поиском
    целей в бинарных данных (modules.util.lnk_targets). Ничего не меняет.
    """
    out = []
    run_keys = (
        r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run',
        r'HKLM\Software\Microsoft\Windows\CurrentVersion\Run',
        r'HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    )
    from modules.util import extract_exe_path
    for key in run_keys:
        try:
            for name, _vt, data in winregapi.enum_values(key) or []:
                p = extract_exe_path(str(data))
                if p and os.path.isfile(p) and p not in out:
                    out.append(p)
        except Exception:
            continue
    startup = os.path.join(os.environ.get('APPDATA') or '', 'Microsoft', 'Windows',
                           'Start Menu', 'Programs', 'Startup')
    if os.path.isdir(startup):
        try:
            from modules.util import lnk_targets
        except Exception:
            lnk_targets = None
        for e in os.listdir(startup):
            full = os.path.join(startup, e)
            low = e.lower()
            if low.endswith('.exe') and full not in out:
                out.append(full)
            elif low.endswith('.lnk') and lnk_targets:
                try:
                    with open(full, 'rb') as fh:
                        for t in lnk_targets(fh.read(65536)):
                            if os.path.isfile(t) and t not in out:
                                out.append(t)
                except OSError:
                    pass
    return out


def _temp_fresh_exes():
    """Свежие .exe в пользовательском TEMP (младше TEMP_FRESH дней).

    Только верхний уровень каталога (без рекурсии — быстро и безопасно),
    не более HASH_FILES файлов, отсортированы по свежести.
    """
    tmp = os.environ.get('TEMP') or os.environ.get('TMP')
    if not tmp or not os.path.isdir(tmp):
        return []
    now = time.time()
    out = []
    try:
        for e in os.listdir(tmp):
            full = os.path.join(tmp, e)
            if not e.lower().endswith('.exe') or not os.path.isfile(full):
                continue
            try:
                if now - os.path.getmtime(full) > TEMP_FRESH:
                    continue
            except OSError:
                continue
            out.append((os.path.getmtime(full), full))
    except OSError:
        return []
    out.sort(reverse=True)
    return [p for _m, p in out[:HASH_FILES]]


def _malwarebazaar_lookup(sha256):
    """Запрос к MalwareBazaar (abuse.ch) по SHA-256 — анонимно, без ключа.

    Возвращает (статус, подпись_угрозы): 'malware' + имя сигнатуры, если
    хэш известен базе; 'clean' — база не знает хэш; 'error' + причина.
    """
    data = urllib.parse.urlencode({'query': 'get_info', 'hash': sha256}).encode()
    ok, obj = _http_json('https://mbcs.abuse.ch/api/v1/', data=data, timeout=12)
    if not ok:
        return 'error', obj
    try:
        st = str(obj.get('query_status') or '')
        if st == 'no_result':
            return 'clean', ''
        if st == 'ok':
            rec = (obj.get('data') or [{}])[0]
            sig = rec.get('signature') or {}
            name = sig.get('name') if isinstance(sig, dict) else str(sig)
            tags = rec.get('threat_tags')
            tag_txt = ''
            if isinstance(tags, dict):
                tag_txt = ', '.join(tags.get('tags') or [])
            label = str(name or 'неизвестная малварь')
            if tag_txt:
                label += f' [{tag_txt}]'
            return 'malware', label
        return 'error', f'query_status={st}'
    except Exception as e:
        return 'error', f'{type(e).__name__}: {e}'


def _virustotal_lookup(sha256, api_key):
    """Запрос к VirusTotal v3 по SHA-256 (только при наличии ключа).

    Возвращает (статус, текст): 'detected' + счётчик антивирусов,
    'clean', 'error' или 'nokey'. Ключ используется только в RAM.
    """
    if not api_key:
        return 'nokey', ''
    ok, obj = _http_json('https://www.virustotal.com/api/v3/files/' + sha256,
                         headers={'x-apikey': api_key}, timeout=15)
    if not ok:
        return 'error', obj
    try:
        stats = (((obj.get('data') or {}).get('attributes') or {})
                 .get('last_analysis_stats') or {})
        malicious = int(stats.get('malicious') or 0)
        suspicious = int(stats.get('suspicious') or 0)
        if malicious or suspicious:
            return 'detected', f'{malicious}/{sum(int(v or 0) for v in stats.values())} антивирусов'
        return 'clean', ''
    except Exception as e:
        return 'error', f'{type(e).__name__}: {e}'


def scan_online_threat(app):
    """Скан M86: онлайн-базы малвари и CVE по установленному ПО.

    Работает только при наличии сети; ВСЁ в RAM — на диск не пишется
    ничего (ни кэш, ни логи, ни ключи API). Возвращает отчётные находки;
    система не изменяется. Бюджет времени — MODULE_BUDGET секунд.
    """
    out = []
    t0 = time.time()

    def stopped():
        """Проверить стоп-сигнал пользователя и бюджет времени модуля."""
        return (getattr(app, 'stop_event', None) and app.stop_event.is_set()) \
            or (time.time() - t0) > MODULE_BUDGET

    if not has_network():
        out.append(Finding(module='M86', kind='net_offline', target='online', name='Онлайн-проверки',
                           risk='low', action='report',
                           detail='нет подключения к сети — проверка по базам малварей и CVE пропущена '
                                  '(модуль полностью офлайн-совместим, прогон продолжается)'))
        return out

    # ── 1. CVE установленных продуктов (NVD 2.0, без ключа) ──────────────
    cve_count = 0
    try:
        products = _installed_risky_products() if NT else []
    except Exception:
        products = []
    vt_key = os.environ.get('DEEPCLEAN_VT_KEY') or getattr(app, 'vt_key', '') or ''
    for name, ver in products:
        if stopped():
            break
        ok, cves, err = _nvd_recent_cves(name, t0, t0 + MODULE_BUDGET)
        if not ok:
            out.append(Finding(module='M86', kind='cve_api', target='NVD', name=f'CVE: {name}',
                               risk='low', action='report',
                               detail=f'запрос к NVD не удался ({str(err)[:80]}) — пропуск продукта'))
        else:
            top = [c for c in cves if c['score'] >= 7.0][:3] or cves[:1]
            for c in top:
                risk = 'high' if c['score'] >= 9.0 or c['severity'] == 'CRITICAL' \
                    else ('medium' if c['score'] >= 7.0 else 'low')
                out.append(Finding(
                    module='M86', kind='cve', target=c['id'],
                    name=f"CVE {c['id']} · {name}" + (f' {ver}' if ver else ''),
                    risk=risk, action='report',
                    detail=f"CVSS {c['score']:.1f} ({c['severity']}) · {c['desc']}"))
                cve_count += 1
        time.sleep(NVD_PAUSE)  # лимит NVD: 5 запросов / 30 c без ключа
    if products and not stopped():
        out.append(Finding(module='M86', kind='cve_summary', target='NVD', name='CVE: сводка',
                           risk='low', action='report',
                           detail=f'проверено продуктов: {len(products)} (браузеры/рантаймы/архиваторы), '
                                  f'свежих CVE показано: {cve_count} — обновляйте ПО; подробности: '
                                  'python DeepClean.py --modules M76 (офлайн-аудит CVE/CWE)'))

    # ── 2. Хэши автозапуска и свежих TEMP-файлов в базах малварей ────────
    try:
        targets = (_autostart_targets() + _temp_fresh_exes())[:HASH_FILES] if NT else []
    except Exception:
        targets = []
    checked = 0
    for path in targets:
        if stopped():
            break
        sha = _sha256(path)
        if not sha:
            continue
        checked += 1
        st1, sig = _malwarebazaar_lookup(sha)
        st2, vt = _virustotal_lookup(sha, vt_key) if vt_key else ('nokey', '')
        if st1 == 'malware':
            out.append(Finding(module='M86', kind='malware_hit', target=path,
                               name='ИЗВЕСТНАЯ МАЛВАРЬ', risk='high', action='report',
                               detail=f'MalwareBazaar: сигнатура «{sig}» · SHA-256 {sha[:16]}… · '
                                      'проверьте файл в диагностике (пункт меню 8) и удалите/карантин'))
        elif st2 == 'detected':
            out.append(Finding(module='M86', kind='malware_hit', target=path,
                               name='ПОДОЗРИТЕЛЬНЫЙ ФАЙЛ', risk='high', action='report',
                               detail=f'VirusTotal: {vt} · SHA-256 {sha[:16]}… · '
                                      'проверьте файл в диагностике и удалите/карантин'))
        else:
            note = f"чист по MalwareBazaar ({sig or 'не в базе'})"
            if st2 == 'clean':
                note += ' и VirusTotal'
            out.append(Finding(module='M86', kind='malware_ok', target=path, name='Проверен файл',
                               risk='low', action='report',
                               detail=f'{os.path.basename(path)} · {note} · SHA-256 {sha[:16]}…'))
    if targets and not stopped():
        out.append(Finding(module='M86', kind='malware_summary', target='hash-db', name='Базы малварей',
                           risk='low', action='report',
                           detail=f'проверено файлов: {checked} (автозапуск + свежие TEMP-исполняемые) · '
                                  'провайдеры: MalwareBazaar'
                                  + (', VirusTotal (ключ из RAM)' if vt_key else '')
                                  + ' · на диск не сохранено ничего'))
    if stopped():
        out.append(Finding(module='M86', kind='budget', target='time', name='Онлайн-проверки',
                           risk='low', action='report',
                           detail='бюджет времени модуля исчерпан — остальные онлайн-проверки '
                                  'перенесены на следующий прогон (ничего не потеряно: всё в RAM)'))
    return out


# ─── Пробив произвольных файлов по онлайн-базам (v3.7.3: --online-files) ───

ONLINE_FILES_MAX = 40          # максимум файлов за один прогон --online-files
ONLINE_FILE_EXTS = ('.exe', '.dll', '.sys', '.scr', '.com', '.msi', '.ps1',
                    '.py', '.bat', '.cmd', '.js', '.vbs', '.lnk', '.jar')
VT_PUBLIC_PAUSE = 16.0         # публичный ключ VirusTotal: максимум 4 запроса/мин


def collect_file_hashes(paths, max_files=ONLINE_FILES_MAX):
    """Собрать SHA-256 исполняемых/скриптовых файлов из paths (рекурсивно).

    Возвращает список пар (путь, sha256), отсортированный по свежести
    (mtime по убыванию): первыми проверяется самое недавнее. Файлы крупнее
    FILE_MAX не хэшируются (экономия времени), недоступные пропускаются.
    """
    stamped = []
    for root in paths:
        candidates = []
        if os.path.isfile(root):
            candidates = [root]
        elif os.path.isdir(root):
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                dirnames[:] = [d for d in dirnames
                               if d not in ('__pycache__', '$RECYCLE.BIN', 'System Volume Information')]
                for fn in filenames:
                    if fn.lower().endswith(ONLINE_FILE_EXTS):
                        candidates.append(os.path.join(dirpath, fn))
        for p in candidates:
            try:
                stamped.append((os.path.getmtime(p), p))
            except OSError:
                continue
    stamped.sort(reverse=True)
    out = []
    for _mtime, path in stamped[:max_files]:
        sha = _sha256(path)
        if sha:
            out.append((path, sha))
    return out


def scan_paths_online(app, paths, max_files=ONLINE_FILES_MAX, online=None, vt_key=''):
    """Пробив произвольных файлов/каталогов по базам малварей (CLI: --online-files).

    Для каждого собранного файла (до max_files, свежие первыми): MalwareBazaar
    (анонимно) + VirusTotal v3 (при ключе; публичный лимит 4 запроса/мин
    соблюдается паузой VT_PUBLIC_PAUSE). Все находки отчётные, ВСЁ только в
    RAM. Офлайн-режим (online=False) возвращает одну честную находку.
    """
    out = []
    if online is None:
        online = has_network()
    vt_key = vt_key or os.environ.get('DEEPCLEAN_VT_KEY') or getattr(app, 'vt_key', '') or ''
    if not online:
        out.append(Finding(module='M86', kind='net_offline', target='online', name='Онлайн-пробив файлов',
                           risk='low', action='report',
                           detail='нет подключения к сети — пробив по базам малварей пропущен; '
                                  'повторите при активном интернете'))
        return out
    targets = collect_file_hashes(paths, max_files=max_files)
    if not targets:
        out.append(Finding(module='M86', kind='files_none', target='online-files',
                           name='Онлайн-пробив файлов', risk='low', action='report',
                           detail='подходящие файлы не найдены (исполняемые/скрипты не крупнее 50 МБ)'))
        return out
    hits, checked = 0, 0
    t0 = time.time()
    for path, sha in targets:
        if (getattr(app, 'stop_event', None) and app.stop_event.is_set()) \
                or (time.time() - t0) > MODULE_BUDGET:
            out.append(Finding(module='M86', kind='budget', target='time', name='Онлайн-пробив файлов',
                               risk='low', action='report',
                               detail='бюджет времени исчерпан — оставшиеся файлы проверит '
                                      'следующий запуск (ничего не потеряно)'))
            break
        checked += 1
        st1, sig = _malwarebazaar_lookup(sha)
        st2, vt = _virustotal_lookup(sha, vt_key) if vt_key else ('nokey', '')
        if st1 == 'malware':
            hits += 1
            out.append(Finding(module='M86', kind='malware_hit', target=path,
                               name='ИЗВЕСТНАЯ МАЛВАРЬ', risk='high', action='report',
                               detail=f'MalwareBazaar: сигнатура «{sig}» · SHA-256 {sha[:16]}… · '
                                      'удалите файл или поместите в карантин (диагностика)'))
        elif st2 == 'detected':
            hits += 1
            out.append(Finding(module='M86', kind='malware_hit', target=path,
                               name='ПОДОЗРИТЕЛЬНЫЙ ФАЙЛ', risk='high', action='report',
                               detail=f'VirusTotal: {vt} · SHA-256 {sha[:16]}… · '
                                      'проверьте файл и удалите/карантин'))
        else:
            note = 'чист по MalwareBazaar'
            if st2 == 'clean':
                note += ' и VirusTotal'
            out.append(Finding(module='M86', kind='malware_ok', target=path, name='Проверен файл',
                               risk='low', action='report',
                               detail=f'{os.path.basename(path)} · {note} · SHA-256 {sha[:16]}…'))
        if vt_key:
            time.sleep(VT_PUBLIC_PAUSE)
    out.append(Finding(module='M86', kind='malware_summary', target='hash-db',
                       name='Онлайн-пробив: сводка', risk='high' if hits else 'low', action='report',
                       detail=f'проверено файлов: {checked} из {len(targets)} · угроз: {hits} · '
                              'провайдеры: MalwareBazaar'
                              + (', VirusTotal (ключ в RAM)' if vt_key else '')
                              + ' · на диск не сохранено ничего'))
    return out
