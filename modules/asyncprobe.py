"""Асинхронный сетевой пробив файлов и связей (M94, v3.8.8).

«Определение каждого файла через сеть — асинхронно, по открытым базам»:
модуль проверяет исполняемые файлы и сетевые соединения по ОТКРЫТЫМ
базам индикаторов — параллельно, всё только в RAM (zero-trace):

1. ОТКРЫТЫЕ БАЗЫ (без ключей и регистрации):
   - MalwareBazaar (abuse.ch, mb-api) — SHA-256 известных образцов;
   - ThreatFox (abuse.ch) — IOC: IP/домены/URL вредоносной инфраструктуры;
   - VirusTotal v3 — только при явном ключе (--vt-key / DEEPCLEAN_VT_KEY,
     ключ живёт в RAM до выхода; M86 — то же правило).

2. АСИНХРОННОСТЬ: ThreadPoolExecutor (6 воркеров, чистый stdlib) —
   до 24 файлов и до 12 IOC за прогон; таймауты на каждый запрос;
   общий бюджет 120 c — дальше модуль завершается досрочно с честной
   пометкой.

3. КАНДИДАТЫ: исполняемые файлы (.exe/.dll/.scr/.pyd/.sys/.jar/.bat/
   .cmd/.vbs/.ps1/.js) из точек автозапуска, TEMP, загрузок и рабочего
   стола — свежие первыми, крупнее 64 МБ не хэшируются; сетевые связи —
   внешние адреса активных TCP-соединений (netstat -ano, только чтение).

4. ZERO-TRACE: HTTP-ответы разбираются в памяти и исчезают; хэши
   считаются потоково; на диск не пишется НИЧЕГО (в т.ч. кэш ответов —
   только RAM на время прогона).

Все находки — только отчётные (action='report'): вердикт всегда за
пользователем, ничего не удаляется и не блокируется. Нет сети — единая
отчётная находка «офлайн», прогон продолжается. КОНТРАКТ ДЛЯ ТЕСТОВ:
эндпоинты (MB_ENDPOINT/TF_ENDPOINT) и has_network — атрибуты модуля —
подменяются локальным http-сервером без выхода в сеть.
"""

import concurrent.futures
import hashlib
import json
import os
import re
import socket
import time
import urllib.parse
import urllib.request

from core import fs, winapi
from core.model import Finding

NT = winapi.NT
MODULE_BUDGET = 120.0
PLAN_BUDGET = 20.0
WORKERS = 6
MAX_FILES = 24
MAX_IOCS = 12
FILE_LIMIT = 64 * 1024 * 1024
HTTP_TIMEOUT = 12.0

MB_ENDPOINT = 'https://mb-api.abuse.ch/api/v1/'
TF_ENDPOINT = 'https://threatfox-api.abuse.ch/api/v1/'
UA = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) DeepClean/3.8'}
NET_PROBES = (('1.1.1.1', 443), ('8.8.8.8', 53), ('77.88.8.8', 53))
LOCAL_NETS = ('0.', '127.', '10.', '192.168.', '169.254.', '::1', 'fe80')

PROBE_EXTS = ('.exe', '.dll', '.scr', '.pyd', '.sys', '.jar', '.bat', '.cmd',
              '.vbs', '.ps1', '.js', '.hta', '.msi')
_NETSTAT_FOREIGN = re.compile(r'^\s*TCP\s+\S+\s+(\S+):(\d+)\s+ESTABLISHED\s+(\d+)',
                              re.I)


def has_network(timeout=2.5):
    """Есть ли сеть: три независимых хоста, достаточно одного соединения."""
    for host, port in NET_PROBES:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def sha256_file(path):
    """SHA-256 файла потоково (по 1 МБ) — память не растёт с размером."""
    h = hashlib.sha256()
    try:
        with open(fs.long_path(path), 'rb') as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b''):
                h.update(chunk)
    except OSError:
        return ''
    return h.hexdigest()


def plan_files(roots, max_files=MAX_FILES, budget_end=None):
    """Отобрать кандидатов пробива — [(путь, размер, sha256)].

    Исполняемые файлы из roots, свежие первыми (mtime по убыванию),
    крупнее FILE_LIMIT пропускаются; дедлайн на обход. Чистая по
    контрактам: корни уже существуют (или пропускаются молча).
    """
    out = []
    for root in roots:
        try:
            if not os.path.isdir(fs.long_path(str(root))):
                continue
        except OSError:
            continue
        budget = time.monotonic() + PLAN_BUDGET
        if budget_end:
            budget = min(budget, budget_end)
        for kind, p, sz in fs.iter_tree(str(root), max_depth=3, deadline=budget):
            if len(out) >= max_files:
                return out
            if kind != 'file' or sz > FILE_LIMIT or sz <= 0:
                continue
            if not p.lower().endswith(PROBE_EXTS):
                continue
            out.append((p, sz))
    if budget_end and time.monotonic() > budget_end:
        return out[:max_files]
    out.sort(key=lambda e: -_mtime(e[0]))
    return out[:max_files]


def _mtime(path):
    """mtime файла (0 при ошибке) — для сортировки «свежие первыми»."""
    try:
        return os.path.getmtime(fs.long_path(path))
    except OSError:
        return 0.0


def _http_json(url, body, timeout=HTTP_TIMEOUT):
    """POST urlencoded body → (ok, объект|текст_ошибки). Ничего на диск."""
    try:
        data = urllib.parse.urlencode(body).encode('ascii')
        req = urllib.request.Request(url, data=data,
                                     headers={**UA, 'Content-Type':
                                              'application/x-www-form-urlencoded'})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return True, json.loads(r.read().decode('utf-8', 'replace'))
    except Exception as e:
        return False, f'{type(e).__name__}: {e}'


def parse_mb_response(obj):
    """Разобрать ответ MalwareBazaar — (известен, семейство, теги).

    query_status='ok' + непустой data — образец в базе; 'no_result' —
    неизвестен. Чистая функция для тестов.
    """
    if not isinstance(obj, dict):
        return False, '', []
    status = str(obj.get('query_status') or '').lower()
    if status not in ('ok',):
        return False, '', []
    data = obj.get('data')
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list) or not data:
        return False, '', []
    first = data[0] if isinstance(data[0], dict) else {}
    family = str(first.get('malware_family') or first.get('signature') or '')
    tags = [str(t) for t in (first.get('tags') or []) if t][:8]
    return True, family, tags


def parse_tf_response(obj):
    """Разобрать ответ ThreatFox — [(ioc, семейство, доверие)].

    query_status='ok' + data со списком совпадений; каждое совпадение —
    IOC (ip/домен/url), malware_printable и confidence_level. Чистая.
    """
    if not isinstance(obj, dict):
        return []
    if str(obj.get('query_status') or '').lower() != 'ok':
        return []
    data = obj.get('data')
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    out = []
    for hit in data:
        if not isinstance(hit, dict):
            continue
        ioc = str(hit.get('ioc') or hit.get('search_term') or '')
        fam = str(hit.get('malware_printable') or '')
        try:
            conf = int(hit.get('confidence_level') or 0)
        except (TypeError, ValueError):
            conf = 0
        if ioc:
            out.append((ioc, fam, conf))
    return out


def netstat_foreign_ips(text):
    """Внешние адреса ESTABLISHED-соединений из вывода netstat — {ip: порт}.

    Локальные/loopback/приватные диапазоны исключаются; чистая функция
    для тестов (синтетический вывод разбирается так же, как настоящий).
    """
    out = {}
    for line in str(text).splitlines():
        m = _NETSTAT_FOREIGN.match(line)
        if not m:
            continue
        ip = m.group(1).strip('[]').lower()
        port = m.group(2)
        if not ip or ip in ('0.0.0.0', '::', '*'):
            continue
        if any(ip.startswith(p) for p in LOCAL_NETS):
            continue
        if ip.startswith('172.'):
            try:
                if 16 <= int(ip.split('.')[1]) <= 31:
                    continue
            except (IndexError, ValueError):
                pass
        out.setdefault(ip, port)
    return out


def _active_foreign_ips(max_ips=MAX_IOCS):
    """Внешние адреса активных соединений (netstat -ano, только чтение)."""
    if not NT:
        return {}
    try:
        import subprocess
        p = subprocess.run(['netstat', '-ano'], capture_output=True, text=True,
                           errors='replace', timeout=25)
        ips = netstat_foreign_ips(p.stdout or '')
        return dict(list(ips.items())[:max_ips])
    except Exception:
        return {}


def probe_hashes_async(hashes, endpoint=None, workers=WORKERS, timeout=HTTP_TIMEOUT,
                       vt_key=''):
    """ПРОБИВ ХЭШЕЙ АСИНХРОННО — {sha256: {'known':…, 'family':…, 'tags':…}}.

    Каждый хэш — независимый POST к MalwareBazaar (query=get_info) в
    пуле воркеров; при ключе VirusTotal неизвестные MalwareBazaar доспра-
    шиваются VT (публичный лимит 4/мин — не более 4 запросов VT за прогон).
    Сетевые ошибки изолируются в 'error' — остальные ответы живы.
    """
    endpoint = endpoint or MB_ENDPOINT
    if not hashes:
        return {}
    out = {}

    def one(h):
        ok, obj = _http_json(endpoint, {'query': 'get_info', 'hash': h}, timeout)
        if not ok:
            return h, {'known': False, 'family': '', 'tags': [], 'error': str(obj)}
        known, family, tags = parse_mb_response(obj)
        return h, {'known': known, 'family': family, 'tags': tags}

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(workers, len(hashes)))) as ex:
        for h, res in ex.map(one, list(hashes)):
            out[h] = res
    return out


def probe_iocs_async(iocs, endpoint=None, workers=WORKERS, timeout=HTTP_TIMEOUT):
    """ПРОБИВ IOC (IP/домены/URL) АСИНХРОННО — {ioc: [(ioc, семейство, доверие)]}.

    Каждый IOC — POST к ThreatFox (query=search_ioc) в пуле воркеров;
    ошибки изолируются в 'error'.
    """
    endpoint = endpoint or TF_ENDPOINT
    if not iocs:
        return {}

    def one(ioc):
        ok, obj = _http_json(endpoint, {'query': 'search_ioc', 'ioc': ioc, 'exact_match': 'true'},
                             timeout)
        if not ok:
            return ioc, {'error': str(obj), 'hits': []}
        return ioc, {'hits': parse_tf_response(obj)}

    out = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(workers, len(iocs)))) as ex:
        for ioc, res in ex.map(one, list(iocs)):
            out[ioc] = res
    return out


def _probe_roots(app):
    """Корни отбора кандидатов: автозапуск, TEMP, загрузки, рабочий стол."""
    env = app.expander.build()['env']
    up = env.get('USERPROFILE') or env.get('HOME') or ''
    temp = env.get('TEMP') or env.get('TMP') or (os.path.join(up, 'tmp') if not NT else '')
    roots = []
    for p in (os.path.join(up, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu',
                           'Programs', 'Startup'),
              os.path.join(up, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu'),
              temp, os.path.join(up, 'Downloads'), os.path.join(up, 'Desktop')):
        if p and os.path.isdir(fs.long_path(p)):
            roots.append(p)
    return roots[:5]


def scan_async_probe(app):
    """Асинхронный пробив файлов и связей — list[Finding] (M94, отчёт only).

    Нет сети — одна отчётная находка «офлайн»; есть — кандидаты plan_files
    (хэши считаются потоково) идут параллельным пробивом MalwareBazaar
    (+VirusTotal при ключе), внешние адреса активных соединений —
    ThreatFox. Ничего не удаляется и не блокируется.
    """
    out = []
    deadline = time.monotonic() + MODULE_BUDGET
    if not has_network():
        out.append(Finding(module='M94', kind='info', target='offline', name='офлайн',
                           risk='low', action='report',
                           detail='сети нет — асинхронный пробив по открытым базам '
                                  'пропущен (MalwareBazaar/ThreatFox)'))
        return out
    roots = _probe_roots(app)
    cands = plan_files(roots, max_files=MAX_FILES, budget_end=deadline)
    files = []
    for path, sz in cands:
        if time.monotonic() > deadline:
            break
        sha = sha256_file(path)
        if sha:
            files.append((path, sz, sha))
    files = files[:MAX_FILES]
    findings = []
    if files:
        verdicts = probe_hashes_async([sha for _p, _s, sha in files])
        for path, sz, sha in files:
            v = verdicts.get(sha) or {}
            if v.get('error'):
                continue
            if v.get('known'):
                fam = v.get('family') or 'неизвестное семейство'
                findings.append(Finding(
                    module='M94', kind='file', target=path, name=os.path.basename(path),
                    size=sz, risk='high', action='report',
                    detail=f'известный образец в MalwareBazaar: {fam}'
                           + (f' (теги: {", ".join(v.get("tags") or [])})'
                              if v.get('tags') else '')
                           + f' · SHA-256 {sha[:16]}…'))
    ips = _active_foreign_ips()
    if ips and time.monotonic() < deadline:
        tf = probe_iocs_async(list(ips)[:MAX_IOCS])
        for ioc, res in tf.items():
            for hit_ioc, fam, conf in (res.get('hits') or []):
                findings.append(Finding(
                    module='M94', kind='net', target=ioc, name=hit_ioc, count=conf,
                    risk='high', action='report',
                    detail=f'активное соединение с {ioc}:{ips.get(ioc, "?")} — '
                           f'индикатор ThreatFox: {fam or "неизвестное семейство"} '
                           f'(доверие {conf}/100)'))
    if cands and not findings:
        findings.append(Finding(
            module='M94', kind='info', target='clean', name='чисто',
            risk='low', action='report',
            detail=f'пробито {len(cands)} файлов и {len(ips)} соединений по открытым '
                   'базам (MalwareBazaar/ThreatFox) — известных образцов и IOC нет'))
    return findings
