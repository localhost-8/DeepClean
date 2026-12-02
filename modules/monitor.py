"""M88 — Монитор системы: csrss/критичные процессы, винлокеры, hosts, службы.

Полноценный мониторинг и защита «системного ядра» (по запросу v3.7.6):

1. КРИТИЧНЫЕ ПРОЦЕССЫ (csrss-безопасность). smss/csrss/wininit/winlogon/
   services/lsass обязаны запускаться ТОЛЬКО из %SystemRoot%\\System32.
   Процесс с таким именем из Temp/AppData/Downloads — маскировка
   винлокера или малвари: высокая находка с нейтрализацией (kill +
   карантин + блокировка файрволом через ransom.neutralize).
2. ВИНЛОКЕРЫ ПО ПОЛИТИКАМ. Запреты диспетчера задач, редактора реестра,
   завершения работы и выхода из системы (HKCU Policies) — классические
   артефакты винлокеров; снимаются удалением значения политики.
3. HOSTS СЕРВИСОВ ЗАЩИТЫ. Блокировка доменов антивирусов и Windows Update
   через hosts — жертва не может обновить базы/скачать лечащую утилиту;
   помечается высоким риском, восстановление hosts — как в M52.
4. СЛУЖБЫ. Служба с ImagePath в перезаписываемых пользователем каталогах
   (Temp/AppData/Downloads/Public/ProgramData/корень C:) — типовая
   персистентность малвари; находка-отчёт (чистка остатков — M33).
5. МОНИТОРИНГ (--watch). monitor_watch_cycle даёт лёгкий цикл наблюдения:
   хэш hosts (изменение между тактами), фейки критичных процессов,
   политики винлокера, подозрительные службы — со сравнением с прошлым
   тактом; интегрирован в core.smart.watch_once (--watch).

Все проверки изолированы: ошибка любого шага (доступ, COM, реестр)
не роняет прогон и не останавливает мониторинг.
"""

import hashlib
import os
import time

from core import fs, hardening, procman, ransom, winapi, winregapi
from core.consts import (CRITICAL_SYSTEM_PROCS, HOSTS_SERVICE_DOMAINS,
                         SERVICES_KEY, WINLOCKER_POLICY_KEYS)
from core.model import ActionResult, Finding
from modules import selfhosts

NT = winapi.NT

# Короткие имена политик для отчёта мониторинга.
_POLICY_SHORT = {
    'DisableTaskMgr': 'диспетчер задач',
    'DisableRegistryTools': 'редактор реестра',
    'NoClose': 'завершение работы',
    'NoLogoff': 'выход из системы',
}


def classify_critical_procs(procs, systemroot):
    """Чистая классификация процессов: найти фейки критичных имён.

    Для каждой записи procs ({'pid','name','exe'}) с именем из
    CRITICAL_SYSTEM_PROCS проверяет, что exe совпадает с каноническим
    путём <systemroot>\\System32\\<имя> (без учёта регистра). Пустой exe
    (нет доступа) пропускается — судить нечем. Возвращает список
    словарей-нарушений {'pid','name','exe'}; ничего не трогает систему.
    """
    root = str(systemroot or r'C:\Windows').rstrip('\\/') or '\\'
    canonical = {n: os.path.normcase(os.path.join(root, 'System32', n))
                 for n in CRITICAL_SYSTEM_PROCS}
    out = []
    for p in procs or []:
        name = str(p.get('name') or '').lower()
        if name not in canonical:
            continue
        exe = str(p.get('exe') or '')
        if not exe:
            continue  # путь недоступен (защищённый процесс) — не осуждаем
        if os.path.normcase(os.path.normpath(exe)) != canonical[name]:
            out.append({'pid': p.get('pid'), 'name': name, 'exe': exe})
    return out


def winlocker_policy_violations(read_fn):
    """Найти политики-признаки винлокеров через функцию чтения реестра.

    read_fn(key, name) -> значение|None (winregapi.query_value на практике;
    тесты подменяют). Значение считается сработавшим, если приводится к
    int и равно 1. Возвращает список (key, name, описание) — чисто.
    """
    out = []
    for key, name, desc in WINLOCKER_POLICY_KEYS:
        try:
            v = read_fn(key, name)
            if v is None:
                continue
            if str(v).strip() in ('1', '0x1'):
                out.append((key, name, desc))
        except Exception:
            continue
    return out


def hosts_service_blocks(text):
    """Чистый разбор hosts: блокировки доменов сервисов защиты.

    Возвращает список (номер строки, ip, имя) для активных записей hosts,
    перекрывающих HOSTS_SERVICE_DOMAINS (антивирусы, Windows Update,
    SmartScreen — с учётом поддоменов и префикса www.). Блокировка любого
    из них — признак винлокера/саботажа защиты.
    """
    out = []
    for lineno, ip, names in hardening.parse_hosts_lines(text):
        for name in names:
            base = name[4:] if name.startswith('www.') else name
            if base in HOSTS_SERVICE_DOMAINS or any(base.endswith('.' + d)
                                                     for d in HOSTS_SERVICE_DOMAINS):
                out.append((lineno, ip, name))
    return out


def classify_service_path(name, binpath, user_dirs):
    """Чистая классификация службы по пути бинарника.

    Возвращает ('user_dir', путь_без_аргументов), если бинарник службы
    лежит в одном из перезаписываемых пользователем каталогов user_dirs
    (Temp/AppData/Downloads/Public/ProgramData/корень профиля), либо
    ('root_file', путь), если исполняемый файл лежит прямо в корне
    диска (C:\\x.exe — легитимные службы так не ставят), иначе None.
    Кавычки, префикс \\??\\ и аргументы командной строки срезаются.
    """
    s = str(binpath or '').strip().strip('"')
    if s.startswith('\\\\?\\'):
        s = s[4:]
    if not s:
        return None
    low = s.lower()
    for stop in ('.exe', '.scr', '.dll', '.sys', '.com', '.bat', '.cmd'):
        i = low.find(stop)
        if i != -1:
            s = s[:i + len(stop)]
            break
    s = s.strip('"').strip()
    if not s:
        return None
    norm = os.path.normcase(os.path.normpath(s))
    for d in user_dirs or ():
        d = str(d).rstrip('\\/') or '\\'
        root = os.path.normcase(os.path.normpath(d))
        if norm == root or norm.startswith(root + os.sep):
            return 'user_dir', norm
    # Прямо в корне диска (C:\x.exe / /x): легитимные службы так не ставят.
    drive = os.path.splitdrive(norm)[0]
    parent = os.path.dirname(norm)
    if parent and (parent == drive + os.sep or (not drive and parent == os.sep)):
        return 'root_file', norm
    return None


def _systemroot(app):
    """Каталог Windows из окружения сессии (SYSTEMROOT/WINDIR/C:\\Windows)."""
    env = app.expander.build()['env']
    return env.get('SYSTEMROOT') or env.get('WINDIR') or r'C:\Windows'


def _writable_dirs(app):
    """Пользовательски-перезаписываемые каталоги для классификации служб.

    Temp каждого профиля, AppData (все три ветки), Downloads, Documents,
    Desktop, Public, ProgramData, корень каждого профиля и TEMP/TMP.
    """
    env = app.expander.build()['env']
    out = []
    for prof in app.expander.profile_paths():
        out.append(prof)
        for sub in (os.path.join('AppData', 'Local'), os.path.join('AppData', 'Roaming'),
                    os.path.join('AppData', 'LocalLow'), 'Downloads', 'Documents', 'Desktop'):
            out.append(os.path.join(prof, *sub.split(os.sep)))
    for var in ('PROGRAMDATA', 'PUBLIC', 'TEMP', 'TMP'):
        if env.get(var):
            out.append(env[var])
    return [d for d in out if d]


def scan_monitor(app):
    """Собрать находки M88: csrss-фейки, политики винлокера, hosts, службы.

    Четыре независимых блока (каждый в своей изоляции ошибок): критичные
    процессы вне System32, политики-запреты, блокировки сервисов защиты
    через hosts и службы с бинарником в пользовательских каталогах.
    Только чтение; при пустом итоге — отчётная находка «чисто».
    """
    m = 'M88'
    out = []
    # 1) Критичные процессы: csrss и семейство обязаны жить в System32.
    try:
        if NT:
            root = _systemroot(app)
            procs = []
            for p in procman._toolhelp_list():
                if str(p.get('name') or '').lower() in CRITICAL_SYSTEM_PROCS:
                    p = dict(p, exe=procman.exe_path(p['pid']))
                    procs.append(p)
            for v in classify_critical_procs(procs, root):
                out.append(Finding(module=m, kind='process', target=str(v['pid']), name=v['name'],
                                  risk='high', action='monitor_neutralize',
                                  extra={'pid': v['pid'], 'name': v['name'], 'exe': v['exe'],
                                         'auto': True},
                                  detail=f"{v['name']} запущен из {v['exe']} — легитимный "
                                         f'процесс живёт только в System32 (маскировка винлокера/малвари)'))
    except Exception:
        pass
    # 2) Политики-признаки винлокера (диспетчер задач, реестр, выход).
    try:
        if NT:
            for key, name, desc in winlocker_policy_violations(winregapi.query_value):
                short = _POLICY_SHORT.get(name, desc)
                out.append(Finding(module=m, kind='reg_value', target=f'{key}\\{name}', name=name,
                                   risk='high', action='monitor_unlock',
                                   extra={'reg': {'key': key, 'name': name}},
                                   detail=f'политика винлокера: {desc} — снять запрет ({short} заблокирован; '
                                          f'если это не корпоративная политика — разблокируйте)'))
    except Exception:
        pass
    # 3) Hosts: блокировка сервисов защиты и обновлений.
    try:
        etc = selfhosts._etc_dir(app)
        hp = os.path.join(etc, 'hosts')
        if os.path.isfile(fs.long_path(hp)):
            with open(fs.long_path(hp), 'r', encoding='utf-8', errors='replace') as f:
                text = f.read()
            blocks = hosts_service_blocks(text)
            for lineno, ip, name in blocks[:40]:
                out.append(Finding(module=m, kind='hosts', target=f'{hp}:{lineno}', name=name,
                                   risk='high', action='report',
                                   detail=f'{name} -> {ip}: блокировка сервиса защиты/обновлений '
                                          f'(антивирус не сможет обновить базы)'))
            if blocks:
                out.append(Finding(module=m, kind='hosts', target=hp, name='hosts', risk='high',
                                   action='hosts_restore',
                                   detail=f'{len(blocks)} блокировок сервисов защиты — '
                                          f'восстановить hosts по умолчанию (оригинал будет сохранён)'))
    except Exception:
        pass
    # 4) Службы с бинарником в перезаписываемых каталогах.
    try:
        if NT and app.admin:
            user_dirs = _writable_dirs(app)
            for svc in _suspicious_services(app, user_dirs):
                out.append(svc)
    except Exception:
        pass
    if not out:
        out.append(Finding(module=m, kind='report', target='monitor', name='Монитор системы',
                           action='report',
                           detail='csrss/винлокеры/hosts/службы: нарушений не обнаружено'))
    return out


def _suspicious_services(app, user_dirs, limit=60):
    """Перебрать службы реестра и вернуть Findings по классификатору пути.

    ImagePath читается из SERVICES_KEY (HKLM, нужен админ для записи,
    чтение обычно доступно). Служба с бинарником в user_dirs или в
    корне диска — high-рисковая персистентность; отсутствующий файл
    бинарника — medium-отчёт. Ограничение limit защищает от гигантских
    перечислений. Возвращает list[Finding].
    """
    out = []
    try:
        names = winregapi.enum_keys(SERVICES_KEY) or []
    except Exception:
        return out
    for name in names:
        if len(out) >= limit:
            break
        try:
            img = winregapi.query_value(SERVICES_KEY + '\\' + name, 'ImagePath') or ''
        except Exception:
            continue
        if not img:
            continue
        verdict = classify_service_path(name, img, user_dirs)
        if verdict is None:
            continue
        kind, path = verdict
        if kind == 'user_dir':
            out.append(Finding(module='M88', kind='service', target=name, name=name, risk='high',
                               action='report', extra={'binpath': path},
                               detail=f'бинарник службы в перезаписываемом каталоге: {path} '
                                      f'(типовая персистентность малвари)'))
        else:
            out.append(Finding(module='M88', kind='service', target=name, name=name, risk='medium',
                               action='report', extra={'binpath': path},
                               detail=f'бинарник службы в корне диска: {path}'))
    return out


def clean_monitor(app, findings):
    """Обработать находки M88.

    monitor_neutralize — нейтрализация фейкового процесса (kill_tree +
    карантин + блокировка файрволом, ransom.neutralize); monitor_unlock —
    удаление политики винлокера из реестра; hosts_restore — восстановление
    hosts с бэкапом (hardening.restore_hosts); остальные — движок.
    В dry_run правки не выполняются. Возвращает ActionResult.
    """
    r = ActionResult(module='M88', name='Монитор: csrss/винлокеры/hosts/службы')
    r.started = time.time()
    for f in findings:
        r.total += 1
        try:
            if f.action == 'monitor_neutralize':
                if app.dry_run:
                    r.done += 1
                    continue
                res = ransom.neutralize(app, f.extra)
                ok = res.get('killed') or res.get('quarantined') or res.get('firewall')
                if ok:
                    r.done += 1
                    if res.get('quarantined'):
                        r.quarantined += 1
                    if res.get('note'):
                        r.errors.append(f"{f.name}: {res['note']}")
                else:
                    r.failed += 1
                    r.errors.append(f"{f.target}: нейтрализовать не удалось "
                                    f'(процесс может требовать перезагрузки)')
            elif f.action == 'monitor_unlock':
                if app.dry_run:
                    r.done += 1
                    continue
                if not NT:
                    r.skipped += 1
                    continue
                reg = f.extra.get('reg') or {}
                ok = winregapi.delete_value(reg.get('key') or '', reg.get('name', ''))
                r.done += 1 if ok else 0
                r.failed += 0 if ok else 1
            elif f.action == 'hosts_restore':
                if app.dry_run:
                    r.done += 1
                    continue
                ok, backup = hardening.restore_hosts(app)
                r.done += 1 if ok else 0
                r.failed += 0 if ok else 1
                if backup:
                    r.errors.append(f'hosts сохранён: {backup}')
            else:
                st = app.engine.execute(f)
                status = st.get('status', 'done')
                r.done += 1 if status in ('done', 'dry') else 0
                r.failed += 0 if status in ('done', 'dry') else 1
                r.quarantined += st.get('quarantined', 0)
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {e}')
    r.finished = time.time()
    return r


def _hosts_digest(app):
    """SHA-256 файла hosts (или None, если недоступен). Только чтение."""
    try:
        p = os.path.join(selfhosts._etc_dir(app), 'hosts')
        with open(fs.long_path(p), 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()
    except Exception:
        return None


def monitor_watch_cycle(app, state):
    """Один такт мониторинга системы для --watch (лёгкий, только чтение).

    Проверяет: изменение хэша hosts с прошлого такта, фейки критичных
    процессов, политики винлокера, службы с бинарником в пользовательских
    каталогах. Состояние между тактами хранится в словаре state
    (передаётся вызывающим). Каждый блок изолирован — сбой одного
    не останавливает мониторинг. Возвращает {'alerts', 'hosts_changed',
    'fakes', 'policies', 'services', 'state'}.
    """
    state = state if isinstance(state, dict) else {}
    alerts = []
    # 1) hosts изменился между тактами — типичный след малвари/винлокера.
    hosts_changed = False
    try:
        digest = _hosts_digest(app)
        prev = state.get('hosts_sha')
        if digest and prev and digest != prev:
            hosts_changed = True
            alerts.append('файл hosts ИЗМЕНЁН с прошлого такта')
        if digest:
            state['hosts_sha'] = digest
    except Exception:
        pass
    # 2) фейки критичных процессов (csrss вне System32 и т.п.).
    fakes = []
    try:
        if NT:
            root = _systemroot(app)
            procs = []
            for p in procman._toolhelp_list():
                if str(p.get('name') or '').lower() in CRITICAL_SYSTEM_PROCS:
                    procs.append(dict(p, exe=procman.exe_path(p['pid'])))
            fakes = classify_critical_procs(procs, root)
            for v in fakes:
                alerts.append(f"фейковый {v['name']}: {v['exe']} (pid {v['pid']})")
    except Exception:
        fakes = []
    # 3) политики винлокера.
    policies = []
    try:
        if NT:
            policies = winlocker_policy_violations(winregapi.query_value)
            for _key, name, _desc in policies:
                alerts.append(f'политика винлокера: {_POLICY_SHORT.get(name, name)}')
    except Exception:
        policies = []
    # 4) службы с бинарником в пользовательских каталогах (только НОВЫЕ
    # с прошлого такта — чтобы мониторинг не спамил одним и тем же);
    # полный перебор реестра служб — только с правами администратора
    # (без админа цикл остаётся лёгким и не читает HKLM целиком).
    services = []
    try:
        if NT and app.admin:
            known = set(state.get('svc_bad', []))
            for f in _suspicious_services(app, _writable_dirs(app)):
                if f.target not in known:
                    alerts.append(f"служба {f.target}: {f.detail}")
                known.add(f.target)
                services.append(f)
            state['svc_bad'] = sorted(known)
    except Exception:
        services = []
    return {'alerts': alerts, 'hosts_changed': hosts_changed, 'fakes': fakes,
            'policies': policies, 'services': services, 'state': state}
