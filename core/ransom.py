import ctypes
import hashlib
import os
import subprocess
import time

from core import fs, procman, trust, winapi
from core.consts import (FIREWALL_BLOCK_RULE, RANSOM_SAMPLE_SEC, RANSOM_WRITE_MBPS,
                         STEALER_ARTIFACT_NAMES, STEALER_PROC_MARKERS)
from core.model import human_size

NT = winapi.NT
PROCESS_QUERY_LIMITED = 0x1000
TOKEN_QUERY = 0x8
STEALER_ARTIFACT_MAX = 50 * 1024 * 1024


class IOC(ctypes.Structure):
    """ctypes-структура IO_COUNTERS (статистика ввода-вывода процесса).

    Содержит счётчики операций и переданных байт на чтение/запись/прочее;
    для детектора шифровальщиков важно поле WriteTransferCount.
    """
    _fields_ = [('ReadOperationCount', ctypes.c_ulonglong), ('WriteOperationCount', ctypes.c_ulonglong),
                ('OtherOperationCount', ctypes.c_ulonglong), ('ReadTransferCount', ctypes.c_ulonglong),
                ('WriteTransferCount', ctypes.c_ulonglong), ('OtherTransferCount', ctypes.c_ulonglong)]


def _write_bytes(pid):
    """Суммарный объём байт, записанных процессом на диск (GetProcessIoCounters).

    Открывает процесс с PROCESS_QUERY_LIMITED и читает WriteTransferCount;
    дескриптор закрывается в finally. Возвращает int или None при отказе
    доступа, ошибке вызова и на не-Windows.
    """
    if not NT:
        return None
    try:
        k = winapi.kernel32
        h = k.OpenProcess(PROCESS_QUERY_LIMITED, False, int(pid))
        if not h:
            return None
        try:
            ioc = IOC()
            if k.GetProcessIoCounters(h, ctypes.byref(ioc)):
                return ioc.WriteTransferCount
            return None
        finally:
            k.CloseHandle(h)
    except Exception:
        return None


def _io_snapshot():
    """Собрать снапшот счётчиков записи всех процессов системы.

    Для каждого процесса из procman._toolhelp_list() берутся pid, имя, путь
    exe, флаг protected и текущий WriteTransferCount. Возвращает словарь
    pid -> запись; недоступные процессы пропускаются.
    """
    out = {}
    for p in procman._toolhelp_list():
        wb = _write_bytes(p['pid'])
        if wb is None:
            continue
        out[p['pid']] = {'pid': p['pid'], 'name': p['name'], 'exe': procman.exe_path(p['pid']),
                         'protected': procman.is_protected_process(p['name']) or procman.is_protected_pid(p['pid']),
                         'wb': wb}
    return out


def _norm_path(x):
    """Нормализовать путь: убрать кавычки, привести к нижнему регистру.

    Абсолютные пути с диском (C:\\...) нормализуются как есть, остальные
    разворачиваются через abspath. Возвращает нормализованный путь либо ''
    для пустого входа; используется для сравнения зон записи.
    """
    s = str(x or '').strip().strip('"')
    if not s:
        return ''
    if len(s) > 2 and s[1] == ':' and s[0].isalpha() and s[2] in ('\\', '/'):
        return os.path.normcase(os.path.normpath(s))
    return os.path.normcase(os.path.abspath(s))


def _under(path, root):
    """Проверить, находится ли path строго внутри каталога root.

    Сравнение по префиксу с разделителем ('\\' или '/'), поэтому сам root
    совпадает только при полном равенстве путей. Возвращает True/False.
    """
    if not path or not root or path == root:
        return bool(path and root and path == root)
    return path.startswith(root + '\\') or path.startswith(root + '/')


def location_class(exe, system_roots=(), user_roots=()):
    """Классифицировать расположение исполняемого файла процесса.

    Возвращает 'system' (путь внутри system_roots), 'user' (внутри user_roots,
    например AppData/Downloads), 'other' или 'unknown' при пустом пути.
    Класс определяет степень подозрительности зоны записи шифровальщика.
    """
    e = _norm_path(exe)
    if not e:
        return 'unknown'
    for r in system_roots:
        if _under(e, _norm_path(r)):
            return 'system'
    for r in user_roots:
        if _under(e, _norm_path(r)):
            return 'user'
    return 'other'


def evaluate(prev, cur, interval, rate_threshold):
    """Вычислить процессы со скоростью записи выше порога по двум снапшотам.

    Для каждого pid из cur ищет запись в prev, считает скорость записи
    (байт/сек) как прирост WriteTransferCount за interval. Защищённые
    процессы и те, кто ниже порога, пропускаются. Возвращает список записей
    (pid, name, exe, rate, loc, wb_delta), отсортированный по убыванию rate.
    """
    out = []
    for pid, c in cur.items():
        p = prev.get(pid)
        if not p or interval <= 0:
            continue
        delta = c['wb'] - p['wb']
        rate = max(0, delta) / interval
        if rate < rate_threshold or c.get('protected'):
            continue
        out.append({'pid': pid, 'name': c.get('name', ''), 'exe': c.get('exe', ''), 'rate': rate,
                    'loc': c.get('loc', 'other'), 'wb_delta': delta})
    out.sort(key=lambda r: -r['rate'])
    return out


def _roots(app):
    """Собрать системные и пользовательские корни для классификации зон.

    Системные: WINDIR, PROGRAMFILES*; пользовательские: TEMP/TMP,
    PROGRAMDATA, PUBLIC плюс AppData и Downloads каждого профиля.
    Возвращает пару списков путей без пустых элементов.
    """
    env = app.expander.build()['env']
    system_roots = [env.get(k) for k in ('WINDIR', 'PROGRAMFILES', 'PROGRAMFILES(X86)', 'PROGRAMW6432')
                    if env.get(k)]
    user_roots = [env.get(k) for k in ('TEMP', 'TMP', 'PROGRAMDATA', 'PUBLIC') if env.get(k)]
    for prof in app.expander.profile_paths():
        user_roots.append(os.path.join(prof, 'AppData'))
        user_roots.append(os.path.join(prof, 'Downloads'))
    return [r for r in system_roots if r], [r for r in user_roots if r]


def detect(app, interval=None, rate_threshold=None):
    """Обнаружить подозрительные процессы по всплеску дисковой записи (детектор шифровальщиков).

    Делает два снапшота IO с паузой interval (по умолчанию RANSOM_SAMPLE_SEC),
    классифицирует зоны запуска, вычисляет превышения порога RANSOM_WRITE_MBPS
    и добавляет данные о цифровой подписи (trust.vendor_of). Поле auto=True
    означает кандидата на автоматическую нейтрализацию: запуск из зоны
    пользователя и подпись не из VENDOR_ALLOWLIST. Возвращает список записей,
    отсортированных по скорости записи; на не-Windows — [].
    """
    if not NT:
        return []
    interval = interval if interval is not None else RANSOM_SAMPLE_SEC
    rate_threshold = rate_threshold if rate_threshold is not None else RANSOM_WRITE_MBPS * 1024 * 1024
    system_roots, user_roots = _roots(app)
    prev = _io_snapshot()
    time.sleep(interval)
    cur = _io_snapshot()
    for rec in cur.values():
        rec['loc'] = location_class(rec['exe'], system_roots, user_roots)
    recs = evaluate(prev, cur, interval, rate_threshold)
    for rec in recs:
        vendor = ''
        if rec['exe']:
            try:
                vendor = (trust.vendor_of(rec['exe']) or '')
            except Exception:
                vendor = ''
        rec['vendor'] = str(vendor)
        from core.consts import VENDOR_ALLOWLIST
        rec['trusted'] = any(v in rec['vendor'].lower() for v in VENDOR_ALLOWLIST)
        rec['auto'] = rec['loc'] == 'user' and not rec['trusted']
    return recs


def match_stealer_artifact(name):
    """Проверить имя файла на совпадение с известными артефактами стилеров.

    Сравнение с STEALER_ARTIFACT_NAMES без учёта регистра; возвращает True,
    если имя совпадает с типовым файлом-отчётом инфостилера.
    """
    n = str(name or '').strip().lower()
    return n in {a.lower() for a in STEALER_ARTIFACT_NAMES}


def is_stealer_proc(text):
    """Проверить текст (имя процесса/путь) на маркеры стилеров.

    Ищет подстроки из STEALER_PROC_MARKERS без учёта регистра; возвращает
    True при совпадении хотя бы одного маркера.
    """
    low = str(text or '').lower()
    return any(m in low for m in STEALER_PROC_MARKERS)


def blocklist(app):
    """Прочитать чёрный список заблокированных исполняемых файлов.

    Хранится в настройках сессии (zero-trace: только в RAM, на диск не
    пишется). Возвращает список путей; при некорректном типе — [].
    """
    v = app.settings.get('blocklist', [])
    return list(v) if isinstance(v, list) else []


def blocklist_add(app, exe):
    """Добавить путь exe в чёрный список сессии (zero-trace, без записи на диск).

    Дубликаты не добавляются; список живёт в настройках текущей сессии и
    исчезает при выходе из DeepClean.
    """
    e = str(exe)
    cur = blocklist(app)
    if e not in cur:
        cur.append(e)
    # zero-trace: блок-лист живёт в RAM текущей сессии, на диск не пишется
    app.settings.set('blocklist', cur)


def firewall_block(exe):
    """Заблокировать exe в брандмауэре Windows через netsh advfirewall.

    Создаёт пару правил (входящее и исходящее) с именем на основе SHA-1
    пути; вызов с creationflags=0x08000000 скрывает окно консоли, timeout 60 c.
    Возвращает True только если оба правила созданы успешно; на не-Windows —
    False, ошибки запуска netsh изолируются.
    """
    if not NT:
        return False
    digest = hashlib.sha1(str(exe).encode('utf-8', 'replace')).hexdigest()[:10]
    name = f'{FIREWALL_BLOCK_RULE}-{digest}'
    ok = True
    for direction in ('in', 'out'):
        try:
            r = subprocess.run(['netsh', 'advfirewall', 'firewall', 'add', 'rule', f'name={name}',
                                f'program={exe}', f'dir={direction}', 'action=block', 'enable=yes'],
                               capture_output=True, timeout=60, creationflags=0x08000000)
            ok = ok and r.returncode == 0
        except (subprocess.TimeoutExpired, OSError):
            ok = False
    return ok


def neutralize(app, rec):
    """Нейтрализовать подозрительный процесс по записи детектора.

    Последовательность: kill_tree процесса, карантин exe через app.vault
    (если файл занят — отложенное удаление при перезагрузке через pfro_add,
    только с правами администратора), затем блокировка в брандмауэре и
    добавление в чёрный список сессии. Возвращает словарь-отчёт о каждой
    выполненной операции; ошибки каждого шага изолируются.
    """
    out = {'killed': False, 'quarantined': False, 'firewall': False, 'blocked': False, 'note': ''}
    pid = rec.get('pid')
    if pid:
        out['killed'] = procman.kill_tree(int(pid))
        time.sleep(0.5)
    exe = rec.get('exe') or ''
    if exe and os.path.isfile(fs.long_path(exe)):
        q = app.vault.quarantine(exe)
        if q:
            out['quarantined'] = True
        else:
            try:
                from core import winregapi
                if NT and app.admin and winregapi.pfro_add(exe):
                    out['note'] = 'файл занят — удаление при перезагрузке'
            except Exception:
                pass
        # Правило брандмауэра создаём только для файла, который реально есть
        # на диске (после неудачного карантина): для несуществующего пути netsh
        # лишь плодит мусорные правила в конфигурации.
        if os.path.isfile(fs.long_path(exe)):
            out['firewall'] = firewall_block(exe)
    if exe:
        blocklist_add(app, exe)
        out['blocked'] = True
    return out


def stealer_artifacts(app):
    """Найти файлы-артефакты стилеров во временных каталогах и Downloads.

    Обходит временные корни и Downloads каждого профиля (глубина до 5,
    дедлайн 120 c), отбирая файлы с именами из STEALER_ARTIFACT_NAMES
    размером не более 50 МиБ. Возвращает список путей.
    """
    roots = list(app.expander.all_temp())
    for prof in app.expander.profile_paths():
        roots.append(os.path.join(prof, 'Downloads'))
    out = []
    deadline = time.monotonic() + 120
    for root in roots:
        if not os.path.isdir(fs.long_path(root)):
            continue
        for kind, p, sz in fs.iter_tree(root, max_depth=5, deadline=deadline):
            if kind != 'file' or sz > STEALER_ARTIFACT_MAX:
                continue
            if match_stealer_artifact(os.path.basename(p)):
                out.append(p)
    return out


def stealer_processes(app):
    """Найти работающие процессы-стилеры по чёрному списку и маркерам.

    Снапшот процессов (без замера CPU), исключая защищённые и без пути exe.
    Кандидаты: exe из чёрного списка DeepClean, либо запущенные из зоны
    пользователя с маркером стилера в имени/пути. Возвращает список записей
    процессов с полями reason и auto=True.
    """
    if not NT:
        return []
    out = []
    system_roots, user_roots = _roots(app)
    blocked = {os.path.normcase(os.path.abspath(str(x))) for x in blocklist(app)}
    for p in procman.snapshot(interval=0.0):
        if p['protected'] or not p.get('exe'):
            continue
        exe_nc = os.path.normcase(os.path.abspath(p['exe']))
        if exe_nc in blocked:
            out.append(dict(p, reason='в чёрном списке DeepClean', auto=True))
            continue
        if location_class(p['exe'], system_roots, user_roots) != 'user':
            continue
        if is_stealer_proc(p['name']) or is_stealer_proc(p['exe']):
            out.append(dict(p, reason='маркер стилера', auto=True))
    return out


def describe(rec):
    """Человекочитаемое описание записи детектора для отчёта/меню.

    Формирует строку вида 'запись N МБ/с, зона X, подпись: Y — авто/наблюдение'.
    Возвращает только текст, ничего не изменяет.
    """
    rate = rec.get('rate', 0) / 1048576.0
    return (f"запись {rate:.0f} МБ/с, зона {rec.get('loc', '?')}, "
            f"подпись: {rec.get('vendor') or 'нет'}"
            + (' — авто' if rec.get('auto') else ' — наблюдение'))
