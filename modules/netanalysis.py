"""M79 — умный анализ сети: полная сводка соединений, портов, процессов и служб.

Только анализ и отчёт (action='report'): активную нейтрализацию подозрительных
портов выполняет M59, очистку сетевого стека — M60. Модуль собирает:
- входящие/исходящие соединения и листенеры TCP/UDP (IPv4 + IPv6, нативные таблицы);
- процессы-владельцы соединений с путями и подписями (для топ-групп);
- службы (реестр), автозагрузку (Run-ключи + Startup), задачи планировщика;
- браузерные процессы с сетевой активностью;
- агрегацию по процессам и итоговую сводку.
"""

import ctypes
import os
import time

from core import fs, procman, winapi, winregapi
from core.consts import (BROWSER_PROCESS_NAMES, EPHEMERAL_PORT_MIN, MAX_NET_FINDINGS, NET_REPORT_TOP,
                         PRIVATE_NET_V4, REMOTE_SUSPICIOUS_PORTS, RUN_KEYS, SERVICES_KEY,
                         SUSPICIOUS_PORTS, TCP_STATES)
from core.model import Finding

NT = winapi.NT
AF_INET = 2
AF_INET6 = 23
# v3.8.3: настоящие значения перечислений iphlpapi (iprtrmib.h),
# синхронизированы с modules/netports: OWNER_MODULE_ALL = 8, OWNER_MODULE = 2.
TCP_TABLE_OWNER_MODULE_ALL = 8
UDP_TABLE_OWNER_MODULE = 2
USER_WRITABLE_MARKS = ('\\temp\\', '\\appdata\\', '\\downloads\\', '\\public\\')


class TCP6ROW(ctypes.Structure):
    """Строка нативной таблицы TCP-соединений IPv6 (OWNER_MODULE).

    Хранит локальный/удалённый адрес с зоной scope, порты в сетевом
    порядке байтов, состояние, PID владельца и буфер module_info.
    v3.8.3: DWORD-поля — c_uint32 (4 байта на любой платформе, как
    настоящий DWORD; c_ulong на LP64-системах 8 байт).
    """
    _fields_ = [('local_addr', ctypes.c_ubyte * 16), ('local_scope', ctypes.c_uint32),
                ('local_port', ctypes.c_uint32), ('remote_addr', ctypes.c_ubyte * 16),
                ('remote_scope', ctypes.c_uint32), ('remote_port', ctypes.c_uint32),
                ('state', ctypes.c_uint32), ('pid', ctypes.c_uint32),
                ('create_ts', ctypes.c_longlong), ('module_info', ctypes.c_ulonglong * 16)]


class UDP6ROW(ctypes.Structure):
    """Строка нативной таблицы UDP-прослушивателей IPv6 (OWNER_MODULE).

    Содержит локальный адрес с зоной scope, порт и PID владельца;
    v3.8.3 добавлены битовые флаги SpecificPortBind/dwFlags реальной
    структуры MIB_UDP6ROW_OWNER_MODULE: без них sizeof был 168 вместо
    176 и все строки, кроме первой, читались со сдвигом. DWORD-поля —
    c_uint32 (4 байта на любой платформе); module_info зарезервирован
    и при разборе не используется.
    """
    _fields_ = [('local_addr', ctypes.c_ubyte * 16), ('local_scope', ctypes.c_uint32),
                ('local_port', ctypes.c_uint32), ('pid', ctypes.c_uint32),
                ('create_ts', ctypes.c_longlong), ('flags', ctypes.c_uint32),
                ('module_info', ctypes.c_ulonglong * 16)]


def ntohs(p):
    """Перевести 16-битный порт из сетевого порядка байтов в хостовый.

    GetExtendedTcpTable/GetExtendedUdpTable возвращают порты в
    big-endian; функция разворачивает байты без привлечения socket.
    """
    return ((p & 0xFF) << 8) | ((p >> 8) & 0xFF)


def ip_dword_str(v):
    """Собрать строку IPv4 из little-endian значения DWORD.

    ctypes отдаёт адрес как целое, где младший байт — первый октет;
    возвращает запись вида '192.168.0.1'.
    """
    return '.'.join(str((v >> s) & 0xFF) for s in (0, 8, 16, 24))


def ipv6_str(b):
    """Преобразовать 16 байт IPv6-адреса в каноническую строку.

    Группы печатаются в шестнадцатеричном виде, самая длинная серия
    нулевых групп (от двух) сворачивается в '::' по RFC 5952.
    """
    groups = [(b[2 * i] << 8) | b[2 * i + 1] for i in range(8)]
    best_start, best_len, cur_start = -1, 0, -1
    for i, g in enumerate(groups):
        if g == 0:
            if cur_start < 0:
                cur_start = i
            if i - cur_start + 1 > best_len:
                best_start, best_len = cur_start, i - cur_start + 1
        else:
            cur_start = -1
    if best_len < 2:
        return ':'.join('%x' % g for g in groups)
    head = ':'.join('%x' % g for g in groups[:best_start])
    tail = ':'.join('%x' % g for g in groups[best_start + best_len:])
    return (head + '::' + tail) or '::'


def is_private_ip(ip, family):
    """Проверить, относится ли адрес к приватным/локальным диапазонам.

    Для IPv4 адрес сверяется со списком PRIVATE_NET_V4, для IPv6
    распознаются '::1', link-local fe80::/10 и ULA fc00::/7.
    """
    if family == 4:
        try:
            octets = tuple(int(x) for x in str(ip).split('.'))
            if len(octets) != 4:
                return False
        except ValueError:
            return False
        for lo, hi in PRIVATE_NET_V4:
            if lo <= octets <= hi:
                return True
        return False
    low = str(ip).lower()
    return low in ('::1', '') or low.startswith(('fe80:', 'fc', 'fd'))


def _rows(func, table_class, row_cls, af):
    """Запросить нативную таблицу iphlpapi и разобрать её на строки.

    Сначала определяется необходимый размер буфера, затем данные
    копируются и кастуются к row_cls за счётчиком строк. v3.8.3 —
    критическое исправление вызова: GetExtendedTcpTable/
    GetExtendedUdpTable имеют ШЕСТЬ параметров (буфер, размер, bOrder,
    семейство, класс, reserved); v3.7.4–v3.8.2 ошибочно убирали bOrder
    и передавали пять — вызов съезжал на слот (ulAf получал класс
    таблицы), API возвращал ошибку 87, и таблицы на настоящей Windows
    молча были пустыми. Строки OWNER_MODULE выровнены по 8 байт: первая
    лежит по смещению, выровненному от DWORD-счётчика. Плюс защита
    границ буфера. При ошибке или пустой таблице — [].
    """
    size = ctypes.c_ulong(0)
    func(None, ctypes.byref(size), 0, af, table_class, 0)
    if not size.value:
        return []
    buf = (ctypes.c_ubyte * size.value)()
    rc = func(buf, ctypes.byref(size), 0, af, table_class, 0)
    if rc != 0:
        return []
    n = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ulong)).contents.value
    rs = ctypes.sizeof(row_cls)
    align = ctypes.alignment(row_cls) or 4
    base = ctypes.addressof(buf) + ((4 + align - 1) // align) * align
    if n > 4096 or base + n * rs > ctypes.addressof(buf) + size.value:
        return []
    return [ctypes.cast(base + i * rs, ctypes.POINTER(row_cls)).contents for i in range(n)]


def _tcp_rows(af):
    """Получить TCP-таблицу заданного семейства (IPv4/IPv6).

    Для IPv4 берётся TCPROW из modules.netports, для IPv6 — локальная
    TCP6ROW. Вне Windows или без iphlpapi возвращает пустой список.
    """
    if not NT or winapi.iphlpapi is None:
        return []
    if af == AF_INET:
        from modules.netports import TCPROW
        return _rows(winapi.iphlpapi.GetExtendedTcpTable, TCP_TABLE_OWNER_MODULE_ALL, TCPROW, af)
    return _rows(winapi.iphlpapi.GetExtendedTcpTable, TCP_TABLE_OWNER_MODULE_ALL, TCP6ROW, af)


def _udp_rows(af):
    """Получить UDP-таблицу заданного семейства (IPv4/IPv6).

    Для IPv4 берётся UDPROW из modules.netports, для IPv6 — локальная
    UDP6ROW. Вне Windows или без iphlpapi возвращает пустой список.
    """
    if not NT or winapi.iphlpapi is None:
        return []
    if af == AF_INET:
        from modules.netports import UDPROW
        return _rows(winapi.iphlpapi.GetExtendedUdpTable, UDP_TABLE_OWNER_MODULE, UDPROW, af)
    return _rows(winapi.iphlpapi.GetExtendedUdpTable, UDP_TABLE_OWNER_MODULE, UDP6ROW, af)


def classify(row, is_tcp, family):
    """listen / incoming / outgoing / other.

    UDP всегда 'listen'. Для TCP: state 2 — листенер; 5 — входящее или
    исходящее в зависимости от эфемерального локального порта; 3 —
    исходящее; 4 — входящее; прочие состояния — 'other'.
    """
    if not is_tcp:
        return 'listen'
    state = int(getattr(row, 'state', 0))
    lport = ntohs(int(row.local_port))
    if state == 2:
        return 'listen'
    if state == 5:
        return 'outgoing' if lport >= EPHEMERAL_PORT_MIN else 'incoming'
    if state == 3:
        return 'outgoing'
    if state == 4:
        return 'incoming'
    return 'other'


def collect_connections(app, exe_cache=None):
    """Все TCP/UDP соединения обоих семейств с процессами-владельцами.

    Читает GetExtendedTcpTable/GetExtendedUdpTable для IPv4 и IPv6,
    резолвит PID в путь exe с кэшированием (exe_cache или локальный
    словарь). Вне Windows возвращает пустой список.
    """
    out = []
    if not NT:
        return out
    cache = exe_cache if exe_cache is not None else {}

    def _exe(pid):
        """Получить путь exe процесса с кэшированием по PID.

        Неудачный запрос сохраняется как пустая строка, чтобы не
        обращаться к procman повторно для того же PID.
        """
        pid = int(pid)
        if pid not in cache:
            try:
                cache[pid] = procman.exe_path(pid) or ''
            except Exception:
                cache[pid] = ''
        return cache[pid]

    def _emit(proto, fam, local, lport, remote, rport, row, is_tcp):
        """Сформировать словарь одного соединения и добавить его в out.

        Заполняет протокол, адреса/порты, текстовое состояние из
        TCP_STATES, направление (classify) и имя процесса-владельца.
        """
        pid = int(row.pid)
        exe = _exe(pid)
        out.append({
            'proto': proto, 'fam': fam, 'local': local, 'lport': lport,
            'remote': remote, 'rport': rport,
            'state': TCP_STATES.get(int(getattr(row, 'state', 0)), 'UDP') if is_tcp else 'UDP',
            'dir': classify(row, is_tcp, fam), 'pid': pid, 'exe': exe,
            'proc': os.path.basename(exe) if exe else f'PID {pid}',
        })

    for row in _tcp_rows(AF_INET):
        _emit('tcp', 4, ip_dword_str(row.local_addr), ntohs(row.local_port),
              ip_dword_str(row.remote_addr), ntohs(row.remote_port), row, True)
    for row in _tcp_rows(AF_INET6):
        _emit('tcp', 6, ipv6_str(row.local_addr), ntohs(row.local_port),
              ipv6_str(row.remote_addr), ntohs(row.remote_port), row, True)
    for row in _udp_rows(AF_INET):
        _emit('udp', 4, ip_dword_str(row.local_addr), ntohs(row.local_port), '*', 0, row, False)
    for row in _udp_rows(AF_INET6):
        _emit('udp', 6, ipv6_str(row.local_addr), ntohs(row.local_port), '*', 0, row, False)
    return out


def group_by_process(conns):
    """Агрегация по процессу: количество листенеров/входящих/исходящих.

    Группирует соединения по паре (имя процесса, путь exe), для исходящих
    запоминает до 32 удалённых узлов. Результат отсортирован по весу
    listen*4 + incoming*2 + outgoing по убыванию.
    """
    procs = {}
    for c in conns:
        key = (c['proc'], c['exe'])
        rec = procs.setdefault(key, {'proc': c['proc'], 'exe': c['exe'], 'listen': 0, 'incoming': 0,
                                     'outgoing': 0, 'other': 0, 'remotes': set()})
        rec[c['dir']] = rec.get(c['dir'], 0) + 1
        if c['dir'] == 'outgoing' and c['remote'] not in ('*', '0.0.0.0', '::'):
            if len(rec['remotes']) < 32:
                rec['remotes'].add((c['remote'], c['rport']))
    return sorted(procs.values(), key=lambda r: -(r['listen'] * 4 + r['incoming'] * 2 + r['outgoing']))


def collect_services(app):
    """Службы из реестра: имя, путь, тип запуска; битые пути помечаются.

    Перебирает до 4000 подключей SERVICES_KEY, извлекает ImagePath,
    DisplayName и Start; битым (broken=True) считается отсутствующий
    на диске exe. Вне Windows возвращает пустой список.
    """
    out = []
    if not NT:
        return out
    for name in (winregapi.enum_keys(SERVICES_KEY) or [])[:4000]:
        key = SERVICES_KEY + '\\' + name
        try:
            img = winregapi.query_value(key, 'ImagePath') or ''
            start = winregapi.query_value(key, 'Start')
            disp = winregapi.query_value(key, 'DisplayName') or name
        except Exception:
            continue
        if img.startswith('\\??\\'):
            img = img[4:]
        exe = img.split(' -')[0].strip('"')
        broken = bool(exe and os.path.isabs(exe) and exe.lower().endswith('.exe')
                      and not fs.exists(exe))
        out.append({'name': name, 'display': disp, 'image': img, 'start': start, 'broken': broken})
    return out


def collect_autorun(app):
    """Записи автозагрузки Run-ключей (только сводка, без правок).

    Перебирает RUN_KEYS (HKCU/HKLM и WOW6432Node) и собирает тройки
    ключ/имя/команда только для непустых строковых значений. Вне
    Windows возвращает пустой список.
    """
    out = []
    if not NT:
        return out
    for key in RUN_KEYS:
        for name, vtype, data in (winregapi.enum_values(key) or []):
            if isinstance(data, str) and data.strip():
                out.append({'key': key, 'name': name, 'cmd': data})
    return out


def collect_tasks(app):
    """Собрать задачи планировщика через core.tasksched.audit_tasks.

    Возвращает кортеж (tasks, hidden); при ошибке импорта или аудита
    безопасно возвращает ([], []).
    """
    try:
        from core import tasksched
        tasks, hidden = tasksched.audit_tasks()
        return tasks, hidden
    except Exception:
        return [], []


def _is_user_writable(path):
    """Определить, лежит ли путь в пользовательски-записываемом каталоге.

    Проверка по маркерам temp/appdata/downloads/public без учёта
    регистра; бинарники из таких каталогов считаются подозрительными.
    """
    low = os.path.normcase(str(path))
    return any(m in low for m in USER_WRITABLE_MARKS)


def _browser_procs(conns):
    """Отобрать сетевую активность браузерных процессов.

    Имя exe сверяется с BROWSER_PROCESS_NAMES; для каждого браузера
    считается число входящих/исходящих соединений. Возвращает список
    словарей с ключами proc/pid/exe/conns.
    """
    seen = {}
    for c in conns:
        base = os.path.basename(c['exe']).lower() if c['exe'] else ''
        if base in BROWSER_PROCESS_NAMES and base not in seen:
            seen[base] = {'proc': c['proc'], 'pid': c['pid'], 'conns': 0, 'exe': c['exe']}
        if base in seen and c['dir'] in ('incoming', 'outgoing'):
            seen[base]['conns'] += 1
    return list(seen.values())


def scan_net_analysis(app):
    """Собрать сетевую сводку и вернуть список Finding (M79, только report).

    Формирует общую сводку соединений/служб/автозагрузки/задач, находки
    по подозрительным портам и листенерам из пользовательских каталогов,
    а также топ процессов по активности. Соединения не разрываются —
    нейтрализацию выполняют M59/M60.
    """
    m = 'M79'
    out = []
    if not NT:
        return out
    conns = collect_connections(app)
    listen = [c for c in conns if c['dir'] == 'listen']
    incoming = [c for c in conns if c['dir'] == 'incoming']
    outgoing = [c for c in conns if c['dir'] == 'outgoing']
    udp = [c for c in conns if c['proto'] == 'udp']
    services = collect_services(app)
    autorun = collect_autorun(app)
    tasks, hidden = collect_tasks(app)
    browsers = _browser_procs(conns)

    out.append(Finding(
        module=m, kind='net_summary', target='netstat', name='Сводка сети',
        action='report', count=len(conns),
        detail=(f'TCP+UDP: {len(conns)} ({len(listen)} листенеров, {len(incoming)} входящих, '
                f'{len(outgoing)} исходящих, {len(udp)} UDP-биндов) · '
                f'служб: {len(services)} (битых путей: {sum(1 for s in services if s["broken"])}) · '
                f'автозагрузка: {len(autorun)} · задач: {len(tasks)} (скрытых: {len(hidden)}) · '
                f'браузеров с сетью: {len(browsers)}')))

    for c in conns:
        if len(out) >= MAX_NET_FINDINGS:
            break
        sus_local = c['proto'] == 'tcp' and c['dir'] == 'listen' and c['lport'] in SUSPICIOUS_PORTS
        sus_remote = (c['dir'] in ('incoming', 'outgoing')
                      and c['rport'] in REMOTE_SUSPICIOUS_PORTS)
        unsigned_dir = c['exe'] and _is_user_writable(c['exe'])
        if not (sus_local or sus_remote or (unsigned_dir and c['dir'] == 'listen')):
            continue
        risk = 'high' if (sus_local or sus_remote) else 'medium'
        endpoint = f"{c['remote']}:{c['rport']}" if c['rport'] else f"{c['local']}:{c['lport']}"
        out.append(Finding(
            module=m, kind='net_suspect', target=endpoint, name=c['proc'], risk=risk,
            action='report', extra={'pid': c['pid'], 'exe': c['exe'], 'dir': c['dir']},
            detail=(f"{c['dir']} {c['proto'].upper()}/{c['fam']} {endpoint} (PID {c['pid']})"
                    + (f': {c["exe"]}' if c['exe'] else '')
                    + (' · подозрительный порт' if (sus_local or sus_remote) else ' · листенер из пользовательского каталога'))))

    for grp in group_by_process(conns)[:10]:
        if grp['listen'] + grp['incoming'] + grp['outgoing'] < 3:
            continue
        out.append(Finding(
            module=m, kind='net_proc', target=grp['exe'] or grp['proc'], name=grp['proc'],
            action='report',
            detail=(f"листенеров: {grp['listen']}, входящих: {grp['incoming']}, "
                    f"исходящих: {grp['outgoing']}"
                    + (f" · удалённые: {', '.join(str(r[0]) + ':' + str(r[1]) for r in sorted(grp['remotes'])[:5])}"
                       if grp['remotes'] else ''))))
    return out


def build_report(app):
    """Полный отчёт для CLI/экспорта.

    Собирает соединения, агрегаты по процессам, службы, автозагрузку,
    задачи планировщика (включая скрытые), браузерные процессы и время
    выполнения elapsed; возвращает словарь для print_net_report и
    JSON-экспорта.
    """
    t0 = time.time()
    conns = collect_connections(app)
    procs = group_by_process(conns)
    services = collect_services(app)
    autorun = collect_autorun(app)
    tasks, hidden = collect_tasks(app)
    return {
        'connections': conns,
        'processes': procs,
        'services': services,
        'autorun': autorun,
        'tasks': tasks,
        'hidden_tasks': hidden,
        'browsers': _browser_procs(conns),
        'elapsed': round(time.time() - t0, 2),
    }


def print_net_report(app, out_path=None):
    """Напечатать человекочитаемый сетевой отчёт в консоль.

    Выводит листенеры, входящие/исходящие соединения с зоной LAN/WAN,
    топ процессов, службы и автозагрузку; при заданном out_path
    дополнительно экспортирует JSON. Возвращает 0.
    """
    rep = build_report(app)
    conns = rep['connections']
    listen = [c for c in conns if c['dir'] == 'listen']
    incoming = [c for c in conns if c['dir'] == 'incoming']
    outgoing = [c for c in conns if c['dir'] == 'outgoing']

    print('\n=== DeepClean: умный анализ сети ===')
    print(f'Соединений всего: {len(conns)} · листенеров: {len(listen)} · входящих: {len(incoming)} · '
          f'исходящих: {len(outgoing)} · UDP-биндов: {sum(1 for c in conns if c["proto"] == "udp")} '
          f'({rep["elapsed"]} c)')

    print('\nЛистенеры (порты, открытые для входящих):')
    for c in sorted(listen, key=lambda x: x['lport'])[:NET_REPORT_TOP]:
        mark = ' !!!' if c['lport'] in SUSPICIOUS_PORTS or _is_user_writable(c['exe']) else ''
        print(f"  {c['proto'].upper()}/{c['fam']} {c['local']}:{c['lport']:<5} {c['proc']}"
              f" (PID {c['pid']}){mark}")
    if not listen:
        print('  нет')

    print('\nВходящие установленные соединения:')
    for c in incoming[:NET_REPORT_TOP]:
        print(f"  {c['proto'].upper()}/{c['fam']} {c['remote']}:{c['rport']} -> {c['local']}:{c['lport']}"
              f"  {c['proc']} (PID {c['pid']})")
    if not incoming:
        print('  нет')

    print('\nИсходящие установленные соединения:')
    for c in outgoing[:NET_REPORT_TOP]:
        zone = 'LAN' if is_private_ip(c['remote'], c['fam']) else 'WAN'
        print(f"  {c['proto'].upper()}/{c['fam']} {c['local']}:{c['lport']} -> {c['remote']}:{c['rport']}"
              f" [{zone}]  {c['proc']}")
    if not outgoing:
        print('  нет')

    print('\nАктивность по процессам (топ):')
    for grp in rep['processes'][:NET_REPORT_TOP]:
        print(f"  {grp['proc']}: листенеров {grp['listen']}, входящих {grp['incoming']}, "
              f"исходящих {grp['outgoing']}"
              + (f" · {', '.join(str(r[0]) + ':' + str(r[1]) for r in sorted(grp['remotes'])[:4])}"
                 if grp['remotes'] else ''))

    print(f"\nБраузеры с сетевой активностью: {', '.join(b['proc'] for b in rep['browsers']) or '-'}")
    print(f"Служб в реестре: {len(rep['services'])} "
          f"(битых путей: {sum(1 for s in rep['services'] if s['broken'])}) · "
          f"автозагрузка: {len(rep['autorun'])} записей · задач: {len(rep['tasks'])} "
          f"(скрытых: {len(rep['hidden_tasks'])})")
    if rep['autorun']:
        print('Автозагрузка (Run-ключи):')
        for a in rep['autorun'][:15]:
            print(f"  · {a['name']}: {a['cmd'][:90]}")
        if len(rep['autorun']) > 15:
            print(f'  … и ещё {len(rep["autorun"]) - 15}')
    print('\nПодсказки: подозрительные порты нейтрализует M59 (--modules M59 --yes), '
          'сетевой стек чистит M60, персистентность — M61/M62.')
    if out_path:
        _export(rep, out_path)
        print('Экспорт JSON: ' + str(out_path))
    return 0


def _export(rep, path):
    """Сохранить сводку отчёта в JSON-файл (UTF-8, ensure_ascii=False).

    В 'summary' попадают агрегаты; множества remotes преобразуются
    в списки для сериализуемости. Возвращает записанный путь.
    """
    import json
    data = {
        'summary': {
            'connections': len(rep['connections']),
            'listeners': sum(1 for c in rep['connections'] if c['dir'] == 'listen'),
            'incoming': sum(1 for c in rep['connections'] if c['dir'] == 'incoming'),
            'outgoing': sum(1 for c in rep['connections'] if c['dir'] == 'outgoing'),
            'services': len(rep['services']),
            'broken_services': sum(1 for s in rep['services'] if s['broken']),
            'autorun': len(rep['autorun']),
            'tasks': len(rep['tasks']),
            'hidden_tasks': len(rep['hidden_tasks']),
            'browsers': [b['proc'] for b in rep['browsers']],
        },
        'connections': rep['connections'],
        'processes': [{k: (list(v) if isinstance(v, set) else v) for k, v in g.items()} for g in rep['processes']],
        'services': rep['services'],
        'autorun': rep['autorun'],
        'browsers': rep['browsers'],
    }
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    return path
