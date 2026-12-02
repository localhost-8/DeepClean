import ctypes
import os
import time

from core import fs, procman, ransom, winapi
from core.consts import MAX_NET_FINDINGS, REMOTE_SUSPICIOUS_PORTS, SUSPICIOUS_PORTS
from core.model import ActionResult, Finding

NT = winapi.NT
AF_INET = 2
# v3.8.3: настоящие значения перечислений iphlpapi (iprtrmib.h):
# TCP_TABLE_OWNER_MODULE_ALL = 8 (6 — это OWNER_MODULE_LISTENER),
# UDP_TABLE_OWNER_MODULE = 2 (1 — это OWNER_PID).
TCP_TABLE_OWNER_MODULE_ALL = 8
UDP_TABLE_OWNER_MODULE = 2
TCP_LISTEN = 2
TCP_ESTAB = 5
USER_WRITABLE_MARKS = ('\\temp\\', '\\appdata\\', '\\downloads\\', '\\desktop\\', '\\public\\', '\\programdata\\')


class TCPROW(ctypes.Structure):
    """Строка нативной таблицы TCP-соединений IPv4 (OWNER_MODULE).

    Содержит состояние, адреса/порты в сетевом порядке байтов,
    PID владельца, время создания и буфер module_info. v3.8.3: DWORD-поля
    объявлены как c_uint32 — ровно 4 байта на ЛЮБОЙ платформе (c_ulong
    на LP64-системах 8 байт, и раскладка переставала совпадать с
    настоящей Windows-структурой MIB_TCPROW_OWNER_MODULE).
    """
    _fields_ = [('state', ctypes.c_uint32), ('local_addr', ctypes.c_uint32),
                ('local_port', ctypes.c_uint32), ('remote_addr', ctypes.c_uint32),
                ('remote_port', ctypes.c_uint32), ('pid', ctypes.c_uint32),
                ('create_ts', ctypes.c_longlong), ('module_info', ctypes.c_ulonglong * 16)]


class UDPROW(ctypes.Structure):
    """Строка нативной таблицы UDP-прослушивателей IPv4 (OWNER_MODULE).

    Содержит локальный адрес, порт, PID владельца, время создания, битовые
    флаги SpecificPortBind/dwFlags и буфер module_info, который при разборе
    не используется. v3.8.3: флаги — отдельные поля реальной структуры
    MIB_UDPROW_OWNER_MODULE; без них sizeof был 152 вместо 160 и все
    строки, кроме первой, читались со сдвигом. DWORD-поля — c_uint32
    (4 байта на любой платформе, как настоящий DWORD).
    """
    _fields_ = [('local_addr', ctypes.c_uint32), ('local_port', ctypes.c_uint32), ('pid', ctypes.c_uint32),
                ('create_ts', ctypes.c_longlong), ('flags', ctypes.c_uint32),
                ('module_info', ctypes.c_ulonglong * 16)]


def ntohs(p):
    """Перевести 16-битный порт из сетевого порядка байтов в хостовый.

    Нативные таблицы iphlpapi хранят порты в big-endian; функция
    разворачивает байты без привлечения модуля socket.
    """
    return ((p & 0xFF) << 8) | ((p >> 8) & 0xFF)


def ip_dword_str(v):
    """Собрать строку IPv4 из little-endian значения DWORD.

    ctypes отдаёт адрес как целое, где младший байт — первый октет;
    возвращает запись вида '192.168.0.1'.
    """
    return '.'.join(str((v >> s) & 0xFF) for s in (0, 8, 16, 24))


def _table_rows(func, table_class, row_cls):
    """Запросить нативную IPv4-таблицу и разобрать её на строки.

    Двухфазный вызов: сначала выясняется нужный размер буфера, затем
    данные копируются и кастуются к row_cls за счётчиком строк.
    v3.7.4 — критическое исправление разбора: строки OWNER_MODULE
    выровнены по 8 байт (LARGE_INTEGER/ULONGLONG), поэтому после
    DWORD-счётчика идут 4 байта выравнивания, и первая строка лежит
    по смещению 8, а НЕ 4. v3.8.3 — вызов идёт с ШЕСТЬЮ аргументами,
    как у настоящего API (буфер, размер, bOrder, AF, класс, резерв):
    v3.7.4–3.8.2 ошибочно убирали bOrder, вызов съезжал на слот —
    ulAf получал класс таблицы, API возвращал ошибку 87, и сетевые
    таблицы на настоящей Windows молча были пусты. При ошибке или
    пустой таблице — [].
    """
    size = ctypes.c_ulong(0)
    func(None, ctypes.byref(size), 0, AF_INET, table_class, 0)
    if not size.value:
        return []
    buf = (ctypes.c_ubyte * size.value)()
    rc = func(buf, ctypes.byref(size), 0, AF_INET, table_class, 0)
    if rc != 0:
        return []
    n = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ulong)).contents.value
    rs = ctypes.sizeof(row_cls)
    align = ctypes.alignment(row_cls) or 4
    base = ctypes.addressof(buf) + ((4 + align - 1) // align) * align
    if n > 4096 or base + n * rs > ctypes.addressof(buf) + size.value:
        return []
    return [ctypes.cast(base + i * rs, ctypes.POINTER(row_cls)).contents for i in range(n)]


def tcp_rows():
    """Получить все TCP-строки IPv4 через GetExtendedTcpTable.

    Вне Windows возвращает пустой список; путь exe процесса берётся
    из поля pid каждой строки вызывающим кодом.
    """
    if not NT:
        return []
    return _table_rows(winapi.iphlpapi.GetExtendedTcpTable, TCP_TABLE_OWNER_MODULE_ALL, TCPROW)


def udp_rows():
    """Получить все UDP-строки IPv4 через GetExtendedUdpTable.

    Вне Windows возвращает пустой список; интерес представляют
    локальные порты из SUSPICIOUS_PORTS.
    """
    if not NT:
        return []
    return _table_rows(winapi.iphlpapi.GetExtendedUdpTable, UDP_TABLE_OWNER_MODULE, UDPROW)


def _exe_of(pid):
    """Получить путь исполняемого файла процесса по PID.

    При любой ошибке (нет доступа, процесс завершён) безопасно
    возвращает пустую строку.
    """
    try:
        return procman.exe_path(pid) or ''
    except Exception:
        return ''


def _is_user_writable(path):
    """Определить, лежит ли путь в пользовательски-записываемом каталоге.

    Проверка по маркерам temp/appdata/downloads/desktop/public/
    programdata без учёта регистра; бинарники оттуда подозрительны.
    """
    low = os.path.normcase(str(path))
    return any(m in low for m in USER_WRITABLE_MARKS)


def _protected(exe):
    """Проверить, является ли владелец соединения защищённым от kill.

    Пустой путь, имя 'unknown', защищённые процессы procman и
    бинарники из системных каталогов не подлежат нейтрализации.
    """
    base = os.path.basename(str(exe)).lower()
    return not exe or base in ('', 'unknown') or procman.is_protected_process(base) or _system_dir(exe)


def _system_dir(exe):
    """Проверить, находится ли exe в системных каталогах Windows.

    Учитываются System32/SysWOW64/Windows/Program Files; пути,
    одновременно проходящие через пользовательские каталоги,
    системными не считаются.
    """
    low = os.path.normcase(str(exe))
    return ('\\system32\\' in low or '\\syswow64\\' in low or '\\windows\\' in low
            or '\\program files' in low) and not _is_user_writable(exe.replace('\\Windows\\', '\\X\\', 1)
                                                                   if '\\windows\\' in low else exe)


def scan_open_ports(app):
    """Найти подозрительные открытые порты и соединения (M59).

    Ищет TCP-листенеры на портах из SUSPICIOUS_PORTS, листенеры из
    пользовательски-записываемых каталогов, установленные соединения
    с подозрительными удалёнными портами и UDP-бинды. Каждая находка
    получает action='port_kill'; результат ограничен MAX_NET_FINDINGS.
    """
    m = 'M59'
    out = []
    if not NT:
        return out
    exe_cache = {}
    for row in tcp_rows():
        if len(out) >= MAX_NET_FINDINGS:
            break
        lport = ntohs(row.local_port)
        rport = ntohs(row.remote_port)
        pid = row.pid
        if pid not in exe_cache:
            exe_cache[pid] = _exe_of(pid)
        exe = exe_cache[pid]
        if row.state == TCP_LISTEN:
            if lport in SUSPICIOUS_PORTS:
                out.append(Finding(module=m, kind='port', target=f'{lport}/tcp', name=os.path.basename(exe) or '?',
                                   risk='high', action='port_kill',
                                   extra={'pid': pid, 'port': lport, 'exe': exe},
                                   detail=f'листенер на подозрительном порту {lport}/tcp (PID {pid})'
                                          + (f': {exe}' if exe else '')))
            elif exe and _is_user_writable(exe) and not procman.is_protected_process(os.path.basename(exe)):
                bind = ip_dword_str(row.local_addr)
                out.append(Finding(module=m, kind='port', target=f'{lport}/tcp', name=os.path.basename(exe),
                                   risk='high' if bind == '0.0.0.0' else 'medium', action='port_kill',
                                   extra={'pid': pid, 'port': lport, 'exe': exe},
                                   detail=f'листенер из пользовательского каталога ({bind}:{lport}, PID {pid}): {exe}'))
        elif row.state == TCP_ESTAB and rport in REMOTE_SUSPICIOUS_PORTS:
            rip = ip_dword_str(row.remote_addr)
            out.append(Finding(module=m, kind='conn', target=f'{rip}:{rport}', name=os.path.basename(exe) or '?',
                               risk='high', action='port_kill',
                               extra={'pid': pid, 'port': rport, 'exe': exe},
                               detail=f'соединение с подозрительным портом {rip}:{rport} (PID {pid})'
                                      + (f': {exe}' if exe else '')))
    for row in udp_rows():
        if len(out) >= MAX_NET_FINDINGS:
            break
        lport = ntohs(row.local_port)
        pid = row.pid
        if lport not in SUSPICIOUS_PORTS:
            continue
        if pid not in exe_cache:
            exe_cache[pid] = _exe_of(pid)
        exe = exe_cache[pid]
        out.append(Finding(module=m, kind='port', target=f'{lport}/udp', name=os.path.basename(exe) or '?',
                           risk='medium', action='port_kill', extra={'pid': pid, 'port': lport, 'exe': exe},
                           detail=f'UDP-бинд на подозрительном порту {lport}/udp (PID {pid})'
                                  + (f': {exe}' if exe else '')))
    return out


def clean_open_ports(app, findings):
    """Нейтрализовать найденные порты: kill процесса и блокировка exe.

    Завершение выполняется только для незащищённых PID (не 0/4 и не
    текущий процесс), блокировка брандмауэром — только под админом.
    В dry_run изменения не применяются. Возвращает ActionResult
    со статистикой и списком ошибок.
    """
    r = ActionResult(module='M59', name='Открытые порты и соединения')
    r.started = time.time()
    seen_pids = set()
    for f in findings:
        r.total += 1
        try:
            if f.action != 'port_kill':
                r.done += 1
                continue
            pid = int(f.extra.get('pid', 0))
            exe = f.extra.get('exe', '')
            base = os.path.basename(str(exe)).lower()
            if base in app.protected_processes or (base and base in ('system',)) or pid in (0, 4):
                r.skipped += 1
                continue
            if app.dry_run:
                r.done += 1
                continue
            killed = False
            if pid not in seen_pids and pid and pid != os.getpid():
                seen_pids.add(pid)
                killed = procman.kill(pid)
            blocked = bool(exe) and ransom.firewall_block(exe) if (app.admin and exe) else False
            if killed or blocked:
                r.done += 1
                r.errors.append(f'{f.target}: kill={killed}, firewall={blocked} ({base})')
            else:
                r.failed += 1
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {e}')
    r.finished = time.time()
    return r
