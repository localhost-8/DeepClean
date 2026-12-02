import ctypes
import os
import subprocess

from core import expander, fs, procman, winapi
from core.consts import GUEST_ACCOUNT_NAMES

NT = winapi.NT
PROCESS_QUERY_LIMITED = 0x1000
TOKEN_QUERY = 0x8


# v3.7.6: структура вынесена на уровень модуля (анти-access-violation на
# Python 3.14 — повторные объявления Structure внутри функций).
class _UI0(ctypes.Structure):
    """Структура USER_INFO_0: указатель на широкую строку имени пользователя.

    Используется с NetUserEnum уровня 0 для чтения массива имён.
    v3.7.6: c_wchar_p вместо несуществующего ctypes.LPWSTR (раньше
    AttributeError молча ловился try/except и нативный путь не работал).
    """
    _fields_ = [('usri0_name', ctypes.c_wchar_p)]


def is_guest_name(name):
    """Проверить, что имя учётной записи — гостевое.

    Сравнивается с GUEST_ACCOUNT_NAMES, а также префиксы 'guest-' и 'гость-'
    (без учёта регистра, с обрезкой пробелов). Возвращает bool.
    """
    n = str(name or '').strip().lower()
    return n in GUEST_ACCOUNT_NAMES or n.startswith('guest-') or n.startswith('гость-')


def is_guest_sid(sid):
    """Проверить, что SID относится к гостевой учётке (RID -501).

    Истина для SID вида S-1-5-21-...-501 (доменные/локальные гости).
    """
    s = str(sid or '')
    return s.startswith('S-1-5-21-') and s.endswith('-501')


def parse_net_users(text):
    """Разобрать текст вывода 'net user' в список имён учётных записей.

    Берёт строки между двумя разделительными линиями (из '-', '=', ' ', '*'),
    склеивает их и делит по запятым. Возвращает список имён; при отсутствии
    разметки — пустой список.
    """
    lines = [l.strip() for l in str(text).splitlines()]
    marks = [i for i, l in enumerate(lines) if l and set(l) <= {'-', '=', ' ', '*'}]
    if len(marks) >= 2:
        chunk = lines[marks[0] + 1:marks[1]]
        joined = ' '.join(chunk)
        return [x.strip() for x in joined.split(',') if x.strip()]
    return []


def _enum_netapi():
    """Перечислить пользователей через NetUserEnum (netapi32, ctypes).

    Уровень 0 (только имена); буфер освобождается NetApiBufferFree. Возвращает
    список имён либо None при ошибке/вне Windows — сигнал для фолбэка на 'net user'.
    """
    try:
        n = winapi.netapi32
        buf = ctypes.POINTER(_UI0)()
        entries = ctypes.c_ulong(0)
        total = ctypes.c_ulong(0)
        resume = ctypes.c_ulong(0)
        rc = n.NetUserEnum(None, 0, 0, ctypes.byref(buf), 4096, ctypes.byref(entries),
                           ctypes.byref(total), ctypes.byref(resume))
        if rc not in (0, 234) or not buf:
            return None
        out = []
        try:
            for i in range(entries.value):
                name = buf[i].usri0_name
                if name:
                    out.append(name)
        finally:
            n.NetApiBufferFree(buf)
        return out
    except Exception:
        return None


def enum_users():
    """Перечислить локальных пользователей (сначала NetApi, затем 'net user').

    Вне Windows — []. Фолбэк разбирает вывод 'net user' (cp866) через
    parse_net_users; таймаут 60 с. Возвращает список имён.
    """
    if not NT:
        return []
    users = _enum_netapi()
    if users is not None:
        return users
    try:
        r = subprocess.run(['net', 'user'], capture_output=True, timeout=60, creationflags=0x08000000)
        text = (r.stdout or b'').decode('cp866', errors='replace')
        return parse_net_users(text)
    except (subprocess.TimeoutExpired, OSError):
        return []


def guest_users():
    """Вернуть список гостевых учётных записей (фильтр is_guest_name).

    Основано на enum_users; возвращает подмножество имён.
    """
    return [u for u in enum_users() if is_guest_name(u)]


def disable_account(name):
    """Отключить учётную запись name командой 'net user <name> /active:no'.

    Только на NT; таймаут 60 с, запуск без окна. Возвращает True при коде возврата 0;
    таймаут и ошибки запуска изолируются и дают False.
    """
    if not NT:
        return False
    try:
        r = subprocess.run(['net', 'user', str(name), '/active:no'], capture_output=True, timeout=60,
                           creationflags=0x08000000)
        return r.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


def token_user_sid(pid):
    """Получить SID владельца процесса pid через токен (ctypes).

    OpenProcess (PROCESS_QUERY_LIMITED) → OpenProcessToken (TOKEN_QUERY) →
    GetTokenInformation(TokenUser) → ConvertSidToStringSidW. Все дескрипторы
    освобождаются; при любой ошибке — ''. Возвращает строку SID.
    """
    if not NT:
        return ''
    try:
        import ctypes.wintypes as wt
        k = winapi.kernel32
        a = winapi.advapi32
        h = k.OpenProcess(PROCESS_QUERY_LIMITED, False, int(pid))
        if not h:
            return ''
        try:
            tok = wt.HANDLE()
            if not k.OpenProcessToken(h, TOKEN_QUERY, ctypes.byref(tok)):
                return ''
            try:
                rlen = wt.DWORD(0)
                a.GetTokenInformation(tok, 1, None, 0, ctypes.byref(rlen))
                if not rlen.value:
                    return ''
                buf = ctypes.create_string_buffer(rlen.value)
                if not a.GetTokenInformation(tok, 1, buf, rlen, ctypes.byref(rlen)):
                    return ''
                sid_ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p)).contents
                if not sid_ptr:
                    return ''
                s = ctypes.c_wchar_p()
                if not a.ConvertSidToStringSidW(sid_ptr, ctypes.byref(s)):
                    return ''
                out = s.value or ''
                k.LocalFree(ctypes.cast(s, ctypes.c_void_p))
                return out
            finally:
                k.CloseHandle(tok)
        finally:
            k.CloseHandle(h)
    except Exception:
        return ''


def guest_processes(app, limit=50):
    """Найти процессы, запущенные из гостевых учёток (SID -501), кроме защищённых.

    Берёт снапшот procman, для каждого незащищённого процесса определяет SID
    владельца (token_user_sid). Возвращает до limit записей с полями owner_sid
    и reason.
    """
    if not NT:
        return []
    out = []
    for p in procman.snapshot(interval=0.0):
        if p['protected']:
            continue
        sid = token_user_sid(p['pid'])
        if sid and is_guest_sid(sid):
            q = dict(p)
            q['owner_sid'] = sid
            q['reason'] = f'процесс гостевой учётки (SID {sid})'
            out.append(q)
            if len(out) >= limit:
                break
    return out


def guest_profile_dirs(app):
    """Найти каталоги профилей с гостевыми именами в \\Users на всех локальных дисках.

    Обходит fixed_drives, отбирает подкаталоги Users с именами по is_guest_name;
    ошибки listdir изолируются. Возвращает список путей.
    """
    out = []
    for d in expander.fixed_drives():
        users = os.path.join(d, 'Users')
        if not os.path.isdir(fs.long_path(users)):
            continue
        try:
            names = os.listdir(fs.long_path(users))
        except OSError:
            continue
        for name in names:
            if is_guest_name(name) and os.path.isdir(fs.long_path(os.path.join(users, name))):
                out.append(os.path.join(users, name))
    return out
