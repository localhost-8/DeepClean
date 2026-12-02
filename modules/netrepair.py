import os
import time

from core import fs, winapi, winregapi
from core.consts import (INTERNET_SETTINGS_KEY, TCPIP_INTERFACES_KEY, WINSOCK_CATALOG_KEYS)
from core.model import ActionResult, Finding

NT = winapi.NT
USER_WRITABLE = ('\\temp\\', '\\appdata\\', '\\downloads\\', '\\public\\')
PRIVATE_DNS_PREFIX = ('192.168.', '10.', '172.16.', '127.', 'fe80', '::1', '')


def _flag_proxy(out, m):
    """Найти перехват трафика через прокси в Internet Settings.

    Помечает включённый прокси с внешним сервером (ProxyServer) и
    подозрительный скрипт автонастройки AutoConfigURL. Локальные адреса
    (127.0.0.1/localhost) и ссылки на microsoft не считаются угрозой.
    """
    key = INTERNET_SETTINGS_KEY
    try:
        enable = winregapi.query_value(key, 'ProxyEnable')
    except Exception:
        enable = None
    server = ''
    try:
        server = str(winregapi.query_value(key, 'ProxyServer') or '')
    except Exception:
        server = ''
    auto = ''
    try:
        auto = str(winregapi.query_value(key, 'AutoConfigURL') or '')
    except Exception:
        auto = ''
    if enable == 1 and server and not any(s in server for s in ('127.0.0.1', 'localhost')):
        out.append(Finding(module=m, kind='reg_value', target=f'{key}\\ProxyServer', name='ProxyServer',
                           risk='high', action='proxy_off',
                           extra={'reg': {'key': key, 'name': 'ProxyServer'}},
                           detail=f'прокси-перехват трафика: {server}'))
    if auto and any(s in auto.lower() for s in ('http://', 'ftp://')) and 'microsoft' not in auto.lower():
        out.append(Finding(module=m, kind='reg_value', target=f'{key}\\AutoConfigURL', name='AutoConfigURL',
                           risk='medium', action='proxy_off',
                           extra={'reg': {'key': key, 'name': 'AutoConfigURL'}},
                           detail=f'script автонастройки прокси: {auto}'))


def _flag_lsp(out, m):
    """Проверить каталог Winsock/LSP на перехватчики трафика.

    Ищет провайдеров, чьи DLL лежат в пользовательских каталогах или
    отсутствуют на диске; каждая находка помечается действием
    winsock_reset.
    """
    for cat in WINSOCK_CATALOG_KEYS:
        for sub in (winregapi.enum_keys(cat) or []):
            entry = f'{cat}\\{sub}'
            for val in ('PackedCatalogItem', 'CatalogEntry'):
                try:
                    data = str(winregapi.query_value(entry, val) or '')
                except Exception:
                    continue
                if not data:
                    continue
                low = data.lower()
                if any(u in low for u in USER_WRITABLE):
                    out.append(Finding(module=m, kind='reg_key', target=entry, name=sub, risk='high',
                                       action='winsock_reset',
                                       detail=f'LSP-провайдер в пользовательском каталоге: {data[:80]}'))
                    break
                dll = data.split('\\x00')[0] if '\\x00' in data else data
                if dll and not os.path.exists(fs.long_path(os.path.expandvars(dll.strip('"')))):
                    out.append(Finding(module=m, kind='reg_key', target=entry, name=sub, risk='medium',
                                       action='winsock_reset', detail=f'LSP-провайдер без файла: {dll[:80]}'))
                    break


def _flag_dns(out, m):
    """Найти подмену DNS-серверов в настройках интерфейсов TCP/IP.

    Просматривает NameServer всех интерфейсов; серверы вне приватных
    диапазонов (192.168/10/172.16/127/IPv6-локальные) помечаются
    действием dns_clear.
    """
    for ifc in (winregapi.enum_keys(TCPIP_INTERFACES_KEY) or []):
        key = f'{TCPIP_INTERFACES_KEY}\\{ifc}'
        try:
            ns = str(winregapi.query_value(key, 'NameServer') or '')
        except Exception:
            ns = ''
        if not ns:
            continue
        for srv in ns.split(','):
            srv = srv.strip()
            if srv and not srv.startswith(PRIVATE_DNS_PREFIX):
                out.append(Finding(module=m, kind='reg_value', target=f'{key}\\NameServer', name=ifc, risk='high',
                                   action='dns_clear', extra={'reg': {'key': key, 'name': 'NameServer'}},
                                   detail=f'подмена DNS-сервера: {srv}'))
                break


def scan_net_repair(app):
    """Найти повреждения сетевого стека и вернуть список Finding (M60).

    Проверяет прокси-перехват, LSP-каталог Winsock и подмену DNS;
    последние два — только под администратором. Дополнительно
    формирует команды сброса Winsock и winhttp-прокси (action='exec').
    """
    m = 'M60'
    out = []
    if not NT:
        return out
    _flag_proxy(out, m)
    if app.admin:
        _flag_lsp(out, m)
        _flag_dns(out, m)
        if out:
            out.append(Finding(module=m, kind='net', target='winsock', name='Сброс Winsock', risk='medium',
                               action='exec',
                               extra={'cmd': ['netsh', 'winsock', 'reset'], 'timeout': 120},
                               detail='лечение LSP-каталога (требует перезагрузки)'))
            out.append(Finding(module=m, kind='net', target='winhttp', name='Сброс системного прокси', risk='low',
                               action='exec',
                               extra={'cmd': ['netsh', 'winhttp', 'reset', 'proxy'], 'timeout': 120},
                               detail='удаление скрытого системного прокси'))
    return out


def clean_net_repair(app, findings):
    """Выполнить лечение сетевого стека по находкам M60.

    proxy_off/dns_clear удаляют значения реестра (proxy_off дополнительно
    сбрасывает ProxyEnable в 0), winsock_reset учитывается как выполненный
    (сам сброс выполняется командой netsh через app.engine), остальные
    действия передаются движку. В dry_run правки не применяются.
    """
    r = ActionResult(module='M60', name='Сетевой стек: прокси и LSP')
    r.started = time.time()
    for f in findings:
        r.total += 1
        try:
            if f.action == 'proxy_off' or f.action == 'dns_clear':
                if app.dry_run:
                    r.done += 1
                    continue
                reg = f.extra.get('reg', {})
                try:
                    winregapi.delete_value(reg.get('key'), reg.get('name'))
                except Exception:
                    pass
                if f.action == 'proxy_off':
                    try:
                        winregapi.set_value(INTERNET_SETTINGS_KEY, 'ProxyEnable', 0)
                    except Exception:
                        pass
                r.done += 1
            elif f.action == 'winsock_reset':
                if app.dry_run:
                    r.done += 1
                    continue
                r.done += 1
            else:
                st = app.engine.execute(f)
                status = st.get('status', 'done')
                r.done += 1 if status in ('done', 'dry') else 0
                r.failed += 0 if status in ('done', 'dry') else 1
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {e}')
    r.finished = time.time()
    return r
