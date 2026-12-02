import os
import subprocess
import time

from core import fs, winapi, winregapi
from core.consts import HOSTS_CRITICAL_DOMAINS, POLICY_KEYS
from core.model import Finding

NT = winapi.NT
DEFAULT_HOSTS = '# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\r\n#\r\n# localhost name resolution is handled within DNS itself.\r\n#\r\n#  127.0.0.1       localhost\r\n#  ::1             localhost\r\n'


def hosts_path():
    """Вернуть путь к файлу hosts (System32\\drivers\\etc\\hosts).

    Корень берётся из SYSTEMROOT/WINDIR или C:\\Windows по умолчанию.
    """
    root = os.environ.get('SYSTEMROOT') or os.environ.get('WINDIR') or r'C:\Windows'
    return os.path.join(root, 'System32', 'drivers', 'etc', 'hosts')


def parse_hosts_lines(text):
    """Разобрать текст hosts на активные записи (без комментариев и пустых строк).

    Возвращает список кортежей (номер строки, ip в нижнем регистре, список имён
    в нижнем регистре); строки без пары ip+имя пропускаются.
    """
    out = []
    for i, line in enumerate(str(text).splitlines(), 1):
        s = line.strip()
        if not s or s.startswith('#'):
            continue
        parts = s.split()
        if len(parts) >= 2:
            out.append((i, parts[0].lower(), [p.lower() for p in parts[1:]]))
    return out


def audit_hosts(app):
    """Проверить hosts на подмену критичных доменов (модуль M52).

    Читает hosts (UTF-8 с заменой), ищет записи, перекрывающие
    HOSTS_CRITICAL_DOMAINS (с учётом поддоменов и префикса www.). Помечает до 40
    подмен (high), массовую блокировку (>120 записей, medium) и формирует
    находку hosts_restore. Возвращает список Finding.
    """
    m = app_level_module(app, 'M52')
    out = []
    p = hosts_path()
    if not os.path.isfile(fs.long_path(p)):
        return out
    try:
        with open(fs.long_path(p), 'r', encoding='utf-8', errors='replace') as f:
            text = f.read()
    except OSError:
        return out
    entries = parse_hosts_lines(text)
    suspicious = []
    for lineno, ip, names in entries:
        for name in names:
            base = name[4:] if name.startswith('www.') else name
            if base in HOSTS_CRITICAL_DOMAINS or any(base.endswith('.' + d) for d in HOSTS_CRITICAL_DOMAINS):
                suspicious.append((lineno, ip, name))
    if suspicious:
        for lineno, ip, name in suspicious[:40]:
            out.append(Finding(module=m, kind='hosts', target=f'{p}:{lineno}', name=name, risk='high',
                               action='report', detail=f'{name} -> {ip}: подмена критичного домена, возможен перехват'))
    if len(entries) > 120:
        out.append(Finding(module=m, kind='hosts', target=p, name='hosts', risk='medium', action='report',
                           detail=f'{len(entries)} активных записей — возможно массовая блокировка/подмена'))
    if suspicious:
        out.append(Finding(module=m, kind='hosts', target=p, name='hosts', risk='high', action='hosts_restore',
                           detail='восстановить hosts по умолчанию (оригинал будет сохранён в бэкап)'))
    return out


def app_level_module(app, default):
    """Вернуть ключ текущего модуля app или default, если он не задан.

    Позволяет переиспользовать функции hardening из других модулей с корректной
    привязкой находок в отчёте.
    """
    return getattr(app, 'current_module', None) or default


def restore_hosts(app):
    """Восстановить hosts по умолчанию, сохранив оригинал в RAM-бэкап сессии.

    Оригинал читается бинарно и регистрируется через app.remember_backup
    (zero-trace: на диск копия не пишется). Пишет DEFAULT_HOSTS в ascii;
    возвращает (успех, где сохранён бэкап).
    """
    p = hosts_path()
    raw = b''
    try:
        if os.path.isfile(fs.long_path(p)):
            with open(fs.long_path(p), 'rb') as f:
                raw = f.read()
    except OSError:
        raw = b''
    saved = bool(raw)
    if saved:
        # zero-trace: оригинал hosts — в RAM, на диск ничего не пишется
        app.remember_backup('hosts', raw)
    try:
        with open(fs.long_path(p), 'w', encoding='ascii', newline='') as f:
            f.write(DEFAULT_HOSTS)
        return True, ('в памяти сессии' if saved else '')
    except OSError:
        return False, ''


def parse_firewall_rules(text):
    """Разобрать вывод 'netsh advfirewall firewall show rule' на словари правил.

    Поддерживает английские и русские метки (Rule Name/Имя правила, Program,
    Action, Enabled, Direction); блоки разделяются пустыми строками. Возвращает
    список словарей с ключами name/program/action/enabled/dir.
    """
    labels = {'name': ('Rule Name:', 'Имя правила:'), 'program': ('Program:', 'Программа:'),
              'action': ('Action:', 'Действие:'), 'enabled': ('Enabled:', 'Включено:'),
              'dir': ('Direction:', 'Направление:')}
    rules = []
    cur = {}
    for line in str(text).splitlines():
        s = line.strip()
        if not s:
            if cur.get('name'):
                rules.append(cur)
            cur = {}
            continue
        for key, variants in labels.items():
            for v in variants:
                if s.startswith(v):
                    cur[key] = s[len(v):].strip()
                    break
    if cur.get('name'):
        rules.append(cur)
    return rules


def firewall_suspicious(app):
    """Найти подозрительные разрешающие правила брандмауэра (модуль M52).

    Работает только на NT с admin: перебирает правила (netsh, cp866, таймаут 240 с)
    и помечает разрешающие правила для программ из Temp/Downloads (high) или
    несуществующих путей (medium). Возвращает список Finding с action='fwrule_delete'.
    """
    if not NT or not app.admin:
        return []
    m = app_level_module(app, 'M52')
    try:
        r = subprocess.run(['netsh', 'advfirewall', 'firewall', 'show', 'rule', 'name=all'],
                           capture_output=True, timeout=240, creationflags=0x08000000)
        text = (r.stdout or b'').decode('cp866', errors='replace')
    except (subprocess.TimeoutExpired, OSError):
        return []
    out = []
    for rule in parse_firewall_rules(text):
        if 'allow' not in rule.get('action', '').lower() and 'разреш' not in rule.get('action', '').lower():
            continue
        prog = rule.get('program', '')
        if not prog or prog.lower().startswith('any'):
            continue
        p = os.path.expandvars(prog.strip('"'))
        low = p.lower()
        if '\\temp\\' in low or '\\appdata\\local\\temp\\' in low or '\\downloads\\' in low:
            out.append(Finding(module=m, kind='fwrule', target=rule['name'], name=rule['name'], risk='high',
                               action='fwrule_delete',
                               detail=f'разрешающее правило для временного каталога: {p}'))
        elif not os.path.exists(fs.long_path(p)):
            out.append(Finding(module=m, kind='fwrule', target=rule['name'], name=rule['name'], risk='medium',
                               action='fwrule_delete', detail=f'программа не найдена: {p}'))
    return out


def delete_firewall_rule(name):
    """Удалить правило брандмауэра по имени через netsh (таймаут 60 с).

    Только на NT; возвращает True при коде возврата 0, иначе False. Таймаут и
    ошибки запуска изолируются.
    """
    if not NT:
        return False
    try:
        r = subprocess.run(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={name}'],
                           capture_output=True, timeout=60, creationflags=0x08000000)
        return r.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


def policy_report(app):
    """Проверить политики безопасности из POLICY_KEYS (UAC, SmartScreen, RunAsPPL и др.).

    Для каждой политики сравнивает текущее значение реестра с рекомендуемым;
    совпадение — report/low, отклонение — policy_fix/medium с extra['policy'].
    Ошибки чтения изолируются. Возвращает список Finding модуля M52.
    """
    m = app_level_module(app, 'M52')
    out = []
    titles = {'uac': 'UAC (EnableLUA)', 'smartscreen': 'SmartScreen', 'lsa_ppl': 'Защита LSASS (RunAsPPL)',
              'rdp_off': 'RDP выключен', 'smb1_client_off': 'Клиент SMBv1 выключен'}
    for key, (path, value_name, want) in POLICY_KEYS.items():
        try:
            cur = winregapi.query_value(path, value_name)
        except Exception:
            cur = None
        ok = cur == want
        out.append(Finding(module=m, kind='policy', target=key, name=titles.get(key, key),
                           risk='low' if ok else 'medium', action='policy_fix' if not ok else 'report',
                           extra={'policy': key},
                           detail=f'текущее: {cur!r}, рекомендовано: {want!r}'))
    return out


def apply_policy_fix(key):
    """Применить рекомендованное значение политики key из POLICY_KEYS.

    Пишет требуемое значение в реестр через winregapi.set_value; возвращает True
    при успехе, False при ошибке (в т.ч. неизвестный ключ — KeyError обрабатывается
    вызывающим, здесь изолируются только ошибки записи).
    """
    path, value_name, want = POLICY_KEYS[key]
    try:
        winregapi.set_value(path, value_name, want)
        return True
    except Exception:
        return False


def defender_cmd_candidates():
    """Найти пути к MpCmdRun.exe Windows Defender в Program Files (x86/x64).

    Возвращает список существующих путей; порядок — ProgramFiles, затем x86.
    """
    roots = [os.environ.get('ProgramFiles', r'C:\Program Files'),
             os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)')]
    out = []
    for r in roots:
        p = os.path.join(r, 'Windows Defender', 'MpCmdRun.exe')
        if os.path.isfile(p):
            out.append(p)
    return out


def defender_scan_finding(app):
    """Сформировать находку-предложение быстрой проверки Defender (модуль M52).

    Возвращает список с одним Finding action='defender_scan' и extra['cmd'] с
    путём MpCmdRun.exe, либо пустой список, если Defender не найден. Defender
    используется штатно и не отключается.
    """
    m = app_level_module(app, 'M52')
    cands = defender_cmd_candidates()
    if not cands:
        return []
    return [Finding(module=m, kind='scan', target='Defender', name='Быстрая проверка Defender', risk='low',
                    action='defender_scan', extra={'cmd': cands[0]},
                    detail='запуск штатной быстрой проверки (Defender используется, не отключается)')]


def run_defender_scan(mpcmdrun):
    """Запустить быструю проверку Defender: MpCmdRun -Scan -ScanType 1.

    Таймаут 2 часа, запуск без окна; возвращает True при коде возврата 0.
    Таймаут и ошибки запуска изолируются и дают False.
    """
    try:
        r = subprocess.run([mpcmdrun, '-Scan', '-ScanType', '1'], capture_output=True, timeout=7200,
                           creationflags=0x08000000)
        return r.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


def network_reset_findings(app, heavy=False):
    """Сформировать находки сброса сетевых настроек (прокси winhttp, Winsock).

    Только на NT с admin: всегда — сброс winhttp-прокси (low); при heavy=True
    дополнительно сброс Winsock (medium, требует перезагрузки). Возвращает список
    Finding с action='exec' и командами netsh в extra.
    """
    m = app_level_module(app, 'M52')
    out = []
    if NT and app.admin:
        out.append(Finding(module=m, kind='net', target='winhttp', name='Сброс системного прокси', risk='low',
                           action='exec', extra={'cmd': ['netsh', 'winhttp', 'reset', 'proxy'], 'timeout': 120},
                           detail='убирает скрытый прокси, оставленный malware/PUP'))
        if heavy:
            out.append(Finding(module=m, kind='net', target='winsock', name='Сброс Winsock', risk='medium',
                               action='exec', extra={'cmd': ['netsh', 'winsock', 'reset'], 'timeout': 120},
                               detail='признаки перехвата сети — лечение LSP (требует перезагрузки)'))
    return out
