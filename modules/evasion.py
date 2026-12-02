"""Обход защит и туннели: AMSI/ETW, BYOVD, LOLBins, ClickFix, C2 (M91, v3.8.7).

Детектирующий модуль (по ТЗ: обнаружение, а не воспроизведение). Проверяет
ШЕСТЬ доменов обхода защиты — каждый по документируемым артефактам,
находка всегда несёт доказательство (что совпало и где):

1. LOLBins в АВТОЗАПУСКЕ (RUN-ключи): команды с mshta/certutil -urlcache/
   bitsadmin /transfer/rundll32 javascript:/regsvr32+scrobj/wmic process
   call create/msiexec+http/powershell -w hidden/IEX+http — публичные
   паттерны бесфайловой загрузки (threatdb.LOLBIN_PATTERNS).
2. C2-инфраструктура в командах автозапуска: Discord webhook, Telegram
   Bot API, pastebin, ngrok/trycloudflare-туннели, raw-gist GitHub.
3. AMSI/ETW-обход в скриптах (.ps1/.bat/.cmd/.vbs/.js/.hta/.txt/.html)
   пользовательских корней и папок автозагрузки: артефакты amsiInitFailed/
   AmsiUtils, патчинг EtwEventWrite — подготовка к исполнению малвари
   мимо сканера PowerShell.
4. BYOVD (Bring Your Own Vulnerable Driver): службы-драйверы с публично
   известными уязвимыми драйверами (RTCore64, gdrv, dbutil, msio, ...)
   и такие же .sys-файлы в пользовательских каталогах — даёт атакующему
   ядро и остановку EDR (threatdb.VULN_DRIVERS).
5. Свежие копии системных DLL (ntdll.dll/kernel32.dll/user32.dll) вне
   System32 — артефакт unhooking (подмена перехваченных DLL).
6. ClickFix-приманки: тексты «нажмите Win+R и вставьте строку» +
   исполнитель (powershell/IEX/base64) в Desktop/Downloads/Temp —
   артефакт атаки через фейковые капчи/страницы ошибок.

IFEO Debugger/Winlogon/LSA остаются доменом M61 (персистентность),
DLL side-loading — M89 (аудит приложений), fileless-СТЕЙДЖЕР автозапуска
(encoded PowerShell) — M92 (буткиты/руткиты): домены не дублируются.

Границы скана (по ТЗ): пользовательские корни + папки автозагрузки,
глубина 3, дедлайн, MAX_FINDINGS; реестр — только RUN-ключи, IFEO и
список служб (чтение); права администратора не нужны. Ничего не
исполняется и не патчится: находки — report/quarantine с доказательствами.
"""

import os
import time

from core import fs, threatdb, winregapi
from core.consts import IFEO_KEY, RUN_KEYS, SERVICES_KEY
from core.model import Finding

MAX_FINDINGS = 400
MAX_SERVICES = 20000
TEXT_HEAD = 131072               # первые 128 КБ скрипта
SCRIPT_EXTS = ('.ps1', '.bat', '.cmd', '.vbs', '.js', '.hta', '.txt', '.html', '.lnk')
KERNEL_TYPES = (1, 2)            # SERVICE_KERNEL_DRIVER / FILE_SYSTEM_DRIVER
SYSTEM_DLLS = ('ntdll.dll', 'kernel32.dll', 'user32.dll')
GLOBAL_FLAG_SILENT = 0x200       # FLG_MONITOR_SILENT_PROCESS_EXIT


def _user_roots(app):
    """Пользовательские корни: AppData/Temp/Downloads/Desktop + PUBLIC/PROGRAMDATA."""
    out = []
    for prof in app.expander.profile_paths():
        for sub in ('AppData/Local/Temp', 'AppData/Roaming', 'AppData/LocalLow',
                    'Downloads', 'Desktop'):
            out.append(os.path.join(prof, *sub.split('/')))
    env = app.expander.build()['env']
    for key in ('PUBLIC', 'PROGRAMDATA'):
        if env.get(key):
            out.append(env[key])
    return out


def _startup_dirs(app):
    """Папки автозагрузки (CurrentUser + AllUsers)."""
    out = []
    for prof in app.expander.profile_paths():
        out.append(os.path.join(prof, 'AppData', 'Roaming', 'Microsoft', 'Windows',
                                'Start Menu', 'Programs', 'Startup'))
    env = app.expander.build()['env']
    if env.get('PROGRAMDATA'):
        out.append(os.path.join(env['PROGRAMDATA'], 'Microsoft', 'Windows',
                                'Start Menu', 'Programs', 'StartUp'))
    return out


def _run_commands():
    """Значения RUN-ключей: [(ключ, имя, команда)] — только чтение."""
    out = []
    for key in RUN_KEYS:
        try:
            vals = winregapi.enum_values(key) or []
        except Exception:
            continue
        for item in vals:
            if len(item) > 2:
                out.append((key, str(item[0]), str(item[2])))
    return out


def _check_autostart_commands(out, m):
    """Домены 1-2: LOLBin-загрузка и C2-инфраструктура в автозапуске."""
    for key, name, cmd in _run_commands():
        for label, risk in threatdb.lolbin_matches(cmd):
            out.append(Finding(
                module=m, kind='autostart', target=f'{key}\\{name}', name=name,
                risk=risk, action='report', extra={'cmd': cmd, 'label': label},
                detail=f'автозапуск через LOLBin: {label}. Команда: {cmd[:160]}. '
                       'Проверьте, вашу ли задачу выполняет эта запись'))
        for ckind, label, mark, _w, _fam in threatdb.content_matches(cmd):
            if ckind == 'c2':
                out.append(Finding(
                    module=m, kind='autostart', target=f'{key}\\{name}', name=name,
                    risk='high', action='report', extra={'cmd': cmd, 'label': label},
                    detail=f'C2-инфраструктура в автозапуске: {label} ({mark[:60]}). '
                           f'Команда: {cmd[:160]}. Webhook/туннель в автозапуске — '
                           'проверьте, кто это создал'))


def _check_silent_process_exit(out, m):
    """IFEO GlobalFlag + SilentProcessExit — артефакт перехвата завершения."""
    try:
        subs = winregapi.enum_keys(IFEO_KEY) or []
    except Exception:
        return
    for sub in subs[:2000]:
        key2 = f'{IFEO_KEY}\\{sub}'
        try:
            gf = int(winregapi.query_value(key2, 'GlobalFlag') or 0)
        except Exception:
            continue
        if not gf & GLOBAL_FLAG_SILENT:
            continue
        monitor = ''
        try:
            monitor = str(winregapi.query_value(key2 + '\\SilentProcessExit',
                                                 'MonitorProcess') or '')
        except Exception:
            pass
        if monitor:
            out.append(Finding(
                module=m, kind='reg', target=key2, name=sub, risk='high', action='report',
                extra={'monitor': monitor},
                detail=f'SilentProcessExit-перехват: IFEO GlobalFlag=0x200 для {sub}, '
                       f'MonitorProcess={monitor[:120]} — известная техника подселения '
                       'кода в системные процессы (process hollowing-прокси)'))


def _check_byovd_services(out, m):
    """Службы-драйверы с публично уязвимыми драйверами (BYOVD)."""
    try:
        services = winregapi.enum_keys(SERVICES_KEY) or []
    except Exception:
        return
    for svc in services[:MAX_SERVICES]:
        key2 = f'{SERVICES_KEY}\\{svc}'
        try:
            stype = int(winregapi.query_value(key2, 'Type') or 0)
        except Exception:
            continue
        if stype not in KERNEL_TYPES:
            continue
        for val in ('ImagePath', 'ServiceDll'):
            try:
                img = str(winregapi.query_value(key2, val) or '')
            except Exception:
                continue
            if not img:
                continue
            base = img.strip().strip('"').split(' ')[0].strip().replace('/', '\\')\
                .rsplit('\\', 1)[-1].lower()
            info = threatdb.VULN_DRIVERS.get(base)
            if info:
                out.append(Finding(
                    module=m, kind='svc', target=svc, name=svc, risk='high', action='report',
                    extra={'driver': base, 'image': img},
                    detail=f'BYOVD-драйвер: {info[0]} ({info[1]}). Служба {svc}: '
                           f'{img[:100]}. Уязвимый драйвер даёт атакующему доступ к ядру; '
                           'удаляйте, только если это не ваш осознанный компонент'))
            break


def _check_files(out, app, m, deadline):
    """Домены 3-6: скрипты/драйверы/DLL/ClickFix в пользовательских корнях."""
    roots = _user_roots(app) + _startup_dirs(app)
    for root in roots:
        if len(out) >= MAX_FINDINGS or time.monotonic() > deadline:
            break
        if not os.path.isdir(fs.long_path(root)):
            continue
        for kind, p, sz in fs.iter_tree(root, max_depth=3,
                                        deadline=min(deadline, time.monotonic() + 30)):
            if len(out) >= MAX_FINDINGS:
                break
            if kind != 'file':
                continue
            name = os.path.basename(p)
            low = name.lower()
            info = threatdb.VULN_DRIVERS.get(low)
            if info:
                out.append(Finding(
                    module=m, kind='file', target=p, name=name, risk='high',
                    action='quarantine', extra={'driver': low},
                    detail=f'BYOVD-драйвер в пользовательском каталоге: {info[0]} '
                           f'({info[1]}) — типичный этап атаки на ядро/EDR '
                           '(доказательство: имя файла из публичного BYOVD-списка)'))
                continue
            if low in SYSTEM_DLLS:
                out.append(Finding(
                    module=m, kind='file', target=p, name=name, risk='high',
                    action='quarantine',
                    detail=f'копия системной DLL {name} вне System32 — артефакт unhooking '
                           '(подмена перехваченных ntdll/kernel32 для обхода EDR/антивируса)'))
                continue
            if not low.endswith(SCRIPT_EXTS) or sz <= 0 or sz > 4 * 1024 * 1024:
                continue
            try:
                with open(fs.long_path(p), 'rb') as fh:
                    head = fh.read(TEXT_HEAD).decode('utf-8', errors='replace')
            except OSError:
                continue
            amsi_etw = [f'{label}: {mark}' for ckind, label, mark, _w, _fam
                        in threatdb.content_matches(head) if ckind in ('amsi', 'etw')]
            if amsi_etw:
                out.append(Finding(
                    module=m, kind='file', target=p, name=name, risk='high',
                    action='quarantine', extra={'marks': amsi_etw},
                    detail=f'артефакт обхода защиты в скрипте: {"; ".join(amsi_etw)} '
                           '(готовят исполнение мимо AMSI/ETW — почти всегда малварь)'))
                continue
            groups, marks = threatdb.clickfix_score(head)
            if groups >= 2:
                out.append(Finding(
                    module=m, kind='file', target=p, name=name, risk='medium',
                    action='report', extra={'marks': marks},
                    detail=f'ClickFix-приманка (фейковая капча/«ошибка», Win+R+вставка): '
                           f'{"; ".join(marks)} — не выполняйте инструкции из этого файла'))


def scan_evasion(app):
    """Найти артефакты обхода защиты и вернуть list[Finding] (M91).

    Домены 1-2 (автозапуск: LOLBin/C2), 3-6 (скрипты: AMSI/ETW/ClickFix,
    BYOVD, свежие системные DLL) — с доказательствами в каждой находке;
    действия report/quarantine, ничего не исполняется.
    """
    m = 'M91'
    out = []
    deadline = time.monotonic() + max(60, int(app.settings.get('scan_timeout_sec', 180)))
    _check_autostart_commands(out, m)
    _check_silent_process_exit(out, m)
    _check_byovd_services(out, m)
    _check_files(out, app, m, deadline)
    return out
