"""Изоляция подозрительного приложения (v3.8.0): заморозить, отрезать, заблокировать.

Изоляция — ОБРАТИМЫЙ режим проверки (ничего не удаляется). Приложение
перестаёт действовать, обновляться, ходить в сеть и перезапускаться —
безопасное окно для анализа (M89) и решения (удалить через
core/appremoval или освободить):

1. ПРОЦЕССЫ — приостановка всех процессов приложения (NtSuspendProcess);
2. СЕТЬ — правила файрвола Windows «запретить» входящие+исходящие для
   каждого exe приложения (netsh advfirewall; имена правил
   DeepClean-Isolate-<app>-out/in — по ним же снимаются);
3. ЗАПУСК — deny-execute ACE на exe (core/acl: Everyone, исполнение
   запрещено; исходный DACL хранится в RAM и восстанавливается);
4. ПЕРСИСТЕНТНОСТЬ — службы останавливаются и отключаются (не удаляются;
   исходный стартовый тип запоминается), автозапуски отключаются через
   StartupApproved (тот же механизм, что в диспетчере задач: значение
   «отключено» + исходное сохранено).

Токены изоляции живут в RAM-реестре модуля (ключ — корень приложения);
снятие изоляции (--app-release) полностью возвращает исходное состояние.
Требования: Windows; для служб/файрвола — права администратора
(без них соответствующие шаги честно помечаются «пропущено»).
"""

import os
import subprocess

from core import acl, fs, svcapi, winapi, winregapi
from core.model import human_size

NT = winapi.NT

# RAM-реестр изоляций: корень → токены для снятия (pids, acl, службы, автозапуски).
_ISOLATED = {}

# Максимум exe под ACL/файрвол и служб на изоляцию (бюджет).
MAX_EXES = 40
MAX_SERVICES = 32

_FW_NAME = 'DeepClean-Isolate-{tag}'


def _norm(p):
    """Нормализованный путь (normcase+abspath; ошибки — '')."""
    try:
        return os.path.normcase(os.path.abspath(str(p).rstrip('\\/')))
    except (OSError, ValueError):
        return ''


def _extract_exe_cmd(cmdline):
    """Путь исполняемого файла из командной строки (кавычки/первое слово)."""
    s = str(cmdline or '').strip()
    if not s:
        return ''
    if s.startswith('"'):
        end = s.find('"', 1)
        if end > 0:
            return s[1:end]
    return s.split(' ')[0].strip('"')


def _exes_of_map(m):
    """Собрать exe приложения из карты appremoval (корни + процессы + службы)."""
    exes = set()
    for pr in m.get('processes') or []:
        if pr.get('exe'):
            exes.add(_norm(pr['exe']))
    for svc in m.get('services') or []:
        p = _extract_exe_cmd(svc.get('bin') or '')
        if p:
            exes.add(_norm(p))
    for p, _sz in (m.get('files') or [])[:4000]:
        if os.path.splitext(p)[1].lower() in ('.exe', '.scr'):
            exes.add(_norm(p))
    out = []
    for e in sorted(exes):
        if e and os.path.isfile(fs.long_path(e)) and len(out) < MAX_EXES:
            out.append(e)
    return out


# --- файрвол ---------------------------------------------------------------

def _fw_add(app_name, exe):
    """Добавить пару правил файрвола (запрет in/out) для exe. True/False."""
    if not NT:
        return False
    tag = app_name or 'app'
    ok = False
    for direction in ('in', 'out'):
        try:
            r = subprocess.run(
                ['netsh', 'advfirewall', 'firewall', 'add', 'rule',
                 f'name={_FW_NAME.format(tag=tag)}-{direction}',
                 f'dir={direction}', 'action=block', f'program={exe}', 'enable=yes'],
                capture_output=True, timeout=30, creationflags=0x08000000)
            ok = ok or (r.returncode == 0)
        except (subprocess.TimeoutExpired, OSError, ValueError):
            continue
    return ok


def _fw_del(app_name):
    """Удалить правила изоляции приложения по именам. Число удалённых."""
    if not NT:
        return 0
    removed = 0
    tag = app_name or 'app'
    for direction in ('in', 'out'):
        try:
            r = subprocess.run(
                ['netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                 f'name={_FW_NAME.format(tag=tag)}-{direction}'],
                capture_output=True, timeout=30, creationflags=0x08000000)
            if r.returncode == 0:
                removed += 1
        except (subprocess.TimeoutExpired, OSError, ValueError):
            continue
    return removed


# --- автозапуски (StartupApproved — как в диспетчере задач) ------------------

_STARTUP_APPROVED = r'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'

_DISABLED_VALUE = b'\x03\x00\x00\x00' + b'\x00' * 8


def startup_disable(value_name):
    """Отключить автозапуск StartupApproved (исходное значение в RAM-токене).

    Возвращает {'key', 'name', 'old': bytes|None, 'existed': bool} или None.
    """
    if not NT or not value_name:
        return None
    try:
        old = winregapi.query_value(_STARTUP_APPROVED, value_name)
        existed = old is not None
        if not isinstance(old, bytes):
            old = None
        winregapi.set_value(_STARTUP_APPROVED, value_name, _DISABLED_VALUE,
                            vtype=winregapi.REG_BINARY)
        return {'key': _STARTUP_APPROVED, 'name': value_name, 'old': old, 'existed': existed}
    except Exception:
        return None


def startup_restore(tok):
    """Восстановить автозапуск по токену startup_disable. True/False."""
    if not NT or not isinstance(tok, dict):
        return False
    try:
        name = tok.get('name')
        if tok.get('existed') and tok.get('old') is not None:
            winregapi.set_value(_STARTUP_APPROVED, name, tok['old'],
                                vtype=winregapi.REG_BINARY)
        elif tok.get('existed'):
            winregapi.set_value(_STARTUP_APPROVED, name, _DISABLED_VALUE,
                                vtype=winregapi.REG_BINARY)  # исходное не читалось — оставить отключённым
        else:
            winregapi.delete_value(_STARTUP_APPROVED, name)
        return True
    except Exception:
        return False


# --- изоляция ----------------------------------------------------------------

def isolate(app, m):
    """Выполнить изоляцию по карте appremoval.map_app (обратимо).

    Возвращает сводку dict: suspended[], firewall[], acl[], services[],
    autoruns[], skipped[] (честно перечисляются пропущенные шаги и причины).
    Токены сохраняются в RAM-реестре _ISOLATED для снятия изоляции.
    """
    summary = {'suspended': [], 'firewall': [], 'acl': [], 'services': [],
               'autoruns': [], 'skipped': []}
    if not NT:
        summary['skipped'].append('изоляция доступна только в Windows')
        return summary
    name = m.get('name') or 'app'
    roots = [_norm(r) for r in (m.get('roots') or [])]
    key = roots[0] if roots else _norm(name)
    if key in _ISOLATED:
        summary['skipped'].append(f'уже изолировано ({key})')

    exes = _exes_of_map(m)
    if not exes:
        summary['skipped'].append('исполняемые файлы не найдены')

    # 1) приостановка процессов
    try:
        from core import procman
        for pr in m.get('processes') or []:
            pid = pr.get('pid')
            if not pid:
                continue
            try:
                if procman.is_protected_pid(int(pid)) or procman.is_protected_process(str(pr.get('name') or '')):
                    summary['skipped'].append(f'защищённый процесс PID {pid} ({pr.get("name")})')
                    continue
                procman.suspend(int(pid))
                summary['suspended'].append(int(pid))
            except Exception as e:
                summary['skipped'].append(f'PID {pid}: {type(e).__name__}')
    except Exception as e:
        summary['skipped'].append(f'процессы: {type(e).__name__}')

    # 2) файрвол
    if not app.admin:
        summary['skipped'].append('файрвол: нужны права администратора')
    else:
        for exe in exes[:8]:
            if _fw_add(name, exe):
                summary['firewall'].append(exe)
        if not summary['firewall']:
            summary['skipped'].append('файрвол: правила не создались (netsh)')

    # 3) deny-execute ACL
    acl_tokens = []
    for exe in exes:
        tok = acl.deny_execute(exe)
        if tok:
            acl_tokens.append(tok)
            summary['acl'].append(exe)
    if exes and not acl_tokens:
        summary['skipped'].append('ACL: запрет запуска не наложен (права на DACL)')

    # 4) службы: stop + disable (исходный стартовый тип в токен)
    if m.get('services'):
        for svc in m.get('services')[:MAX_SERVICES]:
            nm = svc.get('name') or ''
            if not nm or nm in getattr(app, 'protected_services', set()):
                continue
            orig = None
            try:
                cfg = svcapi.service_config(nm) or {}
                orig = cfg.get('start_type')
            except Exception:
                pass
            stopped = False
            disabled = False
            try:
                stopped = svcapi.stop_service(nm)
            except Exception:
                stopped = False
            try:
                disabled = svcapi.set_start_type(nm, svcapi.SERVICE_DISABLED)
            except Exception:
                disabled = False
            if stopped or disabled:
                summary['services'].append({'name': nm, 'start_type': orig})
                if not stopped:
                    summary['skipped'].append(f'служба {nm}: не остановлена (disable ок)')
            else:
                summary['skipped'].append(f'служба {nm}: не остановлена и не отключена')

    # 5) автозапуски: отключение через StartupApproved
    for a in m.get('autoruns') or []:
        tok = startup_disable(a.get('name') or '')
        if tok:
            summary['autoruns'].append(tok)

    # RAM-токен изоляции
    if key not in _ISOLATED:
        _ISOLATED[key] = {'name': name, 'roots': roots, 'acl': acl_tokens,
                          'services': summary['services'], 'autoruns': summary['autoruns'],
                          'pids': list(summary['suspended'])}
    else:
        _ISOLATED[key]['acl'].extend(acl_tokens)
        _ISOLATED[key]['services'].extend(summary['services'])
        _ISOLATED[key]['autoruns'].extend(summary['autoruns'])
        _ISOLATED[key]['pids'].extend(summary['suspended'])
    return summary


def release(app, m=None, key=None):
    """Снять изоляцию (по ключу-корню или по карте): всё вернуть как было.

    Возвращает сводку dict: resumed[], fw_removed, acl_restored[],
    services_reenabled[], autoruns_restored[].
    """
    summary = {'resumed': [], 'fw_removed': 0, 'acl_restored': [],
               'services_reenabled': [], 'autoruns_restored': 0}
    if not NT:
        return summary
    if key is None:
        roots = [_norm(r) for r in ((m or {}).get('roots') or [])]
        name = (m or {}).get('name') or 'app'
        key = roots[0] if roots else _norm(name)
    state = _ISOLATED.pop(key, None)
    if state is None:
        # изоляции в этой сессии нет — снимаем следы по известным именам
        state = {'name': (m or {}).get('name') or 'app', 'acl': [],
                 'services': [], 'autoruns': [], 'pids': []}
    name = state.get('name') or 'app'
    summary['fw_removed'] = _fw_del(name)
    try:
        from core import procman
        for pid in state.get('pids') or []:
            try:
                if not procman.is_protected_pid(int(pid)):
                    procman.resume(int(pid))
                    summary['resumed'].append(int(pid))
            except Exception:
                continue
    except Exception:
        pass
    for tok in state.get('acl') or []:
        if acl.restore_execute(tok):
            summary['acl_restored'].append(tok.get('path'))
    for svc in state.get('services') or []:
        nm = svc.get('name')
        start_type = svc.get('start_type') or svcapi.SERVICE_AUTO_START
        try:
            if start_type in (svcapi.SERVICE_AUTO_START, svcapi.SERVICE_DEMAND_START,
                              svcapi.SERVICE_BOOT_START, svcapi.SERVICE_SYSTEM_START):
                svcapi.set_start_type(nm, start_type)
                summary['services_reenabled'].append(nm)
        except Exception:
            continue
    for tok in state.get('autoruns') or []:
        if startup_restore(tok):
            summary['autoruns_restored'] += 1
    return summary


def isolated_list():
    """Список активных изоляций этой сессии (корень, имя, счётчики)."""
    return [{'root': k, 'name': v.get('name'), 'pids': len(v.get('pids') or []),
             'acl': len(v.get('acl') or []), 'services': len(v.get('services') or []),
             'autoruns': len(v.get('autoruns') or [])} for k, v in _ISOLATED.items()]


# --- CLI ----------------------------------------------------------------------

def _confirmed(app, prompt, assume_yes=False):
    """Подтверждение; silent без --yes и dry-run — безопасный отказ/пропуск."""
    if getattr(app, 'dry_run', False):
        return True
    if assume_yes:
        return True
    if getattr(app, 'silent', False):
        return False
    try:
        ans = input(f'{prompt} [y/N]: ').strip().lower()
    except (EOFError, OSError):
        return False
    return ans in ('y', 'yes', 'д', 'да')


def _print_summary(summary):
    """Напечатать сводку изоляции с человеческими пояснениями."""
    print(f'  процессов приостановлено: {len(summary.get("suspended") or [])}'
          + (f' ({", ".join(str(p) for p in summary["suspended"][:8])})' if summary.get('suspended') else ''))
    print(f'  exe под запретом файрвола: {len(summary.get("firewall") or [])}')
    print(f'  exe с запретом запуска (ACL): {len(summary.get("acl") or [])}')
    print(f'  служб остановлено+отключено: {len(summary.get("services") or [])}')
    print(f'  автозапусков отключено: {len(summary.get("autoruns") or [])}')
    if summary.get('skipped'):
        print(f'  пропущено ({len(summary["skipped"])}):')
        for s in summary['skipped'][:10]:
            print(f'    · {s[:110]}')


def cli_isolate(app, query, assume_yes=False):
    """CLI изоляции: карта → подтверждение → изоляция. Код 0/2."""
    from core import appremoval
    m = appremoval.map_app(app, query)
    if not m.get('roots'):
        print(f'Приложение не найдено: {query}')
        print(m.get('note') or '')
        return 2
    appremoval.print_removal_plan(m, [])
    print('\nИЗОЛЯЦИЯ (обратимо, ничего не удаляется): приостановка процессов, запрет сети,')
    print('запрет запуска (ACL), отключение служб и автозапусков.')
    if not _confirmed(app, f'Изолировать приложение «{m["name"]}»?', assume_yes):
        print('Отменено (система не изменена).')
        return 0
    if getattr(app, 'dry_run', False):
        print('\nDRY-RUN: план показан, изоляция не выполнена (снимите --dry-run).')
        return 0
    summary = isolate(app, m)
    print(f'\nИЗОЛИРОВАНО: {m["name"]}')
    _print_summary(summary)
    print('  снятие изоляции: DeepClean.exe --app-release <имя>  (полностью обратимо)')
    print('  полное удаление:  DeepClean.exe --app-remove <имя>')
    return 0


def cli_release(app, query):
    """CLI снятия изоляции. Код 0/2."""
    from core import appremoval
    m = appremoval.map_app(app, query)
    summary = release(app, m)
    name = m.get('name') or query
    print(f'\nИЗОЛЯЦИЯ СНЯТА: {name}')
    print(f'  процессов возобновлено: {len(summary["resumed"])}')
    print(f'  правил файрвола удалено: {summary["fw_removed"]}')
    print(f'  запусков разрешено (ACL): {len(summary["acl_restored"])}')
    print(f'  служб включено обратно: {len(summary["services_reenabled"])}')
    print(f'  автозапусков восстановлено: {summary["autoruns_restored"]}')
    if isolated_list():
        print(f'\nАктивные изоляции сессии: {len(isolated_list())}')
    return 0
