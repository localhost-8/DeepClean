import json
import os
import subprocess
import time

from core import fs, winapi, winregapi
from core.consts import CVE_AUDIT_CHECKS, SERVICES_KEY
from core.model import ActionResult, Finding

NT = winapi.NT


def _query_reg(check):
    """Прочитать значение реестра из проверки check.

    Возвращает текущее значение или None при отсутствии ключа/значения
    и любых ошибках доступа.
    """
    try:
        return winregapi.query_value(check['key'], check['name'])
    except Exception:
        return None


def _query_svc(check):
    """Прочитать тип запуска службы (Start) из SERVICES_KEY.

    Возвращает числовое значение Start или None, если служба не
    найдена или доступ к реестру не удался.
    """
    try:
        return winregapi.query_value(f"{SERVICES_KEY}\\{check['svc']}", 'Start')
    except Exception:
        return None


def _check_state(check):
    """Сравнить текущее состояние с желаемым по правилу проверки.

    Поддерживает сравнения eq/ge/ne (числовые с откатом на равенство
    при нечисловых значениях). Возвращает пару (текущее_значение,
    ok); при недоступном значении ok=missing_ok, cur=None.
    """
    cur = _query_reg(check) if check['type'] == 'reg' else _query_svc(check)
    if cur is None:
        return None, check.get('missing_ok', False)
    want = check['want']
    cmp = check.get('cmp', 'eq')
    if cmp == 'ge':
        try:
            ok = float(cur) >= float(want)
        except (TypeError, ValueError):
            ok = cur == want
    elif cmp == 'ne':
        try:
            ok = float(cur) != float(want)
        except (TypeError, ValueError):
            ok = cur != want
    else:
        ok = cur == want
    return cur, ok


def scan_cve_audit(app):
    """Проверить конфигурацию по базе CVE_AUDIT_CHECKS — list[Finding] (M76).

    Аудит настроек реестра и служб на известные уязвимые значения
    (RDP-специфичные проверки применяются только при включённом
    RDP). Все находки — report с рецептом fix в extra; при полном
    порядке формируется итоговая cve_ok. Только чтение; вне Windows —
    пустой список.
    """
    m = 'M76'
    out = []
    if not NT:
        return out
    rdp_on = None
    for check in CVE_AUDIT_CHECKS:
        if check.get('rdp_only'):
            if rdp_on is None:
                try:
                    rdp_on = winregapi.query_value(
                        r'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server', 'fDenyTSConnections') == 0
                except Exception:
                    rdp_on = False
            if not rdp_on:
                continue
        cur, ok = _check_state(check)
        if ok:
            continue
        cur_txt = 'не задано' if cur is None else repr(cur)
        extra = {'check': check['id'], 'fix': check.get('fix')}
        out.append(Finding(module=m, kind='cve_gap', target=check['id'], name=check['title'],
                           risk=check.get('sev', 'medium'), action='report', extra=extra,
                           detail=f'{check["refs"]} · текущее: {cur_txt}'))
    if not out:
        out.append(Finding(module=m, kind='cve_ok', target='audit', name='Аудит CVE/CWE',
                           risk='low', action='report',
                           detail=f'проверено {len(CVE_AUDIT_CHECKS)} конфигураций — критичных дыр не найдено'))
    return out


def _backup_path(app):
    """zero-trace: бэкап исправлений хранится в RAM (app.session_backups),
    файл на диске не создаётся."""
    return None


def _apply_fix(app, fix, backup):
    """Применить одно исправление (reg/svc/exec) к системе.

    Перед изменением реестра или службы сохраняет прежнее значение
    в backup для отката. exec запускает внешнюю команду с таймаутом
    1800 с. Возвращает (успех, сообщение); без рецепта — подсказка
    использовать M69.
    """
    if not fix:
        return False, 'нет автокоррекции (используйте M69)'
    kind = fix[0]
    try:
        if kind == 'reg':
            _key, _name, value = fix[1], fix[2], fix[3]
            old = winregapi.query_value(_key, _name)
            backup.append({'type': 'reg', 'key': _key, 'name': _name, 'old': old})
            winregapi.set_value(_key, _name, value)
            return True, 'реестр обновлён'
        if kind == 'svc':
            _svc, start = fix[1], fix[2]
            key = f'{SERVICES_KEY}\\{_svc}'
            old = winregapi.query_value(key, 'Start')
            backup.append({'type': 'svc', 'key': key, 'name': 'Start', 'old': old})
            winregapi.set_value(key, 'Start', start)
            return True, 'тип запуска службы изменён'
        if kind == 'exec':
            r = subprocess.run(list(fix[1]), capture_output=True, timeout=1800,
                               creationflags=0x08000000 if NT else 0)
            return r.returncode == 0, 'команда выполнена' if r.returncode == 0 else 'команда вернула ошибку'
    except Exception as e:
        return False, f'{type(e).__name__}: {e}'
    return False, 'неизвестный тип исправления'


def clean_cve_audit(app, findings):
    """Применить автоисправления CVE-аудита и вернуть ActionResult (M76).

    Работает только с правами администратора и только по находкам
    cve_gap; dry_run — счёт без изменений. Бэкап изменений хранится
    в памяти сессии (zero-trace) через app.remember_backup.
    """
    r = ActionResult(module='M76', name='Аудит CVE/CWE: умное закрытие')
    r.started = time.time()
    backup = []
    backup_file = ''
    for f in findings:
        if f.kind != 'cve_gap' or not app.admin:
            r.total += 1
            r.skipped += 1
            continue
        r.total += 1
        if app.dry_run:
            r.done += 1
            continue
        ok, note = _apply_fix(app, f.extra.get('fix'), backup)
        if ok:
            r.done += 1
        else:
            r.failed += 1
            r.errors.append(f'{f.target}: {note}')
    if backup and not app.dry_run:
        # zero-trace: бэкап исправлений — только в памяти сессии
        app.remember_backup('cve_fix', json.dumps(backup, ensure_ascii=False))
        app.progress.info(f'CVE-аудит: бэкап исправлений в памяти сессии ({len(backup)} записей)')
    r.finished = time.time()
    r.freed = 0
    return r
