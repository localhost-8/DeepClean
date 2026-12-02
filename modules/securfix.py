import os
import time

from core import svcapi, winapi, winregapi
from core.consts import (DEFENDER_CORE_SERVICES, DEFENDER_EXCLUSION_KEYS, DEFENDER_POLICY_KEYS,
                         SERVICES_KEY)
from core.model import ActionResult, Finding

NT = winapi.NT
BAD_EXCLUSION_MARKS = ('\\temp\\', '\\appdata\\', '\\downloads\\', '\\desktop\\', '\\public\\', '\\users\\public',
                       'c:\\users\\', 'programdata')
BAD_EXCLUSION_EXTS = ('exe', 'scr', 'bat', 'cmd', 'vbs', 'js', 'dll', '*', '.exe', '.scr')
WANT_START = {'WinDefend': 2, 'WdNisSvc': 3, 'SecurityHealthService': 3, 'wuauserv': 3, 'MpsSvc': 2}


def _exclusion_bad(kind, value):
    """Проверить, опасно ли исключение Defender для заданного типа.

    Для расширений плохо — сокрытие исполняемых форматов или маска '*';
    для путей и процессов — попадание в пользовательские каталоги
    (temp, appdata, downloads и т.п.). Возвращает True для подозрительных.
    """
    low = str(value).lower()
    if kind == 'расширение':
        return low.strip('.*') in BAD_EXCLUSION_EXTS or '*' in low
    if kind == 'процесс':
        return any(m in low for m in BAD_EXCLUSION_MARKS)
    return any(m in low for m in BAD_EXCLUSION_MARKS)


def scan_defense_repair(app):
    """Найти повреждения системы защиты и вернуть список Finding (M69).

    Проверяет опасные исключения Defender (расширения/пути/процессы),
    политики отключения защиты, отключённые службы безопасности
    (Start=4) и выключенный UAC. Defender не отключается — модуль
    только восстанавливает защиту: удаляет вредоносные исключения
    и включает службы/UAC.
    """
    m = 'M69'
    out = []
    if not NT:
        return out
    for key, kind in DEFENDER_EXCLUSION_KEYS:
        if not winregapi.key_exists(key):
            continue
        for name, _vt, data in (winregapi.enum_values(key) or []):
            if _exclusion_bad(kind, data):
                out.append(Finding(module=m, kind='reg_value', target=f'{key}\\{name}', name=f'исключение {kind}',
                                   risk='high', action='delete', extra={'reg': {'key': key, 'name': name}},
                                   detail=f'исключение Defender скрывает {kind}: {str(data)[:90]}'))
    for root in DEFENDER_POLICY_KEYS:
        if not winregapi.key_exists(root):
            continue
        for name, _vt, data in (winregapi.enum_values(root) or []):
            low = name.lower()
            if ('disable' in low and str(data) == '1') or ('disable' in low and data == 1):
                out.append(Finding(module=m, kind='reg_value', target=f'{root}\\{name}', name=name, risk='high',
                                   action='delete', extra={'reg': {'key': root, 'name': name}},
                                   detail=f'политика отключения защиты: {name}={data}'))
    for svc, want in WANT_START.items():
        key = f'{SERVICES_KEY}\\{svc}'
        try:
            cur = int(winregapi.query_value(key, 'Start') or 0)
        except Exception:
            continue
        if cur == 4:
            out.append(Finding(module=m, kind='svc', target=svc, name=svc, risk='high', action='svc_enable',
                               extra={'svc': svc, 'start': want},
                               detail=f'служба защиты {svc} отключена — включить (Start={want})'))
    try:
        uac = winregapi.query_value(r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'EnableLUA')
    except Exception:
        uac = None
    if uac == 0:
        out.append(Finding(module=m, kind='reg_value', target=r'HKLM\...\Policies\System\EnableLUA', name='UAC',
                           risk='high', action='uac_on',
                           detail='UAC отключён (типичное действие малвари) — включить EnableLUA=1'))
    return out


def clean_defense_repair(app, findings):
    """Восстановить систему защиты по находкам M69.

    svc_enable включает службу защиты (защищённые службы кроме
    ядра Defender пропускаются), uac_on возвращает EnableLUA=1,
    остальные действия (удаление исключений/политик) выполняются
    движком. В dry_run правки не применяются; возвращает ActionResult.
    """
    r = ActionResult(module='M69', name='Восстановление защиты')
    r.started = time.time()
    for f in findings:
        r.total += 1
        try:
            if app.dry_run:
                r.done += 1
                continue
            if f.action == 'svc_enable':
                svc = f.extra.get('svc', '')
                if svc in app.protected_services and svc not in DEFENDER_CORE_SERVICES:
                    r.skipped += 1
                    continue
                ok = svcapi.set_start_type(svc, f.extra.get('start', 3))
                r.done += 1 if ok else 0
                r.failed += 0 if ok else 1
            elif f.action == 'uac_on':
                try:
                    winregapi.set_value(r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System',
                                        'EnableLUA', 1)
                    r.done += 1
                except Exception as e:
                    r.failed += 1
                    r.errors.append(f'EnableLUA: {e}')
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
