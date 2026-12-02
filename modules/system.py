import ctypes
import os
import subprocess
import time
from ctypes import wintypes as wt

from core import dism, fs, scanutil, svcapi, winapi, winregapi
from core.model import ActionResult, Finding, human_size

NT = winapi.NT


# v3.7.6: ctypes-структуры вынесены на уровень модуля. Раньше классы
# объявлялись ВНУТРИ функций, а _working_set вызывается для КАЖДОГО
# процесса — сотни повторных созданий подклассов Structure на Python 3.14
# вызывали access violation в ctypes._layout.get_layout и обрушали весь
# процесс тестов/сканирования. На уровне модуля класс создаётся ровно один
# раз при импорте — источник краша устранён полностью.
class PE32W(ctypes.Structure):
    """PROCESSENTRY32W: PID/PPID, потоки, флаги и имя exe.

    Заполняется Process32FirstW/Process32NextW по снапшоту
    CreateToolhelp32Snapshot; перед вызовом в dwSize записывается
    sizeof(PE32W), имя процесса читается из szExeFile.
    """
    _fields_ = [('dwSize', wt.DWORD), ('cntUsage', wt.DWORD), ('th32ProcessID', wt.DWORD),
                ('th32DefaultHeapID', ctypes.POINTER(ctypes.c_ulong)), ('th32ModuleID', wt.DWORD),
                ('cntThreads', wt.DWORD), ('th32ParentProcessID', wt.DWORD),
                ('pcPriClassBase', ctypes.c_long), ('dwFlags', wt.DWORD),
                ('szExeFile', ctypes.c_wchar * 260)]


class PMC(ctypes.Structure):
    """PROCESS_MEMORY_COUNTERS: счётчики страниц и рабочего набора.

    Передаётся в GetProcessMemoryInfo; поле WorkingSetSize даёт
    текущий рабочий набор процесса в байтах, cb обязан содержать
    sizeof(PMC).
    """
    _fields_ = [('cb', wt.DWORD), ('PageFaultCount', wt.DWORD), ('PeakWorkingSetSize', ctypes.c_size_t),
                ('WorkingSetSize', ctypes.c_size_t), ('QuotaPeakPagedPoolUsage', ctypes.c_size_t),
                ('QuotaPagedPoolUsage', ctypes.c_size_t), ('QuotaPeakNonPagedPoolUsage', ctypes.c_size_t),
                ('QuotaNonPagedPoolUsage', ctypes.c_size_t), ('PagefileUsage', ctypes.c_size_t),
                ('PeakPagefileUsage', ctypes.c_size_t)]


def scan_winsxs(app):
    """Проанализировать хранилище компонентов WinSxS через DISM (M07).

    Только под админом: возвращает отчётную Finding с размером WinSxS
    и оценкой освобождаемого места через StartComponentCleanup.
    При ошибке DISM — Finding-отчёт о недоступности.
    """
    if not NT or not app.admin:
        return []
    a = dism.analyze_component_store()
    if a['rc'] != 0:
        return [Finding(module='M07', kind='report', target='WinSxS', name='Анализ хранилища компонентов',
                        detail='DISM недоступен или вернул ошибку', risk='low', action='report')]
    return [Finding(module='M07', kind='report', target=r'C:\Windows\WinSxS', name='WinSxS',
                    size=a['reclaimable'], risk='medium', action='report',
                    detail=f"WinSxS {human_size(a['winsxs_size'])}, освобождаемо ~{human_size(a['reclaimable'])} "
                           f"через StartComponentCleanup")]


def clean_winsxs(app, findings):
    """Запустить DISM StartComponentCleanup по находкам M07.

    В dry_run операция имитируется; иначе выполняется очистка
    хранилища компонентов (с ResetBase, если указано в extra),
    освобождённое место берётся из оценки scan. Возвращает ActionResult.
    """
    r = ActionResult(module='M07', name='Очистка хранилища компонентов (DISM)')
    r.started = time.time()
    f = findings[0] if findings else None
    if app.dry_run:
        r.total = r.done = 1
        r.finished = time.time()
        return r
    reset = bool(f and f.extra.get('reset_base'))
    res = dism.start_component_cleanup(reset_base=reset)
    r.total = r.done = 1
    r.freed = f.size if f else 0
    if res['rc'] != 0:
        r.failed = 1
        r.errors.append('DISM rc=%s' % res['rc'])
    app.progress.info('DISM StartComponentCleanup: rc=%s' % res['rc'])
    r.finished = time.time()
    return r


def scan_event_logs(app):
    """Найти журналы событий для очистки (M12, только под админом).

    Список берётся через 'wevtutil el'; для каждого журнала (до 600)
    формируется Finding с командой 'wevtutil cl'. Журнал Security
    исключается без режима allow_highrisk.
    """
    if not NT or not app.admin:
        return []
    try:
        r = subprocess.run(['wevtutil', 'el'], capture_output=True, timeout=120, creationflags=0x08000000)
        logs = (r.stdout or b'').decode('utf-8', errors='replace').split()
    except (subprocess.TimeoutExpired, OSError):
        return []
    out = []
    for log in logs[:600]:
        if log.lower() == 'security' and not app.allow_highrisk:
            continue
        out.append(Finding(module='M12', kind='log', target=log, name=log, risk='medium', action='exec',
                           extra={'cmd': ['wevtutil', 'cl', log], 'timeout': 60}, detail='очистка журнала'))
    return out


def scan_telemetry(app):
    """Найти данные телеметрии и службы слежки (M13).

    Сканирует каталоги CEIP и ETL-логи диагностики; под админом
    дополнительно помечает службы DiagTrack и dmwappushservice
    для остановки до перезагрузки. Системные службы не удаляются.
    """
    env = app.expander.build()['env']
    out = []
    roots = []
    if env.get('PROGRAMDATA'):
        roots.append(os.path.join(env['PROGRAMDATA'], 'Microsoft', 'Windows',
                                  'Customer Experience Improvement Program'))
        roots.append(os.path.join(env['PROGRAMDATA'], 'Microsoft', 'Diagnosis', 'ETLLogs'))
    out.extend(scanutil.scan_root_list(app, 'M13', roots, risk='low', note='данные телеметрии'))
    if NT and app.admin:
        for svc in ('DiagTrack', 'dmwappushservice'):
            st = svcapi.service_state(svc)
            if st not in (None, 1):
                out.append(Finding(module='M13', kind='service', target=svc, name=svc,
                                   risk='medium', action='service_stop',
                                   detail='служба слежки/диагностики (остановка до перезагрузки)'))
    return out


def clean_telemetry(app, findings):
    """Очистить телеметрию по находкам M13.

    Сначала останавливает службы слежки, затем удаляет файлы
    через движок; после очистки DiagTrack запускается обратно
    (только в реальном режиме под админом), чтобы не оставить
    систему без службы. Возвращает ActionResult.
    """
    r = ActionResult(module='M13', name='Телеметрия')
    r.started = time.time()
    for f in findings:
        if f.action == 'service_stop':
            st = app.engine.execute(f)
            r.total += 1
            if st.get('status') in ('done', 'dry'):
                r.done += 1
            else:
                r.failed += 1
    for f in findings:
        if f.action != 'service_stop':
            r.total += 1
            try:
                st = app.engine.execute(f)
                r.done += 1
                r.freed += st.get('freed', 0)
            except Exception as e:
                r.failed += 1
                r.errors.append(f'{f.target}: {e}')
    for f in findings:
        if f.action == 'service_stop':
            if NT and app.admin and not app.dry_run:
                svcapi.start_service('DiagTrack')
            break
    r.finished = time.time()
    return r


def scan_certificate_cache(app):
    """Найти кэш CryptnetUrlCache во всех профилях (M23).

    Проверяются профили пользователей и служебные профили
    systemprofile/LocalService/NetworkService. Возвращает находки
    scan_root_list с риском low — кэш безопасно пересоздаётся.
    """
    env = app.expander.build()['env']
    roots = []
    subs = ('AppData', 'LocalLow', 'Microsoft', 'CryptnetUrlCache')
    for prof in app.expander.profile_paths():
        p = os.path.join(prof, *subs)
        if os.path.isdir(fs.long_path(p)):
            roots.append(p)
    if env.get('WINDIR'):
        for sp in ('systemprofile', 'ServiceProfiles\\LocalService', 'ServiceProfiles\\NetworkService'):
            for sub in ('AppData\\Local\\Microsoft\\CryptnetUrlCache', 'AppData\\LocalLow\\Microsoft\\CryptnetUrlCache'):
                p = os.path.join(env['WINDIR'], 'System32', 'config', sp, sub)
                if os.path.isdir(fs.long_path(p)):
                    roots.append(p)
    return scanutil.scan_root_list(app, 'M23', roots, risk='low', note='кэш сертификатов CryptnetUrlCache')


def scan_font_cache(app):
    """Найти кэш шрифтов Windows (M24).

    Сканирует ServiceProfiles\\...\\FontCache; под админом добавляет
    Finding service_stop для остановки службы FontCache перед
    очисткой (после чего clean_font_cache запустит её обратно).
    """
    env = app.expander.build()['env']
    roots = []
    if env.get('WINDIR'):
        roots.append(os.path.join(env['WINDIR'], 'ServiceProfiles', 'LocalService', 'AppData', 'Local', 'FontCache'))
    out = scanutil.scan_root_list(app, 'M24', roots, risk='medium', note='кэш шрифтов')
    if NT and app.admin:
        out.append(Finding(module='M24', kind='service', target='FontCache', name='FontCache', risk='medium',
                           action='service_stop', detail='остановка службы кэша шрифтов для очистки'))
    return out


def clean_font_cache(app, findings):
    """Очистить кэш шрифтов по находкам M24.

    Сначала останавливает службу FontCache (через движок), затем
    удаляет файлы кэша; в реальном режиме под админом служба
    запускается обратно. Возвращает ActionResult.
    """
    r = ActionResult(module='M24', name='Кэш шрифтов')
    r.started = time.time()
    for f in findings:
        if f.action == 'service_stop':
            app.engine.execute(f)
            r.total += 1
    for f in findings:
        if f.action != 'service_stop':
            r.total += 1
            try:
                st = app.engine.execute(f)
                r.done += 1
                r.freed += st.get('freed', 0)
            except Exception as e:
                r.failed += 1
                r.errors.append(f'{f.target}: {e}')
    if NT and app.admin and not app.dry_run:
        svcapi.start_service('FontCache')
    r.finished = time.time()
    return r


def parse_route_table(text):
    """Разобрать вывод 'route print' в список IPv4-маршрутов.

    Оставляет строки из 5+ полей, начинающиеся с IPv4-адреса;
    возвращает списки [dest, mask, gate, iface, metric].
    """
    out = []
    for line in str(text).splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[0].count('.') == 3:
            out.append(parts[:5])
    return out


def scan_network_flush(app):
    """Сформировать находки сброса сетевых кэшей (M25).

    Всегда добавляет flushdns; под админом — очистку ARP-таблицы
    и кэша NetBIOS. Постоянные маршруты из 'route print' (кроме
    стандартных/loopback/multicast) попадают в отчёт — удаление
    только в экспертном режиме.
    """
    out = [Finding(module='M25', kind='net', target='DNS', name='Сброс кэша DNS',
                   action='exec', extra={'cmd': ['ipconfig', '/flushdns'], 'timeout': 60})]
    if NT and app.admin:
        out.append(Finding(module='M25', kind='net', target='ARP', name='Очистка ARP-таблицы',
                           action='exec', extra={'cmd': ['arp', '-d', '*'], 'timeout': 60}))
        out.append(Finding(module='M25', kind='net', target='NetBIOS', name='Сброс кэша NetBIOS',
                           action='exec', extra={'cmd': ['nbtstat', '-R'], 'timeout': 60}))
    try:
        r = subprocess.run(['route', 'print', '-4'], capture_output=True, timeout=60,
                           creationflags=0x08000000 if NT else 0)
        text = (r.stdout or b'').decode('cp866' if NT else 'utf-8', errors='replace')
        for dest, mask, gate, iface, metric in parse_route_table(text):
            if dest not in ('0.0.0.0', '127.0.0.0', '224.0.0.0', '255.255.255.255') and not dest.startswith('127.'):
                out.append(Finding(module='M25', kind='net', target=dest, name=f'Маршрут {dest}',
                                   risk='medium', action='report',
                                   detail=f'постоянный маршрут? шлюз {gate} (удаление — в экспертном режиме)'))
    except (subprocess.TimeoutExpired, OSError):
        pass
    return out


def scan_memory_zombies(app):
    """Найти процессы-сироты и тяжёлые процессы (M44, только report).

    Сироты — процессы, чей родитель завершён и имя не встречается
    среди живых (mode='suspend'); тяжёлые — рабочий набор от 100 МиБ
    (mode='trim'). Защищённые процессы пропускаются; сами действия
    выполняет clean_memory_zombies по подтверждению.
    """
    if not NT:
        return []
    out = []
    procs = _process_snapshot()
    pids = {p['pid'] for p in procs}
    names = {p['name'].lower() for p in procs}
    for p in procs:
        if p['name'].lower() in app.protected_processes:
            continue
        if p['ppid'] and p['ppid'] not in pids and p['ppid'] != 0 and p['name'].lower() not in names:
            out.append(Finding(module='M44', kind='process', target=str(p['pid']), name=p['name'],
                               risk='medium', action='report',
                               extra={'pid': p['pid'], 'mode': 'suspend'},
                               detail=f'процесс-сирота (родитель {p["ppid"]} завершён)'))
    big = sorted(procs, key=lambda p: -p.get('ws', 0))[:12]
    for p in big:
        if p['name'].lower() in app.protected_processes or p.get('ws', 0) < 100 * 2**20:
            continue
        out.append(Finding(module='M44', kind='process', target=str(p['pid']), name=p['name'],
                           risk='low', action='report', extra={'pid': p['pid'], 'mode': 'trim'},
                           detail=f'рабочий набор {human_size(p.get("ws", 0))} — освобождение памяти'))
    return out


def _process_snapshot():
    """Собрать снимок процессов через Toolhelp32Snapshot.

    Для каждого процесса возвращает pid, ppid, имя exe и размер
    рабочего набора; при любой ошибке — пустой список. Хэндл снапшота
    освобождается в finally.
    """
    try:
        k = winapi.kernel32
        TH32CS_SNAPPROCESS = 0x2
        snap = k.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snap in (0, -1, None):
            return []
        out = []
        try:
            e = PE32W()
            e.dwSize = ctypes.sizeof(PE32W)
            ok = k.Process32FirstW(snap, ctypes.byref(e))
            while ok:
                out.append({'pid': e.th32ProcessID, 'ppid': e.th32ParentProcessID,
                            'name': e.szExeFile or '', 'ws': _working_set(e.th32ProcessID)})
                e = PE32W()
                e.dwSize = ctypes.sizeof(PE32W)
                ok = k.Process32NextW(snap, ctypes.byref(e))
        finally:
            k.CloseHandle(snap)
        return out
    except Exception:
        return []


def _working_set(pid):
    """Узнать текущий рабочий набор процесса через GetProcessMemoryInfo.

    Открывает процесс с правом QUERY_LIMITED_INFORMATION (0x1000);
    при отказе доступа или ошибке возвращает 0. Хэндл закрывается
    в finally.
    """
    try:
        k = winapi.kernel32
        h = k.OpenProcess(0x1000, False, pid)
        if not h:
            return 0
        try:
            pmc = PMC()
            pmc.cb = ctypes.sizeof(PMC)
            if winapi.psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
                return pmc.WorkingSetSize
            return 0
        finally:
            k.CloseHandle(h)
    except Exception:
        return 0


def clean_memory_zombies(app, findings):
    """Обработать находки M44: trim рабочих наборов и suspend сирот.

    trim вызывает _empty_working_set (выгрузка страниц), освобождённые
    байты суммируются в freed; suspend процессов-сирот выполняется
    только при allow_highrisk, иначе пропуск. В dry_run — имитация.
    """
    r = ActionResult(module='M44', name='Память и процессы-зомби')
    r.started = time.time()
    trimmed = 0
    for f in findings:
        if f.extra.get('mode') == 'trim':
            if app.dry_run:
                r.total += 1
                r.done += 1
                continue
            freed = _empty_working_set(f.extra.get('pid'))
            trimmed += freed
            r.total += 1
            r.done += 1
        else:
            r.total += 1
            if app.allow_highrisk and f.extra.get('mode') == 'suspend':
                st = app.engine.execute(f)
                r.done += 1
            else:
                r.skipped += 1
    r.freed = trimmed
    r.finished = time.time()
    return r


def _empty_working_set(pid):
    """Выгрузить рабочий набор процесса через EmptyWorkingSet.

    Открывает процесс с правами 0x0802 и возвращает, сколько байт
    освободилось (before - after); при ошибке — 0. Хэндл закрывается
    в finally.
    """
    try:
        k = winapi.kernel32
        h = k.OpenProcess(0x0802, False, int(pid))
        if not h:
            return 0
        try:
            before = _working_set(int(pid))
            winapi.psapi.EmptyWorkingSet(h)
            after = _working_set(int(pid))
            return max(0, before - after)
        finally:
            k.CloseHandle(h)
    except Exception:
        return 0


def scan_diagnostics(app):
    """Собрать диагностику системы и вернуть Finding (M45, только report).

    Показывает заполненность дисков (с предупреждением при <15%),
    аварийные перезагрузки (EventID 41/6008), состояние драйверов
    через driverquery и отложенные удаления PFRO (под админом).
    Ничего не изменяет.
    """
    out = []
    disks = fs.disk_map()
    for drive, usage in disks.items():
        free_pct = usage.free / usage.total * 100 if usage.total else 100
        out.append(Finding(module='M45', kind='report', target=drive, name=f'Диск {drive}',
                           risk='low' if free_pct > 15 else 'medium', action='report',
                           detail=f'свободно {free_pct:.1f}% ({human_size(usage.free)} из {human_size(usage.total)})'
                                  + (' — рекомендация: освободить место' if free_pct < 15 else '')))
    if NT:
        try:
            r = subprocess.run(['wevtutil', 'q', 'System', '/c:10', '/rd:true', '/f:text',
                                '/q:*[System[(EventID=41 or EventID=6008)]]'],
                               capture_output=True, timeout=60, creationflags=0x08000000)
            txt = (r.stdout or b'').decode('utf-8', errors='replace')
            n = txt.count('Event[')
            if n:
                out.append(Finding(module='M45', kind='report', target='System EventLog', name='Аварийные перезагрузки',
                                   risk='medium' if n > 3 else 'low', action='report',
                                   detail=f'{n} событий 41/6008 (некорректное завершение) — вероятные фризы/BSOD'))
        except (subprocess.TimeoutExpired, OSError):
            pass
        try:
            r = subprocess.run(['driverquery', '/fo', 'csv', '/v'], capture_output=True, timeout=120,
                               creationflags=0x08000000)
            lines = (r.stdout or b'').decode('cp866', errors='replace').splitlines()
            bad = [l for l in lines[1:] if l.count(',') > 5 and ('stopped' in l.lower() or 'стоп' in l.lower())
                   and 'manual' not in l.lower()]
            out.append(Finding(module='M45', kind='report', target='drivers', name='Состояние драйверов',
                               risk='low', action='report',
                               detail=f'всего служб/драйверов: {max(0, len(lines) - 1)}; остановлено: {len(bad)} '
                                      '(запрос детального отчёта: driverquery /v)'))
        except (subprocess.TimeoutExpired, OSError):
            pass
    if NT and app.admin:
        pfro = winregapi.pfro_list()
        if pfro:
            out.append(Finding(module='M45', kind='report', target='PendingFileRenameOperations',
                               name='Отложенные операции', risk='low', action='report',
                               detail=f'{len([x for x in pfro if x])} отложенных удалений при перезагрузке'))
    out.append(Finding(module='M45', kind='report', target='startup', name='Автозагрузка',
                       risk='low', action='report',
                       detail='большое число автозапуска замедляет старт — см. модуль M30'))
    return out
