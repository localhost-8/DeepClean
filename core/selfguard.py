"""Самозащита DeepClean: программа никогда не трогает себя (v3.7).

v3.8.11: анти-виртуализация расширена (Hyper-V-гость, имя процессора,
MAC-префиксы гипервизоров) + обнаружение удалённого сеанса RDP/SSH
(detect_remote_session — вектор обхода защиты).

v3.8.12: ГЕРМЕТИЧНОСТЬ детектора ВМ — detect_vm получает подменяемые
key_exists/file_probe (ключ Hyper-V, службы vmic*, гостевые драйверы,
пути ПО виртуализации): проверка «чистая машина» больше не зависит
от реальной машины (провал теста на Hyper-V-госте устранён); реальное
поведение детектора не изменилось.

Инцидент v3.6: модуль M82 «Нулевой след» искал файлы с именем DeepClean
рекурсивно по Рабочему столу и удалил исходники самой программы
(DeepClean.py, native/*.cpp, tests/*). Требование пользователя: «себя он
не трогает, а все остальные убирает».

Этот модуль — единая точка правды о том, что является «собой»:

- program_exe()  — путь запущенного файла (DeepClean.py или собранный exe);
- program_dir()  — каталог установки (где лежит DeepClean.py / exe
  плюс core/, modules/, build.py, native/, tests/ — весь проект);
- is_self_path() — попадает ли путь внутрь собственной папки программы
  (именно такие пути ЗАПРЕЩЕНО удалять/менять любым модулем);
- is_self_entry()— принадлежит ли DeepClean задача/служба/автозагрузка.

Щит встроен в движок очистки (core.actions.Engine.execute): любые
delete/quarantine/pending/hardlink/compress по собственным путям и
task/service-действия по собственным именам отклоняются со статусом
'self-protected' — независимо от того, какой модуль это инициировал.
Программа при этом по-прежнему полностью чистит чужие следы (M82) и
систему — защищается только сама себя.
"""

import ctypes
import os
import sys

APP_MARK = 'deepclean'

NT = os.name == 'nt'


# v3.7.6: структура вынесена на уровень модуля (анти-access-violation на
# Python 3.14 — см. core/procman.py).
class _MEMSTATUSEX(ctypes.Structure):
    """MEMORYSTATUSEX для GlobalMemoryStatusEx (объём физической RAM)."""
    _fields_ = [('dwLength', ctypes.c_ulong), ('dwMemoryLoad', ctypes.c_ulong),
                ('dwTotalPhys', ctypes.c_ulonglong), ('dwAvailPhys', ctypes.c_ulonglong),
                ('dwTotalPageFile', ctypes.c_ulonglong), ('dwAvailPageFile', ctypes.c_ulonglong),
                ('dwTotalVirtual', ctypes.c_ulonglong), ('dwAvailVirtual', ctypes.c_ulonglong),
                ('dwAvailExtendedVirtual', ctypes.c_ulonglong)]


def program_exe():
    """Вернуть путь запущенного файла DeepClean (скрипт .py или exe).

    Для скомпилированных сборок (Nuitka: sys.frozen) — sys.argv[0]/exec;
    для исходников — каталог core/ лежит рядом со скриптом, поэтому
    берётся sys.argv[0] с fallback на __file__. Ошибки пути дают ''.
    """
    try:
        if getattr(sys, 'frozen', False):
            return os.path.abspath(sys.executable)
        cand = sys.argv[0] if sys.argv and sys.argv[0] else __file__
        return os.path.abspath(cand)
    except Exception:
        return ''


def program_dir():
    """Вернуть корневой каталог программы DeepClean.

    Логика: exe/скрипт → его каталог; если рядом нет core/, а сам файл
    лежит в core/ (запуск модуля напрямую) — родитель каталога. Для
    Nuitka-сборки — каталог exe. Возвращает '' при неразборчивом пути.
    """
    exe = program_exe()
    if exe:
        d = os.path.dirname(exe)
        if os.path.isdir(os.path.join(d, 'core')):
            return d
    try:
        here = os.path.dirname(os.path.abspath(__file__))  # .../core
        parent = os.path.dirname(here)
        if os.path.isdir(os.path.join(parent, 'core')):
            return parent
    except Exception:
        pass
    return os.path.dirname(exe) if exe else ''


def _norm(path):
    """Нормализовать путь для сравнения: normcase + abspath, без сбоев.

    Возвращает нормализованную строку либо '' при ошибке — сравнение с ''
    никогда не даст ложного срабатывания защиты.
    """
    try:
        return os.path.normcase(os.path.abspath(str(path)))
    except Exception:
        return ''


def self_roots():
    """Список защищаемых корней: сам exe и каталог программы.

    Возвращает нормализованный список без дубликатов; пустые элементы
    отбрасываются. Это минимальный набор «себя» для щита движка.
    """
    out = []
    exe = _norm(program_exe())
    if exe:
        out.append(exe)
    d = _norm(program_dir())
    if d and d not in out:
        out.append(d)
    return out


def is_self_path(path):
    """True, если path — сама программа или лежит внутри её каталога.

    Сравнение по normcase/abspath; префикс каталога защищает и все
    подпапки (core/, modules/, native/, tests/, build_stage/). Registry
    и задачи сюда не входят — для них is_self_entry. ВАЖНО: путь обязан
    быть АБСОЛЮТНЫМ для текущей ОС — относительные аргументы команд
    (например, 'python3 -c print(1)') не считаются собственными путями,
    иначе abspath приклеивал бы их к cwd и ложно срабатывал щит
    (инцидент тестов v3.7). Windows-пути на не-Windows тестах тоже
    игнорируются.
    """
    if not path:
        return False
    try:
        p_str = str(path)
        if not os.path.isabs(p_str):
            return False
        p = _norm(p_str)
    except Exception:
        return False
    if not p:
        return False
    for root in self_roots():
        if p == root or p.startswith(root + os.sep):
            return True
    return False


def is_self_entry(name):
    """True, если задача/служба/автозапуск с именем name принадлежит DeepClean.

    Сравнение по маркеру APP_MARK в имени (регистронезависимо): задача
    планировщика, имя службы или значение Run-ключа с 'deepclean'
    относятся к самой программе и не удаляются автоматически.
    """
    return APP_MARK in str(name or '').lower()


def describe():
    """Человекочитаемое описание зоны самозащиты для отчётов.

    Возвращает строку вида «каталог программы + 1 файл»; используется в
    сообщениях щита, чтобы пользователь видел, что именно защищено.
    """
    roots = self_roots()
    if not roots:
        return 'собственные пути не определены'
    return 'собственная папка программы: ' + '; '.join(roots)


# ─── ЩИТ ДВИЖКА ────────────────────────────────────────────────────────────
# Действия, ломающие файлы программы, если цель попадает в собственную папку.
FS_ACTIONS = ('delete', 'quarantine', 'pending', 'compress', 'hardlink', 'uninstall')
# Действия, выполняющие внешние команды: проверяется каждый аргумент.
CMD_ACTIONS = ('exec', 'flush', 'uninstall')


def _strip_quotes(arg):
    """Убрать кавычки и пробелы по краям аргумента команды.

    Windows-команды часто передают пути в кавычках; для сравнения с
    собственными путями их нужно снять. Возвращает очищенную строку.
    """
    return str(arg or '').strip().strip('"').strip("'")


def _text_references_self(text):
    """True, если в тексте встречается собственный путь программы.

    Проверяет вхождение каждого защищаемого корня в произвольной позиции
    строки (данные реестра, XML задачи, аргументы команд). Сравнение
    регистронезависимое (пути уже нормализованы через normcase).
    """
    low = str(text or '').lower()
    for root in self_roots():
        r = root.lower()
        if r and r in low:
            return True
    return False


def _task_references_self(task_name):
    """True, если задача планировщика запускает саму программу.

    Читает XML задачи (schtasks /query /tn … /xml) и ищет в нём путь к
    exe/каталогу программы. Ошибки чтения дают False — задача считается
    посторонним артефактом старой сборки и может быть удалена.
    """
    import subprocess
    try:
        r = subprocess.run(['schtasks', '/query', '/tn', str(task_name), '/xml'],
                           capture_output=True, timeout=15,
                           creationflags=0x08000000)
        xml = r.stdout.decode('utf-8', errors='replace')
        return _text_references_self(xml)
    except Exception:
        return False


def _service_references_self(service_name):
    """True, если служба указывает на файлы самой программы.

    Читает ImagePath из HKLM\\SYSTEM\\CurrentControlSet\\Services\\<имя>;
    ошибки доступа дают False (служба считается чужим артефактом).
    """
    try:
        from core import winregapi
        path = winregapi.query_value(
            r'HKLM\SYSTEM\CurrentControlSet\Services' + '\\' + str(service_name), 'ImagePath')
        return _text_references_self(path)
    except Exception:
        return False


def _reg_value_references_self(f):
    """True, если значение реестра (автозагрузка) указывает на саму программу.

    Читает текущие данные значения прямо перед удалением: живая автозагрузка
    текущей сборки защищена, мёртвая ссылка старой — нет.
    """
    try:
        from core import winregapi
        obj = (getattr(f, 'extra', None) or {}).get('reg') or {}
        key = obj.get('key') or f.target
        name = obj.get('name', '')
        data = winregapi.query_value(key, name, obj.get('wow64', 0))
        return _text_references_self(data)
    except Exception:
        return False


def guard_finding(f):
    """Решить, затрагивает ли находка саму программу (щит движка).

    Возвращает строку-причину отказа, если действие нельзя выполнять, или
    None, если находка безопасна. Правила:

    - delete/quarantine/pending/compress/hardlink/uninstall по пути внутри
      собственной папки программы — отказ;
    - exec/flush/uninstall, чья команда упоминает собственные пути, — отказ;
    - задача планировщика с именем DeepClean, запускающая текущую сборку, —
      отказ (артефакт старой сборки удаляется свободно);
    - служба с именем DeepClean, чей ImagePath внутри программы, — отказ;
    - значение автозагрузки, указывающее на текущую сборку, — отказ.

    Метод вызывается Engine.execute до любых изменений системы, поэтому
    щит действует для всех модулей без исключений.
    """
    action = str(getattr(f, 'action', '') or '')
    target = str(getattr(f, 'target', '') or '')
    try:
        if action in FS_ACTIONS:
            if is_self_path(target):
                return 'путь принадлежит самой программе — самозащита'
        if action in CMD_ACTIONS:
            cmd = (getattr(f, 'extra', None) or {}).get('cmd') or []
            for arg in cmd:
                if is_self_path(_strip_quotes(arg)):
                    return 'команда затрагивает файлы самой программы — самозащита'
        if action == 'task' and is_self_entry(target):
            if _task_references_self(target):
                return 'задача запускает саму программу — самозащита'
        if action in ('service_stop', 'service_disable', 'service_delete') and is_self_entry(target):
            if _service_references_self(target):
                return 'служба указывает на саму программу — самозащита'
        if action == 'reg_value':
            if _reg_value_references_self(f):
                return 'автозагрузка указывает на саму программу — самозащита'
    except Exception:
        # Щит никогда не должен ломать прогон: при внутренней ошибке
        # считаем находку безопасной (остальные защиты движка продолжают
        # работать — protected/excludes/риски).
        return None
    return None


# ─── Защита среды выполнения (v3.7.3): вскрытие/виртуализация/песочница ───
#
# Дополняет «щит от самоудаления» анализом ОКРУЖЕНИЯ, в котором запущена
# программа: отладчики и трассировщики (вскрытие/реверс), гостевые ВМ и
# песочницы. Вызывается из main() одним вызовом guard_runtime(); в чистом
# окружении молчит полностью (никаких пугающих сообщений).

# Сигнатуры прошивок/гостей виртуальных платформ.
_VM_FIRMWARE_MARKS = ('vmware', 'virtualbox', 'vbox', 'xen', 'kvm', 'qemu',
                      'parallels', 'virtual machine', 'bhyve', 'hyper-v')
# Службы гостевых дополнений (их наличие = мы ВНУТРИ гостя).
# v3.8.11: + интеграционные службы Hyper-V-гостя (vmic*) и VGAuthService.
_VM_GUEST_SERVICES = ('VBoxGuest', 'VBoxService', 'vmtools', 'prl_tg', 'prl_fs',
                      'xenevt', 'vmickvpexchange', 'vmicheartbeat', 'vmicvss',
                      'vmicshutdown', 'vmicguestinterface', 'VGAuthService')
# Драйверы гостевых дополнений в system32/drivers.
_VM_GUEST_DRIVERS = (r'C:\Windows\System32\drivers\VBoxMouse.sys',
                     r'C:\Windows\System32\drivers\VBoxGuest.sys',
                     r'C:\Windows\System32\drivers\vmhgfs.sys',
                     r'C:\Windows\System32\drivers\prl_tg.sys')
# v3.8.11: MAC-префиксы (OUI) виртуальных платформ — первый «макатор» NIC.
_VM_MAC_PREFIXES = ('08:00:27',   # VirtualBox
                    '00:05:69', '00:0c:29', '00:50:56',  # VMware
                    '00:1c:14',   # Parallels
                    '52:54:00',   # QEMU/KVM
                    '00:15:5d',   # Hyper-V
                    '00:16:3e')   # Xen
# v3.8.11: маркеры имени процессора гостевых платформ (реестр CPU).
_VM_CPU_MARKS = ('virtual', 'vbox', 'vmware', 'qemu', 'kvm', 'hypervisor',
                 'emulated', 'virtualization')
# Типовые имена пользователей автоматических песочниц.
_SANDBOX_USERS = ('sandbox', 'sandboxuser', 'malware', 'malwarez', 'currentuser',
                  'john-fee', 'johnfee', 'virus', 'analysis', 'cuckoo')


def is_debugged():
    """Вернуть (True|False, список сигналов) — запущен ли процесс под вскрытием.

    Проверяются: Python-трассировщики (sys.settrace/setprofile — pdb, pydevd,
    debugpy, coverage), подключённые отладочные модули, а на Windows ещё и
    нативные признаки: IsDebuggerPresent, CheckRemoteDebuggerPresent и
    отладочный порт/объект через NtQueryInformationProcess. Ошибки любых
    проверок молча дают «чисто» — защита не должна ломать запуск.
    """
    signals = []
    try:
        if sys.gettrace() is not None:
            signals.append('python-трассировка (settrace)')
        if sys.getprofile() is not None:
            signals.append('профайлер (setprofile)')
    except Exception:
        pass
    for mod in ('pydevd', 'debugpy', 'pdb'):
        if mod in sys.modules:
            signals.append(f'отладочный модуль {mod}')
    if NT:
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            if k32.IsDebuggerPresent():
                signals.append('IsDebuggerPresent')
            present = ctypes.c_int(0)
            proc = ctypes.c_void_p(k32.GetCurrentProcess())
            if k32.CheckRemoteDebuggerPresent(proc, ctypes.byref(present)) and present.value:
                signals.append('CheckRemoteDebuggerPresent')
            try:
                ntdll = ctypes.windll.ntdll
                for name, info in (('отладочный порт', 7), ('отладочный объект', 30)):
                    val = ctypes.c_size_t(0)
                    if ntdll.NtQueryInformationProcess(ctypes.c_void_p(-1), info,
                                                       ctypes.byref(val),
                                                       ctypes.sizeof(val), None) == 0 and val.value:
                        signals.append(f'NtQueryInformationProcess: {name}')
            except Exception:
                pass
        except Exception:
            pass
    return bool(signals), signals


def detect_vm(reg_read=None, env=None, mac_node=None, key_exists=None,
              file_probe=None):
    """Вернуть словарь признаков виртуализации: {'is_guest', 'signals', 'host_software'}.

    is_guest — программа запущена ВНУТРИ виртуальной машины (прошивка
    BIOS/службы гостевых дополнений); host_software — найденное ПО
    виртуализации на самой машине (для подсказки режима --vm). На POSIX
    реестр недоступен — проверяются только пути и переменные окружения.

    v3.8.11: расширено — Hyper-V-гость (ключ «Virtual Machine»,
    интеграционные службы vmic*), имя процессора из реестра CPU (QEMU/
    Virtual CPU/…), MAC-адрес первого NIC по OUI-префиксам гипервизоров.
    v3.8.12: ГЕРМЕТИЧНОСТЬ — подменяемы ВСЕ источники: reg_read(path,
    name), env, mac_node(), key_exists(path) (ключ Hyper-V-гостя,
    службы vmic*, vmms) и file_probe(path, kind) (гостевые драйверы,
    каталоги VMware/VirtualBox/Docker, WSL). Тесты идут одинаково на
    физической машине, в гостевой ВМ и на хосте с ПО виртуализации;
    по умолчанию (без подмен) — реальные источники, поведение детектора
    не изменилось.
    """
    signals, host = [], []
    if reg_read is None:
        def reg_read(path, name):
            try:
                from core import winregapi
                return str(winregapi.query_value(path, name) or '')
            except Exception:
                return ''
    if key_exists is None:
        def key_exists(path, **_kw):
            try:
                from core import winregapi
                return bool(winregapi.key_exists(path))
            except Exception:
                return False
    if file_probe is None:
        def file_probe(path, kind='isfile'):
            try:
                return (os.path.isdir(path) if kind == 'isdir'
                        else os.path.isfile(path))
            except Exception:
                return False
    env = env if env is not None else os.environ

    firmware = ' '.join((reg_read(r'HKLM\HARDWARE\DESCRIPTION\System\BIOS', n) or '')
                        .lower() for n in ('SystemManufacturer', 'SystemProductName', 'BIOSVersion'))
    if firmware:
        for mark in _VM_FIRMWARE_MARKS:
            if mark in firmware:
                signals.append(f'прошивка: {mark}')
                break
    # v3.8.11: Hyper-V-гость — ключ существует только внутри гостя
    # v3.8.12: проверяется через подменяемый key_exists (герметичность)
    if key_exists(r'HKLM\SOFTWARE\Microsoft\Virtual Machine'):
        signals.append('Hyper-V-гость: ключ Virtual Machine')
    # v3.8.11: имя процессора из реестра (QEMU/Virtual CPU/VBox…)
    cpu_name = (reg_read(r'HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0',
                          'ProcessorNameString') or '').lower()
    if cpu_name:
        for mark in _VM_CPU_MARKS:
            if mark in cpu_name:
                signals.append(f'процессор: {mark}')
                break
    # v3.8.11: MAC первого NIC по OUI-префиксам гипервизоров
    if mac_node is None:
        def mac_node():
            try:
                import uuid
                node = uuid.getnode()
                if node >> 40 & 0x01:  # multicast-бит: адрес случайный
                    return None
                return node
            except Exception:
                return None
    node = None
    try:
        node = mac_node()
    except Exception:
        node = None
    if node:
        mac = ':'.join(f'{(node >> s) & 0xff:02x}' for s in (40, 32, 24, 16, 8, 0))
        for pref in _VM_MAC_PREFIXES:
            if mac.startswith(pref):
                signals.append(f'MAC-адрес гипервизора: {mac[:8]}')
                break
    # v3.8.12: службы/драйверы гостей и ПО виртуализации — ТОЛЬКО через
    # подменяемые key_exists/file_probe (раньше читались напрямую из
    # реестра: на Hyper-V-госте шаг «чистая машина» ловил настоящие vmic*)
    for svc in _VM_GUEST_SERVICES:
        if key_exists(r'HKLM\SYSTEM\CurrentControlSet\Services' + '\\' + svc):
            signals.append(f'гостевая служба: {svc}')
    for drv in _VM_GUEST_DRIVERS:
        if file_probe(drv):
            signals.append('гостевой драйвер: ' + os.path.basename(drv))
    checks = (
        ('VMware Workstation', os.path.join(env.get('ProgramFiles') or r'C:\Program Files',
                                            'VMware', 'VMware Workstation')),
        ('VirtualBox', os.path.join(env.get('ProgramFiles') or r'C:\Program Files',
                                    'Oracle', 'VirtualBox')),
        ('Hyper-V (служба vmms)', None),
        ('WSL', None),
        ('Docker Desktop', os.path.join(env.get('LOCALAPPDATA') or '', 'Docker')),
    )
    for name, path in checks:
        try:
            if path is not None:
                found = file_probe(path, 'isdir')
            elif name.startswith('Hyper-V'):
                found = key_exists(r'HKLM\SYSTEM\CurrentControlSet\Services\vmms')
            else:  # WSL
                local = env.get('LOCALAPPDATA') or ''
                found = bool(local) and file_probe(os.path.join(local, 'Packages')) and any(
                    file_probe(os.path.join(local, 'Packages', d, 'LocalState', 'ext4.vhdx'))
                    for d in (os.listdir(os.path.join(local, 'Packages'))
                              if file_probe(os.path.join(local, 'Packages'), 'isdir') else [])[:400])
        except Exception:
            found = False
        if found:
            host.append(name)
    return {'is_guest': bool(signals), 'signals': signals, 'host_software': host}


def detect_sandbox():
    """Вернуть словарь эвристики песочницы: {'suspected', 'signals'}.

    Слабые сигналы (имя пользователя из списка песочниц, малый объём RAM
    или диска, один процессор, свежезагруженная система) суммируются;
    suspected=True только при двух и более сигналах — на обычных машинах
    ложных срабатываний нет.
    """
    signals = []
    user = (os.environ.get('USERNAME') or os.environ.get('USER') or '').lower()
    if user in _SANDBOX_USERS:
        signals.append(f'имя пользователя «{user}»')
    # Объём RAM (кроссплатформенно)
    ram = 0
    if NT:
        try:
            stat = _MEMSTATUSEX()
            stat.dwLength = ctypes.sizeof(_MEMSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                ram = stat.dwTotalPhys
        except Exception:
            ram = 0
    else:
        try:
            ram = os.sysconf('SC_PAGE_SIZE') * os.sysconf('SC_PHYS_PAGES')
        except (ValueError, OSError, AttributeError):
            ram = 0
    if 0 < ram < 2 * 1024 ** 3:
        signals.append(f'RAM {ram // (1024 ** 2)} МБ')
    try:
        import shutil
        total = shutil.disk_usage(os.environ.get('SystemDrive') or '/' if NT
                                  else (os.path.expanduser('~'))).total
        if total < 60 * 1024 ** 3:
            signals.append(f'диск {total // (1024 ** 3)} ГБ')
    except OSError:
        pass
    if (os.cpu_count() or 1) == 1:
        signals.append('одноядерный CPU')
    # Аптайм: свежезагруженная машина — типично для одноразовых песочниц.
    uptime_s = None
    if NT:
        try:
            import ctypes
            uptime_s = ctypes.windll.kernel32.GetTickCount64() / 1000.0
        except Exception:
            uptime_s = None
    else:
        try:
            with open('/proc/uptime', encoding='ascii') as fh:
                uptime_s = float(fh.read().split()[0])
        except (OSError, ValueError, IndexError):
            uptime_s = None
    if uptime_s is not None and uptime_s < 600:
        signals.append(f'аптайм {int(uptime_s)} с')
    return {'suspected': len(signals) >= 2, 'signals': signals}


def detect_remote_session(metrics_fn=None, env=None):
    """Удалённый сеанс работы (RDP/SSH) — вектор обхода защиты (v3.8.11).

    Возвращает {'remote': bool, 'signals': [...]}. Windows —
    GetSystemMetrics(SM_REMOTESESSION=1000) через metrics_fn(); на
    любых ОС дополнительно проверяются признаки SSH-сеанса в окружении
    (SSH_CONNECTION/SSH_TTY). metrics_fn/env — контракт герметичных
    тестов (по умолчанию — реальные вызовы; ошибки дают «чисто»).
    """
    signals = []
    env = env if env is not None else os.environ
    if metrics_fn is None:
        def metrics_fn():
            try:
                import ctypes
                return bool(ctypes.windll.user32.GetSystemMetrics(1000))
            except Exception:
                return False
    try:
        if metrics_fn():
            signals.append('RDP-сеанс (SM_REMOTESESSION)')
    except Exception:
        pass
    try:
        if env.get('SSH_CONNECTION') or env.get('SSH_TTY'):
            signals.append('SSH-сеанс (SSH_CONNECTION/SSH_TTY)')
    except Exception:
        pass
    return {'remote': bool(signals), 'signals': signals}


def analyze_environment():
    """Собрать полный отчёт о среде выполнения одним вызовом.

    Возвращает словарь: {'debugger': (bool, signals), 'vm': {...},
    'sandbox': {...}, 'remote': {...} (v3.8.11 — RDP/SSH-сеанс),
    'score': 0-100, 'verdict': 'чисто'|'внимание'|'опасно'}.
    Ничего не печатает и ничего не пишет на диск — безопасно для тестов.
    """
    dbg, dbg_signals = is_debugged()
    vm = detect_vm()
    sb = detect_sandbox()
    rem = detect_remote_session()
    score = 0
    if dbg:
        score += 70
    score += 20 if vm['is_guest'] else 0
    score += 10 if sb['suspected'] else 0
    score += 10 if rem['remote'] else 0
    verdict = 'опасно' if score >= 70 else ('внимание' if score >= 20 else 'чисто')
    return {'debugger': (dbg, dbg_signals), 'vm': vm, 'sandbox': sb,
            'remote': rem, 'score': score, 'verdict': verdict}


def guard_runtime(strict=None, quiet=False):
    """Прикладной страж запуска: вызвать из main() до основной работы.

    В чистом окружении молчит. При отладчике: strict-режим (собранный exe)
    отказывается работать (код 86 — защита от вскрытия), в исходниках —
    одно предупреждение. Гостевая ВМ/песочница — одна информационная
    строка (это не ошибка). Возвращает отчёт analyze_environment().
    """
    report = analyze_environment()
    if strict is None:
        strict = bool(getattr(sys, 'frozen', False))
    dbg, dbg_signals = report['debugger']
    if dbg:
        if strict:
            print('ОТКАЗ: программа не работает под отладчиком ('
                  + '; '.join(dbg_signals[:3]) + ').')
            sys.exit(86)
        if not quiet:
            print('ВНИМАНИЕ: обнаружен отладчик (' + '; '.join(dbg_signals[:3])
                  + ') — защита от вскрытия активна.')
    if not quiet:
        if report['vm']['is_guest']:
            print('Среда: виртуальная машина (' + '; '.join(report['vm']['signals'][:2])
                  + ') — доступен режим очистки ВМ: --vm')
        if report['sandbox']['suspected']:
            print('Среда: похоже на песочницу (' + '; '.join(report['sandbox']['signals'][:3])
                  + ') — высокорисковые операции отключены.')
    return report
