"""Виртуальные машины (M87): чистка артефактов Hyper-V/VMware/VirtualBox/WSL/Docker.

Полноценная работа с ВМ-мусором без риска для рабочих машин:

1. БЕЗОПАСНАЯ КЛАССИФИКАЦИЯ. Каждый артефакт получает свой вид и действие:
   - vm_lock  (*.lck каталоги VMware)                -> delete (безопасно при
     остановленной ВМ: это остатки залоченных сессий);
   - vm_log   (vmware.log*, vbox.log*, vmux.log...)  -> delete;
   - vm_cache (каталоги cache/logs у VMware/VBox)    -> delete;
   - vm_mem   (*.vmem, *.vmss, *.sav — память/снапшот
     приостановленной ВМ)                            -> report (только
     информация: удаление уничтожит состояние ВМ);
   - vm_snap  (*.avhdx, *-00000?.vmdk — чекпоинты)   -> report;
   - vm_disk  (*.vmdk/*.vdi/*.vhd/*.vhdx — сами
     диски ВМ)                                       -> report (размер);
   - vm_wsl   (ext4.vhdx WSL2 и Docker Desktop)      -> report + готовая
     команда компактации (wsl --shutdown + Optimize-VHD/diskpart).

2. ЗАЩИТА ОТ ГОНКИ С ГИПЕРВИЗОРОМ. Если запущен любой процесс виртуализации
   (vmware-vmx, VBoxHeadless, vmwp, vmmem/vmmemWSL, Docker Desktop) — ВСЕ
   находки переводятся в report: чистить работающую ВМ нельзя.

3. ПОИСК. Каталоги ВМ по умолчанию: Documents\\Virtual Machines,
   Documents\\VirtualBox VMs, %APPDATA%\\VMware, ~\\.VirtualBox,
   ProgramData\\Microsoft\\Windows\\Hyper-V (+ WSL/Docker vhdx из
   %LOCALAPPDATA%\\Packages). Обход ограничен глубиной 3 и числом 400
   находок — скан быстрый даже на больших коллекциях ВМ. Параметр roots
   позволяет указать свои корни (тесты/диагностика).

4. ZERO-TRACE. Скан только читает метаданные файловой системы; ничего не
   пишется на диск; удаления идут через единый движок (карантин/PFRO/щит
   самозащиты действуют как для остальных модулей).

CLI: python DeepClean.py --vm            (скан + подтверждение + очистка)
     python DeepClean.py --vm --dry-run  (только план)
     python DeepClean.py --modules M87   (тот же модуль в общем конвейере)
"""

import os
import subprocess
import time

from core import fs
from core.model import ActionResult, Finding, human_size

NT = os.name == 'nt'

# Процессы, при которых любая ВМ-чистка переводится в report-only.
VM_HOST_PROCESSES = (
    'vmware.exe', 'vmware-vmx.exe', 'vmplayer.exe', 'vmware-vmdebug.exe',
    'vboxheadless.exe', 'virtualboxvm.exe', 'vboxwebsrv.exe', 'vboxsvc.exe',
    'vmwp.exe', 'vmmem', 'vmmemwsl', 'vmcompute.exe',
    'docker desktop.exe', 'podman-desktop.exe',
)

# Расширения дисков ВМ (report-only: это сами машины, а не мусор).
DISK_EXTS = ('.vmdk', '.vdi', '.vhd', '.vhdx', '.qcow2', '.hdd')
SNAP_VMDK = '-0000'          # vmdk-дельты чекпоинтов VMware: Disk-000001.vmdk
MAX_DEPTH = 3                # глубина обхода каталогов ВМ
MAX_ITEMS = 400              # максимум находок одного скана
VM_LOG_MARKS = ('vmware.log', 'vmware-vmware', 'vbox.log', 'vmware-0.log', 'vmware-1.log')


def vm_hosts_running(timeout=8.0):
    """Проверить, запущен ли сейчас какой-либо процесс виртуализации.

    На Windows читает снимок процессов (tasklist /FO CSV /NH) и сравнивает
    ИМЯ ОБРАЗА процесса со списком VM_HOST_PROCESSES — точное совпадение
    имени образа (v3.8.6; раньше искали подстроку во всём выводе CSV,
    что ловило лишнее и лишало модуль смысла на машинах с Hyper-V/WSL2).
    На POSIX возвращает False (тесты и логика не зависят от платформы).
    Ошибки выполнения tasklist трактуются консервативно: «запущено» (True)
    — безопаснее запретить чистку, чем удалить файлы живой ВМ.
    """
    if not NT:
        return False
    try:
        p = subprocess.run(['tasklist', '/FO', 'CSV', '/NH'], capture_output=True,
                           text=True, errors='replace', timeout=timeout)
        names = set()
        for line in (p.stdout or '').splitlines():
            line = line.strip()
            if not line.startswith('"'):
                continue
            names.add(line.split('","', 1)[0].strip('"').lower())
        return any(name in names for name in VM_HOST_PROCESSES)
    except (OSError, subprocess.SubprocessError):
        return True


def default_roots(env=None):
    """Собрать стандартные корни поиска артефактов ВМ по окружению.

    Возвращает список существующих каталогов: Documents/Virtual Machines,
    Documents/VirtualBox VMs, %APPDATA%/VMware, ~/.VirtualBox и
    ProgramData/Microsoft/Windows/Hyper-V. Несуществующие пути молча
    пропускаются — на машинах без ВМ список пуст.
    """
    env = env if env is not None else os.environ
    roots = []
    user = env.get('USERPROFILE') or env.get('HOME') or ''
    if user:
        for rel in (os.path.join('Documents', 'Virtual Machines'),
                    'Virtual Machines',
                    os.path.join('Documents', 'VirtualBox VMs'),
                    'VirtualBox VMs'):
            p = os.path.join(user, rel)
            if os.path.isdir(p) and p not in roots:
                roots.append(p)
        vbox_cfg = os.path.join(user, '.VirtualBox')
        if os.path.isdir(vbox_cfg) and vbox_cfg not in roots:
            roots.append(vbox_cfg)
    appdata = env.get('APPDATA') or ''
    if appdata:
        p = os.path.join(appdata, 'VMware')
        if os.path.isdir(p) and p not in roots:
            roots.append(p)
    programdata = env.get('PROGRAMDATA') or ''
    if programdata:
        p = os.path.join(programdata, 'Microsoft', 'Windows', 'Hyper-V')
        if os.path.isdir(p) and p not in roots:
            roots.append(p)
    return roots


def _wsl_disks(env=None):
    """Найти vhdx-диски WSL2 и Docker Desktop (report-only, без обхода всей Packages).

    Смотрит только в известные места: %LOCALAPPDATA%/Packages/*/LocalState
    (дистрибутивы WSL) и %LOCALAPPDATA%/Docker/wsl (данные Docker Desktop).
    Возвращает список путей к существующим .vhdx.
    """
    env = env if env is not None else os.environ
    out = []
    local = env.get('LOCALAPPDATA') or ''
    if not local:
        return out
    packages = os.path.join(local, 'Packages')
    if os.path.isdir(packages):
        try:
            for name in os.listdir(packages):
                state = os.path.join(packages, name, 'LocalState')
                if not os.path.isdir(state):
                    continue
                for fn in os.listdir(state):
                    if fn.lower() == 'ext4.vhdx':
                        out.append(os.path.join(state, fn))
        except OSError:
            pass
    for rel in (os.path.join('Docker', 'wsl', 'data', 'ext4.vhdx'),
                os.path.join('Docker', 'wsl', 'disk', 'docker_data.vhdx')):
        p = os.path.join(local, rel)
        if os.path.isfile(p):
            out.append(p)
    return out


def _classify_file(path, size, running):
    """Классифицировать один файл ВМ-каталога. Возвращает Finding или None.

    Правила: логи -> delete; память/снапшоты/диски -> report. При working
    гипервизоре (running=True) даже логи становятся report-only.
    """
    low = os.path.basename(path).lower()
    if low.endswith(('.vmem', '.vmss', '.sav')):
        return Finding(module='M87', kind='vm_mem', target=path,
                       name='Память приостановленной ВМ', size=size, risk='medium',
                       action='report',
                       detail=f'{human_size(size)} · состояние паузы ВМ: удаление уничтожит '
                              'незавершённую сессию — удаляйте, только если ВМ больше не нужна')
    if low.endswith('.avhdx') or (low.endswith('.vmdk') and SNAP_VMDK in low):
        return Finding(module='M87', kind='vm_snap', target=path,
                       name='Чекпоинт (снапшот) ВМ', size=size, risk='medium',
                       action='report',
                       detail=f'{human_size(size)} · точка отката ВМ: удаление только через '
                              'менеджер снапшотов самого гипервизора')
    if low.endswith(DISK_EXTS):
        return Finding(module='M87', kind='vm_disk', target=path,
                       name='Диск виртуальной машины', size=size, risk='low',
                       action='report',
                       detail=f'{human_size(size)} · рабочий диск ВМ (vmdk/vdi/vhdx) — '
                              'информация, не мусор; при неактуальности удалите вручную')
    if low.endswith('.log') and any(m in low for m in VM_LOG_MARKS):
        act = 'report' if running else 'delete'
        return Finding(module='M87', kind='vm_log', target=path,
                       name='Журнал ВМ', size=size, risk='low', action=act,
                       detail=f'{human_size(size)} · лог гипервизора, восстановлению не подлежит')
    return None


def scan_vm_artifacts(app, roots=None, env=None):
    """Скан M87: артефакты виртуальных машин в стандартных и переданных корнях.

    Не изменяет ничего на диске. При запущенном гипервизоре все находки
    становятся report-only (безопасность живых ВМ). Возвращает список
    Finding с итоговой сводкой. roots позволяет переопределить каталоги
    поиска (тесты, нестандартные расположения ВМ на других дисках).
    """
    env = env if env is not None else os.environ
    roots = default_roots(env) if roots is None else [r for r in roots if os.path.isdir(r)]
    out = []
    running = vm_hosts_running()
    if not roots and not (env.get('LOCALAPPDATA')):
        out.append(Finding(module='M87', kind='vm_none', target='virtual machines',
                           name='Виртуальные машины', risk='low', action='report',
                           detail='каталоги ВМ не найдены — VMware/VirtualBox/Hyper-V не '
                                  'используются или машины лежат в нестандартном месте '
                                  '(укажите каталог: --modules M87 после добавления корней)'))
        return out
    for root in roots:
        base_depth = root.rstrip(os.sep).count(os.sep)
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            if len(out) >= MAX_ITEMS:
                break
            depth = dirpath.rstrip(os.sep).count(os.sep) - base_depth
            if depth > MAX_DEPTH:
                dirnames[:] = []
                continue
            for dn in list(dirnames):
                if len(out) >= MAX_ITEMS:
                    break
                full = os.path.join(dirpath, dn)
                low = dn.lower()
                if low.endswith('.lck'):
                    size = fs.dir_size(full, max_files=200, max_depth=3)[0]
                    act = 'report' if running else 'delete'
                    out.append(Finding(module='M87', kind='vm_lock', target=full,
                                       name='Блокировка ВМ (*.lck)', size=size, risk='medium',
                                       action=act,
                                       detail=f'{human_size(size)} · остаток залоченной сессии '
                                              + ('ВМ запущена — пропуск' if running else
                                                 'ВМ остановлена — можно удалить')))
                elif low in ('cache', 'caches', 'logs'):
                    size = fs.dir_size(full, max_files=2000, max_depth=4)[0]
                    act = 'report' if running else 'delete'
                    out.append(Finding(module='M87', kind='vm_cache', target=full,
                                       name='Кэш/логи гипервизора', size=size, risk='low',
                                       action=act,
                                       detail=f'{human_size(size)} · каталог {dn} в {os.path.basename(root)}'))
            for fn in filenames:
                if len(out) >= MAX_ITEMS:
                    break
                full = os.path.join(dirpath, fn)
                try:
                    size = os.path.getsize(full)
                except OSError:
                    continue
                f = _classify_file(full, size, running)
                if f is not None:
                    out.append(f)
    # WSL2/Docker: компактация вместо удаления
    for disk in _wsl_disks(env):
        try:
            size = os.path.getsize(disk)
        except OSError:
            continue
        out.append(Finding(module='M87', kind='vm_wsl', target=disk,
                           name='Диск WSL2/Docker', size=size, risk='low', action='report',
                           detail=f'{human_size(size)} · компактация: wsl --shutdown, затем '
                                  'PowerShell (админ): Optimize-VHD -Path "{0}" -Mode Full '
                                  '(или diskpart: select vdisk file="{0}"; compact vdisk)'.format(disk)))
    if running:
        out.append(Finding(module='M87', kind='vm_running', target='virtual machines',
                           name='Гипервизор запущен', risk='medium', action='report',
                           detail='обнаружены процессы ВМ — чистка переведена в режим отчёта; '
                                  'остановите ВМ и повторите прогон для реального освобождения'))
    if out:
        deletable = [f for f in out if f.action == 'delete']
        reportable = [f for f in out if f.action == 'report']
        total_del = sum(f.size for f in deletable)
        out.append(Finding(module='M87', kind='vm_summary', target='virtual machines',
                           name='ВМ: сводка', risk='low', action='report',
                           detail=f'к удалению: {len(deletable)} объектов ({human_size(total_del)}), '
                                  f'отчётных (диски/снапшоты/память): {len(reportable)}; '
                                  + ('гипервизор активен — только отчёт' if running else
                                     'безопасная очистка доступна')))
    return out


def clean_vm_artifacts(app, findings):
    """Clean-колбэк M87: удалить безопасные находки через движок.

    Отчётные находки (диски/снапшоты/память/WSL) не трогаются никогда;
    удаляются только vm_lock/vm_log/vm_cache. Если гипервизор успел
    запуститься после скана — чистка отменяется целиком (гонка недопустима).
    Возвращает ActionResult со счётчиками и освобождённым объёмом.
    """
    r = ActionResult(module='M87', name='Виртуальные машины: артефакты')
    r.started = time.time()
    r.total = len(findings)
    if vm_hosts_running():
        r.skipped = len(findings)
        r.errors.append('гипервизор запущен — чистка ВМ отменена (остановите ВМ и повторите)')
        r.finished = time.time()
        return r
    for f in findings:
        if getattr(app, 'stop_event', None) and app.stop_event.is_set():
            r.errors.append('interrupted')
            break
        if f.kind not in ('vm_lock', 'vm_log', 'vm_cache'):
            r.skipped += 1
            continue
        try:
            st = app.engine.execute(f)
            status = st.get('status', 'done')
            if status == 'failed':
                r.failed += 1
            else:
                r.done += 1
            r.freed += st.get('freed', 0) or 0
        except Exception as e:  # изоляция: одна ошибка не рушит весь модуль
            r.failed += 1
            r.errors.append(f'{f.target}: {type(e).__name__}: {e}')
    r.finished = time.time()
    return r
