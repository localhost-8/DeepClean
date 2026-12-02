"""Zero-Trace ядро DeepClean (v3.3+).

Архитектурные принципы:
1. НИЧЕГО НЕ ПИСАТЬ. Настройки, карантин, бэкапы (hosts/реестр/настройки
   браузеров), результаты анализа, журнал — только в оперативной памяти.
   Каталоги в AppData/LocalAppData/ProgramData/Temp/Documents/Downloads
   программой не создаются. Реестр программой не пишется (кроме явно
   подтверждённых пользователем операций очистки целевой системы).
2. НИЧЕГО НЕ ОСТАВЛЯТЬ. При выходе RAM-состояние уничтожается
   (session_scrub): ключ карантина и блобы затираются, объекты исчезают
   вместе с процессом. Автозагрузка/службы/задачи/ярлыки НЕ создаются.
3. ЧИСТИТЬ ЗА СОБОЙ И ЗА ПРОШЛЫМИ ВЕРСИЯМИ. Модуль M82 находит и удаляет
   артефакты старых сборок DeepClean (каталоги данных, ключи реестра,
   задачи, ярлыки) — после прогона в системе не остаётся и истории
   присутствия самого очистителя.
4. ЦЕЛОСТНОСТЬ КОДА. Манифест SHA-256 защищает файлы программы от
   внедрения: при запуске и по требованию (--verify-integrity) сверяются
   хэши; при несовпадении DeepClean отказывается работать, пока файлы не
   будут восстановлены (--allow-modified — осознанный обход).

ОСЗНАННО НЕ РЕАЛИЗОВАНО (техники вредоносного ПО, противоречащие
назначению легального инструмента и правилам безопасности проекта):
- обход UAC и обход защит системы (используется только штатный UAC);
- скрытие процесса от Диспетчера задач/системы (руткит-техники);
- анти-форензика и анти-анализ;
- невидимость для захвата экрана (OBS и др.).
DeepClean не маскируется — он просто не оставляет своих данных.
"""

import os
import subprocess
import time

from core import fs, selfguard, winapi
from core.model import Finding

NT = winapi.NT

# Имена, по которым ищем собственные артефакты (в т.ч. от старых сборок).
APP_MARK = 'deepclean'
LEGACY_DIR_NAME = 'DeepClean'
LEGACY_DIR_FILES = ('settings.json', 'journal.db', 'cve_fix_backup_', 'hosts_backup_')

RUN_KEYS = (
    r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run',
    r'HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    r'HKLM\Software\Microsoft\Windows\CurrentVersion\Run',
    r'HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    r'HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    r'HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
)
UNINSTALL_KEYS = (
    r'HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall',
    r'HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall',
    r'HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
)
SERVICES_KEY = r'HKLM\SYSTEM\CurrentControlSet\Services'


def legacy_roots():
    """Каталоги, которые создавали старые версии DeepClean.

    Собирает пути LEGACY_DIR_NAME внутри PROGRAMDATA, LOCALAPPDATA и
    APPDATA; возвращает только существующие на диске каталоги.
    """
    roots = []
    for var in ('PROGRAMDATA', 'LOCALAPPDATA', 'APPDATA'):
        base = os.environ.get(var)
        if base and os.path.isdir(base):
            roots.append(os.path.join(base, LEGACY_DIR_NAME))
    return roots


def _shortcut_roots():
    """Собрать корни, где могли остаться ярлыки DeepClean.

    Включает меню 'Пуск' (APPDATA и USERPROFILE), автозагрузку Пуска и
    рабочий стол; возвращаются только существующие каталоги. Используется
    _fs_self_traces для поиска файлов-следов.
    """
    out = []
    for var in ('APPDATA', 'USERPROFILE'):
        base = os.environ.get(var)
        if not base or not os.path.isdir(base):
            continue
        out.append(os.path.join(base, 'Microsoft', 'Windows', 'Start Menu'))
        if var == 'APPDATA':
            out.append(os.path.join(base, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'))
        else:
            out.append(os.path.join(base, 'Desktop'))
    return [r for r in out if os.path.isdir(r)]


def _reg_self_values():
    """Значения автозагрузки, ссылающиеся на DeepClean (кроме текущей сборки).

    Перебирает RUN_KEYS и ищет APP_MARK в имени значения или данных;
    v3.7: значения, чьи данные указывают на текущую программу (живая
    автозагрузка работающей сборки), пропускаются — себя не трогаем.
    Ошибки доступа к ключам молча пропускаются. Возвращает список
    кортежей (ключ, имя значения, данные).
    """
    from core import winregapi
    out = []
    for key in RUN_KEYS:
        try:
            names = winregapi.enum_values(key) or []
        except Exception:
            continue
        for name, _vtype, data in names:
            text = f'{name}={data}'
            if APP_MARK in str(data).lower() or APP_MARK in str(name).lower():
                if _cmd_references_self(data):
                    continue  # живая автозагрузка текущей сборки
                out.append((key, str(name), str(data)))
    return out


def _cmd_references_self(data):
    """True, если командная строка/путь из реестра ведёт в текущую программу.

    Извлекает exe-путь (кавычки, аргументы) и проверяет принадлежность
    собственной папке; дополнительно прямое вхождение корней программы
    в строке. Ошибки дают False.
    """
    try:
        from modules.util import extract_exe_path
        exe = extract_exe_path(str(data or ''))
        if exe and selfguard.is_self_path(exe):
            return True
    except Exception:
        pass
    for root in selfguard.self_roots():
        if root and root.lower() in str(data or '').lower():
            return True
    return False


def _reg_self_keys():
    """Ключи деинсталляции и служб, принадлежащие DeepClean.

    Ищет APP_MARK в подключах UNINSTALL_KEYS (по имени и DisplayName)
    и в ветке служб SERVICES_KEY; возвращает кортежи вида
    ('uninstall'|'service', путь ключа, отображаемое имя).
    """
    from core import winregapi
    out = []
    for base in UNINSTALL_KEYS:
        try:
            subs = winregapi.enum_keys(base) or []
        except Exception:
            continue
        for sub in subs:
            key = base + '\\' + sub
            try:
                display = str(winregapi.query_value(key, 'DisplayName') or '')
            except Exception:
                display = ''
            if APP_MARK in sub.lower() or APP_MARK in display.lower():
                # v3.7: запись деинсталляции текущей сборки — не артефакт.
                try:
                    loc = winregapi.query_value(key, 'InstallLocation') or ''
                    icon = winregapi.query_value(key, 'DisplayIcon') or ''
                    uninst = winregapi.query_value(key, 'UninstallString') or ''
                except Exception:
                    loc = icon = uninst = ''
                if selfguard.is_self_path(str(loc)) or _cmd_references_self(icon) \
                        or _cmd_references_self(uninst):
                    continue  # живая установка — себя не трогаем
                out.append(('uninstall', key, display or sub))
    try:
        subs = winregapi.enum_keys(SERVICES_KEY) or []
    except Exception:
        subs = []
    for sub in subs:
        if APP_MARK in str(sub).lower():
            out.append(('service', SERVICES_KEY + '\\' + sub, sub))
    return out


def _tasks_self():
    """Задачи планировщика с именем DeepClean (только чтение, через schtasks).

    Запускает 'schtasks /query /fo csv /nh' с таймаутом 60 c, фильтрует
    строки по APP_MARK и возвращает имена задач с ведущим обратным
    слэшем; вне Windows или при ошибке — пустой список.
    """
    if not NT:
        return []
    try:
        r = subprocess.run(['schtasks', '/query', '/fo', 'csv', '/nh'], capture_output=True,
                           timeout=60, creationflags=0x08000000)
        lines = r.stdout.decode('utf-8', errors='replace').splitlines()
    except (subprocess.TimeoutExpired, OSError):
        return []
    out = []
    for line in lines:
        if APP_MARK not in line.lower():
            continue
        parts = line.split('","')
        name = parts[0].strip('"') if parts else ''
        if name and APP_MARK in name.lower():
            out.append(name if name.startswith('\\') else '\\' + name)
    return out


def _fs_self_traces():
    """Найти файловые следы DeepClean: каталоги старых сборок, temp, ярлыки.

    Проверяет legacy_roots (ProgramData/AppData старых версий), TEMP/TMP
    на собственные временные файлы и деревья ярлыков (глубина 6, дедлайн
    30 c). v3.7 САМОЗАЩИТА: пути внутри собственной папки программы
    (исходники/сборка) никогда не становятся находками — инцидент v3.6,
    когда M82 удалил DeepClean.py с Рабочего стола, исключён на корню;
    живые ярлыки, указывающие на текущую сборку, тоже сохраняются.
    Возвращает список Finding модуля M82 с action='delete'; каждый
    путь учитывается один раз (дедупликация по normcase).
    """
    out = []
    seen = set()

    def add(path, kind, name, detail, risk='medium', action='delete'):
        """Добавить существующий файл/каталог-след в список Finding-ов.

        Вложенный хелпер: пропускает несуществующие пути, дубликаты
        (по normcase) и (v3.7) всё, что принадлежит самой программе;
        для каталога считает размер с дедлайном 60 c. Ничего не
        возвращает, только пополняет замыкание out.
        """
        if selfguard.is_self_path(path):
            return  # самозащита: себя не трогаем (инцидент v3.6)
        lp = fs.long_path(path)
        if not os.path.exists(lp) and not os.path.islink(str(path)):
            return
        nc = os.path.normcase(str(path))
        if nc in seen:
            return
        seen.add(nc)
        if os.path.isdir(lp):
            size, files, _, _ = fs.dir_size(path, deadline=time.monotonic() + 60)
            out.append(Finding(module='M82', kind=kind, target=str(path), name=name,
                               size=size, count=files, risk=risk, action=action, detail=detail))
        else:
            out.append(Finding(module='M82', kind=kind, target=str(path), name=name,
                               size=fs.fsize(path), risk=risk, action=action, detail=detail))

    for root in legacy_roots():
        add(root, 'self_dir', 'Каталог данных DeepClean (старая версия)',
            'остаток старой сборки: настройки/карантин — удалить без следа')
    tmp = os.environ.get('TEMP') or os.environ.get('TMP')
    if tmp and os.path.isdir(tmp):
        try:
            for e in os.listdir(tmp):
                if APP_MARK in e.lower():
                    add(os.path.join(tmp, e), 'self_temp', 'Временный артефакт DeepClean',
                        'собственный временный файл/каталог — удалить', risk='low')
        except OSError:
            pass
    _scan_shortcuts(add)
    return out


# Расширения ярлыков: СЛЕДУЮТ только они. Произвольные файлы с 'deepclean'
# в имени (исходники .py/.cpp/.wsb, документы, дистрибутивы) не трогаются —
# это и стало причиной инцидента v3.6.
SHORTCUT_EXTS = ('.lnk', '.url')


def _scan_shortcuts(add):
    """Найти ярлыки старых сборок DeepClean (только .lnk/.url).

    Живой ярлык (цель внутри папки текущей программы) сохраняется — это
    запускатель работающей сборки. Мёртвый ярлык (цель отсутствует) или
    ярлык, ведущий к удалённой старой сборке, — находка M82.
    Ничего не возвращает; находки добавляются через колбэк add.
    """
    try:
        from modules.util import lnk_targets
    except Exception:
        lnk_targets = None
    for root in _shortcut_roots():
        deadline = time.monotonic() + 30
        for kind, p, _sz in fs.iter_tree(root, max_depth=6, deadline=deadline):
            base = os.path.basename(p).lower()
            if kind != 'file' or not base.endswith(SHORTCUT_EXTS):
                continue
            if APP_MARK not in base:
                continue
            if _shortcut_is_live(p, lnk_targets):
                continue  # ярлык запускает текущую сборку — не трогаем
            add(p, 'self_lnk', 'Ярлык DeepClean (старая сборка)',
                'ярлык удалённой сборки DeepClean — удалить', risk='low')


def _shortcut_is_live(lnk_path, lnk_targets):
    """True, если ярлык указывает на текущую программу (живой ярлык).

    Читает до 64 КБ файла ярлыка и ищет строки-цели; если хотя бы одна
    цель лежит внутри собственной папки программы — ярлык живой.
    Ошибки чтения дают False (ярлык считается мёртвым артефактом),
    но дублирующий щит движка всё равно не даст удалить себя.
    """
    try:
        with open(fs.long_path(lnk_path), 'rb') as fh:
            data = fh.read(65536)
    except OSError:
        return False
    targets = lnk_targets(data) if lnk_targets else []
    for t in targets:
        if selfguard.is_self_path(t):
            return True
    return False


def find_self_traces(app=None):
    """Скан M82: все собственные артефакты DeepClean в системе.

    Объединяет файловые следы, значения/ключи реестра и задачи
    планировщика; каждый артефакт возвращается как Finding с
    action='delete'. При отсутствии следов добавляется отчётная находка
    self_ok — zero-trace подтверждён.
    """
    out = _fs_self_traces()
    if NT:
        for key, name, data in _reg_self_values():
            out.append(Finding(module='M82', kind='reg_value', target=key, name=name,
                               risk='medium', action='delete', extra={'reg': {'key': key, 'name': name}},
                               detail=f'автозагрузка DeepClean: {str(data)[:100]}'))
        for kind, key, title in _reg_self_keys():
            out.append(Finding(module='M82', kind='reg_key', target=key, name=title,
                               risk='medium', action='delete', extra={'reg': {'key': key}},
                               detail=('запись деинсталляции DeepClean' if kind == 'uninstall'
                                       else 'служба DeepClean (не должна существовать)')))
        for task in _tasks_self():
            # v3.7: живая задача (запускает текущую сборку) — только отчёт;
            # задача старой сборки — удаляется как артефакт.
            live = selfguard.is_self_entry(task) and selfguard._task_references_self(task)
            out.append(Finding(module='M82', kind='self_task', target=task,
                               name='Задача DeepClean' + (' (текущая сборка)' if live else ''),
                               risk='medium', action='report' if live else 'task',
                               detail=('задача запускает саму программу — сохранена (самозащита)'
                                       if live else 'задача планировщика DeepClean — удалить')))
    if not out:
        out.append(Finding(module='M82', kind='self_ok', target='zerotrace', name='Нулевой след',
                           risk='low', action='report',
                           detail='собственных артефактов в системе не найдено (файлы/реестр/задачи/ярлыки)'))
    return out


def session_scrub(app):
    """Выход из программы: уничтожить RAM-состояние и убедиться, что следов нет.

    Вызывается в finally/atexit. Ничего не пишет на диск; при обнаружении
    собственного временного каталога (не должно существовать) удаляет его.
    """
    notes = []
    try:
        vault = getattr(app, 'vault', None)
        if hasattr(vault, 'dispose'):
            vault.dispose()
            notes.append('карантин RAM уничтожен')
    except Exception:
        pass
    tmp = os.environ.get('TEMP') or os.environ.get('TMP')
    if tmp and os.path.isdir(tmp):
        try:
            for e in os.listdir(tmp):
                if APP_MARK in e.lower():
                    p = os.path.join(tmp, e)
                    try:
                        if os.path.isdir(fs.long_path(p)):
                            fs.delete_tree(p)
                        else:
                            fs.delete_file(p)
                        notes.append(f'удалён временный артефакт: {e}')
                    except OSError:
                        pass
        except OSError:
            pass
    return notes


def status_line(app):
    """Строка состояния для баннера: где живут данные программы.

    Определяет тип хранилища карантина (MemoryVault — RAM, иначе диск)
    и возвращает текст о zero-trace: настройки/карантин/бэкапы в RAM,
    файлы от себя программа не пишет.
    """
    vault = getattr(app, 'vault', None)
    kind = 'RAM' if type(vault).__name__ == 'MemoryVault' else 'диск'
    return (f'zero-trace: настройки/карантин/бэкапы в RAM ({kind}), '
            f'файлы программы не пишет, следов не оставляет')


def startup_integrity():
    """Проверка целостности собственных файлов по манифесту SHA-256.

    Возвращает (checked, problems) или None, если манифеста нет (исходная
    сборка). Используется как затвор при запуске: подменённый DeepClean
    работать не должен.
    """
    from core import integrity
    return integrity.verify_self()
