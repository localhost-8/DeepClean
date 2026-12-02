import os
import time

from core import expander, fs, winapi
from core.consts import DOUBLE_EXT_DOCS, DOUBLE_EXT_EXEC, MASQUERADE_NAMES, PE_MAGIC
from core.model import Finding

NT = winapi.NT
MAX_FINDINGS = 4000
FILE_ATTR_HIDDEN = 0x2
FILE_ATTR_SYSTEM = 0x4
SYSTEM_DIRS = ('\\system32\\', '\\syswow64\\', '\\winsxs\\', '\\driverstore\\', '\\windows\\')


def _system_image(path):
    """Проверить, находится ли путь в системных каталогах Windows.

    Совпадение с SYSTEM_DIRS (system32, syswow64, winsxs, driverstore)
    плюс обязательное вхождение windows в пути. Используется,
    чтобы не помечать легитимные системные образы как маскировку.
    """
    low = os.path.normcase(str(path))
    return any(d in low for d in SYSTEM_DIRS) and '\\windows' in low


def _roots(app):
    """Собрать каталоги для поиска замаскированных файлов.

    Профильные AppData/Downloads/Desktop/Documents, PUBLIC,
    PROGRAMDATA и Temp/tmp на всех фиксированных дисках. Возвращает
    список путей-кандидатов (без проверки существования).
    """
    out = []
    for prof in app.expander.profile_paths():
        for sub in ('AppData/Local', 'AppData/Roaming', 'AppData/LocalLow', 'Downloads', 'Desktop',
                    'Documents'):
            out.append(os.path.join(prof, *sub.split('/')))
    env = app.expander.build()['env']
    if env.get('PUBLIC'):
        out.append(env['PUBLIC'])
    if env.get('PROGRAMDATA'):
        out.append(env['PROGRAMDATA'])
    for d in expander.fixed_drives():
        out.append(os.path.join(d, 'Temp'))
        out.append(os.path.join(d, 'tmp'))
    return out


def _is_double_ext(name):
    """Проверить двойное расширение вида документ+исполняемый.

    Ищет комбинации из DOUBLE_EXT_DOCS и DOUBLE_EXT_EXEC
    (например, .pdf.exe, .docx.scr) — классическая маскировка
    под документ. Возвращает True при совпадении.
    """
    low = name.lower()
    for doc in DOUBLE_EXT_DOCS:
        for exe in DOUBLE_EXT_EXEC:
            if low.endswith(doc + exe):
                return True
    return False


def _is_executable(p):
    """Проверить, является ли файл PE-исполняемым.

    Сначала фильтрует по расширению (.exe/.scr/.pif/.com), затем
    сверяет магические байты (PE_MAGIC) в начале файла. При ошибке
    чтения возвращает False — безопасный пропуск.
    """
    if not os.path.splitext(p)[1].lower().endswith(('.exe', '.scr', '.pif', '.com')):
        return False
    try:
        with open(fs.long_path(p), 'rb') as f:
            return f.read(2) == PE_MAGIC
    except OSError:
        return False


def scan_masquerade(app):
    """Найти замаскированные исполняемые файлы — list[Finding] (M65).

    Три признака: системные имена (MASQUERADE_NAMES) вне системных
    каталогов, двойные расширения и скрытые/системные PE-файлы.
    Все находки risk='high' с предложением карантина (action=
    'quarantine'); лимит MAX_FINDINGS и бюджет времени. Только чтение.
    """
    m = 'M65'
    out = []
    deadline = time.monotonic() + max(60, int(app.settings.get('scan_timeout_sec', 180)) * 2)
    for root in _roots(app):
        if len(out) >= MAX_FINDINGS or time.monotonic() > deadline:
            break
        if not os.path.isdir(fs.long_path(root)):
            continue
        for kind, p, sz in fs.iter_tree(root, max_depth=4, deadline=time.monotonic() + 45):
            if len(out) >= MAX_FINDINGS:
                continue
            if kind != 'file':
                continue
            name = os.path.basename(p)
            low = name.lower()
            if low in MASQUERADE_NAMES and not _system_image(p):
                out.append(Finding(module=m, kind='file', target=p, name=name, size=sz, risk='high',
                                   action='quarantine',
                                   detail=f'системное имя вне системного каталога: {p[:90]}'))
            elif _is_double_ext(name):
                out.append(Finding(module=m, kind='file', target=p, name=name, size=sz, risk='high',
                                   action='quarantine', detail='двойное расширение (маскировка под документ)'))
            elif _is_executable(p):
                try:
                    attr = getattr(os.stat(fs.long_path(p)), 'st_fileattributes', 0)
                except OSError:
                    attr = 0
                if attr & (FILE_ATTR_HIDDEN | FILE_ATTR_SYSTEM):
                    out.append(Finding(module=m, kind='file', target=p, name=name, size=sz, risk='high',
                                       action='quarantine', detail='скрытый исполняемый файл (H/S атрибуты)'))
    return out
