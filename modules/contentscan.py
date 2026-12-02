import os
import time

from core import contentscan as engine, expander, fs, winapi
from core.consts import (CONTENT_SCAN_EXTS, DEEP_PROGRAMDATA_SKIP, MAX_CONTENT_FILES, MAX_CONTENT_FINDINGS,
                         RTLO_CHAR)
from core.model import Finding
from core.scanutil import is_protected_dir

NT = winapi.NT
PROFILE_ZONE_SUBS = ('Downloads', 'Desktop', 'AppData/Local/Temp', 'AppData/Roaming', 'AppData/LocalLow')
PUBLIC_ZONE_SUBS = ('Downloads', 'Desktop', 'Documents')
KIND_TITLES = {
    'embedded_pe': 'встроенный EXE в документе/медиа',
    'danger_script': 'скрипт с индикаторами атаки',
    'exploit_marker': 'эксплойт-инструменты в содержимом',
    'lnk_dropper': 'ярлык-дроппер (скрипт-хост + кодирование)',
    'rtlo_name': 'RTLO-маскировка имени файла'
}


def _zone_roots(app):
    """Собрать «зоны риска» для сканирования содержимого файлов.

    Профильные подкаталоги (Downloads, Desktop, Temp и др.), Public,
    неслужебные подкаталоги ProgramData и Temp на фиксированных дисках.
    Защищённые каталоги отфильтровываются; возвращает только
    существующие пути.
    """
    roots = []
    for prof in app.expander.profile_paths():
        for sub in PROFILE_ZONE_SUBS:
            roots.append(os.path.join(prof, *sub.split('/')))
    env = app.expander.build()['env']
    pub = env.get('PUBLIC', '')
    if pub:
        for sub in PUBLIC_ZONE_SUBS:
            roots.append(os.path.join(pub, sub))
    pd = env.get('PROGRAMDATA', '')
    if pd:
        try:
            entries = list(os.scandir(fs.long_path(pd)))
        except OSError:
            entries = []
        for e in entries:
            try:
                if not e.is_dir(follow_symlinks=False) or fs.is_reparse(e):
                    continue
            except OSError:
                continue
            if e.name.lower() in DEEP_PROGRAMDATA_SKIP or is_protected_dir(e.path):
                continue
            roots.append(e.path)
    for drive in expander.fixed_drives() or []:
        for tname in ('Temp', 'tmp'):
            roots.append(os.path.join(drive, tname))
    return [r for r in roots if os.path.isdir(fs.long_path(r)) and not is_protected_dir(r)]


def scan_file_contents(app):
    """Проверить содержимое файлов на вредоносные индикаторы — list[Finding] (M73).

    Параллельно (8 воркеров) ищет встроенные EXE, опасные скрипты,
    эксплойт-маркеры, LNK-дропперы и RTLO-маскировку имён. Находки
    предлагаются на карантин (action='quarantine'); лимит
    MAX_CONTENT_FILES/MAX_CONTENT_FINDINGS и общий бюджет времени.
    Только чтение файлов.
    """
    m = 'M73'
    out = []
    budget = time.monotonic() + max(120, int(app.settings.get('scan_timeout_sec', 180)) * 2)
    roots = _zone_roots(app)
    files = []
    for p in engine.iter_targets(roots, max_depth=5, deadline=budget, max_files=MAX_CONTENT_FILES,
                                 exts=CONTENT_SCAN_EXTS):
        files.append(p)
        if len(files) >= MAX_CONTENT_FILES:
            break
    results = engine.map_files(files, engine.scan_file, workers=8, deadline=budget)

    def emit(p, kind, detail, risk):
        """Добавить Finding по файлу p с расшифровкой типа находки.

        Для RTLO-имён подставляет человекочитаемую пометку (RTLO)
        вместо управляющего символа; detail дополняется заголовком из
        KIND_TITLES.
        """
        if kind == 'rtlo_name':
            name = os.path.basename(p)
            clean = name.replace(RTLO_CHAR, '(RTLO)')
        else:
            clean = os.path.basename(p)
        out.append(Finding(module=m, kind='file', target=p, name=clean, size=fs.fsize(p), risk=risk,
                           action='quarantine', detail=KIND_TITLES.get(kind, kind) + ': ' + detail))
    seen = set()
    for p, (kind, detail, risk) in results:
        key = (str(p), kind)
        if key in seen or len(out) >= MAX_CONTENT_FINDINGS:
            continue
        seen.add(key)
        emit(p, kind, detail, risk)
    if len(out) >= MAX_CONTENT_FINDINGS:
        out.append(Finding(module=m, kind='info', target='', name='лимит', risk='low', action='report',
                           detail=f'достигнут лимит {MAX_CONTENT_FINDINGS} находок — повторите прогон'))
    return out
