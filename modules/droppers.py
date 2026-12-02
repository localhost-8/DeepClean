import os
import time

from core import fs, winapi, winregapi
from core.consts import (COM_HIJACK_KEY, RUNONCE_EXEFILE_KEY, STARTUPAPPROVED_KEYS)
from core.model import ActionResult, Finding

NT = winapi.NT
USER_WRITABLE = ('\\temp\\', '\\appdata\\', '\\downloads\\', '\\public\\', '\\programdata\\')
DROPPER_SCRIPT_EXTS = ('.vbs', '.js', '.jse', '.vbe', '.hta', '.ps1', '.wsf', '.cmd', '.bat')


def _path_bad(p):
    """Проверить, указывает ли путь в перезаписываемый пользователем каталог.

    Разворачивает переменные окружения и ищет маркеры из USER_WRITABLE
    (temp, appdata, downloads, public, programdata). Возвращает True —
    типичный признак COM-хиджека.
    """
    low = os.path.normcase(os.path.expandvars(str(p or '')))
    return bool(low) and any(u in low for u in USER_WRITABLE)


def _startup_dirs(app):
    """Собрать каталоги автозагрузки и рабочих столов.

    Startup каждого профиля, общий Startup в PROGRAMDATA и Desktop
    (PUBLIC и профильные) — типичные места размещения скриптов-дропперов.
    """
    out = []
    for prof in app.expander.profile_paths():
        out.append(os.path.join(prof, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs',
                                'Startup'))
    env = app.expander.build()['env']
    if env.get('PROGRAMDATA'):
        out.append(os.path.join(env['PROGRAMDATA'], 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'))
    if env.get('PUBLIC'):
        out.append(os.path.join(env['PUBLIC'], 'Desktop'))
        for prof in app.expander.profile_paths():
            out.append(os.path.join(prof, 'Desktop'))
    return out


def _scan_startup_scripts(app, m, out):
    """Найти скрипты-дропперы в автозагрузке (M62).

    Ищет файлы с расширениями DROPPER_SCRIPT_EXTS (.vbs, .js, .hta,
    .ps1 и др.) в Startup/Desktop; помечает risk='high' с удалением
    через движок. Ошибки доступа к каталогам пропускаются.
    """
    for d in _startup_dirs(app):
        if not os.path.isdir(fs.long_path(d)):
            continue
        try:
            for e in os.scandir(fs.long_path(d)):
                if not e.is_file(follow_symlinks=False):
                    continue
                if os.path.splitext(e.name)[1].lower() in DROPPER_SCRIPT_EXTS:
                    out.append(Finding(module=m, kind='file', target=os.path.join(d, e.name), name=e.name,
                                       size=fs.fsize(e.path), risk='high', action='delete',
                                       detail='скрипт-дроппер в автозагрузке'))
        except OSError:
            continue


def _scan_runonce_exefile(m, out):
    """Проверить перехват RunOnce\\ExeFile (M62).

    Значение ExeFile в RUNONCE_EXEFILE_KEY легитимно только при
    запуске установки Windows; его наличие в обычной сессии — признак
    перехватчика (risk='high', удаление значения реестра).
    """
    try:
        data = str(winregapi.query_value(RUNONCE_EXEFILE_KEY, 'ExeFile') or '')
    except Exception:
        data = ''
    if data:
        out.append(Finding(module=m, kind='reg_value', target=f'{RUNONCE_EXEFILE_KEY}\\ExeFile', name='ExeFile',
                           risk='high', action='delete',
                           extra={'reg': {'key': RUNONCE_EXEFILE_KEY, 'name': 'ExeFile'}},
                           detail=f'перехват RunOnce\\ExeFile: {data[:100]}'))


def _scan_com_hijacks(m, out):
    """Найти COM-хиджеки в пользовательские каталоги (M62).

    Обходит CLSID-подключи COM_HIJACK_KEY (лимит 2000), проверяет
    InprocServer32/LocalServer32: сервер в temp/appdata/downloads —
    признак подмены COM (risk='high', удаление ключа реестра).
    """
    n = 0
    for sub in (winregapi.enum_keys(COM_HIJACK_KEY) or []):
        if n >= 2000:
            break
        base = f'{COM_HIJACK_KEY}\\{sub}'
        for sub2 in ('InprocServer32', 'LocalServer32'):
            key = f'{base}\\{sub2}'
            if not winregapi.key_exists(key):
                continue
            n += 1
            try:
                data = str(winregapi.query_value(key, '') or '')
            except Exception:
                continue
            if data and _path_bad(data):
                out.append(Finding(module=m, kind='reg_key', target=key, name=sub, risk='high', action='delete',
                                   extra={'reg': {'key': key}},
                                   detail=f'COM-хиджек {sub2} в пользовательский каталог: {data[:100]}'))
                break


def _scan_startup_approved(m, out):
    """Найти пустые остатки в StartupApproved (M62).

    Записи без данных в STARTUPAPPROVED_KEYS — хвосты удалённых
    элементов автозагрузки (risk='low'). Значения с флагами
    02/03 (включено/отключено) пропускаются как легитимные.
    """
    for key in STARTUPAPPROVED_KEYS:
        if not winregapi.key_exists(key):
            continue
        for name, _vt, data in (winregapi.enum_values(key) or []):
            raw = bytes(data) if isinstance(data, (bytes, bytearray)) else b''
            if raw[:4] == b'\x03\x00\x00\x00' or raw[:4] == b'\x02\x00\x00\x00':
                continue
            if not raw:
                out.append(Finding(module=m, kind='reg_value', target=f'{key}\\{name}', name=name, risk='low',
                                   action='delete', extra={'reg': {'key': key, 'name': name}},
                                   detail='пустая запись StartupApproved (остаток)'))


def scan_droppers(app):
    """Найти дропперы и элементы перехвата автозагрузки — list[Finding] (M62).

    Четыре проверки: скрипты в Startup/Desktop, перехват
    RunOnce\\ExeFile, COM-хиджеки и пустые StartupApproved. Только
    чтение; вне Windows — пустой список. Удаление — в clean_droppers.
    """
    m = 'M62'
    out = []
    if not NT:
        return out
    _scan_startup_scripts(app, m, out)
    _scan_runonce_exefile(m, out)
    _scan_com_hijacks(m, out)
    _scan_startup_approved(m, out)
    return out


def clean_droppers(app, findings):
    """Удалить найденные дропперы и вернуть ActionResult (M62).

    Все операции (файлы и ключи/значения реестра) выполняет движок
    app.engine.execute; модуль агрегирует счётчики done/failed/freed
    и собирает ошибки в errors. dry_run учитывается движком.
    """
    r = ActionResult(module='M62', name='Дропперы и загрузчики')
    r.started = time.time()
    for f in findings:
        r.total += 1
        try:
            st = app.engine.execute(f)
            status = st.get('status', 'done')
            r.done += 1 if status in ('done', 'dry') else 0
            r.failed += 0 if status in ('done', 'dry') else 1
            r.freed += st.get('freed', 0)
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {e}')
    r.finished = time.time()
    return r
