import os
import time

from core import expander, fs, scanutil, winapi
from core.consts import ERR_LOG_AGE_DAYS
from core.model import Finding

NT = winapi.NT


def _roots(app):
    """Собрать каталоги системных журналов с их масками и описаниями.

    Windows\\Logs (CBS, DISM, MoSetup), Panther, setupapi-остатки
    в inf и Panther от незавершённых обновлений ($WINDOWS.~BT).
    Возвращает список (путь, маски_файлов, описание).
    """
    env = app.expander.build()['env']
    out = []
    windir = env.get('WINDIR') or env.get('SYSTEMROOT') or r'C:\Windows'
    out.append((os.path.join(windir, 'Logs', 'CBS'), ('*.log', '*.cab'), 'журнал обслуживания компонентов'))
    out.append((os.path.join(windir, 'Logs', 'DISM'), ('*.log', '*.etl'), 'журнал DISM'))
    out.append((os.path.join(windir, 'Logs', 'MoSetup'), ('*.log', '*.txt', '*.etl'), 'журнал обновления'))
    out.append((os.path.join(windir, 'Panther'), ('*.log', '*.txt', '*.xml', '*.ini'), 'следы установки ОС'))
    out.append((os.path.join(windir, 'inf'), ('setupapi*.old', 'setupapi.err', 'setupapi.bak'),
                'старые журналы драйверов'))
    for d in expander.fixed_drives():
        bt = os.path.join(d, '$WINDOWS.~BT', 'Sources', 'Panther')
        if bt not in [o[0] for o in out]:
            out.append((bt, ('*.log', '*.txt', '*.xml'), 'остатки установки обновления'))
    return out


def scan_error_logs(app):
    """Найти старые журналы ошибок и дампы — list[Finding] (M70).

    Через scanutil.scan_files ищет журналы старше ERR_LOG_AGE_DAYS
    дней (risk='low', delete). Отдельно проверяет Memory.dmp —
    полный дамп ядра (risk='medium', может содержать пароли из
    памяти). Только чтение, удаление — движком.
    """
    m = 'M70'
    out = []
    env = app.expander.build()['env']
    windir = env.get('WINDIR') or env.get('SYSTEMROOT') or r'C:\Windows'
    for root, patterns, note in _roots(app):
        out.extend(scanutil.scan_files(app, m, [root], patterns=patterns, min_age_days=ERR_LOG_AGE_DAYS,
                                       risk='low', action='delete', detail_prefix=note))
    dumps = [os.path.join(windir, 'Memory.dmp'), os.path.join(windir, 'Logs', 'waasmediaagent')]
    for p in ('Memory.dmp',):
        full = os.path.join(windir, p)
        if fs.is_file(full):
            out.append(Finding(module=m, kind='file', target=full, name=p, size=fs.fsize(full), risk='medium',
                               action='delete', detail='полный дамп памяти ядра (содержит пароли в памяти)'))
    return out
