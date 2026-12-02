import os
import time

from core import fs, winapi
from core.model import Finding

NT = winapi.NT


def scan_hash_traces(app):
    """Найти следы запуска программ и истории команд — list[Finding] (M53).

    Проверяет Prefetch, RecentFileCache.bcf (кэш хэшей) и Amcache.hve
    (журнал приложений — risk='high', удаление по PFRO при перезагрузке),
    а также истории PowerShell и bash в профилях. Только чтение,
    удаление — движком по action.
    """
    m = 'M53'
    out = []
    env = app.expander.build()['env']
    if env.get('WINDIR') or env.get('SYSTEMROOT'):
        windir = env.get('WINDIR') or env.get('SYSTEMROOT')
        prefetch = os.path.join(windir, 'Prefetch')
        if os.path.isdir(fs.long_path(prefetch)):
            size, files, _, _ = fs.dir_size(prefetch, deadline=time.monotonic() + 30)
            if files:
                out.append(Finding(module=m, kind='dir', target=prefetch, name='Prefetch', size=size,
                                   count=files, risk='medium', action='delete',
                                   detail=f'хэш-следы запуска программ ({files} файлов *.pf)'))
        for p in (os.path.join(windir, 'AppCompat', 'Programs', 'RecentFileCache.bcf'),):
            if os.path.isfile(fs.long_path(p)):
                out.append(Finding(module=m, kind='file', target=p, name='RecentFileCache.bcf',
                                   size=fs.fsize(p), risk='medium', action='delete',
                                   detail='кэш хэшей запущенных программ'))
        for p in (os.path.join(windir, 'AppCompat', 'Programs', 'Amcache.hve'),):
            if os.path.isfile(fs.long_path(p)):
                out.append(Finding(module=m, kind='file', target=p, name='Amcache.hve', size=fs.fsize(p),
                                   risk='high', action='pending',
                                   detail='журнал приложений и хэшей — удаление при перезагрузке (PFRO)'))
    for prof in app.expander.profile_paths():
        ps_hist = os.path.join(prof, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'PowerShell', 'PSReadLine',
                               'ConsoleHost_history.txt')
        if os.path.isfile(fs.long_path(ps_hist)):
            out.append(Finding(module=m, kind='file', target=ps_hist, name='ConsoleHost_history.txt',
                               size=fs.fsize(ps_hist), risk='low', action='delete',
                               detail='история команд PowerShell'))
        bash_hist = os.path.join(prof, '.bash_history')
        if os.path.isfile(fs.long_path(bash_hist)):
            out.append(Finding(module=m, kind='file', target=bash_hist, name='.bash_history',
                               size=fs.fsize(bash_hist), risk='low', action='delete',
                               detail='история команд bash'))
    return out
