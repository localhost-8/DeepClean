import ctypes
import os
import time
from concurrent.futures import ThreadPoolExecutor

from core import fs, winapi
from core.consts import ADS_FINDINGS_MAX, ADS_MAX_FILES, ADS_ZONE_STREAMS
from core.model import ActionResult, Finding

NT = winapi.NT

if NT:
    # v3.8.4: явные прототипы FindFirstStreamW/FindNextStreamW. Без них
    # ctypes передавал HANDLE как 32-битный C int — на 64-битной Windows
    # старшие 32 бита аргумента оставались мусором, и FindNextStreamW из
    # рабочих потоков ронял процесс access violation («Windows fatal
    # exception» в логе тестов). restype=c_void_p возвращает полный HANDLE.
    _k = winapi.kernel32
    _k.FindFirstStreamW.restype = ctypes.c_void_p
    _k.FindFirstStreamW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint,
                                    ctypes.c_void_p, ctypes.c_uint]
    _k.FindNextStreamW.restype = ctypes.c_int
    _k.FindNextStreamW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]


class FIND_STREAM_DATA(ctypes.Structure):
    """Структура WIN32_FIND_STREAM_DATA для FindFirstStreamW.

    Содержит имя альтернативного потока NTFS (name)
    и его размер в байтах (size).
    """

    _fields_ = [('name', ctypes.c_wchar * 296), ('size', ctypes.c_longlong)]


def _streams(path):
    """Перечислить альтернативные потоки NTFS-файла через FindFirstStreamW.

    Возвращает список пар (имя потока, размер). На не-Windows или при
    ошибке WinAPI возвращает пустой список, исключения подавляются.
    v3.7.4: дескриптор поиска закрывается FindClose — раньше вызывалась
    несуществующая kernel32.FindCloseHandle (AttributeError внутри
    finally), из-за чего каждый просмотренный файл УТЕКАЛ дескриптором
    (при скане десятков тысяч файлов это исчерпание таблицы дескрипторов).
    """

    out = []
    if not NT:
        return out
    try:
        k = winapi.kernel32
        data = FIND_STREAM_DATA()
        h = k.FindFirstStreamW(fs.long_path(path), 0, ctypes.byref(data), 0)
        if not h or h == 0xFFFFFFFFFFFFFFFF:
            return out
        try:
            out.append((data.name, data.size))
            while k.FindNextStreamW(h, ctypes.byref(data)):
                out.append((data.name, data.size))
        finally:
            k.FindClose(h)
    except Exception:
        pass
    return out


def _streams_clean(path):
    """Получить содержательные ADS-потоки файла, отфильтрованные от шума.

    Убирает пустое имя и поток данных по умолчанию (::$DATA); возвращает
    список пар (имя_в_нижнем_регистре, размер) для находок M67.
    """
    out = []
    for sname, ssize in _streams(path):
        sname_l = sname.lstrip(':').split(':')[0].lower()
        if not sname_l or sname_l == '::$data' or sname == '::':
            continue
        out.append((sname_l, ssize))
    return out


def _roots(app):
    """Собрать каталоги пользователя для поиска ADS.

    Берёт Downloads, Desktop, Documents, Temp и Roaming из каждого
    профиля, плюс общий PUBLIC/Downloads. Возвращает список путей.
    """
    out = []
    for prof in app.expander.profile_paths():
        for sub in ('Downloads', 'Desktop', 'Documents', 'AppData/Local/Temp', 'AppData/Roaming'):
            out.append(os.path.join(prof, *sub.split('/')))
    env = app.expander.build()['env']
    if env.get('PUBLIC'):
        out.append(os.path.join(env['PUBLIC'], 'Downloads'))
    return out


def _scan_workers(app):
    """Число потоков перечисления ADS: подбор автопилота, 2-8."""
    try:
        return max(2, min(8, int(getattr(app, 'scan_workers', 0) or 4)))
    except Exception:
        return 4


def scan_ads(app):
    """Сканировать пользовательские каталоги на скрытые потоки NTFS ADS.

    v3.7 СКОРОСТЬ: перечисление потоков идёт ПАРАЛЛЕЛЬНО пулом потоков
    (FindFirstStreamW потокобезопасен) — на каталогах с десятками тысяч
    файлов скан быстрее в разы. v3.7 RAM: находки АГРЕГИРОВАНЫ по файлам
    (один файл = одна находка со списком потоков) и ограничены
    ADS_FINDINGS_MAX с приоритетом опасных (не-Zone) потоков; остаток
    честно отражается в сводной находке и обрабатывается следующими
    прогонами по мере удаления верхушки. Только чтение; только Windows.
    """
    m = 'M67'
    if not NT:
        return []
    deadline = time.monotonic() + max(60, int(app.settings.get('scan_timeout_sec', 180)))

    # 1) быстрый обход: собрать список файлов-кандидатов (границы те же).
    files = []
    for root in _roots(app):
        if len(files) >= ADS_MAX_FILES or time.monotonic() > deadline:
            break
        if not os.path.isdir(fs.long_path(root)):
            continue
        for kind, p, _sz in fs.iter_tree(root, max_depth=4, deadline=time.monotonic() + 60):
            if kind != 'file':
                continue
            files.append(p)
            if len(files) >= ADS_MAX_FILES:
                break

    # 2) параллельное перечисление потоков: файл -> [(имя, размер)].
    per_file = {}
    if files:
        def work(p):
            """Перечислить потоки одного файла в рабочем потоке."""
            try:
                return p, _streams_clean(p)
            except Exception:
                return p, []

        with ThreadPoolExecutor(max_workers=_scan_workers(app)) as ex:
            for p, streams in ex.map(work, files):
                if streams:
                    per_file[p] = streams

    # 3) агрегированные находки: файл -> ОДНА находка; опасные первыми.
    def file_risk(streams):
        """Риск файла по потокам: не-Zone непустой поток — medium."""
        for name, size in streams:
            if name not in ADS_ZONE_STREAMS and size > 0:
                return 1
        return 0

    ordered = sorted(per_file.items(), key=lambda kv: -file_risk(kv[1]))
    out = []
    shown_streams = 0
    hidden_streams = 0
    hidden_files = 0
    for p, streams in ordered:
        if len(out) >= ADS_FINDINGS_MAX:
            hidden_files += 1
            hidden_streams += len(streams)
            continue
        shown_streams += len(streams)
        zone = [s for s in streams if s[0] in ADS_ZONE_STREAMS]
        other = [s for s in streams if s[0] not in ADS_ZONE_STREAMS]
        size = sum(s[1] for s in streams)
        if other:
            names = ', '.join(s[0] for s in other[:4]) + (' …' if len(other) > 4 else '')
            detail = (f'скрытые потоки ({names}) — возможный контейнер вредоносных данных; '
                      f'всего потоков: {len(streams)}')
            risk = 'medium'
        else:
            detail = (f'зона-маркер загрузки из интернета (иногда читается эксплойтами); '
                      f'всего потоков: {len(streams)}')
            risk = 'low'
        out.append(Finding(module=m, kind='ads', target=p, name='ADS: ' + os.path.basename(p)[:40],
                           size=size, count=len(streams), risk=risk, action='ads_delete',
                           extra={'file': p, 'streams': [s[0] for s in streams]},
                           detail=detail))
    if hidden_files:
        out.append(Finding(module=m, kind='ads_summary', target='ads', name='ADS: сводка',
                           size=0, count=hidden_streams, risk='low', action='report',
                           detail=f'показаны первые {ADS_FINDINGS_MAX} файлов по убыванию риска; '
                                  f'ещё {hidden_streams} потоков в {hidden_files} файлах будут '
                                  'обработаны следующими прогонами по мере удаления верхушки'))
    if out and len(out) > 1:
        out.insert(0, Finding(module=m, kind='ads_total', target='ads', name='ADS: итог скана',
                              size=sum(f.size for f in out), count=shown_streams, risk='low',
                              action='report',
                              detail=f'файлов с ADS: {len(per_file)} · потоков: {shown_streams} · '
                                     'скан параллельный (v3.7), RAM-агрегация по файлам'))
    return out


def _delete_stream(file, stream):
    """Удалить одиночный ADS-поток файла через os.remove.

    Возвращает True при успехе, False при OSError (файл занят,
    нет прав или поток уже отсутствует).
    """
    try:
        os.remove(fs.long_path(f'{file}:{stream}'))
        return True
    except OSError:
        return False


def clean_ads(app, findings):
    """Удалить найденные ADS-потоки и вернуть ActionResult (module='M67').

    v3.7: удаления выполняются ПАРАЛЛЕЛЬНО пулом потоков (независимые
    файлы, os.remove потокобезопасен) — тысячи потоков удаляются за
    секунды вместо минут. dry_run только считает операции.
    """
    r = ActionResult(module='M67', name='Альтернативные потоки NTFS (ADS)')
    r.started = time.time()
    todo = []
    for f in findings:
        if f.action != 'ads_delete':
            continue
        file = f.extra.get('file', '')
        for stream in f.extra.get('streams', []) or [f.extra.get('stream', '')]:
            if file and stream:
                todo.append((f, file, stream))
    r.total = len(todo)
    if app.dry_run or not todo:
        r.done = len(todo)
        r.finished = time.time()
        return r

    def work(item):
        """Удалить один поток; возвращает (размер, ок)."""
        f, file, stream = item
        return f.size, _delete_stream(file, stream)

    with ThreadPoolExecutor(max_workers=_scan_workers(app)) as ex:
        for size, ok in ex.map(work, todo):
            if ok:
                r.done += 1
                r.freed += size
            else:
                r.failed += 1
    r.finished = time.time()
    return r
