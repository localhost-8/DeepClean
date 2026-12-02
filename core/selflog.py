"""Скрытый лог самосборки DeepClean (zero-trace, v3.8.13).

До главного меню программа собирает и проверяет себя: распаковка
защищённого контейнера ядра (deepclean_data.dat), целостность файлов,
среда выполнения, права, привязка к устройству, диски, модули. Весь этот
след пишется в СКРЫТЫЙ временный лог (deepclean_assembly_*.log в TEMP) и
ВСЕГДА стирается после завершения: перезапись случайными байтами +
удаление. На консоль стартовая зона не печатает ничего (тихий запуск),
критические уведомления (запрос UAC, отказ под отладчиком) проходят
сквозь скрытый лог наружу. atexit-заметщик подчищает логи упавших
запусков старше суток — на диске не остаётся ничего.

Контракт для тестов (герметичность на любой ОС): startup_log(keep=...)
захватывает sys.stdout в файл; note/step пишут строки; sweep_stale
удаляет только забытые логи; повторный вход (вложенный контекст)
использует уже открытый файл и не ломает внешний.
"""

import atexit
import os
import sys
import tempfile
import time

PREFIX = 'deepclean_assembly_'
SUFFIX = '.log'
_STALE_SEC = 86400          # сутки: старше — забытый лог упавшего запуска
_KEEP_ENV = 'DEEPCLEAN_KEEP_SELFLOG'
_DIR_ENV = 'DEEPCLEAN_SELFLOG_DIR'

# Критические уведомления, которые проходят сквозь скрытый лог на консоль.
_PASS_THROUGH_MARKS = ('Запрошено повышение прав', 'ОТКАЗ:')

_STATE = {'path': '', 'handle': None, 'saved': None}


def temp_dir():
    """Каталог скрытого лога (переопределяется тестами через env)."""
    return os.environ.get(_DIR_ENV) or tempfile.gettempdir()


def active():
    """Открыт ли сейчас скрытый лог самосборки."""
    return _STATE['handle'] is not None


def path():
    """Путь текущего скрытого лога или ''."""
    return _STATE['path']


def note(text):
    """Записать строку в скрытый лог самосборки (если открыт).

    На консоль НИЧЕГО не печатает — это скрытый след самосборки.
    Возвращает True, если строка записана.
    """
    h = _STATE['handle']
    if h is None:
        return False
    try:
        h.write(str(text).rstrip('\n') + '\n')
        h.flush()
    except OSError:
        pass
    return True


def step(text):
    """Шаг самосборки с отметкой времени — в скрытый лог."""
    return note('[самосборка ' + time.strftime('%H:%M:%S') + '] ' + str(text))


def read(path=None):
    """Прочитать лог (для отладки/тестов с keep=True). RAM-only."""
    p = path or _STATE['path']
    if not p or not os.path.isfile(p):
        return ''
    try:
        with open(p, encoding='utf-8', errors='replace') as fh:
            return fh.read()
    except OSError:
        return ''


def wipe_file(path):
    """Zero-trace удаление файла: перезапись случайными байтами + unlink."""
    try:
        size = os.path.getsize(path)
        if size:
            with open(path, 'rb+') as fh:
                fh.write(os.urandom(size))
                fh.flush()
                os.fsync(fh.fileno())
    except OSError:
        pass
    try:
        os.remove(path)
    except OSError:
        pass


def sweep_stale(max_age_sec=_STALE_SEC, directory=None):
    """Удалить забытые логи самосборки старше max_age_sec (краш процесса).

    Возвращает список удалённых путей. По умолчанию — системный TEMP,
    env-переопределение игнорируется (заметщик чистит только своё).
    """
    import glob
    d = directory if directory is not None else tempfile.gettempdir()
    now = time.time()
    removed = []
    try:
        candidates = glob.glob(os.path.join(d, PREFIX + '*' + SUFFIX))
    except OSError:
        return removed
    for p in candidates:
        try:
            if now - os.path.getmtime(p) > max_age_sec:
                wipe_file(p)
                removed.append(p)
        except OSError:
            continue
    return removed


class _Redirect:
    """sys.stdout -> только скрытый лог; консоль стартовой зоны молчит.

    Критические уведомления (запрос UAC, отказ под отладчиком) дублируются
    на настоящий stdout — пользователь обязан их видеть.
    """

    def __init__(self, handle, saved):
        self._h = handle
        self._saved = saved

    def write(self, s):
        try:
            self._h.write(s)
            self._h.flush()
        except OSError:
            pass
        if s and any(m in s for m in _PASS_THROUGH_MARKS):
            try:
                self._saved.write(s)
                self._saved.flush()
            except Exception:
                pass
        return len(s)

    def flush(self):
        try:
            self._h.flush()
        except OSError:
            pass

    def isatty(self):
        return False

    @property
    def encoding(self):
        return 'utf-8'

    @property
    def errors(self):
        return 'replace'

    def readable(self):
        return False

    def writable(self):
        return True

    def seekable(self):
        return False

    def fileno(self):
        raise OSError('selflog: скрытый лог без файлового дескриптора консоли')

    def writelines(self, lines):
        for ln in lines:
            self.write(ln)


class startup_log:
    """Контекст скрытого лога самосборки (v3.8.13).

    with selflog.startup_log() as p:
        print(...)          # уходит в скрытый лог, не на консоль
    # файл p перезаписан случайными байтами и удалён (zero-trace)

    keep=True (или env DEEPCLEAN_KEEP_SELFLOG) оставляет лог для отладки.
    Повторный вход внутри активного контекста — no-op (тот же файл):
    обёртки на двух уровнях не создают второй лог и не рвут внешний.
    """

    def __init__(self, keep=None):
        self.keep_req = keep
        self.nested = False
        self.path = ''

    def __enter__(self):
        if active():
            self.nested = True
            self.path = _STATE['path']
            return self.path
        keep = self.keep_req
        if keep is None:
            try:
                keep = bool(os.environ.get(_KEEP_ENV))
            except OSError:
                keep = False
        self.keep = bool(keep)
        import secrets
        p = os.path.join(temp_dir(), PREFIX + str(os.getpid()) + '_'
                         + secrets.token_hex(4) + SUFFIX)
        try:
            h = open(p, 'w', encoding='utf-8', errors='replace')
        except OSError:
            # скрытый лог не обязан существовать: стартовая зона работает и так
            self.nested = True
            self.path = ''
            return ''
        self.path = p
        _STATE.update(path=p, handle=h, saved=sys.stdout)
        sys.stdout = _Redirect(h, _STATE['saved'])
        note('DeepClean — скрытый лог самосборки (zero-trace): стирается сразу после работы.')
        note('Сборка себя: распаковка ядра и полная проверка — '
             + time.strftime('%Y-%m-%d %H:%M:%S') + ', pid ' + str(os.getpid()))
        return p

    def __exit__(self, exc_type, exc, tb):
        if self.nested or not self.path:
            return False
        h = _STATE['handle']
        saved = _STATE['saved']
        try:
            note('Самосборка завершена — скрытый лог стирается, на консоли только меню.')
        except Exception:
            pass
        try:
            sys.stdout = saved
        finally:
            _STATE.update(path='', handle=None, saved=None)
            try:
                h.flush()
                h.close()
            except OSError:
                pass
            if self.keep:
                try:
                    print('Лог самосборки сохранён: ' + self.path)
                except Exception:
                    pass
            else:
                wipe_file(self.path)
        return False


def _atexit_cleanup():
    """Последний рубеж: упавший запуск не оставляет лог на диске."""
    try:
        if active():
            h = _STATE['handle']
            p = _STATE['path']
            try:
                h.flush()
                h.close()
            except Exception:
                pass
            _STATE.update(path='', handle=None, saved=None)
            if p:
                wipe_file(p)
    except Exception:
        pass
    try:
        sweep_stale(directory=tempfile.gettempdir())
    except Exception:
        pass


atexit.register(_atexit_cleanup)
