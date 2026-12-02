import ctypes
import os
import shutil
import stat
import time

from core import winapi
from core.winapi import NT, long_path, is_reparse

MAX_FILES_PER_DIR = 200000
MAX_DEPTH = 48


class FsError(Exception):
    """Исключение файловых операций DeepClean (обёртка над сбоями доступа).

    Используется вызывающими модулями для единообразной обработки ошибок fs.
    """
    pass


def exists(p):
    """Проверить существование пути p с поддержкой длинных путей Windows.

    Оборачивает os.path.exists(long_path(p)). Возвращает bool.
    """
    return os.path.exists(long_path(p))


def is_dir(p):
    """Проверить, что p — каталог (через long_path).

    Возвращает bool; симлинки на каталоги также дают True (os.path.isdir).
    """
    return os.path.isdir(long_path(p))


def is_file(p):
    """Проверить, что p — обычный файл (через long_path).

    Возвращает bool; в Windows каталоги не считаются файлами.
    """
    return os.path.isfile(long_path(p))


def fsize(p):
    """Вернуть размер файла p в байтах, 0 при ошибке доступа.

    OSError (отсутствие файла, нет прав) изолируется нулём.
    """
    try:
        return os.path.getsize(long_path(p))
    except OSError:
        return 0


def file_mtime(p):
    """Вернуть время модификации файла p (UNIX-time), 0.0 при ошибке.

    Ошибки доступа изолируются, чтобы не ломать сортировки по возрасту.
    """
    try:
        return os.path.getmtime(long_path(p))
    except OSError:
        return 0.0


def iter_tree(root, max_depth=MAX_DEPTH, max_files=MAX_FILES_PER_DIR, deadline=None):
    """Итератор обхода дерева root с защитами от zip-бомб и слишком глубоких путей.

    yield'ит кортежи (kind, path, size): 'file', 'dir', 'link' (репарсы/симлинки),
    'bomb' (превышен max_files в каталоге) и 'deep' (глубже max_depth). Ошибки
    scandir/stat изолируются; уважает deadline (monotonic).
    """
    root = str(root)
    stack = [(root, 0)]
    nfiles = 0
    while stack:
        cur, depth = stack.pop()
        if deadline and time.monotonic() > deadline:
            return
        try:
            it = os.scandir(long_path(cur))
        except OSError:
            continue
        with it:
            cnt = 0
            for e in it:
                cnt += 1
                if cnt > max_files:
                    yield ('bomb', os.path.join(cur, e.name), 0)
                    continue
                full = os.path.join(cur, e.name)
                try:
                    if is_reparse(e) or os.path.islink(e.path):
                        yield ('link', full, 0)
                    elif e.is_dir(follow_symlinks=False):
                        if depth < max_depth:
                            stack.append((full, depth + 1))
                            yield ('dir', full, 0)
                        else:
                            yield ('deep', full, 0)
                    elif e.is_file(follow_symlinks=False):
                        nfiles += 1
                        try:
                            sz = e.stat(follow_symlinks=False).st_size
                        except OSError:
                            sz = 0
                        yield ('file', full, sz)
                except OSError:
                    continue


def dir_size(path, deadline=None, max_files=MAX_FILES_PER_DIR, max_depth=MAX_DEPTH):
    """Посчитать суммарный размер, число файлов и каталогов в path.

    Для файла — сразу (размер, 1, 0, False). Использует iter_tree; флаг truncated
    ставится при обнаружении 'bomb'/'deep'. Возвращает кортеж (total, files, dirs, truncated).
    """
    total = 0
    files = 0
    dirs = 0
    truncated = False
    if is_file(path):
        return fsize(path), 1, 0, False
    for kind, p, sz in iter_tree(path, max_depth, max_files, deadline):
        if kind in ('bomb', 'deep'):
            truncated = True
        elif kind == 'file':
            total += sz
            files += 1
        elif kind == 'dir':
            dirs += 1
    return total, files, dirs, truncated


def oldest_time(path):
    """Вернуть минимальное из времён доступа и модификации path.

    При ошибке stat возвращает текущее время (элемент считается 'свежим',
    чтобы не удалять по возрасту).
    """
    lp = long_path(path)
    try:
        st = os.stat(lp)
        return min(st.st_atime, st.st_mtime)
    except OSError:
        return time.time()


def _chmod_writable(p):
    """Выставить права на чтение/запись/исполнение для p (S_IWRITE|S_IREAD|S_IEXEC).

    Нужно для снятия read-only атрибута в Windows перед удалением; OSError
    изолируется, возвращает bool успеха.
    """
    try:
        os.chmod(long_path(p), stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
        return True
    except OSError:
        return False


def delete_file(p):
    """Удалить файл p с ретраем и снятием read-only (long_path).

    При PermissionError сначала _chmod_writable; прочие OSError дают повторную
    попытку os.remove. Возвращает True только при фактическом удалении.
    """
    lp = long_path(p)
    try:
        os.remove(lp)
        return True
    except PermissionError:
        _chmod_writable(p)
        try:
            os.remove(lp)
            return True
        except OSError:
            return False
    except OSError:
        try:
            os.remove(lp)
            return True
        except OSError:
            return False


def delete_tree(p):
    """Рекурсивно удалить каталог p снизу вверх (файлы, затем каталоги).

    Ссылки и репарсы удаляются как файлы (delete_file); при PermissionError на
    каталог повтор после снятия read-only. Возвращает True, если удалено без сбоев,
    False — при хотя бы одной неудаче.
    """
    if is_reparse(p) or os.path.islink(str(p)):
        return delete_file(p)
    lp = long_path(p)
    ok = True
    for dirpath, dirnames, filenames in os.walk(lp, topdown=False, followlinks=False):
        for f in filenames:
            if not delete_file(os.path.join(dirpath, f)):
                ok = False
        for d in dirnames:
            try:
                os.rmdir(os.path.join(dirpath, d))
            except OSError:
                _chmod_writable(os.path.join(dirpath, d))
                try:
                    os.rmdir(os.path.join(dirpath, d))
                except OSError:
                    ok = False
    try:
        os.rmdir(lp)
    except OSError:
        _chmod_writable(p)
        try:
            os.rmdir(lp)
        except OSError:
            ok = False
    return ok


def move(src, dst):
    """Переместить файл или каталог src в dst с созданием родительских каталогов.

    Сначала пробуется os.rename; при неудаче — copy+delete (copyfile для файлов,
    copytree с сохранением симлинков для каталогов). Возвращает bool; OSError — False.
    """
    os.makedirs(os.path.dirname(long_path(dst)), exist_ok=True)
    s = long_path(src)
    d = long_path(dst)
    try:
        os.rename(s, d)
        return True
    except OSError:
        pass
    if is_file(src):
        try:
            shutil.copyfile(s, d)
            delete_file(src)
            return True
        except OSError:
            return False
    try:
        shutil.copytree(s, d, symlinks=True)
        delete_tree(src)
        return True
    except OSError:
        return False


def secure_wipe(p, passes=1):
    """Безопасно затереть файл p нулями (passes проходов) и удалить его.

    Пишет нули блоками по 64 КБ, обрезает файл до 0 и удаляет через delete_file.
    Не для файлов — сразу delete_file; ошибки записи изолируются, удаление выполняется всегда.
    """
    lp = long_path(p)
    if not os.path.isfile(lp):
        return delete_file(p)
    size = fsize(p)
    try:
        with open(lp, 'r+b') as f:
            for _ in range(passes):
                f.seek(0)
                left = size
                chunk = b'\x00' * 65536
                while left > 0:
                    n = min(65536, left)
                    f.write(chunk[:n])
                    left -= n
            f.truncate(0)
        os.chmod(lp, stat.S_IWRITE)
    except OSError:
        pass
    return delete_file(p)


def hardlink(src, dst):
    """Создать жёсткую ссылку dst на файл src (кроссплатформенно).

    На NT — CreateHardLinkW (ctypes) с проверкой кода возврата, на POSIX —
    os.link. Успех подтверждается os.path.exists(dst). При OSError — False.
    """
    try:
        if NT:
            k = winapi.kernel32
            if not k.CreateHardLinkW(long_path(dst), long_path(src), None):
                return False
        else:
            os.link(long_path(src), long_path(dst))
        return os.path.exists(long_path(dst))
    except OSError:
        return False


def take_ownership(p):
    """Забрать владение объектом p через SetNamedSecurityInfoW (SID Administrators).

    Работает только на NT и требует прав; создаёт SID S-1-5-32-544
    (AllocateAndInitializeSid) и назначает владельцем. Возвращает bool; любые
    ошибки изолируются как False.
    """
    if not NT:
        return False
    try:
        from ctypes import Structure, byref, c_ubyte, c_void_p, c_ulong
        class SID_AUTH(Structure):
            """Структура SID_IDENTIFIER_AUTHORITY (6 байт) для NT-авторитета.

            Значение (0,0,0,0,0,5) соответствует SECURITY_NT_AUTHORITY.
            """
            _fields_ = [('Value', c_ubyte * 6)]
        nt_auth = SID_AUTH((0, 0, 0, 0, 0, 5))
        k = winapi.kernel32
        a = winapi.advapi32
        sid = c_void_p()
        if not k.AllocateAndInitializeSid(byref(nt_auth), 2, 32, 544, 0, 0, 0, 0, 0, 0, byref(sid)):
            return False
        try:
            a.SetNamedSecurityInfoW(str(p), 1, 1, sid, None, None, None)
        finally:
            k.FreeSid(sid)
        return True
    except Exception:
        return False


def is_locked(p):
    """Проверить, заблокирован ли файл p, попыткой открыть на чтение-запись.

    OSError при открытии трактуется как блокировка (True); дескриптор всегда
    закрывается в finally. Возвращает bool.
    """
    fd = None
    try:
        fd = os.open(long_path(p), os.O_RDWR)
        return False
    except OSError:
        return True
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def disk_map():
    """Собрать карту использования дисков: буква -> shutil.disk_usage.

    На NT перебирает все буквы A-Z с существующими корнями; на POSIX — корень '/'.
    Ошибки disk_usage отдельных дисков изолируются. Возвращает словарь.
    """
    out = {}
    if NT:
        import string
        for letter in string.ascii_uppercase:
            root = f'{letter}:\\'
            if os.path.exists(root):
                try:
                    out[letter] = shutil.disk_usage(root)
                except OSError:
                    pass
    else:
        out['/'] = shutil.disk_usage('/')
    return out


def drive_of(path):
    """Определить диск пути path: букву в верхнем регистре (NT) или '/'.

    Если путь не начинается с 'X:' (UNC и др.), на NT возвращается 'C'.
    """
    p = os.path.abspath(str(path))
    if NT:
        return p[0].upper() if len(p) > 1 and p[1] == ':' else 'C'
    return '/'
