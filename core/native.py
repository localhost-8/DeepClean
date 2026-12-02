import ctypes
import os

from core import winapi

NT = winapi.NT
_dll = None
tried = False


def _load():
    """Однократно загрузить deepclean_native.dll и настроить прототипы функций.

    Ищет native/deepclean_native.dll относительно корня проекта; при успехе
    настраивает argtypes/restype для dc_dir_size и dc_delete_tree. Повторные
    вызовы возвращают кэшированный результат (флаг tried). Вне NT или при
    отсутствии/повреждённой DLL — None.
    """
    global _dll, tried
    if tried:
        return _dll
    tried = True
    if not NT:
        return None
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    candidates = [
        os.path.join(here, 'native', 'deepclean_native.dll'),
        os.path.join(here, 'deepclean_native.dll'),
    ]
    for path in candidates:
        if os.path.isfile(path):
            try:
                _dll = ctypes.CDLL(path)
                _dll.dc_dir_size.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_ulonglong),
                                             ctypes.POINTER(ctypes.c_ulonglong), ctypes.c_ulonglong]
                _dll.dc_dir_size.restype = ctypes.c_ulonglong
                _dll.dc_delete_tree.argtypes = [ctypes.c_wchar_p]
                _dll.dc_delete_tree.restype = ctypes.c_int
                return _dll
            except OSError:
                continue
    return None


def available():
    """Проверить доступность нативной DLL (результат _load).

    Возвращает True, если библиотека загружена и функции настроены.
    """
    return _load() is not None


def dir_size_native(path, deadline_ms=120000):
    """Посчитать размер каталога нативной dc_dir_size с дедлайном (мс).

    Возвращает (total, files, dirs) через out-параметры ctypes либо None,
    если DLL недоступна. В отличие от Python-обхода не даёт признака усечения.
    """
    d = _load()
    if not d:
        return None
    files = ctypes.c_ulonglong(0)
    dirs = ctypes.c_ulonglong(0)
    total = d.dc_dir_size(str(path), ctypes.byref(files), ctypes.byref(dirs), deadline_ms)
    return total, files.value, dirs.value
