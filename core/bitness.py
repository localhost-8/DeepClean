"""Разрядность платформы и честные системные пути (v3.8.0, 32/64-бит).

Зачем: 32-битный DeepClean на 64-битной Windows видит «System32» через
редиректор WOW64 (фактически SysWOW64). Проверки «csrss.exe обязан жить
в System32» обязаны смотреть в НАСТОЯЩИЙ System32 — иначе честный
системный файл считается фейком или наоборот. Тот же принцип у
реестра (обе ветки Uninstall читаются через KEY_WOW64_64KEY/32KEY) и у
анализатора приложений (битность каждого бинарника важна для картины).

Всё — чистая стандартная библиотека (requirements.txt: обязательных
зависимостей нет), чтение состояния только локальное.
"""

import os
import sys

from core import winapi

NT = winapi.NT

PROCESSOR_ARCH = {0: 'x86', 5: 'arm', 6: 'ia64', 9: 'x64', 12: 'arm64',
                  13: 'arm64ec', 14: 'riscv32', 15: 'riscv64', 16: 'loongarch64'}

_ENV_ARCH = {'AMD64': 'x64', 'x86': 'x86', 'ARM64': 'arm64', 'IA64': 'ia64'}


def _kernel_system_info_arch():
    """Прочитать архитектуру через GetNativeSystemInfo (ОС, не процесс).

    Возвращает код PROCESSOR_ARCHITECTURE_* или None (не-Windows,
    экспорт недоступен, ошибка вызова).
    """
    if not NT or winapi.kernel32 is None:
        return None
    try:
        import ctypes
        buf = ctypes.create_string_buffer(48)  # SYSTEM_INFO (48 байт FPO)
        winapi.kernel32.GetNativeSystemInfo(ctypes.byref(buf))
        return int.from_bytes(buf.raw[:2], 'little')
    except (AttributeError, OSError, ValueError):
        return None


def os_arch():
    """Архитектура ОС: 'x86'/'x64'/'arm64'/... ('unknown' — не определить).

    Приоритет: GetNativeSystemInfo (честная архитектура железа+ОС),
    затем PROCESSOR_ARCHITEW6432 (32-битный процесс на 64-битной ОС),
    затем PROCESSOR_ARCHITECTURE. На не-Windows — по uname машины.
    """
    code = _kernel_system_info_arch()
    if code is not None:
        return PROCESSOR_ARCH.get(code, 'unknown')
    wow = os.environ.get('PROCESSOR_ARCHITEW6432', '')
    if wow:
        return _ENV_ARCH.get(wow, wow.lower())
    env = os.environ.get('PROCESSOR_ARCHITECTURE', '')
    if env:
        return _ENV_ARCH.get(env, env.lower())
    try:
        import platform
        machine = (platform.machine() or '').lower()
        return {'amd64': 'x64', 'x86_64': 'x64', 'i386': 'x86', 'i686': 'x86',
                'arm64': 'arm64', 'aarch64': 'arm64'}.get(machine, machine or 'unknown')
    except Exception:
        return 'unknown'


def is_wow64():
    """True — 32-битный процесс на 64-битной Windows (режим WOW64).

    Возвращает False в остальных случаях и None вне Windows.
    """
    if not NT or winapi.kernel32 is None:
        return None
    try:
        import ctypes
        import ctypes.wintypes as wt
        k = winapi.kernel32
        k.IsWow64Process.argtypes = [wt.HANDLE, ctypes.POINTER(wt.BOOL)]
        k.IsWow64Process.restype = wt.BOOL
        b = wt.BOOL(False)
        cur = k.GetCurrentProcess()
        if not k.IsWow64Process(cur, ctypes.byref(b)):
            return False
        return bool(b.value)
    except (AttributeError, OSError, ValueError):
        return None


def true_system32():
    """Путь к НАСТОЯЩЕМУ System32 для текущего процесса.

    32-битный процесс на 64-битной ОС получает его через виртуальный
    каталог Sysnative (редиректор WOW64 иначе подменяет System32 на
    SysWOW64). Возвращает '' на не-Windows.
    """
    if not NT:
        return ''
    windir = os.environ.get('WINDIR') or os.environ.get('SYSTEMROOT') or r'C:\Windows'
    if is_wow64():
        sysnative = os.path.join(windir, 'Sysnative')
        if os.path.isdir(sysnative):
            return sysnative
    return os.path.join(windir, 'System32')


def syswow64():
    """Путь к SysWOW64 (32-битная система на 64-битной ОС) или ''.

    Отсутствует на 32-битной Windows — тогда честно возвращается ''.
    """
    if not NT:
        return ''
    windir = os.environ.get('WINDIR') or os.environ.get('SYSTEMROOT') or r'C:\Windows'
    p = os.path.join(windir, 'SysWOW64')
    return p if os.path.isdir(p) else ''


def system_dirs():
    """Все системные каталоги, где легитимно живут системные бинарники.

    System32 (настоящий, через Sysnative при WOW64), SysWOW64, WinSxS,
    DriverStore, Windows. Используется анализатором: exe с системным
    именем ВНЕ этих каталогов — маскарад.
    """
    if not NT:
        return []
    windir = os.environ.get('WINDIR') or os.environ.get('SYSTEMROOT') or r'C:\Windows'
    out = [true_system32(), syswow64(), os.path.join(windir, 'WinSxS'),
           os.path.join(windir, 'System32', 'DriverStore'), windir]
    return [p for p in out if p]


def reg_views():
    """Представления реестра для полноты на 64-битной ОС: [64, 32] или [0].

    На 64-битной Windows читаются обе ветки (KEY_WOW64_64KEY и
    KEY_WOW64_32KEY), иначе — одно нативное представление.
    """
    if os_arch() in ('x64', 'arm64', 'arm64ec'):
        return [64, 32]
    return [0]


def pe_bitness(path):
    """Битность PE-файла: 'x86'/'x64'/'arm64'/... или None (не PE)."""
    from core import peinfo
    return peinfo.machine(path)


def python_bits():
    """Разрядность текущего Python-процесса (64 или 32)."""
    return 64 if sys.maxsize > 2 ** 32 else 32


def summary():
    """Сводка разрядности для отчётов и тестов (только чтение)."""
    return {
        'os_arch': os_arch(),
        'wow64': is_wow64(),
        'system32': true_system32(),
        'syswow64': syswow64(),
        'reg_views': reg_views(),
        'python_bits': python_bits(),
    }
