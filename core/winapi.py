import os
import sys

NT = os.name == 'nt'
PY = sys.version_info >= (3, 10)

kernel32 = advapi32 = ole32 = oleaut32 = user32 = shell32 = wintrust = crypt32 = psapi = ntdll = srclient = setupapi = cfgmgr32 = netapi32 = iphlpapi = None
wt = None

if NT:
    import ctypes
    import ctypes.wintypes as wt

    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
    ole32 = ctypes.OleDLL('ole32')
    oleaut32 = ctypes.OleDLL('oleaut32')
    user32 = ctypes.WinDLL('user32', use_last_error=True)
    shell32 = ctypes.WinDLL('shell32', use_last_error=True)
    try:
        wintrust = ctypes.WinDLL('wintrust')
    except OSError:
        wintrust = None
    try:
        crypt32 = ctypes.WinDLL('crypt32')
    except OSError:
        crypt32 = None
    try:
        psapi = ctypes.WinDLL('psapi')
    except OSError:
        psapi = kernel32
    try:
        ntdll = ctypes.WinDLL('ntdll')
    except OSError:
        ntdll = None
    try:
        srclient = ctypes.WinDLL('srclient')
    except OSError:
        srclient = None
    try:
        setupapi = ctypes.WinDLL('setupapi', use_last_error=True)
    except OSError:
        setupapi = None
    try:
        cfgmgr32 = ctypes.WinDLL('cfgmgr32', use_last_error=True)
    except OSError:
        cfgmgr32 = None
    try:
        netapi32 = ctypes.WinDLL('netapi32', use_last_error=True)
    except OSError:
        netapi32 = None
    try:
        iphlpapi = ctypes.WinDLL('iphlpapi', use_last_error=True)
    except OSError:
        iphlpapi = None


if NT:
    import ctypes as _ct
    from ctypes import POINTER as _POINTER

    _BOOL = _ct.c_int
    _LSTATUS = _ct.c_long

    def _proto(dll, name, restype, argtypes):
        """Задать прототип WinAPI-функции (restype/argtypes) при её наличии.

        Отсутствие экспорта в DLL (AttributeError) молча игнорируется,
        чтобы код работал на разных редакциях Windows. Определена внутри
        блока if NT и на не-Windows недоступна.
        """
        try:
            fn = getattr(dll, name)
            fn.restype = restype
            fn.argtypes = argtypes
        except AttributeError:
            pass

    _LPSTR = _ct.c_wchar_p
    _VP = _ct.c_void_p
    _UL = _ct.c_ulong
    _PUL = _POINTER(_ct.c_ulong)

    _proto(kernel32, 'OpenProcess', _VP, [_UL, _BOOL, _UL])
    _proto(kernel32, 'CloseHandle', _BOOL, [_VP])
    _proto(kernel32, 'GetCurrentProcess', _VP, [])
    _proto(kernel32, 'OpenProcessToken', _BOOL, [_VP, _UL, _POINTER(_VP)])
    _proto(kernel32, 'QueryFullProcessImageNameW', _BOOL, [_VP, _UL, _LPSTR, _PUL])
    _proto(kernel32, 'GetProcessTimes', _BOOL, [_VP, _VP, _VP, _VP, _VP])
    _proto(kernel32, 'GetPriorityClass', _UL, [_VP])
    _proto(kernel32, 'SetPriorityClass', _BOOL, [_VP, _UL])
    _proto(kernel32, 'TerminateProcess', _BOOL, [_VP, _ct.c_uint])
    _proto(kernel32, 'CreateToolhelp32Snapshot', _VP, [_UL, _UL])
    _proto(kernel32, 'Process32FirstW', _BOOL, [_VP, _VP])
    _proto(kernel32, 'Process32NextW', _BOOL, [_VP, _VP])
    _proto(kernel32, 'CreateHardLinkW', _BOOL, [_LPSTR, _LPSTR, _VP])
    _proto(kernel32, 'AllocateAndInitializeSid', _BOOL,
           [_VP, _ct.c_uint, _UL, _UL, _UL, _UL, _UL, _UL, _UL, _UL, _POINTER(_VP)])
    _proto(kernel32, 'GetLogicalDriveStringsW', _UL, [_UL, _LPSTR])
    _proto(kernel32, 'GetDriveTypeW', _ct.c_uint, [_LPSTR])
    _proto(kernel32, 'GetVolumeInformationW', _BOOL,
           [_LPSTR, _LPSTR, _UL, _PUL, _PUL, _PUL, _LPSTR, _UL])
    _proto(kernel32, 'LocalFree', _VP, [_VP])
    _proto(user32, 'GetSystemMetrics', _ct.c_int, [_ct.c_int])
    _proto(shell32, 'IsUserAnAdmin', _BOOL, [])
    _proto(shell32, 'ShellExecuteW', _ct.c_ssize_t, [_VP, _LPSTR, _LPSTR, _LPSTR, _VP, _ct.c_int])
    _proto(psapi, 'GetProcessMemoryInfo', _BOOL, [_VP, _VP, _UL])
    _proto(psapi, 'EmptyWorkingSet', _BOOL, [_VP])
    if ntdll is not None:
        _proto(ntdll, 'NtSuspendProcess', _ct.c_long, [_VP])
        _proto(ntdll, 'NtResumeProcess', _ct.c_long, [_VP])
        _proto(ntdll, 'NtSetSystemInformation', _ct.c_long, [_ct.c_int, _VP, _UL])
    _proto(advapi32, 'RegOpenKeyExW', _LSTATUS, [_VP, _LPSTR, _UL, _UL, _POINTER(_VP)])
    _proto(advapi32, 'RegCreateKeyExW', _LSTATUS,
           [_VP, _LPSTR, _UL, _LPSTR, _UL, _UL, _VP, _POINTER(_VP), _PUL])
    _proto(advapi32, 'RegCloseKey', _LSTATUS, [_VP])
    _proto(advapi32, 'RegQueryValueExW', _LSTATUS, [_VP, _LPSTR, _VP, _PUL, _VP, _PUL])
    _proto(advapi32, 'RegSetValueExW', _LSTATUS, [_VP, _LPSTR, _UL, _UL, _ct.c_char_p, _UL])
    _proto(advapi32, 'RegEnumKeyExW', _LSTATUS,
           [_VP, _UL, _LPSTR, _PUL, _VP, _PUL, _VP, _PUL])
    _proto(advapi32, 'RegEnumValueW', _LSTATUS,
           [_VP, _UL, _LPSTR, _PUL, _VP, _PUL, _VP, _PUL])
    _proto(advapi32, 'RegDeleteValueW', _LSTATUS, [_VP, _LPSTR])
    _proto(advapi32, 'RegDeleteKeyExW', _LSTATUS, [_VP, _LPSTR, _UL, _UL])
    _proto(advapi32, 'OpenSCManagerW', _VP, [_LPSTR, _LPSTR, _UL])
    _proto(advapi32, 'OpenServiceW', _VP, [_VP, _LPSTR, _UL])
    _proto(advapi32, 'CloseServiceHandle', _BOOL, [_VP])
    _proto(advapi32, 'EnumServicesStatusExW', _BOOL,
           [_VP, _UL, _UL, _UL, _VP, _UL, _PUL, _PUL, _PUL, _VP])
    _proto(advapi32, 'QueryServiceConfigW', _BOOL, [_VP, _VP, _UL, _PUL])
    _proto(advapi32, 'QueryServiceStatus', _BOOL, [_VP, _VP])
    _proto(advapi32, 'ControlService', _BOOL, [_VP, _UL, _VP])
    _proto(advapi32, 'StartServiceW', _BOOL, [_VP, _UL, _VP])
    _proto(advapi32, 'DeleteService', _BOOL, [_VP])
    _proto(advapi32, 'ChangeServiceConfigW', _BOOL,
           [_VP, _UL, _UL, _UL, _LPSTR, _LPSTR, _VP, _LPSTR, _LPSTR, _LPSTR, _LPSTR])
    _proto(advapi32, 'LookupPrivilegeValueW', _BOOL, [_LPSTR, _LPSTR, _VP])
    _proto(advapi32, 'AdjustTokenPrivileges', _BOOL,
           [_VP, _BOOL, _VP, _UL, _VP, _VP])
    _proto(advapi32, 'SetNamedSecurityInfoW', _ct.c_uint,
           [_LPSTR, _ct.c_int, _ct.c_uint, _VP, _VP, _VP, _VP])
    _proto(advapi32, 'FreeSid', _VP, [_VP])
    if srclient is not None:
        _proto(srclient, 'SRSetRestorePointW', _BOOL, [_VP, _VP])
    if crypt32 is not None:
        # v3.8.3: CryptQueryObject имеет РОВНО 11 параметров (объект, имя,
        # флаги контента, флаги формата, флаги, типКодировки*, типКонтента*,
        # типФормата*, хранилище**, сообщение**, контекст**) — раньше
        # прототип описывал 12 и вызов trust.py был сдвинут на один слот.
        _proto(crypt32, 'CertGetNameStringW', _ct.c_ulong, [_VP, _ct.c_uint, _UL, _VP, _LPSTR, _UL])
        _proto(crypt32, 'CertFreeCertificateContext', _BOOL, [_VP])
        _proto(crypt32, 'CryptQueryObject', _BOOL,
               [_UL, _VP, _UL, _UL, _UL, _PUL, _PUL, _PUL,
                _POINTER(_VP), _POINTER(_VP), _POINTER(_VP)])
        _proto(crypt32, 'CertCloseStore', _BOOL, [_VP, _UL])
        _proto(crypt32, 'CryptMsgGetParam', _BOOL, [_VP, _UL, _UL, _VP, _PUL])
        _proto(crypt32, 'CryptMsgClose', _BOOL, [_VP])
        _proto(crypt32, 'CertFindCertificateInStore', _VP,
               [_VP, _UL, _UL, _UL, _VP, _VP])
    if iphlpapi is not None:
        # v3.8.3: у GetExtendedTcp/UdpTable ШЕСТЬ параметров (буфер, размер,
        # сортировка bOrder, AF, класс таблицы, резерв) — v3.7.4 ошибочно
        # убрал bOrder: вызов с пятью съезжал на слот (ulAf получал класс
        # таблицы) и на настоящей Windows всегда возвращал ошибку 87,
        # из-за чего сетевые таблицы M59/M79 молча были пусты.
        _proto(iphlpapi, 'GetExtendedTcpTable', _UL, [_VP, _VP, _BOOL, _UL, _UL, _UL])
        _proto(iphlpapi, 'GetExtendedUdpTable', _UL, [_VP, _VP, _BOOL, _UL, _UL, _UL])
    # v3.7.5: атрибуты файла одним вызовом для is_reparse — без stat.
    # GetFileAttributesW не следует по ссылке и безопасна на любых
    # reparse-точках (App Execution Aliases, junction'ы, OneDrive).
    _proto(kernel32, 'GetFileAttributesW', _ct.c_uint32, [_LPSTR])
    _gfa = getattr(kernel32, 'GetFileAttributesW', None)

    INVALID_HANDLE_VALUE = _VP(-1).value
else:
    INVALID_HANDLE_VALUE = 0
    _gfa = None


def valid_handle(h):
    """Проверить, что h — валидный дескриптор WinAPI (не NULL/INVALID_HANDLE_VALUE).

    Сравнение с INVALID_HANDLE_VALUE с учётом платформы (на не-Windows
    валидным считается любое непустое значение). Возвращает True/False.
    """
    return bool(h) and h != INVALID_HANDLE_VALUE


def long_path(p):
    """Преобразовать путь к расширенному формату Windows (префикс '\\\\?\\').

    Обходит ограничение MAX_PATH: локальные пути получают '\\\\?\\',
    UNC-пути — '\\\\?\\UNC\\'. Уже расширенные пути возвращаются как есть;
    на не-Windows — исходная строка. Пути, начинающиеся с '\\\\?', не
    нормализуются, чтобы не ломать относительные обращения.
    """
    if not NT:
        return str(p)
    p = os.path.abspath(str(p))
    if p.startswith('\\\\?\\'):
        return p
    if p.startswith('\\\\'):
        return '\\\\?\\UNC\\' + p[2:]
    return '\\\\?\\' + p


def is_reparse(entry_or_path):
    """Определить, является ли объект reparse-точкой/симлинком.

    v3.7.5: БЕЗ DirEntry.stat() — вызов .stat(follow_symlinks=False) на
    reparse-точках реального профиля (App Execution Aliases в
    AppData\\Microsoft\\WindowsApps и др.) вызывал в Python 3.14 access
    violation и обрушивал весь процесс тестов/сканирования. Теперь на
    reparse-точках не выполняется НИ ОДИН stat-вызов:
      1) DirEntry.is_symlink()/is_junction() — по данным scandir, в памяти;
      2) GetFileAttributesW с длинными путями '\\\\?\\' — бит 0x400
         FILE_ATTRIBUTE_REPARSE_POINT, один безопасный sys-call;
      3) os.lstat — резерв на не-Windows и при недоступности атрибутов.
    Любая ошибка = False: репарс-точки пропускаются консервативно.
    """
    if hasattr(entry_or_path, 'is_symlink'):
        try:
            if entry_or_path.is_symlink():
                return True
        except OSError:
            return False
        _is_junction = getattr(entry_or_path, 'is_junction', None)
        if _is_junction is not None:
            try:
                if _is_junction():
                    return True
            except OSError:
                return False
    p = str(getattr(entry_or_path, 'path', entry_or_path))
    if _gfa is not None:
        try:
            attrs = _gfa(long_path(p))
        except (OSError, ValueError):
            attrs = 0xFFFFFFFF
        if attrs != 0xFFFFFFFF:
            return bool(attrs & 0x400)
    try:
        st = os.lstat(p)
    except (OSError, ValueError):
        return False
    if hasattr(os.path, 'islink') and os.path.islink(p):
        return True
    return bool(getattr(st, 'st_file_attributes', 0) & 0x400 or getattr(st, 'st_reparse_tag', 0))


def disk_free(path):
    """Свободное место на томе, содержащем path, в байтах.

    Обёртка над shutil.disk_usage; при ошибке (недоступный том, OSError)
    возвращает 0, чтобы вызывающий код не падал.
    """
    try:
        import shutil
        return shutil.disk_usage(path).free
    except OSError:
        return 0
