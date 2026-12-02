import os

from core import winapi
from core import winregapi
from core.consts import (DRIVE_SCAN_NAMES, ENV_KEYS, PROFILELIST_KEY, SPECIAL_PROFILE_DIRS,
                         WELLKNOWN_PROFILE_SIDS)

NT = winapi.NT


def logical_drives():
    """Вернуть список букв логических дисков (например 'C:\\').

    На Windows — через GetLogicalDriveStringsW (ctypes), на POSIX — корень '/';
    несуществующие диски отфильтровываются os.path.exists.
    """
    out = []
    if NT:
        import ctypes
        buf = ctypes.create_unicode_buffer(512)
        n = winapi.kernel32.GetLogicalDriveStringsW(512, buf)
        s = buf[:n] if n > 0 else ''
        for part in s.split('\x00'):
            if part:
                out.append(part)
    else:
        out = ['/']
    return [d for d in out if os.path.exists(d)]


def drive_type(root):
    """Определить тип диска: fixed/removable/network/cdrom/other.

    Использует GetDriveTypeW через ctypes (только NT); вне Windows — 'fixed',
    при ошибке — 'other'.
    """
    if not NT:
        return 'fixed'
    try:
        t = winapi.kernel32.GetDriveTypeW(root)
        return {2: 'removable', 3: 'fixed', 4: 'network', 5: 'cdrom'}.get(t, 'other')
    except Exception:
        return 'other'


def fixed_drives():
    """Вернуть только локальные диски (fixed и removable).

    Фильтрует logical_drives по drive_type; сетевые и CD-ROM пропускаются.
    """
    return [d for d in logical_drives() if drive_type(d) in ('fixed', 'removable')]


def known_roots_on_drive(root):
    """Найти на диске root стандартные каталоги из DRIVE_SCAN_NAMES.

    Возвращает список существующих путей (os.path.isdir), порядок как в consts.
    """
    out = []
    for name in DRIVE_SCAN_NAMES:
        p = os.path.join(root, name)
        if os.path.isdir(p):
            out.append(p)
    return out


def env_map():
    """Собрать карту окружения по ключам ENV_KEYS с дефолтами.

    Ключи сравниваются без учёта регистра; WINDIR/SYSTEMDRIVE/USERPROFILE/TEMP/TMP
    получают значения по умолчанию при отсутствии. Возвращает словарь ключ->значение.
    """
    m = {}
    upper = {k.upper(): v for k, v in os.environ.items()}
    for key in ENV_KEYS:
        v = upper.get(key.upper())
        if v:
            m[key] = v
    m.setdefault('WINDIR', os.environ.get('WINDIR', r'C:\Windows'))
    m.setdefault('SYSTEMDRIVE', os.environ.get('SYSTEMDRIVE', 'C:'))
    m.setdefault('USERPROFILE', os.path.expanduser('~'))
    m.setdefault('TEMP', tempfile_dir())
    m.setdefault('TMP', m['TEMP'])
    return m


def tempfile_dir():
    """Определить каталог временных файлов.

    Приоритет: переменные TEMP, затем TMP, иначе ~/tmp. Возвращает строку-путь.
    """
    return os.environ.get('TEMP') or os.environ.get('TMP') or os.path.join(os.path.expanduser('~'), 'tmp')


def _profiles_from_keys(enum_keys_fn, query_fn, key_exists_fn, admin):
    """Собрать профили пользователей по ключам реестра через переданные функции.

    Без admin — только текущий профиль. Перебирает SID в PROFILELIST_KEY (кроме
    WELLKNOWN_PROFILE_SIDS), читает ProfileImagePath и признак загруженности (HKU\\SID).
    Возвращает список словарей sid/path/loaded.
    """
    out = []
    if not admin:
        home = os.path.expanduser('~')
        return [{'sid': 'current', 'path': home, 'loaded': True}]
    for sid in enum_keys_fn(PROFILELIST_KEY) or []:
        if sid in WELLKNOWN_PROFILE_SIDS:
            continue
        img = query_fn(f'{PROFILELIST_KEY}\\{sid}', 'ProfileImagePath')
        if not img:
            continue
        img = os.path.expandvars(img)
        loaded = key_exists_fn(f'HKU\\{sid}')
        out.append({'sid': sid, 'path': img, 'loaded': loaded})
    return out


def profiles_from_registry(admin=True):
    """Получить профили пользователей из реестра (ProfileList).

    Без admin или вне Windows — только текущий профиль (expanduser). С admin —
    все SID с существующим ProfileImagePath. Возвращает список словарей sid/path/loaded.
    """
    if not NT or not admin:
        return [{'sid': 'current', 'path': os.path.expanduser('~'), 'loaded': True}]
    from core import winregapi
    return _profiles_from_keys(winregapi.enum_keys, winregapi.query_value, winregapi.key_exists, admin)


def user_profile_dirs(admin=True):
    """Вернуть существующие каталоги профилей пользователей.

    Фильтрует profiles_from_registry по isdir; без admin — только домашний каталог.
    """
    dirs = []
    for pr in profiles_from_registry(admin):
        if os.path.isdir(pr['path']):
            dirs.append(pr['path'])
    return dirs


def leftover_profile_dirs(admin=True):
    """Найти осиротевшие каталоги профилей в \\Users без записи в реестре.

    Сравнивает содержимое SYSTEMDRIVE\\Users с известными профилями (нормcase);
    спец-каталоги из SPECIAL_PROFILE_DIRS пропускаются. Возвращает список путей.
    """
    from core import fs
    known = set()
    for pr in profiles_from_registry(admin):
        known.add(os.path.normcase(os.path.normpath(pr['path'])))
    out = []
    roots = []
    if NT:
        sysdrive = os.environ.get('SYSTEMDRIVE', 'C:')
        roots.append(os.path.join(sysdrive, 'Users'))
    for root in roots:
        if not os.path.isdir(root):
            continue
        for name in os.listdir(root):
            p = os.path.join(root, name)
            if name.lower() in SPECIAL_PROFILE_DIRS:
                continue
            if not os.path.isdir(fs.long_path(p)):
                continue
            if os.path.normcase(os.path.normpath(p)) in known:
                continue
            out.append(p)
    return out


class PathExpander:
    """Построитель и кэшировщик стандартных корней сканирования системы.

    Собирает окружение, диски, профили и категории путей (temp, appdata, program,
    recycle, games и т.д.) с дедупликацией; результат кэшируется до refresh().
    """

    def __init__(self, admin=False, disk_filter=None):
        """Инициализировать экспандер с флагом admin и фильтром дисков.

        disk_filter — множество букв дисков (в верхнем регистре) или None;
        кэш _cache изначально пуст и заполняется при первом build().
        """
        self.admin = admin
        self.disk_filter = set(disk_filter) if disk_filter else None
        self._cache = None

    def build(self):
        """Построить (или взять из кэша) словарь корней сканирования по категориям.

        Категории: env, drives, profiles, temp, appdata, locallow, roaming, program,
        recycle, games, msocache, users_roots, known. Пути дедуплицируются по
        normcase+normpath; результат кэшируется в self._cache.
        """
        if self._cache is not None:
            return self._cache
        env = env_map()
        drives = fixed_drives()
        if self.disk_filter:
            drives = [d for d in drives if d and d[0].upper() in self.disk_filter]
        profiles = profiles_from_registry(self.admin)
        roots = {
            'env': env,
            'drives': drives,
            'profiles': profiles,
            'temp': [],
            'appdata': [],
            'locallow': [],
            'roaming': [],
            'program': [],
            'recycle': [],
            'games': [],
            'msocache': [],
            'users_roots': [],
            'known': []
        }
        for pr in profiles:
            u = pr['path']
            roots['temp'].append(os.path.join(u, 'AppData', 'Local', 'Temp'))
            roots['appdata'].append(os.path.join(u, 'AppData', 'Local'))
            roots['roaming'].append(os.path.join(u, 'AppData', 'Roaming'))
            roots['locallow'].append(os.path.join(u, 'AppData', 'LocalLow'))
        for k in ('TEMP', 'TMP'):
            if env.get(k):
                roots['temp'].append(env[k])
        if env.get('WINDIR'):
            roots['temp'].append(os.path.join(env['WINDIR'], 'Temp'))
            roots['program'].append(os.path.join(env['WINDIR']))
            roots['msocache'].append(os.path.join(env['SYSTEMDRIVE'] + os.sep, 'MSOCache'))
        for k in ('PROGRAMFILES', 'PROGRAMFILES(X86)', 'PROGRAMW6432'):
            if env.get(k):
                roots['program'].append(env[k])
        if env.get('PROGRAMDATA'):
            roots['program'].append(env['PROGRAMDATA'])
        if env.get('PUBLIC'):
            roots['users_roots'].append(os.path.join(env['PUBLIC'], 'Documents'))
        for d in drives:
            roots['recycle'].append(os.path.join(d, '$Recycle.Bin'))
            for p in known_roots_on_drive(d):
                roots['known'].append(p)
                base = os.path.basename(p)
                if base in ('Program Files', 'Program Files (x86)', 'ProgramData'):
                    roots['program'].append(p)
                elif base == 'MSOCache':
                    roots['msocache'].append(p)
                elif base == 'Temp':
                    roots['temp'].append(p)
                else:
                    roots['games'].append(p)
        for cat in list(roots):
            if isinstance(roots[cat], list):
                seen = set()
                uniq = []
                for p in roots[cat]:
                    key = os.path.normcase(os.path.normpath(str(p)))
                    if key not in seen:
                        seen.add(key)
                        uniq.append(p)
                roots[cat] = uniq
        self._cache = roots
        return roots

    def all_temp(self):
        """Вернуть существующие каталоги Temp (профили, TEMP/TMP, Windows\\Temp).

        Фильтрует категорию 'temp' по isdir.
        """
        return [p for p in self.build()['temp'] if os.path.isdir(p)]

    def all_appdata(self):
        """Вернуть существующие Local, Roaming и LocalLow всех профилей.

        Объединяет категории appdata+roaming+locallow с фильтром по isdir.
        """
        r = self.build()
        return [p for p in (r['appdata'] + r['roaming'] + r['locallow']) if os.path.isdir(p)]

    def program_dirs(self):
        """Вернуть существующие программные каталоги (Windows, Program Files, ProgramData).

        Фильтрует категорию 'program' по isdir.
        """
        return [p for p in self.build()['program'] if os.path.isdir(p)]

    def game_dirs(self):
        """Вернуть существующие каталоги игр (известные корни, кроме программных).

        Фильтрует категорию 'games' по isdir.
        """
        return [p for p in self.build()['games'] if os.path.isdir(p)]

    def profile_paths(self):
        """Вернуть существующие домашние каталоги профилей пользователей.

        Берёт paths из категории 'profiles' с фильтром по isdir.
        """
        return [pr['path'] for pr in self.build()['profiles'] if os.path.isdir(pr['path'])]

    def refresh(self):
        """Сбросить кэш, чтобы следующий build() пересчитал корни заново.

        Полезно после изменения окружения, подключения дисков или прав.
        """
        self._cache = None
