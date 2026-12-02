"""Кросс-ОС остатки: другие системы и их следы (M93, v3.8.8).

«Чистка не только Windows»: модуль находит следы ДРУГИХ операционных
систем внутри текущей и чистит их «умно» — по типу остатка, а не по
глубокому слепому удалению. Четыре домена:

1. WSL (Windows Subsystem for Linux): дистрибутивы из реестра Lxss
   (HKCU\\...\\CurrentVersion\\Lxss — только чтение), размер их ext4.vhdx,
   кэши внутри дистрибутивов (apt/pip/journal — через \\\\wsl.localhost,
   деградируют молча, если WSL остановлен);

2. LINUX-NATIVE (когда DeepClean сам работает в Linux): кэши пакетных
   менеджеров и журналы (/var/log, /var/cache/apt, journal, /tmp,
   ~/.cache, ~/.npm, Trash, старые ядра — отчёт); user-каталоги чистятся
   штатно (delete), системные — только отчёт (нужен root);

3. ЧУЖИЕ ТОМА/РАЗДЕЛЫ (сходство систем на одном диске): ext4/btrfs/xfs/
   swap-тома других ОС рядом с Windows (Get-Volume, только чтение —
   данные НЕ трогаются, только отчёт с размером) + внутри профилей:
   lost+found, .Trash-*, swapfile линукса, $RECYCLE.BIN на чужом томе;

4. VM-ОБРАЗЫ и macOS-остатки: .vmdk/.vhd/.vhdx/.vdi/.qcow2/.img/.ova —
   крупные образы виртуальных машин (отчёт с размером, удаление только
   вручную); .DS_Store, ._ AppleDouble, .Spotlight-V100, .fseventsd,
   __MACOSX — безопасный для удаления мусор macOS.

Границы (по ТЗ проекта): скан только ЧИТАЕТ реестр/тома; ничего не
исполняет внутри чужих ОС; удаление — только явного мусора (кэши,
метаданные macOS) через штатный движок с подтверждением; VM-образы и
чужие разделы — НИКОГДА не удаляются автоматически (action='report').
Лимиты: до 200 находок, дедлайны на каждый обход.
"""

import os
import subprocess
import time

from core import fs, winapi, winregapi
from core.model import Finding, human_size

NT = winapi.NT
LXSS_KEY = r'HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss'
MAX_FINDINGS = 200
WALK_BUDGET = 60.0

# Остатки macOS — безопасный мусор, delete.
MACOS_JUNK = ('.ds_store', '.spotlight-v100', '.fseventsd', '.trashes')
MACOS_JUNK_DIRS = ('__macosx', '.spotlight-v100', '.fseventsd', '.trashes')

# Образы виртуальных машин — данные пользователя, только отчёт.
VM_IMAGE_EXTS = ('.vmdk', '.vhd', '.vhdx', '.vdi', '.qcow2', '.qcow', '.img', '.ova', '.ovf', '.vmtx')

# Linux-остатки внутри профиля/чужих томов.
LINUX_DIR_NAMES = ('lost+found', '.trash-0', '.trash-1000')
LINUX_DIR_PREFIX = '.trash-'

# Linux-native мусор (когда DeepClean работает в Linux).
LINUX_USER_JUNK = (
    ('~/.cache', 'кэш пользователя (все инструменты)'),
    ('~/.local/share/Trash', 'корзина freedesktop'),
    ('~/.thumbnails', 'кэш эскизов'),
    ('~/.npm', 'кэш npm'),
    ('~/.gradle/caches', 'кэш Gradle'),
)
LINUX_SYSTEM_JUNK = (
    ('/var/log', 'системные журналы (нужен root: journalctl --vacuum)'),
    ('/var/cache/apt/archives', 'кэш пакетов APT (нужен root: apt clean)'),
    ('/var/cache/dnf', 'кэш пакетов DNF (нужен root: dnf clean all)'),
    ('/var/crash', 'крэш-дампы системы'),
    ('/var/tmp', 'устойчивый tmp (чистить вручную)'),
    ('/tmp', 'временные файлы'),
    ('/var/lib/snapd/snaps', 'старые ревизии snap (нужен root)'),
    ('/var/lib/flatpak', 'неиспользуемые рантаймы flatpak (нужен root)'),
    ('/var/lib/docker', 'образы/слои Docker (нужен root: docker system prune)'),
)


def classify_os_artifact(name):
    """Классифицировать файл/каталог как остаток чужой ОС — (класс, пояснение).

    Чистая функция: 'wsl' (ext4.vhdx дистрибутива WSL), 'vm' (образ
    виртуальной машины), 'macos' (мусор macOS), 'linux' (каталоги Linux),
    'windows' ($RECYCLE.BIN на чужом томе), '' — не остаток.
    """
    low = str(name).lower().strip()
    if not low:
        return '', ''
    if low.startswith('ext4.') and low.endswith('.vhdx'):
        return 'wsl', 'виртуальный диск дистрибутива WSL (ext4.vhdx)'
    if low.endswith(VM_IMAGE_EXTS):
        return 'vm', 'образ виртуальной машины (данные — только отчёт)'
    if low in MACOS_JUNK or low in MACOS_JUNK_DIRS:
        return 'macos', 'мусор macOS (безопасно удалять)'
    if low.startswith('._') and len(low) > 2:
        return 'macos', 'AppleDouble-метаданные macOS (безопасно удалять)'
    if low in LINUX_DIR_NAMES or (low.startswith(LINUX_DIR_PREFIX) and low[len(LINUX_DIR_PREFIX):].isdigit()):
        return 'linux', 'каталог Linux (корзина/файловая система)'
    if low == 'lost+found' or low == '$recycle.bin':
        return ('windows' if low == '$recycle.bin' else 'linux'), \
            'корзина Windows на чужом томе' if low == '$recycle.bin' else 'служебный каталог ext-тома'
    if low in ('hiberfil.sys', 'pagefile.sys', 'swapfile.sys'):
        return 'windows', 'системный файл питания/подкачки Windows'
    return '', ''


def parse_lxss(tree):
    """Разобрать слепок реестра Lxss — [(дистрибутив, base_path)].

    tree: {подключ: {имя_значения: значение}} (формат winregapi.walk —
    значения DistributionName и BasePath). Чистая функция для тестов.
    """
    out = []
    for sub, values in (tree or {}).items():
        if not isinstance(values, dict):
            continue
        name = str(values.get('DistributionName') or sub)
        base = str(values.get('BasePath') or '')
        if name and name.lower() not in ('lxss',) and base:
            out.append((name, base.replace(r'\x00', '')))
    return sorted(out)


def wsl_distros():
    """Дистрибутивы WSL из реестра (только чтение) — [(имя, base_path)]."""
    if not NT:
        return []
    out = {}
    try:
        for path, name, _vtype, data in winregapi.walk(LXSS_KEY):
            sub = path.rsplit('\\', 1)[-1]
            out.setdefault(sub, {})[str(name)] = data
    except Exception:
        return []
    return parse_lxss(out)


def wsl_inside_junk(distro):
    """Кэши внутри дистрибутива WSL — [(путь, пояснение)] (best-effort).

    Через \\\\wsl.localhost читаются только СУЩЕСТВУЮЩИЕ пути; остановленный
    WSL даёт пустой список — деградация молча.
    """
    junk = [('~/.cache', 'кэш пользователя внутри WSL'),
            ('~/.npm', 'кэш npm внутри WSL'),
            ('/var/cache/apt', 'кэш APT внутри WSL'),
            ('/var/log/journal', 'журнал systemd внутри WSL')]
    out = []
    for p, note in junk:
        full = os.path.join(r'\\wsl.localhost', distro, p.replace('/', os.sep).lstrip(os.sep))
        try:
            if os.path.isdir(fs.long_path(full)):
                out.append((full, note))
        except OSError:
            continue
    return out


def foreign_volumes_text():
    """Текст `Get-Volume` PowerShell (только чтение; вне NT — '')."""
    if not NT:
        return ''
    try:
        p = subprocess.run(
            ['powershell', '-NoProfile', '-Command',
             'Get-Volume | Select-Object DriveLetter,FileSystem,FileSystemType,Size,SizeRemaining'
             ' | ConvertTo-Json -Compress'],
            capture_output=True, text=True, errors='replace', timeout=40)
        return p.stdout or ''
    except Exception:
        return ''


def parse_volumes(text):
    """Разобрать вывод Get-Volume (JSON) — чужие тома [(буква, fs, размер)].

    Чужие = файловая система семейства Linux/ext или swap; NTFS/FAT/
    exFAT/CDFS/UDF — родные для Windows, не сообщаются. Чистая функция.
    """
    import json
    rows = []
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            data = [data]
        for v in data or []:
            if not isinstance(v, dict):
                continue
            fs_type = str(v.get('FileSystemType') or v.get('FileSystem') or '').lower()
            if fs_type in ('ext2', 'ext3', 'ext4', 'btrfs', 'xfs', 'zfs', 'f2fs', 'swap',
                           'linux swap', 'lvm2'):
                letter = str(v.get('DriveLetter') or '')
                size = int(v.get('Size') or 0)
                rows.append((letter or '—', fs_type, size))
    except Exception:
        return []
    return sorted(rows, key=lambda r: -r[2])


def _user_roots(app):
    """Корни обхода user-профилей (заменяемо в тестах)."""
    env = app.expander.build()['env']
    roots = []
    for key in ('USERPROFILE', 'HOME'):
        v = env.get(key)
        if v and os.path.isdir(fs.long_path(v)):
            roots.append(v)
    return roots


def scan_cross_os(app):
    """Найти кросс-ОС остатки — list[Finding] (M93).

    Windows: WSL-дистрибутивы (+внутренние кэши), чужие тома, VM-образы,
    мусор macOS, Linux-каталоги в профилях. Linux: native-мусор (user —
    delete, системный — отчёт) + мусор macOS/Windows-остатки. Лимит
    MAX_FINDINGS, дедлайны на каждый обход.
    """
    out = []
    deadline = time.monotonic() + WALK_BUDGET

    def _left():
        return MAX_FINDINGS - len(out) > 0 and time.monotonic() < deadline

    if NT:
        for distro, base in wsl_distros():
            if not _left():
                break
            vhdx = os.path.join(base, 'ext4.vhdx') if base else ''
            size = 0
            if vhdx and os.path.isfile(fs.long_path(vhdx)):
                try:
                    size = os.path.getsize(fs.long_path(vhdx))
                except OSError:
                    size = 0
            out.append(Finding(module='M93', kind='wsl', target=base or distro, name=distro,
                               size=size, risk='medium', action='report',
                               detail=f'WSL-дистрибутив {distro}: диск {human_size(size) if size else "—"}'
                                      ' — внутри кэши apt/pip/journal (умная чистка ниже)'))
            for path, note in wsl_inside_junk(distro):
                if _left():
                    dsize, files, _d, _t = fs.dir_size(path, deadline=time.monotonic() + 10)
                    out.append(Finding(module='M93', kind='dir', target=path, name=distro,
                                       size=dsize, count=files, risk='low', action='delete',
                                       detail=note))
        for letter, fs_type, size in parse_volumes(foreign_volumes_text()):
            if not _left():
                break
            out.append(Finding(module='M93', kind='volume', target=letter, name=fs_type,
                               size=size, risk='medium', action='report',
                               detail=f'чужой том {fs_type} ({human_size(size)}) — данные Linux '
                                      'рядом с Windows; чистить только из самой Linux'))
    roots = _user_roots(app)
    for root in roots:
        if not _left():
            break
        budget = time.monotonic() + (WALK_BUDGET / max(1, len(roots)))
        for kind, p, sz in fs.iter_tree(root, max_depth=4, deadline=budget):
            if not _left():
                break
            if kind not in ('file', 'dir'):
                continue
            name = os.path.basename(p)
            cls, note = classify_os_artifact(name)
            if not cls:
                continue
            if kind == 'dir':
                if cls == 'macos':
                    dsize, files, _d, _t = fs.dir_size(p, deadline=time.monotonic() + 8)
                    out.append(Finding(module='M93', kind='dir', target=p, name=name,
                                       size=dsize, count=files, risk='low', action='delete',
                                       detail=note))
                elif cls in ('linux', 'windows', 'wsl'):
                    out.append(Finding(module='M93', kind='dir', target=p, name=name, size=0,
                                       risk='medium', action='report', detail=note))
            else:
                if cls == 'macos':
                    out.append(Finding(module='M93', kind='file', target=p, name=name, size=sz,
                                       risk='low', action='delete', detail=note))
                elif cls == 'vm':
                    out.append(Finding(module='M93', kind='file', target=p, name=name, size=sz,
                                       risk='medium', action='report',
                                       detail=f'{note} — {human_size(sz)}; сжатие/удаление вручную'))
                elif cls == 'wsl':
                    out.append(Finding(module='M93', kind='file', target=p, name=name, size=sz,
                                       risk='medium', action='report',
                                       detail='диск WSL (сжатие: wsl --manage <имя> --set-sparse'
                                              ' или Optimize-VHD)'))
    if not NT:
        for raw, note in LINUX_USER_JUNK:
            if not _left():
                break
            p = os.path.expanduser(raw)
            if os.path.isdir(p):
                dsize, files, _d, _t = fs.dir_size(p, deadline=time.monotonic() + 10)
                out.append(Finding(module='M93', kind='dir', target=p, name=raw, size=dsize,
                                   count=files, risk='low', action='delete', detail=note))
        for raw, note in LINUX_SYSTEM_JUNK:
            if not _left():
                break
            p = raw
            if os.path.isdir(p):
                dsize, files, _d, _t = fs.dir_size(p, deadline=time.monotonic() + 10)
                out.append(Finding(module='M93', kind='dir', target=p, name=raw, size=dsize,
                                   count=files, risk='medium', action='report', detail=note))
    return out
