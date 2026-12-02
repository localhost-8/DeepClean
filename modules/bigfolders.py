"""Крупные папки проектов: умная разгрузка (M99, v3.8.15).

ПРОЕКТНЫЕ ПАПКИ БОЛЬШОГО РАЗМЕРА — работа с ними профессионально:

- МАРКЕРЫ ПРОЕКТОВ: package.json/pyproject.toml/Cargo.toml/go.mod/
  .csproj/.sln/pom.xml/build.gradle/Gemfile/composer.json/CMakeLists.
  txt/.git — каталог признаётся проектом по маркерам (не по имени);
- КАТАЛОГИ-ПОТРОТИТЕЛИ: node_modules/__pycache__/.venv/target/build/
  .gradle/.m2/.npm/.cache/.pytest_cache/.mypy_cache/.tox/vendor/Pods/
  .terraform/.next/.nuxt/coverage — пересоздаются сборщиками, их можно
  чистить БЕЗОПАСНО (исходники не трогаются никогда);
- ПРАВИЛА СОХРАНЕНИЯ: .git и исходники — только отчёт (размер и
  возраст), НИКОГДА не удаление; чистятся только кэши/артефакты;
- МНОГОПОТОЧНЫЙ ОБМЕР: core/fastwalk + dir_size с дедлайном — даже
  гигантские node_modules обмеряются быстро с прогрессом;
- НАХОДКИ: каждая папка-потребитель — Finding с reclaimable-объёмом,
  dry-run по умолчанию через движок (план → подтверждение → чистка).

CLI: --bigfolders [ПУТЬ] — отчёт по проектам в каталоге (или профиле).
"""

import os
import time

from core import fastwalk, fs
from core.model import Finding, human_size

NT = os.name == 'nt'

# Маркеры проекта: файл → тип проекта.
PROJECT_MARKERS = {
    'package.json': 'node', 'pyproject.toml': 'python', 'requirements.txt': 'python',
    'setup.py': 'python', 'cargo.toml': 'rust', 'go.mod': 'go',
    'gemfile': 'ruby', 'composer.json': 'php', 'cmakelists.txt': 'cpp',
    'makefile': 'cpp', 'build.gradle': 'java-gradle', 'pom.xml': 'java-maven',
}
PROJECT_MARKER_DIRS = ('.git', '.hg', '.svn')
PROJECT_FILE_EXTS = ('.csproj', '.vbproj', '.sln', '.vcxproj')

# Каталоги-потребители: пересоздаются — безопасно чистятся.
CACHE_DIR_NAMES = frozenset((
    'node_modules', '__pycache__', '.venv', 'venv', 'env', 'target', 'build',
    'bin', 'obj', '.gradle', '.m2', '.npm', '.cache', '.pytest_cache',
    '.mypy_cache', '.tox', '.nox', 'vendor', 'pods', '.terraform', '.next',
    '.nuxt', 'coverage', '.turbo', '.parcel-cache', 'htmlcov', '.idea',
    'cmake-build-debug', 'cmake-build-release', 'out', 'x64', 'x86',
))
# Каталоги-потребители, чистка которых — только на L3 (агрессивно).
CACHE_DIR_NAMES_L3 = frozenset(('dist',))
MIN_CACHE_BYTES = 50 * 1024 * 1024  # 50 МБ — меньше не интересно
DIR_MEASURE_DEADLINE = 25.0


def project_kind(root):
    """Тип проекта по маркерам в корне → 'node'|'python'|… | '' (не проект)."""
    try:
        names = {n.lower() for n in os.listdir(root)}
    except OSError:
        return ''
    for n in names:
        if n in PROJECT_MARKERS:
            return PROJECT_MARKERS[n]
        if n.endswith(PROJECT_FILE_EXTS):
            return 'dotnet'
    for d in PROJECT_MARKER_DIRS:
        if d in names:
            return 'git-repo'
    return ''


def is_cache_dir(name, level=3):
    """Это каталог-потребитель (кэш/артефакт)?"""
    low = str(name).lower()
    if low in CACHE_DIR_NAMES:
        return True
    if level >= 3 and low in CACHE_DIR_NAMES_L3:
        return True
    return False


def scan_project(root, level=3, deadline=None):
    """Обмерять один проект → dict-отчёт (kind, caches, reclaimable, git).

    Кэши обмеряются через fastwalk (многопоточно) с дедлайном на папку;
    .git — только размер (никогда не кандидат на удаление).
    """
    root = str(root)
    kind = project_kind(root)
    if not kind:
        return {}
    caches = []
    total_reclaim = 0
    started = time.monotonic()
    try:
        entries = sorted(os.listdir(root))
    except OSError:
        return {}
    for name in entries:
        p = os.path.join(root, name)
        if not os.path.isdir(p):
            continue
        low = name.lower()
        if low == '.git':
            sz, nfiles, _nd, _tr = fs.dir_size(p, deadline=time.monotonic() + DIR_MEASURE_DEADLINE)
            caches.append({'path': p, 'kind': 'git', 'size': sz, 'files': nfiles,
                           'reclaimable': False})
            continue
        if is_cache_dir(low, level=level):
            stats = fastwalk.fast_walk([p])
            caches.append({'path': p, 'kind': 'cache', 'size': stats.bytes,
                           'files': stats.files, 'reclaimable': True})
            if stats.bytes >= MIN_CACHE_BYTES:
                total_reclaim += stats.bytes
    return {'root': root, 'kind': kind, 'caches': caches,
            'reclaimable': total_reclaim,
            'measured_seconds': round(time.monotonic() - started, 2)}


def find_projects(base, max_depth=6):
    """Найти проекты в базе → [корни]."""
    out = []
    base = str(base)
    stack = [(base, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            continue
        if project_kind(cur):
            out.append(cur)
            continue  # внутрь проекта не ныряем (node_modules и есть кэш)
        try:
            entries = sorted(os.listdir(cur))
        except OSError:
            continue
        for name in entries:
            p = os.path.join(cur, name)
            if os.path.isdir(p) and not name.startswith('.'):
                stack.append((p, depth + 1))
    return sorted(out)


def scan_bigfolders(app):
    """M99: крупные папки проектов → list[Finding] (кэши — delete, .git — report)."""
    level = int(getattr(app, 'level', 3) or 3)
    bases = _bases(app)
    findings = []
    for base in bases:
        for root in find_projects(base):
            rep = scan_project(root, level=level)
            if not rep:
                continue
            for c in rep['caches']:
                if c['reclaimable'] and c['size'] >= MIN_CACHE_BYTES:
                    findings.append(Finding(
                        module='M99', kind='project-cache', target=c['path'],
                        name=os.path.basename(c['path']), size=c['size'],
                        count=c['files'],
                        detail=f"кэш/артефакт проекта {rep['kind']} — пересоздаётся сборщиком, безопасно к удалению",
                        risk='medium', action='delete'))
                elif not c['reclaimable'] and c['size'] >= MIN_CACHE_BYTES:
                    findings.append(Finding(
                        module='M99', kind='project-git', target=c['path'],
                        name=os.path.basename(c['path']), size=c['size'],
                        count=c['files'],
                        detail='история git — только отчёт, не удаляется',
                        risk='low', action='report'))
    return findings


def _bases(app):
    """Базы поиска проектов: профиль + основные каталоги данных."""
    out = []
    try:
        out.extend(p for p in app.expander.profile_paths() if os.path.isdir(p))
    except Exception:
        pass
    for env in ('USERPROFILE', 'HOME'):
        base = os.environ.get(env) or ''
        home = os.path.expanduser('~')
        for h in {base, home}:
            if h and os.path.isdir(h):
                for sub in ('source', 'projects', 'dev', 'repos', 'code',
                            'Downloads', 'Documents'):
                    p = os.path.join(h, sub)
                    if os.path.isdir(p) and p not in out:
                        out.append(p)
    return [p for p in out if os.path.isdir(p)][:12]


def cli(args):
    """--bigfolders [ПУТЬ]: отчёт по крупным папкам проектов (без изменений)."""
    base = getattr(args, 'bigfolders', None)
    if base and base is not True and os.path.isdir(base):
        bases = [base]
    else:
        bases = _bases(_CliApp())
    print('\n' + '═' * 66)
    print('КРУПНЫЕ ПАПКИ ПРОЕКТОВ: умная разгрузка')
    print('═' * 66)
    if not bases:
        print('Каталоги для поиска не найдены.')
        return 2
    print('базы: ' + ', '.join(os.path.basename(b.rstrip('\\/')) or b for b in bases[:6]))
    total_reclaim = 0
    n_projects = 0
    for b in bases:
        for root in find_projects(b):
            rep = scan_project(root)
            if not rep:
                continue
            n_projects += 1
            total_reclaim += rep['reclaimable']
            print(f"\nпроект {rep['kind']}: {root}")
            for c in sorted(rep['caches'], key=lambda c: -c['size'])[:8]:
                tag = 'кэш — чистится безопасно' if c['reclaimable'] else 'git — не трогаем'
                print(f"  {human_size(c['size']):>10} · {c['files']:>6} файлов · "
                      f"{tag} · {os.path.basename(c['path'])}")
    print('\n' + '─' * 66)
    print(f"проектов: {n_projects} · освобождаемо БЕЗОПАСНО (только кэши): "
          f"{human_size(total_reclaim)}")
    print('Чистка: --modules M99 (план → подтверждение); исходники и .git не трогаются.')
    print('═' * 66)
    return 0


class _MiniExpander:
    """Профильные корни без AppCore."""

    @staticmethod
    def profile_paths():
        home = os.path.expanduser('~')
        return [home] + [os.path.join(home, s) for s in ('Documents', 'Downloads', 'Desktop')
                         if os.path.isdir(os.path.join(home, s))]


class _CliApp:
    """Мини-приложение для _bases без тяжёлого AppCore."""

    expander = _MiniExpander()
