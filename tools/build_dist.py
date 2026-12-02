import argparse
import hashlib
import os
import py_compile
import shutil
import subprocess
import sys
import tempfile
import time
import zipapp
import zipfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from core.consts import VERSION
from core.integrity import MANIFEST, build_manifest

EXCLUDE_DIRS = {'__pycache__', '.git', '.pytest_cache', 'Reports', 'quarantine'}
EXCLUDE_FILES = {'settings.json', 'journal.db'}


def utf8_stdio():
    """Перевести stdout/stderr на UTF-8 (защита вывода через пайпы).

    При захвате вывода (capture_output/редирект) на русской Windows поток
    по умолчанию кодируется в cp1251 — символ «→» в итоговой строке сборки
    ронял скрипт с UnicodeEncodeError и пустым stdout. UTF-8 +
    errors='replace' гарантирует завершение с кодом 0 на любой локали.
    """
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding='utf-8', errors='replace')
        except (AttributeError, ValueError, OSError):
            pass


def compile_tree(src_dir, dst_dir):
    """Компилирует все .py-файлы дерева src_dir в байт-код .pyc.

    Каталоги из EXCLUDE_DIRS и файлы из EXCLUDE_FILES пропускаются;
    компиляция идёт с optimize=2, результат пишется в dst_dir
    с сохранением структуры каталогов. Возвращает число
    скомпилированных файлов.
    """
    n = 0
    for dirpath, dirnames, filenames in os.walk(src_dir, followlinks=False):
        rel = os.path.relpath(dirpath, src_dir)
        parts = [] if rel == '.' else rel.split(os.sep)
        if parts and parts[0] in EXCLUDE_DIRS:
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS]
        for fn in filenames:
            if not fn.endswith('.py') or fn in EXCLUDE_FILES:
                continue
            s = os.path.join(dirpath, fn)
            d = os.path.join(dst_dir, *parts, fn + 'c')
            os.makedirs(os.path.dirname(d), exist_ok=True)
            py_compile.compile(s, cfile=d, dfile=fn, doraise=True, optimize=2)
            n += 1
    return n


def copy_assets(src, dst):
    """Копирует в сборку не-кодовые ресурсы проекта.

    Переносит requirements.txt, tests/sandbox, native/, bat-скрипты
    и все .md из tools/ в dst. Ничего не возвращает.
    """
    for name in ('requirements.txt', 'favicon.ico'):
        s = os.path.join(src, name)
        if os.path.isfile(s):
            shutil.copy2(s, dst)
    sb = os.path.join(src, 'tests', 'sandbox')
    if os.path.isdir(sb):
        shutil.copytree(sb, os.path.join(dst, 'tests', 'sandbox'), dirs_exist_ok=True)
    nv = os.path.join(src, 'native')
    if os.path.isdir(nv):
        shutil.copytree(nv, os.path.join(dst, 'native'), dirs_exist_ok=True)
    for name in ('run_tests.bat', 'run_smart.bat', 'purge_quarantine.bat', 'defender_quick_scan.bat',
                 'schedule_weekly.bat'):
        s = os.path.join(src, 'tools', name)
        if os.path.isfile(s):
            shutil.copy2(s, os.path.join(dst, 'tools', name))
    for fn in os.listdir(os.path.join(src, 'tools')):
        if fn.endswith('.md'):
            shutil.copy2(os.path.join(src, 'tools', fn), os.path.join(dst, 'tools', fn))


def pyz_embed_manifest(pyz_path):
    """Встраивает манифест SHA-256 внутрь pyz-архива.

    Считает хэши всех файлов архива (кроме самого манифеста)
    и дописывает их отдельной записью в MANIFEST. Возвращает число
    файлов в манифесте.
    """
    with zipfile.ZipFile(pyz_path, 'r') as z:
        names = [n for n in z.namelist() if n != MANIFEST and not n.endswith('/')]
        manifest = {}
        for n in names:
            manifest[n] = hashlib.sha256(z.read(n)).hexdigest()
    with zipfile.ZipFile(pyz_path, 'a') as z:
        z.writestr(MANIFEST, __import__('json').dumps(manifest, ensure_ascii=False, indent=1, sort_keys=True))
    return len(manifest)


README_DIST = '''# DeepClean {ver} — защищённая сборка (обфускация)

Состав:
- DeepClean.pyz — однофайловое приложение (байт-код, без исходников); запуск: `python DeepClean.pyz`
- DeepClean.cmd — запуск pyz двойным кликом (py/python)
- core/*.pyc, modules/*.pyc, tools/*.pyc, DeepClean.pyc — дерево модулей в байт-коде (обфускация исходников)
- SHA256SUMS.json — манифест целостности всех файлов
- native/, requirements.txt, tests/sandbox — исходные ресурсы

Защита:
1. Исходный код скомпилирован в байт-код (.pyc, optimize=2) — исходники в сборку не входят.
2. Манифест SHA-256: `python DeepClean.pyz --verify-integrity` (или `python DeepClean.pyc --verify-integrity`)
   сверяет каждый файл; при расхождении — код возврата 3.
3. В pyz-архив встроен собственный манифест.

Использование:
- python DeepClean.pyz --smart --yes            (полный автомат)
- python DeepClean.pyz --load                    (что нагружает систему + рекомендации)
- python DeepClean.pyz --suggest -l 3 --dry-run  (анализ + рекомендации глубокой очистки)
- python DeepClean.pyz --force-procs -l 3 --yes  (снимать блокировки процессов при удалении)
- python tools/system_load.pyc                   (отдельные инструменты в байт-коде)
- python tests/run_tests.pyc                     (самопроверка логики)

Сборка: python tools/build_dist.py [--dest DIR] [--zip]
'''


def build(dest=None, src=None, make_zip=False):
    """Собирает обфусцированный дистрибутив DeepClean в каталог dest.

    Компилирует core/modules/tools/tests в .pyc (optimize=2), собирает
    однофайловый DeepClean.pyz с кастомным бутстрапом и встроенным
    манифестом, пишет DeepClean.cmd, README_DIST.md и SHA256SUMS.json,
    проверяет запуск pyz (--version); по make_zip пакует сборку в zip.
    Возвращает путь сборки или None, если самопроверка не прошла.
    """
    utf8_stdio()
    src = src or HERE
    dest = dest or os.path.join(os.path.dirname(src), f'DeepClean_{VERSION}_obf')
    if os.path.exists(dest):
        shutil.rmtree(dest)
    os.makedirs(dest)
    t0 = time.time()
    n_core = compile_tree(os.path.join(src, 'core'), os.path.join(dest, 'core'))
    n_mod = compile_tree(os.path.join(src, 'modules'), os.path.join(dest, 'modules'))
    n_tools = compile_tree(os.path.join(src, 'tools'), os.path.join(dest, 'tools'))
    n_tests = compile_tree(os.path.join(src, 'tests'), os.path.join(dest, 'tests'))
    py_compile.compile(os.path.join(src, 'DeepClean.py'), cfile=os.path.join(dest, 'DeepClean.pyc'),
                       dfile='DeepClean.py', doraise=True, optimize=2)
    copy_assets(src, dest)
    stage = tempfile.mkdtemp(prefix='dc_pyz_')
    try:
        for pkg in ('core', 'modules'):
            shutil.copytree(os.path.join(dest, pkg), os.path.join(stage, pkg))
        shutil.copy2(os.path.join(dest, 'DeepClean.pyc'), os.path.join(stage, 'DeepClean.pyc'))
        # Кастомный бутстрап: штатный от zipapp теряет код возврата main(),
        # а он критичен (3 = нарушена целостность, 5 = ошибки очистки).
        with open(os.path.join(stage, '__main__.py'), 'w', encoding='utf-8') as f:
            f.write('import sys\nimport DeepClean\nsys.exit(DeepClean.main())\n')
        pyz = os.path.join(dest, 'DeepClean.pyz')
        zipapp.create_archive(stage, pyz, main=None)  # __main__.py уже в stage
        embedded = pyz_embed_manifest(pyz)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    with open(os.path.join(dest, 'DeepClean.cmd'), 'w', encoding='ascii', newline='') as f:
        f.write('@echo off\r\nwhere py >nul 2>nul && (py -3 "%~dp0DeepClean.pyz" %*) '
                '|| (python "%~dp0DeepClean.pyz" %*)\r\n')
    with open(os.path.join(dest, 'README_DIST.md'), 'w', encoding='utf-8') as f:
        f.write(README_DIST.format(ver=VERSION))
    checked = build_manifest(dest, include_pyc=True)
    r = subprocess.run([sys.executable, os.path.join(dest, 'DeepClean.pyz'), '--version'],
                       capture_output=True, timeout=60)
    pyz_ok = VERSION in (r.stdout or b'').decode('utf-8', errors='replace')
    zip_path = ''
    if make_zip:
        zip_path = dest.rstrip(os.sep) + '.zip'
        if os.path.exists(zip_path):
            os.remove(zip_path)
        cmd = [sys.executable, '-m', 'zipfile', '-c', zip_path]
        for name in sorted(os.listdir(dest)):
            cmd.append(name)
        subprocess.run(cmd, cwd=dest, check=True, timeout=300)
    print(f'Сборка DeepClean {VERSION} → {dest}')
    print(f'  байт-код: core={n_core}, modules={n_mod}, tools={n_tools}, tests={n_tests}, DeepClean.pyc=1')
    print(f'  DeepClean.pyz: {embedded} файлов в манифесте · самопроверка: {"ОК" if pyz_ok else "ПРОВАЛ"}')
    print(f'  манифест дерева: {checked} файлов · SHA256SUMS.json')
    if zip_path:
        print(f'  архив: {zip_path}')
    print(f'  время: {time.time() - t0:.1f} c')
    return dest if pyz_ok else None


def main():
    """Точка входа утилиты build_dist.py.

    Разбирает аргументы (--dest, --zip) и запускает build(), который
    печатает итоги сборки. Возвращает 0 при успехе, 5 — если
    самопроверка pyz не прошла. Запуск:
    python tools/build_dist.py [--dest DIR] [--zip].
    """
    p = argparse.ArgumentParser(prog='build_dist.py',
                                description='Обфусцированная сборка DeepClean: байт-код .pyc, однофайловый '
                                            '.pyz, манифест SHA-256, запуск без исходников')
    p.add_argument('--dest', help='каталог сборки (по умолчанию DeepClean_<версия>_obf рядом с проектом)')
    p.add_argument('--zip', action='store_true', help='дополнительно упаковать сборку в zip')
    args = p.parse_args()
    utf8_stdio()
    dest = build(dest=args.dest, make_zip=args.zip)
    return 0 if dest else 5


if __name__ == '__main__':
    sys.exit(main())
