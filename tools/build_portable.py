"""Сборка портативной версии DeepClean (zero-trace, исходники).

В отличие от build_dist.py (байт-код .pyc под конкретную версию Python),
эта сборка пакует ИСХОДНИКИ в однофайловый .pyz (zipapp) — работает на
любом Python 3.10+ независимо от версии интерпретатора сборочной машины.

Состав:
- DeepClean.pyz — однофайловое приложение (исходники + встроенный манифест
  SHA-256; --verify-integrity проверяет его при каждом запуске);
- DeepClean.cmd — запуск двойным кликом (py/python);
- README_DIST.md — состав и принципы zero-trace.

Использование:
    python tools/build_portable.py [--dest DIR] [--zip]
"""

import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
import zipapp
import zipfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from core.consts import VERSION
from core.integrity import MANIFEST

STAGE_PKGS = ('core', 'modules')
ASSET_FILES = ('requirements.txt', 'favicon.ico')


def stage_sources(stage):
    """Раскладывает исходники core/, modules/ и DeepClean.py в staging.

    Пропускает __pycache__ и служебные файлы (settings.json,
    journal.db), дописывает кастомный __main__.py, сохраняющий код
    возврата main(). Возвращает число скопированных файлов.
    """
    n = 0
    for pkg in STAGE_PKGS:
        src = os.path.join(HERE, pkg)
        dst = os.path.join(stage, pkg)
        for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
            dirnames[:] = [d for d in dirnames if d != '__pycache__']
            rel = os.path.relpath(dirpath, src)
            for fn in filenames:
                if not fn.endswith('.py') or fn in ('settings.json', 'journal.db'):
                    continue
                d = os.path.join(dst, rel if rel != '.' else '', fn)
                os.makedirs(os.path.dirname(d), exist_ok=True)
                shutil.copy2(os.path.join(dirpath, fn), d)
                n += 1
    shutil.copy2(os.path.join(HERE, 'DeepClean.py'), os.path.join(stage, 'DeepClean.py'))
    # Кастомный бутстрап: штатный от zipapp теряет код возврата main(),
    # а он критичен (3 = нарушена целостность, 5 = ошибки очистки).
    with open(os.path.join(stage, '__main__.py'), 'w', encoding='utf-8') as f:
        f.write('import sys\nimport DeepClean\nsys.exit(DeepClean.main())\n')
    return n + 2


def embed_manifest(pyz_path):
    """Манифест SHA-256 для всех файлов внутри pyz (защита от подмены кода).

    Считает хеш каждого файла архива (кроме самого манифеста и записей
    каталогов) и дописывает MANIFEST отдельной записью. Возвращает число
    захешированных файлов; при запуске сверяется startup_integrity.
    """
    with zipfile.ZipFile(pyz_path, 'r') as z:
        names = [n for n in z.namelist() if n != MANIFEST and not n.endswith('/')]
        manifest = {n: hashlib.sha256(z.read(n)).hexdigest() for n in names}
    with zipfile.ZipFile(pyz_path, 'a') as z:
        z.writestr(MANIFEST, json.dumps(manifest, ensure_ascii=False, indent=1, sort_keys=True))
    return len(manifest)


README = '''# DeepClean {ver} — портативная сборка (zero-trace)

Состав:
- DeepClean.pyz — однофайловое приложение (исходники Python 3.10+,
  встроенный манифест SHA-256); запуск: `python DeepClean.pyz`
- DeepClean.cmd — запуск двойным кликом (py/python)
- README_DIST.md — этот файл

Zero-trace (главное в версии 3.3):
- НИЧЕГО не пишет от себя: ни настроек, ни карантина, ни бэкапов, ни логов,
  ни отчётов, ни временных файлов; каталоги в AppData/ProgramData/Temp
  не создаются; автозагрузка/службы/задачи/ярлыки не создаются.
- Всё состояние — в оперативной памяти и исчезает при выходе (atexit-скраб).
- Карантин — зашифрованный RAM-хранилище (AES-256-CTR/SHA256-CTR),
  восстановление в течение сессии; после выхода — ничего.
- Бэкапы изменяемого (hosts/реестр/настройки браузеров) — в RAM сессии.
- Точка восстановления — только по флагу --restore-point (по умолчанию
  выключена: она оставляет запись с именем DeepClean).
- M82 «Нулевой след»: находит и удаляет артефакты старых версий DeepClean
  (каталоги данных, ключи реестра, задачи, ярлыки) — в системе не остаётся
  и истории присутствия очистителя.
- Целостность кода: при каждом запуске сверяется манифест SHA-256; при
  расхождении DeepClean отказывается работать (--allow-modified — обход).

Осознанно НЕ реализовано (техники вредоносов, несовместимые с легальным
инструментом): обход UAC, скрытие от Диспетчера задач/системы,
анти-форензика/анти-анализ, невидимость для захвата экрана. DeepClean не
маскируется — он просто не оставляет своих данных. Защита системы и самой
программы обеспечивается штатными средствами: UAC, контроль целостности,
детекция скрытых/подозрительных объектов (M61-M66, M76, M82).

Примеры:
- python DeepClean.pyz --smart --yes            (полный автомат, 81/83 модулей)
- python DeepClean.pyz --load                    (что нагружает систему)
- python DeepClean.pyz --full-scan               (все модули по секциям)
- python DeepClean.pyz --modules M82 --yes       (убрать следы старых версий)
- python DeepClean.pyz --verify-integrity        (проверка целостности кода)

Сборка: python tools/build_portable.py [--dest DIR] [--zip]
'''


def utf8_stdio():
    """Перевести stdout/stderr на UTF-8 (защита вывода через пайпы).

    При захвате вывода на русской Windows (cp1251) символ «→» в итоговой
    строке ронял скрипт с UnicodeEncodeError. UTF-8 + errors='replace'
    гарантируют код 0 на любой локали.
    """
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding='utf-8', errors='replace')
        except (AttributeError, ValueError, OSError):
            pass


def build(dest=None, make_zip=False):
    """Собирает портативный (zero-trace) дистрибутив DeepClean.

    Готовит staging, пакует его в однофайловый DeepClean.pyz через
    zipapp, встраивает манифест SHA-256, пишет DeepClean.cmd
    и README_DIST.md; по make_zip дополнительно создаёт zip-архив.
    Возвращает путь каталога сборки.
    """
    utf8_stdio()
    dest = dest or os.path.join(os.path.dirname(HERE), f'DeepClean_{VERSION}_portable')
    if os.path.exists(dest):
        shutil.rmtree(dest)
    os.makedirs(dest)
    t0 = time.time()
    stage = tempfile.mkdtemp(prefix='dc_port_')
    try:
        n = stage_sources(stage)
        pyz = os.path.join(dest, 'DeepClean.pyz')
        zipapp.create_archive(stage, pyz, main=None)  # __main__.py уже в stage
        entries = embed_manifest(pyz)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    with open(os.path.join(dest, 'DeepClean.cmd'), 'w', encoding='ascii', newline='') as f:
        f.write('@echo off\r\nwhere py >nul 2>nul && (py -3 "%~dp0DeepClean.pyz" %*) '
                '|| (python "%~dp0DeepClean.pyz" %*)\r\n')
    with open(os.path.join(dest, 'README_DIST.md'), 'w', encoding='utf-8') as f:
        f.write(README.format(ver=VERSION))
    zipped = ''
    if make_zip:
        zpath = dest + '.zip'
        if os.path.exists(zpath):
            os.remove(zpath)
        with zipfile.ZipFile(zpath, 'w', zipfile.ZIP_DEFLATED) as z:
            for dirpath, _dirnames, filenames in os.walk(dest):
                for fn in filenames:
                    p = os.path.join(dirpath, fn)
                    z.write(p, os.path.relpath(p, os.path.dirname(dest)))
        zipped = ' · zip: ' + zpath
    print(f'Портативная сборка {VERSION}: {n} исходников, {entries} записей манифеста, '
          f'{time.time() - t0:.1f} c → {dest}{zipped}')
    return dest


def main():
    """Точка входа утилиты build_portable.py.

    Разбирает аргументы (--dest, --zip) и вызывает build().
    Возвращает 0. Запуск: python tools/build_portable.py [--dest DIR] [--zip].
    """
    ap = argparse.ArgumentParser(prog='build_portable')
    ap.add_argument('--dest', default=None)
    ap.add_argument('--zip', action='store_true')
    args = ap.parse_args()
    build(dest=args.dest, make_zip=args.zip)
    return 0


if __name__ == '__main__':
    sys.exit(main())
