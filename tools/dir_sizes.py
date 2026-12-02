import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import fs
from core.model import human_size


def main():
    """Точка входа утилиты dir_sizes.py.

    Обходит подкаталоги корня (позиционный аргумент, по умолчанию
    текущий каталог) с ограничением глубины (--depth) и времени
    (60 c), сортирует их по размеру и печатает топ-N (--top) строк
    с числом файлов; подозрительные на «бомбу» каталоги помечаются.
    Возвращает 0, 2 (каталог не найден) или 5 (ошибка обхода).
    Запуск: python tools/dir_sizes.py [root] [--top N] [--depth D].
    """
    p = argparse.ArgumentParser(prog='dir_sizes', description='Топ-N подкаталогов по размеру')
    p.add_argument('root', nargs='?', default='.', help='корневой каталог')
    p.add_argument('--top', type=int, default=25)
    p.add_argument('--depth', type=int, default=1, help='глубина вложенности для обхода')
    args = p.parse_args()
    root = os.path.abspath(args.root)
    if not os.path.isdir(fs.long_path(root)):
        print('каталог не найден:', root)
        return 2
    import time
    rows = []
    try:
        entries = list(os.scandir(fs.long_path(root)))
    except OSError as e:
        print('ошибка:', e)
        return 5
    total = 0
    for e in entries:
        try:
            if e.is_dir(follow_symlinks=False) and not fs.is_reparse(e):
                size, files, dirs, trunc = fs.dir_size(e.path, deadline=time.monotonic() + 60,
                                                       max_depth=args.depth * 8)
                rows.append((size, e.name, files, dirs, trunc))
                total += size
            elif e.is_file(follow_symlinks=False) and not fs.is_reparse(e):
                # v3.7.5: reparse-точки отсеиваются до DirEntry.stat()
                total += e.stat(follow_symlinks=False).st_size
        except OSError:
            continue
    rows.sort(reverse=True)
    print(f'{root} · всего ~{human_size(total)}')
    for size, name, files, dirs, trunc in rows[:args.top]:
        print(f'  {human_size(size):>10}  {name[:70]}' + (f'  ({files} файлов)' if files else '')
              + (' [bomb-suspect]' if trunc else ''))
    return 0


if __name__ == '__main__':
    sys.exit(main())
