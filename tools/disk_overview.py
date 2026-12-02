import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import fs
from core.model import human_size


def main():
    """Точка входа утилиты disk_overview.py.

    Через fs.disk_map() получает карту дисков и печатает по каждому
    ASCII-бар занятости, проценты, занято/всего и свободно.
    Возвращает 0 или 2, если диски не найдены.
    Запуск: python tools/disk_overview.py.
    """
    p = argparse.ArgumentParser(prog='disk_overview', description='Обзор дисков: занято/свободно/проценты')
    args = p.parse_args()
    dm = fs.disk_map()
    if not dm:
        print('диски не найдены')
        return 2
    bar_w = 30
    for k, v in sorted(dm.items()):
        used = v.total - v.free
        pct = used * 100 // v.total if v.total else 0
        filled = int(bar_w * pct / 100)
        bar = '#' * filled + '.' * (bar_w - filled)
        print(f'  {k:>3} [{bar}] {pct:>3}%  занято {human_size(used):>10} из {human_size(v.total):>10} '
              f'· свободно {human_size(v.free)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
