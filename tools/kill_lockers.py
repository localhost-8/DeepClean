import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import fs, locks, winapi
from core.app import AppCore
from core.model import human_size
from core.progress import NullProgress

NT = winapi.NT


def build_parser():
    """Собирает CLI-парсер утилиты kill_lockers.

    Регистрирует позиционный аргумент paths (файлы/каталоги для проверки)
    и флаги --kill (завершить блокирующие процессы) и --delete (удалить
    путь после снятия блокировки). Возвращает argparse.ArgumentParser.
    """
    p = argparse.ArgumentParser(prog='kill_lockers.py',
                                description='Кто блокирует файл/каталог (Restart Manager) + снятие блокировки')
    p.add_argument('paths', nargs='+', help='пути к файлам или каталогам')
    p.add_argument('--kill', action='store_true', help='завершить блокирующие процессы (кроме защищённых)')
    p.add_argument('--delete', action='store_true', help='после снятия блокировки удалить путь')
    return p


def main():
    """Точка входа: поиск и снятие блокировок файлов через Restart Manager.

    Для каждого пути печатает список держащих его процессов; с --kill
    завершает блокирующие процессы (защищённые пропускаются), с --delete
    удаляет файл или каталог после снятия блокировки. Возвращает 0,
    либо 2, если утилита запущена вне Windows.
    """
    args = build_parser().parse_args()
    if not NT:
        print('Доступно только в Windows (Restart Manager).')
        return 2
    app = AppCore(silent=True, progress=NullProgress())
    app.begin_run('tool')
    for p in args.paths:
        if not os.path.exists(fs.long_path(p)):
            print(f'{p}: не найдено')
            continue
        lockers = locks.find_lockers([p])
        if not lockers:
            print(f'{p}: блокировок не найдено')
        else:
            print(f'{p}: держат {len(lockers)} процессов')
            for rec in lockers:
                flag = ' [защищён — не трогаем]' if not locks._killable(app, rec) else ''
                print(f'  PID {rec["pid"]}: {rec["name"]}'
                      + (f' (служба {rec["service"]})' if rec.get('service') else '') + flag)
        if args.kill:
            killed = locks.free_path(app, p)
            print(f'  завершено процессов: {len(killed)}'
                  + (' · защищённые пропущены' if len(killed) != len(lockers) else ''))
        if args.delete:
            if os.path.isfile(fs.long_path(p)):
                ok = fs.delete_file(p)
                print(f'  удаление: {"ок" if ok else "не удалось"}')
            else:
                ok = fs.delete_tree(p)
                if not ok:
                    freed = 0
                    for kind, path, sz in fs.iter_tree(p):
                        if kind == 'file' and fs.delete_file(path):
                            freed += sz
                    ok = not os.path.exists(fs.long_path(p))
                    if ok:
                        print(f'  каталог удалён частично: файлы внутри освобождены ({human_size(freed)})')
                print(f'  удаление: {"ок" if ok else "не удалось"}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
