import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.app import AppCore
from core.progress import NullProgress


def main():
    """Точка входа утилиты умного поиска по категориям.

    Запускает run_search по выбранным категориям (временные файлы, кэши,
    дубликаты, пустые папки и др.), печатает отчёт, а с --out экспортирует
    результат в JSON. Возвращает 0 после завершения поиска.
    """
    p = argparse.ArgumentParser(prog='smart_search.py', description='Умный поиск по категориям '
                                                                    '(временные файлы, кэши, дубликаты, '
                                                                    'пустые папки, игры, мессенджеры, '
                                                                    'сеть, инвентаризация и др.)')
    p.add_argument('categories', nargs='?', default='all',
                   help='категории через запятую: temp,caches,duplicates,profiles,net,all '
                        '(список: python DeepClean.py --search-list)')
    p.add_argument('--out', help='экспорт результата в JSON')
    p.add_argument('--allow-highrisk', action='store_true')
    args = p.parse_args()
    app = AppCore(silent=True, progress=NullProgress())
    app.begin_run('search')
    from core.search import export_json, print_search_report, run_search
    result = run_search(app, args.categories, allow_highrisk=args.allow_highrisk)
    print_search_report(app, result)
    if args.out:
        print('Экспорт JSON: ' + str(export_json(result, args.out)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
