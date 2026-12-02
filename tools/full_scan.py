import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.app import AppCore
from core.progress import NullProgress


def main():
    """Точка входа утилиты full_scan.py.

    Запускает расширенное сканирование всеми модулями по 10 секциям
    (без изменений в системе) и печатает отчёт с рекомендациями;
    --out экспортирует отчёт в JSON, --allow-highrisk включает
    модули высокого риска. Возвращает код возврата print_full_report.
    Запуск: python tools/full_scan.py [--out FILE] [--allow-highrisk].
    """
    p = argparse.ArgumentParser(prog='full_scan.py', description='Расширенное полное сканирование: '
                                                                 'все модули по 10 секциям + '
                                                                 'рекомендации (без изменений)')
    p.add_argument('--out', help='экспорт отчёта в JSON')
    p.add_argument('--allow-highrisk', action='store_true')
    args = p.parse_args()
    app = AppCore(silent=True, progress=NullProgress())
    app.begin_run('fullscan')
    from core.fullscan import print_full_report, run_full_scan
    findings_map, errors, skipped = run_full_scan(app, allow_highrisk=args.allow_highrisk)
    return print_full_report(app, findings_map, errors, skipped, out_path=args.out)


if __name__ == '__main__':
    sys.exit(main())
