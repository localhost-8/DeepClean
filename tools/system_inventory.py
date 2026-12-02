import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.app import AppCore
from core.progress import NullProgress


def main():
    """Точка входа утилиты инвентаризации системы (модуль M81).

    Разбирает аргументы CLI, инициализирует AppCore и печатает отчёт
    по ОС, профилям, учётным записям, драйверам, сертификатам и браузерам
    через print_inventory_report. Возвращает код этого отчёта.
    """
    argparse.ArgumentParser(prog='system_inventory.py', description='Инвентаризация системы: ОС, '
                                                                   'профили, учётные записи, '
                                                                   'драйверы, сертификаты, браузеры '
                                                                   '(модуль M81)').parse_args()
    app = AppCore(silent=True, progress=NullProgress())
    app.begin_run('inventory')
    from modules.sysinventory import print_inventory_report
    return print_inventory_report(app)


if __name__ == '__main__':
    sys.exit(main())
