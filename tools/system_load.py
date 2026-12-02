import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.app import AppCore
from core.progress import NullProgress


def main():
    """Точка входа утилиты анализа нагрузки на систему (модуль M75).

    Разбирает аргументы CLI, инициализирует AppCore и печатает отчёт
    о том, что нагружает систему, с рекомендациями глубокой очистки
    через print_load_report. Возвращает код этого отчёта.
    """
    argparse.ArgumentParser(prog='system_load.py', description='Что нагружает систему + рекомендации '
                                                               'глубокой очистки (модуль M75)').parse_args()
    app = AppCore(silent=True, progress=NullProgress())
    app.begin_run('tool')
    from modules.sysload import print_load_report
    return print_load_report(app)


if __name__ == '__main__':
    sys.exit(main())
