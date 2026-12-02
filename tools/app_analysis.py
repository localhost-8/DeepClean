import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.app import AppCore
from core.progress import NullProgress


def main():
    """Точка входа утилиты app_analysis.py (модуль M80).

    Создаёт AppCore в silent-режиме и печатает отчёт по приложениям:
    занимаемое место, файлы, кэши, temp, версии, подписи и похожие
    папки. Возвращает код возврата print_app_report (только анализ,
    без изменений в системе). Запуск: python tools/app_analysis.py.
    """
    argparse.ArgumentParser(prog='app_analysis.py', description='Умный анализ приложений: место, '
                                                                'файлы, кэши, temp, версии, '
                                                                'подписи, похожие папки '
                                                                '(модуль M80)').parse_args()
    app = AppCore(silent=True, progress=NullProgress())
    app.begin_run('app')
    from modules.appanalysis import print_app_report
    return print_app_report(app)


if __name__ == '__main__':
    sys.exit(main())
