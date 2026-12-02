import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.app import AppCore
from core.progress import NullProgress


def main():
    """Точка входа: сетевой анализ через модуль M79.

    Разбирает аргументы командной строки, создаёт тихий AppCore и печатает
    отчёт по входящим/исходящим соединениям, листенерам, процессам, службам
    и автозагрузке функцией print_net_report. Возвращает её код возврата.
    """
    argparse.ArgumentParser(prog='net_analysis.py', description='Умный анализ сети: входящие/'
                                                                'исходящие соединения, листенеры, '
                                                                'процессы, службы, автозагрузка '
                                                                '(модуль M79)').parse_args()
    app = AppCore(silent=True, progress=NullProgress())
    app.begin_run('net')
    from modules.netanalysis import print_net_report
    return print_net_report(app)


if __name__ == '__main__':
    sys.exit(main())
