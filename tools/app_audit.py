import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.app import AppCore
from core.progress import NullProgress


def main():
    """Точка входа утилиты app_audit.py (модуль M89, v3.8.0).

    Умный аудит приложений: скрытность/маскарад, подделка свойств
    «Microsoft», привилегии, привязка к системе (COM/DLL-сайдлоад), сеть
    и взвешенный вердикт 0-100 по каждому приложению. Запуск:
      python tools/app_audit.py                # все приложения
      python tools/app_audit.py Telegram        # одно приложение (имя/путь)
      python tools/app_audit.py --out report.json
    Только чтение; изоляция/удаление — флаги основной программы
    (--app-isolate / --app-remove / --app-release).
    """
    p = argparse.ArgumentParser(prog='app_audit.py', description='Умный аудит приложений: '
                                 'скрытность/привилегии/подделки/сеть + вердикт (M89)')
    p.add_argument('name', nargs='*', help='имя или путь приложения (без значений — все)')
    p.add_argument('--out', metavar='FILE.json', help='экспорт отчёта в JSON')
    args = p.parse_args()
    app = AppCore(silent=True, progress=NullProgress())
    app.begin_run('app-audit')
    from core import appaudit
    query = ' '.join(args.name).strip() or None
    return appaudit.print_audit_report(app, query=query, out_path=args.out)


if __name__ == '__main__':
    sys.exit(main())
