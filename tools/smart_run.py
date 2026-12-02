import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.app import AppCore
from core.progress import NullProgress
from modules import get_mod


def main():
    """Точка входа обёртки Smart-очистки одной командой.

    Перезапускает DeepClean.py с флагом --smart (гвардия, hosts/порты,
    персистентность, мусор), передавая --dry-run/--yes; на не-Windows
    только печатает подсказку. Возвращает код выхода дочернего процесса
    или 2 вне Windows.
    """
    p = argparse.ArgumentParser(prog='smart_run',
                                description='Smart-очистка одной командой: гвардия + hosts/порты + персистентность + мусор')
    p.add_argument('--dry-run', action='store_true', help='только анализ, без изменений')
    p.add_argument('--yes', action='store_true', help='без подтверждений (для расписания)')
    p.add_argument('--stealth-ok', action='store_true', help='не завершать сторонние фоновые программы')
    args = p.parse_args()
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if os.name == 'nt':
        import subprocess
        r = subprocess.run([sys.executable, os.path.join(root, 'DeepClean.py'), '--smart']
                           + (['--dry-run'] if args.dry_run else []) + (['--yes'] if args.yes else []))
        return r.returncode
    print('Smart-режим доступен только в Windows (здесь — только логика).')
    print('В Windows: python DeepClean.py --smart --yes')
    return 2


if __name__ == '__main__':
    sys.exit(main())
