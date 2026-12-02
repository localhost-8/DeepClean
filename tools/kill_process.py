import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import procman, ransom
from core.app import AppCore
from core.progress import NullProgress


def main():
    """Точка входа: приостановка, возобновление или завершение процесса.

    Ищет цель по PID или имени в снапшоте процессов, системные и защищённые
    процессы не трогает; без --yes запрашивает подтверждение по каждому PID.
    По флагам выполняет --resume/--suspend/kill, при --fwblock дополнительно
    блокирует исполняемый файл файрволом. Возвращает 0 или 2 (цель не найдена).
    """
    p = argparse.ArgumentParser(prog='kill_process',
                                description='Приостановить/убить процесс по имени или PID (защищённые не трогаются)')
    p.add_argument('target', help='PID или имя процесса, например notepad.exe')
    p.add_argument('--suspend', action='store_true', help='приостановить вместо завершения')
    p.add_argument('--resume', action='store_true', help='возобновить')
    p.add_argument('--fwblock', action='store_true', help='дополнительно блокировать файрволом')
    p.add_argument('--yes', action='store_true')
    args = p.parse_args()
    app = AppCore(silent=True, progress=NullProgress())
    rows = procman.snapshot(interval=0.0, with_exe=True)
    if args.target.isdigit():
        targets = [r for r in rows if r.get('pid') == int(args.target)]
    else:
        low = args.target.lower()
        targets = [r for r in rows if str(r.get('name', '')).lower() == low]
    if not targets:
        print('процесс не найден:', args.target)
        return 2
    for r in targets:
        name = r.get('name', '?')
        pid = r.get('pid', 0)
        if procman.is_protected_process(name) or procman.is_protected_pid(pid):
            print(f'ОТКАЗ: {name} (PID {pid}) — системный/защищённый процесс')
            continue
        print(f'{name} (PID {pid}, RAM {r.get("mem", 0) // 1024} KB)', end=': ')
        if not args.yes:
            try:
                if input('подтвердить? [y/N]: ').strip().lower() not in ('y', 'yes', 'д', 'да'):
                    print('пропущен')
                    continue
            except (EOFError, KeyboardInterrupt):
                print('пропущен')
                continue
        if args.resume:
            ok = procman.resume(pid)
        elif args.suspend:
            ok = procman.suspend(pid)
        else:
            ok = procman.kill(pid)
        extra = ''
        if args.fwblock and r.get('exe'):
            extra = ', файрвол: ' + str(ransom.firewall_block(r['exe']))
        print(('готово' if ok else 'ошибка') + extra)
    return 0


if __name__ == '__main__':
    sys.exit(main())
