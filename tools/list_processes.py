import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import procman
from core.model import human_size


def main():
    """Точка входа: вывод списка процессов, отсортированного по памяти.

    Берёт снапшот процессов через procman, сортирует по RAM и печатает
    топ-N строк (PID, память, CPU, потоки, приоритет, имя, путь, признак
    защищённости), с --json выдаёт те же данные в формате JSON.
    Возвращает 0.
    """
    p = argparse.ArgumentParser(prog='list_processes', description='Список процессов: PID, имя, RAM, приоритет')
    p.add_argument('--top', type=int, default=50, help='показать топ-N по памяти')
    p.add_argument('--json', action='store_true')
    args = p.parse_args()
    rows = procman.snapshot(interval=0.0, with_exe=True)
    rows.sort(key=lambda r: r.get('mem', 0), reverse=True)
    if args.json:
        import json
        print(json.dumps(rows[:args.top], ensure_ascii=False, indent=1))
        return 0
    print(f'{"PID":>7} {"RAM":>10} {"CPU%":>6} {"Nпот":>5} {"Приор":>8}  Имя / путь')
    for r in rows[:args.top]:
        exe = r.get('exe', '') or ''
        name = r.get('name', '?')
        cpu = r.get('cpu', 0.0)
        thr = r.get('threads', 0)
        prio = r.get('priority', '')
        prot = ' [защищён]' if procman.is_protected_process(name) else ''
        print(f'{r.get("pid", 0):>7} {human_size(r.get("mem", 0)):>10} {cpu:>6.1f} {thr:>5} {str(prio):>8}  '
              f'{name}{prot}' + (f' · {exe[:70]}' if exe else ''))
    print(f'всего процессов: {len(rows)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
