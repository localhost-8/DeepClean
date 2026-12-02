import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import quarantine
from core.model import human_size


def main():
    """Точка входа утилиты quarantine_manage.

    Разбирает аргументы CLI, открывает дисковое хранилище старого карантина
    в %PROGRAMDATA%\\DeepClean\\quarantine и по флагам выводит список объектов,
    восстанавливает объект по ID или безвозвратно чистит хранилище.
    Возвращает код выхода: 0 — успех, 5 — не удалось восстановить.
    """
    p = argparse.ArgumentParser(prog='quarantine_manage',
                                description='КАРАНТИН СТАРЫХ ВЕРСИЙ DeepClean (до 3.3): список / '
                                            'восстановление / очистка дискового хранилища. '
                                            'Начиная с v3.3 карантин живёт только в RAM и исчезает '
                                            'при выходе — этот инструмент нужен лишь для остатков '
                                            'старых сборок в %PROGRAMDATA%\\DeepClean\\quarantine.')
    p.add_argument('--list', action='store_true', help='список объектов старого карантина')
    p.add_argument('--restore', metavar='ID', help='восстановить объект по ID')
    p.add_argument('--purge', action='store_true', help='безвозвратно удалить весь старый карантин')
    p.add_argument('--days', type=int, default=30, help='очистка старше N дней (для --purge)')
    args = p.parse_args()
    base = os.environ.get('PROGRAMDATA') if os.name == 'nt' else os.path.expanduser('~')
    qdir = os.path.join(base, 'DeepClean', 'quarantine')
    vault = quarantine.QuarantineVault(qdir)
    items = vault.items_meta()
    if args.restore:
        try:
            ok = vault.restore(args.restore)
        except Exception:
            ok = False
        print('восстановлен' if ok else f'не удалось восстановить {args.restore}')
        return 0 if ok else 5
    if args.purge:
        n, freed = vault.purge(args.days)
        print(f'удалено {n} объектов, {human_size(freed)}')
        return 0
    if not items:
        print(f'карантин пуст ({qdir})')
        return 0
    for it in items:
        if isinstance(it, dict):
            print(f'  {str(it.get("id", it.get("qid", "?")))[:38]:40} {human_size(it.get("size", 0)):>10}  '
                  f'{str(it.get("orig", it.get("origin", it.get("path", ""))))[:70]}')
        else:
            print('  ' + str(it)[:100])
    print(f'всего: {len(items)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
