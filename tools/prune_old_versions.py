import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.app import AppCore
from core.model import human_size
from core.progress import NullProgress
from core.scanner import run_module_clean
from modules import get_mod


def build_parser():
    """Собирает CLI-парсер утилиты prune_old_versions (модуль M40).

    Регистрирует флаги --clean (выполнить очистку), --yes (без
    подтверждения) и --dry-run (только анализ, без изменений).
    Возвращает argparse.ArgumentParser.
    """
    p = argparse.ArgumentParser(prog='prune_old_versions.py', description='Обрезка старых версий (app-x.y.z) — DeepClean модуль M40')
    p.add_argument('--clean', action='store_true', help='выполнить очистку найденного')
    p.add_argument('--yes', action='store_true', help='без подтверждения')
    p.add_argument('--dry-run', action='store_true', help='только анализ, без изменений')
    return p


def confirm():
    """Спрашивает у пользователя подтверждение очистки в консоли.

    Считывает ответ из stdin и возвращает True только для y/yes/д/да;
    при EOF или прерывании (Ctrl+C) возвращает False, то есть отказ.
    """
    try:
        return input('Выполнить очистку? [y/N]: ').strip().lower() in ('y', 'yes', 'д', 'да')
    except (EOFError, KeyboardInterrupt):
        return False


def main():
    """Точка входа: обрезка старых версий приложений (app-x.y.z), модуль M40.

    Сканирует каталоги старых версий, печатает находки (до 400 строк) и
    итог по количеству и размеру; при --clean и подтверждении (или --yes)
    выполняет очистку через run_module_clean и печатает статистику.
    Возвращает 0, 2 (модуль не найден) или 5 (были ошибки очистки).
    """
    args = build_parser().parse_args()
    mod = get_mod('M40')
    if not mod:
        print('модуль M40 не найден')
        return 2
    app = AppCore(silent=True, progress=NullProgress())
    app.dry_run = args.dry_run
    app.begin_run('tool')
    print(f'M40 · {mod["name"]} · риск: {mod["risk"]} · права: {"admin" if mod["admin"] else "user"}')
    findings = mod['scan'](app) or []
    total = sum(f.size for f in findings)
    for f in findings[:400]:
        print(f'  [{f.risk:>6}] {f.action:<10} {str(f.target)[:90]} · {f.detail[:70]}')
    if len(findings) > 400:
        print(f'  ... и ещё {len(findings) - 400}')
    print(f'итого: {len(findings)} объектов, ~{human_size(total)}')
    if not findings or not args.clean or args.dry_run:
        if args.dry_run and findings:
            print('(dry-run) изменения не выполнялись')
        return 0
    if not args.yes and not confirm():
        print('отменено')
        return 0
    res = run_module_clean(app, mod, findings)
    print(f'готово: {res.done}/{res.total}, ошибок: {res.failed}, освобождено: {human_size(res.freed)}')
    for e in res.errors[:10]:
        print('  ' + e[:100])
    return 0 if res.failed == 0 else 5


if __name__ == '__main__':
    sys.exit(main())
