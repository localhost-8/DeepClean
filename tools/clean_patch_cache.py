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
    """Собирает argparse-парсер утилиты clean_patch_cache.py.

    Возвращает ArgumentParser с флагами --clean, --yes и --dry-run
    (осиротевшие MSI/MSP патчи, модуль M08).
    """
    p = argparse.ArgumentParser(prog='clean_patch_cache.py', description='Осиротевшие MSI/MSP патчи — DeepClean модуль M08')
    p.add_argument('--clean', action='store_true', help='выполнить очистку найденного')
    p.add_argument('--yes', action='store_true', help='без подтверждения')
    p.add_argument('--dry-run', action='store_true', help='только анализ, без изменений')
    return p


def confirm():
    """Спрашивает в консоли подтверждение на запуск очистки.

    Возвращает True при ответе y/yes/д/да; False — при любом другом
    ответе, EOF или прерывании Ctrl+C (отказ трактуется безопасно).
    """
    try:
        return input('Выполнить очистку? [y/N]: ').strip().lower() in ('y', 'yes', 'д', 'да')
    except (EOFError, KeyboardInterrupt):
        return False


def main():
    """Точка входа утилиты clean_patch_cache.py (модуль M08).

    Ищет осиротевшие MSI/MSP патчи в кэше установщика Windows,
    печатает до 400 находок с объёмом и итог; по --clean
    с подтверждением (--yes — без запроса) выполняет очистку,
    --dry-run — только анализ. Возвращает 0 при успехе, 2 — если
    модуль не найден, 5 — при ошибках очистки.
    Запуск: python tools/clean_patch_cache.py [флаги].
    """
    args = build_parser().parse_args()
    mod = get_mod('M08')
    if not mod:
        print('модуль M08 не найден')
        return 2
    app = AppCore(silent=True, progress=NullProgress())
    app.dry_run = args.dry_run
    app.begin_run('tool')
    print(f'M08 · {mod["name"]} · риск: {mod["risk"]} · права: {"admin" if mod["admin"] else "user"}')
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
