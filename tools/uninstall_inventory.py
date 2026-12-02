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
    """Собирает argparse-парсер CLI утилиты.

    Регистрирует флаги --clean, --yes и --dry-run и возвращает готовый
    ArgumentParser для разбора аргументов командной строки.
    """
    p = argparse.ArgumentParser(prog='uninstall_inventory.py', description='Умный деинсталлятор (инвентаризация) — DeepClean модуль M39')
    p.add_argument('--clean', action='store_true', help='выполнить очистку найденного')
    p.add_argument('--yes', action='store_true', help='без подтверждения')
    p.add_argument('--dry-run', action='store_true', help='только анализ, без изменений')
    return p


def confirm():
    """Спрашивает у пользователя подтверждение очистки в интерактивном режиме.

    Читает ответ из stdin и возвращает True при согласии (y/yes/д/да);
    при EOF или прерывании (Ctrl+C) возвращает False, т.е. отказ.
    """
    try:
        return input('Выполнить очистку? [y/N]: ').strip().lower() in ('y', 'yes', 'д', 'да')
    except (EOFError, KeyboardInterrupt):
        return False


def main():
    """Точка входа умного деинсталлятора на базе инвентаризации (M39).

    Запускает сканирование модуля M39, печатает инвентаризацию программ
    с оценкой риска и суммарным размером, а с флагом --clean (после
    подтверждения) выполняет удаление через run_module_clean. Возвращает 0
    при успехе, 2 — модуль не найден, 5 — были ошибки очистки.
    """
    args = build_parser().parse_args()
    mod = get_mod('M39')
    if not mod:
        print('модуль M39 не найден')
        return 2
    app = AppCore(silent=True, progress=NullProgress())
    app.dry_run = args.dry_run
    app.begin_run('tool')
    print(f'M39 · {mod["name"]} · риск: {mod["risk"]} · права: {"admin" if mod["admin"] else "user"}')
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
