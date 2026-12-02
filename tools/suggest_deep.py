import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.app import AppCore
from core.model import human_size
from core.progress import NullProgress
from core.scanner import scan_modules_async
from core.suggest import build_suggestions
from modules import by_level


def build_parser():
    """Собирает argparse-парсер CLI утилиты.

    Регистрирует выбор уровня анализа --level/-l (1-3, по умолчанию 3)
    и возвращает готовый ArgumentParser для разбора аргументов.
    """
    p = argparse.ArgumentParser(prog='suggest_deep.py',
                                description='Сухой анализ системы + рекомендации более глубокой очистки')
    p.add_argument('--level', '-l', choices=['1', '2', '3'], default='3', help='уровень анализа (по умолчанию 3)')
    return p


def main():
    """Точка входа утилиты сухого анализа с рекомендациями.

    Прогоняет модули выбранного уровня в режиме dry-run, суммирует находки
    и потенциально освобождаемое место, печатает ошибки и список
    рекомендаций глубокой очистки с ключами модулей для запуска.
    Возвращает 0 после печати отчёта.
    """
    args = build_parser().parse_args()
    app = AppCore(silent=True, progress=NullProgress())
    app.dry_run = True
    app.begin_run('suggest')
    mods = [m for m in by_level(int(args.level), allow_highrisk=True) if not m['opt_in']]
    print(f'Анализ {len(mods)} модулей уровня L{args.level} (без изменений)...')
    findings_map, errors = scan_modules_async(app, mods)
    total = sum(len(v) for v in findings_map.values())
    total_size = sum(f.size for v in findings_map.values() for f in v)
    print(f'Находок: {total}, потенциально освобождаемо: ~{human_size(total_size)}')
    for key, err in list(errors.items())[:5]:
        print(f'  ошибка {key}: {err[:80]}')
    print('\nРекомендации глубокой очистки:')
    for i, s in enumerate(build_suggestions(app, findings_map), 1):
        mods_txt = ', '.join(s.get('mods', []))
        print(f'  {i}. {s["text"]} [{mods_txt}]')
    print('\nЗапуск: python DeepClean.py --modules <ключи> --yes · smart: python DeepClean.py --smart --yes')
    return 0


if __name__ == '__main__':
    sys.exit(main())
