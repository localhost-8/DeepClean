import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.app import AppCore
from core.model import human_size
from core.progress import NullProgress
from core.scanner import run_module_clean
from modules import MODULES, by_keys, get_mod


def build_parser():
    """Собирает argparse-парсер универсального CLI DeepClean (dc).

    Возвращает ArgumentParser: позиционные ключи модулей
    (M01..M78, группы all/security/network/junk/deep/traces),
    флаги --list, --clean, --yes и --dry-run.
    """
    p = argparse.ArgumentParser(prog='dc', description='DeepClean универсальный CLI: dc M58 M59 [--clean]')
    p.add_argument('modules', nargs='*', help='ключи модулей (M01..M78, all, security, network, junk, deep, traces)')
    p.add_argument('--list', action='store_true', help='список всех модулей')
    p.add_argument('--clean', action='store_true', help='выполнить очистку')
    p.add_argument('--yes', action='store_true', help='без подтверждения')
    p.add_argument('--dry-run', action='store_true')
    return p


GROUPS = {
    'security': ['M28', 'M29', 'M30', 'M32', 'M33', 'M52', 'M53', 'M56', 'M58', 'M59', 'M60', 'M61',
                 'M62', 'M63', 'M64', 'M65', 'M66', 'M68', 'M69', 'M73', 'M76'],
    'network': ['M25', 'M52', 'M58', 'M59', 'M60'],
    'junk': ['M01', 'M02', 'M03', 'M04', 'M06', 'M08', 'M09', 'M10', 'M11', 'M20', 'M21', 'M26', 'M27',
             'M57', 'M67', 'M70', 'M71', 'M72', 'M74', 'M77'],
    'deep': ['M57', 'M71', 'M72', 'M73', 'M74', 'M75', 'M76', 'M77', 'M78'],
    'traces': ['M14', 'M15', 'M16', 'M17', 'M18', 'M19', 'M53'],
}


def expand(keys):
    """Разворачивает список ключей модулей в явный перечень.

    Групповые ключи (security, network, junk, deep, traces, all)
    заменяются их составом из GROUPS/MODULES, прочие нормализуются
    к верхнему регистру. Возвращает список без повторений
    с сохранением порядка.
    """
    out = []
    for k in keys:
        if k.lower() in GROUPS:
            out.extend(GROUPS[k.lower()])
        elif k.lower() == 'all':
            out.extend(m['key'] for m in MODULES)
        else:
            out.append(k.upper() if k.lower().startswith('m') else k)
    seen = set()
    res = []
    for k in out:
        if k not in seen:
            seen.add(k)
            res.append(k)
    return res


def main():
    """Точка входа универсального CLI dc.

    Без аргументов или с --list печатает перечень всех модулей
    и группы; иначе сканирует выбранные модули и печатает находки,
    а по --clean (с подтверждением каждого модуля либо --yes)
    очищает их. Возвращает 0 или 2 (модули не найдены).
    Запуск: python tools/dc.py M58 M59 [--clean] [--yes].
    """
    args = build_parser().parse_args()
    if args.list or not args.modules:
        for m in MODULES:
            adm = 'admin' if m['admin'] else 'user'
            print(f'{m["id"]:5} L{m["level"]} {adm:5} {m["risk"]:6} {m["name"]}'
                  + (' [opt-in]' if m['opt_in'] else ''))
        print('\nгруппы: all, security, network, junk, deep, traces')
        return 0
    keys = expand(args.modules)
    mods = [m for m in by_keys(keys) if not (m['admin'] and not os.name == 'nt')]
    if not mods:
        print('модули не найдены:', ', '.join(keys))
        return 2
    app = AppCore(silent=True, progress=NullProgress())
    app.dry_run = args.dry_run
    app.begin_run('dc')
    grand = 0
    for mod in mods:
        findings = mod['scan'](app) or []
        total = sum(f.size for f in findings)
        grand += total
        print(f'{mod["id"]} {mod["name"]}: {len(findings)} объектов, ~{human_size(total)}')
        for f in findings[:15]:
            print(f'  [{f.risk:>6}] {f.action:<12} {str(f.target)[:84]} · {f.detail[:60]}')
        if len(findings) > 15:
            print(f'  ... и ещё {len(findings) - 15}')
        if args.clean and findings and not args.dry_run:
            if not args.yes:
                try:
                    ok = input(f'очистить {mod["id"]}? [y/N]: ').strip().lower() in ('y', 'yes', 'д', 'да')
                except (EOFError, KeyboardInterrupt):
                    ok = False
                if not ok:
                    continue
            res = run_module_clean(app, mod, findings)
            print(f'  -> {res.done}/{res.total}, ошибок {res.failed}, освобождено {human_size(res.freed)}')
    print(f'ВСЕГО: ~{human_size(grand)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
