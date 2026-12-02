import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.app import AppCore
from core.progress import NullProgress
from modules import MODULES, by_keys


def main():
    """Точка входа утилиты export_findings.py.

    Сканирует выбранные модули (ключи M01..M76, группы
    security/network/junk/deep, all) и сохраняет все находки
    с метаданными в JSON-файл (по умолчанию deepclean_findings.json,
    путь задаётся -o/--out). Возвращает 0 или 2, если модули
    не найдены. Запуск: python tools/export_findings.py [модули] [-o FILE].
    """
    p = argparse.ArgumentParser(prog='export_findings', description='Сканировать модули и сохранить находки в JSON')
    p.add_argument('modules', nargs='*', default=['all'], help='M01..M76, all, security, network, junk, deep')
    p.add_argument('-o', '--out', default='deepclean_findings.json')
    args = p.parse_args()
    keys = []
    groups = {'security': ['M28', 'M29', 'M30', 'M32', 'M33', 'M52', 'M53', 'M56', 'M58', 'M59', 'M60',
                           'M61', 'M62', 'M63', 'M64', 'M65', 'M66', 'M68', 'M69', 'M73', 'M76'],
              'network': ['M25', 'M52', 'M58', 'M59', 'M60'],
              'junk': ['M01', 'M02', 'M03', 'M06', 'M08', 'M09', 'M10', 'M11', 'M20', 'M21', 'M26', 'M27',
                       'M57', 'M67', 'M70', 'M71', 'M72', 'M74'],
              'deep': ['M57', 'M71', 'M72', 'M73', 'M74', 'M75', 'M76']}
    for k in args.modules:
        if k.lower() in groups:
            keys.extend(groups[k.lower()])
        elif k.lower() == 'all':
            keys.extend(m['key'] for m in MODULES)
        else:
            keys.append(k.upper())
    mods = by_keys(list(dict.fromkeys(keys)))
    if not mods:
        print('модули не найдены')
        return 2
    app = AppCore(silent=True, progress=NullProgress())
    app.begin_run('export')
    out = {'generated': time.strftime('%Y-%m-%d %H:%M:%S'), 'modules': {}}
    for mod in mods:
        findings = mod['scan'](app) or []
        out['modules'][mod['key']] = {
            'name': mod['name'], 'risk': mod['risk'],
            'findings': [{'target': str(f.target), 'name': f.name, 'kind': f.kind, 'size': f.size,
                          'risk': f.risk, 'action': f.action, 'detail': f.detail} for f in findings]}
        print(f'{mod["id"]}: {len(findings)}')
    with open(args.out, 'w', encoding='utf-8') as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print('сохранено:', os.path.abspath(args.out))
    return 0


if __name__ == '__main__':
    sys.exit(main())
