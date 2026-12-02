import argparse
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import fs


def sha256(path, bufsize=1024 * 1024):
    """Вычисляет SHA-256 хэш файла блоками по 1 МБ.

    Открывает файл через long_path и читает его кусками bufsize,
    чтобы не грузить большие файлы в память целиком. Возвращает
    hex-digest или пустую строку при ошибке чтения (OSError).
    """
    h = hashlib.sha256()
    try:
        with open(fs.long_path(path), 'rb') as f:
            while True:
                b = f.read(bufsize)
                if not b:
                    break
                h.update(b)
    except OSError:
        return ''
    return h.hexdigest()


def main():
    """Точка входа утилиты инвентаризации и сверки SHA-256 хэшей.

    Собирает хэши файла или всех файлов каталога (с учётом --min-size),
    сохраняет их в JSON (-o) или сверяет с ранее сохранённой базой (-c),
    печатая изменённые и отсутствующие файлы. Возвращает 0 при успехе,
    2 — цель не найдена, 5 — есть расхождения с базой.
    """
    p = argparse.ArgumentParser(prog='verify_hashes',
                                description='SHA-256 хэши файлов/каталога: инвентаризация и сравнение с базой')
    p.add_argument('target', help='файл или каталог')
    p.add_argument('-o', '--out', help='сохранить хэши в JSON')
    p.add_argument('-c', '--check', metavar='JSON', help='сверить с ранее сохранённым JSON')
    p.add_argument('--min-size', type=int, default=0)
    args = p.parse_args()
    files = []
    if os.path.isfile(fs.long_path(args.target)):
        files = [args.target]
    elif os.path.isdir(fs.long_path(args.target)):
        for kind, p, _sz in fs.iter_tree(args.target, max_depth=8):
            if kind == 'file':
                files.append(p)
    else:
        print('не найдено:', args.target)
        return 2
    hashes = {}
    for p in files:
        try:
            if args.min_size and os.path.getsize(fs.long_path(p)) < args.min_size:
                continue
        except OSError:
            continue
        h = sha256(p)
        if h:
            hashes[p] = h
    if args.out:
        import json
        with open(args.out, 'w', encoding='utf-8') as f:
            json.dump(hashes, f, ensure_ascii=False, indent=1)
        print(f'сохранено {len(hashes)} хэшей: {os.path.abspath(args.out)}')
    if args.check:
        import json
        with open(args.check, 'r', encoding='utf-8') as f:
            base = json.load(f)
        changed = [p for p, h in hashes.items() if p in base and base[p] != h]
        missing = [p for p in base if p not in hashes]
        for p in changed:
            print(f'ИЗМЕНЁН: {p}')
        for p in missing:
            print(f'ОТСУТСТВУЕТ: {p}')
        print(f'изменено: {len(changed)}, отсутствует: {len(missing)}, проверено: {len(hashes)}')
        return 5 if (changed or missing) else 0
    for p, h in list(hashes.items())[:50]:
        print(f'{h[:16]}…  {p[:90]}')
    print(f'всего: {len(hashes)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
