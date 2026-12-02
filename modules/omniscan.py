"""Всеохватный сканер DeepClean: каждый файл, каждый формат (M96, v3.8.15).

ПРОФЕССИОНАЛЬНЫЙ СКАНЕР ВСЕГО: асинхронный многопоточный обход (core/
fastwalk) всех выбранных корней с классификацией КАЖДОГО файла по
сигнатуре формата (magic bytes — «поддержка всех форматов»):

- ФОРМАТЫ: PE/ELF/MachO (исполняемые), ZIP/JAR/APK/DOCX, 7z, RAR, GZ,
  BZ2, XZ, TAR, PDF, SQLite, ISO/UDF, OLE (старый Office), текстовые
  (UTF-8/UTF-16) и бинарные — сигнатурная таблица SNIFF_TABLE;
- МУСОР: типовые мусорные имена/шаблоны (*.tmp/*.old/*.dmp…), нулевые
  архивы, распухшие журналы (*.log > 200 МБ);
- УГРОЗЫ: поддельные системные имена в пользовательских каталогах
  (csrss.exe рядом с браузером), двойные расширения-ловушки
  (document.pdf.exe), скрытые исполняемые файлы (точка-имя + .exe);
- ДУБЛИКАТЫ: группы одинаковых файлов (размер → быстрый хэш головы →
  полный SHA-256, многопоточно) от 1 МБ;
- КРУПНЫЕ ФАЙЛЫ: гигантские объекты для ручного решения (report).

Глубина по уровню: L1 — профиль пользователя; L2 — профиль + Program
Files/ProgramData; L3 — все фиксированные диски. Прогресс — живой
(файлы/МБ/скорость), отмена — корректная; всё локально, без сети.
Находки — стандартные Finding: мусор/дубликаты — delete, угрозы —
quarantine, крупные — report. CLI: --omni (отчёт), --omni в меню 5.
"""

import fnmatch
import json
import os
import time

from core import fastwalk, fs, parallel
from core.consts import (JUNK_FILE_PATTERNS, PROTECTED_DIR_NAMES, PROTECTED_PROCESSES)
from core.model import Finding, human_size

NT = os.name == 'nt'

# Сигнатурная таблица форматов: (offset, magic, формат, класс).
SNIFF_TABLE = (
    (0, b'MZ', 'pe', 'исполняемый'),
    (0, b'\x7fELF', 'elf', 'исполняемый'),
    (0, b'\xfe\xed\xfa\xce', 'macho', 'исполняемый'),
    (0, b'\xfe\xed\xfa\xcf', 'macho', 'исполняемый'),
    (0, b'PK\x03\x04', 'zip', 'архив/контейнер'),
    (0, b'PK\x05\x06', 'zip', 'архив/контейнер'),
    (0, b'7z\xbc\xaf\x27\x1c', '7z', 'архив'),
    (0, b'Rar!\x1a\x07', 'rar', 'архив'),
    (0, b'\x1f\x8b', 'gz', 'архив'),
    (0, b'BZh', 'bz2', 'архив'),
    (0, b'\xfd7zXZ\x00', 'xz', 'архив'),
    (0, b'%PDF', 'pdf', 'документ'),
    (0, b'SQLite format 3\x00', 'sqlite', 'база'),
    (0, b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 'ole', 'документ'),
    (0, b'\x00\x00\x01\x00', 'ico', 'ресурс'),
    (0, b'GIF8', 'gif', 'медиа'),
    (0, b'\x89PNG', 'png', 'медиа'),
    (0, b'\xff\xd8\xff', 'jpg', 'медиа'),
    (0, b'BM', 'bmp', 'медиа'),
    (0, b'ID3', 'mp3', 'медиа'),
    (0, b'OggS', 'ogg', 'медиа'),
    (0, b'RIFF', 'wav/avi', 'медиа'),
    (4, b'ftyp', 'mp4/mov', 'медиа'),
    (0, b'\x1aE\xdf\xa3', 'mkv/webm', 'медиа'),
)
EXEC_FORMATS = frozenset(('pe', 'elf', 'macho'))
ARCHIVE_FORMATS = frozenset(('zip', '7z', 'rar', 'gz', 'bz2', 'xz'))
SNIFF_BYTES = 16
ZERO_ARCHIVE_LIMIT = 512 * 1024
HUGE_LOG_LIMIT = 200 * 1024 * 1024
DUP_MIN_SIZE = 1024 * 1024
QUICK_HASH_BYTES = 64 * 1024
DOUBLE_EXT_EXE = ('.pdf.exe', '.doc.exe', '.docx.exe', '.jpg.exe', '.png.exe',
                  '.txt.exe', '.xls.exe', '.xlsx.exe', '.mp4.exe', '.avi.exe')


def sniff(head, name=''):
    """Определить формат по сигнатуре → (формат, класс) | ('', '').

    Чистая функция: head — первые байты файла (до 16), name — имя для
    уточнения (tar без магии, текст по расширению не угадывается).
    """
    if not head:
        return '', ''
    for off, magic, fmt, cls in SNIFF_TABLE:
        if len(head) >= off + len(magic) and head[off:off + len(magic)] == magic:
            return fmt, cls
    low = (name or '').lower()
    if low.endswith('.tar'):
        return 'tar', 'архив'
    if head[:2] in (b'\xff\xfe', b'\xfe\xff'):
        return 'text', 'текст'
    if b'\x00' not in head:
        return 'text', 'текст'
    return 'binary', 'бинарный'


def read_head(path, limit=SNIFF_BYTES):
    """Первые байты файла ('' при ошибке доступа)."""
    try:
        with open(path, 'rb') as fh:
            return fh.read(limit)
    except OSError:
        return b''


def pick_roots(app, level=None):
    """Корни сканирования по уровню: L1 профиль; L2 + программы; L3 все диски."""
    level = level if level is not None else int(getattr(app, 'level', 2) or 2)
    try:
        exp = app.expander
        roots = list(exp.profile_paths())
        if level >= 2:
            roots += [r for r in exp.program_dirs() if r]
        if level >= 3 and NT:
            for letter, info in sorted(fs.disk_map().items()):
                root = info.mount if hasattr(info, 'mount') else (letter + os.sep)
                if root not in roots:
                    roots.append(root)
    except Exception:
        roots = []
    return [r for r in roots if r and os.path.isdir(r)]


def _path_is_protected(path):
    """Путь проходит через защищённый системный каталог?"""
    parts = str(path).replace('/', '\\').split('\\')
    return any(p.lower() in PROTECTED_DIR_NAMES for p in parts if p)

def _classify_collect(path, size, level, sink):
    """Классифицировать один файл в накопитель sink (dict со списками)."""
    low = os.path.basename(path).lower()
    for pat in JUNK_FILE_PATTERNS:
        if fnmatch.fnmatch(low, pat):
            sink['junk'].append((path, size))
            return
    if low.endswith(DOUBLE_EXT_EXE):
        sink['threats'].append((path, size, 'двойное расширение-ловушка'))
        return
    if low.startswith('.') and low.endswith(('.exe', '.dll', '.scr', '.com', '.bat', '.cmd')):
        sink['threats'].append((path, size, 'скрытый исполняемый файл'))
        return
    if low in PROTECTED_PROCESSES and not _path_is_protected(path):
        sink['threats'].append((path, size, 'поддельное системное имя'))
        return
    if size == 0 and low.endswith(('.zip', '.7z', '.rar', '.gz', '.tar', '.xz', '.bz2')):
        sink['junk'].append((path, size))
        return
    if low.endswith('.log') and size > HUGE_LOG_LIMIT:
        sink['junk'].append((path, size))
        return
    if size >= DUP_MIN_SIZE:
        sink['dupcand'].setdefault(size, []).append(path)
    if size >= (1024 * 1024 * 1024 if level >= 3 else 2 * 1024 * 1024 * 1024):
        sink['large'].append((path, size))


def scan_tree(roots, level=2, on_progress=None, cancel=None):
    """Пройтись по корням и классифицировать всё → (sink, stats, formats).

    Чистая логика: корни передаются явно (тесты — временные каталоги),
    прогон — многопоточный fastwalk с живым прогрессом и отменой.
    """
    sink = {'junk': [], 'threats': [], 'large': [], 'dupcand': {}, 'formats': {}}
    fmt_counts = sink['formats']

    def _on_file(path, size):
        _classify_collect(path, size, level, sink)
        head = read_head(path)
        fmt, _cls = sniff(head, os.path.basename(path))
        fmt_counts[fmt or 'неизвестный'] = fmt_counts.get(fmt or 'неизвестный', 0) + 1

    stats = fastwalk.fast_walk(roots, on_file=_on_file, on_progress=on_progress,
                               cancel=cancel)
    return sink, stats, fmt_counts


def find_duplicates(candidates, on_progress=None, cancel=None):
    """Найти реальные дубликаты из кандидатов {size: [path]} → [группы].

    Двухступенчато: быстрый хэш головы (64 КБ) → группы → полный
    SHA-256 многопоточно. Возвращает [{size, hash, paths}].
    """
    groups = []
    for size, paths in candidates.items():
        if len(paths) < 2:
            continue
        by_quick = {}
        for p in paths:
            h = parallel.sha256_file(p) if size <= QUICK_HASH_BYTES else _quick_hash(p)
            by_quick.setdefault(h or '?', []).append(p)
        for _h, plist in by_quick.items():
            if len(plist) < 2:
                continue
            digests = parallel.hash_files(plist, on_progress=on_progress)
            by_full = {}
            for p in plist:
                by_full.setdefault(digests.get(p, '?'), []).append(p)
            for hh, glist in by_full.items():
                if len(glist) > 1 and hh != '?':
                    groups.append({'size': size, 'hash': hh[:16], 'paths': sorted(glist)})
            if cancel is not None:
                try:
                    if cancel():
                        return groups
                except Exception:
                    pass
    return groups


def _quick_hash(path):
    """Быстрый хэш головы файла для первичной группировки."""
    import hashlib
    h = hashlib.sha256()
    try:
        with open(path, 'rb') as fh:
            h.update(fh.read(QUICK_HASH_BYTES))
        return h.hexdigest()
    except OSError:
        return ''


def findings_from_sink(sink, groups):
    """Собрать находки из накопителя сканирования → list[Finding]."""
    out = []
    for path, size in sink.get('junk', []):
        out.append(Finding(module='M96', kind='junk', target=path,
                           name=os.path.basename(path), size=size,
                           detail='мусорный файл всеохватного сканера',
                           risk='low', action='delete'))
    for item in sink.get('threats', []):
        path, size, why = item
        out.append(Finding(module='M96', kind='threat', target=path,
                           name=os.path.basename(path), size=size, detail=why,
                           risk='high', action='quarantine'))
    for g in groups:
        for p in g['paths']:
            out.append(Finding(module='M96', kind='duplicate', target=p,
                               name=os.path.basename(p), size=g['size'],
                               detail=f"дубликат {g['hash']} ({len(g['paths'])} копий)",
                               risk='medium', action='delete',
                               extra={'group': g['hash']}))
    for path, size in sink.get('large', []):
        out.append(Finding(module='M96', kind='large', target=path,
                           name=os.path.basename(path), size=size,
                           detail='крупный файл — решение за пользователем',
                           risk='low', action='report'))
    return out


def scan_omni(app):
    """M96: всеохватный сканер каждого файла → list[Finding]."""
    roots = pick_roots(app)
    if not roots:
        return []
    sink, _stats, _fmt = scan_tree(roots, level=int(getattr(app, 'level', 2) or 2))
    groups = find_duplicates(sink.get('dupcand', {}))
    return findings_from_sink(sink, groups)


def print_report(roots, level=2, out_path=None, on_progress=None, cancel=None):
    """Полный отчёт всеохватного сканера → (findings, formats, stats)."""
    t0 = time.monotonic()
    sink, stats, fmt_counts = scan_tree(roots, level=level, on_progress=on_progress,
                                        cancel=cancel)
    groups = find_duplicates(sink.get('dupcand', {}))
    findings = findings_from_sink(sink, groups)
    elapsed = max(0.001, time.monotonic() - t0)
    snap = stats.as_dict()
    print('\n' + '═' * 66)
    print('ВСЕОХВАТНЫЙ СКАНЕР: каждый файл, каждый формат')
    print('═' * 66)
    print(f"корней: {len(roots)} · файлов: {snap['files']} · каталогов: {snap['dirs']}"
          f" · объём: {human_size(snap['bytes'])}")
    print(f"скорость: {snap['speed_mbs']} МБ/с · время: {snap['seconds']} c"
          f" · ошибок доступа: {snap['errors']} · репарсов пропущено: {snap['links']}")
    if fmt_counts:
        top = sorted(fmt_counts.items(), key=lambda kv: -kv[1])[:12]
        print('форматы (по сигнатурам): '
              + ', '.join(f'{k}={v}' for k, v in top))
    by_kind = {}
    for f in findings:
        by_kind[f.kind] = by_kind.get(f.kind, 0) + 1
    print(f"находки: {len(findings)} · " + ' · '.join(f'{k}={v}' for k, v in sorted(by_kind.items())))
    for f in findings[:25]:
        print(f"  · [{f.risk:6}] {f.kind:9} {human_size(f.size):>10} {f.detail[:40]} · {f.target[:70]}")
    if len(findings) > 25:
        print(f"  … и ещё {len(findings) - 25} — полный список: --omni --out report.json")
    print(f"дубликатов-групп: {len(groups)}"
          + (f" · освобождаемо: {human_size(sum((len(g['paths']) - 1) * g['size'] for g in groups))}" if groups else ''))
    if out_path:
        payload = {'version': '3.8.15', 'elapsed': round(elapsed, 2),
                   'stats': snap, 'formats': fmt_counts,
                   'findings': [f.__dict__ for f in findings],
                   'groups': groups}
        try:
            with open(out_path, 'w', encoding='utf-8', newline='') as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=1)
            print(f'отчёт сохранён: {out_path}')
        except OSError as e:
            print(f'отчёт НЕ сохранён ({e})')
    print('═' * 66)
    return findings, fmt_counts, stats


def cli(args):
    """--omni: всеохватный отчёт по корням уровня (без изменений системы)."""
    level = 2
    raw = getattr(args, 'level', None)
    if raw:
        try:
            level = max(1, min(3, int(str(raw).lstrip('Ll'))))
        except ValueError:
            level = 2

    class _App:
        level = level

    roots = pick_roots(_App, level=level)
    if not roots:
        print('Корни сканирования не найдены (нет доступа).')
        return 2

    def _on_progress(st):
        try:
            print(f"\r  обход: {st['files']} файлов · {human_size(st['bytes'])}"
                  f" · {st['dirs']} каталогов   ", end='', flush=True)
        except Exception:
            pass

    findings, _fmt, _st = print_report(roots, level=level,
                                      out_path=getattr(args, 'out', None),
                                      on_progress=_on_progress)
    print('Изменений НЕ сделано — это диагностический прогон; очистка:'
          ' --modules M96 (план → подтверждение), поиск: --find.')
    return 0 if findings is not None else 2
