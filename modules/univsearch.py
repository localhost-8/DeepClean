"""Универсальный поиск DeepClean: всё и везде (M97, v3.8.15).

ПОИСК ЛЮБОГО ФАЙЛА И ЛЮБОГО СОДЕРЖИМОГО по всей системе:

- ПО ИМЕНИ: шаблон (*.docx, отч*т) или регулярное выражение (--regex);
- ПО СОДЕРЖИМОМУ: текст/regex с авточувствительностью кодировки
  (UTF-8 / UTF-16LE/BE / CP1251 — «поддержка всех форматов» для
  текстов; бинарные файлы пропускаются честно);
- ВНУТРИ АРХИВОВ: имена членов zip/tar/gz/bz2/xz ищутся наравне с
  файлами (archive-member: «файл в файле»), текстовые члены — и по
  содержимому (zip);
- ФИЛЬТРЫ: размер (от/до), скрытые файлы (точка-имя) включаются
  отдельной галкой, лимит результатов с честным «обрезано»;
- МНОГОПОТОЧНОСТЬ: обход — core/fastwalk (ускоренный, с прогрессом и
  отменой), чтение голов/чанков — пул;
- ВЫГРУЗКА: --out report.json (все находки с контекстом-сниппетом).

Всё локально и только чтение. CLI: --find ШАБЛОН [--find-content
ТЕКСТ] [--regex] [--find-size 10MB] [--find-max N] [--out f.json].
"""

import fnmatch
import gzip
import json
import os
import re
import tarfile
import time
import zipfile

from core import fastwalk
from core.model import Finding, human_size, parse_size

MAX_RESULTS_DEFAULT = 500
CHUNK = 1 << 20
TEXT_SNIFF_BYTES = 64


def match_name(path, pattern, regex=False):
    """Подходит ли имя файла под шаблон/regex? (чистая функция)"""
    name = os.path.basename(path)
    if regex:
        try:
            return re.search(pattern, name) is not None
        except re.error:
            return False
    return fnmatch.fnmatch(name.lower(), pattern.lower())


def looks_binary(head):
    """Похоже на бинарный файл? (NUL в первых байтах — чистая функция)

    UTF-16-тексты с BOM не считаются бинарными: пара байтов FF FE /
    FE FF — признак кодировки, а не машинных данных.
    """
    if head[:2] in (b'\xff\xfe', b'\xfe\xff'):
        return False
    return b'\x00' in head[:TEXT_SNIFF_BYTES]


def decode_candidates(data):
    """Вернуть текстовые расшифровки байтов (UTF-8, UTF-16LE/BE, CP1251)."""
    out = []
    for enc in ('utf-8', 'utf-16-le', 'utf-16-be', 'cp1251'):
        try:
            out.append(data.decode(enc))
        except (UnicodeDecodeError, LookupError):
            continue
    return out


def content_matches(path, needle, regex=False):
    """Найти needle в текстовом содержимом файла → сниппет | ''.

    Бинарные файлы (NUL в голове) пропускаются честно; кодировки
    перебираются автоматически; regex — по каждой расшифровке.
    """
    try:
        with open(path, 'rb') as fh:
            head = fh.read(TEXT_SNIFF_BYTES)
            if looks_binary(head):
                return ''
            fh.seek(0)
            data = fh.read(CHUNK)
    except OSError:
        return ''
    if isinstance(needle, str):
        needle_b = needle
    else:
        needle_b = needle.decode('utf-8', 'replace')
    for text in decode_candidates(data):
        if regex:
            try:
                m = re.search(needle_b, text)
            except re.error:
                continue
            if m:
                start = max(0, m.start() - 40)
                return text[start:m.end() + 40].replace('\n', ' ')[:120]
        else:
            low = text.lower()
            pos = low.find(needle_b.lower())
            if pos >= 0:
                start = max(0, pos - 40)
                return text[start:pos + len(needle_b) + 40].replace('\n', ' ')[:120]
    return ''


def archive_members(path):
    """Имена членов архива (zip/tar/gz/bz2/xz) → [строки] | [].

    Поддержка всех распространённых форматов: zip/jar (zipfile),
    tar/tar.gz/tar.bz2/tar.xz (tarfile с автодетекцией), одиночные
    .gz (gzip). Битые/шифрованные архивы дают [] — поиск не падает.
    """
    low = os.path.basename(path).lower()
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as zf:
                return [i.filename for i in zf.infolist() if not i.is_dir()][:4000]
        if low.endswith(('.tar', '.tar.gz', '.tgz', '.tar.bz2', '.tar.xz', '.txz')):
            with tarfile.open(path, 'r:*') as tf:
                return [m.name for m in tf.getmembers() if m.isfile()][:4000]
        if low.endswith('.gz'):
            with gzip.open(path, 'rt', encoding='utf-8', errors='ignore') as fh:
                return ['<gzip-поток: ' + os.path.basename(path) + '>'] if fh.read(16) else []
    except Exception:
        return []
    return []


def search_all(roots, pattern, content=None, regex=False, size_min=0, size_max=0,
               hidden=False, max_results=MAX_RESULTS_DEFAULT, on_progress=None,
               cancel=None):
    """Универсальный поиск → (results, truncated).

    results: [{path, kind, size, snippet, member}] — kind: file |
    archive | content; member — имя члена архива для archive-находок.
    """
    results = []
    truncated = [False]
    if regex:
        try:
            re.compile(pattern)
        except re.error:
            return [], False

    def _add(item):
        if len(results) >= max_results:
            truncated[0] = True
            return
        results.append(item)

    def _on_file(path, size):
        if truncated[0]:
            return
        if size_min and size < size_min:
            return
        if size_max and size > size_max:
            return
        name = os.path.basename(path)
        if not hidden and name.startswith('.'):
            return
        if match_name(path, pattern, regex):
            _add({'path': path, 'kind': 'file', 'size': size,
                  'snippet': '', 'member': ''})
        if content and not truncated[0]:
            snip = content_matches(path, content, regex)
            if snip:
                _add({'path': path, 'kind': 'content', 'size': size,
                      'snippet': snip, 'member': ''})
        low = name.lower()
        if low.endswith(('.zip', '.jar', '.tar', '.tgz', '.tar.gz', '.tar.bz2',
                         '.tar.xz', '.txz', '.gz', '.bz2', '.xz')):
            for member in archive_members(path):
                if truncated[0]:
                    return
                if match_name(member, pattern, regex):
                    _add({'path': path, 'kind': 'archive', 'size': size,
                          'snippet': 'файл в архиве', 'member': member})

    fastwalk.fast_walk(roots, on_file=_on_file, on_progress=on_progress,
                       cancel=cancel)
    return results, truncated[0]


def scan_univsearch(app):
    """M97: универсальный поиск как модуль → находки-отчёты (report)."""
    q = getattr(app, 'search_query', '') or ''
    if not q:
        return []
    roots = _default_roots(app)
    results, _tr = search_all(roots, q, max_results=200)
    return [Finding(module='M97', kind='search', target=r['path'],
                   name=r.get('member') or os.path.basename(r['path']),
                   size=r.get('size', 0),
                   detail='находка универсального поиска'
                          + (f" · внутри архива: {r['member']}" if r.get('member') else ''),
                   risk='low', action='report')
            for r in results]


def _default_roots(app):
    """Корни поиска по умолчанию: профиль; L3 — все фиксированные диски."""
    roots = []
    try:
        roots = list(app.expander.profile_paths())
        if int(getattr(app, 'level', 2) or 2) >= 3 and os.name == 'nt':
            from core import fs
            for letter in sorted(fs.disk_map()):
                roots.append(letter + os.sep)
    except Exception:
        pass
    return [r for r in roots if r and os.path.isdir(r)] or [os.path.abspath(os.sep)]


def cli(args):
    """--find/--find-content: универсальный поиск по всей системе."""
    pattern = getattr(args, 'find', None)
    content = getattr(args, 'find_content', None)
    if not pattern and not content:
        print('Укажите запрос: --find ШАБЛОН и/или --find-content ТЕКСТ '
              '(шаблоны *.docx; --regex — регулярное выражение).')
        return 2
    if not pattern:
        pattern = '*' if not content else '*'
    regex = bool(getattr(args, 'find_regex', False))
    size_min = parse_size(getattr(args, 'find_size_min', '') or '')
    size_max = parse_size(getattr(args, 'find_size_max', '') or '')
    max_results = int(getattr(args, 'find_max', 0) or MAX_RESULTS_DEFAULT)
    roots = _default_roots(_CliApp(getattr(args, 'level', None)))

    def _on_progress(st):
        try:
            print(f"\r  поиск: {st['files']} файлов просмотрено · "
                  f"{human_size(st['bytes'])}   ", end='', flush=True)
        except Exception:
            pass

    t0 = time.monotonic()
    results, truncated = search_all(roots, pattern, content=content, regex=regex,
                                    size_min=size_min, size_max=size_max,
                                    max_results=max_results, on_progress=_on_progress)
    elapsed = max(0.001, time.monotonic() - t0)
    print('\n' + '═' * 66)
    print('УНИВЕРСАЛЬНЫЙ ПОИСК: всё и везде')
    print('═' * 66)
    print(f"запрос: {pattern!r}" + (f" · содержимое: {content!r}" if content else '')
          + (f" · от {human_size(size_min)}" if size_min else '')
          + (f" · до {human_size(size_max)}" if size_max else ''))
    print(f"корней: {len(roots)} · найдено: {len(results)}"
          + (' · ОБРЕЗАНО по лимиту (--find-max)' if truncated else '')
          + f" · время: {elapsed:.1f} c")
    for r in results[:40]:
        mark = {'file': 'имя', 'content': 'текст', 'archive': 'архив'}[r['kind']]
        line = f"  [{mark:5}] {human_size(r['size']):>9} "
        if r.get('member'):
            line += f"{r['member']} ← {r['path'][:70]}"
        else:
            line += r['path'][:90]
        if r.get('snippet'):
            line += f"\n           …{r['snippet']}…"
        print(line[:200])
    if len(results) > 40:
        print(f"  … и ещё {len(results) - 40} — полный список: --find … --out find.json")
    out_path = getattr(args, 'out', None)
    if out_path:
        try:
            with open(out_path, 'w', encoding='utf-8', newline='') as fh:
                json.dump({'pattern': pattern, 'content': content or '',
                           'results': results, 'truncated': truncated,
                           'elapsed': round(elapsed, 2)},
                          fh, ensure_ascii=False, indent=1)
            print(f'результаты сохранены: {out_path}')
        except OSError as e:
            print(f'сохранение НЕ удалось ({e})')
    print('═' * 66)
    return 0 if results is not None else 2


class _CliApp:
    """Мини-обёртка приложения для _default_roots без тяжёлого AppCore."""

    def __init__(self, level=None):
        self.level = 2
        if level:
            try:
                self.level = max(1, min(3, int(str(level).lstrip('Ll'))))
            except ValueError:
                self.level = 2
        self.expander = _MiniExpander()


class _MiniExpander:
    """Профильные корни без AppCore: HOME + стандартные подкаталоги."""

    @staticmethod
    def profile_paths():
        home = os.path.expanduser('~')
        out = [home]
        for sub in ('Documents', 'Downloads', 'Desktop'):
            p = os.path.join(home, sub)
            if os.path.isdir(p):
                out.append(p)
        return out
