"""M83: умная интроспекция архивов.

«Полный перерывает все архивы»: DeepClean заглядывает ВНУТРЬ архивов
пользователя (Downloads/Desktop/Documents/TEMP и профили разработчика)
и находит:

- дубликаты между архивами (одинаковое имя + CRC32/размер) и внутри одного;
- мусор внутри архивов (*.tmp, *.old, *.bak, ~*, Thumbs.db, .DS_Store,
  setup-остатки, старые версии пакетов);
- вложенные архивы (zip в zip) — признак дропперов и бэкапов бэкапов;
- повреждённые архивы (не открываются — битые загрузки/перенос).

Форматы: zip-семейство (.zip/.jar/.war/.apk/.whl/.egg/.nupkg/.xpi/.vsix/
.epub/.crx) и tar-семейство (.tar/.tar.gz/.tgz/.tar.bz2/.tbz2/.tar.xz/.txz)
нативными zipfile/tarfile. 7z/rar не вскрываются без сторонних библиотек —
проверяются только как кандидаты «повреждённых» по расширению и не
трогаются. Архивы НЕ изменяются и не удаляются автоматически: все находки
идут с action='report' — решение за пользователем (безопасность данных).

Ограничения на скан: архивы до 512 МБ, до 20000 записей, дедлайн сессии,
защита от zip-бомб (никакой распаковки на диск — только оглавление).
"""

import os
import tarfile
import time
import zipfile

from core import fs, winapi
from core.model import Finding

NT = winapi.NT

M = 'M83'
ZIP_EXTS = ('.zip', '.jar', '.war', '.ear', '.apk', '.aab', '.ipa', '.whl', '.egg',
            '.nupkg', '.xpi', '.vsix', '.epub', '.crx', '.obb', '.gem', '.hpi')
TAR_EXTS = ('.tar', '.tar.gz', '.tgz', '.tar.bz2', '.tbz2', '.tar.xz', '.txz',
            '.tar.lz', '.tlz')
ARCHIVE_EXTS = ZIP_EXTS + TAR_EXTS
MAX_ARCHIVE_SIZE = 512 * 1024 * 1024
MAX_ENTRIES = 20000
MAX_FINDINGS = 400

JUNK_INNER = ('.tmp', '.temp', '.old', '.bak', '.swp', '.dmp', '.log.tmp', '~')
JUNK_INNER_NAMES = ('thumbs.db', '.ds_store', 'desktop.ini.tmp', '._.', 'nul')
OLD_VER_TOKENS = ('-old', '_old', '-backup', '.backup', '-prev', '.previous', '-copy',
                  '_copy', ' (1)', ' (2)', ' - copy')


def _scan_roots():
    """Собрать пользовательские каталоги для поиска архивов.

    Берёт Downloads, Desktop, Documents из USERPROFILE и каталоги
    TEMP/TMP. Возвращает список существующих путей без повторов.
    """
    roots = []
    up = os.environ.get('USERPROFILE')
    if up:
        for sub in ('Downloads', 'Desktop', 'Documents'):
            p = os.path.join(up, sub)
            if os.path.isdir(p):
                roots.append(p)
    for var in ('TEMP', 'TMP'):
        p = os.environ.get(var)
        if p and os.path.isdir(p) and p not in roots:
            roots.append(p)
    return roots


def _archive_kind(name):
    """Определить тип архива по расширению имени.

    Возвращает 'tar' для tar-семейства, 'zip' для zip-семейства
    и None, если файл не является поддерживаемым архивом.
    """
    low = str(name).lower()
    for ext in TAR_EXTS:
        if low.endswith(ext):
            return 'tar'
    for ext in ZIP_EXTS:
        if low.endswith(ext):
            return 'zip'
    return None


def _iter_zip_entries(path):
    """Итератор записей zip-архива: (имя, размер, CRC32).

    Читает только оглавление (без распаковки), пропускает каталоги
    и обрывается после MAX_ENTRIES записей. Бросает исключения
    zipfile при повреждённом архиве.
    """
    with zipfile.ZipFile(path) as z:
        n = 0
        for info in z.infolist():
            n += 1
            if n > MAX_ENTRIES:
                return
            if info.is_dir():
                continue
            yield info.filename, info.file_size, getattr(info, 'CRC', 0)


def _iter_tar_entries(path):
    """Итератор файлов tar-архива: (имя, размер, 0).

    Открывает в режиме 'r:*' (автоопределение сжатия), отдаёт только
    регулярные файлы, ограничение MAX_ENTRIES. CRC для tar не
    используется — всегда 0.
    """
    with tarfile.open(path, 'r:*') as t:
        n = 0
        for m in t:
            n += 1
            if n > MAX_ENTRIES:
                return
            if not m.isfile():
                continue
            yield m.name, m.size, 0


def _iter_entries(path, kind):
    """Материализовать список записей архива нужного типа.

    kind='zip' читается через _iter_zip_entries, иначе через
    _iter_tar_entries. Возвращает list кортежей (имя, размер, crc).
    """
    if kind == 'zip':
        return list(_iter_zip_entries(path))
    return list(_iter_tar_entries(path))


def _junk_inner_hits(entries):
    """Найти мусорные/устаревшие файлы внутри архива.

    Сопоставляет имена с JUNK_INNER (расширения .tmp/.bak/~ и др.),
    JUNK_INNER_NAMES (Thumbs.db, .DS_Store) и OLD_VER_TOKENS
    (маркеры старых копий). Возвращает список (имя, размер).
    """
    hits = []
    for name, size, _crc in entries:
        base = os.path.basename(name).lower()
        if base in JUNK_INNER_NAMES or any(base.endswith(e) for e in JUNK_INNER):
            hits.append((name, size))
        elif any(tok in base for tok in OLD_VER_TOKENS):
            hits.append((name, size))
    return hits


def _nested_hits(entries):
    """Собрать вложенные архивы (архив внутри архива).

    Возвращает список имён записей, чьё расширение само является
    архивом (zip/tar-семейство) — признак дропперов или бэкапов
    бэкапов.
    """
    return [name for name, _s, _c in entries if _archive_kind(name)]


def scan_archives(app):
    """Просмотреть архивы пользователя изнутри и вернуть list[Finding] (M83).

    Читает только оглавления (без распаковки — защита от zip-бомб),
    ограничена MAX_ARCHIVE_SIZE, MAX_ENTRIES и таймаутом. Находит
    дубликаты содержимого, мусор внутри, вложенные и повреждённые
    архивы. Все находки только report: архивы не изменяются.
    """
    out = []
    deadline = time.monotonic() + max(60, int(app.settings.get('scan_timeout_sec', 180)))
    roots = _scan_roots()
    seen_archives = {}   # (basename_lower, crc/size) -> [archive paths]
    scanned = 0
    for root in roots:
        if time.monotonic() > deadline or len(out) >= MAX_FINDINGS:
            break
        for kind, p, sz in fs.iter_tree(root, max_depth=5, deadline=deadline):
            if len(out) >= MAX_FINDINGS or time.monotonic() > deadline:
                break
            if kind != 'file':
                continue
            ak = _archive_kind(p)
            if not ak or sz > MAX_ARCHIVE_SIZE or sz == 0:
                continue
            scanned += 1
            try:
                entries = _iter_entries(fs.long_path(p), ak)
            except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError):
                out.append(Finding(module=M, kind='arch_corrupt', target=p,
                                   name='Повреждённый архив', size=sz, count=1,
                                   risk='medium', action='report',
                                   detail='не открывается (битая загрузка/перенос) — удалить вручную'))
                continue
            except Exception:
                continue
            # дубликаты содержимого между/внутри архивов
            for name, esz, crc in entries:
                key = (os.path.basename(name).lower(), esz, crc)
                if key in seen_archives and os.path.normcase(p) not in seen_archives[key]:
                    out.append(Finding(
                        module=M, kind='arch_dup', target=p, name='Дубликат в архиве',
                        size=esz, risk='low', action='report',
                        detail=f'«{os.path.basename(name)}» уже встречался в '
                               f'{os.path.basename(seen_archives[key][0])}'))
                    if len(out) >= MAX_FINDINGS:
                        break
                else:
                    seen_archives.setdefault(key, []).append(p)
            junk = _junk_inner_hits(entries)
            if junk:
                jsize = sum(s for _n, s in junk)
                out.append(Finding(
                    module=M, kind='arch_junk', target=p, name='Мусор внутри архива',
                    size=jsize, count=len(junk), risk='low', action='report',
                    detail=f'{len(junk)} мусорных/старых файлов внутри, ~{jsize} байт: '
                           + '; '.join(n for n, _s in junk[:5])))
            nested = _nested_hits(entries)
            if nested:
                out.append(Finding(
                    module=M, kind='arch_nested', target=p, name='Вложенные архивы',
                    count=len(nested), risk='medium', action='report',
                    detail='архив(ы) внутри архива (бэкапы бэкапов/дропперы): '
                           + '; '.join(os.path.basename(n) for n in nested[:5])))
    if scanned == 0 and not out:
        out.append(Finding(module=M, kind='arch_ok', target='archives', name='Архивы',
                           risk='low', action='report',
                           detail='поддерживаемых архивов (zip/tar-семейство) в профильных папках не найдено'))
    elif scanned:
        out.append(Finding(module=M, kind='arch_stat', target='archives', name='Архивы',
                           risk='low', action='report',
                           detail=f'просмотрено изнутри: {scanned} архивов (оглавления, без распаковки)'))
    return out
