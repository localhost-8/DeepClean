import os
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from core import fs, winapi
from core.consts import (CONTENT_DOC_EXTS, CONTENT_SCAN_MAX_BYTES, CONTENT_SCAN_MIN_BYTES,
                         CONTENT_SOFT_TRIGGER, CONTENT_TEXT_EXTS, EXPLOIT_STRING_MARKERS,
                         RTLO_CHAR, SCRIPT_HARD_PATTERNS, SCRIPT_SOFT_PATTERNS)

NT = winapi.NT
PE_HEADER_RE = re.compile(b'MZ.{20,600}?PE\x00\x00', re.S)
SCRIPT_HOST_RE = re.compile(r'(powershell|wscript|cscript|mshta|rundll32|cmd)\.exe', re.I)
B64_ARGS_RE = re.compile(r'(-enc|-e |[a-z0-9+/]{80,}={0,2}|frombase64)', re.I)


def read_head(path, limit=CONTENT_SCAN_MAX_BYTES):
    """Прочитать первые limit байт файла по длинному пути в бинарном виде.

    Возвращает b'' при любой ошибке чтения (v3.7.7: изолируется НЕ
    только OSError, но и любые другие исключения — ValueError на
    закрываемых дескрипторах и редкие сбои на занятых антивирусом
    целях). Дескриптор закрывается контекст-менеджером немедленно,
    поэтому «зависших» открытых файлов не остаётся. Используется как
    базовая операция чтения для всех проверок содержимого.
    """
    try:
        with open(fs.long_path(path), 'rb') as f:
            return f.read(limit)
    except Exception:
        return b''


def _decode_variants(data):
    """Декодировать буфер в текстовые варианты: UTF-8, UTF-16LE и Latin-1.

    Каждый вариант приводится к нижнему регистру; пустые строки отбрасываются;
    ошибки декодирования подавляются (errors='ignore'). Возвращает список строк.
    """
    out = []
    try:
        out.append(data.decode('utf-8', errors='ignore').lower())
    except Exception:
        pass
    try:
        out.append(data.decode('utf-16-le', errors='ignore').lower())
    except Exception:
        pass
    try:
        out.append(data.decode('latin-1', errors='ignore').lower())
    except Exception:
        pass
    return [t for t in out if t]


def script_danger_score(text):
    """Оценить опасность текста скрипта по сигнатурам из consts.

    Возвращает кортеж (число строгих совпадений SCRIPT_HARD_PATTERNS, число мягких
    SCRIPT_SOFT_PATTERNS, список найденных эксплойт-маркеров EXPLOIT_STRING_MARKERS).
    """
    hard = sum(1 for p in SCRIPT_HARD_PATTERNS if p in text)
    soft = sum(1 for p in SCRIPT_SOFT_PATTERNS if p in text)
    markers = [p for p in EXPLOIT_STRING_MARKERS if p in text]
    return hard, soft, markers


def is_embedded_pe(path, data=None):
    """Обнаружить встроенный PE-образ (дроппер) в файле с не-PE расширением.

    Для расширений .exe/.dll/... сразу False; ищет 'MZ...PE\0\0' по регулярке в
    первых 2 МБ. data можно передать заранее, иначе файл читается. Возвращает bool.
    """
    ext = os.path.splitext(str(path))[1].lower()
    if ext in ('.exe', '.dll', '.scr', '.sys', '.com', '.pif', '.ocx', '.cpl'):
        return False
    data = data if data is not None else read_head(path, 2 * 1024 * 1024)
    if len(data) < 64 or not data.startswith(b'MZ'):
        for m in PE_HEADER_RE.finditer(data):
            if m.start() > 0:
                return True
    return False


def lnk_is_dropper(path, data=None):
    """Проверить LNK-ярлык на запуск скрипт-хоста с закодированной нагрузкой.

    Проверяет магию заголовка LNK, затем ищет в текстовых вариантах (UTF-8/16/latin)
    упоминание скрипт-хоста и base64-аргументы либо строгие паттерны. Возвращает bool.
    """
    data = data if data is not None else read_head(path, 65536)
    if not data.startswith(b'L\x00\x00\x00\x01\x14\x02\x00'):
        return False
    texts = _decode_variants(data)
    for t in texts:
        if not SCRIPT_HOST_RE.search(t):
            continue
        if B64_ARGS_RE.search(t):
            return True
        if any(p in t for p in SCRIPT_HARD_PATTERNS):
            return True
    return False


def scan_file(path, data=None):
    """Просканировать содержимое файла на эвристические индикаторы угроз.

    Возвращает список кортежей (тип, описание, severity): RTLO в имени, встроенный
    PE в документе, эксплойт-маркеры/опасный скрипт в тексте, LNK-дроппер. Не-текстовые
    и не-документные расширения пропускаются (кроме RTLO-проверки имени).
    """
    out = []
    p = str(path)
    ext = os.path.splitext(p)[1].lower()
    if RTLO_CHAR in os.path.basename(p):
        out.append(('rtlo_name', 'RTLO в имени файла (маскировка расширения)', 'medium'))
    if ext not in CONTENT_TEXT_EXTS and ext not in CONTENT_DOC_EXTS and ext not in ('.txt', '.log', '.csv'):
        return out
    data = data if data is not None else read_head(p)
    if len(data) < CONTENT_SCAN_MIN_BYTES:
        return out
    if ext in CONTENT_DOC_EXTS and is_embedded_pe(p, data):
        out.append(('embedded_pe', 'встроенный EXE внутри документа/медиа (дроппер)', 'high'))
    if ext in CONTENT_TEXT_EXTS or ext in ('.txt', '.log', '.csv'):
        for t in _decode_variants(data):
            hard, soft, markers = script_danger_score(t)
            if markers:
                out.append(('exploit_marker', 'эксплойт-маркеры: ' + ', '.join(markers[:4]), 'high'))
                break
            if hard >= 1 or (hard + soft) >= CONTENT_SOFT_TRIGGER + 2:
                out.append(('danger_script', f'опасный скрипт (индикаторы: {hard} строгих, {soft} мягких)',
                            'high'))
                break
    if ext == '.lnk' and lnk_is_dropper(p, data):
        out.append(('lnk_dropper', 'ярлык запускает скрипт-хост с кодированной полезной нагрузкой', 'high'))
    return out


def map_files(files, fn, workers=8, deadline=None):
    """Применить функцию fn к списку файлов параллельно (ThreadPoolExecutor).

    Число воркеров ограничено 1..32; при достижении deadline оставшиеся задачи
    отменяются. Результаты собираются в список пар (путь, элемент); ошибки
    отдельных файлов изолируются и пропускаются.
    """
    out = []
    if not files:
        return out
    workers = max(1, min(workers, 32))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(fn, p): p for p in files}
        for fut in as_completed(futures):
            if deadline and time.monotonic() > deadline:
                for f in futures:
                    f.cancel()
                break
            p = futures[fut]
            try:
                res = fut.result()
            except Exception:
                continue
            if res:
                out.extend((p, item) for item in res)
    return out


def iter_targets(roots, max_depth=4, deadline=None, max_files=60000, exts=None):
    """Итератор файлов-кандидатов для сканирования содержимого по корням roots.

    Обходит деревья каталогов (fs.iter_tree) с ограничением глубины, размера файла
    (CONTENT_SCAN_MIN/MAX_BYTES), расширений и общего числа (max_files); уважает
    deadline. yield'ит пути файлов по одному.
    """
    seen = 0
    for root in roots:
        if deadline and time.monotonic() > deadline:
            return
        if not os.path.isdir(fs.long_path(root)):
            continue
        for kind, p, sz in fs.iter_tree(root, max_depth=max_depth, deadline=deadline):
            if kind != 'file':
                continue
            if sz < CONTENT_SCAN_MIN_BYTES or sz > CONTENT_SCAN_MAX_BYTES:
                continue
            ext = os.path.splitext(p)[1].lower()
            if exts is not None and ext not in exts:
                continue
            seen += 1
            if seen > max_files:
                return
            yield p
