"""Само-установщик DeepClean (v3.8.9): продукт разворачивает сам себя.

СБОРЩИК ВНУТРИ ПРОДУКТА: установщик скомпилирован внутрь DeepClean.exe
(Nuitka) — отдельный builder.py/installer на целевой машине НЕ нужен:

  DeepClean.exe --install-usb [X:]   установка ЦЕЛИКОМ на флешку:
                                     привязка к СЕРИЙНОМУ НОМЕРУ ТОМА
                                     флешки (media-режим: работает с
                                     любой машины, но только с этой
                                     флешки), файлы помечаются «только
                                     чтение», манифест целостности
                                     пересчитывается;
  DeepClean.exe --install-to <путь>  установка в папку/на диск:
                                     адаптивный первый запуск —
                                     установленная копия сама
                                     закрепится на первой машине;
  DeepClean.exe --selfcheck         многопоточная самопроверка
                                     продукта (SHA-256 всех файлов по
                                     манифесту, привязка, контейнер);
  DeepClean.exe --show-binding      состояние привязки продукта.

Установщик законно работает на ЛЮБОЙ машине (маршрутизируется в
main() ДО аппаратной привязки — развёртывание продукта не «работа с
даннымими»). Визуализация: полосы прогресса по фазам; проверка хэшей —
многопоточно (ThreadPoolExecutor, чистый stdlib). В исходниках (без
сборки) установщик разворачивает последний dist_protected/DeepClean
(если сборка уже делалась) — сам проект продолжает работать как
обычно.

Защита флешки от перезаписи — честно: программная (атрибуты «только
чтение» на каждом файле + контроль целостности SHA-256 при каждом
запуске) останавливает случайную перезапись; АППАРАТНАЯ защита —
переключатель read-only на корпусе флешки, если он есть (обычные
флешки без переключателя аппаратно не защищаются — это ограничение
носителя, а не программы).
"""

import concurrent.futures
import os
import shutil
import sys
import threading

TTY = sys.stdout.isatty() if hasattr(sys.stdout, 'isatty') else False
_PRINT_LOCK = threading.Lock()
COPY_SKIP_SUFFIXES = ('.old', '.dcnew', '.log', '.dcnew.tmp')
FILE_ATTRIBUTE_READONLY = 0x1


def bar(cur, total, width=24):
    """Полоса прогресса: '█████░░░░ 45%' (чистая функция)."""
    if total is None or total <= 0:
        return '█' * width + ' 100%'
    frac = max(0.0, min(1.0, float(cur) / float(total)))
    n = int(frac * width + 0.0001)
    return '█' * n + '░' * (width - n) + ' %3.0f%%' % (frac * 100.0)


def progress(label, cur, total):
    """Однострочная полоса прогресса (потокобезопасно)."""
    line = f'\r  {label} [{bar(cur, total)}]'
    with _PRINT_LOCK:
        try:
            sys.stdout.write(line)
            sys.stdout.flush()
        except (OSError, ValueError):
            pass


def progress_done(label, note=''):
    """Завершить строку прогресса (перевод строки + итог)."""
    with _PRINT_LOCK:
        try:
            if TTY:
                sys.stdout.write('\r' + ' ' * 78 + '\r')
            sys.stdout.write(f'  {label}' + (f' — {note}' if note else '') + '\n')
            sys.stdout.flush()
        except (OSError, ValueError):
            pass


def note(msg):
    """Строка состояния установщика (потокобезопасно)."""
    with _PRINT_LOCK:
        try:
            if TTY:
                sys.stdout.write('\r' + ' ' * 78 + '\r')
            print(msg, flush=True)
        except (OSError, ValueError):
            pass


def source_dist():
    """Каталог-источник продукта: свой дистрибутив или последний билд.

    Собранный exe — каталог самого exe; исходники — dist_protected/
    DeepClean от последней сборки BUILD.py (иначе None: разворачивать
    нечего, проект работает в режиме разработки).
    """
    exe = str(getattr(sys, 'executable', '') or '')
    if os.path.basename(exe).lower() == 'deepclean.exe':
        d = os.path.dirname(os.path.abspath(exe))
        if os.path.isfile(os.path.join(d, 'DeepClean.exe')):
            return d
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cand = os.path.join(here, 'dist_protected', 'DeepClean')
    if os.path.isfile(os.path.join(cand, 'DeepClean.exe')):
        return cand
    return None


def dist_files(src):
    """Файлы дистрибутива к установке — [(rel, full, size)].

    Пропускаются: старые копии самопрошивки (*.old/*.dcnew), журналы.
    """
    out = []
    for base, _dirs, names in os.walk(src):
        for fn in sorted(names):
            if any(fn.endswith(suf) for suf in COPY_SKIP_SUFFIXES):
                continue
            full = os.path.join(base, fn)
            rel = os.path.relpath(full, src)
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            out.append((rel.replace(os.sep, '/'), full, size))
    return sorted(out)


def removable_drives():
    """Съёмные диски (DRIVE_REMOVABLE) — список букв ('E'). Не-Windows: []."""
    if os.name != 'nt':
        return []
    out = []
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        k32.GetDriveTypeW.restype = ctypes.c_uint
        k32.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
        for code in range(ord('A'), ord('Z') + 1):
            letter = chr(code) + ':\\'
            if k32.GetDriveTypeW(letter) == 2:  # DRIVE_REMOVABLE
                out.append(chr(code))
    except Exception:
        return []
    return out


def pick_usb_drive(letter=None):
    """Выбрать флешку: по букве или интерактивно. Возвращает 'E:'|None."""
    drives = removable_drives()
    if not drives:
        note('Съёмные диски не найдены: вставьте флешку и повторите '
             '(или укажите букву: --install-usb E:).')
        return None
    if letter:
        l = letter.strip(':\\/ ').upper()
        if l and l[0] in drives:
            return l[0] + ':'
        note(f'Диск {l[0] if l else "?"}: не является съёмным (найдены: '
             + ', '.join(d + ':' for d in drives) + ').')
        return None
    if len(drives) == 1:
        return drives[0] + ':'
    if not sys.stdin or not sys.stdin.isatty():
        note('Несколько съёмных дисков (' + ', '.join(drives) + ') — укажите '
             'букву явно: --install-usb ' + drives[0] + ':')
        return None
    try:
        answer = input('Найдены съёмные диски: ' + ', '.join(drives) + '. '
                       'Введите букву: ').strip()
    except (EOFError, OSError):
        return None
    a = answer.strip(':\\/ ').upper()
    return a[0] + ':' if a and a[0] in drives else None


def _set_readonly(path):
    """Пометить файл «только чтение» (chmod + Windows-атрибут)."""
    try:
        os.chmod(path, 0o444)
    except OSError:
        pass
    if os.name == 'nt':
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            k32.SetFileAttributesW.restype = ctypes.c_int
            k32.SetFileAttributesW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]
            k32.SetFileAttributesW(path, FILE_ATTRIBUTE_READONLY)
        except Exception:
            pass


def write_protect(root):
    """Программная защита от перезаписи: все файлы «только чтение».

    Возвращает число защищённых файлов. Аппаратная защита — переключатель
    на корпусе флешки (если есть): обычные флешки без переключателя
    программно аппаратно не защищаются — говорим об этом честно.
    """
    n = 0
    for base, _dirs, names in os.walk(root):
        for fn in names:
            _set_readonly(os.path.join(base, fn))
            n += 1
    return n


def refresh_manifest(root):
    """Пересчитать манифест целостности SHA256SUMS.json в корне root.

    Обёртка над core/integrity.build_manifest — формат тот же, что у
    сборки; возвращает число файлов в манифесте (0 при сбое).
    """
    try:
        from core import integrity
        return integrity.build_manifest(root)
    except Exception:
        return 0


def sha256_file(path):
    """SHA-256 файла блоками по 256 КБ ('' при ошибке)."""
    import hashlib
    h = hashlib.sha256()
    try:
        with open(path, 'rb') as fh:
            for chunk in iter(lambda: fh.read(262144), b''):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ''


def verify_files_mt(root, entries=None, workers=None):
    """Многопоточная сверка SHA-256 файлов дистрибутива с манифестом.

    entries — [(rel, full)] (иначе обход root); workers — None →
    min(8, cpu). Возвращает (проверено, [проблемы]).
    """
    if entries is None:
        entries = [(os.path.relpath(os.path.join(b, f), root).replace(os.sep, '/'),
                    os.path.join(b, f))
                   for b, _d, fs in os.walk(root) for f in fs]
    workers = workers or min(8, os.cpu_count() or 4)

    def _check(item):
        rel, full = item
        return rel, sha256_file(full)

    digests = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for i, (rel, dig) in enumerate(pool.map(_check, entries), 1):
            digests[rel] = dig
            progress('Сверка хэшей', i, len(entries))
    mpath = os.path.join(root, 'SHA256SUMS.json')
    import json
    problems = []
    try:
        with open(mpath, encoding='utf-8') as fh:
            manifest = json.load(fh)
        for rel, want in manifest.items():
            got = digests.get(rel, '')
            if not got:
                problems.append(f'отсутствует: {rel}')
            elif got != want:
                problems.append(f'изменён: {rel}')
    except (OSError, ValueError) as e:
        problems.append(f'манифест не читается: {e}')
    return len(digests), problems


def install(target, media_volume=None, protect=False):
    """Установить продукт в каталог target. Возвращает код (0 — успех).

    media_volume: корень тома ('E:\\') — вшить в установленный exe
    media-привязку (серийный номер тома); иначе копия остаётся
    адаптивной (закрепится на первой машине первого запуска).
    protect: пометить файлы «только чтение» (флешка).
    """
    from core import consts
    src = source_dist()
    if not src:
        note('Источник установки не найден: запустите установщик из собранного '
             'продукта (DeepClean.exe) или соберите проект (python BUILD.py) — '
             'в исходниках без сборки разворачивать нечего.')
        return 1
    src_abs = os.path.abspath(src)
    dst = os.path.abspath(target)
    if src_abs == dst or dst.startswith(src_abs + os.sep):
        note('Цель установки внутри источника — выберите другой каталог.')
        return 1
    files = dist_files(src)
    if not files:
        note('Источник пуст — устанавливать нечего.')
        return 1
    total = sum(sz for _r, _f, sz in files)
    try:
        free = shutil.disk_usage(os.path.dirname(dst) or dst).free
    except OSError:
        free = total
    if free < total * 1.05 + 5 * 1024 * 1024:
        note(f'Недостаточно места: нужно ~{human(total)}, доступно {human(free)}.')
        return 1
    note(f'Установка DeepClean {getattr(consts, "VERSION", "")} → {dst}')
    note(f'Файлов: {len(files)}, объём: {human(total)}, привязка: '
         + ('том носителя (флешка)' if media_volume else 'первый запуск (адаптивная)'))
    os.makedirs(dst, exist_ok=True)
    done_bytes = 0
    copied = 0
    for rel, full, sz in files:
        dst_full = os.path.join(dst, *rel.split('/'))
        os.makedirs(os.path.dirname(dst_full), exist_ok=True)
        try:
            shutil.copyfile(full, dst_full)
        except OSError as e:
            note(f'ОШИБКА копирования {rel}: {e}')
            return 1
        done_bytes += sz
        copied += 1
        progress('Копирование', done_bytes, total)
    progress_done(f'Скопировано файлов: {copied} ({human(total)})')
    # привязка носителя вшивается в УСТАНОВЛЕННУЮ копию (media-режим)
    bound = ''
    if media_volume:
        from core import firstrun, hwbind
        vol = hwbind.volume_serial(media_volume)
        exe_dst = os.path.join(dst, 'DeepClean.exe')
        if vol and os.path.isfile(exe_dst):
            data = {'mode': 'media', 'hwid': vol,
                    'ts': int(__import__('time').time()), 'v': 1}
            if firstrun.write_binding(exe_dst, data):
                bound = f'том {media_volume} (серийный {vol})'
                note(f'Привязка к носителю вшита: {bound} — продукт работает '
                     'с любой машины, но ТОЛЬКО с этой флешки.')
            else:
                note('ПРЕДУПРЕЖДЕНИЕ: привязку к носителю вшить не удалось.')
                return 1
        else:
            note('ПРЕДУПРЕЖДЕНИЕ: серийный номер тома не прочитан — '
                 'установка без media-привязки.')
    # манифест целостности — заново (exe мог измениться вшиванием блоба)
    n = refresh_manifest(dst)
    progress_done(f'Манифест целостности пересчитан', f'{n} файлов')
    if protect:
        nro = write_protect(dst)
        note(f'Защита от перезаписи: {nro} файлов помечены «только чтение». '
             'Аппаратная защита — переключатель read-only на корпусе '
             'флешки (если есть): обычные флешки программно аппаратно '
             'не защищаются.')
    # многопоточная контрольная сверка
    entries = [(rel, os.path.join(dst, *rel.split('/'))) for rel, _f, _s in files]
    checked, problems = verify_files_mt(dst, entries)
    if problems:
        for p in problems[:10]:
            note('  ПРОБЛЕМА: ' + p)
        note('Установка завершена С ПРОБЛЕМАМИ — проверьте носитель.')
        return 1
    progress_done(f'Контрольная сверка', f'{checked} файлов, всё совпадает')
    mode_txt = ('носитель ' + bound) if bound else 'первый запуск закрепит копию на машине клиента'
    note('УСТАНОВКА ЗАВЕРШЕНА.')
    note(f'Запуск: {os.path.join(dst, "DeepClean.exe")} · привязка: {mode_txt}')
    return 0


def human(n):
    """Человекочитаемый размер (B/KB/MB/GB)."""
    for u in ('B', 'KB', 'MB', 'GB'):
        if n < 1024 or u == 'GB':
            return f'{n:.1f} {u}'
        n /= 1024.0


def cmd_selfcheck():
    """Многопоточная самопроверка продукта. Возвращает код."""
    from core import consts
    from core import firstrun
    src = source_dist()
    note(f'Самопроверка DeepClean {getattr(consts, "VERSION", "")}'
         + (f' ({src})' if src else ''))
    if not src:
        note('Продукт не собран (исходники): проверять дистрибутив нечего — '
             'сам проект работает в режиме разработки.')
        return 0
    checked, problems = verify_files_mt(src)
    if problems:
        for p in problems[:10]:
            note('  ПРОБЛЕМА: ' + p)
        note(f'ИТОГ: целостность НАРУШЕНА ({len(problems)} из {checked}).')
        return 1
    note(f'Целостность: {checked} файлов совпадают с манифестом.')
    info = firstrun.binding_info()
    if info.get('present'):
        note(f'Привязка: режим {info.get("mode")}, закреплено '
             f'{info.get("bound")} ({info.get("hwid")}).')
    else:
        note('Привязка: нет — закрепится на первой машине первого '
             'настоящего запуска (адаптивная).')
    try:
        from core import payload
        res = payload.load_payload()
        if res.get('present') and res.get('ok'):
            note('Контейнер данных: расшифровывается корректно.')
        elif res.get('present'):
            note('ПРОБЛЕМА: контейнер данных не расшифровывается.')
            return 1
        else:
            note('Контейнер данных: отсутствует (открытая сборка).')
    except Exception:
        note('Контейнер данных: не проверен (модуль недоступен).')
    note('ИТОГ: продукт в порядке.')
    return 0


def cmd_show_binding():
    """Показать состояние привязки. Возвращает код."""
    from core import firstrun
    info = firstrun.binding_info()
    if info.get('present'):
        note(f'Привязка: режим {info.get("mode")}, закреплено '
             f'{info.get("bound")} ({info.get("hwid")}).')
        note('Отпечаток хранится внутри исполняемого файла — отдельного '
             'файла-лицензии нет.')
    else:
        note('Привязка: нет. При адаптивной сборке продукт закрепится на '
             'первой машине первого настоящего запуска; флешка — '
             '--install-usb (привязка к тому флешки).')
    return 0


def cli(args):
    """Маршрут установщика (вызывается из main() ДО привязок)."""
    if getattr(args, 'show_binding', False):
        return cmd_show_binding()
    if getattr(args, 'selfcheck', False):
        return cmd_selfcheck()
    if getattr(args, 'install_to', None):
        return install(args.install_to)
    letter = getattr(args, 'install_usb', None)
    if letter is not None:
        drive = pick_usb_drive(None if str(letter) == '?' else letter)
        if not drive:
            return 1
        return install(os.path.join(drive + os.sep, 'DeepClean'),
                       media_volume=drive + os.sep, protect=True)
    return 0
