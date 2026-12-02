import os
import time

from core import fs, hardening, winapi
from core.consts import (HOSTS_CRITICAL_DOMAINS, HOSTS_LOOPBACK, HOSTS_MASS_BLOCK_LIMIT, HOSTS_SIDECARS)
from core.model import ActionResult, Finding

NT = winapi.NT
FILE_ATTR_HIDDEN = 0x2
FILE_ATTR_SYSTEM = 0x4
FILE_ATTR_READONLY = 0x1


def classify_lines(text):
    """Классифицировать строки hosts на три группы угроз.

    Возвращает (hijack, remote, dup): подмена критичных доменов
    (HOSTS_CRITICAL_DOMAINS), редирект на внешний адрес вне loopback
    и дубликаты записей соответственно.
    """
    hijack, remote, dup = [], [], []
    seen = set()
    for lineno, ip, names in hardening.parse_hosts_lines(text):
        for name in names:
            base = name[4:] if name.startswith('www.') else name
            if base in HOSTS_CRITICAL_DOMAINS or any(base.endswith('.' + d) for d in HOSTS_CRITICAL_DOMAINS):
                hijack.append((lineno, ip, name))
            elif ip not in HOSTS_LOOPBACK:
                remote.append((lineno, ip, name))
            elif (ip, name) in seen:
                dup.append((lineno, ip, name))
            seen.add((ip, name))
    return hijack, remote, dup


def _etc_dir(app):
    """Определить каталог etc (hosts) по переменным окружения.

    Берётся SYSTEMROOT/WINDIR из собранного окружения (фолбэк
    C:\\Windows) и присоединяется System32\\drivers\\etc.
    """
    env = app.expander.build()['env']
    root = env.get('SYSTEMROOT') or env.get('WINDIR') or r'C:\Windows'
    return os.path.join(root, 'System32', 'drivers', 'etc')


def scan_hosts_deep(app):
    """Глубоко проанализировать файл hosts и вернуть Finding (M58).

    Классифицирует строки (подмена критичных доменов, внешние
    редиректы, дубликаты), детектирует масс-блок-листы, изменённые
    атрибуты файла (защита малвари) и остаточные файлы рядом с hosts.
    Правки выполняются только hosts_rewrite/hosts_attrs по подтверждению;
    диагностические находки — report. Оригинал сохраняется в память сессии.
    """
    m = 'M58'
    out = []
    etc = _etc_dir(app)
    p = os.path.join(etc, 'hosts')
    if not os.path.isfile(fs.long_path(p)):
        return out
    try:
        with open(fs.long_path(p), 'r', encoding='utf-8', errors='replace') as f:
            text = f.read()
    except OSError:
        return out
    hijack, remote, dup = classify_lines(text)
    for lineno, ip, name in hijack[:40]:
        out.append(Finding(module=m, kind='hosts', target=f'{p}:{lineno}', name=name, risk='high',
                           action='report', detail=f'{name} -> {ip}: подмена критичного домена (перехват логина/обновлений)'))
    for lineno, ip, name in remote[:40]:
        out.append(Finding(module=m, kind='hosts', target=f'{p}:{lineno}', name=name, risk='high',
                           action='report', detail=f'{name} -> {ip}: редирект на внешний адрес'))
    for lineno, ip, name in dup[:20]:
        out.append(Finding(module=m, kind='hosts', target=f'{p}:{lineno}', name=name, risk='low',
                           action='report', detail='дубликат записи'))
    n_active = len(hardening.parse_hosts_lines(text))
    n_block = sum(1 for _, ip, _ in hardening.parse_hosts_lines(text) if ip in ('0.0.0.0', '127.0.0.1'))
    if n_active > HOSTS_MASS_BLOCK_LIMIT:
        out.append(Finding(module=m, kind='hosts', target=p, name='hosts', risk='low', action='report',
                           detail=f'{n_active} активных записей ({n_block} блокировок) — блок-лист или следы mass-injection'))
    drop = sorted({ln for ln, _, _ in hijack} | {ln for ln, _, _ in remote})
    if drop:
        out.append(Finding(module=m, kind='hosts', target=p, name='hosts_rewrite', risk='high',
                           action='hosts_rewrite', extra={'drop': drop},
                           detail=f'хирургическое удаление {len(drop)} вредоносных строк (бэкап будет сохранён)'))
    try:
        st = os.stat(fs.long_path(p))
        attr = getattr(st, 'st_fileattributes', 0)
        if attr & (FILE_ATTR_HIDDEN | FILE_ATTR_SYSTEM | FILE_ATTR_READONLY):
            out.append(Finding(module=m, kind='hosts', target=p, name='hosts_attrs', risk='medium',
                               action='hosts_attrs', detail=f'атрибуты файла изменены (0x{attr:x}) — признак защиты малвари'))
    except OSError:
        pass
    for side in HOSTS_SIDECARS:
        sp = os.path.join(etc, side)
        if os.path.isfile(fs.long_path(sp)):
            out.append(Finding(module=m, kind='file', target=sp, name=side, size=fs.fsize(sp), risk='low',
                               action='delete', detail='остаток рядом с hosts'))
    return out


def _clear_readonly(p):
    """Снять атрибут «только чтение» chmod'ом 0o666.

    Возвращает True при успехе; OSError (нет прав, файл занят)
    молча приводит к False.
    """
    try:
        os.chmod(fs.long_path(p), 0o666)
        return True
    except OSError:
        return False


def clean_hosts_deep(app, findings):
    """Выполнить очистку hosts по находкам M58.

    hosts_rewrite хирургически удаляет перечисленные в extra['drop']
    строки (оригинал сохраняется в память сессии, атрибуты снимаются),
    hosts_attrs восстанавливает нормальные атрибуты файла через
    SetFileAttributesW, остальные действия — через движок. В dry_run
    правки не применяются; возвращает ActionResult.
    """
    r = ActionResult(module='M58', name='Hosts: глубокая очистка')
    r.started = time.time()
    etc = _etc_dir(app)
    p = os.path.join(etc, 'hosts')
    for f in findings:
        r.total += 1
        try:
            if f.action == 'hosts_rewrite':
                if app.dry_run:
                    r.done += 1
                    continue
                try:
                    with open(fs.long_path(p), 'r', encoding='utf-8', errors='replace') as fh:
                        lines = fh.read().splitlines(True)
                except OSError as e:
                    r.failed += 1
                    r.errors.append(f'{p}: {e}')
                    continue
                drop = set(f.extra.get('drop', []))
                # zero-trace: оригинал hosts сохраняется в RAM сессии
                try:
                    app.remember_backup('hosts', ''.join(lines).encode('utf-8'))
                    backup = 'в памяти сессии'
                except Exception:
                    backup = ''
                _clear_readonly(p)
                try:
                    with open(fs.long_path(p), 'w', encoding='utf-8', newline='') as fh:
                        fh.writelines(l for i, l in enumerate(lines, 1) if i not in drop)
                    r.done += 1
                    r.freed += sum(len(l) for i, l in enumerate(lines, 1) if i in drop)
                    if backup:
                        r.errors.append(f'оригинал hosts: {backup}')
                except OSError as e:
                    r.failed += 1
                    r.errors.append(f'{p}: {e}')
            elif f.action == 'hosts_attrs':
                if app.dry_run:
                    r.done += 1
                    continue
                ok = _clear_readonly(p)
                if NT and ok:
                    try:
                        import ctypes
                        k = winapi.kernel32
                        k.SetFileAttributesW(p, 0x80)
                        ok = True
                    except Exception:
                        ok = False
                r.done += 1 if ok else 0
                r.failed += 0 if ok else 1
            else:
                st = app.engine.execute(f)
                status = st.get('status', 'done')
                r.done += 1 if status in ('done', 'dry') else 0
                r.failed += 0 if status in ('done', 'dry') else 1
                r.freed += st.get('freed', 0)
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {e}')
    r.finished = time.time()
    return r
