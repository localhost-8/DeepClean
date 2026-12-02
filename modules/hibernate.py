"""Гибернация и системные файлы питания (M85): powercfg /h — полный контроль.

Модуль управляет файлом гибернации hiberfil.sys — одним из самых крупных
системных файлов (по умолчанию до 40% оперативной памяти):

СОСТОЯНИЯ:
- full    — powercfg /h on + /h /type full: гибернация и быстрый запуск,
            hiberfil.sys ≈ 40% RAM (заводское состояние Windows);
- reduced — powercfg /h /type reduced: остаётся только быстрый запуск,
            hiberfil.sys сжимается вдвое (≈ 20% RAM) — освобождает гигабайты;
- off     — powercfg /h off: hiberfil.sys удаляется целиком, гибернация и
            быстрый запуск отключаются (максимум места).

ЧТО ДЕЛАЕТ МОДУЛЬ:
1. СКАН (без прав администратора): определяет текущее состояние — реестр
   питания (HibernateEnabled), фактический размер hiberfil.sys, объём RAM
   и процент покрытия; строит находки с ЧЕСТНОЙ оценкой освобождаемого.
2. ОЧИСТКА (требует администратора): 'reduced' — перевод в уменьшенный
   режим (безопасно: быстрый запуск сохраняется, полностью обратимо);
   'off' — только отчёт с командой (применяется вручную или из CLI).
3. ВОССТАНОВЛЕНИЕ: исходное состояние запоминается в RAM (zero-trace) при
   первом изменении; --hibernate restore возвращает всё как было (или
   заводской full после перезапуска программы) — «всё восстановить в
   исходное состояние» работает всегда.
4. CLI: python DeepClean.py --hibernate status|reduce|off|on|full|restore
   — те же операции без меню (для сценариев и планировщика).

Границы безопасности: модуль меняет ТОЛЬКО настройки гибернации powercfg;
спящий режим (sleep), кнопки питания и схемы электропитания не трогаются.
В пользовательском режиме изменения не выполняются — только диагностика.
"""

import ctypes
import os
import subprocess
import time

from core import elevate, fs, winapi, winregapi
from core.model import Finding, human_size

NT = winapi.NT
POWER_KEY = r'HKLM\SYSTEM\CurrentControlSet\Control\Power'
MODE_OFF = 'off'
MODE_REDUCED = 'reduced'
MODE_FULL = 'full'


# v3.7.6: структура вынесена на уровень модуля — повторные объявления
# подклассов ctypes.Structure внутри функции на Python 3.14 вызывают
# access violation в ctypes._layout.get_layout.
class _MEMSTATUSEX(ctypes.Structure):
    """MEMORYSTATUSEX для GlobalMemoryStatusEx.

    Поля ullTotalPhys/ullAvailPhys дают полный и доступный объём
    физической RAM; dwLength заполняется до вызова.
    """
    _fields_ = [('dwLength', ctypes.c_ulong), ('dwMemoryLoad', ctypes.c_ulong),
                ('ullTotalPhys', ctypes.c_ulonglong), ('ullAvailPhys', ctypes.c_ulonglong),
                ('ullTotalPageFile', ctypes.c_ulonglong), ('ullAvailPageFile', ctypes.c_ulonglong),
                ('ullTotalVirtual', ctypes.c_ulonglong), ('ullAvailVirtual', ctypes.c_ulonglong),
                ('ullAvailExtendedVirtual', ctypes.c_ulonglong)]


def _ram_bytes():
    """Объём физической памяти в байтах (GlobalMemoryStatusEx).

    Вне Windows или при ошибке возвращает 0 — процент покрытия тогда не
    вычисляется, а оценки строятся только по фактическому размеру файла.
    """
    if not NT:
        return 0
    try:
        ms = _MEMSTATUSEX()
        ms.dwLength = ctypes.sizeof(_MEMSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
            return int(ms.ullTotalPhys)
    except Exception:
        pass
    return 0


def _hiberfile_path():
    """Путь к hiberfil.sys на системном диске (%SystemDrive%\\hiberfil.sys)."""
    drive = os.environ.get('SystemDrive') or 'C:'
    return os.path.join(drive + os.sep, 'hiberfil.sys')


def hibernate_state():
    """Собрать текущее состояние гибернации (только чтение, без изменений).

    Возвращает словарь: enabled (реестр HibernateEnabled), size (байт),
    ram (байт), percent (файл/RAM), mode ('off'/'reduced'/'full'/None),
    fast_startup (HiberbootEnabled) и текстовые поля для отчётов.
    Ошибки чтения не бросаются — попадают в поле error.
    """
    st = {'enabled': None, 'size': 0, 'ram': _ram_bytes(), 'percent': 0.0,
          'mode': None, 'fast_startup': None, 'error': ''}
    try:
        v = winregapi.query_value(POWER_KEY, 'HibernateEnabled')
        st['enabled'] = bool(int(v)) if v is not None else None
    except Exception as e:
        st['error'] = f'{type(e).__name__}: {e}'
    try:
        v = winregapi.query_value(POWER_KEY, 'HiberbootEnabled')
        st['fast_startup'] = bool(int(v)) if v is not None else None
    except Exception:
        pass
    try:
        st['size'] = fs.fsize(_hiberfile_path()) or 0
    except Exception:
        st['size'] = 0
    if st['ram'] and st['size']:
        st['percent'] = round(st['size'] * 100.0 / st['ram'], 1)
    if st['enabled'] is False or (not st['size'] and st['enabled'] is not None):
        st['mode'] = MODE_OFF
    elif st['size'] and st['ram']:
        # Эвристика по фактическому размеру: reduced ≈ 20% RAM, full ≈ 40%.
        st['mode'] = MODE_REDUCED if st['size'] * 100 <= st['ram'] * 30 else MODE_FULL
    elif st['enabled']:
        st['mode'] = MODE_FULL
    return st


def _mode_title(mode):
    """Человекочитаемое название режима гибернации для отчётов."""
    return {MODE_OFF: 'выключена (hiberfil.sys отсутствует)',
            MODE_REDUCED: 'уменьшенный (reduced, только быстрый запуск)',
            MODE_FULL: 'полный (full, гибернация + быстрый запуск)'}.get(mode, 'не определён')


def _powercfg(*args):
    """Выполнить powercfg с аргументами, вернуть (код, выхлоп).

    Окно скрыто (CREATE_NO_WINDOW); таймаут 30 с; ошибки запуска
    возвращаются как код 999 с текстом причины.
    """
    cmd = ['powercfg'] + [str(a) for a in args]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=30,
                           creationflags=0x08000000 if NT else 0)
        text = (r.stdout or b'') + (r.stderr or b'')
        return r.returncode, text.decode('utf-8', errors='replace').strip()
    except (subprocess.TimeoutExpired, OSError) as e:
        return 999, f'{type(e).__name__}: {e}'


def apply_mode(mode, ram=None):
    """Применить режим гибернации (требует администратора).

    Последовательности команд: off — /h off; reduced — /h on, затем
    /h /type reduced (с выключенной гибернацией тип не сменить);
    full — /h on, затем /h /type full. Возвращает (ok, текст отчёта).
    """
    ram = ram or _ram_bytes()
    if mode == MODE_OFF:
        rc, out = _powercfg('/h', 'off')
        return rc == 0, out
    rc, out = _powercfg('/h', 'on')
    if rc != 0:
        return False, out
    rc2, out2 = _powercfg('/h', '/type', mode)
    return rc2 == 0, (out2 or out)


def scan_hibernate(app):
    """Скан M85: состояние гибернации и честные оценки экономии.

    Возвращает находки: отчёт о текущем состоянии (всегда), предложение
    'reduced' с оценкой освобождаемого места (только под администратором
    и когда режим ещё не reduced/off) и справку по восстановлению.
    Система не меняется.
    """
    st = hibernate_state()
    out = []
    mode = st['mode']
    detail = (f"режим: {_mode_title(mode)} · hiberfil.sys: {human_size(st['size'])}"
              + (f" ({st['percent']:.0f}% RAM)" if st['percent'] else '')
              + f" · RAM: {human_size(st['ram'])}"
              + (f" · быстрый запуск: {'вкл' if st['fast_startup'] else 'выкл'}"
                 if st['fast_startup'] is not None else ''))
    out.append(Finding(module='M85', kind='hibernate_status', target=_hiberfile_path(),
                       name='Гибернация: состояние', risk='low', action='report', detail=detail))
    if st['error']:
        out.append(Finding(module='M85', kind='hibernate_status', target=POWER_KEY,
                           name='Гибернация: реестр недоступен', risk='low', action='report',
                           detail=f'чтение реестра питания не удалось ({st["error"]}) — '
                                  'состояние определено по размеру файла'))
    # Предложение перевода в reduced: только под админом и только если сейчас full.
    if mode == MODE_FULL and getattr(app, 'admin', False) and st['size'] and st['ram']:
        saved = max(0, st['size'] - int(st['ram'] * 0.2))
        if saved >= 512 * 1024 * 1024:  # предлагаем только при ощутимой экономии (>= 0.5 GB)
            out.append(Finding(module='M85', kind='hibernate_reduce', target=_hiberfile_path(),
                               name='Уменьшить hiberfil.sys (type reduced)',
                               size=saved, risk='medium', action='delete',
                               extra={'hibernate_mode': MODE_REDUCED},
                               detail=f'перевод в reduced: hiberfil.sys {human_size(st["size"])} → '
                                      f'~{human_size(int(st["ram"] * 0.2))} (гибернация выключится, '
                                      'быстрый запуск сохранится; восстановление: --hibernate restore/full)'))
    if mode in (MODE_FULL, MODE_REDUCED) and st['size']:
        # Отчётная справка: сколько освободит полное выключение (применяется вручную).
        out.append(Finding(module='M85', kind='hibernate_off_hint', target=_hiberfile_path(),
                           name='Выключение гибернации (справка)', size=0, risk='low', action='report',
                           detail=f'powercfg /h off освободит ещё {human_size(st["size"])} — '
                                  'отключит гибернацию и быстрый запуск; применяется вручную: '
                                  'python DeepClean.py --hibernate off'))
    return out


def clean_hibernate(app, findings):
    """Очистка M85: применить изменения гибернации по находкам.

    Требует администратора (powercfg); в пользовательском режиме все
    изменения помечаются skipped с подсказкой. Исходное состояние
    запоминается в RAM (app.remember_backup) один раз — восстановление
    доступно до конца сессии через restore_hibernate/--hibernate restore.
    Возвращает ActionResult с фактически освобождённым местом.
    """
    from core.model import ActionResult
    r = ActionResult(module='M85', name='Гибернация и системные файлы питания')
    r.started = time.time()
    for f in findings or []:
        if app.stop_event.is_set():
            r.errors.append('interrupted')
            break
        r.total += 1
        mode = (f.extra or {}).get('hibernate_mode')
        if not mode:
            r.skipped += 1
            continue
        if app.dry_run:
            r.done += 1
            continue
        if not app.admin:
            r.skipped += 1
            r.errors.append('изменение гибернации требует прав администратора '
                            '(перезапустите от имени администратора или --hibernate reduce)')
            continue
        before = hibernate_state()
        if app.restore_backup('hibernate') is None:
            app.remember_backup('hibernate', {'mode': before['mode'], 'size': before['size']})
        ok, out = apply_mode(mode, ram=before['ram'])
        time.sleep(0.5)  # файл пересоздаётся не мгновенно
        after = hibernate_state()
        freed = max(0, before['size'] - after['size'])
        if ok:
            r.done += 1
            r.freed += freed
        else:
            r.failed += 1
            r.errors.append(f'powercfg: {out[:120]}')
    r.finished = time.time()
    return r


def restore_hibernate(app=None):
    """Восстановить исходное состояние гибернации.

    Порядок: бэкап из RAM текущей сессии (что было до первого изменения
    M85) → при отсутствии — заводское значение Windows (full). Возвращает
    (ok, текст отчёта). Без прав администратора возвращает (False, причина).
    """
    admin = getattr(app, 'admin', True) if app is not None else True
    if not admin:
        return False, 'нужны права администратора'
    target = MODE_FULL
    source = 'заводское значение (full)'
    if app is not None:
        b = app.restore_backup('hibernate')
        if isinstance(b, dict) and b.get('mode') in (MODE_FULL, MODE_REDUCED, MODE_OFF):
            target = b['mode']
            source = f"исходное состояние сессии ({_mode_title(b['mode'])})"
    ok, out = apply_mode(target)
    return ok, (f'восстановлено: {source}' if ok else f'powercfg: {out[:120]}')


def run_cli(mode, app=None):
    """CLI --hibernate <режим>: status/reduce/off/on/full/restore.

    status читает состояние без изменений (работает без прав); остальные
    команды требуют администратора и выполняются немедленно. Возвращает
    код выхода: 0 — успех, 3 — не хватает прав, 4 — неизвестный режим.
    """
    mode = (mode or 'status').lower()
    st = hibernate_state()
    if mode in ('status', 'статус'):
        print('ГИБЕРНАЦИЯ — текущее состояние:')
        print(f'  режим: {_mode_title(st["mode"])}')
        print(f'  hiberfil.sys: {human_size(st["size"])}'
              + (f' ({st["percent"]:.0f}% RAM)' if st['percent'] else ''))
        print(f'  RAM: {human_size(st["ram"])}')
        if st['fast_startup'] is not None:
            print(f'  быстрый запуск: {"вкл" if st["fast_startup"] else "выкл"}')
        if st['mode'] == MODE_FULL and st['ram']:
            print(f'  потенциал: reduced освободит ~{human_size(max(0, st["size"] - int(st["ram"] * 0.2)))},'
                  f' off — {human_size(st["size"])}')
        return 0
    target = {'reduce': MODE_REDUCED, 'reduced': MODE_REDUCED, 'уменьшить': MODE_REDUCED,
              'off': MODE_OFF, 'выкл': MODE_OFF, 'off!': MODE_OFF,
              'on': MODE_FULL, 'full': MODE_FULL, 'вкл': MODE_FULL,
              'restore': 'restore', 'восстановить': 'restore'}.get(mode)
    if target is None:
        print(f'Неизвестный режим: {mode}. Доступно: status, reduce, off, on, full, restore.')
        return 4
    if not elevate.is_admin() and NT:
        # app может уже знать ответ (UAC уже спрашивался)
        if app is None or not getattr(app, 'admin', False):
            print('Изменение гибернации требует прав администратора.')
            print('Перезапустите: python DeepClean.py --hibernate ' + mode + ' (от имени администратора)')
            return 3
    if target == 'restore':
        ok, text = restore_hibernate(app)
        print(('ВОССТАНОВЛЕНИЕ: ' if ok else 'ОШИБКА: ') + text)
        return 0 if ok else 5
    if app is not None and app.restore_backup('hibernate') is None:
        app.remember_backup('hibernate', {'mode': st['mode'], 'size': st['size']})
    ok, out = apply_mode(target)
    if not ok:
        print('ОШИБКА powercfg: ' + out[:200])
        return 5
    time.sleep(0.5)
    after = hibernate_state()
    freed = max(0, st['size'] - after['size'])
    print(f'ГОТОВО: режим → {_mode_title(after["mode"])} · hiberfil.sys: '
          f'{human_size(st["size"])} → {human_size(after["size"])} · освобождено {human_size(freed)}')
    print('Восстановление: python DeepClean.py --hibernate restore (или full — заводской режим).')
    return 0
