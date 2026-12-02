"""Доктор продукта DeepClean (v3.8.15): --doctor.

Полная диагностика ЦЕЛОСТНОСТИ и ЗАЩИТЫ продукта в одном прогоне —
читает и объясняет, ничего не меняет (никаких записей на диск):

- трейлер манифеста в памяти (core/manifest_memory): есть/нет/подпись,
  версия сборки, число файлов, из чего состоит «чистое» тело exe;
- запасная проверка дисковой проекцией SHA256SUMS.json (лестница
  деградации v3.8.15): чем именно будет проверяться продукт, если
  трейлер не читается;
- привязка первого запуска (firstrun): режим, время закрепления;
- защищённые копии самовосстановления (selfheal): где лежат, сколько,
  читаются ли на ЭТОЙ машине;
- дистрибутив вокруг exe: сколько файлов манифеста на месте.

Зачем: отказ «манифест в памяти отсутствует» обязан объясняться —
доктор показывает, ЧТО именно не сходится (трейлер срезан? проекция
битая? копий нет?), вместо безмолвного кода 89. Диагностический
прогон: guard/привязки не создаются и не проверяются.
"""

import os
import sys

EXIT_OK = 0
EXIT_PROBLEMS = 3


def product_state(exe_path=None):
    """Состояние защиты продукта → dict (чистое чтение, без записей).

    Ключи: exe, trailer {present, ok, error, version, files},
    disk_projection {present, covers_exe, problems, checked},
    binding {present, mode, bound}, backups {count, roots, healthy},
    dist_files, problems [строки-диагнозы].
    """
    out = {'exe': '', 'trailer': {'present': False, 'ok': False, 'error': '',
                                  'version': '', 'files': 0},
           'disk_projection': {'present': False, 'covers_exe': False,
                               'checked': 0, 'problems': []},
           'binding': {'present': False, 'mode': '', 'bound': ''},
           'backups': {'count': 0, 'roots': [], 'healthy': 0},
           'dist_files': 0, 'problems': []}
    p = exe_path
    if not p:
        try:
            from core import firstrun
            if firstrun.frozen():
                p = firstrun.exe_path()
        except Exception:
            p = ''
    if not p and len(sys.argv) and sys.argv[0]:
        cand = os.path.abspath(sys.argv[0])
        if os.path.isfile(cand) and os.path.getsize(cand) > 500_000:
            p = cand
    if not p or not os.path.isfile(p):
        out['problems'].append('собранный exe не найден (исходники — '
                               'проверять нечего, всё в режиме разработки)')
        return out
    out['exe'] = os.path.abspath(p)
    # 1. Трейлер манифеста в памяти
    try:
        from core import manifest_memory as mm
        res = mm.read_embedded(out['exe'])
        t = out['trailer']
        t['present'] = bool(res['present'])
        t['ok'] = bool(res['ok'])
        t['error'] = str(res.get('error', '') or '')
        if res['present'] and res['ok']:
            tr = res.get('trailer') or {}
            t['version'] = str(tr.get('version', '') or '')
            t['files'] = len(tr.get('files') or {})
        elif res['present']:
            out['problems'].append('трейлер есть, но подпись/тело не '
                                   'сходится: ' + (t['error'] or 'повреждён'))
        else:
            out['problems'].append('трейлер манифеста в exe не читается '
                                   '(отсутствует/срезан/старая сборка)')
    except Exception as e:
        out['problems'].append(f'проверка трейлера сорвалась: {type(e).__name__}: {e}')
    # 2. Запасная проверка — дисковая проекция
    try:
        from core import manifest_memory as mm
        checked, dproblems = mm.disk_manifest_verify(out['exe'])
        d = out['disk_projection']
        d['checked'] = checked
        d['problems'] = list(dproblems[:5])
        d['present'] = checked > 0 and not dproblems
        d['covers_exe'] = d['present']
        if dproblems:
            out['problems'].append('дисковая проекция: ' + '; '.join(dproblems[:3]))
    except Exception as e:
        out['problems'].append(f'проверка проекции сорвалась: {type(e).__name__}: {e}')
    # 3. Привязка первого запуска
    try:
        from core import firstrun
        info = firstrun.binding_info(out['exe'])
        b = out['binding']
        b['present'] = bool(info.get('present'))
        b['mode'] = str(info.get('mode', '') or '')
        b['bound'] = str(info.get('bound', '') or '')
        if not b['present']:
            out.setdefault('notes', []).append(
                'привязки нет — первый настоящий запуск закрепит эту машину')
    except Exception:
        pass
    # 4. Защищённые копии самовосстановления
    try:
        from core import selfheal
        roots = selfheal.locations()
        copies = selfheal.collect_backups()
        bk = out['backups']
        bk['roots'] = list(roots)
        bk['count'] = sum(len(selfheal.backup_paths(r)) for r in roots)
        bk['healthy'] = len(copies)
        if roots and not copies:
            out.setdefault('notes', []).append(
                'копии самовосстановления пока не созданы (первый запуск '
                'создаёт их сам)')
    except Exception:
        pass
    # 5. Дистрибутив вокруг exe
    try:
        base = os.path.dirname(out['exe'])
        n = 0
        for _b, _d, fns in os.walk(base):
            n += len(fns)
        out['dist_files'] = n
    except OSError:
        pass
    return out


def report(state=None):
    """Человекочитаемый отчёт доктора (чистая функция от состояния)."""
    st = state if state is not None else product_state()
    lines = []
    lines.append('═' * 66)
    lines.append('ДОКТОР ПРОДУКТА DEEPCLEAN — полная диагностика защиты')
    lines.append('═' * 66)
    if not st.get('exe'):
        lines.append('exe: не найден — режим исходников, проверять нечего.')
    else:
        lines.append('продукт: ' + st['exe'])
        t = st['trailer']
        if t['ok']:
            lines.append(f"манифест в памяти: ЗДОРОВ — трейлер подписан, "
                         f"v{t['version']}, файлов в манифесте: {t['files']}")
        elif t['present']:
            lines.append('манифест в памяти: ПОВРЕЖДЁН — ' + (t['error'] or '?'))
        else:
            lines.append('манифест в памяти: ТРЕЙЛЕРА НЕТ — ' + (t['error'] or 'не читается'))
        d = st['disk_projection']
        if d['present']:
            lines.append(f"запасная проверка: дисковая проекция сходится "
                         f"({d['checked']} файлов) — продукт проверяется и без трейлера")
        else:
            lines.append('запасная проверка: ' + ('; '.join(d['problems'][:2]) or 'нет данных'))
        b = st['binding']
        if b['present']:
            lines.append(f"привязка: {b['mode']} · закреплено {b['bound']}")
        else:
            lines.append('привязка: нет — первый запуск закрепит эту машину')
        bk = st['backups']
        if bk['roots']:
            lines.append(f"копии самовосстановления: {bk['healthy']} здоровых "
                         f"из {bk['count']} в {len(bk['roots'])} местах")
        else:
            lines.append('копии самовосстановления: мест нет (профиль недоступен)')
        lines.append(f"файлов в папке продукта: {st['dist_files']}")
    for note in st.get('notes', []):
        lines.append('· ' + note)
    if st['problems']:
        lines.append('─' * 66)
        lines.append(f"ПРОБЛЕМЫ ({len(st['problems'])}):")
        for p in st['problems']:
            lines.append('  ! ' + p)
        lines.append('Рекомендация: восстановите продукт из оригинального ZIP '
                     '(--install-to) и запустите доктор снова.')
    else:
        lines.append('─' * 66)
        lines.append('Продукт полностью проверен: проблем не найдено.')
    lines.append('═' * 66)
    return '\n'.join(lines)


def cli(args=None):
    """--doctor: напечатать отчёт и вернуть код (0 чисто / 3 проблемы)."""
    try:
        from core import consts
        print(f'DeepClean {getattr(consts, "VERSION", "")} — доктор продукта')
    except Exception:
        print('DeepClean — доктор продукта')
    st = product_state()
    print(report(st))
    return EXIT_OK if not st['problems'] else EXIT_PROBLEMS
