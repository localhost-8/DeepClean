"""Диагностика DeepClean — просмотр и удаление конкретных файлов и папок.

Раздел минимален и сфокусирован на главных задачах: показать пользователю,
что занимает место (диски, ТОП ПАПОК, папки, файлы, процессы), выявить
конкретные проблемы, найти остатки удалённых программ и дать возможность
удалить выбранное прямо в программе — с диска и из системы целиком.

v3.8.16 — УМНЫЙ ВЫБОР (мультивыбор, приближённый ввод, умный браузер):
- МУЛЬТИВЫБОР ВЕЗДЕ: «4,5», «4-8», «x 4,5-7», «все» — осмотреть, удалить
  или обработать НЕСКОЛЬКО пунктов сразу; удаление идёт одним пакетом с
  единым подтверждением (delete_paths_interactive);
- ПРИБЛИЖЁННЫЙ ВВОД (core/smartinput.py): опечатки, русская/латинская
  раскладка («й»=«q», «ds[jl»=«выход»), синонимы и начала слов («осм»,
  «удал», «наз») понимаются во всех меню; точные сравнения «==» заменены
  членством «in» с допуском — ожидаемый ответ не обязан быть точным;
- УМНЫЙ БРАУЗЕР вместо dir (core/smartbrowser.py): параллельный сбор,
  умное распределение по категориям (системное/мусор/установщики/
  архивы/видео/ВМ/исходники/ИИ), умное выделение проблем (подсветка,
  умная сортировка: рекомендованное к очистке сверху), сводка по
  категориям и АВТОПИЛОТ «a» — система сама определяет безопасные к
  удалению записи и делает план за человека;
- меню диагностики принимает слова («диски», «браузер», «поиск»,
  «процессы», «карантин», «сравнить», «остатки») и несколько пунктов
  сразу («1,3», «2-4»).

v3.6 — остатки удалённых программ (пункт 8): индекс живого ПО (Uninstall,
Appx, ярлыки, процессы, Program Files) ⨯ каталоги ProgramData/AppData/
Program Files/Common Files/Public Documents, ключи реестра HKLM/HKCU
Software, призрачные записи Uninstall и мёртвые ярлыки; выбор
пользователем = подтверждение → полное авто-удаление с разблокировкой
процессов и предложением завершающего прогона L3.

v3.5 — умный анализ папок:
- «Обзор дисков» теперь ведёт в умный ТОП ПАПОК выбранного диска: только
  папки (как анализ приложений), с долей занятого места, чистым потенциалом
  (кэш/temp/логи/дампы/установщики) и списком конкретных проблем диска
  (аномально крупные, залежавшиеся, одноимённые дубликаты, корзина, кэш MSI);
- сравнение двух папок: размер/файлы/свежесть/уникальные записи — детектор
  двойных установок;
- замеры папок идут параллельно в пуле потоков (быстрее последовательных).

Удаление работает с автоматическим снятием ограничений:

- атрибут «только чтение» снимается автоматически;
- процессы, держащие файл (Restart Manager), выгружаются автоматически —
  кроме защищённых системных/антивирусных (граница безопасности проекта);
- неудаляемое из-за системных блокировок ставится в отложенное удаление
  (PendingFileRenameOperations) и исчезает после перезагрузки;
- ничто не пишется на диск: все отчёты и списки живут только в консоли
  (zero-trace).

Каждый пункт меню выполняется в обёртке изоляции сбоев: ошибка любого
действия не закрывает программу и не останавливает остальные пункты.

Всё остальное (разгрузка системы, устройства-призраки, анализаторы)
выполняется автоматически внутри уровней L1/L2/L3.
"""

import os
import shutil
import time

from core import diskan, expander, fs, locks, procman, safemode, smartbrowser, winapi
from core import smartinput
from core.model import Finding, human_size
from core.scanutil import is_protected_dir

NT = winapi.NT


def ask(prompt):
    """Задать вопрос и прочитать ответ пользователя.

    Прерывание (Ctrl+C/EOF) — это пустой ответ, а не ошибка: из любого
    диалога можно выйти, ничего не сломав.
    """
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        return ''


def confirm(text, default=False):
    """Да/нет-вопрос с выбором ответа по Enter.

    Enter принимает вариант по умолчанию (параметр default); согласие —
    y/yes/д/да/ок/ага и их опечатки (v3.8.16: приближённый ввод —
    smartinput.is_yes/is_no вместо точного «in ('y','д')»). Прерывание
    ввода трактуется как default, чтобы диалог никогда не блокировал
    выход.
    """
    try:
        ans = input(f'{text} [{"Y/n" if not default else "y/N"}]: ').strip().lower()
    except (EOFError, KeyboardInterrupt):
        return default
    if not ans:
        return default
    if smartinput.is_no(ans):
        return False
    return smartinput.is_yes(ans)


def pick(title, items):
    """Мультивыбор из пронумерованного списка.

    Поддерживаются номера, диапазоны (3-7) и «a»/«все» (все). Возвращает
    выбранные payload-элементы; пустой ввод — пустой список (отмена).
    """
    print(f'\n{title}')
    for i, (label, _payload) in enumerate(items, 1):
        print(f'  {i:>3}) {label}')
    sel = ask('Выбор (номера/диапазоны, a=все, Enter=пропуск): ')
    if not sel:
        return []
    if sel.lower() in ('a', 'ф', 'все', 'всё', 'all', '*'):
        return [p for _l, p in items]
    out = []
    for part in sel.replace(' ', '').split(','):
        if not part:
            continue
        if '-' in part:
            try:
                a, b = part.split('-', 1)
                for i in range(int(a), int(b) + 1):
                    if 1 <= i <= len(items):
                        out.append(items[i - 1][1])
            except ValueError:
                pass
        elif part.isdigit():
            i = int(part)
            if 1 <= i <= len(items):
                out.append(items[i - 1][1])
    return out


def drives_choice(app):
    """Показать диски и дать выбрать один (номером или буквой).

    Возвращает корень диска (например 'C:\\') или None при отмене.
    Используется как стартовая точка навигации.
    """
    ov = diskan.drive_overview()
    if not ov:
        print('Диски не найдены.')
        return None
    print(f'\n{"Диск":<5}{"Тип":<10}{"Метка":<17}{"ФС":<7}{"Всего":>10}{"Занято":>10}{"Свободно":>10}  Заполнение')
    for i, d in enumerate(ov, 1):
        print(f'{i:>2}. {d["root"]:<4}{d["type"]:<10}{d["label"][:16]:<17}{d["fs"]:<7}'
              f'{human_size(d["total"]):>10}{human_size(d["used"]):>10}{human_size(d["free"]):>10}  '
              f'{d["pct"]:5.1f}% [{diskan.bar(d["pct"])}]')
    sel = ask('Диск (номер или буква, Enter=отмена): ')
    if not sel:
        return None
    if sel.isdigit() and 1 <= int(sel) <= len(ov):
        return ov[int(sel) - 1]['root']
    up = sel.upper()
    for d in ov:
        if d['root'].startswith(up):
            return d['root']
    return None


def show_disk_overview(app):
    """Напечатать обзор всех дисков и предложить умный топ папок выбранного.

    Сначала таблица дисков (тип, метка, заполнение) — быстрая картина «где
    кончается место». Затем можно указать диск (номер/буква) и получить
    топ-лист ЕГО папок по размеру (v3.5: только папки, как анализ
    приложений) с проблемами и действиями. Только чтение, ничего не
    меняется и не сохраняется (zero-trace).
    """
    ov = diskan.drive_overview()
    if not ov:
        print('Диски не найдены.')
        return
    total = sum(d['total'] for d in ov)
    used = sum(d['used'] for d in ov)
    print(f'\n{"Диск":<5}{"Тип":<10}{"Метка":<17}{"ФС":<7}{"Всего":>11}{"Занято":>11}{"Свободно":>11}  Заполнение')
    for d in ov:
        print(f'{d["root"]:<5}{d["type"]:<10}{d["label"][:16]:<17}{d["fs"]:<7}'
              f'{human_size(d["total"]):>11}{human_size(d["used"]):>11}{human_size(d["free"]):>11}  '
              f'{d["pct"]:5.1f}% [{diskan.bar(d["pct"])}]')
    pct = used * 100.0 / total if total else 0
    print('-' * 84)
    print(f'ИТОГО: {human_size(total)}, занято {human_size(used)} ({pct:.1f}%)')
    print(f'Режим: {safemode.mode_name()}')
    sel = ask('Топ папок диска (номер или буква, Enter=выход): ')
    if not sel:
        return
    root = None
    if sel.isdigit() and 1 <= int(sel) <= len(ov):
        root = ov[int(sel) - 1]['root']
    else:
        up = sel.upper()
        for d in ov:
            if d['root'].startswith(up):
                root = d['root']
                break
    if root:
        top_folders_flow(app, root)


def _print_junk_breakdown(junk):
    """Напечатать разбор чистого потенциала по категориям.

    Показывает только непустые категории (кэш/temp/логи/дампы/установщики)
    и итог; если всё пусто — одну строку «мусора не найдено».
    """
    titles = {'cache': 'кэш', 'temp': 'temp', 'logs': 'логи', 'dumps': 'дампы',
              'installers': 'установщики'}
    parts = [f'{titles[cat]} {human_size(v)}' for cat, v in (junk or {}).items() if v]
    if parts:
        print('  Чистый потенциал: ' + ', '.join(parts)
              + f' — ИТОГО {human_size(sum((junk or {}).values()))}')
    else:
        print('  Чистый потенциал: мусора не найдено')


def _print_top_folders(app, root, depth):
    """Собрать и напечатать умный топ папок + проблемы диска.

    Возвращает (карта папок diskan.top_folders, список проблем) — данные
    используются повторно для действий по номеру (осмотр/удаление/junk).
    """
    du = None
    try:
        du = shutil.disk_usage(root)
    except OSError:
        du = None
    disk_used = du.used if du else None
    print(f'Умный анализ папок {root} (глубина {depth}, параллельно, до 4 минут)...')
    res = diskan.top_folders(root, top_n=30, max_depth=depth, app=app, disk_used=disk_used)
    if du:
        print(f'\n{root}: занято {human_size(du.used)} из {human_size(du.total)} · '
              f'обойдено {human_size(res["total"])} · файлов {res["files"]} · '
              f'каталогов {res["dirs"]} · потоков {res["workers"]} · '
              f'{res["elapsed"]:.0f} c' + (' · [ОБРЫВ ПО ВРЕМЕНИ — данные неполные]' if res['truncated'] else ''))
    print(f'\n{"№":>3} {"Размер":>10} {"%Занят":>7} {"Файлы":>8}  {"Чистый потенциал":<16} {"Гл":<3} Папка')
    print('-' * 100)
    for i, it in enumerate(res['items'], 1):
        junk_sum = sum(it['junk'].values())
        junk_txt = human_size(junk_sum) if junk_sum else '—'
        prot = ' [системная]' if it.get('protected') else ''
        print(f'{i:>3} {human_size(it["size"]):>10} {it.get("pct_used", 0.0):>6.1f}% {it["files"]:>8}  '
              f'{junk_txt:<16} {it["depth"]:<3} {it["path"]}{prot}')
    problems = diskan.find_disk_problems(res['items'], disk_used=disk_used)
    if problems:
        print(f'\nПРОБЛЕМЫ ДИСКА (выявлено {len(problems)}):')
        for i, p in enumerate(problems, 1):
            print(f'  {i}. {p["text"]}')
    else:
        print('\nПроблем не выявлено: аномальных по размеру папок нет.')
    return res, problems


def top_folders_flow(app, root=None):
    """Умный топ папок диска: только папки, как анализ приложений (v3.5).

    Показывает топ-30 папок по размеру с долей занятого места диска,
    чистым потенциалом (кэш/temp/логи/дампы/установщики) и глубиной; ниже —
    конкретные проблемы диска. Действия (v3.8.16 — мультивыбор и
    приближённый ввод): «4,5»/«4-8» — осмотреть НЕСКОЛЬКО папок в браузере
    подряд, «x 4,5-7» — удалить пакетом с авто-разблокировкой,
    «j 4,5» — чистый потенциал нескольких, сравнение двух, смена глубины/
    диска. Всё только чтение, кроме явного удаления.
    """
    if root is None:
        root = drives_choice(app)
        if not root:
            return
    depth = 2
    while True:
        res, _problems = _print_top_folders(app, root, depth)
        items = res['items']
        cmd = ask('№/№,№/№-№=осмотреть, x 4,5-7=удалить (с разблокировкой), '
                  'j 4,5=чистый потенциал, c=сравнить две папки, +/-=глубина, '
                  'r=пересчитать, s=другой диск, q=выход: ')
        if not cmd or smartinput.is_exit(cmd):
            return
        if smartinput.fuzzy_in(cmd, ('c', 'сравнить', 'сравнение', 'compare')):
            compare_folders_flow(app, preset=None)
            continue
        if smartinput.fuzzy_in(cmd, ('s', 'сменить', 'другой', 'диск')):
            nxt = drives_choice(app)
            if nxt:
                root = nxt
            continue
        if smartinput.fuzzy_in(cmd, ('r', 'пересчитать', 'обновить', 'refresh')):
            continue
        stripped = smartinput.norm(cmd)
        if stripped in ('+', '-'):
            depth = max(1, min(4, depth + (1 if '+' in stripped else -1)))
            continue
        act, rest = smartinput.split_cmd(cmd)
        if act and smartinput.fuzzy_in(act, smartinput.DELETE_WORDS):
            nums = smartinput.parse_nums(rest, len(items))
            if nums:
                delete_paths_interactive(
                    app, [items[n - 1]['path'] for n in nums])
            else:
                print('Пример: x 4,5-7 — номера после x.')
            continue
        if act and smartinput.fuzzy_in(act, ('j', 'потенциал', 'мусор', 'junk')):
            for n in smartinput.parse_nums(rest, len(items)):
                it = items[n - 1]
                print(f'\n{it["path"]} — {human_size(it["size"])}')
                _print_junk_breakdown(diskan.folder_junk_profile(it['path'])['junk'])
            continue
        nums = smartinput.parse_nums(cmd, len(items))
        if nums:
            for n in nums:
                browse_folder(app, start=items[n - 1]['path'])
            continue
        print('Не понял. Примеры: 4 · 4,5 · 4-8 · x 4,5-7 · j 3 · c · r · s · + · - · q '
              '(ввод приблизительный — «осм 4», «удал 2,3» тоже работают).')


def compare_folders_flow(app, preset=None):
    """Умное сравнение двух папок: статистика, разница, уникальное содержимое.

    Спрашивает два пути (или берёт preset — кортеж путей), параллельно
    измеряет обе папки и печатает сравнение построчно: размер, файлы,
    каталоги, свежесть, чистый потенциал, разница; затем записи, которые
    есть только в одной из папок (кандидаты на дубли/перенос). Действует
    и как детектор «двойных установок» — сравнение одноимённых папок
    с разных мест диска. Действия (v3.8.16): приближённый ввод и
    мультивыбор — «1,2» — осмотреть обе, «x 1,2» — удалить обе.
    """
    if preset:
        a, b = preset
    else:
        a = ask('Папка A (путь): ')
        b = ask('Папка B (путь): ')
    if not a or not b:
        print('Нужны два пути.')
        return
    if not os.path.isdir(fs.long_path(a)):
        print(f'A не существует или не папка: {a}')
        return
    if not os.path.isdir(fs.long_path(b)):
        print(f'B не существует или не папка: {b}')
        return
    print(f'Сравнение (параллельно):\n  A: {a}\n  B: {b}')
    cmp = diskan.compare_folders(a, b)
    if cmp is None:
        print('Не удалось измерить папки (доступ или таймаут).')
        return
    for side in ('a', 'b'):
        s = cmp[side]
        age = time.strftime('%Y-%m-%d', time.localtime(s['newest'])) if s['newest'] else '?'
        print(f'\n  {side.upper()}: {human_size(s["size"])} · файлов {s["files"]} · '
              f'каталогов {s["dirs"]} · последнее изменение {age}')
    diff = cmp['diff']
    print(f'\n  РАЗНИЦА: {"A больше на " + human_size(diff) if diff >= 0 else "B больше на " + human_size(-diff)}')
    if cmp['only_a']:
        print(f'\n  Только в A ({len(cmp["only_a"])}): ' + ', '.join(cmp['only_a'][:15]))
    if cmp['only_b']:
        print(f'  Только в B ({len(cmp["only_b"])}): ' + ', '.join(cmp['only_b'][:15]))
    if cmp['same_names']:
        print(f'  Общих записей верхнего уровня: {cmp["same_names"]}'
              + (' — похоже на копию одной папки' if len(cmp['only_a']) + len(cmp['only_b']) <= 3 else ''))
    act = ask('\n1=A, 2=B, 1,2=обе — осмотреть; x 1,2/x 1/x 2 — удалить; Enter=выход: ')
    if not act or smartinput.is_exit(act):
        return
    side, rest = smartinput.split_cmd(act)
    nums = smartinput.parse_nums(rest, 2)
    if side and smartinput.fuzzy_in(side, smartinput.DELETE_WORDS):
        if nums:
            delete_paths_interactive(app, [a if n == 1 else b for n in nums])
        return
    for n in smartinput.parse_nums(act, 2):
        browse_folder(app, start=a if n == 1 else b)


def top_on_drive(app):
    """Топ каталогов и файлов выбранного диска по размеру.

    Обход ограничен бюджетом времени (до 5 минут), поэтому на огромных
    дисках отчёт может помечаться как неполный — честно показываем метку.
    """
    root = drives_choice(app)
    if not root:
        return
    print(f'Анализ {root} (глубина 2, крупные файлы от 50 МБ, до 5 минут)...')
    t0 = time.time()
    res = diskan.analyze(root, top_dirs=30, top_files=30, deadline=time.monotonic() + 300)
    print(f'\n{root}: всего {human_size(res["total"])}, файлов {res["files"]}, каталогов {res["dirs"]}'
          + (' [ОБРЫВ ПО ВРЕМЕНИ]' if res['truncated'] else '') + f' ({time.time() - t0:.0f} c)')
    print('\nТоп каталогов:')
    for sz, p in res['top_dirs'][:30]:
        print(f'  {human_size(sz):>11}  {p}')
    print('\nТоп файлов:')
    for sz, p in res['top_files'][:30]:
        print(f'  {human_size(sz):>11}  {p}')


def _can_delete(app, path):
    """Проверить, разрешено ли удаление пути: (True, '') или (False, причина).

    Защита от необратимых ошибок: корень диска, системные/защищённые
    каталоги, корень профиля пользователя и корень программного каталога
    удалять нельзя. Конкретные вложенные файлы и папки — можно.
    """
    p = os.path.abspath(str(path))
    if len(p) <= 3:
        return False, 'корень диска'
    if is_protected_dir(p):
        return False, 'системный/защищённый каталог'
    for prof in app.expander.profile_paths():
        if os.path.normcase(os.path.abspath(prof)) == os.path.normcase(p):
            return False, 'профиль пользователя'
    for root in app.expander.program_dirs():
        if os.path.normcase(os.path.abspath(root)) == os.path.normcase(p):
            return False, 'каталог программ (корень)'
    if not os.path.exists(fs.long_path(p)):
        return False, 'не существует'
    return True, ''


def _print_holders(app, path):
    """Показать, что держит путь: процессы из папки и блокираторы файла.

    Использует Restart Manager (кто открыл файл) и список процессов,
    запущенных из папки. Защищённые процессы помечаются и не трогаются.
    Возвращает список незащищённых процессов-кандидатов на выгрузку.
    """
    killable = []
    lockers = []
    try:
        lockers = locks.find_lockers([path]) or []
    except Exception:
        lockers = []
    procs = []
    if os.path.isdir(fs.long_path(path)):
        try:
            procs = diskan.folder_processes(path) or []
        except Exception:
            procs = []
    if lockers:
        print(f'Файл/папку держат процессы ({len(lockers)}):')
        for rec in lockers[:20]:
            print(f'  PID {rec["pid"]:>6}  {rec["name"]}'
                  + (f' (служба {rec["service"]})' if rec.get('service') else ''))
    if procs:
        print(f'Запущено из этой папки: {len(procs)}')
        for pr in procs[:20]:
            mark = ' [защищён]' if pr.get('protected') else ''
            print(f'  PID {pr["pid"]:>6}  {pr["name"]}{mark}')
    for pr in procs:
        if not pr.get('protected'):
            killable.append(pr['pid'])
    return killable


def delete_paths_interactive(app, paths):
    """Удалить НЕСКОЛЬКО файлов/папок одним пакетом (мультивыбор, v3.8.16).

    Конвейер: проверки безопасности каждой цели → сводный список с
    размерами → держатели (по каждой цели) → ОДНО подтверждение на весь
    пакет (второе — если есть папки) → автоматическая разблокировка:
    выгрузка незащищённых процессов-держателей, снятие «только чтение»,
    повтор удаления, при системной блокировке — отложенное удаление после
    перезагрузки. Защищённые процессы (Defender, системные) не трогаются.
    Отклонённые цели честно перечисляются и пропускаются.
    """
    targets, rejected = [], []
    for p in paths or []:
        ok, why = _can_delete(app, p)
        if ok:
            targets.append(p)
        else:
            rejected.append((p, why))
    for p, why in rejected:
        print(f'Пропущено: {p} — {why}')
    if not targets:
        print('Нечего удалять.')
        return
    print(f'\nПАКЕТНОЕ УДАЛЕНИЕ ({len(targets)} целей):')
    total = 0
    files_n = dirs_n = 0
    for p in targets:
        if os.path.isdir(fs.long_path(p)):
            size, files, dirs, _new = fs.dir_size(p, deadline=time.monotonic() + 120)
            dirs_n += 1
        else:
            size, files, dirs = fs.fsize(p), 0, 0
            files_n += 1
        total += size
        print(f'  {human_size(size):>11}  {p}')
    print(f'Итого: {human_size(total)} ({dirs_n} папок, {files_n} файлов).')
    for p in targets:
        _print_holders(app, p)
    if app.dry_run:
        print('(dry-run) удаление не выполнено.')
        return
    if not confirm(f'УДАЛИТЬ ВСЕ {len(targets)} ОБЪЕКТОВ БЕЗВОЗВРАТНО?', default=False):
        print('Отменено — система не изменена.')
        return
    if dirs_n and not confirm('Точно? Папки удаляются ЦЕЛИКОМ (второе подтверждение).',
                              default=False):
        print('Отменено — система не изменена.')
        return
    if app.engine is None:
        app.begin_run('diag')
    # Автоматическое снятие ограничений: движок с force_procs сам снимает
    # атрибут readonly, выгружает незащищённых держателей (Restart Manager)
    # и повторяет удаление; защищённые процессы не завершаются никогда.
    prev_force = bool(getattr(app, 'force_procs', False))
    app.force_procs = True
    done = pending = failed = 0
    killed = freed = 0
    try:
        for p in targets:
            try:
                st = app.engine.execute(
                    Finding(module='diag', kind='dir', target=p, action='delete')) or {}
            except Exception as e:
                print(f'  {p}: сбой изолирован — {type(e).__name__}: {e}')
                failed += 1
                continue
            status = st.get('status', 'failed')
            killed += int(st.get('killed', 0) or 0)
            freed += int(st.get('freed', 0) or 0)
            if status == 'done':
                done += 1
            elif status == 'pending':
                pending += 1
            else:
                failed += 1
    finally:
        app.force_procs = prev_force
    print(f'Пакет: удалено {done} из {len(targets)}.'
          + (f' Выгружено блокирующих процессов: {killed}.' if killed else '')
          + (' Часть занята системой — исчезнет после перезагрузки '
             '(PendingFileRenameOperations).' if pending else '')
          + (f' Не удалось: {failed} (защищённый процесс или права — попробуйте '
             'от имени администратора).' if failed else ''))


def delete_path_interactive(app, path):
    """Удалить один файл или папку с автоматическим снятием всех ограничений.

    Тонкая обёртка над пакетным удалением (v3.8.16): один путь = пакет
    из одного. Подтверждение, разблокировка и отчёт — один конвейер.
    """
    delete_paths_interactive(app, [path])


def _search_in_folder(app, cur, rows):
    """Поиск по имени внутри текущей папки браузера (умный фильтр).

    Показывает отфильтрованные записи с той же умной разметкой и даёт
    действия над ними: войти, удалить НЕСКОЛЬКО пакетом, назад к полному
    списку. Номера в фильтре — свои собственные.
    """
    name = ask('Имя (часть имени, ввод приблизительный не нужен — ищем подстроку): ')
    if not name:
        return
    nl = str(name).lower()
    match = [r for r in rows if nl in str(r['name']).lower()]
    if not match:
        print('Нет совпадений.')
        return
    total = sum(r.get('size', 0) for r in match)
    lines, shown = smartbrowser.render(match, total, limit=200, grouped=False)
    print(f'\nНайдено {len(match)} записей, {human_size(total)}:')
    for line in lines:
        print(line)
    while True:
        cmd = ask('№/№,№=войти, x 4,5-7=удалить, b=назад к списку: ')
        if not cmd or smartinput.is_exit(cmd) or smartinput.is_back(cmd):
            return
        act, rest = smartinput.split_cmd(cmd)
        if act and smartinput.fuzzy_in(act, smartinput.DELETE_WORDS):
            nums = smartinput.parse_nums(rest, len(shown))
            if nums:
                delete_paths_interactive(app, [shown[n - 1]['path'] for n in nums])
            continue
        nums = smartinput.parse_nums(cmd, len(shown))
        if nums:
            nxt = shown[nums[0] - 1]
            if nxt.get('is_dir'):
                browse_folder(app, start=nxt['path'])
            elif confirm('Это файл. Удалить его?', default=False):
                delete_paths_interactive(app, [nxt['path']])
            continue
        print('Примеры: 4 · 4,5 · x 4,5-7 · b')


def browse_folder(app, start=None):
    """Умный браузер папок вместо dir (v3.8.16): система думает за человека.

    Вместо сырого списка — умная система (core/smartbrowser.py):
    - СБОР: размеры детей параллельно (пул потоков) + свежесть + тип;
    - РАСПРЕДЕЛЕНИЕ: каждая запись получает категорию (системное, мусор,
      установщик, архив, образ, видео, ВМ, исходники, ИИ, дампы/логи);
    - ВЫДЕЛЕНИЕ: подсветка проблем [МУСОР] [УСТАНОВЩИК] [ЗАЛЕЖАЛОСЬ N дн]
      [КРУПНОЕ] [СИСТЕМА], умная сортировка (рекомендованное сверху),
      сводка по категориям и подсказка автопилота;
    - РЕШЕНИЕ: «a» — автопилот сам определяет безопасное к удалению
      (только мусор/дампы — системное, видео, ВМ и исходники НИКОГДА
      не выбираются автоматически) и предлагает план одним подтверждением;
    - МУЛЬТИВЫБОР: «4,5» — осмотреть/войти в несколько, «x 4,5-7» —
      удалить пакетом с разблокировкой, «j 4,5» — потенциал, «c 4,5» —
      сравнить две; приближённый ввод — «наз», «удал 4,5» понимаются.

    Навигация: b — назад, p — перейти по пути, f — крупные файлы,
    g — группировка вкл/выкл, s — поиск внутри папки, q — выход.
    """
    cur = start or drives_choice(app)
    if not cur:
        return
    grouped = True
    while True:
        rows, total = smartbrowser.collect(cur, deadline_sec=30)
        print(f'\n{cur} — {human_size(total)}')
        print(f'  Умная сводка: {smartbrowser.summary_line(rows)}')
        lines, shown = smartbrowser.render(rows, total, limit=60, grouped=grouped)
        for line in lines:
            print(line)
        auto_pick, auto_bytes = smartbrowser.autopilot_pick(rows)
        if auto_pick:
            print(f'Автопилот a: безопасно очистить {human_size(auto_bytes)} '
                  f'({len(auto_pick)} записей — мусор/дампы/старые бэкапы).')
        cmd = ask('№/№,№=войти, x 4,5-7=удалить, a=автопилот умный выбор, '
                  'j 4,5=потенциал, c 4,5=сравнить, f=крупные файлы, g=группировка, '
                  'b=назад, p=путь, s=поиск в папке, q=выход: ')
        if not cmd or smartinput.is_exit(cmd):
            return
        if smartinput.is_back(cmd):
            parent = os.path.dirname(cur.rstrip('\\/'))
            if parent and len(parent) >= 2:
                cur = parent
            continue
        if smartinput.fuzzy_in(cmd, ('f', 'крупные', 'большие')):
            for sz, p in diskan.largest_files([cur], min_size=50 * 2 ** 20,
                                              top_n=25, deadline_sec=120):
                print(f'  {human_size(sz):>11}  {p}')
            continue
        if smartinput.fuzzy_in(cmd, ('g', 'группировка', 'группы', 'плоский')):
            grouped = not grouped
            print(f'Группировка: {"умные секции" if grouped else "единый список по размеру"}.')
            continue
        if smartinput.fuzzy_in(cmd, ('p', 'путь', 'перейти')):
            p = ask('Путь: ')
            if p and os.path.isdir(fs.long_path(p)):
                cur = p
            else:
                print('Не каталог.')
            continue
        if smartinput.fuzzy_in(cmd, ('s', 'поиск', 'найти')):
            _search_in_folder(app, cur, rows)
            continue
        if smartinput.fuzzy_in(cmd, ('a', 'автопилот', 'авто', 'умный')):
            picked, total_bytes = smartbrowser.autopilot_pick(rows)
            if not picked:
                print('Автопилот: однозначного мусора здесь нет. Осмотрите '
                      '«ПРИСМОТРИТЕСЬ» или удалите вручную x №.')
                continue
            print(f'\nАвтопилот определил {len(picked)} безопасных целей '
                  f'({human_size(total_bytes)}):')
            for r in picked:
                print(f'  {human_size(r["size"]):>11}  {r["path"]} — {r["cat_title"]}')
            print('Системное, видео, ВМ, исходники и ИИ-модели в авто-выбор '
                  'не попадают — только мусор, дампы и старые бэкапы.')
            if confirm('Автопилот: удалить перечисленное пакетом?', default=False):
                delete_paths_interactive(app, [r['path'] for r in picked])
            continue
        act, rest = smartinput.split_cmd(cmd)
        if act and smartinput.fuzzy_in(act, smartinput.DELETE_WORDS):
            nums = smartinput.parse_nums(rest, len(shown))
            if nums:
                delete_paths_interactive(app, [shown[n - 1]['path'] for n in nums])
            else:
                print('Пример: x 4,5-7 — номера после x.')
            continue
        if act and smartinput.fuzzy_in(act, ('j', 'потенциал', 'мусор', 'junk')):
            for n in smartinput.parse_nums(rest, len(shown)):
                r = shown[n - 1]
                print(f'\n{r["path"]} — {human_size(r["size"])}')
                if r.get('is_dir'):
                    _print_junk_breakdown(diskan.folder_junk_profile(r['path'])['junk'])
                else:
                    print('  Файл: потенциал равен размеру файла.')
            continue
        if act and smartinput.fuzzy_in(act, ('c', 'сравнить', 'сравнение')):
            nums = smartinput.parse_nums(rest, len(shown))
            if len(nums) >= 2:
                compare_folders_flow(app, preset=(shown[nums[0] - 1]['path'],
                                                  shown[nums[1] - 1]['path']))
            else:
                print('Сравнение: укажите два номера — c 4,5.')
            continue
        nums = smartinput.parse_nums(cmd, len(shown))
        if nums:
            dirs = [shown[n - 1] for n in nums if shown[n - 1].get('is_dir')]
            files = [shown[n - 1] for n in nums if not shown[n - 1].get('is_dir')]
            for f in files:
                print(f'\n{f["path"]} — {human_size(f["size"])} ({f["cat_title"]}'
                      + (', ' + ' | '.join(f['marks']) if f.get('marks') else '') + ')')
                if confirm('Удалить этот файл?', default=False):
                    delete_paths_interactive(app, [f['path']])
            if dirs:
                cur = dirs[0]['path']
                for d in dirs[1:]:
                    browse_folder(app, start=d['path'])
            continue
        print('Не понял. Примеры: 4 · 4,5 · 4-8 · x 4,5-7 · a · j 3 · c 4,5 · f · g · '
              's · b · p · q (ввод приблизительный — «осм», «удал 2,3» тоже работают).')


def find_paths(name, roots, cap=200, deadline_sec=150):
    """Найти файлы и папки по части имени на указанных дисках.

    Обход асинхронно-ограниченный: бюджет времени и потолок результатов,
    symlink/reparse не пересекаются (защита от циклов). Возвращает список
    (тип, путь, размер); 'deep' означает «слишком глубоко — не смотрели».
    """
    out = []
    deadline = time.monotonic() + deadline_sec
    nl = str(name).lower()
    for root in roots:
        try:
            for kind, p, sz in fs.iter_tree(root, max_depth=10, deadline=deadline):
                if kind not in ('file', 'dir'):
                    continue
                if nl in os.path.basename(str(p)).lower():
                    out.append((kind, p, sz))
                    if len(out) >= cap:
                        return out
        except OSError:
            continue
        if time.monotonic() > deadline:
            break
    return out


def search_flow(app):
    """Поиск файлов и папок по имени с последующими действиями.

    Найденное можно удалить ПАКЕТОМ прямо из результатов (x 4,5-7 — с
    автоматической разблокировкой процессов) или осмотреть в браузере;
    одиночный номер открывает меню записи. Защищённые каталоги в удалении
    будут отклонены проверками движка.
    """
    name = ask('Имя файла или папки (часть имени): ')
    if not name:
        return
    drives = expander.fixed_drives()
    print(f'Поиск "{name}" по {len(drives)} дискам (до 2.5 минут, первые 200 совпадений)...')
    t0 = time.time()
    found = find_paths(name, drives, cap=200, deadline_sec=150)
    if not found:
        print('Ничего не найдено.')
        return
    print(f'Найдено {len(found)} ({time.time() - t0:.0f} c):')
    for i, (kind, p, sz) in enumerate(found, 1):
        tag = '<DIR> ' if kind == 'dir' else '      '
        print(f'{i:>3}. {human_size(sz):>11}  {tag}{p}')
    while True:
        sel = ask('№=меню записи, №,№/№-№=выбрать несколько, x 4,5-7=удалить пакетом, q=выход: ')
        if not sel or smartinput.is_exit(sel):
            return
        act, rest = smartinput.split_cmd(sel)
        if act and smartinput.fuzzy_in(act, smartinput.DELETE_WORDS):
            nums = smartinput.parse_nums(rest, len(found))
            if nums:
                delete_paths_interactive(app, [found[n - 1][1] for n in nums])
            continue
        nums = smartinput.parse_nums(sel, len(found))
        if not nums:
            print('Примеры: 4 · 4,5 · 4-8 · x 4,5-7 · q')
            continue
        if len(nums) > 1:
            print(f'Выбрано {len(nums)} записей:')
            total = 0
            for n in nums:
                kind, p, sz = found[n - 1]
                total += sz
                tag = 'папка' if kind == 'dir' else 'файл'
                print(f'  {human_size(sz):>11}  [{tag}] {p}')
            c = ask('1) удалить выбранные пакетом (с разблокировкой) · '
                    '2) осмотреть по очереди в браузере · 3) назад: ')
            if smartinput.fuzzy_in(c, ('1', 'удалить', 'delete')):
                delete_paths_interactive(app, [found[n - 1][1] for n in nums])
                return
            if smartinput.fuzzy_in(c, ('2', 'осмотреть', 'смотреть')):
                for n in nums:
                    kind, p, _sz = found[n - 1]
                    parent = os.path.dirname(p.rstrip('\\/')) or p
                    if kind == 'dir' and os.path.isdir(fs.long_path(p)):
                        browse_folder(app, start=p)
                    elif os.path.isdir(fs.long_path(parent)):
                        browse_folder(app, start=parent)
                return
            continue
        kind, p, sz = found[nums[0] - 1]
        print(f'\n{p}  ({human_size(sz)}, {"папка" if kind == "dir" else "файл"})')
        print('  1) удалить (с автоматической разблокировкой процессов)')
        print('  2) осмотреть в браузере папок')
        print('  3) вернуться к результатам')
        c = ask('Действие: ')
        if smartinput.fuzzy_in(c, ('1', 'удалить', 'delete')):
            delete_paths_interactive(app, p)
            return
        if smartinput.fuzzy_in(c, ('2', 'осмотреть', 'смотреть')):
            parent = os.path.dirname(p.rstrip('\\/')) or p
            browse_folder(app, start=parent if os.path.isdir(fs.long_path(parent)) else None)
            return
        if smartinput.fuzzy_in(c, ('3', 'назад', 'back')):
            continue


def processes_flow(app):
    """Список процессов: RAM/CPU и управление (пауза/снятие/приоритет/trim).

    Помогает найти, кто занимает память и держит файлы. v3.8.16: действие
    применяется к НЕСКОЛЬКИМ процессам сразу («k 4,5-7» — снять три),
    команды понимаются приблизительно («снять», «пауза», «трим»). Защищённые
    системные и антивирусные процессы не трогаются — граница проекта.
    """
    while True:
        procs = procman.snapshot()
        if not procs:
            print('Список процессов недоступен.')
            return
        by_ram = sorted(procs, key=lambda p: (-p['ws'], -p['cpu_pct']))[:25]
        print(f'\n{"№":>3} {"PID":>7} {"RAM":>11} {"CPU%":>6}  Имя')
        for i, p in enumerate(by_ram, 1):
            mark = ' [защищён]' if p['protected'] else ''
            print(f'{i:>3} {p["pid"]:>7} {human_size(p["ws"]):>11} {p["cpu_pct"]:>6.1f}  {p["name"]}{mark}')
            if p.get('exe') and not p['protected']:
                print(f'{"":>12}{p["exe"][:100]}')
        cmd = ask('№ затем действие: s=пауза r=продолжить k=снять t=trim p=приоритет '
                  '(мультивыбор: k 4,5-7), q=выход: ').strip()
        if not cmd or smartinput.is_exit(cmd):
            return
        act, rest = smartinput.split_cmd(cmd)
        if not act or not smartinput.fuzzy_in(
                act, ('s', 'r', 'k', 't', 'p', 'пауза', 'продолжить', 'снять',
                      'убить', 'трим', 'приоритет', 'pause', 'kill', 'trim')):
            print('Примеры: s 4 · k 4,5-7 · t 2 · p 9')
            continue
        nums = smartinput.parse_nums(rest, len(by_ram))
        if not nums:
            print('Примеры: s 4 · k 4,5-7 · t 2 · p 9')
            continue
        for n in nums:
            p = by_ram[n - 1]
            if p['protected']:
                print(f'{p["name"]}: отказ — защищённый системный/антивирусный процесс.')
                continue
            if smartinput.fuzzy_in(act, ('s', 'пауза', 'pause')):
                print(f'{p["name"]}: ' + ('приостановлен' if procman.suspend(p['pid']) else 'не удалось'))
            elif smartinput.fuzzy_in(act, ('r', 'продолжить', 'resume')):
                print(f'{p["name"]}: ' + ('продолжен' if procman.resume(p['pid']) else 'не удалось'))
            elif smartinput.fuzzy_in(act, ('k', 'снять', 'убить', 'kill')):
                print(f'{p["name"]}: ' + ('снят' if procman.kill(p['pid']) else 'не удалось'))
            elif smartinput.fuzzy_in(act, ('t', 'трим', 'trim')):
                print(f'{p["name"]}: освобождено {human_size(procman.trim(p["pid"]))}')
            elif smartinput.fuzzy_in(act, ('p', 'приоритет', 'priority')):
                print(f'{p["name"]}: ' + ('приоритет ниже обычного'
                      if procman.set_priority(p['pid'], procman.BELOW_NORMAL) else 'не удалось'))


def quarantine_flow(app):
    """Карантин текущей сессии: список, восстановление, удаление.

    Карантин живёт только в RAM (zero-trace): после выхода программы
    он исчезает. v3.8.16: восстановить/уничтожить можно НЕСКОЛЬКО объектов
    сразу («r 4,5-7», «d 1-3»), ввод приближённый. Здесь можно восстановить
    случайно отправленный туда объект или уничтожить содержимое раньше
    времени.
    """
    while True:
        items = app.vault.items_meta()
        print(f'\nКарантин ({app.quarantine_dir}): {len(items)} объектов, шифрование {app.cipher_name}')
        for i, m in enumerate(items, 1):
            print(f'{i:>3}. {human_size(m.get("size", 0)):>10}  {m.get("time", "")}  {m.get("orig", "")[:80]}')
        cmd = ask('r 4,5-7=восстановить, d 4,5-7=удалить, c=очистить всё, q=выход: ').strip()
        if not cmd or smartinput.is_exit(cmd):
            return
        if smartinput.fuzzy_in(cmd, ('c', 'очистить', 'все', 'всё')):
            if confirm('Уничтожить ВСЕ объекты карантина безвозвратно?', default=False):
                n, freed = app.purge_quarantine(0)
                print(f'Удалено {n} объектов, {human_size(freed)}.')
            continue
        act, rest = smartinput.split_cmd(cmd)
        nums = smartinput.parse_nums(rest, len(items))
        if not nums:
            print('Примеры: r 4 · r 4,5-7 · d 1-3 · c · q')
            continue
        if smartinput.fuzzy_in(act, ('r', 'восстановить', 'restore', 'вернуть')):
            dest = ask('Куда восстановить (Enter=исходные пути): ')
            ok_n = 0
            for n in nums:
                m = items[n - 1]
                try:
                    ok = app.vault.restore(m['qid'], dest or None)
                    ok_n += 1 if ok else 0
                except Exception as e:
                    print(f'  {m.get("orig", "?")}: ошибка — {e}')
            print(f'Восстановлено {ok_n} из {len(nums)}.')
        elif smartinput.fuzzy_in(act, smartinput.DELETE_WORDS):
            freed = 0
            for n in nums:
                m = items[n - 1]
                ok, f = app.vault.delete(m['qid'])
                freed += f if ok else 0
            print(f'Удалено, освобождено {human_size(freed)}.')


def _followup_full_clean(app):
    """Запустить завершающий полный прогон L3 после удаления остатков.

    Требование «всё автоматически»: сначала удаляются остатки удалённых
    программ, затем система сама предлагает довести чистку до конца
    полным уровнем L3 (все модули, взвешенные решения, самоочистка).
    Функция ищет run_auto_flow в главном модуле (DeepClean.py / exe);
    если он недоступен — печатает команду для ручного запуска.
    """
    import sys as _sys
    fn = getattr(_sys.modules.get('__main__'), 'run_auto_flow', None)
    if fn is None:
        print('Запустите полный прогон вручную: python DeepClean.py --level L3')
        return
    try:
        fn(app, _sys.modules['__main__'].build_parser().parse_args([]), 3)
    except KeyboardInterrupt:
        print('\nЗавершающий прогон прерван — возврат в диагностику.')
    except Exception as e:
        print(f'\nСбой завершающего прогона (изолирован): {type(e).__name__}: {e}')


def orphans_flow(app):
    """Остатки удалённых программ: детект, список и полное авто-удаление.

    Конвейер: индекс живого ПО → каталоги без продукта (ProgramData,
    AppData, Program Files, Common Files, Public Documents) → ключи
    реестра HKLM/HKCU Software → призрачные записи Uninstall → мёртвые
    ярлыки. Пользователь выбирает пункты (мультивыбор: номера, диапазоны,
    «a»=все; выбор = подтверждение) — дальше всё автоматически:
    разблокировка процессов, удаление с диска и из реестра, отчёт и
    предложение завершающего полного прогона L3.
    """
    from modules import orphans
    print('\nПоиск остатков удалённых программ...')
    print('(ProgramData · AppData профилей · Program Files · Common Files · реестр · ярлыки · Uninstall)')
    idx = orphans.installed_index(app)
    print(f'Индекс живого ПО: {idx["count"]} признаков '
          f'(установленные, пакеты Appx, ярлыки, процессы, каталоги Program Files).')
    findings = orphans.scan_orphan_residue(app)
    if not findings:
        print('Остатков удалённых программ не найдено — система чиста.')
        return
    dirs_ = [f for f in findings if f.kind == 'dir']
    regs = [f for f in findings if f.kind == 'reg_key']
    links = [f for f in findings if f.kind == 'file']
    total_bytes = sum(f.size for f in dirs_)
    print(f'\nНайдено {len(findings)} следов: каталогов {len(dirs_)}, ключей реестра {len(regs)}, '
          f'ярлыков {len(links)}. Освобождаемо ~{human_size(total_bytes)}.')
    items = []
    if dirs_:
        dirs_.sort(key=lambda f: -f.size)
        print(f'\nКАТАЛОГИ, КОТОРЫЕ МОЖНО УДАЛИТЬ БЕЗ ПОСЛЕДСТВИЙ ({len(dirs_)}):')
        for i, f in enumerate(dirs_, 1):
            print(f'{i:>4}. {human_size(f.size):>10}  {f.target}')
            print(f'{"":>17}{f.detail}')
            items.append((f'каталог  {human_size(f.size):>10}  {f.name} — {f.detail}', f))
    if regs:
        base = len(items)
        print(f'\nКЛЮЧИ РЕЕСТРА УДАЛЁННЫХ ПРИЛОЖЕНИЙ ({len(regs)}):')
        for i, f in enumerate(regs, 1):
            print(f'{base + i:>4}. {f.target}')
            print(f'{"":>17}{f.detail}')
            items.append((f'реестр   {f.name} — {f.detail}', f))
    if links:
        base = len(items)
        print(f'\nМЁРТВЫЕ ЯРЛЫКИ ({len(links)}, показаны первые 40):')
        for i, f in enumerate(links[:40], 1):
            print(f'{base + i:>4}. {f.target}')
        if len(links) > 40:
            print(f'{"":>4}  ... и ещё {len(links) - 40} в списке выбора')
        for f in links:
            items.append((f'ярлык    {os.path.basename(f.target)}', f))
    sel = pick('Выберите остатки для полного авто-удаления (с разблокировкой процессов):', items)
    if not sel:
        print('Ничего не выбрано — отмена (система не изменена).')
        return
    sz = sum(f.size for f in sel)
    print(f'Выбрано {len(sel)} объектов (~{human_size(sz)}). '
          f'Удаление с диска и из реестра — полностью автоматически.')
    if app.dry_run:
        print('(dry-run) удаление не выполняется.')
        return
    done, freed, errors = orphans.execute_orphans(app, sel)
    print(f'\nУдалено: {done} из {len(sel)} · освобождено {human_size(freed)} '
          f'(занятое системой исчезнет после перезагрузки).')
    if errors:
        print(f'Ошибки ({len(errors)}, изолированы и не остановили процесс):')
        for e in errors[:15]:
            print(f'  · {e[:120]}')
    if confirm('\nЗапустить завершающую полную очистку системы (уровень L3)?', default=False):
        _followup_full_clean(app)


MENU = """
Диагностика — просмотр и удаление (zero-trace, данные только в RAM):
  1) Обзор дисков + умный ТОП ПАПОК диска (только папки, проблемы, чистый потенциал)
  2) Топ каталогов и файлов диска (смешанный, как раньше)
  3) Умный браузер папок и файлов: категории, подсветка проблем, мультивыбор, автопилот
  4) Поиск по имени: файлы и папки → удаление/осмотр
  5) Процессы: RAM/CPU, пауза/снятие/приоритет
  6) Карантин сессии (восстановление после очистки)
  7) Сравнение двух папок (размер/файлы/уникальное — детектор дублей)
  8) Остатки удалённых программ: каталоги/реестр/ярлыки → авто-удаление
  0) Назад
Мультивыбор: 1,3 / 2-4 / все · ввод приближённый: «браузер», «поиск», «назад»"""

# Таблица пунктов меню (v3.8.16): замена цепочки «if c == '1' …» на
# словарь + умный выбор пункта — слово, опечатка или номер.
FLOWS = {
    1: 'show_disk_overview',
    2: 'top_on_drive',
    3: 'browse_folder',
    4: 'search_flow',
    5: 'processes_flow',
    6: 'quarantine_flow',
    7: 'compare_folders_flow',
    8: 'orphans_flow',
}

MENU_WORDS = {
    1: ('1', 'диски', 'обзор', 'топ', 'умный'),
    2: ('2', 'каталоги', 'смешанный'),
    3: ('3', 'браузер', 'папки', 'файлы'),
    4: ('4', 'поиск', 'найти', 'имя'),
    5: ('5', 'процессы', 'память', 'цпу'),
    6: ('6', 'карантин', 'восстановление', 'откат'),
    7: ('7', 'сравнить', 'сравнение', 'дубли'),
    8: ('8', 'остатки', 'программ', 'следы'),
    0: ('0', 'назад', 'выход', 'отмена'),
}


def _run_flow_safe(fn, app, *args, **kwargs):
    """Выполнить пункт диагностики с полной изоляцией сбоев (v3.5).

    Любое исключение внутри пункта (доступ, COM, таймаут, баг) печатается
    короткой строкой и НЕ прерывает ни пункт, ни меню диагностики: программа
    продолжает работать — требование «не вылетать и не останавливаться».
    Возвращает то, что вернула fn, или None при изолированной ошибке.
    """
    try:
        return fn(app, *args, **kwargs)
    except KeyboardInterrupt:
        print('\nПрервано пользователем — возврат в меню диагностики.')
        return None
    except Exception as e:
        print(f'\nОшибка (изолирована, работа продолжается): {type(e).__name__}: {e}')
        return None


def run_diag(app, args=None):
    """Цикл меню диагностики с изоляцией ошибок каждого пункта.

    Каждый пункт — самостоятельный диалог в обёртке _run_flow_safe: сбой
    любого пункта не закрывает программу и не останавливает остальные.
    v3.8.16: выбор пункта — номер, несколько номеров («1,3», «2-4»,
    «все») или слово («диски», «браузер», «поиск», «остатки», «назад»);
    опечатки и неправильная раскладка понимаются (core/smartinput).
    Выход — 0, пустой ввод или слово выхода. Никакие результаты не
    сохраняются на диск.
    """
    flows = {n: globals()[name] for n, name in FLOWS.items()}
    while True:
        print(MENU)
        c = ask('Выбор (можно несколько: 1,3 / 2-4 / все; слова понимаются): ')
        if not c or smartinput.is_exit(c):
            return
        nums = smartinput.parse_nums(c, len(flows))
        if not nums:
            word = smartinput.menu_choice(c, MENU_WORDS)
            if isinstance(word, int):
                nums = [word]
        if not nums:
            print('Не понял. Примеры: 1 · 1,3 · 2-4 · все · «браузер» · «поиск» · «назад»')
            continue
        if 0 in nums:
            return
        for n in nums:
            fn = flows.get(n)
            if fn is not None:
                _run_flow_safe(fn, app)
