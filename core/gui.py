"""Графический интерфейс DeepClean (tkinter, v3.8.16 — полный перенос).

Двойной клик по DeepClean.exe (без аргументов) открывает ОКНО; прежнее
консольное меню остаётся как канал восстановления (--console — безопасный
режим Windows, расписания, автоматизация и тесты). v3.8.16: ГЛАВНОЕ ОКНО
получает все возможности продукта — не только автопилот:

- АВТОПИЛОТ: уровни L1/L2/L3 или отдельные модули, сухой прогон,
  авто-подтверждение, полная проверка, журнал живьём;
- ДИСКИ И ПАПКИ — умный браузер вместо dir (core/smartbrowser.py):
  категории, подсветка проблем, умная сводка, мультивыбор галочками
  (клик по строке), автопилот-выбор безопасного к удалению, пакетное
  удаление с разблокировкой процессов, крупные файлы, сравнение двух;
- ПОИСК: имя по всем дискам → результаты с мультивыбором → пакетное
  удаление или открытие папки;
- ПРОЦЕССЫ: RAM/CPU, мультивыбор, пауза/продолжить/снять/trim/приоритет;
- КАРАНТИН: мультивыбор, восстановление/удаление выбранных, очистка всего.

Только стандартная библиотека (tkinter — часть CPython). Архитектура:

- МОДЕЛЬ (чистые функции, тестируются без дисплея): module_rows,
  level_counts, selected_keys, QueueLog, browser_row_values,
  checked_items/checked_paths/toggle_item, autopilot_check,
  proc_row_values, quar_row_values;
- ПРЕДСТАВЛЕНИЕ (tkinter, ленивый импорт): ttk.Notebook с пятью
  вкладками, общий журнал и прогресс; все долгие операции — в фоновом
  потоке (core/parallel.run_in_thread), интерфейс не замерзает;
- ДВИЖОК ОДИН: обработчики (уровни, удаление, поиск, процессы,
  карантин) — те же функции автопилота, что и в консоли; удаление —
  через движок продукта с разблокировкой и карантином.
"""

import queue
import threading

TITLE = 'DeepClean'

# порядок вкладок главного окна (v3.8.16) — чистая константа для тестов
TABS = ('Автопилот', 'Диски и папки', 'Поиск', 'Процессы', 'Карантин')


def module_rows(modules):
    """Строки списка модулей (чистая функция): [{key,id,level,name,risk,admin,opt_in}]."""
    rows = []
    for m in modules or []:
        rows.append({
            'key': str(m.get('key', '') or ''),
            'id': str(m.get('id', '') or ''),
            'level': int(m.get('level', 3) or 3),
            'name': str(m.get('name', '') or ''),
            'risk': str(m.get('risk', '') or ''),
            'admin': bool(m.get('admin', False)),
            'opt_in': bool(m.get('opt_in', False)),
            'on': False,
        })
    return sorted(rows, key=lambda r: (r['level'], r['id']))


def level_counts(rows):
    """Число модулей по уровням: {1: n, 2: n, 3: n} (чистая функция)."""
    out = {1: 0, 2: 0, 3: 0}
    for r in rows:
        lvl = r.get('level', 3)
        if lvl in out:
            out[lvl] += 1
    return out


def selected_keys(rows):
    """Ключи включённых модулей (чистая функция)."""
    return [r['key'] for r in rows if r.get('on') and r.get('key')]


# ── модель умного браузера / мультивыбора (v3.8.16, без дисплея) ────────────

def browser_row_values(r):
    """Строка дерева браузера: (✓, размер, имя, отметки, категория)."""
    from core.model import human_size
    marks = ' | '.join(r.get('marks') or [])
    return ('+' if r.get('on') else '·', human_size(r.get('size', 0)),
            r.get('name', ''), marks, r.get('cat_title', ''))


def search_row_values(r):
    """Строка дерева поиска: (✓, размер, тип, путь)."""
    from core.model import human_size
    kind = 'папка' if r.get('is_dir') else 'файл'
    return ('+' if r.get('on') else '·', human_size(r.get('size', 0)),
            kind, r.get('path', ''))


def proc_row_values(p, n):
    """Строка дерева процессов: (✓, №, PID, RAM, CPU%, имя)."""
    from core.model import human_size
    return ('+' if p.get('on') else '·', str(n), str(p.get('pid', '')),
            human_size(p.get('ws', 0)), '{:.1f}'.format(p.get('cpu_pct', 0.0)),
            p.get('name', '') + (' [защищён]' if p.get('protected') else ''))


def quar_row_values(m):
    """Строка дерева карантина: (✓, размер, время, источник)."""
    from core.model import human_size
    return ('+' if m.get('on') else '·', human_size(m.get('size', 0)),
            m.get('time', ''), m.get('orig', ''))


def checked_items(items):
    """Отмеченные записи (мультивыбор): [row,…] где row['on'] истинно."""
    return [r for r in (items or []) if r.get('on')]


def checked_paths(items):
    """Пути отмеченных записей браузера/поиска (мультивыбор)."""
    return [r['path'] for r in checked_items(items) if r.get('path')]


def toggle_item(items, key, key_name='path'):
    """Переключить отметку записи по ключу; возвращает новое состояние."""
    for r in items or []:
        if r.get(key_name) == key:
            r['on'] = not r.get('on', False)
            return bool(r['on'])
    return False


def set_all(items, on):
    """Отметить/снять всё (мультивыбор «все»)."""
    for r in items or []:
        r['on'] = bool(on)


def autopilot_check(rows):
    """Умное решение за человека: отметить безопасные к удалению записи.

    Отмечаются ТОЛЬКО однозначные цели (мусор/дампы/старые бэкапы —
    core/smartbrowser.autopilot_pick); системное, видео, ВМ, исходники
    и ИИ-модели никогда не отмечаются автоматически. Возвращает список
    отмеченных путей (план автопилота для подтверждения человеком).
    """
    from core import smartbrowser
    picked, _bytes = smartbrowser.autopilot_pick(rows or [])
    picked_paths = {r['path'] for r in picked}
    for r in rows or []:
        r['on'] = r.get('path') in picked_paths
    return sorted(picked_paths)


class QueueLog:
    """Потокобезопасный журнал: write() из любого потока → очередь → GUI."""

    def __init__(self):
        self.q = queue.Queue()
        self._lock = threading.Lock()

    def write(self, text):
        """Файл-подобный write (перенаправление stdout движка)."""
        if text:
            self.q.put(str(text))
        return len(text or '')

    def flush(self):
        """Файл-подобный flush (no-op, журнал не буферизуется)."""

    def lines(self):
        """Забрать всё накопленное (вызывается только потоком GUI)."""
        out = []
        while True:
            try:
                out.append(self.q.get_nowait())
            except queue.Empty:
                return out


class DeepCleanGui:
    """Окно приложения: пять вкладок, фоновые прогоны, общий журнал."""

    def __init__(self, root, handlers, modules=None, meta=None, opts=None):
        import tkinter as tk
        from tkinter import ttk, scrolledtext
        self.tk, self.ttk = tk, ttk
        self.root = root
        self.handlers = dict(handlers or {})
        self.meta = dict(meta or {})
        self.opts = dict(opts or {})
        self.rows = module_rows(modules if modules is not None
                                else _registry_modules())
        self.log = QueueLog()
        self.uiq = queue.Queue()   # отложенные вызовы GUI из фоновых потоков
        self.busy = False
        self.exit_code = 0
        # состояние вкладок
        self.b_rows = []          # строки умного браузера (мультивыбор)
        self.b_path = ''
        self.s_rows = []           # результаты поиска
        self.p_rows = []           # процессы
        self.q_rows = []           # карантин
        self._build(scrolledtext)

    # ── каркас окна: вкладки + общий журнал ────────────────────────

    def _build(self, scrolledtext):
        tk, ttk = self.tk, self.ttk
        self.root.title(f'{TITLE} {self.meta.get("version", "")}'.strip())
        self.root.geometry('1080x700')
        head = ttk.Frame(self.root)
        head.pack(fill='x', padx=8, pady=(8, 4))
        admin = 'АДМИНИСТРАТОР' if self.meta.get('admin') else 'пользователь'
        expert = ' · ЭКСПЕРТ' if self.meta.get('expert') else ''
        ttk.Label(head, text=f'Автопилот: выберите уровень — всё остальное '
                             f'система сделает сама · {admin}{expert}').pack(side='left')
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill='both', expand=True, padx=8, pady=(0, 4))
        self._tab_autopilot()
        self._tab_browser()
        self._tab_search()
        self._tab_procs()
        self._tab_quarantine()
        # общий журнал + прогресс
        rbox = ttk.Frame(self.root)
        rbox.pack(fill='both', padx=8)
        ttk.Label(rbox, text='Журнал (все действия)').pack(anchor='w')
        self.text = scrolledtext.ScrolledText(rbox, height=9, state='disabled',
                                              font=('Consolas', 9))
        self.text.pack(fill='both', expand=True)
        self.progress = ttk.Progressbar(self.root, mode='indeterminate')
        self.progress.pack(fill='x', padx=8)
        bar = ttk.Frame(self.root)
        bar.pack(fill='x', padx=8, pady=(4, 8))
        self.btn_run = ttk.Button(bar, text='Старт (уровень/модули)',
                                  command=self._on_run)
        self.btn_run.pack(side='left')
        ttk.Button(bar, text='Проверка всего', command=self._on_diag).pack(
            side='left', padx=6)
        ttk.Button(bar, text='Карантин/откат…', command=self._on_rollback).pack(
            side='left', padx=6)
        ttk.Button(bar, text='Настройки…', command=self._on_settings).pack(
            side='left', padx=6)
        ttk.Button(bar, text='Отчёт…', command=self._on_report).pack(
            side='left', padx=6)
        ttk.Button(bar, text='Выход', command=self.root.destroy).pack(
            side='right')
        self.root.after(120, self._poll)

    def _mk_tree(self, parent, cols, height=14):
        """Дерево-список с колонками [(колонка, ширина, заголовок)]."""
        ttk = self.ttk
        names = [c[0] for c in cols]
        tree = ttk.Treeview(parent, columns=names, show='headings',
                            height=height, selectmode='browse')
        for col, w, title in cols:
            tree.heading(col, text=title)
            tree.column(col, width=w, anchor='w')
        vsb = ttk.Scrollbar(parent, orient='vertical', command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        tree.pack(side='left', fill='both', expand=True)
        vsb.pack(side='left', fill='y')
        return tree

    # ── вкладка 1: автопилот (уровни + модули) ─────────────────────

    def _tab_autopilot(self):
        tk, ttk = self.tk, self.ttk
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text=TABS[0])
        ctr = ttk.Frame(tab)
        ctr.pack(fill='x', padx=8, pady=(8, 4))
        self.level_var = tk.StringVar(value='1')
        for lvl, note in ((1, 'L1 — полный охват'), (2, 'L2 — глубокая'),
                          (3, 'L3 — максимальная'), (0, 'выбранные модули')):
            ttk.Radiobutton(ctr, text=note, value=str(lvl),
                            variable=self.level_var).pack(side='left', padx=(0, 10))
        self.dry_var = tk.BooleanVar(value=bool(self.opts.get('dry')))
        self.yes_var = tk.BooleanVar(value=bool(self.opts.get('yes')))
        ttk.Checkbutton(ctr, text='сухой прогон (без изменений)',
                        variable=self.dry_var).pack(side='left', padx=(0, 8))
        ttk.Checkbutton(ctr, text='авто-подтверждение рискованного',
                        variable=self.yes_var).pack(side='left')
        counts = level_counts(self.rows)
        ttk.Label(ctr, text=f"модулей: L1 {counts[1]} · L2 {counts[2]} · "
                            f"L3 {counts[3]} · всего {len(self.rows)}").pack(
            side='right')
        mid = ttk.Frame(tab)
        mid.pack(fill='both', expand=True, padx=8, pady=4)
        lbox = ttk.Frame(mid)
        lbox.pack(side='left', fill='both', expand=True)
        ttk.Label(lbox, text='Модули (клик — вкл/выкл, мультивыбор)').pack(anchor='w')
        cols = (('on', 36, 'вкл'), ('id', 52, 'ID'),
                ('name', 250, 'название'), ('risk', 70, 'риск'))
        self.tree = self._mk_tree(lbox, cols, height=16)
        self.tree.bind('<Button-1>', self._on_tree_click)
        for r in self.rows:
            self.tree.insert('', 'end', iid=r['key'], values=self._row_vals(r))

    def _row_vals(self, r):
        """Значения строки списка для отображения."""
        mark = '+' if r['on'] else '·'
        return (mark, r['id'], r['name'], r['risk'])

    def _on_tree_click(self, _event):
        """Клик по строке: переключить выбранный модуль (вкл/выкл)."""
        sel = self.tree.selection()
        if not sel:
            return
        key = sel[0]
        for r in self.rows:
            if r['key'] == key:
                r['on'] = not r['on']
                self.tree.item(key, values=self._row_vals(r))
                if r['on']:
                    self.level_var.set('0')
                break

    # ── вкладка 2: умный браузер диска ──────────────────────────────

    def _tab_browser(self):
        tk, ttk = self.tk, self.ttk
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text=TABS[1])
        top = ttk.Frame(tab)
        top.pack(fill='x', padx=8, pady=(8, 2))
        ttk.Label(top, text='Путь:').pack(side='left')
        self.b_path_var = tk.StringVar(value='')
        ent = ttk.Entry(top, textvariable=self.b_path_var)
        ent.pack(side='left', fill='x', expand=True, padx=4)
        ent.bind('<Return>', lambda _e: self._on_browser_go())
        ttk.Button(top, text='Перейти', command=self._on_browser_go).pack(side='left')
        ttk.Button(top, text='⬅ Вверх', command=self._on_browser_up).pack(side='left', padx=4)
        ttk.Button(top, text='Обновить', command=lambda: self._browser_load(
            self.b_path or None)).pack(side='left')
        self.b_summary = ttk.Label(tab, text='Умная сводка появится здесь')
        self.b_summary.pack(fill='x', padx=8, anchor='w')
        mid = ttk.Frame(tab)
        mid.pack(fill='both', expand=True, padx=8, pady=2)
        cols = (('on', 32, '✓'), ('size', 92, 'размер'), ('name', 270, 'имя'),
                ('marks', 200, 'отметки'), ('cat', 120, 'категория'))
        self.btree = self._mk_tree(mid, cols, height=16)
        self.btree.bind('<Button-1>', self._on_b_click)
        self.btree.bind('<Double-1>', self._on_b_double)
        bar = ttk.Frame(tab)
        bar.pack(fill='x', padx=8, pady=(2, 8))
        ttk.Button(bar, text='Отметить всё / снять',
                   command=self._on_b_all).pack(side='left')
        ttk.Button(bar, text='Автопилот: отметить безопасное',
                   command=self._on_b_autopilot).pack(side='left', padx=6)
        ttk.Button(bar, text='Удалить отмеченное…',
                   command=self._on_b_delete).pack(side='left', padx=6)
        ttk.Button(bar, text='Крупные файлы',
                   command=self._on_b_large).pack(side='left', padx=6)
        ttk.Button(bar, text='Сравнить отмеченные (2)',
                   command=self._on_b_compare).pack(side='left', padx=6)
        ttk.Label(tab, text='клик — отметить (мультивыбор), двойной клик — '
                            'войти в папку; ✓+удалить = пакетное удаление '
                            'с разблокировкой').pack(fill='x', padx=8, anchor='w')

    def _on_browser_go(self):
        """Перейти в введённый путь (или на первый диск)."""
        p = self.b_path_var.get().strip()
        if not p:
            roots = self._call_sync('disk_roots')
            if roots:
                p = roots[0]
        if p:
            self._browser_load(p)

    def _on_browser_up(self):
        """На уровень выше."""
        import os
        parent = os.path.dirname(self.b_path.rstrip('\\/')) if self.b_path else ''
        if parent and len(parent) >= 2:
            self._browser_load(parent)

    def _browser_load(self, path):
        """Умный сбор и показ содержимого папки (обёртка: фон)."""

        def _work():
            self._browser_reload(path)

        self._run_bg(_work)

    def _browser_reload(self, path):
        """Умный сбор содержимого папки (фон); показ — в потоке GUI."""
        try:
            data = self._call('smart_children', path)
            if isinstance(data, tuple) and len(data) == 3:
                rows, total, summary = data
            else:
                rows, total, summary = [], 0, 'нет данных'
            self.b_rows = rows
            self.b_path = path
            self._ui(self._render_browser)
            self.log.write(f'Умный обзор: {path} — {summary}\n')
        except Exception as e:
            self.log.write(f'Обзор папки: сбой изолирован — '
                           f'{type(e).__name__}: {e}\n')

    def _render_browser(self):
        """Перерисовать дерево браузера (только в потоке GUI)."""
        self.b_path_var.set(self.b_path)
        self.btree.delete(*self.btree.get_children())
        for r in self.b_rows:
            self.btree.insert('', 'end', iid=r['path'],
                              values=browser_row_values(r))
        from core import smartbrowser
        self.b_summary.configure(
            text='Умная сводка: ' + smartbrowser.summary_line(self.b_rows))

    def _on_b_click(self, event):
        """Клик по строке браузера: отметить/снять (мультивыбор)."""
        item = self.btree.identify_row(event.y)
        if not item:
            return
        on = toggle_item(self.b_rows, item)
        self.btree.item(item, values=browser_row_values(
            next(r for r in self.b_rows if r['path'] == item)))
        _ = on

    def _on_b_double(self, _event):
        """Двойной клик: войти в папку (файлы просто отмечаются кликом)."""
        sel = self.btree.selection()
        if not sel:
            return
        for r in self.b_rows:
            if r['path'] == sel[0] and r.get('is_dir'):
                self._browser_load(r['path'])
                return

    def _on_b_all(self):
        """Отметить всё или снять всё (чередование)."""
        any_off = any(not r.get('on') for r in self.b_rows)
        set_all(self.b_rows, any_off)
        self._render_browser()
    def _on_b_autopilot(self):
        """Автопилот: отметить безопасные к удалению записи (умное решение)."""
        picked = autopilot_check(self.b_rows)
        self._ui(self._render_browser)
        if picked:
            from core.model import human_size
            total = sum(r.get('size', 0) for r in self.b_rows if r.get('on'))
            self.log.write(f'Автопилот отметил {len(picked)} безопасных целей '
                           f'({human_size(total)}): мусор/дампы/старые бэкапы. '
                           'Системное, видео, ВМ и исходники не отмечаются.\n')
        else:
            self.log.write('Автопилот: однозначного мусора в папке нет.\n')

    def _on_b_delete(self):
        """Пакетное удаление отмеченного (одно подтверждение)."""
        from tkinter import messagebox
        paths = checked_paths(self.b_rows)
        if not paths:
            self.log.write('Отметьте записи кликом (мультивыбор) или кнопкой '
                           'автопилота.\n')
            return
        if not messagebox.askyesno('Пакетное удаление',
                                   f'Удалить БЕЗВОЗВРАТНО {len(paths)} '
                                   'отмеченных объектов?\n(процессы-держатели '
                                   'выгружаются автоматически)'):
            return

        def _work():
            code = self._call('delete_paths', paths)
            self.log.write(f'Пакетное удаление: код {code}\n')
            self._browser_reload(self.b_path)

        self._run_bg(_work)

    def _on_b_large(self):
        """Крупные файлы текущей папки (отчёт в журнал)."""
        from core.model import human_size

        def _work():
            for sz, p in self._call('largest_files', self.b_path) or []:
                self.log.write(f'{human_size(sz):>11}  {p}\n')

        self._run_bg(_work)

    def _on_b_compare(self):
        """Сравнить две отмеченные папки (умный детектор дублей)."""
        from tkinter import messagebox
        paths = checked_paths(self.b_rows)
        if len(paths) < 2:
            messagebox.showinfo('Сравнение', 'Отметьте ровно две записи (клик).')
            return
        a, b = paths[0], paths[1]

        def _work():
            rep = self._call('compare_paths', a, b)
            if rep:
                self.log.write('Сравнение папок:\n' + rep + '\n')
            else:
                self.log.write('Сравнение: не удалось измерить папки.\n')

        self._run_bg(_work)

    # ── вкладка 3: поиск по всем дискам ─────────────────────────────

    def _tab_search(self):
        tk, ttk = self.tk, self.ttk
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text=TABS[2])
        top = ttk.Frame(tab)
        top.pack(fill='x', padx=8, pady=(8, 2))
        ttk.Label(top, text='Имя (часть):').pack(side='left')
        self.s_name_var = tk.StringVar()
        ent = ttk.Entry(top, textvariable=self.s_name_var)
        ent.pack(side='left', fill='x', expand=True, padx=4)
        ent.bind('<Return>', lambda _e: self._on_search())
        ttk.Button(top, text='Искать по всем дискам',
                   command=self._on_search).pack(side='left')
        mid = ttk.Frame(tab)
        mid.pack(fill='both', expand=True, padx=8, pady=2)
        cols = (('on', 32, '✓'), ('size', 92, 'размер'), ('kind', 70, 'тип'),
                ('path', 560, 'путь'))
        self.stree = self._mk_tree(mid, cols, height=15)
        self.stree.bind('<Button-1>', self._on_s_click)
        bar = ttk.Frame(tab)
        bar.pack(fill='x', padx=8, pady=(2, 8))
        ttk.Button(bar, text='Отметить всё / снять',
                   command=self._on_s_all).pack(side='left')
        ttk.Button(bar, text='Удалить отмеченное…',
                   command=self._on_s_delete).pack(side='left', padx=6)
        ttk.Button(bar, text='Открыть папку в браузере',
                   command=self._on_s_browse).pack(side='left', padx=6)

    def _on_search(self):
        """Универсальный поиск по имени по всем дискам (фон)."""
        name = self.s_name_var.get().strip()
        if not name:
            return

        def _work():
            res = self._call('search_files', name) or []
            self.s_rows = res
            self._ui(self._render_search)
            self.log.write(f'Поиск «{name}»: найдено {len(res)}.\n')

        self._run_bg(_work)

    def _render_search(self):
        """Перерисовать результаты поиска (только в потоке GUI)."""
        self.stree.delete(*self.stree.get_children())
        for r in self.s_rows:
            self.stree.insert('', 'end', iid=r['path'],
                             values=search_row_values(r))

    def _on_s_click(self, event):
        """Клик по результату поиска: отметить/снять (мультивыбор)."""
        item = self.stree.identify_row(event.y)
        if not item:
            return
        toggle_item(self.s_rows, item)
        for r in self.s_rows:
            if r['path'] == item:
                self.stree.item(item, values=search_row_values(r))
                break

    def _on_s_all(self):
        any_off = any(not r.get('on') for r in self.s_rows)
        set_all(self.s_rows, any_off)
        self._render_search()

    def _on_s_delete(self):
        """Пакетное удаление отмеченных результатов поиска."""
        from tkinter import messagebox
        paths = checked_paths(self.s_rows)
        if not paths:
            self.log.write('Отметьте результаты кликом (мультивыбор).\n')
            return
        if not messagebox.askyesno('Пакетное удаление',
                                   f'Удалить БЕЗВОЗВРАТНО {len(paths)} '
                                   'найденных объектов?'):
            return

        def _work():
            code = self._call('delete_paths', paths)
            self.log.write(f'Пакетное удаление: код {code}\n')

        self._run_bg(_work)

    def _on_s_browse(self):
        """Открыть папку первого отмеченного в умном браузере."""
        import os
        paths = checked_paths(self.s_rows)
        if not paths:
            self.log.write('Отметьте запись кликом.\n')
            return
        p = paths[0]
        parent = p if os.path.isdir(p) else os.path.dirname(p.rstrip('\\/')) or p
        self.notebook.select(1)
        self._browser_load(parent)

    # ── вкладка 4: процессы ─────────────────────────────────────────

    def _tab_procs(self):
        tk, ttk = self.tk, self.ttk
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text=TABS[3])
        top = ttk.Frame(tab)
        top.pack(fill='x', padx=8, pady=(8, 2))
        ttk.Button(top, text='Обновить список',
                   command=self._on_procs).pack(side='left')
        mid = ttk.Frame(tab)
        mid.pack(fill='both', expand=True, padx=8, pady=2)
        cols = (('on', 32, '✓'), ('n', 40, '№'), ('pid', 70, 'PID'),
                ('ram', 92, 'RAM'), ('cpu', 60, 'CPU%'), ('name', 300, 'имя'))
        self.ptree = self._mk_tree(mid, cols, height=15)
        self.ptree.bind('<Button-1>', self._on_p_click)
        bar = ttk.Frame(tab)
        bar.pack(fill='x', padx=8, pady=(2, 8))
        for text, act in (('Пауза', 's'), ('Продолжить', 'r'), ('Снять', 'k'),
                          ('Trim', 't'), ('Приоритет ниже', 'p')):
            ttk.Button(bar, text=text,
                       command=lambda a=act: self._on_proc_action(a)).pack(
                side='left', padx=(0, 6))
        ttk.Label(tab, text='клик — отметить несколько (мультивыбор); '
                            'защищённые процессы не трогаются').pack(
            fill='x', padx=8, anchor='w')

    def _on_procs(self):
        """Снимок процессов: RAM/CPU (обёртка: фон)."""
        self._run_bg(self._procs_reload)

    def _procs_reload(self):
        """Снимок процессов (фон); показ — в потоке GUI."""
        procs = self._call('processes') or []
        procs = sorted(procs, key=lambda p: (-p.get('ws', 0),
                                            -p.get('cpu_pct', 0)))[:60]
        self.p_rows = [dict(p, on=False) for p in procs]
        self._ui(self._render_procs)
        self.log.write(f'Процессы: {len(self.p_rows)} в списке.\n')

    def _render_procs(self):
        """Перерисовать список процессов (только в потоке GUI)."""
        self.ptree.delete(*self.ptree.get_children())
        for i, p in enumerate(self.p_rows, 1):
            self.ptree.insert('', 'end', iid=str(p['pid']),
                              values=proc_row_values(p, i))

    def _on_p_click(self, event):
        """Клик по процессу: отметить/снять (мультивыбор)."""
        item = self.ptree.identify_row(event.y)
        if not item:
            return
        pid = int(item)
        for p in self.p_rows:
            if p.get('pid') == pid:
                p['on'] = not p.get('on', False)
                n = self.p_rows.index(p) + 1
                self.ptree.item(item, values=proc_row_values(p, n))
                break

    def _on_proc_action(self, act):
        """Применить действие ко ВСЕМ отмеченным процессам (мультивыбор)."""
        pids = [p['pid'] for p in checked_items(self.p_rows)]
        if not pids:
            self.log.write('Отметьте процессы кликом (мультивыбор).\n')
            return

        def _work():
            self._call('proc_action', act, pids)
            self._procs_reload()

        self._run_bg(_work)

    # ── вкладка 5: карантин ────────────────────────────────────────

    def _tab_quarantine(self):
        tk, ttk = self.tk, self.ttk
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text=TABS[4])
        top = ttk.Frame(tab)
        top.pack(fill='x', padx=8, pady=(8, 2))
        ttk.Button(top, text='Обновить список',
                   command=self._on_quar).pack(side='left')
        mid = ttk.Frame(tab)
        mid.pack(fill='both', expand=True, padx=8, pady=2)
        cols = (('on', 32, '✓'), ('size', 92, 'размер'), ('time', 150, 'время'),
                ('orig', 520, 'источник'))
        self.qtree = self._mk_tree(mid, cols, height=15)
        self.qtree.bind('<Button-1>', self._on_q_click)
        bar = ttk.Frame(tab)
        bar.pack(fill='x', padx=8, pady=(2, 8))
        ttk.Button(bar, text='Отметить всё / снять',
                   command=self._on_q_all).pack(side='left')
        ttk.Button(bar, text='Восстановить отмеченное…',
                   command=self._on_q_restore).pack(side='left', padx=6)
        ttk.Button(bar, text='Удалить отмеченное',
                   command=self._on_q_delete).pack(side='left', padx=6)
        ttk.Button(bar, text='Очистить всё…',
                   command=self._on_q_purge).pack(side='left', padx=6)

    def _on_quar(self):
        """Список карантина сессии (обёртка: фон)."""
        self._run_bg(self._quar_reload)

    def _quar_reload(self):
        """Список карантина (фон); показ — в потоке GUI."""
        items = self._call('quarantine_items') or []
        self.q_rows = [dict(m, on=False) for m in items]
        self._ui(self._render_quar)
        self.log.write(f'Карантин: {len(self.q_rows)} объектов.\n')

    def _render_quar(self):
        """Перерисовать список карантина (только в потоке GUI)."""
        self.qtree.delete(*self.qtree.get_children())
        for m in self.q_rows:
            self.qtree.insert('', 'end', iid=str(m.get('qid')),
                              values=quar_row_values(m))

    def _on_q_click(self, event):
        """Клик по объекту карантина: отметить/снять (мультивыбор)."""
        item = self.qtree.identify_row(event.y)
        if not item:
            return
        for m in self.q_rows:
            if str(m.get('qid')) == item:
                m['on'] = not m.get('on', False)
                self.qtree.item(item, values=quar_row_values(m))
                break

    def _on_q_all(self):
        any_off = any(not m.get('on') for m in self.q_rows)
        set_all(self.q_rows, any_off)
        self._render_quar()

    def _on_q_restore(self):
        """Восстановить отмеченные объекты (исходные пути)."""
        from tkinter import simpledialog
        qids = [m['qid'] for m in checked_items(self.q_rows)]
        if not qids:
            self.log.write('Отметьте объекты кликом (мультивыбор).\n')
            return
        dest = simpledialog.askstring(
            'Восстановление',
            f'Куда восстановить {len(qids)} объектов? (пусто — исходные пути):')
        if dest is None:
            return

        def _work():
            self._call('quarantine_restore', qids, dest.strip())
            self._quar_reload()

        self._run_bg(_work)

    def _on_q_delete(self):
        """Уничтожить отмеченные объекты карантина."""
        from tkinter import messagebox
        qids = [m['qid'] for m in checked_items(self.q_rows)]
        if not qids:
            return
        if not messagebox.askyesno('Карантин',
                                   f'Уничтожить {len(qids)} объектов '
                                   'карантина безвозвратно?'):
            return

        def _work():
            self._call('quarantine_delete', qids)
            self._quar_reload()

        self._run_bg(_work)

    def _on_q_purge(self):
        """Очистить ВЕСЬ карантин."""
        from tkinter import messagebox
        if not messagebox.askyesno('Карантин',
                                   'Уничтожить ВСЕ объекты карантина?'):
            return

        def _work():
            n, freed = self._call('purge_quarantine')
            self.log.write(f'Карантин очищен: {n} объектов, {freed} байт.\n')
            self._quar_reload()

        self._run_bg(_work)

    # ── общие события ──────────────────────────────────────────────

    def _set_busy(self, flag):
        """Блокировать/разблокировать кнопки на время прогона."""
        self.busy = flag
        state = 'disabled' if flag else 'normal'
        try:
            self.btn_run.configure(state=state)
        except Exception:
            pass
        try:
            if flag:
                self.progress.start(24)
            else:
                self.progress.stop()
        except Exception:
            pass

    def _sync_opts(self):
        """Синхронизировать опции окна (сухой прогон/авто) с общим словарём."""
        self.opts['dry'] = bool(self.dry_var.get())
        self.opts['yes'] = bool(self.yes_var.get())

    def _run_bg(self, fn):
        """Запустить handler в фоновом потоке (движок не блокирует GUI)."""
        if self.busy:
            self.log.write('Ждите: текущая операция ещё выполняется.\n')
            return
        self._sync_opts()

        def _work():
            import contextlib
            from core import parallel
            self._set_busy(True)
            try:
                with contextlib.redirect_stdout(self.log):
                    code = fn()
                if code is not None:
                    self.exit_code = int(code or 0)
            except Exception as e:
                self.log.write(f'\n[сбой изолирован] {type(e).__name__}: {e}\n')
            finally:
                self._set_busy(False)
        from core import parallel
        parallel.run_in_thread(_work)

    def _on_run(self):
        """Старт: уровень L1/L2/L3 или выбранные модули."""
        lvl = self.level_var.get()
        if lvl == '0':
            keys = selected_keys(self.rows)
            if not keys:
                self.log.write('Выберите модули в списке (клик по строке) '
                               'или уровень L1/L2/L3.\n')
                return
            self.log.write(f'Запуск модулей: {", ".join(keys)}\n')
            self._run_bg(lambda: self._call('run_modules', keys))
            return
        self.log.write(f'Запуск уровня L{lvl}\n')
        self._run_bg(lambda: self._call('run_level', int(lvl)))

    def _on_diag(self):
        """Полная проверка всего (права/привязка/целостность/среда/диски)."""
        self.log.write('Полная проверка всего…\n')
        self._run_bg(lambda: self._call('run_diag'))

    def _on_rollback(self):
        """Откат карантина: last / ID / all (окно ввода)."""
        from tkinter import simpledialog
        sel = simpledialog.askstring('Карантин/откат',
                                     'Откат карантина: last (последний), ID '
                                     'или all (всё):')
        if not sel:
            return
        self.log.write(f'Откат карантина: {sel}\n')
        self._run_bg(lambda: self._call('rollback', sel.strip()))

    def _on_settings(self):
        """Настройки сессии: экспорт/импорт/сброс."""
        from tkinter import simpledialog, messagebox
        act = simpledialog.askstring('Настройки',
                                     'export <файл> / import <файл> / reset:')
        if not act:
            return
        act = act.strip()
        if act.startswith('export '):
            self._run_bg(lambda: self._call('export_settings', act[7:].strip()))
        elif act.startswith('import '):
            self._run_bg(lambda: self._call('import_settings', act[7:].strip()))
        elif act == 'reset':
            self._run_bg(lambda: self._call('reset_settings'))
        else:
            messagebox.showinfo('Настройки', 'Формат: export <файл> / '
                                             'import <файл> / reset')

    def _on_report(self):
        """Сохранить отчёт сессии в файл."""
        from tkinter import simpledialog
        path = simpledialog.askstring('Отчёт', 'Путь файла отчёта '
                                               '(пусто — авто):')
        if path is None:
            return
        self._run_bg(lambda: self._call('report', (path or '').strip()))

    def _call(self, name, *a):
        """Вызвать handler интерфейса; неизвестный — код 2 с записью."""
        fn = self.handlers.get(name)
        if not callable(fn):
            self.log.write(f'[нет обработчика: {name}]\n')
            return 2
        return fn(*a)

    def _call_sync(self, name, *a):
        """Синхронный вызов handler (только для быстрых операций)."""
        fn = self.handlers.get(name)
        return fn(*a) if callable(fn) else None

    def _ui(self, fn, *a, **kw):
        """Потокобезопасный вызов в потоке GUI (tkinter не трогается из фона)."""
        self.uiq.put((fn, a, kw))

    def _run_ui_queue(self):
        """Выполнить отложенные вызовы GUI (только в потоке окна)."""
        while True:
            try:
                fn, a, kw = self.uiq.get_nowait()
            except queue.Empty:
                return
            try:
                fn(*a, **kw)
            except Exception:
                pass

    def _poll(self):
        """Прокачать очередь журнала в текстовое поле (каждые 120 мс)."""
        try:
            chunk = ''.join(self.log.lines())
            if chunk:
                self.text.configure(state='normal')
                self.text.insert('end', chunk)
                self.text.see('end')
                self.text.configure(state='disabled')
        except Exception:
            pass
        try:
            self._run_ui_queue()
        except Exception:
            pass
        self.root.after(120, self._poll)


def _registry_modules():
    """Модули реестра продукта (лениво — чистые исходники без GUI тоже работают)."""
    try:
        from modules import MODULES
        return MODULES
    except Exception:
        return []


def launch(handlers, modules=None, meta=None, opts=None):
    """Открыть окно GUI; вернуть код завершения после закрытия.

    tkinter импортируется здесь: отсутствие модуля — честная ошибка
    вызывающему (DeepClean.py предложит --console).
    """
    import tkinter as tk
    root = tk.Tk()
    app = DeepCleanGui(root, handlers, modules=modules, meta=meta, opts=opts)
    root.mainloop()
    return app.exit_code
