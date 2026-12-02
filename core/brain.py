"""Мозг DeepClean — локальная модель взвешенного принятия решений (автопилот).

Начиная с v3.4 программа работает полностью автоматически: пользователь
выбирает только уровень L1/L2/L3, а этот модуль берёт на себя всё
остальное — работает как «наблюдательный алгоритм, взвешивающий решения»:

1. ПРОФИЛЬ. Снимает характеристики машины: ядра ЦП, объём и доступность
   RAM, свободное место на дисках, тип носителей (SSD/HDD по поддержке
   TRIM). Профиль влияет на все дальнейшие параметры прогона.
2. ТЮНИНГ. Автоматически подбирает число рабочих потоков сканера
   (больше на SSD, меньше на HDD) — никаких ручных настроек.
3. ПЛАН. Формирует состав модулей уровня: базовый набор уровня,
   постоянно включённые «лёгкие анализаторы» (гвардия угроз, нагрузка,
   инвентаризация, нулевой след) и бонусы уровня (архивы на L1).
4. ПРЕДПРОХОД. До основной очистки нейтрализует активные угрозы —
   шифровальщиков и стилеров (поведенческий детектор).
5. РЕШЕНИЯ. Каждая находка взвешивается по факторам: риск модуля,
   логарифмический размер, собственная пометка безопасности. Решение
   трёхклассовое: auto (чистится сразу), confirm (одно групповое
   подтверждение на весь прогон), report (только отчёт). Высокорисковые
   модули никогда не чистятся молча — граница безопасности проекта.
6. МОНИТОРИНГ. Собирает статистику прогона (объём, скорость, ошибки
   модулей) и печатает сводку; параметры следующего прогона модель
   подстраивает под профиль машины заново.
7. САМООЧИСТКА. После каждого прогона автоматически находит и удаляет
   собственные артефакты DeepClean (M82) — программа «чистит за собой»,
   отдельный пункт меню для этого не нужен.

Модель полностью локальная: без сети, без облачных вызовов, без данных
пользователя (zero-trace). «ИИ» здесь — детерминированная взвешенная
оценка, объяснимая на каждом шаге.
"""

import ctypes
import math
import os
import time

from core import fs, winapi
from core.model import human_size

NT = winapi.NT


# v3.7.6: ctypes-структуры вынесены на уровень модуля — повторные
# объявления подклассов Structure внутри функций на Python 3.14 вызывают
# access violation в ctypes._layout.get_layout.
class _STORAGE_QUERY(ctypes.Structure):
    """Запрос STORAGE_PROPERTY_QUERY для IOCTL_STORAGE_QUERY_PROPERTY.

    PropertyId=8 (StorageDeviceTrimProperty), QueryType=0
    (PropertyStandardQuery); дополнительный байт — выравнивание.
    """
    _fields_ = [('PropertyId', ctypes.c_ulong),
                ('QueryType', ctypes.c_ulong),
                ('AdditionalParameters', ctypes.c_ubyte * 1)]


class _MEMORYSTATUSEX(ctypes.Structure):
    """MEMORYSTATUSEX для GlobalMemoryStatusEx.

    Поля ullTotalPhys/ullAvailPhys дают объём и доступность
    физической RAM; dwLength обязан быть заполнен до вызова.
    """
    _fields_ = [('dwLength', ctypes.c_ulong), ('dwMemoryLoad', ctypes.c_ulong),
                ('ullTotalPhys', ctypes.c_ulonglong), ('ullAvailPhys', ctypes.c_ulonglong),
                ('ullTotalPageFile', ctypes.c_ulonglong), ('ullAvailPageFile', ctypes.c_ulonglong),
                ('ullTotalVirtual', ctypes.c_ulonglong), ('ullAvailVirtual', ctypes.c_ulonglong),
                ('ullAvailExtendedVirtual', ctypes.c_ulonglong)]


# ── Веса модели решений (объяснимая линейная свёртка) ────────────────────
W_MODULE_RISK = 0.42    # риск модуля: low=1.0, medium=0.55, high=0.12
W_SIZE = 0.28           # логарифмический вес размера (1 ГБ ≈ 0.33)
W_ACTION = 0.30         # модуль сам пометил находку безопасной к удалению

AUTO_THRESHOLD = 0.52   # >= — чистить автоматически, без вопросов
CONFIRM_THRESHOLD = 0.34  # >= — групповое подтверждение; ниже — только отчёт

RISK_SCORE = {'low': 1.0, 'medium': 0.55, 'high': 0.12}

# Постоянно включённые «лёгкие анализаторы» для любого уровня.
# v3.7.6: добавлен M88 — монитор csrss/винлокеров/hosts/служб (по запросу
# «полноценный мониторинг и безопасность hosts для сервисов и csrss»).
ALWAYS_ON = ('M56', 'M75', 'M81', 'M82', 'M88')
# Бонусы уровня — то, что модель добавляет сверх стандартного набора.
# v3.8.11: РАСШИРЕННЫЕ ЗАВИСИМОСТИ L1 — полноценное сканирование полного
# охвата уже на первом уровне: +M67 (альтернативные потоки NTFS — тайники
# скрытых данных) и +M83 (архивы: дубликаты/мусор/вложенные внутри).
LEVEL_BONUS = {1: ('M67', 'M83'), 2: (), 3: ()}
# Opt-in модули: только с явным --allow-highrisk (точки отката и Store).
OPT_IN_KEEP = ('M05', 'M38')

IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400


def disk_is_ssd(root):
    """Определить, является ли том SSD, по поддержке TRIM.

    Запрашивает StorageDeviceTrimProperty через IOCTL_STORAGE_QUERY_PROPERTY:
    на SSD TRIM обычно включён, на HDD — нет. Возвращает True (SSD),
    False (HDD) или None, если определить не удалось (старая ОС, нет прав,
    отказ устройства). Ошибки глотаются намеренно: тип носителя — лишь
    один из факторов автотюнинга, а не критерий работоспособности.
    """
    if not NT or not root or len(root) < 2:
        return None
    try:
        handle = ctypes.CreateFileW('\\\\.\\' + root[:2], 0,
                                    3, None, 3, 0, None)
        if handle == ctypes.c_void_p(-1).value or not handle:
            return None
        try:
            q = _STORAGE_QUERY()
            q.PropertyId = 8  # StorageDeviceTrimProperty
            q.QueryType = 0  # PropertyStandardQuery
            out = (ctypes.c_ubyte * 64)()
            ret = ctypes.c_ulong(0)
            ok = ctypes.windll.kernel32.DeviceIoControl(
                handle, IOCTL_STORAGE_QUERY_PROPERTY, ctypes.byref(q),
                ctypes.sizeof(q), out, ctypes.sizeof(out),
                ctypes.byref(ret), None)
            if not ok:
                return None
            # DEVICE_TRIM_DESCRIPTOR: Version(ULONG), Size(ULONG), TrimEnabled(UCHAR)
            return bool(out[8])
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    except Exception:
        return None


def memory_status():
    """Объём физической памяти: (всего, свободно) в байтах.

    Использует GlobalMemoryStatusEx только в Windows; вне Windows
    возвращает (0, 0), чтобы профиль оставался валидным и на стендах
    тестирования логики. Значения нужны исключительно для отчёта профиля
    и не влияют на безопасность решений.
    """
    if not NT:
        return 0, 0
    try:
        m = _MEMORYSTATUSEX()
        m.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
            return int(m.ullTotalPhys), int(m.ullAvailPhys)
    except Exception:
        pass
    return 0, 0


class Brain:
    """Автопилот прогона: профиль → тюнинг → план → решения → самоочистка.

    Экземпляр создаётся на один прогон уровня. Он ничего не пишет на диск
    и не держит фоновых потоков: состояние живёт в RAM до конца сессии
    (zero-trace). Все методы безопасны к повторному вызову.
    """

    def __init__(self, app, level=2, allow_highrisk=False, expert=False):
        """Связать мозг с приложением и запомнить уровень прогона.

        app — AppCore (движок, настройки, прогресс); level — 1/2/3;
        allow_highrisk — явное разрешение опт-ин модулей (M05/M38) из CLI;
        expert — экспертный режим (--expert): opt-in модули входят в план
        уровней без --allow-highrisk. Никаких файлов и реестра не касается.
        """
        self.app = app
        self.level = int(level)
        self.allow_highrisk = bool(allow_highrisk)
        self.expert = bool(expert)
        self.profile_data = {}
        self.workers = 0
        self.decisions = 0

    def profile(self):
        """Собрать профиль машины для автотюнинга (кэшируется).

        Возвращает словарь: cpus, ram_total/ram_avail, список дисков с
        типом носителя и свободным местом, счётчики SSD/HDD. Данные
        только читаются (WMI не используется, только WinAPI/ctypes),
        ничего не кэшируется на диск.
        """
        if self.profile_data:
            return self.profile_data
        cpus = os.cpu_count() or 2
        ram_total, ram_avail = memory_status()
        disks = []
        ssd = hdd = unknown = 0
        try:
            disk_map = fs.disk_map()
        except Exception:
            disk_map = {}
        for root in sorted(disk_map):
            free = getattr(disk_map[root], 'free', 0) or 0
            is_ssd = disk_is_ssd(root)
            if is_ssd is True:
                ssd += 1
            elif is_ssd is False:
                hdd += 1
            else:
                unknown += 1
            disks.append({'root': root, 'free': free, 'ssd': is_ssd})
        self.profile_data = {'cpus': cpus, 'ram_total': ram_total, 'ram_avail': ram_avail,
                             'disks': disks, 'ssd': ssd, 'hdd': hdd, 'unknown': unknown}
        return self.profile_data

    def profile_report(self):
        """Напечатать сводку профиля и подобранных параметров.

        Печать идёт только в консоль (zero-trace). Строка даёт пользователю
        прозрачность: видно, сколько потоков выбрал автопилот и почему.
        """
        p = self.profile()
        parts = [f"ядер ЦП: {p['cpus']}"]
        if p['ram_total']:
            parts.append(f"RAM: {human_size(p['ram_total'])} (свободно {human_size(p['ram_avail'])})")
        dparts = []
        for d in p['disks']:
            kind = 'SSD' if d['ssd'] else ('HDD' if d['ssd'] is not None else '?')
            dparts.append(f"{d['root']} {kind} (свободно {human_size(d['free'])})")
        if dparts:
            parts.append('диски: ' + ', '.join(dparts))
        print('ПРОФИЛЬ СИСТЕМЫ: ' + ' · '.join(parts))
        print(f"АВТОПИЛОТ: потоки сканера — {self.tune()}, решения принимаются автоматически "
              f"(безопасное — сразу, опасное — одним подтверждением)")
        return p

    def tune(self):
        """Подобрать число потоков сканера под железо и носители.

        База — количество ядер (2..12). Если среди фиксированных дисков
        есть HDD (последовательный доступ), потоки урезаются до 4, чтобы
        не «раскачивать» головки и не замедлять систему. Результат
        записывается в app.scan_workers и используется scan_modules_async.
        """
        if self.workers:
            return self.workers
        p = self.profile()
        workers = max(2, min(12, int(p['cpus'])))
        if p['hdd']:
            workers = min(workers, 4)
        self.workers = workers
        try:
            self.app.scan_workers = workers
        except Exception:
            pass
        return workers

    def plan(self):
        """Составить план модулей для выбранного уровня.

        База — стандартный набор уровня (by_level), поверх — постоянные
        «лёгкие анализаторы» и бонусы уровня. Opt-in модули (M05/M38)
        исключаются без явного --allow-highrisk или --expert: точки
        отката и Store сохраняются для восстановления. Модули, требующие
        администратора, отсеиваются позже вызывающим кодом
        (guard_admin_modules).
        """
        from modules import MODULES, by_level
        base = by_level(self.level, allow_highrisk=self.allow_highrisk)
        keys = {m['key'] for m in base}
        for k in ALWAYS_ON:
            keys.add(k)
        for k in LEVEL_BONUS.get(self.level, ()):
            keys.add(k)
        if self.expert:
            # Экспертный режим: opt-in модули (точки отката/Store) в плане.
            keys |= set(OPT_IN_KEEP)
        elif not self.allow_highrisk:
            keys -= set(OPT_IN_KEEP)
        mods = [m for m in MODULES if m['key'] in keys]
        mods.sort(key=lambda m: (m['level'], m['id']))
        return mods

    def prepass(self):
        """Предпроход безопасности: активные шифровальщики и стилеры.

        Поведенческий детектор запускается до основной очистки, чтобы
        нейтрализовать угрозу, пока она не испортила удаляемое. Возвращает
        словарь с убитыми процессами и находками «под наблюдением»;
        в dry-run ничего не завершает, только докладывает.
        """
        from core import smart
        return smart.prepass(self.app)

    def weigh(self, finding, mod):
        """Оценить одну находку: (score, решение auto/confirm/report).

        Линейная свёртка: риск модуля (0.42), логарифм размера (0.28),
        пометка действия (0.30). Порог 0.52 — авто; 0.34 — подтверждение.
        Высокорисковые модули принудительно переводятся в confirm/report
        независимо от размера: опасное не чистится молча.
        """
        risk = RISK_SCORE.get(mod.get('risk', 'medium'), 0.55)
        size = int(getattr(finding, 'size', 0) or 0)
        size_score = min(1.0, math.log10(1 + size) / 9.0)
        action_score = 1.0 if getattr(finding, 'action', 'delete') == 'delete' else 0.0
        score = W_MODULE_RISK * risk + W_SIZE * size_score + W_ACTION * action_score
        if mod.get('risk') == 'high':
            decision = 'confirm' if score >= CONFIRM_THRESHOLD else 'report'
        elif score >= AUTO_THRESHOLD:
            decision = 'auto'
        elif score >= CONFIRM_THRESHOLD:
            decision = 'confirm'
        else:
            decision = 'report'
        return round(score, 4), decision

    def decide(self, findings_map):
        """Разложить все находки по корзинам решений.

        Возвращает {'auto': {...}, 'confirm': {...}, 'report': {...},
        'stats': {корзина: [количество, байты]}}. Находки с action='report'
        и защищённые (extra['protected']) всегда идут в отчёт. Именно это
        разделение делает прогон автоматическим: корзина 'auto' выполняется
        без вопросов, 'confirm' — одним групповым подтверждением. Ошибка
        оценки одной находки (v3.5) изолируется: находка уходит в 'report',
        а не роняет планирование всего прогона.
        """
        from modules import REGISTRY
        out = {'auto': {}, 'confirm': {}, 'report': {},
               'stats': {'auto': [0, 0], 'confirm': [0, 0], 'report': [0, 0]}}
        for key, findings in (findings_map or {}).items():
            mod = REGISTRY.get(key) or {'risk': 'medium'}
            for f in findings:
                try:
                    extra = getattr(f, 'extra', None) or {}
                    if getattr(f, 'action', 'delete') != 'delete' or extra.get('protected'):
                        bucket = 'report'
                    else:
                        _score, bucket = self.weigh(f, mod)
                except Exception:
                    # Изоляция ошибки одной находки (v3.5): безопасный отказ —
                    # только отчёт, планирование остальных продолжается.
                    bucket = 'report'
                out[bucket].setdefault(key, []).append(f)
                st = out['stats'][bucket]
                st[0] += 1
                st[1] += int(getattr(f, 'size', 0) or 0)
                self.decisions += 1
        return out

    def report(self, plan):
        """Напечатать сводку принятых решений (только консоль).

        Пользователь видит, что будет очищено автоматически, что требует
        одного подтверждения и что останется нетронутым. Прозрачность
        автоматики — часть требований проекта.
        """
        s = plan['stats']
        print(f"\nРЕШЕНИЯ МОДЕЛИ: авто-очистка — {s['auto'][0]} объектов "
              f"({human_size(s['auto'][1])}) · подтверждение — {s['confirm'][0]} "
              f"({human_size(s['confirm'][1])}) · только отчёт — {s['report'][0]}")
        return plan

    def problems(self, findings_map, errors=None):
        """Точно и конкретно выявить проблемы по находкам прогона (v3.5).

        Дополнительный умный слой к основной очистке: крупнейшие находки с
        путями и цифрами, суммарный вес дубликатов (M43), корзины (M03),
        кэшей разработчика (M26) и архивов (M83), а также модули, упавшие
        с ошибками. Возвращает список dict {'kind','size','text'} по
        убыванию размера — каждый пункт можно показать пользователю как есть.
        """
        from modules import REGISTRY
        out = []
        all_findings = [f for findings in (findings_map or {}).values() for f in findings]
        # 1. Крупнейшие находки — конкретные пути и цифры.
        for f in sorted(all_findings, key=lambda x: -int(getattr(x, 'size', 0) or 0))[:5]:
            size = int(getattr(f, 'size', 0) or 0)
            if size < 100 * 2 ** 20:
                continue
            mod = REGISTRY.get(f.module) or {'id': f.module, 'name': f.module}
            out.append({'kind': 'big', 'size': size,
                        'text': (f'{f.target} — {human_size(size)} ({mod["id"]} {mod["name"]})'
                                 + (f': {f.detail[:70]}' if getattr(f, 'detail', '') else ''))})
        # 2. Суммарный вес профильных «тяжёлых» модулей.
        heavy = {'M03': 'корзина', 'M26': 'кэши разработчика', 'M43': 'дубликаты файлов',
                 'M83': 'мусор внутри архивов', 'M20': 'мусорные сегменты AppData',
                 'M04': 'Windows.old/бэкапы', 'M06': 'кэш оптимизации доставки'}
        for key, title in heavy.items():
            fs_ = (findings_map or {}).get(key) or []
            size = sum(int(getattr(f, 'size', 0) or 0) for f in fs_)
            if size >= 200 * 2 ** 20:
                out.append({'kind': 'module_sum', 'size': size,
                            'text': f'{title.capitalize()}: {len(fs_)} объектов, {human_size(size)}'})
        # 3. Упавшие модули — честно, с изоляцией.
        for key, err in (errors or {}).items():
            if key == 'interrupted':
                continue
            mod = REGISTRY.get(key) or {'id': key, 'name': key}
            out.append({'kind': 'module_error', 'size': 0,
                        'text': f'{mod["id"]} {mod["name"]} — ошибка ({err[:60]}), изолирована'})
        out.sort(key=lambda x: -x.get('size', 0))
        return out

    def problems_report(self, findings_map, errors=None):
        """Напечатать выявленные проблемы прогона (только консоль).

        Показывает конкретные пути, цифры и модули — «что именно не так»,
        дополнительно к основной сводке решений. Пустой список — одна строка
        «критичных проблем не выявлено». Возвращает список проблем.
        """
        problems = self.problems(findings_map, errors)
        if not problems:
            print('ПРОБЛЕМЫ: критичного не выявлено (крупных скоплений и ошибок нет).')
            return problems
        print(f'ПРОБЛЕМЫ (выявлено {len(problems)}):')
        for i, p in enumerate(problems, 1):
            print(f'  {i}. {p["text"]}')
        return problems

    def note_run(self, found, freed, elapsed, errors=0):
        """Записать итог прогона в историю сессии (только RAM, zero-trace).

        История живёт на app и переживает несколько прогонов одной сессии,
        позволяя сравнивать «до/после» между уровнями. На диск ничего не
        пишется. Возвращает номер записи (1-based).
        """
        hist = getattr(self.app, 'run_history', None)
        if hist is None:
            hist = []
            self.app.run_history = hist
        hist.append({'time': time.strftime('%H:%M:%S'), 'level': f'L{self.level}',
                     'found': int(found), 'freed': int(freed), 'elapsed': float(elapsed),
                     'errors': int(errors)})
        return len(hist)

    def history_report(self):
        """Напечатать сравнение прогонов текущей сессии (до/после).

        Если в истории два и более прогонов — показывает таблицу всех
        прогонов и разницу последнего с предыдущим (находок, освобождено,
        скорость). Один прогон — просто его итог. Всё только в консоль.
        """
        hist = getattr(self.app, 'run_history', None) or []
        if not hist:
            return None
        if len(hist) == 1:
            h = hist[0]
            print(f"ИСТОРИЯ СЕССИИ: один прогон {h['time']} {h['level']} — найдено {h['found']}, "
                  f"освобождено {human_size(h['freed'])} за {h['elapsed']:.0f} с")
            return hist
        print('ИСТОРИЯ СЕССИИ (сравнение прогонов):')
        for h in hist:
            print(f"  {h['time']} {h['level']}: найдено {h['found']}, освобождено "
                  f"{human_size(h['freed'])}, ошибок {h['errors']}, {h['elapsed']:.0f} с")
        a, b = hist[-2], hist[-1]
        dfreed = b['freed'] - a['freed']
        print(f"  Разница с прошлым прогоном: {'+' if dfreed >= 0 else ''}{human_size(dfreed)} "
              f"освобождено, находок {b['found'] - a['found']:+d}")
        return hist

    def monitor_summary(self, t0, findings_map, errors):
        """Итоговая строка мониторинга: скорость и устойчивость прогона.

        Считается по факту: сколько находок найдено, как быстро, сколько
        модулей упало с ошибками (изоляция ошибок — норма). Печатается
        одной строкой; на диск ничего не пишется.
        """
        elapsed = max(0.001, time.time() - t0)
        total = sum(len(v) for v in (findings_map or {}).values())
        rate = total / elapsed
        errs = len(errors or {})
        print(f"МОНИТОР: находок {total} за {elapsed:.0f} с ({rate:.1f}/с) · "
              f"модулей с ошибками: {errs} (изолированы, прогон продолжен)")
        return {'total': total, 'elapsed': elapsed, 'rate': rate, 'errors': errs}

    def selfclean(self):
        """Автоматически удалить собственные артефакты DeepClean (M82).

        Выполняется в конце каждого прогона без отдельного пункта меню:
        программа «чистит за собой». Находки M82 с action='report'
        (включая «чисто») пропускаются. В dry-run ничего не удаляет.
        Возвращает (удалено объектов, освобождено байт).
        """
        from core.zerotrace import find_self_traces
        if getattr(self.app, 'engine', None) is None or self.app.dry_run:
            return 0, 0
        removed = freed = 0
        try:
            findings = find_self_traces(self.app) or []
        except Exception:
            return 0, 0
        for f in findings:
            if getattr(f, 'action', 'report') == 'report':
                continue
            try:
                st = self.app.engine.execute(f) or {}
                if st.get('status') in ('done', 'pending'):
                    removed += 1
                    freed += int(st.get('freed', 0) or 0)
            except Exception:
                continue
        return removed, freed

    def selfclean_report(self):
        """Запустить самоочистку и напечатать короткий итог.

        Одна строка в конце прогона: сколько собственных артефактов
        (старых сборок, временных файлов) убрано. Если система уже чиста
        от DeepClean — молчит, чтобы не засорять вывод.
        """
        removed, freed = self.selfclean()
        if removed:
            print(f"САМООЧИСТКА: удалено собственных артефактов DeepClean — {removed} "
                  f"({human_size(freed)}); система после выхода не содержит следов программы")
        return removed, freed
