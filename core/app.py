import atexit
import os
import threading
import time

from core import elevate, expander, fs, quarantine, scanner, winapi, zerotrace
from core.actions import Engine
from core.consts import (APP_NAME, DATA_DIR, DEFAULT_SETTINGS, PROTECTED_PROCESSES, PROTECTED_SERVICES,
                         VERSION)
from core.progress import NullProgress, Progress
from core.scanner import run_module_clean, scan_modules_async
from core.settings import Settings


class AppCore:
    """Ядро приложения в архитектуре zero-trace.

    Состояние живёт ТОЛЬКО в оперативной памяти:
    - настройки — RAM (Settings без файла);
    - карантин — RAM (MemoryVault, шифрование сессионным ключом);
    - бэкапы изменяемого (hosts/реестр/настройки браузеров) — RAM
      (session_backups, восстановление в течение сессии);
    - никаких каталогов в ProgramData/AppData/Temp НЕ создаётся.
    Точка восстановления — только по явному флагу пользователя
    (want_restore_point), т.к. она оставляет упоминание DeepClean в системе.
    """

    def __init__(self, silent=False, progress=None, admin=None, data_root=None):
        """Инициализировать ядро сессии (всё — только в RAM).

        Параметры: silent — без интерактивных вопросов; progress —
        индикатор прогресса (NullProgress в тихом режиме); admin —
        переопределение проверки прав для тестов; data_root игнорируется
        (совместимость сигнатуры, файлов данных больше нет).
        """
        self.silent = silent
        self.stop_event = threading.Event()
        self.admin = admin if admin is not None else elevate.is_admin()
        # ZERO-TRACE: на диске программой ничего не создаётся.
        self.data_root = None
        self.quarantine_dir = '(в памяти — исчезает при выходе)'
        self.settings = Settings()
        self.progress = progress or (NullProgress() if silent else Progress())
        self.engine = None
        self.vault = quarantine.MemoryVault()
        self.cipher_name = quarantine.CIPHER
        self.session_backups = {}
        self.want_restore_point = False
        self.disk_filter = None
        self.expander = expander.PathExpander(self.admin)
        self._excludes_nc = self._load_excludes()
        self.protected_services = set(PROTECTED_SERVICES) | set(self.settings.get('protected_extra', []))
        self.protected_processes = set(PROTECTED_PROCESSES)
        self.dry_run = bool(self.settings.get('dry_run', False))
        self.level = 2
        self.level_name = ''
        self.allow_highrisk = False
        self.smart_mode = False
        self.force_procs = False
        self.scan_workers = None  # автопилот подбирает под железо (core/brain.py)
        self.run_id = None
        self.disks_before = {}
        # ZERO-TRACE: при любом исходе (включая исключения и Ctrl+C) уничтожить
        # RAM-состояние и убрать за собой временные артефакты, если они есть.
        atexit.register(zerotrace.session_scrub, self)

    def begin_run(self, level_name=''):
        """Начать прогон: инициализировать движок и снимок свободного места.

        Создаёт Engine, включает привилегии (если администратор) и
        запоминает свободное место по дискам — после очистки считается
        честная разница «до/после». Возвращает идентификатор прогона.
        """
        self.run_id = time.strftime('%Y%m%d_%H%M%S')
        self.level_name = level_name
        self.engine = Engine(self)
        if self.admin:
            elevate.enable_privileges()
        self.disks_before = {k: v.free for k, v in fs.disk_map().items()}
        return self.run_id

    def _load_excludes(self):
        """Нормализовать исключения из настроек сессии (только RAM).

        Каждый путь разворачивается (переменные окружения) и приводится
        к normcase для сравнения без учёта регистра. Ничего не читается
        с диска и не пишется на него.
        """
        out = []
        for p in (self.settings.get('excludes') or []):
            try:
                nc = os.path.normcase(os.path.abspath(os.path.expandvars(str(p))))
                if nc not in out:
                    out.append(nc)
            except Exception:
                pass
        return out

    def is_excluded(self, path):
        """Проверить, исключен ли путь пользователем (точно или как подпуть).

        Сравнение по normcase: исключение C:\\X закрывает и C:\\X, и всё
        внутри. Ошибки пути трактуются как «не исключен» (безопасный
        пропуск проверки, дальнейшие защиты движка остаются в силе).
        """
        if not self._excludes_nc:
            return False
        try:
            p = os.path.normcase(os.path.abspath(str(path)))
        except Exception:
            return False
        for ex in self._excludes_nc:
            if p == ex or p.startswith(ex + os.sep):
                return True
        return False

    def add_excludes(self, paths):
        """Добавить исключения путей в текущую сессию.

        Пути нормализуются и дедуплицируются; хранятся только в RAM
        (zero-trace). Возвращает число действительно новых исключений.
        """
        added = 0
        raw = list(self.settings.get('excludes') or [])
        for p in paths:
            p = str(p).strip().strip('"')
            if not p:
                continue
            try:
                nc = os.path.normcase(os.path.abspath(os.path.expandvars(p)))
            except Exception:
                continue
            if nc not in self._excludes_nc:
                self._excludes_nc.append(nc)
                raw.append(p)
                added += 1
        if added:
            # zero-trace: исключения живут только в текущей сессии, на диск не пишутся
            self.settings.set('excludes', raw)
        return added

    def remember_backup(self, kind, data, name=''):
        """Сохранить бэкап изменяемого объекта в RAM (восстановление — до конца
        сессии; после выхода DeepClean бэкапов в системе не остаётся)."""
        key = kind + ((':' + str(name)) if name else '')
        self.session_backups.setdefault(key, []).append(
            {'time': time.strftime('%Y-%m-%d %H:%M:%S'), 'data': data})
        return key

    def restore_backup(self, key, index=-1):
        """Достать бэкап из RAM (bytes/str). Возвращает None, если нет.

        index выбирает запись по ключу kind[:name] (по умолчанию —
        последняя); бэкапы действуют до конца сессии и не переживают
        выход из DeepClean (zero-trace).
        """
        items = self.session_backups.get(key) or []
        if not items:
            return None
        try:
            return items[index]['data']
        except IndexError:
            return None

    def set_disk_filter(self, letters):
        """Ограничить дисковые модули указанными буквами (например C,D).

        Пересобирает экспандер путей с фильтром; некорректные символы
        игнорируются. Возвращает множество букв или None, если фильтр пуст.
        """
        norm = set()
        for ch in letters or ():
            ch = str(ch).strip().strip(':').strip('\\').upper()
            if len(ch) == 1 and ch.isalpha():
                norm.add(ch)
        self.disk_filter = norm or None
        self.expander = expander.PathExpander(self.admin, disk_filter=self.disk_filter)
        return self.disk_filter

    def analyze(self, mods):
        """Асинхронно проанализировать модули (фаза dry-run).

        Число потоков берётся из scan_workers, если автопилот его уже
        подобрал. Возвращает (карта находок по ключам модулей, ошибки).
        """
        return scan_modules_async(self, mods)

    def execute(self, mods, findings_map, on_fatal=None):
        """Выполнить очистку: последовательно провести все модули.

        Ошибка любого модуля ИЗОЛИРУЕТСЯ и НЕ прерывает прогон (v3.5: раньше
        один сбой останавливал все остальные модули): упавший модуль попадает
        в результаты с failed=1, остальные продолжают работать. on_fatal
        вызывается для каждой ошибки отдельно. После основной фазы
        автоматически подчищаются пустые каталоги и карантин. Возвращает
        (список ActionResult, суммарно освобождено).
        """
        results = []
        total_freed = 0
        fatals = []
        # v3.7 RAM: между фазами анализа и очистки освобождаем циклы
        # мусора — находки больших модулей (ADS/дедупликация) создают
        # много промежуточных объектов, которые больше не нужны.
        import gc
        gc.collect()
        self.progress.phase('Очистка')
        n = 0
        for mod in mods:
            if self.stop_event.is_set():
                break
            try:
                findings = [f for f in findings_map.get(mod.get('key'), []) if not self.is_excluded(f.target)]
                n += 1
                self.progress.update(n, len(mods), f"{mod.get('id', '?')} {str(mod.get('name', ''))[:40]}")
                r = run_module_clean(self, mod, findings)
                results.append(r)
                total_freed += r.freed
            except Exception as e:
                # Безопасные ключи: сам mod['key'] мог быть причиной исключения.
                mkey = mod.get('key') or mod.get('id') or '?'
                mname = mod.get('name', mkey)
                fatal = f"{mkey}: {type(e).__name__}: {e}"
                fatals.append(fatal)
                from core.model import ActionResult
                results.append(ActionResult(module=mkey, name=mname, failed=1, errors=[fatal],
                                            started=time.time(), finished=time.time()))
                # НЕ прерываем прогон: следующий модуль продолжит работу.
                continue
        if not self.dry_run:
            pruned = self._prune_empty_dirs()
            qn, qf = self.purge_quarantine()
            from core.model import human_size
            if pruned or qn:
                self.progress.info(f'пост-очистка: удалено пустых каталогов {pruned}, '
                                   f'карантин: {qn} объектов ({human_size(qf)})')
        self.progress.close()
        for fatal in fatals:
            if on_fatal:
                try:
                    on_fatal(fatal)
                except Exception:
                    pass
        return results, total_freed

    def _prune_empty_dirs(self):
        """Удалить пустые каталоги во временных зонах после очистки.

        Обход снизу вверх (topdown=False) гарантирует, что опустевшие
        вложенные каталоги удаляются раньше родителей. Ошибки доступа
        молча пропускаются: это косметическая пост-очистка.
        """
        removed = 0
        for root in self.expander.all_temp():
            if not os.path.isdir(fs.long_path(root)):
                continue
            for dirpath, dirnames, filenames in os.walk(fs.long_path(root), topdown=False, followlinks=False):
                if dirpath == fs.long_path(root) or dirpath == root:
                    continue
                try:
                    if not os.listdir(dirpath):
                        os.rmdir(dirpath)
                        removed += 1
                except OSError:
                    pass
        return removed

    def purge_quarantine(self, days=None):
        """Уничтожить объекты RAM-карантина старше days (по умолчанию — все).

        Карантин живёт в памяти, поэтому операция мгновенна и не оставляет
        следов. Возвращает (число объектов, освобождено байт).
        """
        days = days if days is not None else self.settings.get('quarantine_days', 30)
        return self.vault.purge(days)

    def preflight_restore_point(self, mods):
        """Создать точку восстановления перед рискованной очисткой.

        Выполняется только при явном --restore-point (zero-trace: точка
        оставляет запись с именем DeepClean в системе) и только когда
        в наборе есть модули уровня 2+ или высокого риска.
        """
        from core import winapi
        # zero-trace: точка восстановления создаёт запись с именем DeepClean
        # в системе — только по явному запросу пользователя (--restore-point).
        if not getattr(self, 'want_restore_point', False):
            return None
        need = any(m['level'] >= 2 or m['risk'] == 'high' for m in mods)
        if not need or not winapi.NT or not self.admin or self.dry_run:
            return None
        from core import vss
        return vss.create_restore_point('DeepClean: перед очисткой')

    def disk_delta(self):
        """Разница свободного места по дискам: до прогона и сейчас.

        Возвращает {буква: {'before': байты, 'after': байты}} — основа
        честного отчёта «сколько реально освобождено».
        """
        out = {}
        for k, v in fs.disk_map().items():
            out[k] = {'before': self.disks_before.get(k, 0), 'after': v.free}
        return out
