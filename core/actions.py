import os
import subprocess
import time

from core import fs, locks, scanutil, selfguard, svcapi, winapi, winregapi
from core.consts import DEFENDER_PROCESSES
from core.model import ProtectedError

NT = winapi.NT


class Engine:
    """Исполнитель действий над найденными объектами.

    Диспетчеризирует команду Finding по методу do_<action>, применяет защиты
    (исключения пользователя, защищённые объекты) и возвращает словарь результата.
    """

    def __init__(self, app):
        """Сохранить ссылку на объект приложения App.

        Через app доступны dry_run, admin, защищённые списки и хранилище карантин.
        """
        self.app = app

    def execute(self, f):
        """Выполнить действие для находки f и вернуть словарь результата.

        Ищет метод 'do_<action>'; при неизвестном действии бросает UnknownAction,
        при защищённой находке — ProtectedError. Перед выполнением щит
        самозащиты (core.selfguard.guard_finding) отклоняет действия, которые
        затрагивают саму программу (инцидент v3.6: M82 удалил исходники).
        Для delete/quarantine проверяет исключения пользователя и возвращает
        статус 'skipped'.
        """
        method = getattr(self, 'do_' + f.action, None)
        if method is None:
            raise UnknownAction(f'action {f.action}')
        if f.extra.get('protected'):
            raise ProtectedError(f.target)
        reason = selfguard.guard_finding(f)
        if reason:
            return {'status': 'self-protected', 'freed': 0, 'info': reason}
        if f.action in ('delete', 'quarantine') and self.app.is_excluded(f.target):
            return {'status': 'skipped', 'freed': 0, 'info': 'исключено пользователем'}
        return method(f)

    def do_report(self, f):
        """Информационное действие без изменений системы.

        Возвращает статус 'done', освобено 0, в info передаётся detail находки.
        """
        return {'status': 'done', 'freed': 0, 'info': f.detail}

    def do_delete(self, f):
        """Удалить находку по её типу: файл/каталог, ключ или значение реестра.

        Маршрутизирует в _del_reg_value, _del_reg_key или _del_fs и возвращает
        словарь со статусом ('done'/'dry'/'pending'/'failed') и объёмом freed.
        """
        if f.kind == 'reg_value':
            return self._del_reg_value(f)
        if f.kind == 'reg_key':
            return self._del_reg_key(f)
        return self._del_fs(f)

    def _del_fs(self, f):
        """Удалить файл, ссылку или каталог в файловой системе.

        Браузерные данные пропускаются; при неудаче применяет разбор блокировок
        (locks.free_path), удаление по частям и отложенное удаление через PFRO.
        """
        target = f.target
        if scanutil.is_browser_userdata(target):
            return {'status': 'skipped', 'freed': 0, 'info': 'данные браузера защищены'}
        if not fs.exists(target) and not os.path.islink(str(target)):
            return {'status': 'done', 'freed': 0}
        force = bool(getattr(self.app, 'force_procs', False))
        if fs.is_file(target) or os.path.islink(str(target)):
            size = f.size or fs.fsize(target)
            if self.app.dry_run:
                return {'status': 'dry', 'freed': 0, 'size': size}
            if fs.delete_file(target):
                return {'status': 'done', 'freed': size}
            killed = 0
            if force and NT:
                freed_locks = locks.free_path(self.app, target)
                killed = len(freed_locks)
                if fs.delete_file(target):
                    return {'status': 'done', 'freed': size, 'killed': killed}
            if NT and self.app.admin:
                if winregapi.pfro_add(target):
                    return {'status': 'pending', 'freed': size}
            return {'status': 'failed', 'freed': 0}
        size = f.size
        if not size:
            size = fs.dir_size(target, deadline=time.monotonic() + 120)[0]
        if self.app.dry_run:
            return {'status': 'dry', 'freed': 0, 'size': size}
        if fs.delete_tree(target):
            return {'status': 'done', 'freed': size}
        freed, pending = self._delete_unlocked_and_pfro(target)
        if not os.path.exists(fs.long_path(target)):
            return {'status': 'done', 'freed': freed}
        killed = 0
        if force and NT:
            freed_locks = locks.free_path(self.app, target)
            killed = len(freed_locks)
            if freed_locks and fs.delete_tree(target):
                return {'status': 'done', 'freed': size, 'killed': killed}
            freed2, pending2 = self._delete_unlocked_and_pfro(target)
            freed += freed2
            pending += pending2
            if not os.path.exists(fs.long_path(target)):
                return {'status': 'done' if not pending else 'pending', 'freed': freed, 'killed': killed}
        if pending:
            return {'status': 'pending', 'freed': freed}
        # v3.7: дерево ОЧИЩЕНО, но сам каталог не удаляется (системный ACL
        # или занятая родительская папка). Это успех содержательной
        # очистки, а не ошибка (инцидент M57 70/71 в 3.6): пустой
        # системный скелет не занимает места и будет использован системой.
        if freed and self._tree_has_no_files(target):
            return {'status': 'done', 'freed': freed,
                    'note': 'каталог системный — содержимое удалено, сам каталог оставлен пустым'}
        if freed:
            return {'status': 'done', 'freed': freed}
        return {'status': 'failed', 'freed': 0}

    def _tree_has_no_files(self, target, deadline_s=10.0):
        """True, если в дереве не осталось ни одного файла.

        Быстрая проверка с ранним выходом при первом найденном файле и
        дедлайном; ошибки доступа трактуются как «файлы есть» (безопасный
        консерватизм — статус done присваивается только наверняка).
        """
        try:
            deadline = time.monotonic() + deadline_s
            for kind, _p, _sz in fs.iter_tree(target, deadline=deadline):
                if kind == 'file':
                    return False
                if time.monotonic() > deadline:
                    return False
            return True
        except Exception:
            return False

    def _delete_unlocked_and_pfro(self, target):
        """Удалить незанятые файлы дерева каталога и записать остатки в PendingFileRenameOperations.

        Обходит дерево снизу вверх, удаляет доступные файлы, занятые добавляет
        в PFRO (только NT и admin), затем сносит пустые каталоги. Возвращает
        кортеж (freed, pending); ошибки удаления каталогов игнорируются.
        """
        freed = 0
        pending = 0
        for kind, p, sz in fs.iter_tree(target):
            if kind != 'file':
                continue
            if fs.delete_file(p):
                freed += sz
            elif NT and self.app.admin and winregapi.pfro_add(p):
                pending += 1
        for dirpath, dirnames, filenames in os.walk(fs.long_path(target), topdown=False, followlinks=False):
            for d in dirnames:
                try:
                    os.rmdir(os.path.join(dirpath, d))
                except OSError:
                    pass
        try:
            os.rmdir(fs.long_path(target))
        except OSError:
            pass
        return freed, pending

    def _del_reg_value(self, f):
        """Удалить значение реестра из находки (параметр reg в extra).

        Если значения нет — сразу 'done'; при dry_run — 'dry'. Удаление выполняет
        winregapi.delete_value с учётом wow64-редirection. Возвращает словарь результата.
        """
        obj = f.extra.get('reg') or {}
        key = obj.get('key') or f.target
        name = obj.get('name', '')
        wow64 = obj.get('wow64', 0)
        if winregapi.query_value(key, name, wow64) is None:
            return {'status': 'done', 'freed': 0}
        if self.app.dry_run:
            return {'status': 'dry', 'freed': 0}
        winregapi.delete_value(key, name, wow64)
        return {'status': 'done', 'freed': 0}

    def _del_reg_key(self, f):
        """Удалить ключ реестра (вместе с подразделами) из находки.

        Отсутствующий ключ считается успехом ('done'); dry_run возвращает 'dry'.
        Реальное удаление — winregapi.delete_tree с учётом wow64.
        """
        obj = f.extra.get('reg') or {}
        key = obj.get('key') or f.target
        wow64 = obj.get('wow64', 0)
        if not winregapi.key_exists(key, wow64):
            return {'status': 'done', 'freed': 0}
        if self.app.dry_run:
            return {'status': 'dry', 'freed': 0}
        winregapi.delete_tree(key, wow64)
        return {'status': 'done', 'freed': 0}

    def do_quarantine(self, f):
        """Поместить файл в хранилище карантина (app.vault) с удалением оригинала.

        Работает только с файлами; каталоги пропускаются. Возвращает статус
        'done' с признаком quarantined либо 'failed'/'dry'/'skipped'.
        """
        target = f.target
        if not fs.is_file(target):
            return {'status': 'skipped', 'freed': 0}
        size = fs.fsize(target)
        if self.app.dry_run:
            return {'status': 'dry', 'freed': 0, 'size': size}
        rec = self.app.vault.quarantine(target)
        if not rec:
            return {'status': 'failed', 'freed': 0}
        return {'status': 'done', 'freed': size, 'quarantined': 1}

    def do_pending(self, f):
        """Отложить удаление объекта через PFRO либо удалить напрямую.

        При наличии прав (NT, admin) регистрирует цель в PendingFileRenameOperations
        и возвращает 'pending'; иначе пытается немедленным удалением — 'done'/'failed'.
        """
        if self.app.dry_run:
            return {'status': 'dry', 'freed': 0}
        ok = winregapi.pfro_add(f.target) if NT and self.app.admin else False
        if not ok:
            if fs.delete_file(f.target) or fs.delete_tree(f.target):
                return {'status': 'done', 'freed': f.size}
            return {'status': 'failed', 'freed': 0}
        return {'status': 'pending', 'freed': f.size}

    def do_exec(self, f):
        """Выполнить внешнюю команду из extra['cmd'] с таймаутом (по умолчанию 1800 с).

        В Windows процесс запускается без окна (CREATE_NO_WINDOW). Ошибки запуска и
        таймаут изолируются: статус 'done' при коде возврата 0, иначе 'failed'.
        """
        cmd = f.extra.get('cmd', [])
        timeout = f.extra.get('timeout', 1800)
        if self.app.dry_run:
            return {'status': 'dry', 'freed': f.size}
        if not cmd:
            return {'status': 'skipped', 'freed': 0}
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=timeout,
                               creationflags=0x08000000 if NT else 0)
            ok = r.returncode == 0
        except (subprocess.TimeoutExpired, OSError):
            ok = False
        return {'status': 'done' if ok else 'failed', 'freed': f.size}

    def do_service_stop(self, f):
        """Остановить службу по имени f.target через svcapi.stop_service.

        Защищённые службы вызывают ProtectedError; на не-Windows и в dry_run
        возвращает 'skipped'/'dry' соответственно. Статус зависит от результата SCM.
        """
        name = f.target
        if name in self.app.protected_services:
            raise ProtectedError(name)
        if not NT:
            return {'status': 'skipped', 'freed': 0}
        if self.app.dry_run:
            return {'status': 'dry', 'freed': 0}
        ok = svcapi.stop_service(name)
        return {'status': 'done' if ok else 'failed', 'freed': 0}

    def do_service_disable(self, f):
        """Отключить автозапуск службы (start type = SERVICE_DISABLED).

        Защищённые службы отклоняются с ProtectedError; вне Windows и в dry_run —
        'skipped'/'dry'. Возвращает 'done' либо 'failed' по результату операции SCM.
        """
        name = f.target
        if name in self.app.protected_services:
            raise ProtectedError(name)
        if not NT:
            return {'status': 'skipped', 'freed': 0}
        if self.app.dry_run:
            return {'status': 'dry', 'freed': 0}
        ok = svcapi.set_start_type(name, svcapi.SERVICE_DISABLED)
        return {'status': 'done' if ok else 'failed', 'freed': 0}

    def do_service_delete(self, f):
        """Удалить службу из SCM через svcapi.delete_service.

        Защищённые службы отклоняются (ProtectedError); вне Windows и в dry_run —
        'skipped'/'dry'. Возвращает 'done' при успехе удаления, иначе 'failed'.
        """
        name = f.target
        if name in self.app.protected_services:
            raise ProtectedError(name)
        if not NT:
            return {'status': 'skipped', 'freed': 0}
        if self.app.dry_run:
            return {'status': 'dry', 'freed': 0}
        ok = svcapi.delete_service(name)
        return {'status': 'done' if ok else 'failed', 'freed': 0}

    def do_task(self, f):
        """Удалить задачу Планировщика Windows по имени f.target.

        Модуль tasksched импортируется лениво; любые исключения при удалении
        изолируются и превращаются в 'failed'. Вне Windows — 'skipped', dry_run — 'dry'.
        """
        if not NT:
            return {'status': 'skipped', 'freed': 0}
        if self.app.dry_run:
            return {'status': 'dry', 'freed': 0}
        from core import tasksched
        try:
            ok = tasksched.delete_task(f.target)
        except Exception:
            ok = False
        return {'status': 'done' if ok else 'failed', 'freed': 0}

    def do_process(self, f):
        """Приостановить (NtSuspendProcess) или завершить процесс по PID.

        Защита: критические PID (0, 4, -1, текущий и родительский), защищённые и
        Defender-процессы вызывают ProtectedError; некорректный PID — тоже.
        Работает через ctypes (kernel32/ntdll) только на NT; ошибки изолируются.
        """
        pid = f.extra.get('pid', 0)
        mode = f.extra.get('mode', 'suspend')
        pname = (f.name or '').lower()
        if pname and (pname in self.app.protected_processes or pname in DEFENDER_PROCESSES):
            raise ProtectedError(f.target)
        try:
            pid_int = int(pid)
        except (TypeError, ValueError):
            raise ProtectedError(f.target)
        if pid_int in (0, 4, -1) or pid_int == os.getpid() or pid_int == os.getppid():
            raise ProtectedError(f.target)
        if not NT:
            return {'status': 'skipped', 'freed': 0}
        if self.app.dry_run:
            return {'status': 'dry', 'freed': 0}
        try:
            k = winapi.kernel32
            h = k.OpenProcess(0x0802 if mode == 'suspend' else 0x0001, False, int(pid))
            if not h:
                return {'status': 'failed', 'freed': 0}
            try:
                if mode == 'suspend':
                    winapi.ntdll.NtSuspendProcess(h)
                else:
                    k.TerminateProcess(h, 1)
            finally:
                k.CloseHandle(h)
        except Exception:
            return {'status': 'failed', 'freed': 0}
        return {'status': 'done', 'freed': 0}

    def do_compress(self, f):
        """Сжать каталог компакт-системой (compact /c /s /exe:lzx) для экономии места.

        Освобождённый объём вычисляется как разность dir_size до и после; таймаут
        4 часа; ошибки запуска изолируются. Возвращает 'done' с freed=saved либо 'failed'.
        """
        if not NT:
            return {'status': 'skipped', 'freed': 0}
        target = f.target
        before = f.size or fs.dir_size(target)[0]
        if self.app.dry_run:
            return {'status': 'dry', 'freed': 0, 'size': before}
        try:
            r = subprocess.run(['compact', '/c', '/s:' + target, '/i', '/q', '/exe:lzx'],
                               capture_output=True, timeout=14400,
                               creationflags=0x08000000 if NT else 0)
            ok = r.returncode == 0
        except (subprocess.TimeoutExpired, OSError):
            ok = False
        after = fs.dir_size(target)[0] if ok else before
        saved = max(0, before - after)
        return {'status': 'done' if ok else 'failed', 'freed': saved}

    def do_flush(self, f):
        """Служебные очисточные команды: делегирует исполнение do_exec.

        Используется для flush-действий (сброс кэшей и т.п.), результат — как у do_exec.
        """
        return self.do_exec(f)

    def do_uninstall(self, f):
        """Деинсталлировать приложение командой из extra['cmd'] (таймаут 1 час).

        dry_run и пустая команда возвращают 'dry'. Код возврата 0 — 'done',
        ошибки запуска и таймаут изолируются и дают 'failed'.
        """
        cmd = f.extra.get('cmd', [])
        if self.app.dry_run or not cmd:
            return {'status': 'dry', 'freed': f.size}
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=3600,
                               creationflags=0x08000000 if NT else 0)
            ok = r.returncode == 0
        except (subprocess.TimeoutExpired, OSError):
            ok = False
        return {'status': 'done' if ok else 'failed', 'freed': f.size}

    def do_hardlink(self, f):
        """Заменить дубликат жёсткой ссылкой на эталонный файл (extra['keep']).

        Сначала удаляет дубликат (при занятости — PFRO/'pending'), затем создаёт
        hardlink; если ссылка не удалась, дубликат всё равно считается освобождённым.
        """
        src = f.extra.get('keep', '')
        dst = f.target
        if not src or not fs.is_file(dst):
            return {'status': 'skipped', 'freed': 0}
        size = fs.fsize(dst)
        if self.app.dry_run:
            return {'status': 'dry', 'freed': 0, 'size': size}
        if not fs.delete_file(dst):
            return {'status': 'pending' if (NT and self.app.admin and winregapi.pfro_add(dst))
                    else 'failed', 'freed': 0}
        if fs.hardlink(src, dst):
            return {'status': 'done', 'freed': size}
        return {'status': 'done', 'freed': size, 'note': 'дубликат удалён (хардлинк недоступен)'}

    def do_shadow(self, f):
        """Удалить старые теневые копии VSS и создать точку восстановления.

        Режим (extra['mode'], по умолчанию 'oldest') и диск берутся из extra.
        Работает только на NT; после удаления создаётся restore point DeepClean.
        """
        if not NT:
            return {'status': 'skipped', 'freed': 0}
        from core import vss
        if self.app.dry_run:
            return {'status': 'dry', 'freed': f.size}
        mode = f.extra.get('mode', 'oldest')
        ok = vss.delete_old_shadows(f.extra.get('drive', 'C:\\'), mode)
        vss.create_restore_point('DeepClean после удаления теневых копий')
        return {'status': 'done' if ok else 'failed', 'freed': f.size}

    def do_reg_import(self, f):
        """Импорт .reg-файла: исполняет команду через do_exec.

        Формирует результат аналогично внешним командам (статусы 'done'/'failed').
        """
        return self.do_exec(f)


class UnknownAction(Exception):
    """Исключение: запрошенное действие не имеет обработчика в Engine.

    Возникает в Engine.execute, если метод do_<action> не найден.
    """
    pass
