# -*- coding: utf-8 -*-
"""
core/sysguard.py — системный страж DeepClean 3.7.7.

Постоянная фоновая защита всей системы, УСТОЙЧИВАЯ К ОШИБКАМ:
  * ни один сбой проверки не роняет стража (каждый шаг изолирован);
  * упавшая проверка не блокирует остальные — идёт с нарастающей
    отсрочкой (backoff 2^n, максимум 20 тиков), потом пробует снова;
  * даже теоретически «невозможный» сбой внешнего цикла перехватывается;
  * страж работает как фоновый процесс (низкий приоритет), пишет
    heartbeat: по нему определяется живость; зависший воркер
    останавливается принудительно, устаревшие файлы чистятся.

СОСТАВ ЗАЩИТЫ (default_checks)
==============================
  hosts            — каждый тик: мониторинг/восстановление hosts
                     (core/hostsmonitor.py, режим threat);
  csrss            — каждые 6 тиков: фальшивые csrss/политики/винлокеры
                     (core/csrssshield.py, автооткат политик);
  quarantine-hygiene — каждые 72 тика: чистка карантина hosts (14 дней);
  temp-hygiene     — каждые 36 тиков: чистка своих временных каталогов;
  integrity-probe  — каждые 60 тиков: живость собственных модулей.

УПРАВЛЕНИЕ (фоновый процесс)
============================
  start_background() -> {'started': True, 'pid': ...}
  status()           -> {'running': ..., 'pid': ..., 'tick': ...,
                          'last_report': ..., 'stale': ...}
  stop_background()  -> сначала мягко (файл-флаг), затем taskkill
  worker_main()      — точка входа фонового воркера
                       (DeepClean.py --guard-worker — скрытый аргумент)

Полный отчёт одним вызовом: full_report() (только чтение, без правок).
"""
from __future__ import annotations

import collections
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

IS_WINDOWS = os.name == "nt"

DEFAULT_INTERVAL = 5.0
GUARD_MARKER_ARG = "--guard-worker"

PID_DIR = os.path.join(tempfile.gettempdir(), "DeepCleanGuard")
PID_FILE = os.path.join(PID_DIR, "guard.pid")
HEARTBEAT_FILE = os.path.join(PID_DIR, "heartbeat.json")
STOP_FILE = os.path.join(PID_DIR, "stop.flag")

__all__ = [
    "GuardCheck", "HostsCheck", "CsrssCheck", "QuarantineHygiene",
    "TempHygiene", "IntegrityProbe", "default_checks", "SystemGuard",
    "full_report", "start_background", "stop_background", "status",
    "worker_main", "DEFAULT_INTERVAL", "GUARD_MARKER_ARG",
]


# ================================================================= чеки

class GuardCheck:
    """Базовая проверка стража. Наследники определяют run(ctx) и могут
    поднять every_n_ticks — как часто проверка выполняется (в тиках)."""
    name = "base"
    every_n_ticks = 1

    def run(self, ctx) -> dict:
        raise NotImplementedError


class HostsCheck(GuardCheck):
    """Мониторинг и восстановление файла hosts (каждый тик)."""
    name = "hosts"

    def __init__(self, hosts_path=None, mode="threat"):
        self.hosts_path = hosts_path
        self.mode = mode
        self._mon = None

    def run(self, ctx):
        if self._mon is None:
            from core.hostsmonitor import HostsMonitor
            self._mon = HostsMonitor(hosts_path=self.hosts_path,
                                      mode=self.mode)
        return self._mon.run_once()


class CsrssCheck(GuardCheck):
    """Защита csrss/политик/анти-винлокер (каждые 6 тиков)."""
    name = "csrss"
    every_n_ticks = 6

    def __init__(self, terminate_fakes=False, auto_revert=True):
        self.terminate_fakes = terminate_fakes
        self.auto_revert = auto_revert
        self._shield = None

    def run(self, ctx):
        from core.csrssshield import CsrssShield
        if self._shield is None:
            self._shield = CsrssShield()
        return self._shield.scan_once(terminate_fakes=self.terminate_fakes,
                                      auto_revert=self.auto_revert)


class QuarantineHygiene(GuardCheck):
    """Чистка карантина hosts: файлы старше 14 дней удаляются,
    контрольные снимки не трогаются."""
    name = "quarantine-hygiene"
    every_n_ticks = 72
    RETENTION_DAYS = 14

    def run(self, ctx):
        from core.hostsmonitor import default_quarantine_dir
        qd = default_quarantine_dir()
        removed = 0
        try:
            cutoff = time.time() - self.RETENTION_DAYS * 86400
            for name in os.listdir(qd):
                p = os.path.join(qd, name)
                try:
                    if os.path.isfile(p) and os.path.getmtime(p) < cutoff:
                        os.remove(p)
                        removed += 1
                except Exception:
                    continue
        except FileNotFoundError:
            pass
        return {"removed": removed}


class TempHygiene(GuardCheck):
    """Деликатная чистка: ТОЛЬКО временные каталоги DeepClean (dc_*),
    старше 7 дней. Чужие файлы не затрагиваются."""
    name = "temp-hygiene"
    every_n_ticks = 36
    MAX_AGE_DAYS = 7

    def run(self, ctx):
        import glob
        base = tempfile.gettempdir()
        cutoff = time.time() - self.MAX_AGE_DAYS * 86400
        removed = 0
        for p in glob.glob(os.path.join(base, "dc_*")):
            try:
                if os.path.getmtime(p) < cutoff:
                    if os.path.isdir(p):
                        shutil.rmtree(p, ignore_errors=True)
                    else:
                        os.remove(p)
                    removed += 1
            except Exception:
                continue
        return {"removed": removed}


class IntegrityProbe(GuardCheck):
    """Живость собственных модулей защиты (по кругу, каждый 60-й тик)."""
    name = "integrity-probe"
    every_n_ticks = 60
    MODULES = ("core.comguard", "core.hostsmonitor",
               "core.csrssshield", "core.sysguard")

    def run(self, ctx):
        import importlib
        mod = self.MODULES[ctx.tick_no % len(self.MODULES)]
        importlib.import_module(mod)
        return {"ok": mod}


def default_checks() -> list:
    """Стандартный набор защиты системного стража."""
    return [HostsCheck(), CsrssCheck(), QuarantineHygiene(),
            TempHygiene(), IntegrityProbe()]


# ================================================================= страж

class SystemGuard:
    """Супервизор проверок: живёт и защищает даже при постоянных сбоях."""

    def __init__(self, checks=None, interval=5.0, on_event=None):
        self.checks = list(checks) if checks is not None else default_checks()
        self.interval = max(0.2, float(interval))
        self.on_event = on_event
        self.tick_no = 0
        self.events = collections.deque(maxlen=500)
        self.state = {}
        for c in self.checks:
            self.state[c.name] = {"ok": None, "fail": 0, "skip_until_tick": 0,
                                 "last_error": None, "last_ok": None}
        self._stop = threading.Event()

    def _emit(self, kind, detail=None):
        self.events.append((time.time(), kind, detail))
        if self.on_event:
            try:
                self.on_event(kind, detail)
            except Exception:
                pass

    def run_tick(self) -> dict:
        """Один тик. НИКОГДА не бросает: сбой проверки фиксируется
        в отчёте, остальные проверки продолжают выполняться."""
        self.tick_no += 1
        report = {"tick": self.tick_no, "checks": {}, "errors": []}
        for c in self.checks:
            st = self.state.setdefault(
                c.name, {"ok": None, "fail": 0, "skip_until_tick": 0,
                         "last_error": None, "last_ok": None})
            try:
                every = max(1, int(getattr(c, "every_n_ticks", 1)))
                if (self.tick_no - 1) % every:
                    continue
            except Exception:
                pass
            if st["skip_until_tick"] > self.tick_no:
                report["checks"][c.name] = {"skipped": "backoff"}
                continue
            try:
                res = c.run(self)
                st["ok"] = True
                st["fail"] = 0
                st["last_error"] = None
                st["last_ok"] = time.time()
                report["checks"][c.name] = res
            except Exception as e:
                st["ok"] = False
                st["fail"] += 1
                st["last_error"] = repr(e)
                report["errors"].append([c.name, repr(e)])
                self._emit("check-error", {"check": c.name, "error": repr(e)})
                # нарастающая отсрочка: 2^n тиков, максимум 20
                st["skip_until_tick"] = self.tick_no + min(2 ** st["fail"], 20)
        return report

    def run_forever(self, stop_event=None) -> bool:
        """Вечный цикл. Выход — только по stop_event."""
        ev = stop_event or self._stop
        while not ev.is_set():
            try:
                self.run_tick()
            except Exception as e:  # теоретически недостижимо — защищено
                self._emit("guard-error", repr(e))
            ev.wait(self.interval)
        return True

    def stop(self):
        self._stop.set()


# ========================================================== полный отчёт

def full_report() -> dict:
    """Полная проверка системы одним вызовом (только чтение, без правок)."""
    from core import hostsmonitor, csrssshield
    rep = {"ts": time.time(), "hosts": {}, "csrss": {}, "errors": []}
    try:
        mon = hostsmonitor.HostsMonitor(mode="off")
        mon.ensure_baseline()
        text = mon.read_current_text() or ""
        an = hostsmonitor.analyze(text)
        rep["hosts"] = {"path": hostsmonitor.HOSTS_PATH,
                        "verdict": an["verdict"], "counts": an["counts"],
                        "threats": an["threats"]}
    except Exception as e:
        rep["errors"].append(["hosts", repr(e)])
    try:
        rep["csrss"] = csrssshield.CsrssShield().scan_once(auto_revert=False)
    except Exception as e:
        rep["errors"].append(["csrss", repr(e)])
    return rep


# ================================================ фоновый процесс (воркер)

def _ensure_pid_dir():
    os.makedirs(PID_DIR, exist_ok=True)


def _write_pid():
    _ensure_pid_dir()
    with open(PID_FILE, "w", encoding="utf-8") as f:
        f.write(str(os.getpid()))


def _read_pid():
    try:
        with open(PID_FILE, "r", encoding="utf-8") as f:
            return int(f.read().strip())
    except Exception:
        return None


def _write_heartbeat(report):
    data = {"pid": os.getpid(), "ts": time.time(),
            "tick": (report or {}).get("tick"), "report": report}
    tmp = HEARTBEAT_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, HEARTBEAT_FILE)


def _read_heartbeat():
    try:
        with open(HEARTBEAT_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _write_stop_flag():
    _ensure_pid_dir()
    with open(STOP_FILE, "w", encoding="utf-8") as f:
        f.write(str(time.time()))


def _stop_requested() -> bool:
    return os.path.exists(STOP_FILE)


def _clear_stop_flag():
    try:
        os.remove(STOP_FILE)
    except OSError:
        pass


def _cleanup_worker_files():
    for p in (PID_FILE, HEARTBEAT_FILE, STOP_FILE):
        try:
            os.remove(p)
        except OSError:
            pass


def _pid_alive(pid) -> bool:
    if not pid or int(pid) <= 0:
        return False
    try:
        pid = int(pid)
        if IS_WINDOWS:
            import ctypes
            from ctypes import wintypes
            k32 = ctypes.windll.kernel32
            SYNCHRONIZE = 0x00100000
            STILL_ACTIVE = 259
            h = k32.OpenProcess(SYNCHRONIZE, False, pid)
            if not h:
                return False
            try:
                code = wintypes.DWORD()
                if not k32.GetExitCodeProcess(h, ctypes.byref(code)):
                    return False
                return code.value == STILL_ACTIVE
            finally:
                k32.CloseHandle(h)
        os.kill(pid, 0)
        return True
    except Exception:
        return False


def status() -> dict:
    """Состояние фонового стража (живость — по pid + свежести heartbeat)."""
    pid = _read_pid()
    hb = _read_heartbeat() or {}
    alive = _pid_alive(pid)
    hb_ts = hb.get("ts") or 0.0
    fresh = (time.time() - hb_ts) < (DEFAULT_INTERVAL * 5 + 15)
    return {
        "running": bool(alive and fresh),
        "pid": pid,
        "tick": hb.get("tick"),
        "heartbeat_age": round(time.time() - hb_ts, 1) if hb_ts else None,
        "last_report": hb.get("report"),
        "stale": bool(alive and not fresh),   # жив, но молчит — завис
    }


def _project_root() -> str:
    """Корень проекта (папка, содержащая core/)."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _guard_worker_cmd() -> list:
    """Команда запуска фонового воркера.

    Работает везде: python-скрипт (guard_cli.py/DeepClean.py, если CLI
    проинтегрирован) и скомпилированный единый EXE (sys.frozen — Nuitka
    подставляет --guard-worker самому исполняемому файлу).
    """
    if getattr(sys, "frozen", False):
        # единый EXE запускает сам себя со скрытым аргументом
        return [sys.executable, GUARD_MARKER_ARG]
    root = _project_root()
    cli = os.path.join(root, "guard_cli.py")
    if os.path.exists(cli):  # автономный CLI защиты — в комплекте 3.7.7
        return [sys.executable, os.path.abspath(cli), "--guard-worker"]
    deepclean = os.path.join(root, "DeepClean.py")
    if os.path.exists(deepclean):
        try:
            with open(deepclean, "r", encoding="utf-8", errors="replace") as f:
                if "guard-worker" in f.read():  # CLI уже проинтегрирован
                    return [sys.executable, os.path.abspath(deepclean),
                            GUARD_MARKER_ARG]
        except OSError:
            pass
    return [sys.executable, "-m", "core.sysguard", "--worker"]


def start_background(extra_args=None) -> dict:
    """Запуск фонового стража (отдельный процесс, низкий приоритет)."""
    _ensure_pid_dir()
    cur = status()
    if cur.get("running"):
        return {"started": False, "already_running": True,
                "pid": cur.get("pid"), "status": cur}
    if cur.get("stale"):  # зависший воркер — чистим, стартуем новый
        stop_background(timeout=3.0)
    _clear_stop_flag()
    args = list(extra_args) if extra_args else _guard_worker_cmd()
    kw = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL,
          "stdin": subprocess.DEVNULL, "cwd": _project_root()}
    if IS_WINDOWS:
        # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        try:
            subprocess.Popen(args, creationflags=0x00000008 | 0x00000200, **kw)
        except OSError:
            subprocess.Popen(args, creationflags=0x00000200, **kw)
    else:
        subprocess.Popen(args, start_new_session=True, **kw)
    deadline = time.time() + 10
    while time.time() < deadline:
        s = status()
        if s.get("running"):
            return {"started": True, "pid": s.get("pid")}
        time.sleep(0.3)
    return {"started": "unknown", "pid": _read_pid()}


def stop_background(timeout=12.0) -> dict:
    """Остановка стража: сначала мягко (флаг), затем принудительно."""
    pid = _read_pid()
    if not pid or not _pid_alive(pid):
        _cleanup_worker_files()
        return {"stopped": True, "was_running": False}
    _write_stop_flag()
    t0 = time.time()
    while time.time() - t0 < timeout:
        if not _pid_alive(pid):
            _cleanup_worker_files()
            return {"stopped": True, "was_running": True, "graceful": True}
        time.sleep(0.5)
    try:
        subprocess.run(["taskkill", "/F", "/PID", str(pid)],
                       capture_output=True, timeout=15,
                       creationflags=(0x08000000 if IS_WINDOWS else 0))
    except Exception as e:
        ok = not _pid_alive(pid)
        return {"stopped": ok, "was_running": True,
                "graceful": False, "error": repr(e)}
    _cleanup_worker_files()
    return {"stopped": True, "was_running": True, "graceful": False}


def worker_main() -> int:
    """Точка входа фонового стража (DeepClean.py --guard-worker)."""
    _ensure_pid_dir()
    _clear_stop_flag()
    _write_pid()
    if IS_WINDOWS:
        try:  # низкий приоритет: не мешаем системе
            import ctypes
            k32 = ctypes.windll.kernel32
            k32.SetPriorityClass(k32.GetCurrentProcess(), 0x4000)
        except Exception:
            pass
    guard = SystemGuard(checks=default_checks(), interval=DEFAULT_INTERVAL)
    guard._emit("worker-start", {"pid": os.getpid()})
    try:
        while not _stop_requested():
            try:
                report = guard.run_tick()
            except Exception as e:
                report = {"tick": guard.tick_no, "fatal": repr(e)}
                guard._emit("guard-error", repr(e))
            try:
                _write_heartbeat(report)
            except Exception:
                pass
            time.sleep(DEFAULT_INTERVAL)
    except KeyboardInterrupt:
        pass
    finally:
        _cleanup_worker_files()
    return 0


if __name__ == "__main__":  # python -m core.sysguard ... (только для отладки)
    if "--worker" in sys.argv:
        raise SystemExit(worker_main())
    if "--stop" in sys.argv:
        print(json.dumps(stop_background(), ensure_ascii=False))
    elif "--status" in sys.argv:
        print(json.dumps(status(), ensure_ascii=False))
    else:
        g = SystemGuard(checks=default_checks(), interval=DEFAULT_INTERVAL)
        print(json.dumps(g.run_tick(), ensure_ascii=False, indent=1))
