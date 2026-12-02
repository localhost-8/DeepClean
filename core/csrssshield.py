# -*- coding: utf-8 -*-
"""
core/csrssshield.py — защита csrss и анти-винлокер (DeepClean 3.7.7).

ЧТО ДЕЛАЕТ
==========
1) Процессы: находит «фальшивые» системные процессы — csrss.exe, smss.exe,
   winlogon.exe, lsass.exe, services.exe, explorer.exe — запущенные НЕ из
   системного каталога (винлокеры/маскирадеры живут в Temp/Desktop/AppData).
   Легитимные пути: System32/SysWOW64 (explorer — только корень Windows).

2) Политики: находит и откатывает типовые угоняения винлокеров:
   DisableTaskMgr, DisableLockWorkstation, DisableChangePassword,
   NoClose/NoDesktop/NoFind/NoRun/NoLogoff и др. (Policies),
   Shell/Userinit в Winlogon. Перед откатом старые значения
   сохраняются в JSON-бэкап.

3) Окна: детектор полноэкранных topmost-окон (классика винлокера).

4) Экстренный набор: write_rescue_kit() создаёт .reg + .cmd + чистый
   hosts для восстановления из Safe Mode (когда Windows не грузится).

КАК ЗАЩИЩАЕТ CSRSS ОТ ВИНЛОКЕРОВ
================================
* фальшивый csrss.exe (не из System32) — обнаружение, карантин файла,
  опционально (terminate_fakes=True) — завершение процесса;
* настоящий csrss завершать НЕЛЬЗЯ (это BSOD) — щит этого никогда
  не делает, он защищает наоборот: возвращает угнаные политики,
  чтобы у винлокера не осталось рычагов блокировки системы
  (TaskMgr/LockWorkstation/Shell), и чистит его следы в реестре.

УСТОЙЧИВОСТЬ
============
Никакой сбой отдельной проверки не роняет щит: каждая проверка
изолирована, ошибки собираются в отчёт. Перечисление процессов —
чистый ctypes (БЕЗ COM/WMI — исключает новый access violation).

Герметичность тестов: analyze_processes/PolicyEngine работают на
внедрённых данных (фейковый реестр, список процессов), не трогая
реальную систему.
"""
from __future__ import annotations

import ctypes
import json
import os
import shutil
import tempfile
import threading
import time
from dataclasses import dataclass

IS_WINDOWS = os.name == "nt"

# процессы, которые обязаны жить только в системных каталогах
CRITICAL_PROCESSES = frozenset((
    "csrss.exe", "smss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "svchost.exe", "explorer.exe",
))


def _system_root() -> str:
    return (os.environ.get("SystemRoot")
            or os.environ.get("windir") or r"C:\Windows")


def _norm(path: str) -> str:
    """Нормализация пути для сравнения: без \\\\?\\, слэши -> \\\\, нижний регистр."""
    p = (path or "").strip()
    if p.startswith("\\\\?\\"):
        p = p[4:]
    return p.replace("/", "\\")


@dataclass
class PolicyRule:
    root: str          # HKCU | HKLM
    subkey: str
    name: str
    kind: str          # dword0 | shell | userinit


# угоняемые значения: имя -> безопасное значение
POLICY_RULES = (
    PolicyRule("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
               "DisableTaskMgr", "dword0"),
    PolicyRule("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
               "DisableChangePassword", "dword0"),
    PolicyRule("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
               "DisableLockWorkstation", "dword0"),
    PolicyRule("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
               "NoClose", "dword0"),
    PolicyRule("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
               "NoDesktop", "dword0"),
    PolicyRule("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
               "NoFind", "dword0"),
    PolicyRule("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
               "NoRun", "dword0"),
    PolicyRule("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
               "NoSetTaskbar", "dword0"),
    PolicyRule("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
               "NoTrayContextMenu", "dword0"),
    PolicyRule("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
               "NoViewContextMenu", "dword0"),
    PolicyRule("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
               "StartMenuLogOff", "dword0"),
    PolicyRule("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
               "NoLogoff", "dword0"),
    PolicyRule("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
               "Shell", "shell"),
    PolicyRule("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
               "Userinit", "userinit"),
)

__all__ = [
    "CRITICAL_PROCESSES", "POLICY_RULES", "PolicyRule", "PolicyFinding",
    "PolicyEngine", "analyze_processes", "enumerate_processes",
    "scan_winlocker_windows", "write_rescue_kit", "CsrssShield",
]


# ============================================================ процессы

def enumerate_processes() -> list:
    """Список процессов [{'pid','name','path'}] через Toolhelp32 (без COM).

    Возвращает [] на не-Windows и при любой ошибке съёма.
    """
    if not IS_WINDOWS:
        return []
    try:
        from ctypes import wintypes

        class PE32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", wintypes.LONG),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]

        k32 = ctypes.windll.kernel32
        TH32CS_SNAPPROCESS = 0x2
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        INVALID = 0xFFFFFFFFFFFFFFFF

        k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if not snap or snap == INVALID:
            return []

        out = []
        try:
            def _path(pid):
                h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
                if not h:
                    return ""
                try:
                    buf = ctypes.create_unicode_buffer(1024)
                    size = wintypes.DWORD(1024)
                    if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                        return buf.value
                    return ""
                finally:
                    k32.CloseHandle(h)

            entry = PE32W()
            entry.dwSize = ctypes.sizeof(PE32W)
            ok = k32.Process32FirstW(ctypes.c_void_p(snap), ctypes.byref(entry))
            while ok:
                try:
                    pid = int(entry.th32ProcessID)
                    if pid:
                        out.append({"pid": pid,
                                    "name": (entry.szExeFile or ""),
                                    "path": _path(pid)})
                except Exception:
                    pass
                entry = PE32W()
                entry.dwSize = ctypes.sizeof(PE32W)
                ok = k32.Process32NextW(ctypes.c_void_p(snap), ctypes.byref(entry))
        finally:
            k32.CloseHandle(ctypes.c_void_p(snap))
        return out
    except Exception:
        return []


def analyze_processes(procs, system_root=None) -> dict:
    """Чистая логика: какие процессы — фальшивые системные.

    procs: [{'pid': int, 'name': str, 'path': str}, ...]
    Возвращает {'ok': [...], 'fake': [...], 'unknown': [...], 'errors': [...]}
      ok      — легитимные системные процессы;
      fake    — имя системное, а путь не системный (маскирадер);
      unknown — имя системное, но путь узнать не удалось (нужны права).
    """
    root = _norm(system_root or _system_root()).rstrip("\\").lower()
    out = {"ok": [], "fake": [], "unknown": [], "errors": []}

    def _legit_paths(name):
        # нормализуем те же правила для легитимных путей (безопасно на любой ОС)
        if name == "explorer.exe":
            # explorer легитимен только в корне Windows
            raw = (os.path.join(root, "explorer.exe"),)
        else:
            raw = (os.path.join(root, "system32", name),
                   os.path.join(root, "syswow64", name))
        return {_norm(x).lower().rstrip("\\") for x in raw}

    for p in procs or []:
        try:
            name = (p.get("name") or "").strip().lower()
            if name not in CRITICAL_PROCESSES:
                continue
            path = _norm(p.get("path") or "").lower().rstrip("\\")
            if not path:
                out["unknown"].append({"pid": p.get("pid"), "name": name,
                                       "why": "path-unknown"})
                continue
            legit = _legit_paths(name)
            if path in legit:
                out["ok"].append(p)
            else:
                out["fake"].append(p)
        except Exception as e:
            out["errors"].append({"pid": p.get("pid"), "error": repr(e)})
    return out


def _terminate_process(pid) -> bool:
    """Завершение процесса по pid (чистый ctypes). Только по явному флагу!"""
    if not IS_WINDOWS:
        return False
    try:
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(0x0001, False, int(pid))  # PROCESS_TERMINATE
        if not h:
            return False
        try:
            return bool(k32.TerminateProcess(h, 1))
        finally:
            k32.CloseHandle(h)
    except Exception:
        return False


# ============================================================== политики

@dataclass
class PolicyFinding:
    rule: PolicyRule
    value: object

    def as_dict(self) -> dict:
        return {"root": self.rule.root, "subkey": self.rule.subkey,
                "name": self.rule.name, "kind": self.rule.kind,
                "value": str(self.value)}


def _default_value(rule: PolicyRule):
    if rule.kind == "shell":
        return "explorer.exe"
    if rule.kind == "userinit":
        return os.path.join(_system_root(), "System32", "userinit.exe") + ","
    return 0  # dword0


def _is_violation(rule: PolicyRule, value) -> bool:
    try:
        if rule.kind == "dword0":
            return int(value) != 0
        if rule.kind == "shell":
            return str(value).strip().lower() not in ("explorer.exe",)
        if rule.kind == "userinit":
            return "userinit.exe" not in str(value).lower()
    except Exception:
        return True
    return False


def _winreg_reader(root, subkey, name):
    """Читатель реестра по умолчанию (Windows). Возвращает (exists, value, type)."""
    if not IS_WINDOWS:
        return False, None, None
    import winreg
    hives = {"HKLM": winreg.HKEY_LOCAL_MACHINE,
             "HKCU": winreg.HKEY_CURRENT_USER}
    try:
        with winreg.OpenKey(hives[root], subkey, 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            v, t = winreg.QueryValueEx(k, name)
            return True, v, t
    except FileNotFoundError:
        return False, None, None
    except OSError:
        return False, None, None


def _winreg_writer(root, subkey, name, value):
    """Писатель реестра по умолчанию (Windows)."""
    if not IS_WINDOWS:
        return False
    import winreg
    hives = {"HKLM": winreg.HKEY_LOCAL_MACHINE,
             "HKCU": winreg.HKEY_CURRENT_USER}
    with winreg.CreateKeyEx(hives[root], subkey, 0,
                            winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
        if isinstance(value, int):
            winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, int(value))
        else:
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, str(value))
    return True


def _jsonable(v):
    try:
        json.dumps(v)
        return v
    except Exception:
        return str(v)


class PolicyEngine:
    """Скан/откат угоняных политик. reader/writer внедряются — тесты
    работают на фейковом реестре, не трогая реальный."""

    def __init__(self, reader=None, writer=None, backup_dir=None):
        self.reader = reader or _winreg_reader
        self.writer = writer or _winreg_writer
        self.backup_dir = backup_dir or tempfile.mkdtemp(prefix="dc_policy_")
        self.errors = []

    def scan(self) -> list:
        findings = []
        self.errors = []
        for rule in POLICY_RULES:
            try:
                exists, value, _t = self.reader(rule.root, rule.subkey, rule.name)
                if not exists:
                    continue  # политика выключена — норма
                if _is_violation(rule, value):
                    findings.append(PolicyFinding(rule, value))
            except Exception as e:
                self.errors.append((rule.name, repr(e)))
        return findings

    def apply_defaults(self, findings, save_backup=True) -> list:
        """Откат угоняных значений к безопасным. Возвращает имена исправленных."""
        fixed = []
        backup = []
        for f in findings:
            try:
                default = _default_value(f.rule)
                self.writer(f.rule.root, f.rule.subkey, f.rule.name, default)
                fixed.append(f.rule.name)
                backup.append({"root": f.rule.root, "subkey": f.rule.subkey,
                               "name": f.rule.name, "old": _jsonable(f.value)})
            except Exception as e:
                self.errors.append(("revert", f.rule.name, repr(e)))
        if backup and save_backup:
            try:
                os.makedirs(self.backup_dir, exist_ok=True)
                path = os.path.join(
                    self.backup_dir, "policy_backup_%d.json" % int(time.time()))
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump({"ts": time.time(), "values": backup}, fh,
                              ensure_ascii=False, indent=1)
            except Exception as e:
                self.errors.append(("backup", repr(e)))
        return fixed

    def restore_backup(self, backup_path) -> int:
        """Вернуть сохранённые старые значения (полный откат наших правок)."""
        try:
            with open(backup_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            n = 0
            for item in data.get("values", []):
                try:
                    self.writer(item["root"], item["subkey"], item["name"],
                                item["old"])
                    n += 1
                except Exception as e:
                    self.errors.append(("restore", item.get("name"), repr(e)))
            return n
        except Exception as e:
            self.errors.append(("restore-backup", repr(e)))
            return 0


# ================================================================ окна

def scan_winlocker_windows() -> list:
    """Полноэкранные topmost-окна (без COM, чистый ctypes). [] на не-Windows."""
    if not IS_WINDOWS:
        return []
    try:
        from ctypes import wintypes
        user32 = ctypes.windll.user32
        sw = user32.GetSystemMetrics(0)
        sh = user32.GetSystemMetrics(1)
        res = []

        CB = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        def cb(h, _l):
            try:
                if not user32.IsWindowVisible(h):
                    return True
                rect = wintypes.RECT()
                if not user32.GetWindowRect(h, ctypes.byref(rect)):
                    return True
                ex = user32.GetWindowLongW(h, -20)      # GWL_EXSTYLE
                topmost = bool(ex & 0x00000008)          # WS_EX_TOPMOST
                fullscreen = ((rect.right - rect.left) >= sw - 2
                              and (rect.bottom - rect.top) >= sh - 2)
                if topmost and fullscreen:
                    buf = ctypes.create_unicode_buffer(256)
                    user32.GetWindowTextW(h, buf, 256)
                    res.append({"title": buf.value, "topmost": True,
                                "fullscreen": True})
            except Exception:
                pass
            return True

        functor = CB(cb)  # держим ссылку: иначе GC во время перечисления
        user32.EnumWindows(functor, 0)
        return res
    except Exception:
        return []


# =========================================================== rescue kit

def write_rescue_kit(out_dir: str) -> list:
    """Аварийный набор для Safe Mode: .reg (безопасные политики),
    hosts_clean, .cmd (применение). Возвращает список созданных файлов."""
    os.makedirs(out_dir, exist_ok=True)
    reg = os.path.join(out_dir, "deepclean_rescue.reg")
    cmd = os.path.join(out_dir, "deepclean_rescue.cmd")
    hosts_clean = os.path.join(out_dir, "hosts_clean")

    # группируем правила по ключу
    by_key = {}
    for r in POLICY_RULES:
        by_key.setdefault((r.root, r.subkey), []).append(r)
    lines = ["Windows Registry Editor Version 5.00", ""]
    for (root, subkey), rules in by_key.items():
        hive = "HKEY_CURRENT_USER" if root == "HKCU" else "HKEY_LOCAL_MACHINE"
        lines.append("[%s\\%s]" % (hive, subkey))
        for r in rules:
            d = _default_value(r)
            if isinstance(d, int):
                lines.append('"%s"=dword:%08X' % (r.name, int(d)))
            else:
                lines.append('"%s"="%s"' % (r.name, str(d).replace("\\", "\\\\")))
        lines.append("")
    with open(reg, "w", encoding="utf-16", newline="\r\n") as f:
        f.write("\n".join(lines))

    hosts_text = ("# DeepClean: safe hosts (restore backup)\n"
                  "127.0.0.1 localhost\n"
                  "::1 localhost\n")
    with open(hosts_clean, "w", encoding="ascii", newline="\n") as f:
        f.write(hosts_text)

    cmd_text = "\r\n".join([
        "@echo off",
        "chcp 65001 >nul",
        "echo DeepClean Rescue Kit (Safe Mode)",
        "reg import \"%~dp0deepclean_rescue.reg\"",
        "copy /y \"%~dp0hosts_clean\" \"%SystemRoot%\\System32\\drivers\\etc\\hosts\" >nul",
        "start explorer.exe",
        "echo.",
        "echo Готово. Перезагрузите компьютер: shutdown /r /t 5",
        "pause",
        "",
    ])
    with open(cmd, "w", encoding="utf-8", newline="") as f:
        f.write(cmd_text)

    return [reg, cmd, hosts_clean]


# ============================================================== щит

class CsrssShield:
    """Комплексная проверка/защита: процессы + политики + окна."""

    def __init__(self, backup_dir=None, quarantine_dir=None):
        self.backup_dir = backup_dir or os.path.join(
            tempfile.gettempdir(), "DeepCleanGuard", "policy_backup")
        self.quarantine_dir = quarantine_dir or os.path.join(
            tempfile.gettempdir(), "DeepCleanGuard", "quarantine")

    # -- внутренние шаги ---------------------------------------------------
    def _check_processes(self, terminate_fakes, quarantine) -> dict:
        rep = {"ok": 0, "fake": [], "unknown": [],
               "terminated": [], "quarantined": [], "locked": []}
        an = analyze_processes(enumerate_processes())
        rep["ok"] = len(an["ok"])
        rep["fake"] = an["fake"]
        rep["unknown"] = an["unknown"]
        for p in an["fake"]:
            if terminate_fakes:
                if _terminate_process(p.get("pid")):
                    rep["terminated"].append(p.get("pid"))
            if quarantine and p.get("path"):
                try:
                    os.makedirs(self.quarantine_dir, exist_ok=True)
                    dst = os.path.join(
                        self.quarantine_dir,
                        "%s_%d_%s" % (p["name"], int(p.get("pid") or 0),
                                      str(int(time.time()))))
                    shutil.move(p["path"], dst)
                    rep["quarantined"].append(dst)
                except (PermissionError, OSError):
                    rep["locked"].append(p.get("path"))  # файл занят процессом
        return rep

    def _check_policies(self, auto_revert) -> dict:
        eng = PolicyEngine(backup_dir=self.backup_dir)
        findings = eng.scan()
        rep = {"findings": [f.as_dict() for f in findings],
               "reverted": [], "engine_errors": list(eng.errors)}
        if findings and auto_revert:
            rep["reverted"] = eng.apply_defaults(findings, save_backup=True)
        return rep

    # -- публичное -----------------------------------------------------------
    def scan_once(self, terminate_fakes=False, auto_revert=True,
                  quarantine=True) -> dict:
        """Полный проход. НИКОГДА не бросает: любой сбой — в errors отчёта."""
        report = {"ts": time.time(),
                  "processes": {"ok": 0, "fake": [], "unknown": [],
                                "terminated": [], "quarantined": [], "locked": []},
                  "policies": {}, "windows": [], "errors": []}
        try:
            report["processes"] = self._check_processes(terminate_fakes, quarantine)
        except Exception as e:
            report["errors"].append(["processes", repr(e)])
        try:
            report["policies"] = self._check_policies(auto_revert)
        except Exception as e:
            report["errors"].append(["policies", repr(e)])
        try:
            report["windows"] = scan_winlocker_windows()
        except Exception as e:
            report["errors"].append(["windows", repr(e)])
        threat = bool(report["processes"]["fake"]
                      or report["policies"]["findings"]
                      or report["windows"])
        report["verdict"] = "threat" if threat else "clean"
        return report

    def watch(self, interval=5.0, stop_event=None, on_report=None,
              auto_revert=True, terminate_fakes=False):
        """Фоновый режим: устойчивый цикл с нарастающей отсрочкой при сбоях."""
        ev = stop_event or threading.Event()
        fail = 0
        while not ev.is_set():
            try:
                rep = self.scan_once(terminate_fakes=terminate_fakes,
                                     auto_revert=auto_revert)
                fail = 0
                if on_report:
                    try:
                        on_report(rep)
                    except Exception:
                        pass
            except Exception:
                fail += 1
            ev.wait(min(interval * (min(fail, 6) ** 2), 60.0))
        return True
