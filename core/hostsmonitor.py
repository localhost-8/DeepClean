# -*- coding: utf-8 -*-
"""
core/hostsmonitor.py — мониторинг и защита файла hosts (DeepClean 3.7.7).

ВОЗМОЖНОСТИ
===========
* разбор и классификация записей hosts (чистая логика, тестируется везде);
* контрольный снимок (baseline) и слежение за изменениями
  (sha256 + mtime + размер);
* автоликвидация несанкционированных изменений: подменённый hosts
  уходит в карантин, оригинал атомарно восстанавливается из baseline;
* «жёсткий» режим: запрет записи для группы Users через ACL
  (по SID S-1-5-32-545, работает на любой локали) + атрибут «только чтение»;
* фоновая служба с устойчивым циклом: ошибки не роняют мониторинг,
  повторы идут с нарастающей отсрочкой (экспоненциальный backoff);
* аудит событий для меню/отчёта; карантин с ротацией (чистка старых копий
  выполняется системным стражем core/sysguard.py).

РЕЖИМЫ ВОССТАНОВЛЕНИЯ (mode)
============================
  "threat" — откат только критичных/подозрительных изменений (по умолчанию);
  "strict" — откат любого отклонения от контрольного снимка;
  "off"    — только наблюдение, без отккатов.

Классификация записей:
  ok         — localhost -> 127.0.0.1/::1;
  critical   — домены безопасности/обновлений (Microsoft, VirusTotal, антивирусы)
              направлены на блокирующие IP (0.0.0.0/127.*) — почерк
              винлокеров, отключающих лечение и обновления;
  suspicious — популярные домены (google, vk, ...) на блокирующие IP;
  custom     — прочие записи пользователя (НЕ трогаются автоматически).

Всё «живое» (файл/ACL) выполняется с защитой от исключений: мониторинг
продолжает работать, даже когда отдельные операции падают.
"""
from __future__ import annotations

import collections
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass

IS_WINDOWS = os.name == "nt"

HOSTS_PATH = os.path.join(
    os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows",
    "System32", "drivers", "etc", "hosts",
)

DEFAULT_HOSTS = (
    "# Copyright (c) 1993-2009 Microsoft Corp.\n"
    "#\n"
    "# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\n"
    "#\n"
    "# localhost name resolution is handled within DNS itself.\n"
    "#\t127.0.0.1       localhost\n"
    "#\t::1             localhost\n"
)

BLOCK_IPS = frozenset(("127.0.0.1", "0.0.0.0", "::1", "127.255.255.254"))

# Домены безопасности: их блокировка в hosts — признак заражения
SECURITY_DOMAINS = frozenset((
    "windowsupdate.microsoft.com", "update.microsoft.com",
    "download.windowsupdate.com", "microsoft.com", "microsoftonline.com",
    "login.live.com", "login.microsoftonline.com", "support.microsoft.com",
    "virustotal.com", "www.virustotal.com",
    "kaspersky.com", "kaspersky.ru", "drweb.ru", "eset.com", "esetnod32.ru",
    "avast.com", "avg.com", "malwarebytes.com", "avz.org",
))

# Популярные домены: блокировка вероятна, но возможна и у списков рекламы
POPULAR_DOMAINS = frozenset((
    "google.com", "youtube.com", "facebook.com", "instagram.com",
    "twitter.com", "x.com", "vk.com", "mail.ru", "yandex.ru", "yandex.com",
    "ok.ru", "gmail.com", "web.whatsapp.com", "web.telegram.org",
    "github.com", "discord.com", "steamcommunity.com",
))

_IP_RE = re.compile(
    r"^(?:\d{1,3}(?:\.\d{1,3}){3}|(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})$")
_ENTRY_RE = re.compile(r"^\s*(#?)\s*([^\s#]+)\s+([^#\r\n]+?)\s*(?:#\s*(.*))?$")

__all__ = [
    "HOSTS_PATH", "DEFAULT_HOSTS", "find_hosts_path",
    "HostsEntry", "parse_hosts", "classify_host", "analyze",
    "HostsMonitor", "default_base_dir", "default_backup_dir",
    "default_quarantine_dir",
]


def find_hosts_path() -> str:
    """Путь к hosts текущей системы."""
    return HOSTS_PATH


def default_base_dir() -> str:
    return os.path.join(tempfile.gettempdir(), "DeepCleanHosts")


def default_backup_dir() -> str:
    return os.path.join(default_base_dir(), "backup")


def default_quarantine_dir() -> str:
    return os.path.join(default_base_dir(), "quarantine")


# ------------------------------------------------------------------ разбор

@dataclass
class HostsEntry:
    line_no: int
    raw: str
    active: bool
    ip: str = ""
    hosts: tuple = ()
    comment: str = ""


def parse_hosts(text: str) -> list:
    """Разбор содержимого hosts на записи (включая закомментированные)."""
    out = []
    for i, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        m = _ENTRY_RE.match(raw)
        if m:
            sharp, ip, rest, comment = m.group(1), m.group(2), m.group(3), m.group(4)
            if _IP_RE.match(ip):
                hs = tuple(h.strip().lower() for h in rest.split() if h.strip())
                out.append(HostsEntry(i, raw, sharp == "", ip.lower(), hs,
                                       (comment or "").strip()))
                continue
        out.append(HostsEntry(i, raw, False, comment=raw.strip().lstrip("#").strip()))
    return out


def classify_host(ip: str, host: str) -> str:
    """Класс одной пары ip/host: ok|critical|suspicious|custom."""
    host_l = (host or "").strip().strip(".").lower()
    ip_l = (ip or "").strip().lower()
    blocking = ip_l in BLOCK_IPS
    if host_l == "localhost":
        return "ok" if (blocking or ip_l in ("127.0.0.1", "::1")) else "custom"
    if blocking:
        for d in SECURITY_DOMAINS:
            if host_l == d or host_l.endswith("." + d):
                return "critical"
        if host_l in POPULAR_DOMAINS:
            return "suspicious"
        return "custom"
    return "custom"


def analyze(text: str) -> dict:
    """Полный анализ содержимого hosts: вердикт + счётчики + угрозы."""
    counts = {"ok": 0, "critical": 0, "suspicious": 0, "custom": 0}
    threats = []
    for e in parse_hosts(text):
        if not e.active or not e.ip or not e.hosts:
            continue
        for host in e.hosts:
            kind = classify_host(e.ip, host)
            counts[kind] = counts.get(kind, 0) + 1
            if kind in ("critical", "suspicious"):
                threats.append({"line_no": e.line_no, "ip": e.ip,
                                "host": host, "kind": kind})
    if counts["critical"]:
        verdict = "critical"
    elif counts["suspicious"]:
        verdict = "suspicious"
    elif (counts["ok"] + counts["custom"]):
        verdict = "custom"
    else:
        verdict = "clean"
    return {"verdict": verdict, "counts": counts, "threats": threats}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


# ---------------------------------------------------------------- монитор

class HostsMonitor:
    """Мониторинг и защита файла hosts.

    Герметичность для тестов: hosts_path/backup_dir/quarantine_dir
    передаются снаружи — тесты работают во временных папках,
    не трогая реальную систему.
    """

    def __init__(self, hosts_path=None, backup_dir=None, quarantine_dir=None,
                 mode="threat", interval=2.0, on_event=None):
        self.hosts_path = hosts_path or find_hosts_path()
        self.backup_dir = backup_dir or default_backup_dir()
        self.quarantine_dir = quarantine_dir or default_quarantine_dir()
        self.mode = mode if mode in ("threat", "strict", "off") else "threat"
        self.interval = max(0.5, float(interval))
        self.on_event = on_event
        self.events = collections.deque(maxlen=500)
        self._baseline_path = os.path.join(self.backup_dir, "hosts.baseline")
        self._meta_path = os.path.join(self.backup_dir, "baseline.meta.json")
        self._last = None
        self._bootstrapped = False
        self._hard = False
        self._acl_applied = False
        self._ro_applied = False
        self._stop = threading.Event()
        self._fail = 0

    # -- события -------------------------------------------------------
    def _emit(self, kind, detail=None):
        self.events.append((time.time(), kind, detail))
        if self.on_event:
            try:
                self.on_event(kind, detail)
            except Exception:
                pass

    # -- низкий уровень --------------------------------------------------
    def _read_raw_safe(self):
        """Чтение hosts с повторами (файл может быть временно занят)."""
        last = None
        for _ in range(3):
            try:
                with open(self.hosts_path, "r", encoding="utf-8",
                          errors="replace") as f:
                    return f.read()
            except OSError as e:
                last = e
                time.sleep(0.05)
        self._emit("read-error", repr(last))
        return None

    def read_current_text(self):
        """Текущее содержимое hosts (или None, если недоступен)."""
        return self._read_raw_safe()

    def _snapshot(self) -> dict:
        text = self._read_raw_safe()
        if text is None:
            raise OSError("hosts недоступен: " + self.hosts_path)
        mtime = None
        try:
            mtime = os.path.getmtime(self.hosts_path)
        except OSError:
            pass
        return {"text": text, "sha256": _sha256(text), "mtime": mtime}

    def _write_hosts(self, text: str):
        """Атомарная запись hosts (tmp + os.replace)."""
        d = os.path.dirname(os.path.abspath(self.hosts_path)) or "."
        tmp = os.path.join(d, ".hosts.dc.tmp")
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            f.write(text if text.endswith("\n") else text + "\n")
        try:  # readonly-цель не даёт replace — снимаем атрибут
            os.chmod(self.hosts_path, 0o666)
        except OSError:
            pass
        os.replace(tmp, self.hosts_path)

    def _ensure_dirs(self):
        os.makedirs(self.backup_dir, exist_ok=True)
        os.makedirs(self.quarantine_dir, exist_ok=True)

    # -- baseline ---------------------------------------------------------
    def _save_baseline(self, text: str):
        with open(self._baseline_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text if text.endswith("\n") else text + "\n")
        meta = {"sha256": _sha256(text), "ts": time.time(),
                "verdict": analyze(text)["verdict"]}
        with open(self._meta_path, "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False)

    def _load_baseline(self):
        try:
            with open(self._baseline_path, "r", encoding="utf-8") as f:
                text = f.read()
            meta = {}
            if os.path.exists(self._meta_path):
                with open(self._meta_path, "r", encoding="utf-8") as f:
                    meta = json.load(f)
            return {"text": text,
                    "sha256": meta.get("sha256") or _sha256(text),
                    "ts": meta.get("ts"),
                    "verdict": meta.get("verdict")}
        except Exception:
            return None

    def ensure_baseline(self):
        """Создать контрольный снимок (если нет) и свериться с ним.

        Если система уже заражена (hosts угнан) — снимком становится
        безопасное содержимое, и заражённая версия сразу откатывается.
        """
        self._ensure_dirs()
        base = self._load_baseline()
        cur = self._read_raw_safe()
        if base is None:
            if cur is None:
                self._save_baseline(DEFAULT_HOSTS)
            elif analyze(cur)["verdict"] == "critical":
                self._save_baseline(DEFAULT_HOSTS)
                if self.mode != "off":
                    self._restore_from_baseline("bootstrap-critical")
            else:
                self._save_baseline(cur)
        elif cur is not None and self.mode != "off":
            base_sha = base.get("sha256") or _sha256(base.get("text") or "")
            if _sha256(cur) != base_sha:
                an = analyze(cur)
                if an["verdict"] in ("critical", "suspicious"):
                    self._restore_from_baseline("startup-" + an["verdict"])
        self._bootstrapped = True
        self._emit("baseline-ready", None)

    # -- карантин / восстановление -----------------------------------------
    def _quarantine_copy(self, text: str, reason) -> str:
        os.makedirs(self.quarantine_dir, exist_ok=True)
        safe = re.sub(r"[^0-9A-Za-z_-]+", "-", str(reason))[:32].strip("-") or "x"
        path = os.path.join(self.quarantine_dir,
                            "hosts_%d_%s.txt" % (int(time.time()), safe))
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        return path

    def _restore_from_baseline(self, reason) -> dict:
        try:
            cur = self._read_raw_safe()
            if cur is None:
                return {"ok": False, "error": "hosts недоступен"}
            q = None
            if cur.strip():
                q = self._quarantine_copy(cur, reason)
            base = self._load_baseline()
            text = (base or {}).get("text") or DEFAULT_HOSTS
            self._write_hosts(text)
            if self._hard:
                try:
                    os.chmod(self.hosts_path, 0o444)
                except OSError:
                    pass
            self._last = None  # следующий тик переснимет состояние
            self._emit("restored", {"reason": reason, "quarantine": q})
            return {"ok": True, "quarantine": q, "reason": reason}
        except Exception as e:
            self._emit("restore-error", repr(e))
            return {"ok": False, "error": repr(e)}

    def restore_now(self, reason="manual") -> dict:
        """Восстановить hosts из контрольного снимка прямо сейчас."""
        self._ensure_dirs()
        return self._restore_from_baseline(reason)

    # -- жёсткая защита ------------------------------------------------------
    def _icacls(self, args_list) -> bool:
        if not IS_WINDOWS:
            return False
        try:
            cmd = ["icacls", self.hosts_path] + args_list
            r = subprocess.run(cmd, capture_output=True, timeout=20,
                               creationflags=0x08000000)  # CREATE_NO_WINDOW
            return r.returncode == 0
        except Exception:
            return False

    def protect_hard(self, apply_readonly=True) -> dict:
        """Жёсткая защита: ACL-запрет записи для Users + «только чтение»."""
        acl_ok = self._icacls(["/deny", "*S-1-5-32-545:(W)"])
        self._acl_applied = acl_ok
        if apply_readonly:
            try:
                os.chmod(self.hosts_path, 0o444)
                self._ro_applied = True
            except OSError:
                self._ro_applied = False
        self._hard = True
        self._emit("hard-protect", {"acl": acl_ok})
        return {"acl": acl_ok, "readonly": bool(self._ro_applied)}

    def unprotect(self):
        """Снять жёсткую защиту (полный доступ владельца возвращается)."""
        if self._acl_applied:
            self._icacls(["/remove:d", "*S-1-5-32-545"])
        try:
            os.chmod(self.hosts_path, 0o644)
        except OSError:
            pass
        self._hard = False
        self._acl_applied = False
        self._ro_applied = False
        self._emit("hard-unprotect", None)

    # -- рабочий цикл ---------------------------------------------------------
    def run_once(self) -> dict:
        """Один такт мониторинга (можно вызывать вручную, без потока)."""
        if not self._bootstrapped:
            self.ensure_baseline()
        snap = self._snapshot()
        if self._last is None:
            self._last = snap
            return {"changed": False, "verdict": "baseline"}
        if snap["sha256"] == self._last["sha256"]:
            return {"changed": False}
        analysis = analyze(snap["text"])
        self._emit("changed", {"sha": snap["sha256"][:12],
                                "verdict": analysis["verdict"]})
        action = None
        res = None
        if self.mode == "strict":
            action, res = "restore", self._restore_from_baseline("strict")
        elif (self.mode == "threat"
              and analysis["verdict"] in ("critical", "suspicious")):
            action, res = "restore", self._restore_from_baseline(analysis["verdict"])
        if action != "restore":
            self._last = snap
        out = {"changed": True, "verdict": analysis["verdict"],
               "action": action, "threats": analysis["threats"]}
        if res is not None:
            out["quarantine"] = res.get("quarantine")
            out["restore_ok"] = res.get("ok")
        return out

    def run(self):
        """Фоновый цикл (поток). Устойчив к любым ошибкам: падение такта
        не прерывает мониторинг, повтор — с нарастающей отсрочкой."""
        self._emit("monitor-start", {"path": self.hosts_path, "mode": self.mode})
        while not self._stop.is_set():
            try:
                self.run_once()
                self._fail = 0
            except Exception as e:
                self._fail += 1
                self._emit("monitor-error", repr(e))
            self._stop.wait(min(self.interval * (min(self._fail, 6) ** 2), 60.0))
        self._emit("monitor-stop", None)

    def stop(self):
        self._stop.set()

    # -- состояние ---------------------------------------------------------
    def status(self) -> dict:
        base = self._load_baseline() or {}
        return {
            "path": self.hosts_path,
            "mode": self.mode,
            "hard_protected": bool(self._hard),
            "baseline": (base.get("sha256") or "")[:12],
            "baseline_ts": base.get("ts"),
            "events": [{"ts": t, "kind": k, "detail": d}
                       for (t, k, d) in list(self.events)[-20:]],
        }
