# -*- coding: utf-8 -*-
"""
patches/run_tests_add.py — дополнение к tests/run_tests.py (DeepClean 3.7.7).

КУДА ВСТАВЛЯТЬ
==============
1) Всё содержимое этого файла (кроме данного docstring) — В КОНЕЦ
   tests/run_tests.py, ПЕРЕД функцией main().
2) Исходный тест t_scanner_com_cleanup_and_cancel переименуйте:
       def t_scanner_com_cleanup_and_cancel():   # ~строка 3361
   ->  def _t_scanner_com_cleanup_and_cancel_impl():
   (меняется ТОЛЬКО строка def; тело остаётся прежним).
3) В САМОЕ НАЧАЛО main() добавьте (до разбора прочих аргументов):
       if "--dc-only-test" in sys.argv:
           _run_single_test_cli()
   Если main() использует argparse — добавьте к парсеру:
       p.add_argument("--dc-only-test", help=argparse.SUPPRESS)

Если раннер собирает тесты списком имён — добавьте в него новые имена:
  t_comguard_apartment_nesting, t_comguard_stress_no_crash,
  t_comguard_executor_roundtrip, t_hosts_parse_and_classify,
  t_hosts_monitor_restore_cycle, t_hosts_hard_protect_cycle,
  t_csrss_fake_detection, t_csrss_policy_revert_cycle,
  t_csrss_rescue_kit, t_sysguard_resilient_loop, t_sysguard_tick_report,
  t_scanner_com_cleanup_and_cancel (обёртка).
Все новые тесты ГЕРМЕТИЧНЫ (временные папки / фейковый реестр) —
не зависят от реальной системы и не ломают гейт.
"""
import os as _os
import sys as _sys


# ===================================================== изоляция крашей

def _run_single_test_cli():
    """--dc-only-test NAME: прогон одного теста в этом процессе."""
    idx = _sys.argv.index("--dc-only-test")
    name = _sys.argv[idx + 1]
    fn = globals().get(name)
    if not callable(fn):
        print("DC_TEST_NO_SUCH_TEST " + name)
        raise SystemExit(2)
    fn()
    print("DC_TEST_OK")
    raise SystemExit(0)


def _run_test_isolated(test_name, timeout=300):
    """Один тест в ДОЧЕРНЕМ процессе: даже access violation не убивает
    весь гейт — тест честно помечается FAIL с полным выводом краша."""
    import subprocess
    here = _os.path.abspath(__file__)
    root = _os.path.dirname(_os.path.dirname(here))
    cmd = [_sys.executable, here, "--dc-only-test", test_name]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, cwd=root)
    except subprocess.TimeoutExpired:
        return False, "TIMEOUT: " + test_name
    out = (p.stdout or "") + "\n" + (p.stderr or "")
    return (p.returncode == 0 and "DC_TEST_OK" in out), out


def t_scanner_com_cleanup_and_cancel():
    """COM-очистка/отмена сканера — В ИЗОЛЯЦИИ: жёсткий краш subprocess
    не роняет весь прогон тестов (устойчивость гейта к ошибкам)."""
    ok, out = _run_test_isolated("_t_scanner_com_cleanup_and_cancel_impl")
    if not ok:
        tail = "\n".join(out.strip().splitlines()[-40:])
        print(tail)
        raise AssertionError(
            "scanner COM/cancel: краш или провал в изоляции — см. вывод выше")


# =========================================================== comguard

def t_comguard_apartment_nesting():
    """ComApartment: вложенность, исключение внутри, корректная разборка."""
    from core import comguard
    with comguard.ComApartment():
        with comguard.ComApartment():
            pass
    try:
        with comguard.ComApartment():
            raise RuntimeError("boom-inside-apartment")
    except RuntimeError:
        pass
    # после исключения счётчик сброшен — новый вход работает
    with comguard.ComApartment():
        pass
    comguard.safe_gc_collect()
    # прямая пара, которую авто-патчер ставит вместо CoInitialize/CoUninitialize
    assert comguard.safe_co_init() or not comguard.com_available()
    comguard.release_and_uninit()   # не-Windows: просто safe_gc_collect


def t_comguard_stress_no_crash():
    """30 циклов init/uninit + сборка мусора: access violation исключён.

    Используется ровно та пара, которой авто-патчер заменяет
    pythoncom.CoInitialize/CoUninitialize в core/scanner.py:
    safe_co_init() ... release_and_uninit() (gc.collect() ДО закрытия
    квартиры — деструкторы COM выполняются в живой квартире).
    """
    from core import comguard
    for _ in range(30):
        comguard.safe_co_init()   # внешняя квартира — не ошибка
        data = {"a": [1, 2, 3]}
        del data
        comguard.release_and_uninit()   # сборка мусора ДО CoUninitialize
    comguard.safe_gc_collect()


def t_comguard_executor_roundtrip():
    """ComExecutor: результат, исключение в Future, остановка, перезапуск."""
    from core import comguard
    ex = comguard.ComExecutor("test")
    fut = ex.submit(lambda a, b: a + b, 2, 3)
    assert fut.result(timeout=15) == 5, "ComExecutor: неверный результат"
    bad = ex.submit(lambda: 1 / 0)
    try:
        bad.result(timeout=15)
        assert False, "ZeroDivisionError должен был дойти через Future"
    except ZeroDivisionError:
        pass
    assert ex.shutdown(timeout=15), "ComExecutor не остановился"
    # повторный запуск после остановки
    ex2 = comguard.ComExecutor("test2")
    assert ex2.submit(lambda: "ok").result(timeout=15) == "ok"
    assert ex2.shutdown(timeout=15)


# ======================================================== hostsmonitor

def t_hosts_parse_and_classify():
    """Разбор и классификация hosts: чистая логика."""
    from core.hostsmonitor import parse_hosts, analyze
    text = (
        "# header\n"
        "\n"
        "127.0.0.1 localhost\n"
        "::1 localhost\n"
        "0.0.0.0 windowsupdate.microsoft.com\n"
        "127.0.0.1 google.com\n"
        "10.0.0.5 mydev.local\n"
        "# 127.0.0.1 commented.example\n"
    )
    an = analyze(text)
    assert an["counts"].get("ok", 0) >= 2, an
    assert an["counts"].get("critical", 0) >= 1, an
    assert an["counts"].get("suspicious", 0) >= 1, an
    assert an["verdict"] == "critical", an
    assert any(t["host"] == "windowsupdate.microsoft.com"
               for t in an["threats"]), an
    clean = analyze("# только комментарии\n")
    assert clean["verdict"] == "clean", clean
    # закомментированная угроза не активна
    quiet = analyze("127.0.0.1 localhost\n"
                    "# 0.0.0.0 windowsupdate.microsoft.com\n")
    assert quiet["verdict"] in ("custom", "clean"), quiet


def t_hosts_monitor_restore_cycle():
    """ГЕРМЕТИЧНО (временная папка): автоликвидация угрозы hosts,
    карантин вредоносной версии, сохранность обычных правок пользователя."""
    import tempfile
    from core.hostsmonitor import HostsMonitor
    with tempfile.TemporaryDirectory(prefix="dc_hosts_t_") as td:
        hp = _os.path.join(td, "hosts")
        good = "127.0.0.1 localhost\n::1 localhost\n"
        with open(hp, "w", encoding="utf-8") as f:
            f.write(good)
        mon = HostsMonitor(hosts_path=hp,
                           backup_dir=_os.path.join(td, "b"),
                           quarantine_dir=_os.path.join(td, "q"),
                           mode="threat")
        mon.ensure_baseline()
        r0 = mon.run_once()
        assert r0["changed"] is False, r0
        # «злодей» заблокировал обновления безопасности
        evil = good + "0.0.0.0 windowsupdate.microsoft.com\n"
        with open(hp, "w", encoding="utf-8") as f:
            f.write(evil)
        r1 = mon.run_once()
        assert r1["changed"] is True and r1["verdict"] == "critical", r1
        assert r1.get("action") == "restore" and r1.get("restore_ok"), r1
        now = open(hp, "r", encoding="utf-8").read()
        assert "windowsupdate.microsoft.com" not in now, now
        assert "localhost" in now, now
        q = r1.get("quarantine")
        assert q and _os.path.exists(q) and "windowsupdate" in open(
            q, "r", encoding="utf-8").read(), q
        # обычная правка пользователя НЕ откатывается (режим threat)
        with open(hp, "w", encoding="utf-8") as f:
            f.write(good + "10.1.1.1 myhost\n")
        r2 = mon.run_once()
        assert r2.get("action") is None, r2
        assert "myhost" in open(hp, "r", encoding="utf-8").read()
        mon.stop()


def t_hosts_hard_protect_cycle():
    """Жёсткая защита hosts: включение/снятие, файл снова доступен."""
    import tempfile
    from core.hostsmonitor import HostsMonitor
    with tempfile.TemporaryDirectory(prefix="dc_hp_") as td:
        hp = _os.path.join(td, "hosts")
        with open(hp, "w", encoding="utf-8") as f:
            f.write("127.0.0.1 localhost\n")
        mon = HostsMonitor(hosts_path=hp, backup_dir=td, quarantine_dir=td)
        mon.protect_hard()    # ACL (Windows) + read-only — без исключений
        mon.unprotect()       # полный доступ обратно
        with open(hp, "a", encoding="utf-8") as f:
            f.write("# ok\n")


# ======================================================== csrssshield

def t_csrss_fake_detection():
    """Чистая логика: фальшивые csrss/winlogon выявлены, легитимные — нет."""
    from core.csrssshield import analyze_processes
    root = r"C:\Windows" if _os.name == "nt" else "/windows"
    procs = [
        {"pid": 1, "name": "csrss.exe", "path": root + r"\System32\csrss.exe"},
        {"pid": 2, "name": "csrss.exe",
         "path": r"C:\Users\hacker\Desktop\csrss.exe"},
        {"pid": 3, "name": "smss.exe", "path": root + r"\System32\smss.exe"},
        {"pid": 4, "name": "winlogon.exe", "path": r"C:\Temp\winlogon.exe"},
        {"pid": 5, "name": "explorer.exe", "path": root + r"\explorer.exe"},
        {"pid": 6, "name": "explorer.exe",
         "path": r"C:\Users\x\AppData\Local\Temp\explorer.exe"},
    ]
    an = analyze_processes(procs, system_root=root)
    fakes = {p["pid"] for p in an["fake"]}
    oks = {p["pid"] for p in an["ok"]}
    assert fakes == {2, 4, 6}, an
    assert oks == {1, 3, 5}, an
    # путь неизвестен — НЕ считается фальшивым (нет ложных срабатываний)
    an2 = analyze_processes([{"pid": 9, "name": "csrss.exe", "path": ""}],
                             system_root=root)
    assert an2["unknown"] and not an2["fake"], an2


def t_csrss_policy_revert_cycle():
    """Фейковый реестр: скан угонов + откат к безопасным значениям."""
    import tempfile
    from core.csrssshield import PolicyEngine
    reads = {}

    def reader(root, subkey, name):
        if (root, subkey, name) in reads:
            return True, reads[(root, subkey, name)], None
        return False, None, None

    def writer(root, subkey, name, value):
        reads[(root, subkey, name)] = value

    # винлокер включил блокировки и подменил Shell
    reads[("HKCU",
           r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
           "DisableTaskMgr")] = 1
    reads[("HKCU",
           r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
           "NoDesktop")] = 1
    reads[("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
           "Shell")] = "C:\\Users\\x\\locker.exe"

    with tempfile.TemporaryDirectory(prefix="dc_pol_") as td:
        eng = PolicyEngine(reader=reader, writer=writer, backup_dir=td)
        findings = eng.scan()
        names = {f.rule.name for f in findings}
        assert "DisableTaskMgr" in names and "Shell" in names, findings
        assert not eng.errors, eng.errors
        fixed = eng.apply_defaults(findings, save_backup=True)
        assert len(fixed) >= 3, fixed
        # контрольный скан — чисто
        assert eng.scan() == [], eng.scan()
        # бэкап старых значений сохранён (возможен полный откат)
        backups = [f for f in _os.listdir(td) if f.endswith(".json")]
        assert backups, "бэкап политик не сохранён"


def t_csrss_rescue_kit():
    """Аварийный набор: .reg + .cmd + чистый hosts создаются."""
    import tempfile
    from core.csrssshield import write_rescue_kit
    with tempfile.TemporaryDirectory(prefix="dc_resq_") as td:
        files = write_rescue_kit(td)
        assert len(files) >= 3, files
        for f in files:
            assert _os.path.exists(f) and _os.path.getsize(f) > 0, f


# ============================================================ sysguard

def t_sysguard_resilient_loop():
    """Устойчивость: вечно падающий чек НЕ роняет стража, живой чек
    продолжает выполняться, ошибки учитываются в состоянии."""
    from core.sysguard import SystemGuard, GuardCheck

    class BoomCheck(GuardCheck):
        name = "boom"

        def run(self, ctx):
            raise RuntimeError("всегда плохо")

    class OkCheck(GuardCheck):
        name = "ok"

        def __init__(self):
            self.calls = 0

        def run(self, ctx):
            self.calls += 1
            return {"calls": self.calls}

    ok = OkCheck()
    g = SystemGuard(checks=[ok, BoomCheck()], interval=0.01)
    for _ in range(12):
        g.run_tick()           # ни один тик не должен бросать
    assert ok.calls >= 1, "живой чек перестал выполняться"
    st = g.state["boom"]
    assert st["fail"] >= 1 and st["ok"] is False, st
    assert g.state["ok"]["ok"] is True, g.state


def t_sysguard_tick_report():
    """Отчёт тика: результаты чеков, счётчик тиков, пустые ошибки."""
    from core.sysguard import SystemGuard, GuardCheck

    class C(GuardCheck):
        name = "c"

        def run(self, ctx):
            return {"result": 42}

    g = SystemGuard(checks=[C()], interval=0.01)
    rep = g.run_tick()
    assert rep["checks"]["c"] == {"result": 42}, rep
    assert rep["errors"] == [], rep
    assert rep["tick"] == 1, rep
