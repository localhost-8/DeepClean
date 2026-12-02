# -*- coding: utf-8 -*-
"""
patches/deepclean_cli_add.py — дополнение к DeepClean.py (3.7.7).

ИНТЕГРАЦИЯ (3 шага)
===================
1) Скопируйте всё содержимое (кроме docstring) в DeepClean.py.
2) К парсеру аргументов добавьте вызов:
       add_guard_arguments(parser)
3) Сразу после args = parser.parse_args() добавьте:
       rc = _cli_guard(args)
       if rc is not None:
           return rc

Пункты меню (по желанию) — добавьте в своё меню:
       menu_hosts_guard()   — «Защита hosts: мониторинг и восстановление»
       menu_csrss_guard()   — «Защита csrss: фальшивые процессы, политики,
                               винлокеры»
       menu_sysguard()      — «Системный страж: постоянная защита»
"""
from __future__ import annotations

import argparse
import json
import os


def add_guard_arguments(parser):
    """Новые аргументы CLI DeepClean 3.7.7 (hosts/csrss/страж)."""
    parser.add_argument("--hosts-watch", action="store_true",
                        help="мониторинг и защита файла hosts (до Ctrl+C)")
    parser.add_argument("--hosts-restore", action="store_true",
                        help="восстановить hosts из контрольного снимка")
    parser.add_argument("--hosts-protect", choices=["on", "off"],
                        metavar="MODE",
                        help="жёсткая защита hosts (ACL + атрибут): on|off")
    parser.add_argument("--csrss-scan", action="store_true",
                        help="проверка csrss, политик и винлокеров")
    parser.add_argument("--csrss-rescue", metavar="DIR",
                        help="создать аварийный набор восстановления в DIR")
    parser.add_argument("--csrss-kill-fakes", action="store_true",
                        help="при --csrss-scan завершать фальшивые csrss")
    parser.add_argument("--guard-start", action="store_true",
                        help="запустить системный страж (фоновая защита)")
    parser.add_argument("--guard-status", action="store_true",
                        help="статус системного стража")
    parser.add_argument("--guard-stop", action="store_true",
                        help="остановить системного стража")
    # служебные (скрытые из --help)
    parser.add_argument("--guard-worker", action="store_true",
                        help=argparse.SUPPRESS)
    parser.add_argument("--guard-tick", action="store_true",
                        help=argparse.SUPPRESS)


def _cli_guard(args):
    """Обработка новых аргументов защиты. Возвращает int (код выхода),
    если команда выполнена; None — обычный запуск (продолжать дальше)."""
    from core import hostsmonitor, csrssshield, sysguard

    if args.guard_worker:                 # фоновый воркер стража
        return sysguard.worker_main()

    if args.guard_start:
        print(json.dumps(sysguard.start_background(), ensure_ascii=False))
        return 0

    if args.guard_status:
        print(json.dumps(sysguard.status(), ensure_ascii=False, indent=1))
        return 0

    if args.guard_stop:
        print(json.dumps(sysguard.stop_background(), ensure_ascii=False))
        return 0

    if args.guard_tick:                   # один тик защиты + печать
        g = sysguard.SystemGuard(checks=sysguard.default_checks())
        print(json.dumps(g.run_tick(), ensure_ascii=False, indent=1))
        return 0

    if args.hosts_watch:
        mon = hostsmonitor.HostsMonitor(mode="threat")
        mon.ensure_baseline()
        print("Мониторинг hosts запущен (Ctrl+C — выход).")
        try:
            mon.run()
        except KeyboardInterrupt:
            pass
        finally:
            mon.stop()
        for _ts, kind, detail in list(mon.events)[-10:]:
            print(" ", kind, detail if detail is not None else "")
        return 0

    if args.hosts_restore:
        mon = hostsmonitor.HostsMonitor(mode="threat")
        mon.ensure_baseline()
        print(json.dumps(mon.restore_now("cli"), ensure_ascii=False))
        return 0

    if args.hosts_protect:
        mon = hostsmonitor.HostsMonitor(mode="threat")
        if args.hosts_protect == "on":
            print(json.dumps(mon.protect_hard(), ensure_ascii=False))
        else:
            mon.unprotect()
            print(json.dumps({"unprotected": True}, ensure_ascii=False))
        return 0

    if args.csrss_scan:
        shield = csrssshield.CsrssShield()
        rep = shield.scan_once(terminate_fakes=args.csrss_kill_fakes,
                               auto_revert=True)
        print(json.dumps(rep, ensure_ascii=False, indent=1))
        return 0 if rep.get("verdict") == "clean" else 1

    if args.csrss_rescue:
        out = args.csrss_rescue
        files = csrssshield.write_rescue_kit(out)
        for f in files:
            print(" создан:", f)
        return 0

    return None


# ==================================================== пункты меню (3.7.7)

def menu_hosts_guard():
    """Меню: защита hosts (мониторинг, восстановление, жёсткий режим)."""
    from core import hostsmonitor
    mon = hostsmonitor.HostsMonitor(mode="threat")
    mon.ensure_baseline()
    while True:
        st = mon.status()
        print("\n=== Защита hosts ===")
        print("Файл:", st["path"])
        print("Режим:", st["mode"],
              "| Жёсткая защита:", "вкл" if st["hard_protected"] else "выкл")
        print("Контрольный снимок:", st["baseline"] or "—")
        print("1) Запустить мониторинг (до Ctrl+C)")
        print("2) Восстановить из контрольного снимка")
        print("3) Жёсткая защита: включить")
        print("4) Жёсткая защита: выключить")
        print("5) Полный анализ текущего hosts")
        print("0) Назад")
        try:
            ch = input("Выбор: ").strip()
        except (EOFError, KeyboardInterrupt):
            return
        if ch == "0":
            return
        if ch == "1":
            print("Мониторинг запущен. Ctrl+C — остановка.")
            try:
                mon.run()
            except KeyboardInterrupt:
                pass
            finally:
                mon.stop()
        elif ch == "2":
            print("Результат:", json.dumps(mon.restore_now("menu"),
                                            ensure_ascii=False))
        elif ch == "3":
            print("Результат:", json.dumps(mon.protect_hard(),
                                           ensure_ascii=False))
        elif ch == "4":
            mon.unprotect()
            print("Жёсткая защита снята.")
        elif ch == "5":
            text = mon.read_current_text() or ""
            print(json.dumps(hostsmonitor.analyze(text),
                             ensure_ascii=False, indent=1))


def menu_csrss_guard():
    """Меню: защита csrss и анти-винлокер."""
    from core import csrssshield
    shield = csrssshield.CsrssShield()
    rep = shield.scan_once(auto_revert=True)
    print(json.dumps(rep, ensure_ascii=False, indent=1))
    fakes = (rep.get("processes") or {}).get("fake") or []
    if fakes:
        print("\nОбнаружены процессы, маскирующиеся под системные.")
        try:
            ans = input("Завершить их сейчас? (да/нет): ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            ans = "нет"
        if ans in ("да", "д", "y", "yes"):
            rep2 = shield.scan_once(terminate_fakes=True, auto_revert=False)
            print("Завершены pid:", rep2["processes"].get("terminated"))
    try:
        ans = input("Создать аварийный набор восстановления "
                    "на Рабочий стол? (да/нет): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        ans = "нет"
    if ans in ("да", "д", "y", "yes"):
        desktop = os.path.join(os.path.expanduser("~"), "Desktop",
                               "DeepCleanRescue")
        for f in csrssshield.write_rescue_kit(desktop):
            print(" создан:", f)


def menu_sysguard():
    """Меню: системный страж (постоянная фоновая защита)."""
    from core import sysguard
    print("\n=== Системный страж ===")
    print(json.dumps(sysguard.status(), ensure_ascii=False, indent=1))
    print("1) Полная проверка системы (только чтение)")
    print("2) Запустить стража (фон)")
    print("3) Остановить стража")
    print("0) Назад")
    try:
        ch = input("Выбор: ").strip()
    except (EOFError, KeyboardInterrupt):
        return
    if ch == "1":
        print(json.dumps(sysguard.full_report(), ensure_ascii=False, indent=1))
    elif ch == "2":
        print(json.dumps(sysguard.start_background(), ensure_ascii=False))
    elif ch == "3":
        print(json.dumps(sysguard.stop_background(), ensure_ascii=False))
