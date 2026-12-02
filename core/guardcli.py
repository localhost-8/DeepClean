# -*- coding: utf-8 -*-
"""
core/guardcli.py — CLI защиты системы DeepClean 3.7.7 (входит в единый EXE).

Этот модуль — реализация команд защиты (hosts / csrss / системный страж),
используемая ОСНОВНЫМ CLI DeepClean.py (build_parser + main + интерактивное
меню) и автономным guard_cli.py из папки исходников. Живёт в core/, поэтому
компилируется в единый EXE вместе со всем проектом — отдельные точки входа
не нужны («только основной в билде»).

КОМАНДЫ
=======
    --hosts-watch            мониторинг и защита файла hosts (до Ctrl+C)
    --hosts-restore          восстановить hosts из контрольного снимка
    --hosts-protect on|off   жёсткая защита hosts (ACL + атрибут)
    --csrss-scan             проверка csrss, политик и винлокеров
    --csrss-kill-fakes       при --csrss-scan завершать фальшивые csrss
    --csrss-rescue DIR       аварийный набор восстановления (Safe Mode)
    --guard-start            системный страж (фоновая защита)
    --guard-status           статус стража
    --guard-stop             остановить стража
    --guard-tick             один тик защиты + печать (скрытый)
    --guard-worker           фоновый воркер стража (скрытый, без UAC)

УСТОЙЧИВОСТЬ
============
Ни одна команда не роняет процесс: сбои операций попадают в JSON-отчёт.
Фоновый воркер (--guard-worker) НИКОГДА не запрашивает повышение прав —
он и есть защита последнего рубежа и обязан стартовать в любых условиях.
"""
from __future__ import annotations

import argparse
import json
import os

__all__ = [
    "add_guard_arguments", "guard_requested", "cli_guard_dispatch",
    "guard_menu", "main",
]


# ---------------------------------------------------------------- аргументы

def add_guard_arguments(parser):
    """Добавить аргументы защиты в общий парсер DeepClean (3.7.7)."""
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


def guard_requested(args) -> bool:
    """Выбрана ли хоть одна команда защиты."""
    return bool(
        getattr(args, "hosts_watch", False)
        or getattr(args, "hosts_restore", False)
        or getattr(args, "hosts_protect", None)
        or getattr(args, "csrss_scan", False)
        or getattr(args, "csrss_kill_fakes", False)
        or getattr(args, "csrss_rescue", None)
        or getattr(args, "guard_start", False)
        or getattr(args, "guard_status", False)
        or getattr(args, "guard_stop", False)
        or getattr(args, "guard_worker", False)
        or getattr(args, "guard_tick", False)
    )


def _needs_admin(args) -> bool:
    """Каким командам нужен администратор (воркер/тик — никогда)."""
    if getattr(args, "guard_worker", False) or getattr(args, "guard_tick", False):
        return False
    if getattr(args, "hosts_protect", None) == "on":
        return True   # icacls /deny на системный файл
    if getattr(args, "hosts_restore", False):
        return True   # запись в System32\drivers\etc
    if getattr(args, "csrss_scan", False):
        return True   # автооткат HKLM-политик + пути процессов
    if getattr(args, "guard_start", False):
        return True   # фоновая защита делает всё перечисленное
    return False


# ---------------------------------------------------------------- диспетчер

def cli_guard_dispatch(args, allow_elevate=True):
    """Выполнить команду защиты. Возвращает int|None.

    None — команда защиты не выбрана (вызывающий продолжает обычный поток
    DeepClean). Ни одна ветка не бросает исключений наружу.
    """
    if not guard_requested(args):
        return None
    # Повышение прав (кроме воркера/тика — они стартуют всегда и без UAC):
    # тот же штатный механизм, что и основной прогон DeepClean.
    if allow_elevate and _needs_admin(args) and os.name == "nt":
        from core import elevate
        if (not getattr(args, "elevated", False)
                and not getattr(args, "no_elevate", False)
                and not elevate.is_admin()):
            if elevate.restart_elevated():
                print("Запрошено повышение прав (UAC). Перезапуск от администратора...")
                return 0
            print("Повышение прав отклонено — продолжаю без администратора"
                  " (защита будет частичной).")
    try:
        rc = _cli_guard(args)
    except KeyboardInterrupt:
        print("\nПрервано пользователем.")
        return 130
    except Exception as e:
        # защита не имеет права ронять процесс — сообщаем и выходим кодом
        print(f"Сбой команды защиты (изолирован): {type(e).__name__}: {e}")
        return 1
    if rc is None:
        # флаг защиты выбран, но команды нет (например, --csrss-kill-fakes
        # без --csrss-scan) — не проваливаемся в обычный поток DeepClean
        print("Уточните команду защиты: --hosts-watch | --hosts-restore | "
              "--hosts-protect on|off | --csrss-scan [--csrss-kill-fakes] | "
              "--csrss-rescue DIR | --guard-start | --guard-status | --guard-stop")
        return 2
    return rc


def _cli_guard(args):
    """Внутренний диспетчер (исключения допустимы — гасит cli_guard_dispatch)."""
    from core import hostsmonitor, csrssshield, sysguard

    if getattr(args, "guard_worker", False):      # фоновый воркер стража
        return sysguard.worker_main()

    if getattr(args, "guard_start", False):
        print(json.dumps(sysguard.start_background(), ensure_ascii=False))
        return 0

    if getattr(args, "guard_status", False):
        print(json.dumps(sysguard.status(), ensure_ascii=False, indent=1))
        return 0

    if getattr(args, "guard_stop", False):
        print(json.dumps(sysguard.stop_background(), ensure_ascii=False))
        return 0

    if getattr(args, "guard_tick", False):       # один тик защиты + печать
        g = sysguard.SystemGuard(checks=sysguard.default_checks())
        print(json.dumps(g.run_tick(), ensure_ascii=False, indent=1))
        return 0

    if getattr(args, "hosts_watch", False):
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

    if getattr(args, "hosts_restore", False):
        mon = hostsmonitor.HostsMonitor(mode="threat")
        mon.ensure_baseline()
        print(json.dumps(mon.restore_now("cli"), ensure_ascii=False))
        return 0

    if getattr(args, "hosts_protect", None):
        mon = hostsmonitor.HostsMonitor(mode="threat")
        if args.hosts_protect == "on":
            print(json.dumps(mon.protect_hard(), ensure_ascii=False))
        else:
            mon.unprotect()
            print(json.dumps({"unprotected": True}, ensure_ascii=False))
        return 0

    if getattr(args, "csrss_scan", False):
        shield = csrssshield.CsrssShield()
        rep = shield.scan_once(terminate_fakes=bool(getattr(args, "csrss_kill_fakes", False)),
                               auto_revert=True)
        print(json.dumps(rep, ensure_ascii=False, indent=1))
        return 0 if rep.get("verdict") == "clean" else 1

    if getattr(args, "csrss_rescue", None):
        for f in csrssshield.write_rescue_kit(args.csrss_rescue):
            print(" создан:", f)
        return 0

    return None


# -------------------------------------------------------------------- меню

def guard_menu():
    """Интерактивное меню защиты (hosts + csrss + страж) для пункта 5."""
    from core import hostsmonitor, csrssshield, sysguard
    mon = hostsmonitor.HostsMonitor(mode="threat")
    mon.ensure_baseline()
    while True:
        st = mon.status()
        guard = sysguard.status()
        print("\n=== DeepClean 3.7.7 · Защита системы ===")
        print("hosts:", st["path"])
        print("  снимок:", st["baseline"] or "—",
              "| жёсткая защита:", "вкл" if st["hard_protected"] else "выкл")
        print("страж:", ("работает (pid %s)" % guard.get("pid"))
              if guard.get("running") else "остановлен")
        print("1) Мониторинг hosts (до Ctrl+C)")
        print("2) Восстановить hosts из снимка")
        print("3) Жёсткая защита hosts: вкл / выкл")
        print("4) Проверка csrss + политики + винлокеры")
        print("5) Аварийный набор восстановления (Рабочий стол)")
        print("6) Системный страж: старт / стоп / статус")
        print("7) Полная проверка системы (только чтение)")
        print("0) Назад в главное меню")
        try:
            ch = input("Выбор: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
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
            try:
                on = input("вкл/выкл: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                on = "выкл"
            if on in ("вкл", "в", "on"):
                print("Результат:", json.dumps(mon.protect_hard(),
                                               ensure_ascii=False))
            else:
                mon.unprotect()
                print("Жёсткая защита снята.")
        elif ch == "4":
            shield = csrssshield.CsrssShield()
            rep = shield.scan_once(auto_revert=True)
            print(json.dumps(rep, ensure_ascii=False, indent=1))
            fakes = (rep.get("processes") or {}).get("fake") or []
            if fakes:
                try:
                    ans = input("Завершить фальшивые процессы? "
                                "(да/нет): ").strip().lower()
                except (EOFError, KeyboardInterrupt):
                    ans = "нет"
                if ans in ("да", "д", "y", "yes"):
                    rep2 = shield.scan_once(terminate_fakes=True,
                                            auto_revert=False)
                    print("Завершены pid:",
                          rep2["processes"].get("terminated"))
        elif ch == "5":
            desktop = os.path.join(os.path.expanduser("~"), "Desktop",
                                   "DeepCleanRescue")
            for f in csrssshield.write_rescue_kit(desktop):
                print(" создан:", f)
        elif ch == "6":
            try:
                sub = input("старт/стоп/статус: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                sub = "статус"
            if sub.startswith("старт"):
                print(json.dumps(sysguard.start_background(),
                                 ensure_ascii=False))
            elif sub.startswith("стоп"):
                print(json.dumps(sysguard.stop_background(),
                                 ensure_ascii=False))
            else:
                print(json.dumps(sysguard.status(), ensure_ascii=False,
                                 indent=1))
        elif ch == "7":
            print(json.dumps(sysguard.full_report(), ensure_ascii=False,
                             indent=1))


# ------------------------------------------------------------ точка входа

def main(argv=None):
    """Автономный вход guard_cli.py (парсер + меню)."""
    p = argparse.ArgumentParser(
        prog="guard_cli",
        description="DeepClean 3.7.7 — защита hosts, csrss и системы")
    add_guard_arguments(p)
    p.add_argument("--full", action="store_true",
                   help="полная проверка системы (только чтение)")
    p.add_argument("--menu", action="store_true",
                   help="интерактивное меню защиты")
    args = p.parse_args(argv)
    if args.menu:
        guard_menu()
        return 0
    if args.full:
        from core import sysguard
        print(json.dumps(sysguard.full_report(), ensure_ascii=False, indent=1))
        return 0
    rc = cli_guard_dispatch(args, allow_elevate=False)
    if rc is None:
        p.print_help()
        return 2
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
