# -*- coding: utf-8 -*-
"""
guard_cli.py — автономный CLI защиты DeepClean 3.7.7 (тонкая обёртка).

Реализация — в core/guardcli.py: она используется основным CLI DeepClean.py
и компилируется в единый EXE вместе со всем проектом. Этот файл — удобство
запуска из папки исходников; в EXE он не входит и не нужен.

Запуск из корня проекта (рядом с папкой core):

    python guard_cli.py --csrss-scan            проверка csrss/политик/винлокеров
    python guard_cli.py --csrss-rescue RESCUE   аварийный набор (Safe Mode)
    python guard_cli.py --hosts-watch           мониторинг hosts (до Ctrl+C)
    python guard_cli.py --hosts-restore         восстановить hosts
    python guard_cli.py --hosts-protect on      жёсткая защита hosts (on|off)
    python guard_cli.py --guard-start           системный страж (фон)
    python guard_cli.py --guard-status           статус стража
    python guard_cli.py --guard-stop            остановить стража
    python guard_cli.py --full                   полная проверка (только чтение)
    python guard_cli.py --menu                   интерактивное меню
"""
from core.guardcli import guard_menu, main  # noqa: F401 (guard_menu — для API)

if __name__ == "__main__":
    raise SystemExit(main())
