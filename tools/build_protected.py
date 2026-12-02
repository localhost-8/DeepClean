"""Совместимая обёртка: весь конвейер сборки перенесён в BUILD.py (главная папка).

v3.7: пользователь попросил «создать отдельный файл в главной папке,
собирающий всё это, и перенести всё связанное со сборкой в главную папку,
где лежит DeepClean.py». Этим файлом стал BUILD.py в корне проекта; эта
обёртка сохраняет привычный запуск tools\\build_protected.py — она просто
передаёт все аргументы новому конвейеру.

Запуск (предпочтительно, из главной папки):
    python BUILD.py [--plan | --onefile | --payload-secret random | …]
Обёртка (для совместимости, те же флаги):
    python tools\\build_protected.py [флаги]
    tools\\build_protected.bat [флаги]

Описание всех этапов конвейера — в докстринге BUILD.py и BUILD_PROTECT.md.
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

# BUILD.py импортируется как модуль из главной папки проекта.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) if False else ROOT)
import BUILD  # noqa: E402


def main(argv=None):
    """Запустить конвейер BUILD.py с теми же аргументами (проброс CLI)."""
    return BUILD.main(argv)


if __name__ == '__main__':
    sys.exit(main())
