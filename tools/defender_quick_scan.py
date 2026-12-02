import argparse
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import hardening


def main():
    """Точка входа утилиты defender_quick_scan.py.

    Ищет MpCmdRun.exe через hardening.defender_cmd_candidates()
    и запускает быструю (по --full — полную) проверку Windows
    Defender, не отключая его. Возвращает код MpCmdRun (0 — угроз
    нет), 2 — если MpCmdRun не найден, 5 — при таймауте (4 часа)
    или ошибке запуска. Запуск: python tools/defender_quick_scan.py [--full].
    """
    p = argparse.ArgumentParser(prog='defender_quick_scan',
                                description='Быстрая проверка Windows Defender (MpCmdRun). Defender используется, не отключается.')
    p.add_argument('--full', action='store_true', help='полная проверка вместо быстрой')
    args = p.parse_args()
    cands = hardening.defender_cmd_candidates()
    if not cands:
        print('MpCmdRun.exe не найден (Defender не установлен или путь недоступен)')
        return 2
    mpcmd = cands[0]
    scan_type = '2' if args.full else '1'
    print(f'Запуск проверки Defender ({"полная" if args.full else "быстрая"})...')
    print('  ' + mpcmd)
    try:
        r = subprocess.run([mpcmd, '-Scan', '-ScanType', scan_type], timeout=14400,
                           creationflags=0x08000000 if os.name == 'nt' else 0)
        print('код возврата:', r.returncode, '(0 = угроз не найдено)')
        return r.returncode
    except subprocess.TimeoutExpired:
        print('превышено время ожидания (4 часа)')
        return 5
    except OSError as e:
        print('ошибка запуска:', e)
        return 5


if __name__ == '__main__':
    sys.exit(main())
