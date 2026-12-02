import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import winregapi
from core.app import AppCore
from core.consts import SERVICES_KEY
from core.progress import NullProgress


def svc_state(name):
    """Возвращает человекочитаемое состояние запуска службы по реестру.

    Читает значение Start из раздела Services реестра и возвращает строку
    'авто', 'вручную', 'ОТКЛЮЧЕНА' либо 'не найдена'/'Start=N'
    при нестандартном или отсутствующем значении.
    """
    try:
        start = int(winregapi.query_value(f'{SERVICES_KEY}\\{name}', 'Start') or -1)
    except Exception:
        return 'не найдена'
    return {2: 'авто', 3: 'вручную', 4: 'ОТКЛЮЧЕНА'}.get(start, f'Start={start}')


def main():
    """Точка входа утилиты сводки безопасности системы.

    Проверяет по реестру ключевые настройки (UAC, SmartScreen, RunAsPPL,
    RDP), состояние защитных служб и исключения Defender; с флагом --ports
    выводит количество TCP-листенеров. Возвращает 0 после печати отчёта.
    """
    p = argparse.ArgumentParser(prog='security_status',
                                description='Сводка безопасности: UAC, SmartScreen, Defender, файрвол, порты')
    p.add_argument('--ports', action='store_true', help='показать листенеры')
    args = p.parse_args()
    AppCore(silent=True, progress=NullProgress())
    checks = [
        ('UAC (EnableLUA)', r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'EnableLUA', 1),
        ('SmartScreen', r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer', 'SmartScreenEnabled', 'Warn'),
        ('Защита LSASS (RunAsPPL)', r'HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'RunAsPPL', 1),
        ('RDP выключен (fDenyTSConnections)', r'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server',
         'fDenyTSConnections', 1),
    ]
    for title, key, name, want in checks:
        try:
            cur = winregapi.query_value(key, name)
        except Exception:
            cur = None
        state = 'OK' if cur == want else f'ВНИМАНИЕ: {cur!r} (рекомендуется {want!r})'
        print(f'  {title}: {state}')
    for svc in ('WinDefend', 'WdNisSvc', 'MpsSvc', 'wuauserv', 'SecurityHealthService'):
        print(f'  служба {svc}: {svc_state(svc)}')
    from core.consts import DEFENDER_EXCLUSION_KEYS
    n_excl = 0
    for key, _kind in DEFENDER_EXCLUSION_KEYS:
        try:
            vals = winregapi.enum_values(key) or []
        except Exception:
            vals = []
        for name, _vt, data in vals:
            n_excl += 1
            print(f'  исключение Defender: {str(data)[:80]}')
    if n_excl == 0:
        print('  исключения Defender: нет')
    if args.ports and os.name == 'nt':
        from modules import netports
        rows = netports.tcp_rows()
        listeners = [r for r in rows if r.state == netports.TCP_LISTEN]
        print(f'  листенеров TCP: {len(listeners)} (детали: python tools/audit_ports.py)')
    print('\nлечение: python tools/repair_defense.py --clean или DeepClean M69')
    return 0


if __name__ == '__main__':
    sys.exit(main())
