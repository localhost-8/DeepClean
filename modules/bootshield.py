"""Буткиты и руткиты: Secure Boot, BCD, EFI, fileless, службы (M92, v3.8.7).

Детектирующий модуль (по ТЗ: обнаружение, а не воспроизведение). Без
собственных драйверов и записи в прошивку — только чтение и отчёты.
Пять доменов проверки:

1. SECURE BOOT: состояние UEFISecureBootEnabled — выключенный Secure Boot
   является главным фактором риска UEFI-буткитов (BlackLotus, Bootkitty).
2. ФЛАГИ BCD (bcdedit /enum {current}, только чтение): testsigning Yes /
   nointegritychecks Yes — отключение проверки подписи ядра используют
   руткиты и BYOVD-атаки.
3. FILELESS-СТЕЙДЖЕР в автозапуске: powershell с КОМБИНАЦИЕЙ признаков
   (encoded + скрытое окно + -nop) — так стартуют r77-подобные безфайловые
   руткиты (сами мьютексы r77 не публикуются — проверяем структурный
   артефакт, не хэш).
4. СЛУЖБЫ-ДРАЙВЕРЫ: имена/пути служб, совпавшие с IOC-маркерами руткит-
   семейств базы threatdb (r77, Necurs, BlackLotus, Bootkitty,
   CosmicStrand, TrickBoot, MosaicRegressor); аномалии драйверов
   (нет файла, не в системном каталоге) — домен M66, здесь не дублируется.
5. EFI-РАЗДЕЛ: нестандартные .efi-загрузчики в <SystemDrive>\\EFI —
   буткиты подменяют/добавляют загрузочные файлы.

Честные ограничения (печатаются в отчёте): прошивку UEFI/PSP из работающей
ОС проверить НЕЛЬЗЯ — для firmware-семейств (BlackLotus, CosmicStrand,
TrickBoot, MosaicRegressor) требуются офлайн-анализ прошивки и обновления
вендора; для fileless-руткитов класса r77 косвенный признак — fileless-
стейджер автозапуска (домен 3). Вердикт всегда за пользователем: все
находки report, ничего не удаляется и не патчится.
"""

import os
import re
import subprocess
import time

from core import fs, threatdb, winapi, winregapi
from core.consts import RUN_KEYS, SERVICES_KEY
from core.model import Finding

NT = winapi.NT
SECUREBOOT_KEY = r'HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State'
MAX_SERVICES = 20000
MAX_EFI_FINDINGS = 40
KNOWN_EFI_STEMS = ('bootx64', 'bootia32', 'bootarm', 'boot', 'bootmgfw', 'bootmgr',
                   'shimx64', 'shimia32', 'grubx64', 'grubia32', 'memtest', 'shellx64',
                   'shell', 'kd_', 'hpqboot', 'diags')


def _bcd_text():
    """Текст `bcdedit /enum {current}` (только чтение; вне NT — '')."""
    if not NT:
        return ''
    try:
        p = subprocess.run(['bcdedit', '/enum', '{current}'], capture_output=True,
                           text=True, timeout=20)
        return p.stdout or ''
    except Exception:
        return ''


def parse_bcd_flags(text):
    """Опасные флаги загрузки в выводе bcdedit: [(флаг, значение)].

    Чистая функция — тестируется на синтетическом тексте: testsigning Yes,
    nointegritychecks Yes, hypervisorlaunchtype Off (последний — риск для
    VBS/HVCI, снижающих поверхность руткитов).
    """
    out = []
    for m in re.finditer(r'^\s*(testsigning|nointegritychecks|hypervisorlaunchtype)\s+'
                         r'(yes|on|off)\s*$', str(text), re.I | re.M):
        flag, val = m.group(1).lower(), m.group(2).lower()
        if val in ('yes', 'on') or (flag == 'hypervisorlaunchtype' and val == 'off'):
            out.append((flag, val))
    return out


def _known_efi(name):
    """Известный (вендорский/стандартный) стем EFI-загрузчика?"""
    stem = os.path.splitext(os.path.basename(str(name)))[0].lower()
    return stem.startswith(KNOWN_EFI_STEMS)


def _check_secure_boot(out, m):
    """Домен 1: состояние Secure Boot (реестр, только чтение)."""
    try:
        raw = winregapi.query_value(SECUREBOOT_KEY, 'UEFISecureBootEnabled')
        sb = int(raw) if raw is not None else 1
    except Exception:
        return
    if sb == 0:
        out.append(Finding(
            module=m, kind='boot', target='Secure Boot', name='Secure Boot',
            risk='medium', action='report',
            detail='Secure Boot ВЫКЛЮЧЕН — фактор риска UEFI-буткитов (BlackLotus, '
                   'Bootkitty используют уязвимости загрузки). Включите Secure Boot '
                   'в UEFI/BIOS и обновите прошивку вендора'))


def _check_bcd(out, m):
    """Домен 2: опасные флаги BCD (bcdedit только читается)."""
    for flag, val in parse_bcd_flags(_bcd_text()):
        out.append(Finding(
            module=m, kind='boot', target=flag, name=flag, risk='medium', action='report',
            extra={'flag': flag, 'value': val},
            detail=f'флаг загрузки {flag}={val}: проверка подписи ядра '
                   'ослаблена/выключена — типичное требование руткитов и BYOVD. '
                   f'Верните значение по умолчанию (bcdedit /deletevalue {flag}, '
                   'от администратора), если не включали сознательно'))


def _check_fileless_stagers(out, m):
    """Домен 3: fileless-стейджер в автозапуске (комбинация признаков)."""
    for key in RUN_KEYS:
        try:
            vals = winregapi.enum_values(key) or []
        except Exception:
            continue
        for item in vals:
            if len(item) < 3:
                continue
            name, cmd = str(item[0]), str(item[2])
            hit, why = threatdb.encoded_ps(cmd)
            if hit and len(why.split(',')) >= 2:
                out.append(Finding(
                    module=m, kind='autostart', target=f'{key}\\{name}', name=name,
                    risk='high', action='report', extra={'cmd': cmd, 'marks': why},
                    detail=f'fileless-стейджер в автозапуске (в стиле r77): powershell '
                           f'с комбинацией ({why}). Команда: {cmd[:140]}. '
                           'Encoded+скрытое окно в автозапуске почти всегда стейджер — '
                           'проверьте источник и уберите запись'))


def _check_rootkit_services(out, m):
    """Домен 4: службы/драйверы с IOC-маркерами руткит-семейств."""
    try:
        services = winregapi.enum_keys(SERVICES_KEY) or []
    except Exception:
        return
    for svc in services[:MAX_SERVICES]:
        key2 = f'{SERVICES_KEY}\\{svc}'
        img = ''
        for val in ('ImagePath', 'ServiceDll'):
            try:
                img = str(winregapi.query_value(key2, val) or '')
            except Exception:
                continue
            if img:
                break
        for fam, ev in threatdb.match_file(svc, img).items():
            info = threatdb.FAMILIES[fam]
            if info['cat'] != 'rootkit':
                continue
            proof = '; '.join(f'{t}: {mk}' for t, mk, _w in ev)
            out.append(Finding(
                module=m, kind='svc', target=svc, name=svc, risk='high', action='report',
                extra={'family': fam, 'image': img},
                detail=f'признак руткит-семейства {info["title"]}: {proof}. '
                       f'Служба {svc}, образ: {img[:100]}. '
                       f'{info.get("notes", "")}'.strip()))
            break


def _plain_path(p):
    """Убрать verbatim-префикс пути: обе стороны relpath — в одной форме.

    Фикс 3.8.7 (t_bootshield_module): os.walk идёт по fs.long_path (пути
    вида «\\\\?\\C:\\...»), а старт efi — обычный «C:\\...»: ntpath.relpath
    считает их РАЗНЫМИ монтированиями и на настоящей Windows падает
    ValueError «path is on mount '\\\\?\\C:', start on mount 'C:'».
    UNC-форма «\\\\?\\UNC\\server» приводится к «\\\\server». На
    не-Windows префиксов нет — путь возвращается как есть.
    """
    s = str(p)
    if s.startswith('\\\\?\\UNC\\'):
        return '\\\\' + s[8:]
    if s.startswith('\\\\?\\'):
        return s[4:]
    return s


def _check_efi(out, app, m):
    """Домен 5: нестандартные загрузочные .efi в EFI-разделе."""
    env = app.expander.build()['env']
    drive = (env.get('SYSTEMDRIVE') or 'C:').rstrip('\\') or 'C:'
    efi = os.path.join(drive + os.sep, 'EFI')
    efi_long = fs.long_path(efi)
    if not os.path.isdir(efi_long):
        return
    found = 0
    try:
        for dirpath, dirs, files in os.walk(efi_long):
            dirs[:] = dirs[:64]
            depth = os.path.relpath(_plain_path(dirpath), _plain_path(efi)).count(os.sep)
            if depth >= 3:
                dirs[:] = []
            for fn in files:
                if found >= MAX_EFI_FINDINGS:
                    return
                if not fn.lower().endswith('.efi') or _known_efi(fn):
                    continue
                found += 1
                out.append(Finding(
                    module=m, kind='file', target=os.path.join(dirpath, fn), name=fn,
                    risk='medium', action='report',
                    detail=f'нестандартный загрузочный EFI-файл: {fn} — буткиты живут '
                           'в EFI-разделе (сравните с исходным образом системы; '
                           'проверьте дату изменения и подпись файла)'))
    except OSError:
        return


def scan_boot_shield(app):
    """Найти признаки буткитов/руткитов и вернуть list[Finding] (M92).

    Только чтение и отчёты (report): Secure Boot, BCD-флаги, fileless-
    стейджеры, руткит-службы, EFI-раздел. При пустом итоге печатает честное
    ограничение проверки (прошивка из ОС не верифицируется).
    """
    m = 'M92'
    out = []
    _check_secure_boot(out, m)
    _check_bcd(out, m)
    _check_fileless_stagers(out, m)
    _check_rootkit_services(out, m)
    _check_efi(out, app, m)
    if not out:
        out.append(Finding(
            module=m, kind='report', target='boot_shield', name='Буткиты/руткиты',
            action='report',
            detail='проверено: Secure Boot, флаги BCD, fileless-автозапуск, службы-'
                   'драйверы, EFI-раздел — признаков не найдено. ОГРАНИЧЕНИЕ: прошивку '
                   'UEFI/PSP (BlackLotus, CosmicStrand, TrickBoot, MosaicRegressor) из '
                   'работающей ОС проверить нельзя — обновите прошивку вендора и '
                   'проверьте офлайн-утилитами производителя'))
    return out
