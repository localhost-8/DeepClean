"""M81 — инвентаризация системы: профили, учётные записи, драйверы, сертификаты.

Собирает полный профиль системы для анализа и отчёта (action='report'):
- ОС: версия/сборка/издание, ЦП, RAM (GlobalMemoryStatusEx), диски;
- активные профили пользователей (реестр ProfileList) + размеры пользовательских данных;
- локальные учётные записи (NetUserEnum, нативно) + гостевые;
- драйверы (реестр служб, *.sys): количество, битые пути, крупнейшие;
- хранилища сертификатов (crypt32): ROOT/CA/MY, истёкшие и истекающие;
- установленные браузеры, UWP-приложения.

Ничего не изменяет и не удаляет.
"""

import ctypes
import os
import time

from core import expander, fs, winapi, winregapi
from core.consts import (BROWSER_ROOTS, CERT_EXPIRY_SOON_DAYS, CERT_STORES, FIREFOX_BROWSERS,
                         MAX_INVENTORY_DRIVERS, SERVICES_KEY)
from core.model import Finding, human_size

NT = winapi.NT
USER_DATA_DIRS = ('Desktop', 'Documents', 'Downloads')


# v3.7.6: все ctypes-структуры вынесены на уровень модуля — повторные
# объявления подклассов Structure внутри функций на Python 3.14 вызывают
# access violation в ctypes._layout.get_layout.
class _MEMORYSTATUSEX(ctypes.Structure):
    """Структура GlobalMemoryStatusEx: загрузка и объёмы памяти.

    Перед вызовом в dwLength записывается sizeof структуры; после
    успешного вызова ullTotalPhys/ullAvailPhys дают полный и
    доступный объём физической RAM в байтах.
    """
    _fields_ = [('dwLength', ctypes.c_ulong), ('dwMemoryLoad', ctypes.c_ulong),
                ('ullTotalPhys', ctypes.c_ulonglong), ('ullAvailPhys', ctypes.c_ulonglong),
                ('ullTotalPageFile', ctypes.c_ulonglong), ('ullAvailPageFile', ctypes.c_ulonglong),
                ('ullTotalVirtual', ctypes.c_ulonglong), ('ullAvailVirtual', ctypes.c_ulonglong),
                ('ullAvailExtendedVirtual', ctypes.c_ulonglong)]


class _FILETIME(ctypes.Structure):
    """Структура FILETIME: 64-битное время в полях младших/старших 32 бит.

    Значение — число 100-наносекундных интервалов с 1601-01-01;
    полное число тактов собирается как dwHighDateTime << 32 |
    dwLowDateTime и конвертируется filetime_to_unix.
    """
    _fields_ = [('dwLowDateTime', ctypes.c_ulong), ('dwHighDateTime', ctypes.c_ulong)]


class _SIMPLE_BLOB(ctypes.Structure):
    """CRYPT_INTEGER_BLOB: указатель на данные и их длина.

    cbData задаёт размер в байтах, pbData — адрес буфера; используется
    для серийных номеров и имён издателя/субъекта сертификата.
    """
    _fields_ = [('cbData', ctypes.c_ulong), ('pbData', ctypes.c_void_p)]


class _ALG_ID(ctypes.Structure):
    """CRYPT_ALGORITHM_IDENTIFIER: OID алгоритма и его параметры.

    pszObjId указывает на строку OID алгоритма подписи, Parameters —
    вложенный BLOB с закодированными параметрами алгоритма.
    """
    _fields_ = [('pszObjId', ctypes.c_void_p), ('Parameters', _SIMPLE_BLOB)]


class _CERT_INFO(ctypes.Structure):
    """Усечённый CERT_INFO: серийный номер, издатель, сроки действия.

    Описаны только поля, нужные для проверки NotBefore/NotAfter;
    фактическое содержимое читается по указателям из SIMPLE_BLOB.
    """
    _fields_ = [('dwVersion', ctypes.c_ulong), ('SerialNumber', _SIMPLE_BLOB),
                ('SignatureAlgorithm', _ALG_ID), ('Issuer', _SIMPLE_BLOB), ('Subject', _SIMPLE_BLOB),
                ('NotBefore', _FILETIME), ('NotAfter', _FILETIME)]


class _CERT_CONTEXT(ctypes.Structure):
    """CERT_CONTEXT: закодированный сертификат и ссылка на CERT_INFO.

    pbCertEncoded/cbCertEncoded — DER-блоб сертификата, pCertInfo —
    указатель на CERT_INFO, по которому читаются сроки действия.
    """
    _fields_ = [('dwCertEncodingType', ctypes.c_ulong), ('pbCertEncoded', ctypes.c_void_p),
                ('cbCertEncoded', ctypes.c_ulong), ('pCertInfo', ctypes.c_void_p),
                ('hCertStore', ctypes.c_void_p)]


def filetime_to_unix(ft):
    """Перевести FILETIME Windows в метку времени Unix (секунды).

    64-битное значение собирается из полей dwHighDateTime/dwLowDateTime
    и пересчитывается от эпохи 1601 года; неположительные значения
    дают 0.0.
    """
    raw = (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)
    if raw <= 0:
        return 0.0
    return raw / 10 ** 7 - 11644473600


def os_info(app):
    """Собрать сводку ОС: версия, сборка, издание, ЦП и RAM.

    Данные берутся из реестра (CurrentVersion, CentralProcessor), RAM —
    через GlobalMemoryStatusEx. Возвращает словарь; вне Windows поля
    пустые, кроме нулевых ram_total/ram_avail.
    """
    info = {'os': '', 'build': '', 'edition': '', 'cpu': '', 'ram_total': 0, 'ram_avail': 0}
    if not NT:
        return info
    key = r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    info['os'] = winregapi.query_value(key, 'ProductName') or 'Windows'
    ver = winregapi.query_value(key, 'DisplayVersion') or ''
    build = winregapi.query_value(key, 'CurrentBuild') or ''
    ubr = winregapi.query_value(key, 'UBR') or ''
    info['build'] = (str(ver) + ' ' if ver else '') + (f'build {build}.{ubr}' if build else '')
    info['edition'] = winregapi.query_value(key, 'EditionID') or ''
    info['cpu'] = winregapi.query_value(r'HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0',
                                        'ProcessorNameString') or ''
    try:
        st = _MEMORYSTATUSEX()
        st.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
        if winapi.kernel32.GlobalMemoryStatusEx(ctypes.byref(st)):
            info['ram_total'] = st.ullTotalPhys
            info['ram_avail'] = st.ullAvailPhys
    except Exception:
        pass
    return info


def profiles_info(app):
    """Профили + размеры ключевых пользовательских папок.

    Для каждого профиля из реестра собирает SID, путь и флаг загрузки;
    для существующих папок из USER_DATA_DIRS считает размер и число
    файлов (глубина до 6, дедлайн 10 c на папку).
    """
    out = []
    for pr in expander.profiles_from_registry(app.admin):
        rec = {'sid': pr.get('sid', ''), 'path': pr.get('path', ''), 'loaded': bool(pr.get('loaded')),
               'dirs': {}}
        for d in USER_DATA_DIRS:
            p = os.path.join(pr['path'], d)
            if os.path.isdir(fs.long_path(p)):
                size, files, _dirs, _tr = fs.dir_size(p, deadline=time.monotonic() + 10, max_depth=6)
                rec['dirs'][d] = (size, files)
        out.append(rec)
    return out


def local_users(app):
    """Локальные учётные записи через NetUserEnum (нативно).

    Читает уровень 0 (только имена) из netapi32; буфер освобождается
    через NetApiBufferFree. Вне Windows или при недоступном netapi32
    возвращает пустой список.
    """
    if not NT or winapi.netapi32 is None:
        return []
    users = []
    try:
        n = winapi.netapi32
        n.NetUserEnum.restype = ctypes.c_long
        n.NetUserEnum.argtypes = [ctypes.c_wchar_p, ctypes.c_ulong, ctypes.c_ulong,
                                  ctypes.POINTER(ctypes.c_void_p), ctypes.c_ulong,
                                  ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong),
                                  ctypes.POINTER(ctypes.c_ulong)]
        buf = ctypes.c_void_p()
        read = ctypes.c_ulong()
        total = ctypes.c_ulong()
        resume = ctypes.c_ulong()
        rc = n.NetUserEnum(None, 0, 0, ctypes.byref(buf), 8192, ctypes.byref(read),
                           ctypes.byref(total), ctypes.byref(resume))
        if rc == 0 and buf.value:
            try:
                arr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_wchar_p))
                for i in range(read.value):
                    if arr[i]:
                        users.append(arr[i])
            finally:
                n.NetApiBufferFree.argtypes = [ctypes.c_void_p]
                n.NetApiBufferFree(buf)
    except Exception:
        pass
    return users


def drivers_info(app, limit=MAX_INVENTORY_DRIVERS):
    """Драйверы из реестра служб (*.sys).

    Перебирает подключи SERVICES_KEY до limit записей, для каждого .sys
    берёт ImagePath и тип запуска Start, считает размер и отмечает
    отсутствующие на диске. Возвращает (список, отсортированный по
    убыванию размера, число битых путей).
    """
    out = []
    broken = 0
    if not NT:
        return out, 0
    for name in (winregapi.enum_keys(SERVICES_KEY) or []):
        if len(out) >= limit:
            break
        key = SERVICES_KEY + '\\' + name
        try:
            img = winregapi.query_value(key, 'ImagePath') or ''
            start = winregapi.query_value(key, 'Start')
        except Exception:
            continue
        if not img:
            continue
        img = os.path.expandvars(img)
        p = img.replace('\\??\\', '')
        if not p.lower().endswith('.sys'):
            continue
        size = fs.fsize(p)
        if p and not os.path.isfile(fs.long_path(p)) and not fs.exists(p):
            broken += 1
        out.append({'name': name, 'path': p, 'start': start, 'size': size})
    out.sort(key=lambda d: -d['size'])
    return out, broken


def certificates_info(app):
    """Хранилища сертификатов: количество, истёкшие/истекающие (MY/ROOT/CA).

    Через crypt32 перебирает до 10000 сертификатов на хранилище и
    сравнивает NotAfter с текущим временем и CERT_EXPIRY_SOON_DAYS;
    при недоступном crypt32 возвращает словарь с ключом 'error'.
    """
    if not NT or winapi.crypt32 is None:
        return {'error': 'crypt32 недоступен'}
    c = winapi.crypt32
    try:
        c.CertOpenSystemStoreW.restype = ctypes.c_void_p
        c.CertOpenSystemStoreW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        c.CertEnumCertificatesInStore.restype = ctypes.c_void_p
        c.CertEnumCertificatesInStore.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        c.CertCloseStore.restype = ctypes.c_int
        c.CertCloseStore.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    except AttributeError:
        return {'error': 'API crypt32 недоступен'}

    result = {}
    now = time.time()
    soon = now + CERT_EXPIRY_SOON_DAYS * 86400
    for store in CERT_STORES:
        h = c.CertOpenSystemStoreW(None, store)
        if not h:
            result[store] = {'count': 0}
            continue
        count = 0
        expired = 0
        expiring = []
        try:
            ctx = c.CertEnumCertificatesInStore(h, None)
            while ctx and count < 10000:
                count += 1
                try:
                    ctx_s = ctypes.cast(ctx, ctypes.POINTER(_CERT_CONTEXT)).contents
                    if ctx_s.pCertInfo:
                        ci = ctypes.cast(ctx_s.pCertInfo, ctypes.POINTER(_CERT_INFO)).contents
                        not_after = filetime_to_unix(ci.NotAfter)
                        if not_after and not_after < now:
                            expired += 1
                        elif not_after and not_after < soon and store == 'MY':
                            if len(expiring) < 20:
                                expiring.append(time.strftime('%Y-%m-%d', time.localtime(not_after)))
                except Exception:
                    pass
                ctx = c.CertEnumCertificatesInStore(h, ctx)
        finally:
            c.CertCloseStore(h, 0)
        result[store] = {'count': count, 'expired': expired, 'expiring_soon': expiring}
    return result


def browsers_info(app):
    """Определить установленные браузеры по каталогам профилей.

    Chromium-браеры ищутся в LOCALAPPDATA по BROWSER_ROOTS,
    Firefox-семейство — в APPDATA по FIREFOX_BROWSERS. Возвращает
    список имён без дубликатов.
    """
    out = []
    env = app.expander.build()['env']
    local = env.get('LOCALAPPDATA', '')
    roaming = env.get('APPDATA', '')
    if local:
        for root, name in BROWSER_ROOTS.items():
            p = os.path.join(local, *root.split('/'))
            if os.path.isdir(fs.long_path(p)):
                out.append(name)
    if roaming:
        for root, name in FIREFOX_BROWSERS:
            p = os.path.join(roaming, *root.split('/'))
            if os.path.isdir(fs.long_path(p)):
                out.append(name)
    seen = set()
    return [b for b in out if not (b in seen or seen.add(b))]


def uwp_count(app):
    """Посчитать количество UWP-приложений через core.appx.

    Только под админом и в Windows; при ошибке или отсутствии прав
    возвращает None (в отчёте поле скрывается).
    """
    if not NT or not app.admin:
        return None
    try:
        from core import appx
        return len(appx.list_appx())
    except Exception:
        return None


def scan_inventory(app):
    """Собрать инвентаризацию системы и вернуть список Finding (M81, report).

    Формирует сводку (ОС/ЦП/RAM/профили/учётки/драйверы/браузеры),
    отмечает гостевые учётки, осиротевшие профили, битые драйверы,
    истёкшие/истекающие сертификаты и крупнейшие драйверы. Модуль
    ничего не изменяет — все находки только action='report'.
    """
    m = 'M81'
    out = []
    if not NT:
        return out
    info = os_info(app)
    profs = profiles_info(app)
    users = local_users(app)
    drivers, broken = drivers_info(app)
    certs = certificates_info(app)
    browsers = browsers_info(app)
    uwps = uwp_count(app)

    out.append(Finding(
        module=m, kind='inv_summary', target='system', name='Инвентаризация системы',
        action='report', count=len(profs),
        detail=(f'{info["os"]} {info["edition"]} ({info["build"]}) · ЦП: {info["cpu"][:48]} · '
                f'RAM: {human_size(info["ram_total"])} (свободно {human_size(info["ram_avail"])}) · '
                f'профилей: {len(profs)} (активных {sum(1 for p in profs if p["loaded"])}) · '
                f'учёток: {len(users)} · драйверов: {len(drivers)} (битых: {broken}) · '
                f'браузеров: {len(browsers)}' + (f' · UWP: {uwps}' if uwps is not None else ''))))

    guest = [u for u in users if u.lower() in ('гость', 'guest')]
    if guest:
        out.append(Finding(module=m, kind='inv_account', target='Guest', name='Гостевая учётка',
                           risk='low', action='report',
                           detail='гостевая учётная запись существует (M55 — проверка включена)'))

    orphan = 0
    try:
        from core.expander import leftover_profile_dirs
        orphan = len(leftover_profile_dirs(app.admin))
    except Exception:
        pass
    if orphan:
        out.append(Finding(module=m, kind='inv_profile', target='profiles', name='Осиротевшие профили',
                           risk='medium', action='report',
                           detail=f'{orphan} каталогов профилей без учётных записей (M31)'))

    if broken:
        out.append(Finding(module=m, kind='inv_driver', target='drivers', name='Битые драйверы',
                           risk='medium', action='report',
                           detail=f'{broken} служб-драйверов ссылаются на несуществующие файлы (M33/M45)'))

    if isinstance(certs, dict) and 'error' not in certs:
        for store, rec in certs.items():
            if rec.get('expired'):
                out.append(Finding(module=m, kind='inv_cert', target='cert:' + store,
                                   name=f'Сертификаты {store}', risk='low', action='report',
                                   detail=f"{rec['count']} сертификатов, истёкших: {rec['expired']}"))
            if rec.get('expiring_soon'):
                out.append(Finding(module=m, kind='inv_cert', target='cert:' + store + ':soon',
                                   name=f'Сертификаты {store} истекают', risk='low', action='report',
                                   detail='истекают в течение 30 дней: ' + ', '.join(rec['expiring_soon'][:10])))

    top_drv = [d for d in drivers if d['size'] > 20 * 2 ** 20][:5]
    for d in top_drv:
        out.append(Finding(module=m, kind='inv_driver_big', target=d['path'], name=d['name'],
                           size=d['size'], action='report',
                           detail=f'крупный драйвер: {human_size(d["size"])}'))
    return out


def build_report(app):
    """Собрать полный словарь инвентаризации для CLI/экспорта.

    Возвращает секции os/profiles/users/drivers/certificates/browsers/uwp
    без преобразований (drivers — кортеж (список, битые)).
    """
    return {
        'os': os_info(app),
        'profiles': profiles_info(app),
        'users': local_users(app),
        'drivers': drivers_info(app),
        'certificates': certificates_info(app),
        'browsers': browsers_info(app),
        'uwp': uwp_count(app),
    }


def print_inventory_report(app, out_path=None):
    """Напечатать человекочитаемый отчёт инвентаризации в консоль.

    Выводит ОС, ЦП, RAM, диски с типами и загрузкой, профили, учётки,
    драйверы, хранилища сертификатов и браузеры; при заданном out_path
    экспортирует JSON через _export. Возвращает 0.
    """
    rep = build_report(app)
    if not NT:
        print('\nИнвентаризация доступна только в Windows.')
        return 0
    info = rep['os']
    print('\n=== DeepClean: инвентаризация системы ===')
    print(f'ОС: {info["os"]} {info["edition"]} ({info["build"]})')
    print(f'ЦП: {info["cpu"]}')
    print(f'RAM: {human_size(info["ram_total"])} (свободно {human_size(info["ram_avail"])})')
    print('\nДиски:')
    for d in expander.logical_drives():
        try:
            u = __import__('shutil').disk_usage(d)
            pct = u.used * 100 // u.total if u.total else 0
            print(f'  {d} [{expander.drive_type(d)}]: {human_size(u.total)}, занято {pct}% '
                  f'(свободно {human_size(u.free)})')
        except OSError:
            continue

    print('\nПрофили пользователей:')
    for p in rep['profiles']:
        state = 'активен' if p['loaded'] else 'выгружен'
        print(f'  · {p["sid"]}: {p["path"]} [{state}]')
        for d, (size, files) in p['dirs'].items():
            print(f'      {d}: {human_size(size)}, {files} файлов')

    print('\nУчётные записи: ' + (', '.join(rep['users']) or 'не определены (нет прав)'))
    print(f'Драйверы: {len(rep["drivers"][0])} (битых путей: {rep["drivers"][1]})')
    for d in rep['drivers'][0][:10]:
        print(f'  · {d["name"]}: {human_size(d["size"])}  {d["path"][:70]}')

    certs = rep['certificates']
    if isinstance(certs, dict) and 'error' not in certs:
        print('\nХранилища сертификатов:')
        for store, rec in certs.items():
            line = f'  · {store}: {rec.get("count", 0)}'
            if rec.get('expired'):
                line += f', истёкших: {rec["expired"]}'
            if rec.get('expiring_soon'):
                line += f', истекают: {", ".join(rec["expiring_soon"][:5])}'
            print(line)
    else:
        print('\nХранилища сертификатов: недоступны')

    print(f'\nУстановленные браузеры: {", ".join(rep["browsers"]) or "-"}')
    if rep['uwp'] is not None:
        print(f'UWP-приложений: {rep["uwp"]}')
    print('\nОсиротевшие профили проверяет M31, гостевые учётки — M55, дубли драйверов — M42.')
    if out_path:
        _export(rep, out_path)
        print('Экспорт JSON: ' + str(out_path))
    return 0


def _export(rep, path):
    """Сохранить отчёт инвентаризации в JSON (UTF-8, ensure_ascii=False).

    Кортеж drivers разворачивается в список и drivers_broken, объёмы
    RAM приводятся к строкам; default=str страхует сериализацию.
    Возвращает записанный путь.
    """
    import json
    drivers, broken = rep['drivers']
    data = dict(rep)
    data['drivers'] = drivers
    data['drivers_broken'] = broken
    data['os']['ram_total'] = str(data['os']['ram_total'])
    data['os']['ram_avail'] = str(data['os']['ram_avail'])
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=1, default=str)
    return path
