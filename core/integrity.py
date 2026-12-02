import hashlib
import json
import os
import sys
import zipfile

MANIFEST = 'SHA256SUMS.json'
# Каталоги, никогда не попадающие в манифест целостности: кэши, репозиторий,
# runtime-состояние программы и ВЫХОДНЫЕ каталоги конвейера сборки (их
# содержимое меняется при каждой сборке и удаляется уборкой — хэшировать
# их нельзя, иначе --verify-integrity ложно сообщает «отсутствует»).
SKIP_DIRS = {'__pycache__', '.git', '.pytest_cache', 'quarantine', 'Reports', 'logs',
             'build_stage', 'build_stage_test', 'build_nuitka', 'dist_protected',
             'dist_protected_test', 'dist_r2_audit', 'build'}
# Файлы вне манифеста по имени: привязка дерева сборки к машине (v3.8.14)
# создаётся ЛОКАЛЬНО на машине сборки и в перенос проекта не входит.
SKIP_NAMES = {'build_machine.key'}


def sha256_file(path):
    """Посчитать SHA-256 файла path блоками по 256 КБ.

    Возвращает hex-дайджест; при ошибке доступа (OSError) — пустую строку.
    """
    h = hashlib.sha256()
    try:
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(262144), b''):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ''


def iter_files(root, include_pyc=False):
    """Итератор файлов проекта с относительными путями для манифеста целостности.

    Пропускает SKIP_DIRS (__pycache__, .git, quarantine и др.), сам манифест,
    логи/базы/архивы, .pyc (если не include_pyc) и tests/sandbox. Разделители
    путей нормализуются в '/'. yield'ит пары (rel, full).
    """
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = os.path.basename(dirpath)
        if base in SKIP_DIRS:
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if fn == MANIFEST or fn == 'build_log.txt' or fn == 'deepclean_disk.dat' or fn.endswith(('.log', '.db', '.zip', '.pyz')):
                continue
            if fn in SKIP_NAMES:
                continue
            if fn.endswith('.pyc') and not include_pyc:
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace('\\', '/')
            if rel.startswith('tests/sandbox'):
                continue
            yield rel, full


def build_manifest(root, include_pyc=False):
    """Построить SHA256SUMS.json с хэшами всех файлов проекта в root.

    Обходит iter_files, считает SHA-256 каждого файла и пишет манифест в UTF-8
    (ensure_ascii=False, indent=1, sort_keys=True). Возвращает число файлов в манифесте.
    """
    out = {}
    for rel, full in iter_files(root, include_pyc):
        d = sha256_file(full)
        if d:
            out[rel] = d
    with open(os.path.join(root, MANIFEST), 'w', encoding='utf-8') as f:
        json.dump(out, f, ensure_ascii=False, indent=1, sort_keys=True)
    return len(out)


def _check_map(manifest, read_fn):
    """Сверить хэши манифеста с фактическими через read_fn(rel)->digest|None.

    Возвращает (число проверенных, список проблем): 'отсутствует: rel' при None
    и 'изменён: rel' при несовпадении хэша.
    """
    problems = []
    checked = 0
    for rel, want in manifest.items():
        got = read_fn(rel)
        checked += 1
        if got is None:
            problems.append(f'отсутствует: {rel}')
        elif got != want:
            problems.append(f'изменён: {rel}')
    return checked, problems


def verify_root(root):
    """Проверить целостность файлов в root по манифесту SHA256SUMS.json.

    Возвращает None, если манифеста нет; (0, ['манифест повреждён']) при ошибке
    чтения JSON; иначе результат _check_map. Внутренняя read() считает хэш файла
    с нормализацией '/' в разделитель ОС.
    """
    p = os.path.join(root, MANIFEST)
    if not os.path.isfile(p):
        return None
    try:
        with open(p, 'r', encoding='utf-8') as f:
            manifest = json.load(f)
    except (OSError, ValueError):
        return 0, ['манифест повреждён']
    base = os.path.dirname(p)

    def read(rel):
        """Прочитать файл манифеста rel и вернуть его SHA-256 либо None.

        Пути '/' преобразуются в разделитель ОС; отсутствие файла — None.
        """
        fp = os.path.join(base, rel.replace('/', os.sep))
        if not os.path.isfile(fp):
            return None
        return sha256_file(fp)

    return _check_map(manifest, read)


def verify_zip(zf):
    """Сверить хэши файлов внутри открытого zip-архива zf по манифесту.

    v3.7.6: имена записей в zip-архиве ВСЕГДА разделяются '/' (формат ZIP
    не знает os.sep) — прежняя нормализация rel.replace('/', os.sep) на
    Windows превращала 'core/app.pyc' в 'core\\app.pyc', имя не находилось
    в архиве и --verify-integrity ложно сообщал «отсутствует: ВСЁ» с
    кодом возврата 3 (провал t_build_dist_obfuscated на Windows).
    Возвращает None (манифеста нет), (0, [...]) либо результат _check_map.
    """
    try:
        names = set(zf.namelist())
        if MANIFEST not in names:
            return None
        manifest = json.loads(zf.read(MANIFEST).decode('utf-8'))

        def read(rel):
            """Прочитать файл rel из архива и вернуть его SHA-256 либо None.

            Имя используется как есть: разделитель zip-записей — всегда '/'.
            """
            if rel not in names:
                return None
            return hashlib.sha256(zf.read(rel)).hexdigest()

        return _check_map(manifest, read)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile):
        return 0, ['архив повреждён']


def verify_self():
    """Проверить целостность самого DeepClean: .pyz-архив или каталог установки.

    Если запуск из .pyz — сверка хэшей внутри архива по манифесту
    (verify_zip, платформо-независимо); иначе verify_root для каталога
    скрипта и родителя core. Возвращает None (манифеста
    нет), (0, ['архив повреждён']) либо результат _check_map.
    """
    me = os.path.abspath(sys.argv[0] if sys.argv[0] else __file__)
    if me.lower().endswith('.pyz') and zipfile.is_zipfile(me):
        try:
            with zipfile.ZipFile(me) as z:
                return verify_zip(z)
        except (OSError, ValueError, zipfile.BadZipFile):
            return 0, ['архив повреждён']
    for cand in (os.path.dirname(me), os.path.dirname(os.path.dirname(os.path.abspath(__file__)))):
        res = verify_root(cand)
        if res is not None:
            return res
    return None
